//! Trust in the server's certificate: the policy, the fingerprint, and the tlskit `Authenticator` that applies them.
//!
//! tlskit parses no X.509 and decides no trust (`tlskit::auth`); the caller does. An RDP server presents a
//! self-signed or private-CA certificate nearly always, so a name-and-chain check is not available. What this tool
//! offers instead, and all it offers:
//!
//! * [`TrustPolicy::Refuse`], the default: record the certificate, reject it, and let the caller print the
//!   fingerprint so a person can decide. Nothing is trusted silently.
//! * [`TrustPolicy::Pin`]: accept exactly a leaf certificate whose SHA-256 fingerprint (of its DER, the value
//!   `openssl x509 -fingerprint -sha256` prints) is in the list.
//! * [`TrustPolicy::InsecureAny`]: accept whatever the server presents. A lab convenience, named so that it cannot
//!   be chosen by accident.
//!
//! Under every policy that accepts, the server's signature (`CertificateVerify` in TLS 1.3, `ServerKeyExchange` in
//! TLS 1.2) is verified against the leaf's public key. tlskit's engine does not do it (`docs/usage.md` section 3 of
//! tlskit); an authenticator that skipped it would have authenticated nothing, even against a pinned fingerprint,
//! because the fingerprint is public.

use std::cell::RefCell;
use std::fmt;
use std::rc::Rc;

use rdpkit::credssp::subject_public_key;
use rdpkit::x509::Certificate;
use tlskit::Alert;
use tlskit::auth::{Authenticator, ServerAuth, Verdict};
use tlskit::hash::Hash;
use tlskit::sha2::Sha256;
use tlskit::sigverify::{self, ProtocolVersion, PublicKeyMaterial};

/// A SHA-256 fingerprint of a certificate's DER.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint(pub [u8; 32]);

impl Fingerprint {
    /// The fingerprint of `der`.
    #[must_use]
    pub fn of(der: &[u8]) -> Self {
        let d = Sha256::digest(der);
        let mut a = [0u8; 32];
        a.copy_from_slice(d.as_bytes());
        Self(a)
    }

    /// Parses 64 hex digits; colons, spaces and a leading `sha256:` are ignored, case does not matter.
    ///
    /// # Errors
    /// A short description when the text is not exactly 32 octets of hex.
    pub fn parse(text: &str) -> Result<Self, String> {
        let t = text.trim();
        let t = t
            .strip_prefix("sha256:")
            .or_else(|| t.strip_prefix("SHA256:"))
            .or_else(|| t.strip_prefix("sha256="))
            .or_else(|| t.strip_prefix("SHA256="))
            .unwrap_or(t);
        let digits: Vec<char> = t
            .chars()
            .filter(|c| !matches!(c, ':' | ' ' | '-'))
            .collect();
        if digits.len() != 64 {
            return Err("a SHA-256 fingerprint is 64 hex digits".into());
        }
        let mut out = [0u8; 32];
        for (i, pair) in digits.chunks(2).enumerate() {
            let hi = pair[0].to_digit(16).ok_or("not a hex digit")?;
            let lo = pair[1].to_digit(16).ok_or("not a hex digit")?;
            out[i] = u8::try_from(hi * 16 + lo).map_err(|_| "not a hex digit")?;
        }
        Ok(Self(out))
    }

    /// Lowercase hex, 64 digits.
    #[must_use]
    pub fn hex(&self) -> String {
        use std::fmt::Write as _;
        self.0.iter().fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
    }

    /// Uppercase hex with colons, the form most tools print.
    #[must_use]
    pub fn colon_hex(&self) -> String {
        let parts: Vec<String> = self.0.iter().map(|b| format!("{b:02X}")).collect();
        parts.join(":")
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fingerprint({})", self.hex())
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.hex())
    }
}

/// How the server's certificate is judged.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum TrustPolicy {
    /// Reject every certificate after recording it (the default): the run fails and says which fingerprint to pin.
    #[default]
    Refuse,
    /// Accept a leaf whose SHA-256 fingerprint is in the list.
    Pin(Vec<Fingerprint>),
    /// Accept any certificate. For a lab host only; the signature is still verified.
    InsecureAny,
}

/// Why a certificate was refused, in words that hold no certificate content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The policy is [`TrustPolicy::Refuse`].
    NoPolicy,
    /// No pinned fingerprint matches the leaf.
    FingerprintMismatch,
    /// The server sent no certificate.
    EmptyChain,
    /// The leaf could not be parsed, or its key is of a kind this tool cannot verify with.
    UnusableCertificate,
    /// The signature did not verify against the leaf's key.
    BadSignature,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoPolicy => {
                "no trust decision was given (pass --trust-fingerprint HEX after checking the \
                 fingerprint, or --insecure-trust-any for a lab host)"
            }
            Self::FingerprintMismatch => {
                "the server certificate does not match any pinned fingerprint"
            }
            Self::EmptyChain => "the server sent no certificate",
            Self::UnusableCertificate => "the server certificate could not be used",
            Self::BadSignature => "the server's handshake signature did not verify",
        })
    }
}

/// What the authenticator saw, shared with the caller because the engine owns the authenticator and a failed
/// handshake discards it.
#[derive(Clone, Debug, Default)]
pub struct Observed {
    /// The SHA-256 fingerprint of every certificate in the chain, leaf first. Empty before the server speaks.
    pub chain: Vec<Fingerprint>,
    /// The `SubjectPublicKey` octets of the leaf (the value `CredSSP` binds to). Set only when the certificate was
    /// accepted.
    pub leaf_public_key: Vec<u8>,
    /// Why the certificate was refused; `None` when it was accepted or has not been judged yet.
    pub refusal: Option<Refusal>,
    /// Whether the certificate was accepted.
    pub accepted: bool,
}

impl Observed {
    /// The leaf's fingerprint.
    #[must_use]
    pub fn leaf(&self) -> Option<Fingerprint> {
        self.chain.first().copied()
    }
}

/// The OID contents of `id-ecPublicKey` (RFC 5480: 1.2.840.10045.2.1).
const OID_EC_PUBLIC_KEY: [u8; 7] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

/// The public key of the leaf, in the form tlskit's signature check takes, with the `SubjectPublicKey` octets.
///
/// # Errors
/// [`Refusal::UnusableCertificate`] for a certificate that does not parse or a key that is neither RSA nor an
/// EC point.
pub fn leaf_key(der: &[u8]) -> Result<LeafKey, Refusal> {
    let cert = Certificate::parse(der).map_err(|_| Refusal::UnusableCertificate)?;
    let subject_key = subject_public_key(cert.spki)
        .map_err(|_| Refusal::UnusableCertificate)?
        .to_vec();
    if cert.spki_algorithm_oid == OID_EC_PUBLIC_KEY {
        return Ok(LeafKey {
            kind: KeyKind::Ec(subject_key.clone()),
            subject_public_key: subject_key,
        });
    }
    let parts = cert
        .rsa_key_parts()
        .map_err(|_| Refusal::UnusableCertificate)?;
    Ok(LeafKey {
        kind: KeyKind::Rsa {
            modulus: parts.modulus_be.to_vec(),
            exponent: parts.exponent_be.to_vec(),
        },
        subject_public_key: subject_key,
    })
}

/// A leaf key, owned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeafKey {
    /// The key as tlskit wants it.
    pub kind: KeyKind,
    /// The `SubjectPublicKey` octets (for `CredSSP`).
    pub subject_public_key: Vec<u8>,
}

/// The two key kinds tlskit's `sigverify` can check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyKind {
    /// RSA: big-endian modulus and exponent.
    Rsa {
        /// The modulus.
        modulus: Vec<u8>,
        /// The public exponent.
        exponent: Vec<u8>,
    },
    /// An uncompressed SEC1 point.
    Ec(Vec<u8>),
}

impl KeyKind {
    fn material(&self) -> PublicKeyMaterial<'_> {
        match self {
            Self::Rsa { modulus, exponent } => PublicKeyMaterial::Rsa { modulus, exponent },
            Self::Ec(point) => PublicKeyMaterial::Ec(point),
        }
    }
}

/// The version whose rules the signature check applies, from the signed content.
///
/// tlskit's `Authenticator` is not told the negotiated version. A TLS 1.3 `CertificateVerify` always signs 64
/// spaces first (tlskit's `Signer` documentation cites RFC 9846 section 4.5.2 for it; the `rfc_*` tools failed when this was written, so the section number is unverified); a TLS 1.2 `ServerKeyExchange` signs `client_random || server_random ||
/// params`, which begin with 64 random octets. Choosing the TLS 1.3 rules when the content starts with 64 spaces
/// errs towards the stricter rules (PKCS#1 v1.5 and SHA-1 are refused), so a server cannot use the guess to
/// downgrade the check.
fn version_of(signed_content: &[u8]) -> ProtocolVersion {
    if signed_content.len() >= 64 && signed_content[..64].iter().all(|b| *b == 0x20) {
        ProtocolVersion::Tls13
    } else {
        ProtocolVersion::Tls12
    }
}

/// The tlskit `Authenticator`: records, judges by the policy, verifies the signature.
pub struct PinAuthenticator {
    policy: TrustPolicy,
    observed: Rc<RefCell<Observed>>,
}

impl PinAuthenticator {
    /// A new authenticator and the handle through which the caller reads what it saw.
    #[must_use]
    pub fn new(policy: TrustPolicy) -> (Self, Rc<RefCell<Observed>>) {
        let observed = Rc::new(RefCell::new(Observed::default()));
        (
            Self {
                policy,
                observed: Rc::clone(&observed),
            },
            observed,
        )
    }

    /// The decision, without the side effects on the engine.
    fn judge(&self, a: &ServerAuth<'_>) -> Result<LeafKey, Refusal> {
        let Some(leaf) = a.certificates.first() else {
            return Err(Refusal::EmptyChain);
        };
        match &self.policy {
            TrustPolicy::Refuse => return Err(Refusal::NoPolicy),
            TrustPolicy::Pin(pins) => {
                let fp = Fingerprint::of(leaf);
                if !pins.contains(&fp) {
                    return Err(Refusal::FingerprintMismatch);
                }
            }
            TrustPolicy::InsecureAny => {}
        }
        let key = leaf_key(leaf)?;
        sigverify::verify(
            a.scheme,
            &key.kind.material(),
            a.signed_content,
            a.signature,
            version_of(a.signed_content),
        )
        .map_err(|_| Refusal::BadSignature)?;
        Ok(key)
    }
}

impl fmt::Debug for PinAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinAuthenticator")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl Authenticator for PinAuthenticator {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        let chain: Vec<Fingerprint> = a.certificates.iter().map(|c| Fingerprint::of(c)).collect();
        let result = self.judge(a);
        let mut seen = self.observed.borrow_mut();
        seen.chain = chain;
        match result {
            Ok(key) => {
                seen.leaf_public_key = key.subject_public_key;
                seen.accepted = true;
                seen.refusal = None;
                Verdict::Accept
            }
            Err(why) => {
                seen.accepted = false;
                seen.refusal = Some(why);
                seen.leaf_public_key.clear();
                Verdict::Reject(match why {
                    Refusal::BadSignature => Alert::DecryptError,
                    Refusal::NoPolicy | Refusal::FingerprintMismatch => Alert::UnknownCa,
                    Refusal::EmptyChain | Refusal::UnusableCertificate => Alert::BadCertificate,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_parsing_accepts_the_common_spellings() {
        let fp = Fingerprint::of(b"abc");
        // SHA-256("abc"), FIPS 180-4 example.
        assert_eq!(
            fp.hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        for text in [
            fp.hex(),
            fp.colon_hex(),
            format!("sha256:{}", fp.hex()),
            format!("SHA256={}", fp.colon_hex()),
            format!("  {}  ", fp.hex().to_uppercase()),
        ] {
            assert_eq!(Fingerprint::parse(&text), Ok(fp), "{text}");
        }
    }

    #[test]
    fn fingerprint_parsing_refuses_wrong_lengths_and_digits() {
        assert!(Fingerprint::parse("").is_err());
        assert!(Fingerprint::parse("ab").is_err());
        assert!(Fingerprint::parse(&"g".repeat(64)).is_err());
        assert!(Fingerprint::parse(&"a".repeat(66)).is_err());
    }

    #[test]
    fn the_signed_content_decides_the_rules() {
        let mut c13 = vec![0x20u8; 64];
        c13.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
        assert_eq!(version_of(&c13), ProtocolVersion::Tls13);
        assert_eq!(version_of(&[0x20; 63]), ProtocolVersion::Tls12);
        assert_eq!(version_of(&[7; 80]), ProtocolVersion::Tls12);
    }

    #[test]
    fn the_default_policy_trusts_nothing() {
        assert_eq!(TrustPolicy::default(), TrustPolicy::Refuse);
    }

    // The RSA leaf of tests/x509.rs in the library (a public certificate, no private key is held anywhere); its
    // modulus is the vector there.
    const RSA_LEAF: &str = concat!(
        "308202323082019ba003020102020203eb300d06092a864886f70d01010b0500303231143012060355040a0c0b7264706b69",
        "742074657374311a301806035504030c115465737420496e7465726d656469617465301e170d323630363031303030303030",
        "5a170d3237303630313030303030305a303131143012060355040a0c0b7264706b697420746573743119301706035504030c",
        "107264702e6578616d706c652e7465737430819f300d06092a864886f70d010101050003818d0030818902818100c9637b6e",
        "42dbdc933d85b49ab79d96b740835459115b1559867983da2bd3ee012d36a4e6dcfb7e98c4c3e3d2ac80d52d1c8b799d9b15",
        "dbebc8d3716dde506ab4a85cc3312848b8769a79f0c854171ff7c3f32e00ba4a2e2c4af4205d5c739c21be0b0701fa410448",
        "c4b7efeaed577a54343a6cb94a301f61f0421564c85d18310203010001a3583056300c0603551d130101ff04023000300e06",
        "03551d0f0101ff0404030205a030130603551d25040c300a06082b0601050507030130210603551d11041a30188210726470",
        "2e6578616d706c652e746573748704c0000207300d06092a864886f70d01010b05000381810096410fdcf600ad0eacafffc5",
        "59dbc2b01144f005e82cd5c08772a981274f4c6cf749c1d58aad25ed97be3a75ac2050435a7dd94259468826067e67705a69",
        "8e1a0e87d04cd971b2344595420b2c67946997b8686e0cd43667e8e06afcc46d451b7690f28c5c41c5e2f35c224ab276b726",
        "e41d044f7946eb2c55e93c2b10574c2d"
    );
    const RSA_LEAF_MODULUS: &str = "c9637b6e42dbdc933d85b49ab79d96b740835459115b1559867983da2bd3ee012d36a4e6dcfb7e98c4c3e3d2ac80d52d1c8b799d9b15dbebc8d3716dde506ab4a85cc3312848b8769a79f0c854171ff7c3f32e00ba4a2e2c4af4205d5c739c21be0b0701fa410448c4b7efeaed577a54343a6cb94a301f61f0421564c85d1831";

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn an_rsa_leaf_gives_its_modulus_and_the_credssp_key() {
        let key = leaf_key(&unhex(RSA_LEAF)).unwrap();
        match &key.kind {
            KeyKind::Rsa { modulus, exponent } => {
                assert_eq!(modulus, &unhex(RSA_LEAF_MODULUS));
                assert_eq!(exponent, &[1, 0, 1]);
            }
            KeyKind::Ec(_) => panic!("an RSA certificate gave an EC key"),
        }
        // The SubjectPublicKey is the DER of RSAPublicKey: a SEQUENCE.
        assert_eq!(key.subject_public_key[0], 0x30);
    }

    #[test]
    fn garbage_is_an_unusable_certificate_not_a_panic() {
        assert_eq!(leaf_key(&[]), Err(Refusal::UnusableCertificate));
        assert_eq!(
            leaf_key(&[0x30, 0x03, 1, 2, 3]),
            Err(Refusal::UnusableCertificate)
        );
    }
}
