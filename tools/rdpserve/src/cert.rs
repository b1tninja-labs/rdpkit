//! The server's certificate and key: loaded from PEM files or generated at start.
//!
//! A generated certificate is self-signed, ECDSA P-256 with SHA-256, and built here octet by octet: no X.509 library
//! writes it. The layouts are RFC 5280 4.1 (Certificate, TBSCertificate, Validity), 4.1.2.2 (a positive serial number of
//! at most 20 octets), 4.1.2.5 (`UTCTime` until 2049, with seconds), 4.2.1.3 (keyUsage, a named BIT STRING),
//! 4.2.1.6 (subjectAltName, `dNSName`), 4.2.1.12 (extKeyUsage, `id-kp-serverAuth`), RFC 5758 3.2
//! (`ecdsa-with-SHA256`, the AlgorithmIdentifier with no parameters), RFC 5480 2.1.1 (the key) and RFC 5915 3 (the
//! private key file, `ECPrivateKey`). The object identifier octets are `pemkit`'s `oids` for `id-ecPublicKey` and
//! `secp256r1`; the other six are written here and checked against the dotted arcs (and against `x509kit`'s arcs) in a
//! unit test. Loading and reading go through `tlskit-pki` (PEM keys, the certificate's key, SHA-256 pins).
//!
//! A loaded pair is checked for agreement (a signature made with the key verifies under the certificate's key), so a
//! wrong key file fails at start instead of as a handshake failure in the client. Trust is the client's business: this
//! module judges nothing about the certificate.

use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use pemkit::{oids, pem};
use tlskit::auth::SignatureScheme;
use tlskit::p256;
use tlskit::signer::{EcdsaSigner, RsaPkcs1Signer};
use tlskit::sigverify::{self, ProtocolVersion, PublicKeyMaterial};
use tlskit::tls::Random;
use tlskit_pki::key::PrivateKey;
use tlskit_pki::spki::{PublicKey, fingerprint_sha256};
use tlskit_pki::{key, spki};

/// `id-at-commonName`, 2.5.4.3 (RFC 5280 A.1).
const AT_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
/// `id-ce-subjectAltName`, 2.5.29.17 (RFC 5280 4.2.1.6).
const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];

/// `ecdsa-with-SHA256`, 1.2.840.10045.4.3.2 (RFC 5758 3.2).
const ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
/// `id-ce-keyUsage`, 2.5.29.15 (RFC 5280 4.2.1.3).
const KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
/// `id-ce-extKeyUsage`, 2.5.29.37 (RFC 5280 4.2.1.12).
const EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
/// `id-kp-serverAuth`, 1.3.6.1.5.5.7.3.1 (RFC 5280 4.2.1.12).
const KP_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

/// How long a generated certificate lives: one year.
const VALIDITY_SECS: u64 = 365 * 24 * 3600;
/// A generated certificate is valid from a day before it was made, so a client whose clock is slightly behind accepts it.
const BACKDATE_SECS: u64 = 24 * 3600;

/// A certificate chain and the private key of its leaf.
pub struct Identity {
    chain: Vec<Vec<u8>>,
    key_pem: String,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Identity(chain of {}, key redacted)", self.chain.len())
    }
}

/// A generated identity with the two PEM texts to save.
pub struct Generated {
    /// The identity.
    pub identity: Identity,
    /// The certificate, PEM.
    pub cert_pem: String,
    /// The private key, PEM (`EC PRIVATE KEY`).
    pub key_pem: String,
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    let n = content.len();
    if n < 0x80 {
        v.push(u8::try_from(n).unwrap_or(0));
    } else if n < 0x100 {
        v.extend([0x81, u8::try_from(n).unwrap_or(0)]);
    } else {
        // A certificate here is a few hundred octets; the two-octet form is the longest this writer needs.
        v.extend([
            0x82,
            u8::try_from(n >> 8).unwrap_or(0xff),
            u8::try_from(n & 0xff).unwrap_or(0),
        ]);
    }
    v.extend_from_slice(content);
    v
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn oid(contents: &[u8]) -> Vec<u8> {
    tlv(0x06, contents)
}

fn bit_string(octets: &[u8]) -> Vec<u8> {
    let mut v = vec![0u8];
    v.extend_from_slice(octets);
    tlv(0x03, &v)
}

/// `Name` with a single `commonName` (RFC 5280 4.1.2.4, `UTF8String`).
fn name(cn: &str) -> Vec<u8> {
    let atv = seq(&[oid(AT_COMMON_NAME), tlv(0x0c, cn.as_bytes())]);
    seq(&[tlv(0x31, &atv)])
}

/// Days since 1970-01-01 to a civil date (proleptic Gregorian), by the usual era arithmetic.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// `YYMMDDHHMMSSZ` for a Unix time (RFC 5280 4.1.2.5.1); `None` outside 1950 to 2049, where `UTCTime` ends.
fn utc_time(unix: u64) -> Option<Vec<u8>> {
    let secs = i64::try_from(unix).ok()?;
    let (y, mo, d) = civil_from_days(secs.div_euclid(86_400));
    if !(1950..=2049).contains(&y) {
        return None;
    }
    let rem = secs.rem_euclid(86_400);
    let mut s = String::new();
    let _ = write!(
        s,
        "{:02}{:02}{:02}{:02}{:02}{:02}Z",
        y % 100,
        mo,
        d,
        rem / 3600,
        (rem / 60) % 60,
        rem % 60
    );
    Some(tlv(0x17, s.as_bytes()))
}

fn extension(id: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut parts = vec![oid(id)];
    if critical {
        parts.push(tlv(0x01, &[0xff]));
    }
    parts.push(tlv(0x04, value));
    seq(&parts)
}

fn fill_random(rng: &mut dyn Random, out: &mut [u8]) -> Result<(), String> {
    rng.fill(out)
        .map_err(|_| "the operating system's random generator failed".to_string())
}

/// The caller's choices for a generated certificate.
#[derive(Clone, Debug)]
pub struct GenerateParams {
    /// The subject and issuer `commonName`.
    pub common_name: String,
    /// `dNSName` entries of the subject alternative name (the common name is added if the list is empty).
    pub dns_names: Vec<String>,
    /// The current time, seconds since the Unix epoch.
    pub now_unix: u64,
}

impl GenerateParams {
    /// Parameters for `common_name` at the current time.
    #[must_use]
    pub fn now(common_name: &str, dns_names: Vec<String>) -> Self {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        Self {
            common_name: common_name.to_string(),
            dns_names,
            now_unix,
        }
    }
}

/// Generates a self-signed P-256 certificate and its key.
///
/// # Errors
/// A description when the random source fails, a name is not usable or the time cannot be written as `UTCTime`.
pub fn generate(params: &GenerateParams, rng: &mut dyn Random) -> Result<Generated, String> {
    if params.common_name.is_empty() || params.common_name.len() > 64 {
        return Err("the common name must be 1 to 64 octets".into());
    }
    // The scalar must lie in [1, n-1]; a draw outside is as unlikely as 2^-32, and is drawn again.
    let mut secret = None;
    for _ in 0..8 {
        let mut octets = [0u8; 32];
        fill_random(rng, &mut octets)?;
        if let Ok(k) = p256::SecretKey::from_random_octets(&octets) {
            secret = Some((k, octets));
            break;
        }
    }
    let Some((secret, mut scalar)) = secret else {
        return Err("no usable P-256 scalar after eight draws".into());
    };
    let point = secret.public_key().to_sec1_uncompressed();

    let mut serial = [0u8; 16];
    fill_random(rng, &mut serial)?;
    // RFC 5280 4.1.2.2: positive, at most 20 octets. Clearing the top bit keeps it non-negative; setting the next
    // one keeps it from shrinking under DER's minimal-length rule.
    serial[0] = (serial[0] & 0x7f) | 0x40;

    let not_before = utc_time(params.now_unix.saturating_sub(BACKDATE_SECS))
        .ok_or("the time is outside the UTCTime range")?;
    let not_after = utc_time(params.now_unix.saturating_add(VALIDITY_SECS))
        .ok_or("the validity ends after 2049, where UTCTime stops")?;

    let sig_alg = seq(&[oid(ECDSA_WITH_SHA256)]);
    let spki = seq(&[
        seq(&[oid(oids::EC_PUBLIC_KEY), oid(oids::SECP256R1)]),
        bit_string(&point),
    ]);

    let names: Vec<&str> = if params.dns_names.is_empty() {
        vec![params.common_name.as_str()]
    } else {
        params.dns_names.iter().map(String::as_str).collect()
    };
    let mut san = Vec::new();
    for n in &names {
        if n.is_empty() || !n.is_ascii() {
            return Err("a DNS name must be non-empty ASCII".into());
        }
        // GeneralName dNSName is [2] IMPLICIT IA5String.
        san.extend(tlv(0x82, n.as_bytes()));
    }
    let extensions = tlv(
        0xa3,
        &seq(&[
            // digitalSignature only: bit 0 of a named BIT STRING, seven unused bits.
            extension(KEY_USAGE, true, &tlv(0x03, &[0x07, 0x80])),
            extension(EXT_KEY_USAGE, false, &seq(&[oid(KP_SERVER_AUTH)])),
            extension(SUBJECT_ALT_NAME, false, &tlv(0x30, &san)),
        ]),
    );

    let tbs = seq(&[
        tlv(0xa0, &tlv(0x02, &[2])),
        tlv(0x02, &serial),
        sig_alg.clone(),
        name(&params.common_name),
        seq(&[not_before, not_after]),
        name(&params.common_name),
        spki,
        extensions,
    ]);
    let mut signer = EcdsaSigner::p256(secret);
    let signature = signer
        .sign_with(SignatureScheme::ECDSA_SECP256R1_SHA256, &tbs)
        .map_err(|_| "signing the certificate failed".to_string())?;
    let cert = seq(&[tbs, sig_alg, bit_string(&signature)]);

    // RFC 5915 3: version 1, the private key, the curve, the public key.
    let ec_private = seq(&[
        tlv(0x02, &[1]),
        tlv(0x04, &scalar),
        tlv(0xa0, &oid(oids::SECP256R1)),
        tlv(0xa1, &bit_string(&point)),
    ]);
    scalar.fill(0);
    std::hint::black_box(&scalar);
    let cert_pem = pem::encode("CERTIFICATE", &cert).map_err(|e| e.to_string())?;
    let key_pem = pem::encode("EC PRIVATE KEY", &ec_private).map_err(|e| e.to_string())?;
    let identity = Identity::from_parts(vec![cert], key_pem.clone())?;
    Ok(Generated {
        identity,
        cert_pem,
        key_pem,
    })
}

impl Identity {
    /// Loads a chain (leaf first, PEM `CERTIFICATE` blocks) and the leaf's private key (PKCS#8, PKCS#1 or SEC1, not
    /// encrypted).
    ///
    /// # Errors
    /// A description (no key material) when a file does not parse, has no certificate or key, or when the key does not
    /// belong to the certificate.
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self, String> {
        let mut blocks = pem::parse_all(cert_pem).map_err(|e| format!("certificate file: {e}"))?;
        let chain: Vec<Vec<u8>> = blocks
            .iter_mut()
            .filter(|b| b.label == "CERTIFICATE")
            .map(|b| std::mem::take(&mut b.data))
            .collect();
        if chain.is_empty() {
            return Err("the certificate file holds no CERTIFICATE block".into());
        }
        Self::from_parts(chain, key_pem.to_string())
    }

    /// Reads the two files.
    ///
    /// # Errors
    /// As [`Identity::from_pem`], and the I/O error kind of a file that cannot be read.
    pub fn load(cert_path: &str, key_path: &str) -> Result<Self, String> {
        let cert = std::fs::read_to_string(cert_path)
            .map_err(|e| format!("reading the certificate file: {}", e.kind()))?;
        let key = std::fs::read_to_string(key_path)
            .map_err(|e| format!("reading the key file: {}", e.kind()))?;
        Self::from_pem(&cert, &key)
    }

    fn from_parts(chain: Vec<Vec<u8>>, key_pem: String) -> Result<Self, String> {
        let me = Self { chain, key_pem };
        me.check_pair()?;
        Ok(me)
    }

    /// The chain, leaf first.
    #[must_use]
    pub fn chain(&self) -> &[Vec<u8>] {
        &self.chain
    }

    /// The leaf certificate.
    #[must_use]
    pub fn leaf(&self) -> &[u8] {
        &self.chain[0]
    }

    /// SHA-256 of the leaf, the fingerprint `rdpconnect --trust-fingerprint` takes.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 32] {
        fingerprint_sha256(self.leaf())
    }

    /// The private key, parsed afresh (a key type is not `Clone`).
    ///
    /// # Errors
    /// A description when the PEM does not parse (it did at load, so this does not happen).
    pub fn private_key(&self) -> Result<PrivateKey, String> {
        key::from_pem(&self.key_pem).map_err(|e| format!("private key: {e}"))
    }

    /// The `SubjectPublicKey` of the leaf in the form `CredSSP` binds to the TLS session (the contents of the BIT
    /// STRING of the `SubjectPublicKeyInfo`).
    ///
    /// # Errors
    /// A description when `rdpkit`'s certificate reader refuses the leaf.
    pub fn credssp_public_key(&self) -> Result<Vec<u8>, String> {
        let cert = rdpkit::x509::Certificate::parse(self.leaf())
            .map_err(|e| format!("the leaf certificate is not usable for CredSSP: {e}"))?;
        rdpkit::credssp::subject_public_key(cert.spki)
            .map(<[u8]>::to_vec)
            .map_err(|e| format!("the leaf public key is not usable for CredSSP: {e}"))
    }

    /// A signature made with the key verifies under the leaf's public key.
    fn check_pair(&self) -> Result<(), String> {
        let public = spki::public_key_of_certificate(self.leaf())
            .map_err(|e| format!("the leaf public key is not usable: {e}"))?;
        let private = self.private_key()?;
        let probe = b"rdpserve key and certificate agreement probe";
        let bad = || "the private key does not belong to the certificate".to_string();
        match (private, public) {
            (PrivateKey::P256(k), PublicKey::Ec { point, .. }) => {
                let scheme = SignatureScheme::ECDSA_SECP256R1_SHA256;
                let sig = EcdsaSigner::p256(k)
                    .sign_with(scheme, probe)
                    .map_err(|_| "signing with the key failed".to_string())?;
                sigverify::verify(
                    scheme,
                    &PublicKeyMaterial::Ec(point),
                    probe,
                    &sig,
                    ProtocolVersion::Tls12,
                )
                .map(|_proof| ())
                .map_err(|_| bad())
            }
            (PrivateKey::P384(k), PublicKey::Ec { point, .. }) => {
                let scheme = SignatureScheme::ECDSA_SECP384R1_SHA384;
                let sig = EcdsaSigner::p384(k)
                    .sign_with(scheme, probe)
                    .map_err(|_| "signing with the key failed".to_string())?;
                sigverify::verify(
                    scheme,
                    &PublicKeyMaterial::Ec(point),
                    probe,
                    &sig,
                    ProtocolVersion::Tls12,
                )
                .map(|_proof| ())
                .map_err(|_| bad())
            }
            (PrivateKey::Rsa(k), PublicKey::Rsa { modulus, exponent }) => {
                let scheme = SignatureScheme::RSA_PKCS1_SHA256;
                let sig = RsaPkcs1Signer::new(k)
                    .sign_with(scheme, probe)
                    .map_err(|_| "signing with the key failed".to_string())?;
                sigverify::verify(
                    scheme,
                    &PublicKeyMaterial::Rsa { modulus, exponent },
                    probe,
                    &sig,
                    ProtocolVersion::Tls12,
                )
                .map(|_proof| ())
                .map_err(|_| bad())
            }
            _ => Err("the private key and the certificate use different kinds of key".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Counter(u8);
    impl Random for Counter {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), tlskit::tls::RandomError> {
            for b in out {
                self.0 = self.0.wrapping_mul(73).wrapping_add(29);
                *b = self.0;
            }
            Ok(())
        }
    }

    struct Failing;
    impl Random for Failing {
        fn fill(&mut self, _: &mut [u8]) -> Result<(), tlskit::tls::RandomError> {
            Err(tlskit::tls::RandomError)
        }
    }

    #[test]
    fn the_object_identifiers_are_the_dotted_arcs_they_claim() {
        // 1.2.840.10045.4.3.2, 2.5.29.15, 2.5.29.37, 1.3.6.1.5.5.7.3.1 by hand: the first two arcs are 40 * a + b.
        assert_eq!(ECDSA_WITH_SHA256, [0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2]);
        assert_eq!(KEY_USAGE, [0x55, 29, 15]);
        assert_eq!(EXT_KEY_USAGE, [0x55, 29, 37]);
        assert_eq!(KP_SERVER_AUTH, [0x2b, 6, 1, 5, 5, 7, 3, 1]);
        assert_eq!(AT_COMMON_NAME, [0x55, 4, 3]);
        assert_eq!(SUBJECT_ALT_NAME, [0x55, 29, 17]);
    }

    #[test]
    fn the_object_identifiers_equal_x509kits_arcs() {
        // x509kit lists arcs, not octets; encode them by hand (first two arcs 40a+b, base 128 for the rest).
        fn enc(arcs: &[u64]) -> Vec<u8> {
            let mut v = vec![u8::try_from(arcs[0] * 40 + arcs[1]).unwrap()];
            for &a in &arcs[2..] {
                let mut groups = vec![u8::try_from(a & 0x7f).unwrap()];
                let mut r = a >> 7;
                while r > 0 {
                    groups.push(u8::try_from(r & 0x7f).unwrap() | 0x80);
                    r >>= 7;
                }
                v.extend(groups.iter().rev());
            }
            v
        }
        assert_eq!(enc(x509kit::oids::KEY_USAGE), KEY_USAGE);
        assert_eq!(enc(x509kit::oids::EXT_KEY_USAGE), EXT_KEY_USAGE);
        assert_eq!(enc(x509kit::oids::KP_SERVER_AUTH), KP_SERVER_AUTH);
        assert_eq!(enc(x509kit::oids::AT_COMMON_NAME), AT_COMMON_NAME);
        assert_eq!(enc(x509kit::oids::SUBJECT_ALT_NAME), SUBJECT_ALT_NAME);
    }

    #[test]
    fn civil_dates_match_known_days() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        // 2026-12-04 is 20_791 days after the epoch (56 years of 365 days plus 14 leap days, then day 337 of 2026).
        assert_eq!(civil_from_days(20_791), (2026, 12, 4));
    }

    #[test]
    fn utc_time_writes_seconds_and_stops_at_2049() {
        let t = utc_time(20_791 * 86_400 + 3_661).unwrap();
        assert_eq!(&t[2..], b"261204010101Z");
        assert!(
            utc_time(2_524_608_000).is_none(),
            "2050-01-01 needs GeneralizedTime"
        );
    }

    #[test]
    fn a_generated_certificate_parses_and_carries_what_was_asked() {
        let p = GenerateParams::now(
            "rdpserve test",
            vec!["localhost".into(), "lab.example".into()],
        );
        let g = generate(&p, &mut Counter(1)).unwrap();
        let cert = rdpkit::x509::Certificate::parse(g.identity.leaf()).expect("rdpkit parses it");
        assert!(!cert.spki.is_empty());
        let summary =
            tlskit_pki::summary::summarize(g.identity.leaf()).expect("tlskit-pki parses it");
        assert!(
            summary.subject.contains("rdpserve test"),
            "{}",
            summary.subject
        );
        let names: Vec<String> = summary
            .san
            .iter()
            .map(|e| match e {
                tlskit_pki::summary::SanEntry::Dns(d) => d.clone(),
                tlskit_pki::summary::SanEntry::Ip(i) => i.to_string(),
                other => panic!("a name of a kind the test did not ask for: {other:?}"),
            })
            .collect();
        assert_eq!(names, ["localhost", "lab.example"]);
        assert!(g.identity.credssp_public_key().unwrap().len() == 65);
        // The PEM texts load again to the same identity.
        let again = Identity::from_pem(&g.cert_pem, &g.key_pem).unwrap();
        assert_eq!(again.fingerprint(), g.identity.fingerprint());
    }

    #[test]
    fn the_certificate_signature_verifies_under_its_own_key() {
        let g = generate(&GenerateParams::now("sig", vec![]), &mut Counter(9)).unwrap();
        // Certificate ::= SEQUENCE { tbs, algorithm, BIT STRING }: take the three apart with a tiny reader.
        fn read(buf: &[u8]) -> (u8, &[u8], &[u8]) {
            let (len, at) = match buf[1] {
                n if n < 0x80 => (usize::from(n), 2),
                0x81 => (usize::from(buf[2]), 3),
                _ => (usize::from(u16::from_be_bytes([buf[2], buf[3]])), 4),
            };
            (buf[0], &buf[at..at + len], &buf[at + len..])
        }
        let leaf = g.identity.leaf();
        let (_, body, rest) = read(leaf);
        assert!(rest.is_empty());
        let (_, _, after_tbs) = read(body);
        let tbs = &body[..body.len() - after_tbs.len()];
        let (_, _, after_alg) = read(after_tbs);
        let (tag, bits, _) = read(after_alg);
        assert_eq!(tag, 0x03);
        assert_eq!(bits[0], 0, "no unused bits");
        let sig = &bits[1..];
        let PublicKey::Ec { point, .. } = spki::public_key_of_certificate(leaf).unwrap() else {
            panic!("EC key expected")
        };
        sigverify::verify(
            SignatureScheme::ECDSA_SECP256R1_SHA256,
            &PublicKeyMaterial::Ec(point),
            tbs,
            sig,
            ProtocolVersion::Tls12,
        )
        .expect("self-signature verifies");
    }

    #[test]
    fn a_key_that_is_not_the_certificates_is_refused() {
        let a = generate(&GenerateParams::now("a", vec![]), &mut Counter(3)).unwrap();
        let b = generate(&GenerateParams::now("b", vec![]), &mut Counter(200)).unwrap();
        let r = Identity::from_pem(&a.cert_pem, &b.key_pem);
        assert_eq!(
            r.unwrap_err(),
            "the private key does not belong to the certificate"
        );
    }

    #[test]
    fn a_failing_random_source_fails_generation() {
        let r = generate(&GenerateParams::now("x", vec![]), &mut Failing);
        assert!(r.is_err());
    }

    #[test]
    fn bad_names_and_empty_files_are_refused() {
        assert!(generate(&GenerateParams::now("", vec![]), &mut Counter(1)).is_err());
        assert!(
            generate(
                &GenerateParams::now("x", vec!["caf\u{e9}".into()]),
                &mut Counter(1)
            )
            .is_err()
        );
        assert!(Identity::from_pem("", "").is_err());
        let g = generate(&GenerateParams::now("x", vec![]), &mut Counter(5)).unwrap();
        assert!(Identity::from_pem(&g.cert_pem, "").is_err());
    }

    #[test]
    fn debug_shows_no_key() {
        let g = generate(&GenerateParams::now("x", vec![]), &mut Counter(5)).unwrap();
        let text = format!("{:?}", g.identity);
        assert!(!text.contains("PRIVATE") && !text.contains(&g.key_pem[28..40]));
    }
}
