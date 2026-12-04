//! A sans-I/O licensing server state machine (MS-RDPELE 3.2) and the licensing key schedule and MAC
//! (MS-RDPELE 5.1.2 to 5.1.5), for lab servers and test peers.
//!
//! [`LicensingServer`] owns no socket, clock or random source. The caller supplies the 32-octet
//! server random, the platform challenge, the server certificate octets (opaque here, exactly as
//! [`crate::info::ServerLicenseRequest::server_certificate`] carries them) and the server's RSA private
//! key, and a [`LicenseStore`], the trait that issues and validates licences (the crate stores none).
//! Each licensing PDU the server must send comes back as a [`LicensePdu`]; wrapping it in a security
//! header (and, under Standard RDP Security, encrypting it) is the caller's, as for
//! [`crate::info::LicenseDataPdu`].
//!
//! The flow, from `docs/notes/licensing-server.md`:
//!
//! * [`LicensingServer::start`] sends the Server License Request (3.2.5.1).
//! * A Client New License Request (3.2.5.2) or a Client License Information (3.2.5.3) gives the premaster
//!   secret; the keys follow 5.1.2 ([`LicensingKeys`]). A new-licence request is answered with a Server
//!   Platform Challenge. A licence information message has its hardware identification decrypted and its
//!   MAC checked (3.1.5.1), the licence handed to [`LicenseStore::check`], and is answered with
//!   `STATUS_VALID_CLIENT` or a Server Platform Challenge.
//! * The Client Platform Challenge Response (3.2.5.5) is decrypted and MAC-checked; the store then issues
//!   (Server New License) or upgrades (Server Upgrade License), and the six cases of 3.2.5.5 decide what
//!   happens when it cannot.
//! * A message that does not fit the flow, a malformed or unrecognized one, gets `ERR_INVALID_CLIENT` and
//!   `ST_TOTAL_ABORT` (3.2.5.8); a bad MAC gets `ERR_INVALID_MAC` (3.2.5.9). Neither is an `Err`: the
//!   specification says the server sends the alert, so [`LicensingServer::handle`] returns it as a PDU.
//!   `Err` is reserved for a value that does not fit its field.
//!
//! No key, premaster secret, licence or challenge appears in `Debug` output or in an error.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::Error;
use crate::credssp::crypto::{Rc4, md5};
use crate::info::{
    BB_CERTIFICATE_BLOB, BB_ENCRYPTED_DATA_BLOB, BB_ERROR_BLOB, BB_KEY_EXCHG_ALG_BLOB,
    BB_SCOPE_BLOB, ClientHardwareId, ClientLicenseInfo, ClientNewLicenseRequest,
    ClientPlatformChallengeResponse, ERR_INVALID_CLIENT, ERR_INVALID_MAC, ERR_NO_LICENSE_SERVER,
    LicenseBlob, LicenseErrorMessage, LicenseMessage, LicensePdu, NewLicenseInfo,
    PREAMBLE_VERSION_3_0, PlatformChallengeResponseData, ProductInfo, ST_NO_TRANSITION,
    ST_RESEND_LAST_MESSAGE, ST_RESET_PHASE_TO_START, ST_TOTAL_ABORT, ServerLicenseGrant,
    ServerLicenseRequest, ServerPlatformChallenge,
};
use crate::security::{RsaPrivateKey, sha1};

/// `KEY_EXCHANGE_ALG_RSA` (MS-RDPELE 2.2.2.1, 2.2.2.2).
pub const KEY_EXCHANGE_ALG_RSA: u32 = 0x0000_0001;

/// `wVersion` of the Platform Challenge Response Data: "MUST be set to 0x0100" (2.2.2.5.1).
pub const PLATFORM_CHALLENGE_VERSION: u16 = 0x0100;

fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = 0;
    }
    core::hint::black_box(&*buf);
}

/// Equality of two octet strings without an early exit on the first difference.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (x, y) in a.iter().zip(b) {
        acc |= x ^ y;
    }
    acc == 0
}

// ---------------------------------------------------------------------------------------------
// Key schedule and MAC (5.1.2, 5.1.3, 5.1.4, 5.1.5)
// ---------------------------------------------------------------------------------------------

/// `SaltedHash(S, I) = MD5(S + SHA-1(I + S + A + B))` (5.1.2), where the two randoms are `A` then `B`.
fn salted_hash(secret: &[u8], label: &[u8], first: &[u8; 32], second: &[u8; 32]) -> [u8; 16] {
    let mut inner = Vec::with_capacity(label.len() + secret.len() + 64);
    inner.extend_from_slice(label);
    inner.extend_from_slice(secret);
    inner.extend_from_slice(first);
    inner.extend_from_slice(second);
    let digest = sha1(&inner);
    wipe(&mut inner);
    let mut outer = Vec::with_capacity(secret.len() + 20);
    outer.extend_from_slice(secret);
    outer.extend_from_slice(&digest);
    let out = md5(&outer);
    wipe(&mut outer);
    out
}

/// The licensing encryption key and the MAC salt key (MS-RDPELE 5.1.2). `Debug` redacts both and they
/// are overwritten on drop (best effort).
#[derive(Clone, PartialEq, Eq)]
pub struct LicensingKeys {
    mac_salt: [u8; 16],
    encryption: [u8; 16],
}

impl fmt::Debug for LicensingKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LicensingKeys(<redacted>)")
    }
}

impl Drop for LicensingKeys {
    fn drop(&mut self) {
        wipe(&mut self.mac_salt);
        wipe(&mut self.encryption);
    }
}

impl LicensingKeys {
    /// Derives the keys from the 48-octet premaster secret and the two randoms (5.1.2): the master secret
    /// is `PreMasterHash('A') + ('BB') + ('CCC')` with the client random first, the session key blob is
    /// `MasterHash('A') + ('BB') + ('CCC')` with the server random first, the MAC salt key is its first 128
    /// bits and the encryption key is `MD5(second128 + ClientRandom + ServerRandom)`.
    #[must_use]
    pub fn derive(
        premaster_secret: &[u8; 48],
        client_random: &[u8; 32],
        server_random: &[u8; 32],
    ) -> Self {
        let mut master = Vec::with_capacity(48);
        for label in [&b"A"[..], b"BB", b"CCC"] {
            master.extend_from_slice(&salted_hash(
                premaster_secret,
                label,
                client_random,
                server_random,
            ));
        }
        let mut blob = Vec::with_capacity(48);
        for label in [&b"A"[..], b"BB", b"CCC"] {
            blob.extend_from_slice(&salted_hash(&master, label, server_random, client_random));
        }
        wipe(&mut master);
        let mut mac_salt = [0u8; 16];
        mac_salt.copy_from_slice(&blob[..16]);
        let mut fin = Vec::with_capacity(16 + 64);
        fin.extend_from_slice(&blob[16..32]);
        fin.extend_from_slice(client_random);
        fin.extend_from_slice(server_random);
        let encryption = md5(&fin);
        wipe(&mut fin);
        wipe(&mut blob);
        Self {
            mac_salt,
            encryption,
        }
    }

    /// `MACData = MD5(salt + pad2 + SHA-1(salt + pad1 + data-length + data))` with `pad1` 0x36 repeated 40
    /// times, `pad2` 0x5C repeated 48 times and the length a little-endian `UINT32` (5.1.5).
    #[must_use]
    pub fn mac(&self, data: &[u8]) -> [u8; 16] {
        let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
        let mut inner = Vec::with_capacity(16 + 40 + 4 + data.len());
        inner.extend_from_slice(&self.mac_salt);
        inner.extend_from_slice(&[0x36; 40]);
        inner.extend_from_slice(&len.to_le_bytes());
        inner.extend_from_slice(data);
        let h = sha1(&inner);
        wipe(&mut inner);
        let mut outer = Vec::with_capacity(16 + 48 + 20);
        outer.extend_from_slice(&self.mac_salt);
        outer.extend_from_slice(&[0x5C; 48]);
        outer.extend_from_slice(&h);
        let out = md5(&outer);
        wipe(&mut outer);
        out
    }

    /// Whether `mac` is the MAC of `data` (compared without an early exit).
    #[must_use]
    pub fn verify(&self, data: &[u8], mac: &[u8; 16]) -> bool {
        ct_eq(&self.mac(data), mac)
    }

    /// `EncryptedData = RC4(LicensingEncryptionKey, LicensingData)` (5.1.3). Every call starts RC4 afresh
    /// from the key: the text writes the operation as a function of key and data (a reading, see the notes).
    #[must_use]
    pub fn encrypt(&self, data: &[u8]) -> Vec<u8> {
        Rc4::new(&self.encryption).apply(data)
    }

    /// `DecryptedData = RC4(LicensingEncryptionKey, EncryptedData)` (5.1.4).
    #[must_use]
    pub fn decrypt(&self, data: &[u8]) -> Vec<u8> {
        self.encrypt(data)
    }
}

/// Decrypts the `EncryptedPreMasterSecret` blob data with the server's private key (5.1.1.2, MS-RDPBCGR
/// 5.3.4): the ciphertext is a little-endian integer, zero padding after it is not part of it, and the
/// plaintext is 48 octets followed by zeros. One undifferentiated error for every failure.
fn decrypt_premaster(key: &RsaPrivateKey, blob: &[u8]) -> Result<[u8; 48], Error> {
    const FAIL: Error = Error::Invalid("premaster secret");
    // Trailing zero octets do not change a little-endian value, so the padding of a blob longer than the
    // modulus drops out here; an operand that is still too long is refused by the key.
    let end = blob.iter().rposition(|b| *b != 0).map_or(0, |p| p + 1);
    if end == 0 {
        return Err(FAIL);
    }
    let Ok(mut pt) = key.private_op(&blob[..end]) else {
        return Err(FAIL);
    };
    if pt.len() < 48 {
        wipe(&mut pt);
        return Err(FAIL);
    }
    let tail = pt[48..].iter().fold(0u8, |a, b| a | *b);
    let mut out = [0u8; 48];
    out.copy_from_slice(&pt[..48]);
    wipe(&mut pt);
    if tail != 0 {
        wipe(&mut out);
        return Err(FAIL);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// The licence store
// ---------------------------------------------------------------------------------------------

/// What [`LicenseStore::check`] says of a licence the client presented (3.2.5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LicenseStatus {
    /// A valid permanent licence that needs no upgrade: Case 1, `STATUS_VALID_CLIENT`.
    Current,
    /// A licence that needs upgrading and is still valid: a valid permanent licence about to expire, or a
    /// valid temporary one. If the licence cannot be upgraded the old one goes back (Case 4).
    Renewable,
    /// A licence that needs upgrading and is not valid: an invalid one, or a permanent one that expired.
    /// If it cannot be upgraded the grace period decides (Cases 2 and 3).
    Unusable,
}

/// Why the store cannot issue or upgrade a licence (3.2.5.5, Cases 2 and 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueError {
    /// The licence server cannot be contacted (Case 2).
    ServerUnreachable,
    /// The licence server is available but did not issue the licence (Case 3).
    Refused,
}

/// What the server knows of the client when it asks the store for a licence.
#[derive(Debug, Clone)]
pub struct IssueRequest<'a> {
    /// The product the server asked the client to license.
    pub product_info: &'a ProductInfo,
    /// The first scope the server offered, without its terminator, if it offered one.
    pub scope: Option<&'a [u8]>,
    /// `PlatformId` of the client's request.
    pub platform_id: u32,
    /// `ClientUserName`, kept for the session (3.2.5.2); empty after a Client License Information.
    pub client_user_name: &'a [u8],
    /// `ClientMachineName`, kept for the session; empty after a Client License Information.
    pub client_machine_name: &'a [u8],
    /// The decrypted Client Hardware Identification of the challenge response.
    pub hardware_id: ClientHardwareId,
}

/// The licences of a lab server. The crate stores none: the caller implements this, and may count, log,
/// sign or refuse as it likes. No method is given the keys of the exchange.
pub trait LicenseStore {
    /// Validates a licence the client presented: its signature, product information, expiry and
    /// hardware identification (3.2.5.3).
    fn check(
        &mut self,
        license: &[u8],
        hardware_id: &ClientHardwareId,
        product_info: &ProductInfo,
    ) -> LicenseStatus;

    /// Issues a new licence for a client that had none (Case 6). The returned structure is encrypted and
    /// sent as the Server New License.
    ///
    /// # Errors
    /// [`IssueError`] when no licence can be issued.
    fn issue(&mut self, request: &IssueRequest<'_>) -> Result<NewLicenseInfo, IssueError>;

    /// Upgrades `old` (Case 5). The returned structure is sent as the Server Upgrade License.
    ///
    /// # Errors
    /// [`IssueError`] when the licence cannot be upgraded; the server then returns `old` if it is still
    /// valid, or follows Case 2 or 3.
    fn upgrade(
        &mut self,
        old: &[u8],
        request: &IssueRequest<'_>,
    ) -> Result<NewLicenseInfo, IssueError>;

    /// A personal terminal server caches the licence the client sent and does no more (3.2.5.3).
    /// Default: nothing.
    fn cache(&mut self, license: &[u8]) {
        let _ = license;
    }

    /// Whether the server's grace period is over (Cases 2 and 3 of 3.2.5.5). Default: not over.
    fn grace_period_exceeded(&self) -> bool {
        false
    }
}

// ---------------------------------------------------------------------------------------------
// The state machine
// ---------------------------------------------------------------------------------------------

/// The server licensing states of 3.2.1.11.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerState {
    /// "Server Licensing Begin": nothing sent yet.
    Begin,
    /// "Server Process Licensing": the License Request went out; the server processes the client's
    /// messages.
    ProcessLicensing,
    /// "Server Licensing Completed".
    Completed,
    /// "Server Licensing Aborted".
    Aborted,
}

/// How licensing ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LicensingOutcome {
    /// `STATUS_VALID_CLIENT` was sent: no licence was needed, the presented one was current, a personal
    /// server cached it, or the grace period covered a licence the server could not issue.
    ValidClient,
    /// A Server New License was sent.
    NewLicense,
    /// A Server Upgrade License was sent (the upgraded licence, or the old one returned).
    UpgradeLicense,
    /// The protocol was aborted, with the `dwErrorCode` sent or received.
    Aborted(u32),
}

/// The caller's choices for a [`LicensingServer`]; the randoms come from the caller's source.
pub struct LicensingConfig {
    /// `ServerRandom`, 32 octets from a cryptographically secure generator, unique per connection (3.2.1.1).
    pub server_random: [u8; 32],
    /// `ProductInfo` of the licence the server requires; the company name and product ID carry their
    /// terminators (`cb` includes them) and are UTF-16LE.
    pub product_info: ProductInfo,
    /// The `ServerCertificate` blob data (opaque; empty sends `wBlobLen` 0, which 2.2.2.1 allows when
    /// Standard RDP Security already protects the traffic and the client takes the key from the MCS Connect
    /// Response).
    pub server_certificate: Vec<u8>,
    /// Scope names, each without its terminator (the server appends the NUL of `BB_SCOPE_BLOB`).
    pub scopes: Vec<Vec<u8>>,
    /// The platform challenge: random octets from the caller's generator (3.2.1.6), at most 65535.
    pub platform_challenge: Vec<u8>,
    /// The server's RSA private key; its public half is what the certificate carries.
    pub private_key: RsaPrivateKey,
    /// A personal terminal server issues and validates nothing: it answers with `STATUS_VALID_CLIENT`
    /// (3.2.5.2) and caches the licence of a Client License Information (3.2.5.3).
    pub personal: bool,
    /// Require the challenge in the Platform Challenge Response Data to be the one sent (2.2.2.5.1 says it
    /// "contains" it; 3.2.5.5 does not say the server compares). On by default in [`Self::new`].
    pub verify_challenge: bool,
}

impl LicensingConfig {
    /// A configuration for a terminal server (not personal) that checks the challenge echo.
    #[must_use]
    pub fn new(
        server_random: [u8; 32],
        product_info: ProductInfo,
        platform_challenge: Vec<u8>,
        private_key: RsaPrivateKey,
    ) -> Self {
        Self {
            server_random,
            product_info,
            server_certificate: Vec::new(),
            scopes: Vec::new(),
            platform_challenge,
            private_key,
            personal: false,
            verify_challenge: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Begin,
    AwaitClient,
    AwaitResponse,
    Completed,
    Aborted,
}

enum Flow {
    New,
    Upgrade { old: Vec<u8>, still_valid: bool },
}

struct Exchange {
    keys: LicensingKeys,
    platform_id: u32,
    user_name: Vec<u8>,
    machine_name: Vec<u8>,
    flow: Flow,
}

/// The licensing server. See the module documentation.
pub struct LicensingServer<S: LicenseStore> {
    config: LicensingConfig,
    store: S,
    phase: Phase,
    outcome: Option<LicensingOutcome>,
    exchange: Option<Exchange>,
    last: Option<LicensePdu>,
}

impl<S: LicenseStore> fmt::Debug for LicensingServer<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LicensingServer")
            .field("state", &self.state())
            .field("outcome", &self.outcome)
            .finish_non_exhaustive()
    }
}

impl<S: LicenseStore> LicensingServer<S> {
    /// A server in the "Server Licensing Begin" state (3.2.3).
    ///
    /// # Errors
    /// [`Error::Invalid`] for an empty or over-long platform challenge, an empty company name or product
    /// ID, or an empty scope name; [`Error::TooLong`] for a value that does not fit its field.
    pub fn new(config: LicensingConfig, store: S) -> Result<Self, Error> {
        if config.platform_challenge.is_empty() {
            return Err(Error::Invalid("platform challenge"));
        }
        if config.platform_challenge.len() > usize::from(u16::MAX) {
            return Err(Error::TooLong("platform challenge"));
        }
        if config.product_info.company_name.is_empty() || config.product_info.product_id.is_empty()
        {
            return Err(Error::Invalid("product information"));
        }
        if config.scopes.iter().any(Vec::is_empty) {
            return Err(Error::Invalid("scope name"));
        }
        Ok(Self {
            config,
            store,
            phase: Phase::Begin,
            outcome: None,
            exchange: None,
            last: None,
        })
    }

    /// The server licensing state (3.2.1.11).
    #[must_use]
    pub fn state(&self) -> ServerState {
        match self.phase {
            Phase::Begin => ServerState::Begin,
            Phase::AwaitClient | Phase::AwaitResponse => ServerState::ProcessLicensing,
            Phase::Completed => ServerState::Completed,
            Phase::Aborted => ServerState::Aborted,
        }
    }

    /// How licensing ended, once it has.
    #[must_use]
    pub fn outcome(&self) -> Option<LicensingOutcome> {
        self.outcome
    }

    /// The licence store.
    #[must_use]
    pub fn store(&self) -> &S {
        &self.store
    }

    /// The licence store, mutably.
    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    /// Gives the store back.
    #[must_use]
    pub fn into_store(self) -> S {
        self.store
    }

    /// The `ClientUserName` data kept for the session (3.2.5.2), after a Client New License Request.
    #[must_use]
    pub fn client_user_name(&self) -> Option<&[u8]> {
        self.exchange.as_ref().map(|e| e.user_name.as_slice())
    }

    /// The `ClientMachineName` data kept for the session, after a Client New License Request.
    #[must_use]
    pub fn client_machine_name(&self) -> Option<&[u8]> {
        self.exchange.as_ref().map(|e| e.machine_name.as_slice())
    }

    /// Sends the Server License Request (3.2.5.1) and enters "Server Process Licensing".
    ///
    /// # Errors
    /// [`Error::Invalid`] unless the state is `Begin`; [`Error::TooLong`] for a field that does not fit.
    pub fn start(&mut self) -> Result<LicensePdu, Error> {
        if self.phase != Phase::Begin {
            return Err(Error::Invalid("licensing already started"));
        }
        let mut scopes = Vec::with_capacity(self.config.scopes.len());
        for name in &self.config.scopes {
            let mut data = name.clone();
            data.push(0);
            scopes.push(LicenseBlob {
                blob_type: BB_SCOPE_BLOB,
                data,
            });
        }
        let msg = LicenseMessage::LicenseRequest(ServerLicenseRequest {
            server_random: self.config.server_random,
            product_info: self.config.product_info.clone(),
            key_exchange_list: LicenseBlob {
                blob_type: BB_KEY_EXCHG_ALG_BLOB,
                data: KEY_EXCHANGE_ALG_RSA.to_le_bytes().to_vec(),
            },
            server_certificate: LicenseBlob {
                blob_type: BB_CERTIFICATE_BLOB,
                data: self.config.server_certificate.clone(),
            },
            scopes,
        });
        let pdu = LicensePdu::from_message(&msg, PREAMBLE_VERSION_3_0)?;
        self.phase = Phase::AwaitClient;
        self.last = Some(pdu.clone());
        Ok(pdu)
    }

    /// Processes one licensing PDU from the client (already decrypted by the caller if it arrived
    /// encrypted) and returns the PDUs to send, in order.
    ///
    /// A PDU that does not fit the flow, a malformed or unrecognized one, and a Client Hello out of turn all
    /// answer with `ERR_INVALID_CLIENT` / `ST_TOTAL_ABORT` (3.2.5.8) and a MAC that does not match answers
    /// `ERR_INVALID_MAC` / `ST_TOTAL_ABORT` (3.2.5.9); both are returned as PDUs and the state is `Aborted`.
    ///
    /// # Errors
    /// [`Error::TooLong`] when a PDU to send does not fit its field.
    pub fn handle(&mut self, pdu: &LicensePdu) -> Result<Vec<LicensePdu>, Error> {
        let Ok(msg) = pdu.message() else {
            return self.abort(ERR_INVALID_CLIENT);
        };
        if let LicenseMessage::Error(alert) = &msg {
            return Ok(self.client_alert(alert));
        }
        match (self.phase, msg) {
            (Phase::AwaitClient, LicenseMessage::NewLicenseRequest(m)) => self.on_new_request(&m),
            (Phase::AwaitClient, LicenseMessage::LicenseInfo(m)) => self.on_license_info(&m),
            (Phase::AwaitResponse, LicenseMessage::PlatformChallengeResponse(m)) => {
                self.on_challenge_response(&m)
            }
            _ => self.abort(ERR_INVALID_CLIENT),
        }
    }

    /// An error alert from the client (3.1.5.3). `ST_TOTAL_ABORT` ends the protocol; `ST_RESET_PHASE_TO_START`
    /// returns to "Server Licensing Begin" (the caller calls [`Self::start`] again; a reading, see the
    /// notes); `ST_RESEND_LAST_MESSAGE` resends the last message sent; `ST_NO_TRANSITION` changes nothing.
    fn client_alert(&mut self, alert: &LicenseErrorMessage) -> Vec<LicensePdu> {
        if matches!(self.phase, Phase::Completed | Phase::Aborted) {
            return Vec::new();
        }
        match alert.state_transition {
            ST_TOTAL_ABORT => {
                self.phase = Phase::Aborted;
                self.outcome = Some(LicensingOutcome::Aborted(alert.error_code));
                Vec::new()
            }
            ST_RESET_PHASE_TO_START => {
                self.phase = Phase::Begin;
                self.exchange = None;
                self.last = None;
                Vec::new()
            }
            ST_RESEND_LAST_MESSAGE => self.last.iter().cloned().collect(),
            ST_NO_TRANSITION => Vec::new(),
            // An unrecognized state transition is an unrecognized field value (3.2.5.8).
            _ => self.abort(ERR_INVALID_CLIENT).unwrap_or_default(),
        }
    }

    fn alert(code: u32, transition: u32) -> Result<LicensePdu, Error> {
        LicensePdu::from_error(&LicenseErrorMessage {
            error_code: code,
            state_transition: transition,
            error_info: LicenseBlob {
                blob_type: BB_ERROR_BLOB,
                data: Vec::new(),
            },
        })
    }

    fn abort(&mut self, code: u32) -> Result<Vec<LicensePdu>, Error> {
        let pdu = Self::alert(code, ST_TOTAL_ABORT)?;
        self.phase = Phase::Aborted;
        self.outcome = Some(LicensingOutcome::Aborted(code));
        self.exchange = None;
        self.last = Some(pdu.clone());
        Ok(vec![pdu])
    }

    fn valid_client(&mut self) -> Result<Vec<LicensePdu>, Error> {
        let pdu = LicensePdu::from_error(&LicenseErrorMessage::valid_client())?;
        self.phase = Phase::Completed;
        self.outcome = Some(LicensingOutcome::ValidClient);
        self.exchange = None;
        self.last = Some(pdu.clone());
        Ok(vec![pdu])
    }

    fn derive(&self, client_random: &[u8; 32], premaster_blob: &[u8]) -> Option<LicensingKeys> {
        let mut pre = decrypt_premaster(&self.config.private_key, premaster_blob).ok()?;
        let keys = LicensingKeys::derive(&pre, client_random, &self.config.server_random);
        wipe(&mut pre);
        Some(keys)
    }

    /// The Platform Challenge, encrypted and given its MAC (3.2.5.4), and the move to waiting for the response.
    fn challenge(&mut self) -> Result<Vec<LicensePdu>, Error> {
        let Some(ex) = &self.exchange else {
            return self.abort(ERR_INVALID_CLIENT);
        };
        let plain = &self.config.platform_challenge;
        let msg = LicenseMessage::PlatformChallenge(ServerPlatformChallenge {
            connect_flags: 0,
            encrypted_challenge: LicenseBlob {
                blob_type: BB_ENCRYPTED_DATA_BLOB,
                data: ex.keys.encrypt(plain),
            },
            mac_data: ex.keys.mac(plain),
        });
        let pdu = LicensePdu::from_message(&msg, PREAMBLE_VERSION_3_0)?;
        self.phase = Phase::AwaitResponse;
        self.last = Some(pdu.clone());
        Ok(vec![pdu])
    }

    fn on_new_request(&mut self, m: &ClientNewLicenseRequest) -> Result<Vec<LicensePdu>, Error> {
        if m.preferred_key_exchange_alg != KEY_EXCHANGE_ALG_RSA {
            return self.abort(ERR_INVALID_CLIENT);
        }
        // 3.2.5.2: a personal terminal server does no processing.
        if self.config.personal {
            return self.valid_client();
        }
        let Some(keys) = self.derive(&m.client_random, &m.encrypted_premaster_secret.data) else {
            return self.abort(ERR_INVALID_CLIENT);
        };
        self.exchange = Some(Exchange {
            keys,
            platform_id: m.platform_id,
            user_name: m.client_user_name.data.clone(),
            machine_name: m.client_machine_name.data.clone(),
            flow: Flow::New,
        });
        self.challenge()
    }

    fn on_license_info(&mut self, m: &ClientLicenseInfo) -> Result<Vec<LicensePdu>, Error> {
        if m.preferred_key_exchange_alg != KEY_EXCHANGE_ALG_RSA {
            return self.abort(ERR_INVALID_CLIENT);
        }
        // 3.2.5.3: a personal terminal server caches the licence and is done.
        if self.config.personal {
            self.store.cache(&m.license_info.data);
            return self.valid_client();
        }
        let Some(keys) = self.derive(&m.client_random, &m.encrypted_premaster_secret.data) else {
            return self.abort(ERR_INVALID_CLIENT);
        };
        let hwid_plain = keys.decrypt(&m.encrypted_hwid.data);
        if !keys.verify(&hwid_plain, &m.mac_data) {
            return self.abort(ERR_INVALID_MAC);
        }
        let Ok(hwid) = ClientHardwareId::decode(&hwid_plain) else {
            return self.abort(ERR_INVALID_CLIENT);
        };
        let status = self
            .store
            .check(&m.license_info.data, &hwid, &self.config.product_info);
        if status == LicenseStatus::Current {
            return self.valid_client();
        }
        self.exchange = Some(Exchange {
            keys,
            platform_id: m.platform_id,
            user_name: Vec::new(),
            machine_name: Vec::new(),
            flow: Flow::Upgrade {
                old: m.license_info.data.clone(),
                still_valid: status == LicenseStatus::Renewable,
            },
        });
        self.challenge()
    }

    fn on_challenge_response(
        &mut self,
        m: &ClientPlatformChallengeResponse,
    ) -> Result<Vec<LicensePdu>, Error> {
        let Some(ex) = self.exchange.take() else {
            return self.abort(ERR_INVALID_CLIENT);
        };
        let response = ex.keys.decrypt(&m.encrypted_response.data);
        let hwid_plain = ex.keys.decrypt(&m.encrypted_hwid.data);
        // 2.2.2.5: the MAC is over the Platform Challenge Response Data and the decrypted hardware id
        // (taken as the two octet strings one after the other).
        let mut covered = response.clone();
        covered.extend_from_slice(&hwid_plain);
        if !ex.keys.verify(&covered, &m.mac_data) {
            self.exchange = Some(ex);
            return self.abort(ERR_INVALID_MAC);
        }
        let (Ok(data), Ok(hwid)) = (
            PlatformChallengeResponseData::decode(&response),
            ClientHardwareId::decode(&hwid_plain),
        ) else {
            self.exchange = Some(ex);
            return self.abort(ERR_INVALID_CLIENT);
        };
        if data.version != PLATFORM_CHALLENGE_VERSION
            || (self.config.verify_challenge && data.challenge != self.config.platform_challenge)
        {
            self.exchange = Some(ex);
            return self.abort(ERR_INVALID_CLIENT);
        }
        let first_scope = self.config.scopes.first().map(Vec::as_slice);
        let request = IssueRequest {
            product_info: &self.config.product_info,
            scope: first_scope,
            platform_id: ex.platform_id,
            client_user_name: &ex.user_name,
            client_machine_name: &ex.machine_name,
            hardware_id: hwid,
        };
        match &ex.flow {
            Flow::New => match self.store.issue(&request) {
                Ok(info) => self.grant(&ex.keys, &info, true),
                // Cases 2 and 3 for a client that had no licence.
                Err(e) => self.cannot_issue(e),
            },
            Flow::Upgrade { old, still_valid } => match self.store.upgrade(old, &request) {
                Ok(info) => self.grant(&ex.keys, &info, false),
                // The old licence goes back when it is still valid (Cases 1 and 4).
                Err(_) if *still_valid => {
                    let info = self.old_as_info(old);
                    self.grant(&ex.keys, &info, false)
                }
                Err(e) => self.cannot_issue(e),
            },
        }
    }

    fn old_as_info(&self, old: &[u8]) -> NewLicenseInfo {
        let mut scope = self.config.scopes.first().cloned().unwrap_or_default();
        scope.push(0);
        NewLicenseInfo {
            version: self.config.product_info.version,
            scope,
            company_name: self.config.product_info.company_name.clone(),
            product_id: self.config.product_info.product_id.clone(),
            license_info: old.to_vec(),
        }
    }

    /// Cases 2 and 3 of 3.2.5.5: inside the grace period the client is treated as licensed; outside it the
    /// protocol aborts with `ERR_NO_LICENSE_SERVER` (the server could not be contacted) or
    /// `ERR_INVALID_CLIENT` (it was, and did not issue).
    fn cannot_issue(&mut self, why: IssueError) -> Result<Vec<LicensePdu>, Error> {
        if !self.store.grace_period_exceeded() {
            return self.valid_client();
        }
        match why {
            IssueError::ServerUnreachable => self.abort(ERR_NO_LICENSE_SERVER),
            IssueError::Refused => self.abort(ERR_INVALID_CLIENT),
        }
    }

    /// A Server New License or Server Upgrade License: the `NEW_LICENSE_INFO` encrypted, with the MAC of the
    /// unencrypted structure (3.2.5.6).
    fn grant(
        &mut self,
        keys: &LicensingKeys,
        info: &NewLicenseInfo,
        new: bool,
    ) -> Result<Vec<LicensePdu>, Error> {
        let mut plain = info.encode()?;
        let g = ServerLicenseGrant {
            encrypted_license_info: LicenseBlob {
                blob_type: BB_ENCRYPTED_DATA_BLOB,
                data: keys.encrypt(&plain),
            },
            mac_data: keys.mac(&plain),
        };
        wipe(&mut plain);
        let (msg, outcome) = if new {
            (LicenseMessage::NewLicense(g), LicensingOutcome::NewLicense)
        } else {
            (
                LicenseMessage::UpgradeLicense(g),
                LicensingOutcome::UpgradeLicense,
            )
        };
        let pdu = LicensePdu::from_message(&msg, PREAMBLE_VERSION_3_0)?;
        self.phase = Phase::Completed;
        self.outcome = Some(outcome);
        self.exchange = None;
        self.last = Some(pdu.clone());
        Ok(vec![pdu])
    }
}

/// A boxed store is a store, so a lab tool can pick one at run time.
impl LicenseStore for Box<dyn LicenseStore> {
    fn check(
        &mut self,
        license: &[u8],
        hardware_id: &ClientHardwareId,
        product_info: &ProductInfo,
    ) -> LicenseStatus {
        (**self).check(license, hardware_id, product_info)
    }

    fn issue(&mut self, request: &IssueRequest<'_>) -> Result<NewLicenseInfo, IssueError> {
        (**self).issue(request)
    }

    fn upgrade(
        &mut self,
        old: &[u8],
        request: &IssueRequest<'_>,
    ) -> Result<NewLicenseInfo, IssueError> {
        (**self).upgrade(old, request)
    }

    fn cache(&mut self, license: &[u8]) {
        (**self).cache(license);
    }

    fn grace_period_exceeded(&self) -> bool {
        (**self).grace_period_exceeded()
    }
}
