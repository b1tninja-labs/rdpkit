//! The licensing server (`rdpkit::licensing_server`, MS-RDPELE 3.2 and 5.1.2 to 5.1.5). Vector provenance:
//!
//! * SPEC: the dumps of MS-RDPELE 4.1 to 4.5 (`tests/data/rdpele_4_N.hex`): 4.1 is reproduced byte for byte by
//!   the server's own License Request; 4.2, 4.3 and 4.5 are fed to it as client messages (they are encrypted
//!   under keys whose private half the specification does not publish, so they exercise decoding and
//!   sequencing, not decryption).
//! * DERIVED: the key schedule, MAC and RC4 vector was computed with Python's `hashlib` and a 12-line RC4
//!   from the 5.1.2 to 5.1.5 formulas (same reading, other code). Every flow test also drives the server with
//!   a test client that re-implements the key derivation, MAC and RC4 here, apart from the crate's, so a
//!   fault in the crate's derivation shows as a MAC that does not verify.

#![allow(
    clippy::too_many_lines,
    clippy::assert_is_empty,
    clippy::cast_possible_truncation,
    clippy::type_complexity,
    clippy::let_and_return,
    clippy::struct_field_names,
    clippy::unused_self
)]

use std::collections::VecDeque;

use rdpkit::credssp::crypto::{Rc4, md5};
use rdpkit::info::{
    BB_DATA_BLOB, BB_ENCRYPTED_DATA_BLOB, BB_RANDOM_BLOB, ClientHardwareId, ClientLicenseInfo,
    ClientNewLicenseRequest, ClientPlatformChallengeResponse, ERR_INVALID_CLIENT, ERR_INVALID_MAC,
    ERR_NO_LICENSE_SERVER, LicenseBlob, LicenseErrorMessage, LicenseMessage, LicensePdu,
    NewLicenseInfo, PREAMBLE_VERSION_3_0, PlatformChallengeResponseData, ProductInfo,
    ST_NO_TRANSITION, ST_RESEND_LAST_MESSAGE, ST_RESET_PHASE_TO_START, ST_TOTAL_ABORT,
    STATUS_VALID_CLIENT,
};
use rdpkit::licensing_server::{
    IssueError, IssueRequest, KEY_EXCHANGE_ALG_RSA, LicenseStatus, LicenseStore, LicensingConfig,
    LicensingKeys, LicensingOutcome, LicensingServer, ServerState,
};
use rdpkit::security::{RsaPrivateKey, RsaPublicKey, sha1};

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

// A 512-bit test key pair from tests/security.rs (MS-RDPBCGR 4.8's key pair).
const KEY_MODULUS: &str = "
37 a8 70 fe 9a b9 a8 54 cb 98 79 44 7a b9 eb 38 06 ea 26 a1 47 ea 19 70 5d f3 52 88 70 21 b5 9e
50 b4 e1 f5 1a d8 2d 51 4d 1a ad 79 7c 89 46 b0 cc 66 74 02 d8 28 5d 9d d7 ca fc 60 0f 38 f9 b3";
const KEY_D: &str = "
c1 07 e7 d4 d3 38 8d 36 f5 9e 8b 96 0d 55 65 08 28 25 a3 2e c7 68 d6 44 85 2d 32 f6 72 a8 9b ba
5e 82 82 f0 5c 0c eb 6b 12 6a a7 45 15 ce 41 e0 03 e5 e6 6d df fd 58 61 0b 07 a4 7b b3 f3 71 94";

fn server_key() -> RsaPrivateKey {
    RsaPrivateKey::new(&hex(KEY_MODULUS), &hex(KEY_D)).unwrap()
}

fn server_public() -> RsaPublicKey {
    RsaPublicKey::new(&hex(KEY_MODULUS), 0x0001_0001).unwrap()
}

fn pattern(mul: usize, add: usize, n: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * mul + add) & 0xFF) as u8).collect()
}

fn arr32(v: Vec<u8>) -> [u8; 32] {
    v.try_into().unwrap()
}

const SERVER_RANDOM_SEED: (usize, usize) = (11, 7);

fn product() -> ProductInfo {
    ProductInfo {
        version: 0x0006_0000,
        // "Microsoft Corporation" and "A02" as null-terminated UTF-16LE.
        company_name: "Microsoft Corporation\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect(),
        product_id: "A02\0".encode_utf16().flat_map(u16::to_le_bytes).collect(),
    }
}

fn config() -> LicensingConfig {
    let mut c = LicensingConfig::new(
        arr32(pattern(SERVER_RANDOM_SEED.0, SERVER_RANDOM_SEED.1, 32)),
        product(),
        pattern(13, 5, 10),
        server_key(),
    );
    c.server_certificate = pattern(3, 1, 120);
    c.scopes = vec![b"microsoft.com".to_vec(), b"lab".to_vec()];
    c
}

// ---------------------------------------------------------------------------------------------
// The store
// ---------------------------------------------------------------------------------------------

struct Seen {
    platform_id: u32,
    user: Vec<u8>,
    machine: Vec<u8>,
    hwid: ClientHardwareId,
    scope: Option<Vec<u8>>,
}

struct TestStore {
    status: LicenseStatus,
    issue: Result<NewLicenseInfo, IssueError>,
    upgrade: Result<NewLicenseInfo, IssueError>,
    grace_exceeded: bool,
    checked: Vec<(Vec<u8>, ClientHardwareId, u32)>,
    issued: Vec<Seen>,
    upgraded: Vec<(Vec<u8>, Seen)>,
    cached: Vec<Vec<u8>>,
}

fn new_license_info(tag: u8) -> NewLicenseInfo {
    NewLicenseInfo {
        version: 0x0006_0000,
        scope: b"microsoft.com\0".to_vec(),
        company_name: product().company_name,
        product_id: product().product_id,
        license_info: vec![tag; 700],
    }
}

impl TestStore {
    fn new() -> Self {
        Self {
            status: LicenseStatus::Current,
            issue: Ok(new_license_info(0xA1)),
            upgrade: Ok(new_license_info(0xB2)),
            grace_exceeded: false,
            checked: Vec::new(),
            issued: Vec::new(),
            upgraded: Vec::new(),
            cached: Vec::new(),
        }
    }
}

fn seen(r: &IssueRequest<'_>) -> Seen {
    Seen {
        platform_id: r.platform_id,
        user: r.client_user_name.to_vec(),
        machine: r.client_machine_name.to_vec(),
        hwid: r.hardware_id,
        scope: r.scope.map(<[u8]>::to_vec),
    }
}

impl LicenseStore for TestStore {
    fn check(
        &mut self,
        license: &[u8],
        hardware_id: &ClientHardwareId,
        product_info: &ProductInfo,
    ) -> LicenseStatus {
        assert_eq!(product_info, &product());
        self.checked
            .push((license.to_vec(), *hardware_id, product_info.version));
        self.status
    }
    fn issue(&mut self, request: &IssueRequest<'_>) -> Result<NewLicenseInfo, IssueError> {
        assert_eq!(request.product_info, &product());
        self.issued.push(seen(request));
        self.issue.clone()
    }
    fn upgrade(
        &mut self,
        old: &[u8],
        request: &IssueRequest<'_>,
    ) -> Result<NewLicenseInfo, IssueError> {
        self.upgraded.push((old.to_vec(), seen(request)));
        self.upgrade.clone()
    }
    fn cache(&mut self, license: &[u8]) {
        self.cached.push(license.to_vec());
    }
    fn grace_period_exceeded(&self) -> bool {
        self.grace_exceeded
    }
}

// ---------------------------------------------------------------------------------------------
// A test client with its own copy of 5.1.2 to 5.1.5
// ---------------------------------------------------------------------------------------------

fn salted(s: &[u8], label: &[u8], first: &[u8], second: &[u8]) -> Vec<u8> {
    let mut inner = label.to_vec();
    inner.extend_from_slice(s);
    inner.extend_from_slice(first);
    inner.extend_from_slice(second);
    let mut outer = s.to_vec();
    outer.extend_from_slice(&sha1(&inner));
    md5(&outer).to_vec()
}

struct ClientKeys {
    mac_salt: Vec<u8>,
    enc: Vec<u8>,
}

fn client_keys(premaster: &[u8], client_random: &[u8], server_random: &[u8]) -> ClientKeys {
    let mut master = Vec::new();
    for l in [&b"A"[..], b"BB", b"CCC"] {
        master.extend(salted(premaster, l, client_random, server_random));
    }
    let mut blob = Vec::new();
    for l in [&b"A"[..], b"BB", b"CCC"] {
        blob.extend(salted(&master, l, server_random, client_random));
    }
    let mut fin = blob[16..32].to_vec();
    fin.extend_from_slice(client_random);
    fin.extend_from_slice(server_random);
    ClientKeys {
        mac_salt: blob[..16].to_vec(),
        enc: md5(&fin).to_vec(),
    }
}

impl ClientKeys {
    fn mac(&self, data: &[u8]) -> [u8; 16] {
        let mut inner = self.mac_salt.clone();
        inner.extend_from_slice(&[0x36; 40]);
        inner.extend_from_slice(&(data.len() as u32).to_le_bytes());
        inner.extend_from_slice(data);
        let mut outer = self.mac_salt.clone();
        outer.extend_from_slice(&[0x5C; 48]);
        outer.extend_from_slice(&sha1(&inner));
        md5(&outer)
    }
    fn rc4(&self, data: &[u8]) -> Vec<u8> {
        Rc4::new(&self.enc).apply(data)
    }
}

struct Client {
    premaster: Vec<u8>,
    client_random: [u8; 32],
    server_random: [u8; 32],
    keys: ClientKeys,
    platform_id: u32,
    hwid: ClientHardwareId,
}

impl Client {
    fn new(request: &rdpkit::info::ServerLicenseRequest) -> Self {
        let premaster = pattern(5, 1, 48);
        let client_random = arr32(pattern(17, 9, 32));
        let keys = client_keys(&premaster, &client_random, &request.server_random);
        Self {
            premaster,
            client_random,
            server_random: request.server_random,
            keys,
            platform_id: 0x0401_0000,
            hwid: ClientHardwareId {
                platform_id: 0x0401_0000,
                data: [0x1111_1111, 0x2222_2222, 0x3333_3333, 0x4444_4444],
            },
        }
    }

    /// The premaster secret encrypted with the server's public key: n octets, plus 8 of zero padding the
    /// way 5.3.4.1 builds it when `padded`.
    fn encrypted_premaster(&self, padded: bool) -> LicenseBlob {
        let mut c = server_public().public_op(&self.premaster).unwrap();
        if padded {
            c.extend_from_slice(&[0; 8]);
        }
        LicenseBlob {
            blob_type: BB_RANDOM_BLOB,
            data: c,
        }
    }

    fn new_license_request(&self, padded: bool) -> LicensePdu {
        let msg = LicenseMessage::NewLicenseRequest(ClientNewLicenseRequest {
            preferred_key_exchange_alg: KEY_EXCHANGE_ALG_RSA,
            platform_id: self.platform_id,
            client_random: self.client_random,
            encrypted_premaster_secret: self.encrypted_premaster(padded),
            client_user_name: LicenseBlob {
                blob_type: 0x000F,
                data: b"Administrator\0".to_vec(),
            },
            client_machine_name: LicenseBlob {
                blob_type: 0x0010,
                data: b"RODENT\0".to_vec(),
            },
        });
        LicensePdu::from_message(&msg, PREAMBLE_VERSION_3_0).unwrap()
    }

    fn license_info(&self, license: &[u8]) -> ClientLicenseInfo {
        let hwid = self.hwid.encode();
        ClientLicenseInfo {
            preferred_key_exchange_alg: KEY_EXCHANGE_ALG_RSA,
            platform_id: self.platform_id,
            client_random: self.client_random,
            encrypted_premaster_secret: self.encrypted_premaster(true),
            license_info: LicenseBlob {
                blob_type: BB_DATA_BLOB,
                data: license.to_vec(),
            },
            encrypted_hwid: LicenseBlob {
                blob_type: BB_DATA_BLOB,
                data: self.keys.rc4(&hwid),
            },
            mac_data: self.keys.mac(&hwid),
        }
    }

    fn license_info_pdu(&self, license: &[u8]) -> LicensePdu {
        LicensePdu::from_message(
            &LicenseMessage::LicenseInfo(self.license_info(license)),
            PREAMBLE_VERSION_3_0,
        )
        .unwrap()
    }

    /// Reads the server's Platform Challenge: checks the MAC and returns the plaintext challenge.
    fn read_challenge(&self, pdu: &LicensePdu) -> Vec<u8> {
        let LicenseMessage::PlatformChallenge(c) = pdu.message().unwrap() else {
            panic!("not a platform challenge: {pdu:?}");
        };
        let plain = self.keys.rc4(&c.encrypted_challenge.data);
        assert_eq!(c.mac_data, self.keys.mac(&plain), "challenge MAC");
        plain
    }

    fn challenge_response(&self, challenge: &[u8]) -> ClientPlatformChallengeResponse {
        let data = PlatformChallengeResponseData {
            version: 0x0100,
            client_type: 0xFF00,
            license_detail_level: 3,
            challenge: challenge.to_vec(),
        }
        .encode()
        .unwrap();
        let hwid = self.hwid.encode();
        let mut covered = data.clone();
        covered.extend_from_slice(&hwid);
        ClientPlatformChallengeResponse {
            encrypted_response: LicenseBlob {
                blob_type: BB_ENCRYPTED_DATA_BLOB,
                data: self.keys.rc4(&data),
            },
            encrypted_hwid: LicenseBlob {
                blob_type: BB_ENCRYPTED_DATA_BLOB,
                data: self.keys.rc4(&hwid),
            },
            mac_data: self.keys.mac(&covered),
        }
    }

    fn response_pdu(&self, r: ClientPlatformChallengeResponse) -> LicensePdu {
        LicensePdu::from_message(
            &LicenseMessage::PlatformChallengeResponse(r),
            PREAMBLE_VERSION_3_0,
        )
        .unwrap()
    }

    /// Reads a Server New License or Upgrade License: checks the MAC and returns the information.
    fn read_grant(&self, pdu: &LicensePdu, upgrade: bool) -> NewLicenseInfo {
        let g = match (pdu.message().unwrap(), upgrade) {
            (LicenseMessage::NewLicense(g), false) | (LicenseMessage::UpgradeLicense(g), true) => g,
            (other, _) => panic!("unexpected message {other:?}"),
        };
        let plain = self.keys.rc4(&g.encrypted_license_info.data);
        assert_eq!(g.mac_data, self.keys.mac(&plain), "license MAC");
        NewLicenseInfo::decode(&plain).unwrap()
    }
}

fn server_with(store: TestStore) -> LicensingServer<TestStore> {
    LicensingServer::new(config(), store).unwrap()
}

/// Starts the server and returns the client that answers its request, as the wire would carry it.
fn started(server: &mut LicensingServer<TestStore>) -> Client {
    let pdu = server.start().unwrap();
    let wire = pdu.encode().unwrap();
    let (pdu, rest) = LicensePdu::decode(&wire).unwrap();
    assert!(rest.is_empty());
    let LicenseMessage::LicenseRequest(req) = pdu.message().unwrap() else {
        panic!("not a license request");
    };
    Client::new(&req)
}

fn alert(pdu: &LicensePdu) -> LicenseErrorMessage {
    pdu.error_message().unwrap()
}

fn assert_alert(out: &[LicensePdu], code: u32, transition: u32) {
    assert_eq!(out.len(), 1, "{out:?}");
    let a = alert(&out[0]);
    assert_eq!((a.error_code, a.state_transition), (code, transition));
    assert!(a.error_info.data.is_empty());
}

// ---------------------------------------------------------------------------------------------
// Key schedule, MAC and RC4 (5.1.2 to 5.1.5)
// ---------------------------------------------------------------------------------------------

#[test]
fn key_schedule_mac_and_rc4_match_an_independent_computation() {
    let premaster: [u8; 48] = pattern(1, 1, 48).try_into().unwrap();
    let cr = arr32(pattern(5, 3, 32));
    let sr = arr32(pattern(11, 7, 32));
    let keys = LicensingKeys::derive(&premaster, &cr, &sr);
    let data = b"The quick brown fox, 33 bytes!!!!";
    // DERIVED with Python hashlib from the formulas of 5.1.2 and 5.1.5; the RC4 is RFC 6229's algorithm.
    assert_eq!(
        keys.mac(data).to_vec(),
        hex("a923a11e4f30816882bcbbe7db08029e")
    );
    assert_eq!(
        keys.encrypt(data),
        hex("001739cc7a8ae2e267adc1ab50782ff103805969d435bbef0bb059b5a0cc7cb88e")
    );
    assert_eq!(keys.decrypt(&keys.encrypt(data)), data.to_vec());
    assert!(keys.verify(data, &keys.mac(data)));
    let mut bad = keys.mac(data);
    bad[15] ^= 1;
    assert!(!keys.verify(data, &bad));
    assert!(!keys.verify(b"other", &keys.mac(data)));
    // The test client's own derivation agrees.
    let ck = client_keys(&premaster, &cr, &sr);
    assert_eq!(ck.mac(data), keys.mac(data));
    assert_eq!(ck.rc4(data), keys.encrypt(data));
    // The order of the two randoms matters (5.1.2 swaps them between the two hashing steps).
    let swapped = LicensingKeys::derive(&premaster, &sr, &cr);
    assert_ne!(swapped.mac(data), keys.mac(data));
    // The MAC covers the length: a message and the same message with a zero appended differ.
    let mut longer = data.to_vec();
    longer.push(0);
    assert_ne!(keys.mac(&longer), keys.mac(data));
}

#[test]
fn key_material_never_appears_in_debug_output_or_errors() {
    let keys = LicensingKeys::derive(&[1; 48], &[2; 32], &[3; 32]);
    assert_eq!(format!("{keys:?}"), "LicensingKeys(<redacted>)");
    assert_eq!(format!("{keys:#?}"), "LicensingKeys(<redacted>)");
    let mut server = server_with(TestStore::new());
    let client = started(&mut server);
    let out = server.handle(&client.new_license_request(true)).unwrap();
    let shown = format!("{server:?}{server:#?}");
    assert!(shown.contains("ProcessLicensing"));
    // No octet of the server random, the challenge or the key shows (as decimal lists or hex).
    for secret in [&client.server_random[..], &pattern(13, 5, 10)[..]] {
        let listed = format!("{secret:?}");
        assert!(!shown.contains(&listed));
    }
    assert!(!shown.contains("0x"));
    drop(out);
    // A premaster secret that does not decrypt aborts without an error value that carries anything.
    let mut s2 = server_with(TestStore::new());
    let c2 = started(&mut s2);
    let mut bad = c2.new_license_request(true);
    bad.body[44] ^= 0xFF;
    let out = s2.handle(&bad).unwrap();
    assert_alert(&out, ERR_INVALID_CLIENT, ST_TOTAL_ABORT);
}

// ---------------------------------------------------------------------------------------------
// The License Request (3.2.5.1) against the dump of 4.1
// ---------------------------------------------------------------------------------------------

#[test]
fn the_license_request_reproduces_the_4_1_dump_byte_for_byte() {
    let wire = hex(include_str!("data/rdpele_4_1.hex"));
    let (pdu, _) = LicensePdu::decode(&wire).unwrap();
    let LicenseMessage::LicenseRequest(req) = pdu.message().unwrap() else {
        panic!("4.1 is a license request");
    };
    let mut c = LicensingConfig::new(
        req.server_random,
        req.product_info.clone(),
        vec![1, 2, 3],
        server_key(),
    );
    c.server_certificate = req.server_certificate.data.clone();
    c.scopes = req
        .scopes
        .iter()
        .map(|s| s.data[..s.data.len() - 1].to_vec())
        .collect();
    let mut server = LicensingServer::new(c, TestStore::new()).unwrap();
    assert_eq!(server.state(), ServerState::Begin);
    let out = server.start().unwrap();
    assert_eq!(out.encode().unwrap(), wire);
    assert_eq!(server.state(), ServerState::ProcessLicensing);
    assert!(server.start().is_err(), "once");
}

#[test]
fn an_empty_certificate_sends_a_zero_length_blob_and_the_config_is_validated() {
    let mut c = config();
    c.server_certificate = Vec::new();
    c.scopes = Vec::new();
    let mut s = LicensingServer::new(c, TestStore::new()).unwrap();
    let LicenseMessage::LicenseRequest(req) = s.start().unwrap().message().unwrap() else {
        panic!()
    };
    assert!(req.server_certificate.data.is_empty());
    assert!(req.scopes.is_empty());
    let mut bad = config();
    bad.platform_challenge = Vec::new();
    assert!(LicensingServer::new(bad, TestStore::new()).is_err());
    let mut bad = config();
    bad.platform_challenge = vec![0; 70_000];
    assert!(LicensingServer::new(bad, TestStore::new()).is_err());
    let mut bad = config();
    bad.product_info.product_id = Vec::new();
    assert!(LicensingServer::new(bad, TestStore::new()).is_err());
    let mut bad = config();
    bad.scopes = vec![Vec::new()];
    assert!(LicensingServer::new(bad, TestStore::new()).is_err());
}

// ---------------------------------------------------------------------------------------------
// New licence flow (3.2.5.2, 3.2.5.4, 3.2.5.5 Case 6, 3.2.5.7)
// ---------------------------------------------------------------------------------------------

#[test]
fn the_new_license_flow_issues_a_license_the_client_can_decrypt() {
    for padded in [true, false] {
        let mut server = server_with(TestStore::new());
        let client = started(&mut server);
        let out = server.handle(&client.new_license_request(padded)).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(server.client_user_name(), Some(&b"Administrator\0"[..]));
        assert_eq!(server.client_machine_name(), Some(&b"RODENT\0"[..]));
        // 3.2.5.4: the challenge is encrypted with the licensing key and carries its MAC.
        let wire = out[0].encode().unwrap();
        let (on_wire, _) = LicensePdu::decode(&wire).unwrap();
        assert_eq!(client.read_challenge(&on_wire), pattern(13, 5, 10));
        assert_eq!(server.state(), ServerState::ProcessLicensing);
        // The answer: a Server New License, MACed over the unencrypted NEW_LICENSE_INFO.
        let resp = client.response_pdu(client.challenge_response(&pattern(13, 5, 10)));
        let out = server.handle(&resp).unwrap();
        assert_eq!(out.len(), 1);
        let info = client.read_grant(&out[0], false);
        assert_eq!(info, new_license_info(0xA1));
        assert_eq!(server.state(), ServerState::Completed);
        assert_eq!(server.outcome(), Some(LicensingOutcome::NewLicense));
        // The store saw what 3.2.5.2 says is kept for the session: the names, and the hardware id.
        let store = server.store();
        assert_eq!(store.issued.len(), 1);
        let s = &store.issued[0];
        assert_eq!(s.platform_id, 0x0401_0000);
        assert_eq!(s.user, b"Administrator\0");
        assert_eq!(s.machine, b"RODENT\0");
        assert_eq!(s.hwid, client.hwid);
        assert_eq!(s.scope.as_deref(), Some(&b"microsoft.com"[..]));
        assert!(store.checked.is_empty());
        // Nothing more is accepted once licensing is complete (3.2.5.8).
        let mut server = server;
        let out = server.handle(&resp).unwrap();
        assert_alert(&out, ERR_INVALID_CLIENT, ST_TOTAL_ABORT);
        assert_eq!(server.state(), ServerState::Aborted);
    }
}

// ---------------------------------------------------------------------------------------------
// Upgrade flow (3.2.5.3, 3.2.5.5 Cases 1 to 5, 3.2.5.6)
// ---------------------------------------------------------------------------------------------

#[test]
fn a_current_license_ends_with_status_valid_client() {
    let mut store = TestStore::new();
    store.status = LicenseStatus::Current;
    let mut server = server_with(store);
    let client = started(&mut server);
    let out = server
        .handle(&client.license_info_pdu(b"my current licence"))
        .unwrap();
    assert_alert(&out, STATUS_VALID_CLIENT, ST_NO_TRANSITION);
    assert_eq!(server.state(), ServerState::Completed);
    assert_eq!(server.outcome(), Some(LicensingOutcome::ValidClient));
    let (license, hwid, version) = &server.store().checked[0];
    assert_eq!(license, b"my current licence");
    assert_eq!(
        *hwid, client.hwid,
        "the hardware id was decrypted for the check"
    );
    assert_eq!(*version, 0x0006_0000);
    assert!(server.store().issued.is_empty() && server.store().upgraded.is_empty());
}

#[test]
fn a_license_needing_an_upgrade_gets_a_challenge_then_the_upgraded_license() {
    for status in [LicenseStatus::Renewable, LicenseStatus::Unusable] {
        let mut store = TestStore::new();
        store.status = status;
        let mut server = server_with(store);
        let client = started(&mut server);
        let out = server
            .handle(&client.license_info_pdu(b"old licence"))
            .unwrap();
        let challenge = client.read_challenge(&out[0]);
        let out = server
            .handle(&client.response_pdu(client.challenge_response(&challenge)))
            .unwrap();
        // Case 5: the upgraded licence.
        assert_eq!(client.read_grant(&out[0], true), new_license_info(0xB2));
        assert_eq!(server.outcome(), Some(LicensingOutcome::UpgradeLicense));
        let (old, seen) = &server.store().upgraded[0];
        assert_eq!(old, b"old licence");
        assert_eq!(seen.hwid, client.hwid);
        assert!(
            seen.user.is_empty(),
            "a Client License Information carries no names"
        );
    }
}

#[test]
fn a_still_valid_license_that_cannot_be_upgraded_is_returned() {
    // Cases 1 and 4 of 3.2.5.5: the old licence goes back in a Server Upgrade License.
    for why in [IssueError::ServerUnreachable, IssueError::Refused] {
        let mut store = TestStore::new();
        store.status = LicenseStatus::Renewable;
        store.upgrade = Err(why);
        store.grace_exceeded = true; // irrelevant while the old licence is valid
        let mut server = server_with(store);
        let client = started(&mut server);
        let out = server
            .handle(&client.license_info_pdu(b"old licence"))
            .unwrap();
        let challenge = client.read_challenge(&out[0]);
        let out = server
            .handle(&client.response_pdu(client.challenge_response(&challenge)))
            .unwrap();
        let info = client.read_grant(&out[0], true);
        assert_eq!(info.license_info, b"old licence");
        assert_eq!(info.version, 0x0006_0000);
        assert_eq!(info.scope, b"microsoft.com\0");
        assert_eq!(info.company_name, product().company_name);
        assert_eq!(server.outcome(), Some(LicensingOutcome::UpgradeLicense));
    }
}

#[test]
fn cases_2_and_3_follow_the_grace_period() {
    // (flow, why, grace exceeded) -> expected end
    enum End {
        Valid,
        Alert(u32),
    }
    let cases = [
        // Case 2: the licence server cannot be contacted.
        (false, IssueError::ServerUnreachable, false, End::Valid),
        (
            false,
            IssueError::ServerUnreachable,
            true,
            End::Alert(ERR_NO_LICENSE_SERVER),
        ),
        (true, IssueError::ServerUnreachable, false, End::Valid),
        (
            true,
            IssueError::ServerUnreachable,
            true,
            End::Alert(ERR_NO_LICENSE_SERVER),
        ),
        // Case 3: it was contacted and did not issue.
        (false, IssueError::Refused, false, End::Valid),
        (
            false,
            IssueError::Refused,
            true,
            End::Alert(ERR_INVALID_CLIENT),
        ),
        (true, IssueError::Refused, false, End::Valid),
        (
            true,
            IssueError::Refused,
            true,
            End::Alert(ERR_INVALID_CLIENT),
        ),
    ];
    for (upgrade_flow, why, grace, end) in cases {
        let mut store = TestStore::new();
        store.status = LicenseStatus::Unusable;
        store.issue = Err(why);
        store.upgrade = Err(why);
        store.grace_exceeded = grace;
        let mut server = server_with(store);
        let client = started(&mut server);
        let first = if upgrade_flow {
            client.license_info_pdu(b"expired")
        } else {
            client.new_license_request(true)
        };
        let out = server.handle(&first).unwrap();
        let challenge = client.read_challenge(&out[0]);
        let out = server
            .handle(&client.response_pdu(client.challenge_response(&challenge)))
            .unwrap();
        match end {
            End::Valid => {
                assert_alert(&out, STATUS_VALID_CLIENT, ST_NO_TRANSITION);
                assert_eq!(server.outcome(), Some(LicensingOutcome::ValidClient));
            }
            End::Alert(code) => {
                assert_alert(&out, code, ST_TOTAL_ABORT);
                assert_eq!(server.outcome(), Some(LicensingOutcome::Aborted(code)));
                assert_eq!(server.state(), ServerState::Aborted);
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// MACs (3.1.5.1, 3.2.5.9)
// ---------------------------------------------------------------------------------------------

#[test]
fn a_bad_mac_aborts_with_err_invalid_mac() {
    // Client License Information: the MAC, and the encrypted hardware id the MAC covers.
    let tampers: [(&str, fn(&mut ClientLicenseInfo)); 2] = [
        ("mac", |m| m.mac_data[0] ^= 1),
        ("hwid", |m| m.encrypted_hwid.data[3] ^= 0x40),
    ];
    for (what, tamper) in tampers {
        let mut server = server_with(TestStore::new());
        let client = started(&mut server);
        let mut info = client.license_info(b"lic");
        tamper(&mut info);
        let out = server
            .handle(
                &LicensePdu::from_message(&LicenseMessage::LicenseInfo(info), PREAMBLE_VERSION_3_0)
                    .unwrap(),
            )
            .unwrap();
        assert_alert(&out, ERR_INVALID_MAC, ST_TOTAL_ABORT);
        assert_eq!(server.state(), ServerState::Aborted, "{what}");
        assert!(
            server.store().checked.is_empty(),
            "the licence is not looked at"
        );
    }
    // Client Platform Challenge Response: the MAC covers the response data and the hardware id.
    let tampers: [(&str, fn(&mut ClientPlatformChallengeResponse)); 3] = [
        ("mac", |m| m.mac_data[7] ^= 0x80),
        ("response", |m| m.encrypted_response.data[2] ^= 1),
        ("hwid", |m| m.encrypted_hwid.data[0] ^= 1),
    ];
    for (what, tamper) in tampers {
        let mut server = server_with(TestStore::new());
        let client = started(&mut server);
        let out = server.handle(&client.new_license_request(true)).unwrap();
        let challenge = client.read_challenge(&out[0]);
        let mut r = client.challenge_response(&challenge);
        tamper(&mut r);
        let out = server.handle(&client.response_pdu(r)).unwrap();
        assert_alert(&out, ERR_INVALID_MAC, ST_TOTAL_ABORT);
        assert_eq!(server.state(), ServerState::Aborted, "{what}");
        assert!(
            server.store().issued.is_empty(),
            "{what}: nothing is issued"
        );
    }
    // A MAC made with the wrong key (a client that derived different keys) fails too.
    let mut server = server_with(TestStore::new());
    let client = started(&mut server);
    let out = server.handle(&client.new_license_request(true)).unwrap();
    let challenge = client.read_challenge(&out[0]);
    let mut other = Client::new(&rdpkit::info::ServerLicenseRequest {
        server_random: [9; 32],
        product_info: product(),
        key_exchange_list: LicenseBlob {
            blob_type: 0x0D,
            data: vec![1, 0, 0, 0],
        },
        server_certificate: LicenseBlob {
            blob_type: 3,
            data: vec![],
        },
        scopes: vec![],
    });
    other.hwid = client.hwid;
    let out = server
        .handle(&client.response_pdu(other.challenge_response(&challenge)))
        .unwrap();
    assert_alert(&out, ERR_INVALID_MAC, ST_TOTAL_ABORT);
}

// ---------------------------------------------------------------------------------------------
// Out-of-sequence, malformed and unrecognized messages (3.2.5.8)
// ---------------------------------------------------------------------------------------------

#[test]
fn messages_that_do_not_fit_the_flow_abort_with_err_invalid_client() {
    let abort = |server: &mut LicensingServer<TestStore>, pdu: &LicensePdu| {
        let out = server.handle(pdu).unwrap();
        assert_alert(&out, ERR_INVALID_CLIENT, ST_TOTAL_ABORT);
        assert_eq!(server.state(), ServerState::Aborted);
        assert_eq!(
            server.outcome(),
            Some(LicensingOutcome::Aborted(ERR_INVALID_CLIENT))
        );
    };
    // Before the License Request went out.
    let mut server = server_with(TestStore::new());
    let helper = {
        let mut other = server_with(TestStore::new());
        started(&mut other)
    };
    abort(&mut server, &helper.new_license_request(true));
    // A challenge response without a request, a second request after the challenge, and a challenge
    // response after the New License Request was refused.
    let mut server = server_with(TestStore::new());
    let client = started(&mut server);
    abort(
        &mut server,
        &client.response_pdu(client.challenge_response(&pattern(13, 5, 10))),
    );
    let mut server = server_with(TestStore::new());
    let client = started(&mut server);
    server.handle(&client.new_license_request(true)).unwrap();
    abort(&mut server, &client.new_license_request(true));
    let mut server = server_with(TestStore::new());
    let client = started(&mut server);
    server.handle(&client.new_license_request(true)).unwrap();
    abort(&mut server, &client.license_info_pdu(b"x"));
    // A server-to-client message, an unknown message type, and a body that does not decode.
    let mut server = server_with(TestStore::new());
    let client = started(&mut server);
    let request = LicensePdu {
        msg_type: 0x01,
        flags: PREAMBLE_VERSION_3_0,
        body: vec![0; 40],
    };
    abort(&mut server, &request);
    let mut server = server_with(TestStore::new());
    let client2 = started(&mut server);
    let unknown = LicensePdu {
        msg_type: 0x77,
        flags: PREAMBLE_VERSION_3_0,
        body: vec![],
    };
    abort(&mut server, &unknown);
    let mut server = server_with(TestStore::new());
    let client3 = started(&mut server);
    let mut truncated = client3.new_license_request(true);
    truncated.body.truncate(30);
    abort(&mut server, &truncated);
    let mut server = server_with(TestStore::new());
    let c4 = started(&mut server);
    let mut trailing = c4.new_license_request(true);
    trailing.body.push(0);
    abort(&mut server, &trailing);
    let _ = (client, client2);
}

#[test]
fn a_bad_key_exchange_premaster_or_challenge_echo_aborts_with_err_invalid_client() {
    // Key exchange algorithm other than RSA.
    for variant in 0..2 {
        let mut server = server_with(TestStore::new());
        let client = started(&mut server);
        let pdu = if variant == 0 {
            let LicenseMessage::NewLicenseRequest(mut m) =
                client.new_license_request(true).message().unwrap()
            else {
                panic!()
            };
            m.preferred_key_exchange_alg = 2;
            LicensePdu::from_message(&LicenseMessage::NewLicenseRequest(m), 3).unwrap()
        } else {
            let mut m = client.license_info(b"x");
            m.preferred_key_exchange_alg = 0;
            LicensePdu::from_message(&LicenseMessage::LicenseInfo(m), 3).unwrap()
        };
        assert_alert(
            &server.handle(&pdu).unwrap(),
            ERR_INVALID_CLIENT,
            ST_TOTAL_ABORT,
        );
    }
    // A premaster secret that is empty, all zero, longer than the modulus, or whose plaintext is not 48 octets
    // followed by zeros.
    let wrong_plaintext = {
        let mut p = pattern(5, 1, 49);
        p[48] = 7; // a 49th non-zero octet
        server_public().public_op(&p).unwrap()
    };
    for blob in [vec![], vec![0; 72], vec![0xFF; 80], wrong_plaintext] {
        let mut server = server_with(TestStore::new());
        let client = started(&mut server);
        let LicenseMessage::NewLicenseRequest(mut m) =
            client.new_license_request(true).message().unwrap()
        else {
            panic!()
        };
        m.encrypted_premaster_secret.data = blob;
        let pdu = LicensePdu::from_message(&LicenseMessage::NewLicenseRequest(m), 3).unwrap();
        assert_alert(
            &server.handle(&pdu).unwrap(),
            ERR_INVALID_CLIENT,
            ST_TOTAL_ABORT,
        );
    }
    // A challenge response that echoes another challenge, or has the wrong wVersion.
    for variant in 0..2 {
        let mut server = server_with(TestStore::new());
        let client = started(&mut server);
        let out = server.handle(&client.new_license_request(true)).unwrap();
        let challenge = client.read_challenge(&out[0]);
        let r = if variant == 0 {
            let mut c = challenge.clone();
            c[0] ^= 1;
            client.challenge_response(&c)
        } else {
            let data = PlatformChallengeResponseData {
                version: 0x0200,
                client_type: 0xFF00,
                license_detail_level: 3,
                challenge,
            }
            .encode()
            .unwrap();
            let hwid = client.hwid.encode();
            let mut covered = data.clone();
            covered.extend_from_slice(&hwid);
            ClientPlatformChallengeResponse {
                encrypted_response: LicenseBlob {
                    blob_type: BB_ENCRYPTED_DATA_BLOB,
                    data: client.keys.rc4(&data),
                },
                encrypted_hwid: LicenseBlob {
                    blob_type: BB_ENCRYPTED_DATA_BLOB,
                    data: client.keys.rc4(&hwid),
                },
                mac_data: client.keys.mac(&covered),
            }
        };
        let out = server.handle(&client.response_pdu(r)).unwrap();
        assert_alert(&out, ERR_INVALID_CLIENT, ST_TOTAL_ABORT);
        assert!(server.store().issued.is_empty());
    }
    // Unless the caller turned the echo check off.
    let mut c = config();
    c.verify_challenge = false;
    let mut server = LicensingServer::new(c, TestStore::new()).unwrap();
    let client = {
        let LicenseMessage::LicenseRequest(req) = server.start().unwrap().message().unwrap() else {
            panic!()
        };
        Client::new(&req)
    };
    server.handle(&client.new_license_request(true)).unwrap();
    let out = server
        .handle(&client.response_pdu(client.challenge_response(b"whatever")))
        .unwrap();
    client.read_grant(&out[0], false);
}

#[test]
fn the_4_2_4_3_and_4_5_dumps_are_decoded_and_sequenced() {
    // 4.2 and 4.3 carry a 2048-bit premaster secret; the server's key is 512 bits, so decryption fails and
    // the answer is the ERR_INVALID_CLIENT alert, but only after the message decoded as what it is.
    for text in [
        include_str!("data/rdpele_4_2.hex"),
        include_str!("data/rdpele_4_3.hex"),
    ] {
        let mut server = server_with(TestStore::new());
        let _ = started(&mut server);
        let (pdu, _) = LicensePdu::decode(&hex(text)).unwrap();
        assert_alert(
            &server.handle(&pdu).unwrap(),
            ERR_INVALID_CLIENT,
            ST_TOTAL_ABORT,
        );
        assert!(server.store().checked.is_empty());
    }
    // 4.5 (a challenge response) is out of sequence at that point.
    let mut server = server_with(TestStore::new());
    let _ = started(&mut server);
    let (pdu, _) = LicensePdu::decode(&hex(include_str!("data/rdpele_4_5.hex"))).unwrap();
    assert_alert(
        &server.handle(&pdu).unwrap(),
        ERR_INVALID_CLIENT,
        ST_TOTAL_ABORT,
    );
}

// ---------------------------------------------------------------------------------------------
// Personal terminal server (3.2.5.2, 3.2.5.3)
// ---------------------------------------------------------------------------------------------

#[test]
fn a_personal_server_does_no_processing() {
    let personal = || {
        let mut c = config();
        c.personal = true;
        LicensingServer::new(c, TestStore::new()).unwrap()
    };
    // A new-licence request is answered with STATUS_VALID_CLIENT whatever its premaster secret holds.
    let mut server = personal();
    let client = started(&mut server);
    let mut m = client.new_license_request(true);
    m.body[44] ^= 0xFF;
    let out = server.handle(&m).unwrap();
    assert_alert(&out, STATUS_VALID_CLIENT, ST_NO_TRANSITION);
    assert_eq!(server.state(), ServerState::Completed);
    assert!(server.store().issued.is_empty());
    // A licence is cached, not checked.
    let mut server = personal();
    let client = started(&mut server);
    let out = server
        .handle(&client.license_info_pdu(b"cache me"))
        .unwrap();
    assert_alert(&out, STATUS_VALID_CLIENT, ST_NO_TRANSITION);
    assert_eq!(server.store().cached, vec![b"cache me".to_vec()]);
    assert!(server.store().checked.is_empty());
    assert_eq!(server.outcome(), Some(LicensingOutcome::ValidClient));
}

// ---------------------------------------------------------------------------------------------
// Client alerts and state transitions (3.1.5.3)
// ---------------------------------------------------------------------------------------------

fn client_alert(code: u32, transition: u32) -> LicensePdu {
    LicensePdu::from_error(&LicenseErrorMessage {
        error_code: code,
        state_transition: transition,
        error_info: LicenseBlob {
            blob_type: 4,
            data: vec![],
        },
    })
    .unwrap()
}

#[test]
fn client_alerts_abort_reset_resend_or_change_nothing() {
    // ST_TOTAL_ABORT ends it with no reply.
    let mut server = server_with(TestStore::new());
    started(&mut server);
    assert!(
        server
            .handle(&client_alert(0x02, ST_TOTAL_ABORT))
            .unwrap()
            .is_empty()
    );
    assert_eq!(server.state(), ServerState::Aborted);
    assert_eq!(server.outcome(), Some(LicensingOutcome::Aborted(0x02)));
    // ST_RESEND_LAST_MESSAGE resends the last message the server sent: the request, then the challenge.
    let mut server = server_with(TestStore::new());
    let first = server.start().unwrap();
    let again = server
        .handle(&client_alert(0, ST_RESEND_LAST_MESSAGE))
        .unwrap();
    assert_eq!(again, vec![first.clone()]);
    let LicenseMessage::LicenseRequest(req) = first.message().unwrap() else {
        panic!()
    };
    let client = Client::new(&req);
    let challenge = server.handle(&client.new_license_request(true)).unwrap();
    let again = server
        .handle(&client_alert(0, ST_RESEND_LAST_MESSAGE))
        .unwrap();
    assert_eq!(again, challenge);
    // ST_NO_TRANSITION changes nothing.
    assert!(
        server
            .handle(&client_alert(0, ST_NO_TRANSITION))
            .unwrap()
            .is_empty()
    );
    assert_eq!(server.state(), ServerState::ProcessLicensing);
    // ST_RESET_PHASE_TO_START returns to Begin; the protocol can run again from start().
    assert!(
        server
            .handle(&client_alert(0, ST_RESET_PHASE_TO_START))
            .unwrap()
            .is_empty()
    );
    assert_eq!(server.state(), ServerState::Begin);
    assert!(server.client_user_name().is_none());
    let restart = server.start().unwrap();
    assert_eq!(restart, first);
    let out = server.handle(&client.new_license_request(true)).unwrap();
    assert_eq!(out.len(), 1);
    // An unrecognized state transition is an unrecognized value.
    let mut server = server_with(TestStore::new());
    started(&mut server);
    assert_alert(
        &server.handle(&client_alert(0, 0x55)).unwrap(),
        ERR_INVALID_CLIENT,
        ST_TOTAL_ABORT,
    );
    // After the end, an alert is ignored.
    assert!(
        server
            .handle(&client_alert(0, ST_TOTAL_ABORT))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_boxed_store_drives_the_server() {
    let boxed: Box<dyn LicenseStore> = Box::new(TestStore::new());
    let mut server = LicensingServer::new(config(), boxed).unwrap();
    let pdu = server.start().unwrap();
    let LicenseMessage::LicenseRequest(req) = pdu.message().unwrap() else {
        panic!()
    };
    let client = Client::new(&req);
    let out = server.handle(&client.new_license_request(true)).unwrap();
    let challenge = client.read_challenge(&out[0]);
    let out = server
        .handle(&client.response_pdu(client.challenge_response(&challenge)))
        .unwrap();
    assert_eq!(client.read_grant(&out[0], false), new_license_info(0xA1));
    let _ = VecDeque::<u8>::new();
}

#[test]
#[ignore = "not implemented: validating the X.509 licence chain (signature, expiry, product and hardware binding, MS-RDPELE 2.2.2.9) and issuing real licences; the store trait is where a caller does it"]
fn x509_license_validation_and_issue_for_a_real_client() {
    unimplemented!(
        "a captured client session settles the readings in docs/notes/licensing-server.md"
    );
}

/// Audit (`docs/notes/audit-conn.md`), mutation: the default `LicenseStore::grace_period_exceeded`
/// returning `true` instead of `false`. A store that implements only the three required methods
/// has a grace period that is not over: a client the server could not license is treated as
/// licensed (Cases 2 and 3 of 3.2.5.5), not aborted.
#[test]
fn a_store_without_a_grace_period_override_is_inside_it() {
    struct Plain(TestStore);
    impl LicenseStore for Plain {
        fn check(
            &mut self,
            license: &[u8],
            hardware_id: &ClientHardwareId,
            product_info: &ProductInfo,
        ) -> LicenseStatus {
            self.0.check(license, hardware_id, product_info)
        }
        fn issue(&mut self, request: &IssueRequest<'_>) -> Result<NewLicenseInfo, IssueError> {
            self.0.issue(request)
        }
        fn upgrade(
            &mut self,
            old: &[u8],
            request: &IssueRequest<'_>,
        ) -> Result<NewLicenseInfo, IssueError> {
            self.0.upgrade(old, request)
        }
    }
    let mut inner = TestStore::new();
    inner.issue = Err(IssueError::Refused);
    inner.grace_exceeded = true; // ignored: `Plain` does not forward it
    let mut server = LicensingServer::new(config(), Plain(inner)).unwrap();
    let pdu = server.start().unwrap();
    let LicenseMessage::LicenseRequest(req) = pdu.message().unwrap() else {
        panic!("not a license request");
    };
    let client = Client::new(&req);
    let out = server.handle(&client.new_license_request(true)).unwrap();
    let challenge = client.read_challenge(&out[0]);
    let out = server
        .handle(&client.response_pdu(client.challenge_response(&challenge)))
        .unwrap();
    assert_alert(&out, STATUS_VALID_CLIENT, ST_NO_TRANSITION);
    assert_eq!(server.outcome(), Some(LicensingOutcome::ValidClient));
}
