//! Forwarding seam (no ROADMAP row yet): forwarding through a fake host. Request bytes are the MS-RDPEWA
//! 4.1.1 (command set to 8, derived) and 4.3.1 dumps; the WebAuthn payload is opaque and arbitrary.

use rdpkit::webauthn::{Command, Reply, Request, Response, respond};
use rdpkit::webauthn_forward::{ForwardAuthenticator, HostWebAuthn};

const CANCEL_REQ: &str = "A567636F6D6D616E640765666C616773006774696D656F7574006772657175657374507FDFBDDF0000000000000000000000006D7472616E73616374696F6E49645000000000000000000000000000000000";
const CANCEL_GUID: [u8; 16] = [0x7F, 0xDF, 0xBD, 0xDF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[derive(Default)]
struct FakeHost {
    seen: Vec<(Command, Vec<u8>)>,
}

impl HostWebAuthn for FakeHost {
    fn send(&mut self, command: Command, bytes: &[u8]) -> Reply {
        self.seen.push((command, bytes.to_vec()));
        match command {
            Command::ApiVersion => Reply {
                hresult: 0,
                body: 4u32.to_le_bytes().to_vec(),
            },
            Command::WebAuthn => Reply {
                hresult: 0,
                body: vec![0xA1, 0x01, 0x00],
            },
            Command::CancelCurrentOperation => Reply {
                hresult: 0,
                body: vec![],
            },
            _ => Reply {
                hresult: 0x8000_4001,
                body: vec![],
            },
        }
    }
}

#[test]
fn api_version_command_8_gets_the_hosts_reply() {
    let mut a = ForwardAuthenticator::new(FakeHost::default());
    let out = respond(&mut a, &Request::new(Command::ApiVersion).encode()).unwrap();
    assert_eq!(out, [0, 0, 0, 0, 4, 0, 0, 0]);
    assert_eq!(a.host().seen[0], (Command::ApiVersion, vec![]));
}

#[test]
fn webauthn_request_bytes_pass_through_byte_exact() {
    let payload: Vec<u8> = (0..=255u8).collect(); // opaque: not valid CTAP, must not be inspected
    let mut r = Request::new(Command::WebAuthn);
    r.request = Some(payload.clone());
    r.transaction_id = Some(vec![7; 16]);
    let mut a = ForwardAuthenticator::new(FakeHost::default());
    let out = respond(&mut a, &r.encode()).unwrap();
    let resp = Response::decode(&out).unwrap();
    assert_eq!((resp.hresult, resp.body), (0, vec![0xA1, 0x01, 0x00]));
    assert_eq!(a.host().seen[0], (Command::WebAuthn, payload.clone()));
    assert_eq!(a.last_request(), Some(payload.as_slice()));
}

#[test]
fn cancel_carries_its_sixteen_byte_guid() {
    let mut a = ForwardAuthenticator::new(FakeHost::default());
    let out = respond(&mut a, &hex(CANCEL_REQ)).unwrap();
    assert_eq!(out, [0, 0, 0, 0]);
    let (cmd, bytes) = &a.host().seen[0];
    assert_eq!(*cmd, Command::CancelCurrentOperation);
    assert_eq!(bytes.as_slice(), CANCEL_GUID);
}

#[test]
fn host_failure_hresult_is_returned_unchanged() {
    let mut a = ForwardAuthenticator::new(FakeHost::default());
    let out = respond(&mut a, &Request::new(Command::GetCredential).encode()).unwrap();
    assert_eq!(out, 0x8000_4001u32.to_le_bytes());
}

// ---- hardening: fake hosts only, no real WebAuthn service is reached ----

use rdpkit::Error;

/// A host that replies with whatever it was told to, and records what it saw.
struct Scripted {
    reply: Reply,
    seen: Vec<(Command, Vec<u8>)>,
}

impl Scripted {
    fn new(hresult: u32, body: Vec<u8>) -> Self {
        Self {
            reply: Reply { hresult, body },
            seen: Vec::new(),
        }
    }
}

impl HostWebAuthn for Scripted {
    fn send(&mut self, command: Command, bytes: &[u8]) -> Reply {
        self.seen.push((command, bytes.to_vec()));
        self.reply.clone()
    }
}

fn webauthn_req(payload: Vec<u8>) -> Vec<u8> {
    let mut r = Request::new(Command::WebAuthn);
    r.request = Some(payload);
    r.encode()
}

#[test]
fn failure_hresults_pass_through_with_their_body_and_any_bit_pattern() {
    for h in [1u32, 0x8000_0000, 0x8007_04C7, 0xFFFF_FFFF] {
        for cmd in [
            Command::WebAuthn,
            Command::Iuvpaa,
            Command::CancelCurrentOperation,
            Command::ApiVersion,
            Command::GetCredential,
            Command::GetAuthenticatorList,
        ] {
            // A failure body is not size-checked: only a success has the 2.2.2 shapes.
            let mut a = ForwardAuthenticator::new(Scripted::new(h, vec![9, 9, 9]));
            let out = respond(&mut a, &Request::new(cmd).encode()).unwrap();
            let resp = Response::decode(&out).unwrap();
            assert_eq!((resp.hresult, resp.body), (h, vec![9, 9, 9]));
        }
    }
}

#[test]
fn a_wrong_sized_success_from_the_host_is_an_error_not_a_forged_reply() {
    for (cmd, body) in [
        (Command::ApiVersion, vec![1, 2, 3]),
        (Command::ApiVersion, vec![0; 5]),
        (Command::Iuvpaa, vec![]),
        (Command::CancelCurrentOperation, vec![0]),
    ] {
        let mut a = ForwardAuthenticator::new(Scripted::new(0, body));
        assert!(matches!(
            respond(&mut a, &Request::new(cmd).encode()),
            Err(Error::Invalid(_))
        ));
        assert_eq!(a.host().seen.len(), 1, "the host was asked once");
    }
}

#[test]
fn malformed_or_unlisted_requests_never_reach_the_host() {
    let mut too_big_timeout = Request::new(Command::WebAuthn);
    too_big_timeout.timeout = Some(u32::MAX);
    let mut enc = too_big_timeout.encode();
    // Rewrite the timeout value to a 64-bit 2^32: head 0x1B plus eight bytes.
    let tail = enc.split_off(enc.len() - 5); // 0x1A + u32
    assert_eq!(tail[0], 0x1A);
    enc.extend_from_slice(&[0x1B, 0, 0, 0, 1, 0, 0, 0, 0]);
    let bad: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x01],
        vec![0xA0],
        vec![0xBF],
        vec![0xA1, 0x01, 0x00], // integer key
        Request::new(Command::Other(99)).encode(),
        enc,
    ];
    for b in bad {
        let mut a = ForwardAuthenticator::new(FakeHost::default());
        assert!(respond(&mut a, &b).is_err(), "{b:02x?}");
        assert_eq!(a.host().seen.len(), 0);
        assert_eq!(a.last_request(), None);
    }
}

#[test]
fn flags_and_timeout_at_the_u32_limit_are_accepted_and_do_not_change_forwarding() {
    let mut r = Request::new(Command::WebAuthn);
    r.flags = Some(u32::MAX);
    r.timeout = Some(u32::MAX);
    r.request = Some(vec![0x01, 0xA0]);
    let mut a = ForwardAuthenticator::new(FakeHost::default());
    respond(&mut a, &r.encode()).unwrap();
    assert_eq!(a.host().seen[0], (Command::WebAuthn, vec![0x01, 0xA0]));
}

#[test]
fn cancel_payload_is_not_validated_by_the_forwarder() {
    // Primitives, not policy: a short, long or absent GUID goes to the host as sent. A caller that
    // wants the 16-byte rule uses Request::cancel_guid before forwarding.
    for payload in [None, Some(vec![1u8; 15]), Some(vec![1u8; 17])] {
        let mut r = Request::new(Command::CancelCurrentOperation);
        r.request = payload.clone();
        assert!(r.cancel_guid().is_err());
        let mut a = ForwardAuthenticator::new(FakeHost::default());
        assert_eq!(respond(&mut a, &r.encode()).unwrap(), [0, 0, 0, 0]);
        assert_eq!(a.host().seen[0].1, payload.unwrap_or_default());
    }
}

#[test]
fn cancel_after_a_pending_request_leaves_the_pending_request_recorded() {
    let mut a = ForwardAuthenticator::new(FakeHost::default());
    respond(&mut a, &webauthn_req(vec![0x02, 0xA0])).unwrap();
    respond(&mut a, &hex(CANCEL_REQ)).unwrap();
    respond(&mut a, &Request::new(Command::Iuvpaa).encode()).unwrap();
    assert_eq!(a.last_request(), Some([0x02, 0xA0].as_slice()));
    let order: Vec<Command> = a.host().seen.iter().map(|(c, _)| *c).collect();
    assert_eq!(
        order,
        [
            Command::WebAuthn,
            Command::CancelCurrentOperation,
            Command::Iuvpaa
        ]
    );
    // A newer WebAuthn request replaces it; an empty payload is recorded as empty, not as none.
    respond(&mut a, &webauthn_req(vec![])).unwrap();
    assert_eq!(a.last_request(), Some([].as_slice()));
}

#[test]
fn large_requests_and_responses_pass_unchanged() {
    // No size limit is added here; the only widths are the CBOR and 32-bit ones of the codec.
    let big: Vec<u8> = (0..(1usize << 20))
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let mut a = ForwardAuthenticator::new(Scripted::new(0, big.clone()));
    let out = respond(&mut a, &webauthn_req(big.clone())).unwrap();
    assert_eq!(a.host().seen[0].1, big);
    assert_eq!(&out[..4], [0, 0, 0, 0]);
    assert_eq!(&out[4..], big.as_slice());
}

#[test]
fn a_request_with_a_hostile_byte_string_length_is_truncated_before_the_host_is_asked() {
    // "request" key claiming a 4 GiB byte string with nothing behind it.
    let mut m = vec![0xA2, 0x67];
    m.extend_from_slice(b"command");
    m.push(0x05);
    m.push(0x67);
    m.extend_from_slice(b"request");
    m.extend_from_slice(&[0x5A, 0xFF, 0xFF, 0xFF, 0xFF]);
    let mut a = ForwardAuthenticator::new(FakeHost::default());
    assert_eq!(respond(&mut a, &m), Err(Error::Truncated));
    assert_eq!(a.host().seen.len(), 0);
}

#[test]
fn forwarded_response_decodes_for_every_listed_command() {
    let mut a = ForwardAuthenticator::new(Scripted::new(0, vec![0x80]));
    for cmd in [
        Command::WebAuthn,
        Command::GetCredential,
        Command::GetAuthenticatorList,
    ] {
        let out = respond(&mut a, &Request::new(cmd).encode()).unwrap();
        assert_eq!(Response::decode(&out).unwrap().body, [0x80]);
    }
}

#[test]
fn debug_does_not_print_the_retained_request() {
    let mut a = ForwardAuthenticator::new(FakeHost::default());
    respond(&mut a, &webauthn_req(vec![0xAB, 0xCD, 0xEF, 0x5A])).unwrap();
    let s = format!("{a:?}");
    assert!(s.contains("last_request_len"));
    for leak in ["171", "205", "239", "90", "ab", "cd"] {
        assert!(!s.contains(leak), "{s}");
    }
}
