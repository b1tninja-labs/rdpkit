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
