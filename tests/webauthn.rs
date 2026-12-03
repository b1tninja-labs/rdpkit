//! Row `rdp.webauthn`: WebAuthn redirection answered by a virtual authenticator (MS-RDPEWA).
//!
//! Request bytes for API version, IUVPAA and cancel are the hex dumps of sections 4.1.1, 4.2.1 and
//! 4.3.1. Response bytes are derived from the 2.2.2 field table (the section 4 response dumps show the
//! HRESULT inconsistently) and are marked as derived.

use rdpkit::Error;
use rdpkit::webauthn::{
    Authenticator, CHANNEL_NAME, Command, Reply, Request, Response, Value, WebAuthnCommand, respond,
};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

// MS-RDPEWA 4.1.1, 4.2.1, 4.3.1.
const SECTION_4_1_1_REQ: &str = "A467636F6D6D616E640565666C616773006774696D656F7574006D7472616E73616374696F6E49645000000000000000000000000000000000";
// The 4.1.1 dump carries command 5, not 8 (see docs/notes/webauthn.md); the API-version request below is
// the same dump with that byte set to 8, derived.
fn api_version_req() -> Vec<u8> {
    let mut b = hex(SECTION_4_1_1_REQ);
    assert_eq!(b[9], 5);
    b[9] = 8;
    b
}
const IUVPAA_REQ: &str = "A467636F6D6D616E640665666C616773006774696D656F7574006D7472616E73616374696F6E49645000000000000000000000000000000000";
const CANCEL_REQ: &str = "A567636F6D6D616E640765666C616773006774696D656F7574006772657175657374507FDFBDDF0000000000000000000000006D7472616E73616374696F6E49645000000000000000000000000000000000";
const CANCEL_GUID: &str = "7FDFBDDF000000000000000000000000";

/// Stub authenticator: records what it was asked, answers from fixed values.
#[derive(Default)]
struct Stub {
    seen: Vec<(Command, Vec<u8>)>,
}

impl Authenticator for Stub {
    fn handle(&mut self, command: Command, payload: &[u8]) -> Reply {
        self.seen.push((command, payload.to_vec()));
        match command {
            Command::ApiVersion => Reply {
                hresult: 0,
                body: 4u32.to_le_bytes().to_vec(),
            },
            Command::Iuvpaa => Reply {
                hresult: 0,
                body: 1u32.to_le_bytes().to_vec(),
            },
            Command::CancelCurrentOperation => Reply {
                hresult: 0,
                body: vec![],
            },
            // Opaque body standing in for a CTAP answer; the codec does not look inside.
            Command::WebAuthn => Reply {
                hresult: 0,
                body: vec![0xA1, 0x01, 0x00],
            },
            _ => Reply {
                hresult: 0x8000_4001,
                body: vec![],
            },
        }
    }
}

#[test]
fn request_is_answered_from_a_virtual_authenticator() {
    let mut a = Stub::default();

    // Spec request bytes in; response bytes derived from 2.2.2 (HRESULT 0, version 4).
    let out = respond(&mut a, &api_version_req()).unwrap();
    assert_eq!(out, [0, 0, 0, 0, 4, 0, 0, 0]);
    assert_eq!(Response::decode(&out).unwrap().body_u32().unwrap(), 4);

    let out = respond(&mut a, &hex(IUVPAA_REQ)).unwrap();
    assert_eq!(out, [0, 0, 0, 0, 1, 0, 0, 0]);

    let out = respond(&mut a, &hex(CANCEL_REQ)).unwrap();
    assert_eq!(out, [0, 0, 0, 0]);

    assert_eq!(a.seen[0], (Command::ApiVersion, vec![]));
    assert_eq!(
        a.seen[2],
        (Command::CancelCurrentOperation, hex(CANCEL_GUID))
    );

    // A WebAuthn request with an opaque payload (derived bytes).
    let mut r = Request::new(Command::WebAuthn);
    r.flags = Some(0x0040_0000);
    r.timeout = Some(60_000);
    r.request = Some(vec![0x01, 0xA0]);
    r.transaction_id = Some(vec![7; 16]);
    let out = respond(&mut a, &r.encode()).unwrap();
    let resp = Response::decode(&out).unwrap();
    assert_eq!(resp.hresult, 0);
    assert_eq!(resp.body, [0xA1, 0x01, 0x00]);
    assert_eq!(a.seen[3], (Command::WebAuthn, vec![0x01, 0xA0]));

    // A failing authenticator yields its HRESULT and no body.
    let out = respond(&mut a, &Request::new(Command::GetCredential).encode()).unwrap();
    assert_eq!(out, 0x8000_4001u32.to_le_bytes());
}

#[test]
fn channel_name_is_the_spec_name() {
    assert_eq!(CHANNEL_NAME, "WebAuthN_Channel"); // 2.1
}

#[test]
fn spec_request_examples_decode_and_reencode_identically() {
    for (s, cmd) in [
        (SECTION_4_1_1_REQ, Command::WebAuthn),
        (IUVPAA_REQ, Command::Iuvpaa),
        (CANCEL_REQ, Command::CancelCurrentOperation),
    ] {
        let bytes = hex(s);
        let r = Request::decode(&bytes).unwrap();
        assert_eq!(r.command, cmd);
        assert_eq!(r.flags, Some(0));
        assert_eq!(r.timeout, Some(0));
        assert_eq!(r.transaction_id, Some(vec![0; 16]));
        assert_eq!(r.encode(), bytes);
    }
    let c = Request::decode(&hex(CANCEL_REQ)).unwrap();
    assert_eq!(
        c.cancel_guid().unwrap(),
        <[u8; 16]>::try_from(hex(CANCEL_GUID)).unwrap()
    );
}

#[test]
fn table_spelling_of_transaction_id_is_accepted() {
    let mut v = Vec::new();
    Value::Map(vec![
        (Value::Text("command".into()), Value::Unsigned(8)),
        (
            Value::Text("transactionid".into()),
            Value::Bytes(vec![1; 16]),
        ),
    ])
    .encode(&mut v);
    assert_eq!(
        Request::decode(&v).unwrap().transaction_id,
        Some(vec![1; 16])
    );
}

#[test]
fn unknown_keys_survive_a_round_trip() {
    let mut r = Request::new(Command::GetCredential);
    r.extra
        .push(("rpId".into(), Value::Text("example.com".into())));
    r.extra.push(("remoteWebAuthn".into(), Value::Bool(true)));
    assert_eq!(Request::decode(&r.encode()).unwrap(), r);
}

#[test]
fn web_authn_payload_splits_command_byte() {
    let mut r = Request::new(Command::WebAuthn);
    r.request = Some(vec![0x02, 0xA0]);
    assert_eq!(
        r.web_authn_payload().unwrap(),
        (WebAuthnCommand::GetAssertion, &[0xA0][..])
    );
    r.request = Some(vec![0x09]);
    assert!(matches!(r.web_authn_payload(), Err(Error::Unsupported(_))));
    r.request = None;
    assert!(r.web_authn_payload().is_err());
}

#[test]
fn malformed_requests_are_rejected() {
    assert_eq!(Request::decode(&[]), Err(Error::Truncated));
    assert!(Request::decode(&[0x01]).is_err()); // not a map
    assert!(Request::decode(&[0xA0]).is_err()); // no command
    assert_eq!(
        Request::decode(&[0x9B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]),
        Err(Error::Truncated)
    );
    assert!(matches!(
        Request::decode(&[0xBF]),
        Err(Error::Unsupported(_))
    )); // indefinite-length map
    let mut deep = vec![0x81; 40];
    deep.push(0x00);
    assert!(Value::decode(&deep).is_err());
    // An unlisted command value is refused by respond, not passed on.
    let r = Request::new(Command::Other(99));
    assert!(matches!(
        respond(&mut Stub::default(), &r.encode()),
        Err(Error::Unsupported(_))
    ));
}

#[test]
fn wrong_sized_success_body_is_refused() {
    struct Bad;
    impl Authenticator for Bad {
        fn handle(&mut self, _: Command, _: &[u8]) -> Reply {
            Reply {
                hresult: 0,
                body: vec![1, 2],
            }
        }
    }
    assert!(respond(&mut Bad, &api_version_req()).is_err());
}

#[test]
fn debug_output_does_not_carry_payload_bytes() {
    let mut r = Request::new(Command::WebAuthn);
    r.request = Some(vec![0xAB, 0xCD, 0xEF]);
    r.extra
        .push(("clientDataJSON".into(), Value::Bytes(vec![0x5A; 8])));
    let s = format!("{r:?} {:?}", Response::new(0, vec![0xAB, 0xCD]));
    assert!(!s.contains("171") && !s.contains("205") && !s.contains("239"));
    assert!(!s.contains("90") && !s.contains("5a"));
    assert!(s.contains("request_len"));
    let v = format!("{:?}", Value::Bytes(vec![0x5A; 8]));
    assert!(v.contains("8 bytes") && !v.contains("90"));
}

// The width and byte order of the HRESULT (MS-RDPEWA 2.2.2: "a 32-bit HRESULT"). These tests fail if the
// encoder flips to two octets or to big-endian, or if the strict decoder starts accepting the dump shape.
#[test]
fn hresult_is_four_octets_little_endian_on_encode() {
    assert_eq!(
        Response::new(0x8000_4001, vec![]).encode(),
        [0x01, 0x40, 0x00, 0x80]
    );
    assert_eq!(Response::api_version(4).encode(), [0, 0, 0, 0, 4, 0, 0, 0]);
    assert_eq!(Response::iuvpaa(true).encode(), [0, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(Response::empty().encode().len(), 4);
    let r = Response::decode(&[0x01, 0x40, 0x00, 0x80, 0xAA]).unwrap();
    assert_eq!((r.hresult, r.body), (0x8000_4001, vec![0xAA]));
}

// Dump shape of 4.4.1.2 and 4.5.2: two zero octets then CBOR (derived small bodies, not the dumps).
#[test]
fn strict_decode_reads_four_octets_even_for_the_dump_shape() {
    let dump = hex("0000A16673746174757300");
    let strict = Response::decode(&dump).unwrap();
    assert_eq!(strict.hresult, 0x66A1_0000); // 00 00 A1 66 little-endian
    assert_eq!(strict.body, hex("73746174757300"));
}

#[test]
fn dump_shape_decoder_is_lenient_only_when_asked() {
    let map = hex("0000A16673746174757300");
    let r = Response::decode_dump_shape(&map).unwrap();
    assert_eq!(r.hresult, 0);
    assert_eq!(r.body, hex("A16673746174757300"));
    let arr = hex("000081A0");
    assert_eq!(Response::decode_dump_shape(&arr).unwrap().body, hex("81A0"));
    // A proper four-octet success response is not the dump shape.
    assert!(Response::decode_dump_shape(&[0, 0, 0, 0, 1, 0, 0, 0]).is_err());
    assert!(Response::decode_dump_shape(&hex("0000A1")).is_err()); // truncated CBOR
    assert!(Response::decode_dump_shape(&hex("0000A1A000FF")).is_err()); // trailing
    assert!(Response::decode_dump_shape(&hex("0100A100")).is_err()); // non-zero prefix
}
