//! RDS AAD Auth (MS-RDPBCGR 2.2.18, 5.4.5.4). The base64url vectors are RFC 7515 Appendix A.1.1;
//! the message octets are derived from the formats in 2.2.18 (`docs/notes/rdsaad.md`).

use rdpkit::Error;
use rdpkit::rdsaad::{
    ALG_RS256, Assertion, AssertionInputs, AuthRequest, AuthResult, Client, Event, ServerNonce,
    State, assemble_assertion, base64url_decode, base64url_encode, result,
};

fn inputs() -> AssertionInputs {
    AssertionInputs {
        timestamp: 1_700_000_000,
        access_token: "TOKEN-SECRET-abc".into(),
        resource_uri: "ms-device-service://termsrv.wvd.microsoft.com/name/host1/user_impersonation"
            .into(),
        server_nonce: "srv-nonce".into(),
        pop_jwk: r#"{"kty":"RSA","n":"AQAB","e":"AQAB"}"#.into(),
        aad_nonce: "aad-nonce".into(),
        kid: "k1".into(),
        alg: ALG_RS256.into(),
    }
}

#[test]
fn base64url_matches_rfc_7515_a_1_1() {
    // UTF8({"typ":"JWT",\r\n "alg":"HS256"}) and its encoding.
    let header = b"{\"typ\":\"JWT\",\r\n \"alg\":\"HS256\"}";
    assert_eq!(
        base64url_encode(header),
        "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9"
    );
    // The JWS signature octets and their encoding (32 octets, so an unpadded final group of 2).
    let sig = [
        116, 24, 223, 180, 151, 153, 224, 37, 79, 250, 96, 125, 216, 173, 187, 186, 22, 212, 37,
        77, 105, 214, 191, 240, 91, 88, 5, 88, 83, 132, 141, 121,
    ];
    assert_eq!(
        base64url_encode(&sig),
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    );
    assert_eq!(
        base64url_decode("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk").unwrap(),
        sig
    );
    assert_eq!(base64url_encode(b""), "");
}

#[test]
fn base64url_round_trips_every_tail_length_and_rejects_bad_text() {
    for n in 0..40u8 {
        let data: Vec<u8> = (0..n)
            .map(|i| i.wrapping_mul(37).wrapping_add(250))
            .collect();
        let text = base64url_encode(&data);
        assert!(!text.contains('=') && !text.contains('+') && !text.contains('/'));
        assert_eq!(base64url_decode(&text).unwrap(), data, "len {n}");
    }
    assert!(base64url_decode("QQ==").is_err()); // padding is not part of base64url here
    assert!(base64url_decode("Q").is_err()); // length 1 mod 4
    assert!(base64url_decode("QQ+/").is_err());
}

#[test]
fn server_nonce_message() {
    let m = ServerNonce {
        ts_nonce: "ab\"c\\\n\u{e9}".into(),
    };
    let bytes = m.encode();
    assert_eq!(bytes, "{\"ts_nonce\":\"ab\\\"c\\\\\\n\u{e9}\"}".as_bytes());
    assert_eq!(ServerNonce::decode(&bytes).unwrap(), m);
    // The plain form of 2.2.18.1, with spaces and an unknown member.
    let plain = " { \"x\": [1, {\"a\": null}], \"ts_nonce\" : \"n\\u00e9\\ud83d\\ude00\" } ";
    let m = ServerNonce::decode(plain.as_bytes()).unwrap();
    assert_eq!(m.ts_nonce, "n\u{e9}\u{1F600}");
    assert!(matches!(
        ServerNonce::decode(br#"{"ts_nonce":5}"#),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        ServerNonce::decode(br#"{"other":"x"}"#),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        ServerNonce::decode(br#"{"ts_nonce":"a"} x"#),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        ServerNonce::decode(br#"{"ts_nonce":"\ud800"}"#),
        Err(Error::Invalid(_))
    ));
    // Every strict prefix is an unfinished message.
    let full = br#"{"ts_nonce":"abc"}"#;
    for n in 0..full.len() {
        assert_eq!(
            ServerNonce::decode(&full[..n]),
            Err(Error::Truncated),
            "prefix {n}"
        );
    }
}

#[test]
fn json_nesting_is_bounded() {
    let mut deep = br#"{"a":"#.to_vec();
    deep.extend(core::iter::repeat_n(b'[', 200));
    assert!(matches!(ServerNonce::decode(&deep), Err(Error::Invalid(_))));
}

#[test]
fn authentication_result_forms() {
    let r = AuthResult {
        code: result::STATUS_LOGON_FAILURE,
    };
    assert_eq!(AuthResult::decode(&r.encode()).unwrap(), r);
    assert_eq!(r.encode(), br#"{"authentication_result":"-805306259"}"#);
    for (text, code) in [
        (r#"{"authentication_result":"0"}"#, 0),
        (r#"{"authentication_result":0}"#, 0),
        (
            r#"{"authentication_result":"2148074248"}"#,
            result::SEC_E_INVALID_TOKEN,
        ),
        (
            r#"{"authentication_result":-2146893048}"#,
            result::SEC_E_INVALID_TOKEN,
        ),
        (
            r#"{"authentication_result":"0x80070005"}"#,
            result::E_ACCESSDENIED,
        ),
    ] {
        assert_eq!(
            AuthResult::decode(text.as_bytes()).unwrap().code,
            code,
            "{text}"
        );
    }
    assert!(AuthResult::decode(br#"{"authentication_result":"4294967296"}"#).is_err());
    assert!(AuthResult::decode(br#"{"authentication_result":"x"}"#).is_err());
    assert!(AuthResult::decode(br#"{"authentication_result":-2147483649}"#).is_err());
    assert!(AuthResult { code: 0 }.is_success());
    assert!(!r.is_success());
    // A bare number at the end of the buffer might continue.
    assert_eq!(
        AuthResult::decode(br#"{"authentication_result":12"#),
        Err(Error::Truncated)
    );
}

#[test]
fn assertion_payload_header_and_signing_input() {
    let i = inputs();
    assert_eq!(i.header_json(), r#"{"alg":"RS256","kid":"k1"}"#);
    let payload = i.payload_json().unwrap();
    assert_eq!(
        payload,
        concat!(
            r#"{"ts":"1700000000","at":"TOKEN-SECRET-abc","#,
            r#""u":"ms-device-service://termsrv.wvd.microsoft.com/name/host1/user_impersonation","#,
            r#""nonce":"srv-nonce","cnf":{"jwk":{"kty":"RSA","n":"AQAB","e":"AQAB"}},"#,
            r#""client_claims":"{\"aad_nonce\":\"aad-nonce\"}"}"#
        )
    );
    let si = i.signing_input().unwrap();
    let (h, p) = si.split_once('.').unwrap();
    assert_eq!(base64url_decode(h).unwrap(), i.header_json().as_bytes());
    assert_eq!(base64url_decode(p).unwrap(), payload.as_bytes());
    let a = assemble_assertion(&si, &[1, 2, 3, 4]);
    let parts: Vec<&str> = a.as_str().split('.').collect();
    assert_eq!(parts.len(), 3);
    assert_eq!(parts[0], h);
    assert_eq!(parts[1], p);
    assert_eq!(base64url_decode(parts[2]).unwrap(), [1, 2, 3, 4]);
}

#[test]
fn assertion_refuses_a_jwk_that_is_not_one_object() {
    for bad in ["", "[1]", r#"{"a":1} {"b":2}"#, r#"{"a":"#, "null"] {
        let mut i = inputs();
        i.pop_jwk = bad.into();
        assert!(i.payload_json().is_err(), "{bad:?}");
    }
}

#[test]
fn authentication_request_message_round_trips() {
    let req = AuthRequest {
        assertion: Assertion::new("a.b.c".into()),
    };
    assert_eq!(req.encode(), br#"{"rdp_assertion":"a.b.c"}"#);
    assert_eq!(AuthRequest::decode(&req.encode()).unwrap(), req);
    assert!(AuthRequest::decode(br#"{"rdp_assertion":1}"#).is_err());
}

#[test]
fn client_full_flow_over_split_reads() {
    let mut c = Client::new();
    let nonce = ServerNonce {
        ts_nonce: "N-1".into(),
    }
    .encode();
    // Split mid-string: nothing is reported until the object is whole.
    assert_eq!(c.feed(&nonce[..8]).unwrap(), None);
    let ev = c.feed(&nonce[8..]).unwrap();
    assert_eq!(
        ev,
        Some(Event::ServerNonce(ServerNonce {
            ts_nonce: "N-1".into()
        }))
    );
    assert_eq!(c.state(), State::AwaitAssertion);

    let a = assemble_assertion(&inputs().signing_input().unwrap(), &[9; 4]);
    let sent = c.send_assertion(&a).unwrap();
    assert_eq!(AuthRequest::decode(&sent).unwrap().assertion, a);
    assert_eq!(c.state(), State::AwaitResult);

    let mut tail = AuthResult { code: 0 }.encode();
    tail.extend_from_slice(&[3, 0, 0, 11]);
    assert_eq!(c.feed(&tail).unwrap(), Some(Event::Authenticated));
    assert_eq!(c.state(), State::Authenticated);
    assert_eq!(c.take_remaining(), vec![3, 0, 0, 11]);
}

#[test]
fn client_reports_a_refusal() {
    let mut c = Client::new();
    c.feed(
        &ServerNonce {
            ts_nonce: "x".into(),
        }
        .encode(),
    )
    .unwrap();
    c.send_assertion(&Assertion::new("a.b.c".into())).unwrap();
    let ev = c
        .feed(
            &AuthResult {
                code: result::STATUS_ACCOUNT_DISABLED,
            }
            .encode(),
        )
        .unwrap();
    assert_eq!(ev, Some(Event::Rejected(result::STATUS_ACCOUNT_DISABLED)));
    assert_eq!(c.state(), State::Rejected(result::STATUS_ACCOUNT_DISABLED));
}

#[test]
fn client_enforces_sequence_and_limits() {
    let mut c = Client::new();
    // The request cannot be sent before the nonce arrives.
    assert!(c.send_assertion(&Assertion::new("x".into())).is_err());
    // Garbage fails the client for good.
    assert!(c.feed(b"not json").is_err());
    assert_eq!(c.state(), State::Failed);
    assert!(c.feed(b"{}").is_err());

    // A message that never ends is cut off at the buffer bound.
    let mut c = Client::new();
    let mut r = Ok(None);
    for _ in 0..20 {
        r = c.feed(&[b' '; 4096]);
        if r.is_err() {
            break;
        }
    }
    assert!(matches!(r, Err(Error::TooLong(_))), "{r:?}");

    // Input between the nonce and the request is a protocol error.
    let mut c = Client::new();
    c.feed(
        &ServerNonce {
            ts_nonce: "x".into(),
        }
        .encode(),
    )
    .unwrap();
    assert!(c.feed(b"{}").is_err());
}

#[test]
fn no_credential_reaches_debug_or_errors() {
    let i = inputs();
    let text = format!("{i:?}");
    assert!(text.contains("redacted") && !text.contains("SECRET"));
    let a = assemble_assertion(&i.signing_input().unwrap(), &[1]);
    assert_eq!(format!("{a:?}"), "Assertion(<redacted>)");
    let req = AuthRequest { assertion: a };
    assert!(!format!("{req:?}").contains("eyJ"));
    let e = AuthRequest::decode(br#"{"rdp_assertion":"SECRET""#).unwrap_err();
    assert!(!format!("{e} {e:?}").contains("SECRET"));
}

#[test]
#[ignore = "not implemented: needs a real Windows server and an Azure AD tenant to prove the assertion layout"]
fn live_rds_aad_logon() {}

#[test]
#[ignore = "not implemented: Session does not select PROTOCOL_RDSAAD or run this client after the TLS handshake"]
fn session_wiring_for_protocol_rdsaad() {}
