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

// ---------------------------------------------------------------------------------------------
// Hostile input where the text is silent (`docs/notes/rdsaad.md`, "Hostile input")
// ---------------------------------------------------------------------------------------------

/// Every strict prefix of every message is unfinished, never a different message and never a panic.
#[test]
fn every_prefix_of_every_message_is_unfinished() {
    let long_assertion = Assertion::new("eyJhbGciOiJSUzI1NiJ9.e30.c2ln".into());
    let messages: Vec<(&str, Vec<u8>)> = vec![
        (
            "nonce",
            ServerNonce {
                ts_nonce: "n\u{e9}\u{1f600}\"\\".into(),
            }
            .encode(),
        ),
        (
            "request",
            AuthRequest {
                assertion: long_assertion,
            }
            .encode(),
        ),
        (
            "result string",
            AuthResult {
                code: result::STATUS_LOGON_FAILURE,
            }
            .encode(),
        ),
        (
            "result number",
            br#"{"authentication_result":-2146893048}"#.to_vec(),
        ),
        (
            "nonce with escapes",
            br#"{"ts_nonce":"a\tb\\n","x":[1,{"y":null}]}"#.to_vec(),
        ),
    ];
    for (name, wire) in &messages {
        for cut in 0..wire.len() {
            let p = &wire[..cut];
            assert_eq!(
                ServerNonce::decode(p),
                Err(Error::Truncated),
                "{name} {cut}"
            );
            assert_eq!(
                AuthRequest::decode(p),
                Err(Error::Truncated),
                "{name} {cut}"
            );
            assert_eq!(AuthResult::decode(p), Err(Error::Truncated), "{name} {cut}");
        }
    }
    // and the whole of each decodes as what it is (so the loop above was not vacuous)
    assert!(ServerNonce::decode(&messages[0].1).is_ok());
    assert!(AuthRequest::decode(&messages[1].1).is_ok());
    assert!(AuthResult::decode(&messages[2].1).is_ok());
    assert!(AuthResult::decode(&messages[3].1).is_ok());
    assert!(ServerNonce::decode(&messages[4].1).is_ok());
}

/// The same, fed to the client one octet at a time: no event before the last octet, and the event
/// is the right one at it.
#[test]
fn the_client_waits_for_the_last_octet_of_each_message() {
    let nonce = ServerNonce {
        ts_nonce: "abc".into(),
    }
    .encode();
    let mut c = Client::new();
    for (i, b) in nonce.iter().enumerate() {
        let ev = c.feed(&[*b]).unwrap();
        if i + 1 < nonce.len() {
            assert_eq!(ev, None, "octet {i}");
        } else {
            assert!(matches!(ev, Some(Event::ServerNonce(_))));
        }
    }
    c.send_assertion(&Assertion::new("a.b.c".into())).unwrap();
    let ok = AuthResult { code: result::S_OK }.encode();
    for (i, b) in ok.iter().enumerate() {
        let ev = c.feed(&[*b]).unwrap();
        assert_eq!(ev.is_some(), i + 1 == ok.len(), "octet {i}");
    }
    assert_eq!(c.state(), State::Authenticated);
}

/// The forms of `authentication_result` the text does not fix: what is accepted and what is not.
/// A sign or a prefix is never stacked, and no token that is not one plain number is a number.
#[test]
fn authentication_result_number_tokens_are_strict() {
    for text in [
        r#""--5""#,
        r#""-+5""#,
        r#""+5""#,
        r#""- 5""#,
        r#""5 ""#,
        r#"" 5""#,
        r#""""#,
        r#""-""#,
        r#""0x""#,
        r#""0x-5""#,
        r#""0x+5""#,
        r#""0x100000000""#,
        r#""0xGG""#,
        r#""1e3""#,
        r#""1.0""#,
        r#""99999999999999999999""#,
        r#""-99999999999999999999""#,
        r#""-2147483649""#,
        r#""4294967296""#,
        "--5",
        "+5",
        "1e3",
        "1.0",
        "-",
        "1-2",
        "00x5",
        r"[0]",
        r#"{"a":0}"#,
        "true",
        "null",
    ] {
        let msg = format!(r#"{{"authentication_result":{text}}}"#);
        assert!(
            AuthResult::decode(msg.as_bytes()).is_err(),
            "{msg} must not be accepted"
        );
    }
    for (text, code) in [
        (r#""-2147483648""#, 0x8000_0000u32),
        (r#""2147483648""#, 0x8000_0000),
        (r#""4294967295""#, 0xFFFF_FFFF),
        (r#""0xFFFFFFFF""#, 0xFFFF_FFFF),
        (r#""0Xffffffff""#, 0xFFFF_FFFF),
        (r#""-0""#, 0),
        ("-2147483648", 0x8000_0000),
        ("4294967295", 0xFFFF_FFFF),
    ] {
        let msg = format!(r#"{{"authentication_result":{text}}}"#);
        assert_eq!(
            AuthResult::decode(msg.as_bytes()).unwrap().code,
            code,
            "{msg}"
        );
    }
}

/// Lies inside the JSON: escapes, surrogates, control characters, bad UTF-8, duplicate and
/// misplaced members, nesting and trailing octets.
#[test]
fn json_lies_are_refused_without_panic() {
    let bad: &[&[u8]] = &[
        br#"{"ts_nonce":"\u12"}"#,
        br#"{"ts_nonce":"\u12G4"}"#,
        br#"{"ts_nonce":"\ud800"}"#,
        br#"{"ts_nonce":"\ud800x"}"#,
        br#"{"ts_nonce":"\ud800A"}"#,
        br#"{"ts_nonce":"\udc00"}"#,
        br#"{"ts_nonce":"\udc00\ud800"}"#,
        br#"{"ts_nonce":"\x"}"#,
        b"{\"ts_nonce\":\"a\x01b\"}",
        b"{\"ts_nonce\":\"a\x00b\"}",
        b"{\"ts_nonce\":\"\xC3\"}",
        b"{\"ts_nonce\":\"\xFF\xFE\"}",
        b"{\"ts_nonce\":\"\xED\xA0\x80\"}",
        b"\xEF\xBB\xBF{\"ts_nonce\":\"a\"}",
        br#"{"ts_nonce":"a",}"#,
        br#"{,"ts_nonce":"a"}"#,
        br#"{"ts_nonce" "a"}"#,
        br#"{ts_nonce:"a"}"#,
        br"{'ts_nonce':'a'}",
        br#"{"ts_nonce":"a"}}"#,
        br#"{"ts_nonce":"a"}{"ts_nonce":"b"}"#,
        br#"["ts_nonce","a"]"#,
        br#""ts_nonce""#,
        br#"{"ts_nonce":1}"#,
        br#"{"ts_nonce":null}"#,
        br#"{"ts_nonce":["a"]}"#,
        br#"{"Ts_Nonce":"a"}"#,
        br#"{"ts_nonce ":"a"}"#,
        br"{}",
        b"",
        b" ",
        b"{",
    ];
    for m in bad {
        assert!(
            ServerNonce::decode(m).is_err(),
            "{:?}",
            String::from_utf8_lossy(m)
        );
        let _ = AuthRequest::decode(m);
        let _ = AuthResult::decode(m);
    }
    // a duplicate member: the first one is the one used
    assert_eq!(
        ServerNonce::decode(br#"{"ts_nonce":"first","ts_nonce":"second"}"#)
            .unwrap()
            .ts_nonce,
        "first"
    );
    // unknown members of any shape are skipped, and white space around the object is tolerated
    assert_eq!(
        ServerNonce::decode(b" \r\n{ \"a\" : [ 1 , 2.5e3 , \"x\" , true , false , null , {} , [] ] , \"ts_nonce\" : \"ok\" }\n ")
            .unwrap()
            .ts_nonce,
        "ok"
    );
    // a literal that is a prefix of another is not that other
    assert!(ServerNonce::decode(br#"{"a":tru,"ts_nonce":"x"}"#).is_err());
    assert!(ServerNonce::decode(br#"{"a":nul,"ts_nonce":"x"}"#).is_err());
}

/// A message announces no length, so the lie is the one the bound catches: a string, an array or
/// a run of white space that never ends is cut at the buffer limit, and a nesting that only
/// closes after the limit is cut at the depth limit.
#[test]
fn a_message_that_never_ends_is_bounded_in_every_shape() {
    for filler in [
        &b"{\"ts_nonce\":\""[..],
        &b"{\"a\":["[..],
        &b"{\"a\":{\"b\":"[..],
        &b"                "[..],
    ] {
        let mut c = Client::new();
        let mut r = c.feed(filler);
        for _ in 0..40 {
            if r.is_err() {
                break;
            }
            r = c.feed(&[b'a'; 4096]);
        }
        assert!(
            matches!(r, Err(Error::TooLong(_) | Error::Invalid(_))),
            "{:?}: {r:?}",
            String::from_utf8_lossy(filler)
        );
        assert_eq!(c.state(), State::Failed);
    }
    // nesting beyond the depth limit inside an otherwise small message
    let mut deep = br#"{"ts_nonce":"x","a":"#.to_vec();
    deep.extend(core::iter::repeat_n(b'[', 100));
    deep.extend(core::iter::repeat_n(b']', 100));
    deep.push(b'}');
    assert!(matches!(ServerNonce::decode(&deep), Err(Error::Invalid(_))));
}

/// Random octet strings and single-octet corruptions of valid messages never panic; a corrupted
/// message is either refused or decodes to something other than the original.
#[test]
fn corrupted_messages_never_panic_and_never_decode_to_the_original_by_accident() {
    let originals: Vec<Vec<u8>> = vec![
        ServerNonce {
            ts_nonce: "nonce-value".into(),
        }
        .encode(),
        AuthRequest {
            assertion: Assertion::new("h.p.s".into()),
        }
        .encode(),
        AuthResult { code: result::S_OK }.encode(),
    ];
    for (k, wire) in originals.iter().enumerate() {
        for i in 0..wire.len() {
            for flip in [0x01u8, 0x20, 0x80, 0xFF] {
                let mut m = wire.clone();
                m[i] ^= flip;
                let a = ServerNonce::decode(&m);
                let b = AuthRequest::decode(&m);
                let c = AuthResult::decode(&m);
                // the member name or the structure is hit, or the value changes
                match k {
                    0 => assert!(
                        a.as_ref().map_or(true, |v| v.ts_nonce != "nonce-value"),
                        "{i} {flip}"
                    ),
                    1 => assert!(
                        b.as_ref().map_or(true, |v| v.assertion.as_str() != "h.p.s"),
                        "{i} {flip}"
                    ),
                    _ => assert!(
                        c.as_ref().map_or(true, |v| v.code != result::S_OK),
                        "{i} {flip}"
                    ),
                }
            }
        }
    }
    let mut x = 0x1234_5678_9abc_def0u64;
    for _ in 0..3000 {
        let mut m = Vec::new();
        for _ in 0..(x % 70) {
            x = x
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            // draw from the characters that matter to the reader
            m.push(b"{}[]\":,\\u0123456789abcdefnulltrue- \x00\xff"[(x >> 33) as usize % 36]);
        }
        let _ = ServerNonce::decode(&m);
        let _ = AuthRequest::decode(&m);
        let _ = AuthResult::decode(&m);
    }
}

#[test]
#[ignore = "not implemented: needs a real Windows server and an Azure AD tenant to prove the assertion layout"]
fn live_rds_aad_logon() {}
