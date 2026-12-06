//! RDSTLS (MS-RDPBCGR 2.2.17.1 to 2.2.17.4, 5.4.5.3). The octet vectors are derived from the
//! field tables (the text has no dump); `docs/notes/rdstls.md`.

use rdpkit::Error;
use rdpkit::rdstls::{
    AuthRequest, AuthResponse, AutoReconnect, Capabilities, Client, Credential, Event,
    PasswordCreds, State, result,
};

fn utf16z(s: &str) -> Vec<u8> {
    let mut v: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
    v.extend_from_slice(&[0, 0]);
    v
}

fn creds() -> PasswordCreds {
    PasswordCreds {
        redirection_guid: b"G\0U\0".to_vec(),
        user_name: utf16z("al"),
        domain: utf16z("D"),
        password: vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01],
    }
}

#[test]
fn capabilities_pdu_octets() {
    let bytes = Capabilities::version_1().encode();
    assert_eq!(bytes, [1, 0, 1, 0, 1, 0, 1, 0]);
    assert_eq!(
        Capabilities::decode(&bytes).unwrap(),
        Capabilities::version_1()
    );
    // Version, PduType, DataType and SupportedVersions each MUST be 1.
    for at in [0, 2, 4, 6] {
        let mut bad = bytes.clone();
        bad[at] = 2;
        assert!(
            matches!(Capabilities::decode(&bad), Err(Error::Invalid(_))),
            "byte {at}"
        );
    }
    assert_eq!(Capabilities::decode(&bytes[..7]), Err(Error::Truncated));
    let mut long = bytes;
    long.push(0);
    assert!(matches!(
        Capabilities::decode(&long),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn password_request_layout_and_round_trip() {
    let req = AuthRequest::Password(creds());
    let bytes = req.encode().unwrap();
    let mut want = vec![1, 0, 2, 0, 1, 0]; // Version, AUTHREQ, PASSWORD_CREDS
    want.extend_from_slice(&[4, 0, b'G', 0, b'U', 0]);
    want.extend_from_slice(&[6, 0, b'a', 0, b'l', 0, 0, 0]);
    want.extend_from_slice(&[4, 0, b'D', 0, 0, 0]);
    want.extend_from_slice(&[5, 0, 0xDE, 0xAD, 0xBE, 0xEF, 0x01]);
    assert_eq!(bytes, want);
    assert_eq!(AuthRequest::decode(&bytes).unwrap(), req);
    // Every strict prefix is incomplete, never a panic or a wrong value.
    for n in 0..bytes.len() {
        assert_eq!(
            AuthRequest::decode(&bytes[..n]),
            Err(Error::Truncated),
            "prefix {n}"
        );
    }
    let mut long = bytes;
    long.push(0);
    assert!(matches!(AuthRequest::decode(&long), Err(Error::Invalid(_))));
}

#[test]
fn auto_reconnect_request_layout_and_round_trip() {
    let req = AuthRequest::AutoReconnect(AutoReconnect {
        session_id: 0x0102_0304,
        cookie: vec![9, 8, 7],
    });
    let bytes = req.encode().unwrap();
    assert_eq!(
        bytes,
        [1, 0, 2, 0, 2, 0, 0x04, 0x03, 0x02, 0x01, 3, 0, 9, 8, 7]
    );
    assert_eq!(AuthRequest::decode(&bytes).unwrap(), req);
    let mut bad = bytes.clone();
    bad[4] = 3; // unknown DataType
    assert!(matches!(AuthRequest::decode(&bad), Err(Error::Invalid(_))));
    bad = bytes;
    bad[2] = 4; // PduType of a response
    assert!(matches!(AuthRequest::decode(&bad), Err(Error::Invalid(_))));
}

#[test]
fn oversize_field_is_refused_not_truncated() {
    let mut c = creds();
    c.password = vec![0; 65536];
    assert_eq!(
        AuthRequest::Password(c).encode(),
        Err(Error::TooLong("RDSTLS Password"))
    );
}

#[test]
fn authentication_response_layout_and_codes() {
    let r = AuthResponse {
        result_code: result::LOGON_FAILURE,
    };
    let bytes = r.encode();
    assert_eq!(bytes, [1, 0, 4, 0, 1, 0, 0x2e, 0x05, 0, 0]);
    assert_eq!(AuthResponse::decode(&bytes).unwrap(), r);
    assert!(!r.is_success());
    assert!(
        AuthResponse {
            result_code: result::SUCCESS
        }
        .is_success()
    );
    for (name, v) in [
        (result::ACCESS_DENIED, 0x5),
        (result::INVALID_LOGON_HOURS, 0x530),
        (result::PASSWORD_EXPIRED, 0x532),
        (result::ACCOUNT_DISABLED, 0x533),
        (result::PASSWORD_MUST_CHANGE, 0x773),
        (result::ACCOUNT_LOCKED_OUT, 0x775),
    ] {
        assert_eq!(name, v);
    }
    let mut bad = bytes.clone();
    bad[2] = 1;
    assert!(matches!(AuthResponse::decode(&bad), Err(Error::Invalid(_))));
    assert_eq!(AuthResponse::decode(&bytes[..9]), Err(Error::Truncated));
}

#[test]
fn client_completes_password_flow_over_split_reads() {
    let mut c = Client::new(Credential::Password(creds()));
    let caps = Capabilities::version_1().encode();
    // The capabilities arrive in two pieces; nothing is sent until they are whole.
    assert_eq!(c.feed(&caps[..3]).unwrap().send, Vec::<Vec<u8>>::new());
    let out = c.feed(&caps[3..]).unwrap();
    assert_eq!(c.state(), State::AwaitResponse);
    assert_eq!(
        out.send,
        vec![AuthRequest::Password(creds()).encode().unwrap()]
    );
    assert_eq!(out.event, None);

    // The response and the first octets of the next layer arrive together.
    let mut tail = AuthResponse {
        result_code: result::SUCCESS,
    }
    .encode();
    tail.extend_from_slice(&[0x03, 0x00, 0x00, 0x0b]);
    let out = c.feed(&tail).unwrap();
    assert_eq!(out.event, Some(Event::Authenticated));
    assert_eq!(c.state(), State::Authenticated);
    assert_eq!(c.take_remaining(), vec![0x03, 0x00, 0x00, 0x0b]);
    // Later octets are held for the next layer too.
    c.feed(&[1, 2]).unwrap();
    assert_eq!(c.take_remaining(), vec![1, 2]);
}

#[test]
fn client_whole_exchange_in_one_read_and_cookie_flow() {
    let cookie = AutoReconnect {
        session_id: 7,
        cookie: vec![0xAA; 28],
    };
    let mut c = Client::new(Credential::AutoReconnect(cookie.clone()));
    let mut all = Capabilities::version_1().encode();
    all.extend_from_slice(
        &AuthResponse {
            result_code: result::SUCCESS,
        }
        .encode(),
    );
    let out = c.feed(&all).unwrap();
    assert_eq!(
        out.send,
        vec![AuthRequest::AutoReconnect(cookie).encode().unwrap()]
    );
    assert_eq!(out.event, Some(Event::Authenticated));
}

#[test]
fn client_reports_refusal_and_stops() {
    let mut c = Client::new(Credential::Password(creds()));
    c.feed(&Capabilities::version_1().encode()).unwrap();
    let out = c
        .feed(
            &AuthResponse {
                result_code: result::PASSWORD_EXPIRED,
            }
            .encode(),
        )
        .unwrap();
    assert_eq!(out.event, Some(Event::Rejected(result::PASSWORD_EXPIRED)));
    assert_eq!(c.state(), State::Rejected(result::PASSWORD_EXPIRED));
}

#[test]
fn client_fails_on_a_bad_server_pdu_and_stays_failed() {
    let mut c = Client::new(Credential::Password(creds()));
    let mut caps = Capabilities::version_1().encode();
    caps[6] = 2; // SupportedVersions other than 1
    assert!(matches!(c.feed(&caps), Err(Error::Invalid(_))));
    assert_eq!(c.state(), State::Failed);
    assert!(c.feed(&[0]).is_err());
    // A response where the capabilities belong is wrong too.
    let mut c = Client::new(Credential::Password(creds()));
    let wrong = AuthResponse { result_code: 0 }.encode();
    assert!(c.feed(&wrong).is_err());
    assert_eq!(c.state(), State::Failed);
}

#[test]
fn no_secret_reaches_debug_output() {
    let c = creds();
    let text = format!("{c:?} {:?}", AuthRequest::Password(c.clone()));
    assert!(text.contains("redacted"));
    assert!(!text.contains("222") && !text.contains("0xde") && !text.contains("DEAD"));
    let a = AutoReconnect {
        session_id: 5,
        cookie: vec![0xC1, 0xC2, 0xC3],
    };
    let text = format!("{a:?}");
    assert!(text.contains("redacted") && !text.contains("193"));
    let client = Client::new(Credential::AutoReconnect(a));
    let text = format!("{client:?}");
    assert!(text.contains("redacted") && !text.contains("193"));
    // The error type names a field, never its content.
    let e = AuthRequest::decode(&[1, 0, 2, 0, 9, 0]).unwrap_err();
    assert!(!format!("{e}").contains('9'));
}

#[test]
fn credential_is_dropped_once_sent() {
    let mut c = Client::new(Credential::Password(creds()));
    assert!(format!("{c:?}").contains("credential: Some"));
    c.feed(&Capabilities::version_1().encode()).unwrap();
    assert!(format!("{c:?}").contains("credential: None"));
}

// ---------------------------------------------------------------------------------------------
// Hostile input where the text is silent (`docs/notes/rdstls.md`, "Hostile input")
// ---------------------------------------------------------------------------------------------

fn requests() -> Vec<(&'static str, Vec<u8>)> {
    let mut big = creds();
    big.user_name = vec![0xAA; 300];
    big.password = vec![0xBB; 1000];
    vec![
        ("password", AuthRequest::Password(creds()).encode().unwrap()),
        (
            "password, big fields",
            AuthRequest::Password(big).encode().unwrap(),
        ),
        (
            "cookie",
            AuthRequest::AutoReconnect(AutoReconnect {
                session_id: 0x0102_0304,
                cookie: vec![0xCC; 28],
            })
            .encode()
            .unwrap(),
        ),
    ]
}

/// Every strict prefix of every PDU is `Truncated` (never another PDU, never a panic), and one
/// octet more than the PDU is refused.
#[test]
fn every_prefix_of_every_pdu_is_truncated_and_a_longer_one_is_refused() {
    for (name, wire) in requests() {
        for cut in 0..wire.len() {
            assert!(
                AuthRequest::decode(&wire[..cut]).is_err(),
                "{name}: prefix {cut} of {}",
                wire.len()
            );
        }
        let mut longer = wire.clone();
        longer.push(0);
        assert_eq!(
            AuthRequest::decode(&longer),
            Err(Error::Invalid("RDSTLS trailing octets")),
            "{name}"
        );
        assert!(AuthRequest::decode(&wire).is_ok(), "{name}");
    }
    let caps = Capabilities::version_1().encode();
    let resp = AuthResponse { result_code: 0 }.encode();
    for cut in 0..caps.len() {
        assert_eq!(Capabilities::decode(&caps[..cut]), Err(Error::Truncated));
    }
    for cut in 0..resp.len() {
        assert_eq!(AuthResponse::decode(&resp[..cut]), Err(Error::Truncated));
    }
    let mut longer = caps.clone();
    longer.push(0);
    assert!(matches!(
        Capabilities::decode(&longer),
        Err(Error::Invalid(_))
    ));
    let mut longer = resp.clone();
    longer.push(0);
    assert!(matches!(
        AuthResponse::decode(&longer),
        Err(Error::Invalid(_))
    ));
}

/// The two request layouts of 2.2.17.2 and 2.2.17.3 carry 16-bit lengths. Each one set to a lie
/// (one more, 0xFFFF, or one fewer) is refused: the field would run past the PDU, or the rest of
/// the PDU would no longer parse to its end. The fields are filled with octets that read as large
/// lengths when misaligned, so a lie cannot land on a valid parse by luck.
#[test]
fn a_length_that_lies_is_refused() {
    let lens_of = |wire: &[u8], kind: &str| -> Vec<usize> {
        // the offsets of the length fields of this layout
        let mut at = if kind == "cookie" { 10 } else { 6 };
        let mut out = Vec::new();
        let n = if kind == "cookie" { 1 } else { 4 };
        for _ in 0..n {
            out.push(at);
            at += 2 + usize::from(u16::from_le_bytes([wire[at], wire[at + 1]]));
        }
        out
    };
    for (name, wire) in requests() {
        let kind = if name == "cookie" {
            "cookie"
        } else {
            "password"
        };
        for off in lens_of(&wire, kind) {
            let len = u16::from_le_bytes([wire[off], wire[off + 1]]);
            let mut lies = vec![len.wrapping_add(1), 0xFFFF, len.wrapping_add(0x100)];
            if len > 0 {
                lies.push(len - 1);
            }
            for lie in lies {
                let mut m = wire.clone();
                m[off..off + 2].copy_from_slice(&lie.to_le_bytes());
                let got = AuthRequest::decode(&m);
                assert!(
                    got.is_err(),
                    "{name}: length at {off} = {lie} (was {len}) gave {got:?}"
                );
            }
        }
    }
    // the header fields lie too
    let wire = AuthRequest::Password(creds()).encode().unwrap();
    for (off, bad) in [(0usize, 2u8), (2, 1), (2, 3), (4, 0), (4, 3)] {
        let mut m = wire.clone();
        m[off] = bad;
        assert!(
            AuthRequest::decode(&m).is_err(),
            "header octet {off} = {bad}"
        );
    }
    // a header octet's high half lying is as bad as its low half
    for off in [1usize, 3, 5] {
        let mut m = wire.clone();
        m[off] = 1;
        assert!(AuthRequest::decode(&m).is_err(), "header octet {off}");
    }
}

/// Every single octet of a Capabilities PDU and of an Authentication Response is checked, except
/// the four of `ResultCode`, which carry any value (the text lists eight and says nothing of the
/// others, so they are kept as received).
#[test]
fn every_octet_of_the_fixed_pdus_is_checked() {
    let caps = Capabilities::version_1().encode();
    for i in 0..caps.len() {
        for flip in [0x01u8, 0x80, 0xFF] {
            let mut m = caps.clone();
            m[i] ^= flip;
            assert!(
                Capabilities::decode(&m).is_err(),
                "capabilities octet {i} ^ {flip:#x}"
            );
        }
    }
    let resp = AuthResponse {
        result_code: result::SUCCESS,
    }
    .encode();
    for i in 0..resp.len() {
        let mut m = resp.clone();
        m[i] ^= 0xFF;
        if (6..10).contains(&i) {
            assert_eq!(
                AuthResponse::decode(&m).unwrap().result_code,
                0xFF << (8 * (i - 6))
            );
        } else {
            assert!(AuthResponse::decode(&m).is_err(), "response octet {i}");
        }
    }
    for code in [
        0,
        5,
        0x52e,
        0x530,
        0x532,
        0x533,
        0x773,
        0x775,
        1,
        0xFFFF_FFFF,
        0x8000_0000,
    ] {
        let r = AuthResponse { result_code: code };
        assert_eq!(AuthResponse::decode(&r.encode()).unwrap(), r);
        assert_eq!(r.is_success(), code == 0);
    }
}

/// The fields the text leaves open (the Unicode forms of `RedirectionGuid`, `UserName` and
/// `Domain`, the terminator, the byte order) are passed through unread: an odd length, no
/// terminator, an unpaired surrogate or a UTF-8 string go out and come back as given, and the
/// largest field of 65 535 octets is carried while one more is refused.
#[test]
fn the_open_fields_are_opaque_octets() {
    let weird = PasswordCreds {
        redirection_guid: vec![0x00],
        user_name: vec![0x00, 0xD8],
        domain: b"ascii".to_vec(),
        password: vec![0xFF; 65535],
    };
    let wire = AuthRequest::Password(weird.clone()).encode().unwrap();
    assert_eq!(
        AuthRequest::decode(&wire).unwrap(),
        AuthRequest::Password(weird)
    );
    let empty = PasswordCreds {
        redirection_guid: vec![],
        user_name: vec![],
        domain: vec![],
        password: vec![],
    };
    let wire = AuthRequest::Password(empty.clone()).encode().unwrap();
    assert_eq!(wire, [1, 0, 2, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        AuthRequest::decode(&wire).unwrap(),
        AuthRequest::Password(empty)
    );
    for field in 0..4 {
        let mut c = creds();
        let f = match field {
            0 => &mut c.redirection_guid,
            1 => &mut c.user_name,
            2 => &mut c.domain,
            _ => &mut c.password,
        };
        *f = vec![0; 65536];
        assert!(
            matches!(AuthRequest::Password(c).encode(), Err(Error::TooLong(_))),
            "field {field}"
        );
    }
    let mut cookie = AutoReconnect {
        session_id: 1,
        cookie: vec![0; 65535],
    };
    assert!(AuthRequest::AutoReconnect(cookie.clone()).encode().is_ok());
    cookie.cookie.push(0);
    assert!(matches!(
        AuthRequest::AutoReconnect(cookie).encode(),
        Err(Error::TooLong(_))
    ));
}

/// The client fed one octet at a time, with a server PDU corrupted at each position in turn: it
/// either finishes the exchange as it would have or fails for good, never panics, and never
/// sends a second request.
#[test]
fn the_client_survives_a_corrupted_server_stream_at_every_position() {
    let mut stream = Capabilities::version_1().encode();
    stream.extend_from_slice(
        &AuthResponse {
            result_code: result::SUCCESS,
        }
        .encode(),
    );
    for i in 0..stream.len() {
        let mut m = stream.clone();
        m[i] ^= 0xFF;
        let mut c = Client::new(Credential::Password(creds()));
        let mut requests_sent = 0;
        let mut failed = false;
        for b in &m {
            let Ok(out) = c.feed(&[*b]) else {
                failed = true;
                break;
            };
            requests_sent += out.send.len();
        }
        assert!(requests_sent <= 1, "octet {i}: {requests_sent} requests");
        if i < 8 {
            assert!(
                failed && c.state() == State::Failed,
                "capabilities octet {i}"
            );
            assert_eq!(
                requests_sent, 0,
                "nothing sent to a server that failed its capabilities"
            );
        } else if i < 14 {
            assert!(failed, "response header octet {i}");
        } else {
            // a corrupted ResultCode is a refusal, not a failure
            assert!(!failed, "result octet {i}");
            assert!(matches!(c.state(), State::Rejected(_)), "octet {i}");
        }
    }
}

#[test]
#[ignore = "not implemented: needs a real server redirection and a TLS stack"]
fn live_redirection_with_a_windows_server() {}
