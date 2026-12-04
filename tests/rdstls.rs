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

#[test]
#[ignore = "not implemented: needs a real server redirection and a TLS stack"]
fn live_redirection_with_a_windows_server() {}

#[test]
#[ignore = "not implemented: Session does not select PROTOCOL_RDSTLS or run this client after the TLS handshake"]
fn session_wiring_for_protocol_rdstls() {}
