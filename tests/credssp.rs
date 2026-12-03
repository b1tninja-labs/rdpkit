//! Rows `rdp.credssp` and `rdp.no-credential-leak`.
//!
//! Vectors: MS-NLMP 4.2.1 (common values) and 4.2.4 (NTLMv2 example: NTOWFv2, session base key,
//! responses, encrypted session key, CHALLENGE and AUTHENTICATE dumps), MS-CSSP 4 (the `authInfo`
//! dump), RFC 1320 / 1321 / 2202 for the hash primitives. The TSRequest byte strings in
//! `tsrequest_exact_bytes` were derived by hand from the DER rules, not taken from a specification.

#![allow(clippy::doc_markdown)]

use rdpkit::Error;
use rdpkit::credssp::{
    AuthInputs, AuthenticateMessage, AvPair, ChallengeMessage, Credentials, NegotiateMessage,
    NtlmClient, TsCredentials, TsPasswordCreds, TsRequest, Version, av, compute_mic,
    compute_ntlmv2_response, crypto, encode_av_pairs, flag, ntowf_v2, parse_av_pairs,
};

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

fn to_hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut acc, x| {
        use std::fmt::Write;
        write!(acc, "{x:02x}").unwrap();
        acc
    })
}

/// MS-NLMP 4.2.4.3 CHALLENGE_MESSAGE.
fn spec_challenge() -> Vec<u8> {
    hex("4e 54 4c 4d 53 53 50 00 02 00 00 00 0c 00 0c 00
         38 00 00 00 33 82 8a e2 01 23 45 67 89 ab cd ef
         00 00 00 00 00 00 00 00 24 00 24 00 44 00 00 00
         06 00 70 17 00 00 00 0f 53 00 65 00 72 00 76 00
         65 00 72 00 02 00 0c 00 44 00 6f 00 6d 00 61 00
         69 00 6e 00 01 00 0c 00 53 00 65 00 72 00 76 00
         65 00 72 00 00 00 00 00")
}

/// MS-NLMP 4.2.4.3 AUTHENTICATE_MESSAGE (no MIC; the dump has none).
fn spec_authenticate() -> Vec<u8> {
    hex("4e 54 4c 4d 53 53 50 00 03 00 00 00 18 00 18 00
         6c 00 00 00 54 00 54 00 84 00 00 00 0c 00 0c 00
         48 00 00 00 08 00 08 00 54 00 00 00 10 00 10 00
         5c 00 00 00 10 00 10 00 d8 00 00 00 35 82 88 e2
         05 01 28 0a 00 00 00 0f 44 00 6f 00 6d 00 61 00
         69 00 6e 00 55 00 73 00 65 00 72 00 43 00 4f 00
         4d 00 50 00 55 00 54 00 45 00 52 00 86 c3 50 97
         ac 9c ec 10 25 54 76 4a 57 cc cc 19 aa aa aa aa
         aa aa aa aa 68 cd 0a b8 51 e5 1c 96 aa bc 92 7b
         eb ef 6a 1c 01 01 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 aa aa aa aa aa aa aa aa 00 00 00 00
         02 00 0c 00 44 00 6f 00 6d 00 61 00 69 00 6e 00
         01 00 0c 00 53 00 65 00 72 00 76 00 65 00 72 00
         00 00 00 00 00 00 00 00 c5 da d2 54 4f c9 79 90
         94 ce 1c e9 0b c9 d0 3e")
}

fn spec_credentials() -> Credentials {
    Credentials::new("Domain", "User", "Password")
}

fn spec_inputs() -> AuthInputs {
    AuthInputs {
        client_challenge: [0xaa; 8],
        random_session_key: [0x55; 16],
        current_time: 0,
        // The dump's AUTHENTICATE flags differ from the CHALLENGE flags (see docs/notes/credssp.md).
        flags: Some(0xe288_8235),
        with_mic: false,
    }
}

fn spec_version() -> Version {
    Version {
        major: 5,
        minor: 1,
        build: 0x0a28,
        revision: rdpkit::credssp::NTLMSSP_REVISION_W2K3,
    }
}

// ---- hash primitives -----------------------------------------------------------------------

#[test]
fn md4_rfc1320_vectors() {
    let long = "12345678901234567890123456789012345678901234567890123456789012345678901234567890";
    for (input, want) in [
        ("", "31d6cfe0d16ae931b73c59d7e0c089c0"),
        ("a", "bde52cb31de33e46245e05fbdbd6fb24"),
        ("abc", "a448017aaf21d8525fc10ae87aa6729d"),
        ("message digest", "d9130a8164549fe818874806e1c7014b"),
        (
            "abcdefghijklmnopqrstuvwxyz",
            "d79e1c308aa5bbcdeea8ed63df412da9",
        ),
        (
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            "043f8582f241db351ce627e153e7f0e4",
        ),
        (long, "e33b4ddc9c38f2199c3e7b164fcc0536"),
    ] {
        assert_eq!(
            to_hex(&crypto::md4(input.as_bytes())),
            want,
            "MD4({input:?})"
        );
    }
}

#[test]
fn md5_rfc1321_vectors() {
    let long = "12345678901234567890123456789012345678901234567890123456789012345678901234567890";
    for (input, want) in [
        ("", "d41d8cd98f00b204e9800998ecf8427e"),
        ("a", "0cc175b9c0f1b6a831c399e269772661"),
        ("abc", "900150983cd24fb0d6963f7d28e17f72"),
        ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
        (
            "abcdefghijklmnopqrstuvwxyz",
            "c3fcd3d76192e4007dfb496cca67e13b",
        ),
        (
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            "d174ab98d277d9f5a5611c2c9f419d9f",
        ),
        (long, "57edf4a22be3c955ac49da2e2107b67a"),
    ] {
        assert_eq!(
            to_hex(&crypto::md5(input.as_bytes())),
            want,
            "MD5({input:?})"
        );
    }
}

#[test]
fn hmac_md5_rfc2202_vectors() {
    let cases: [(Vec<u8>, Vec<u8>, &str); 7] = [
        (
            vec![0x0b; 16],
            b"Hi There".to_vec(),
            "9294727a3638bb1c13f48ef8158bfc9d",
        ),
        (
            b"Jefe".to_vec(),
            b"what do ya want for nothing?".to_vec(),
            "750c783e6ab0b503eaa86e310a5db738",
        ),
        (
            vec![0xaa; 16],
            vec![0xdd; 50],
            "56be34521d144c88dbb8c733f0e8b3f6",
        ),
        (
            (1u8..=25).collect(),
            vec![0xcd; 50],
            "697eaf0aca3a3aea3a75164746ffaa79",
        ),
        (
            vec![0x0c; 16],
            b"Test With Truncation".to_vec(),
            "56461ef2342edc00f9bab995690efd4c",
        ),
        (
            vec![0xaa; 80],
            b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(),
            "6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd",
        ),
        (
            vec![0xaa; 80],
            b"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data".to_vec(),
            "6f630fad67cda0ee1fb1f562db3aa53e",
        ),
    ];
    for (i, (key, data, want)) in cases.iter().enumerate() {
        assert_eq!(
            to_hex(&crypto::hmac_md5(key, data)),
            *want,
            "case {}",
            i + 1
        );
    }
}

#[test]
fn rc4_against_ms_nlmp_encrypted_session_key() {
    // MS-NLMP 4.2.4.2.3: RC4(KeyExchangeKey = SessionBaseKey, RandomSessionKey = 0x55 * 16).
    let kx = hex("8d e4 0c ca db c1 4a 82 f1 5c b0 ad 0d e9 5c a3");
    let got = crypto::rc4(&kx, &[0x55; 16]);
    assert_eq!(to_hex(&got), "c5dad2544fc9799094ce1ce90bc9d03e");
    assert_eq!(
        crypto::rc4(&kx, &got),
        vec![0x55; 16],
        "RC4 is an involution"
    );
}

// ---- NTLM v2 -------------------------------------------------------------------------------

#[test]
fn ntowf_v2_and_responses_match_ms_nlmp_4_2_4() {
    let c = spec_credentials();
    assert_eq!(
        to_hex(ntowf_v2(&c).expose()),
        "0c868a403bfd7a93a3001ef22ef02e3f",
        "MS-NLMP 4.2.4.1.1"
    );
    let challenge = ChallengeMessage::decode(&spec_challenge()).unwrap();
    let r = compute_ntlmv2_response(
        &c,
        &challenge.server_challenge,
        &[0xaa; 8],
        0,
        &challenge.target_info,
        false,
    )
    .unwrap();
    assert_eq!(
        to_hex(r.session_base_key.expose()),
        "8de40ccadbc14a82f15cb0ad0de95ca3",
        "MS-NLMP 4.2.4.1.2"
    );
    assert_eq!(
        to_hex(&r.lm_response),
        "86c35097ac9cec102554764a57cccc19aaaaaaaaaaaaaaaa",
        "MS-NLMP 4.2.4.2.1"
    );
    assert_eq!(
        to_hex(&r.nt_response[..16]),
        "68cd0ab851e51c96aabc927bebef6a1c",
        "MS-NLMP 4.2.4.2.2"
    );
    // The `temp` structure of 4.2.4.1.3 is the remainder; the AUTHENTICATE dump carries it whole.
    let auth = spec_authenticate();
    assert_eq!(r.nt_response, auth[0x84..0xd8]);
}

#[test]
fn challenge_and_authenticate_dumps_decode_and_reencode() {
    let ch = ChallengeMessage::decode(&spec_challenge()).unwrap();
    assert_eq!(ch.flags, 0xe28a_8233);
    assert_eq!(
        ch.server_challenge,
        [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]
    );
    assert_eq!(ch.target_name, b"S\0e\0r\0v\0e\0r\0");
    assert_eq!(ch.version, Some(spec_version_challenge()));
    assert_eq!(ch.timestamp().unwrap(), None);
    let pairs = parse_av_pairs(&ch.target_info).unwrap();
    assert_eq!(pairs.len(), 2);
    assert_eq!(pairs[0].id, av::NB_DOMAIN_NAME);
    assert_eq!(pairs[1].id, av::NB_COMPUTER_NAME);
    assert_eq!(encode_av_pairs(&pairs).unwrap(), ch.target_info);
    assert_eq!(ch.encode().unwrap(), spec_challenge());

    let auth = AuthenticateMessage::decode(&spec_authenticate()).unwrap();
    assert_eq!(auth.flags, 0xe288_8235);
    assert_eq!(auth.user, b"U\0s\0e\0r\0");
    assert_eq!(auth.domain, b"D\0o\0m\0a\0i\0n\0");
    assert_eq!(auth.workstation.len(), 16);
    assert_eq!(auth.nt_response.len(), 84);
    assert_eq!(auth.encrypted_session_key.len(), 16);
    assert_eq!(auth.mic, None);
    assert_eq!(auth.version, Some(spec_version()));
    assert_eq!(auth.encode().unwrap(), spec_authenticate());
}

fn spec_version_challenge() -> Version {
    Version {
        major: 6,
        minor: 0,
        build: 0x1770,
        revision: 0x0f,
    }
}

/// Roadmap row `CredSSP negotiation (rung 1)`. The "recorded server" is the CHALLENGE_MESSAGE of
/// MS-NLMP 4.2.4.3, the only server transcript the specifications give. The client must turn it
/// into the AUTHENTICATE_MESSAGE of the same section byte for byte, and the NEGOTIATE and
/// AUTHENTICATE tokens must travel inside a `TSRequest` and come back out unchanged.
#[test]
fn negotiate_with_ntlm_against_recorded_server() {
    let mut client = NtlmClient::new(spec_credentials(), "COMPUTER", Some(spec_version()));

    // Step 1: NEGOTIATE inside the first TSRequest.
    let negotiate = client.negotiate().unwrap();
    let nm = NegotiateMessage::decode(&negotiate).unwrap();
    for f in [
        flag::REQUEST_TARGET,
        flag::NEGOTIATE_NTLM,
        flag::NEGOTIATE_ALWAYS_SIGN,
        flag::NEGOTIATE_UNICODE,
        flag::NEGOTIATE_SIGN,
        flag::NEGOTIATE_KEY_EXCH,
        flag::NEGOTIATE_EXTENDED_SESSIONSECURITY,
    ] {
        assert_ne!(nm.flags & f, 0, "MS-NLMP 3.1.5.1.1 flag {f:#x}");
    }
    assert_eq!(nm.version, Some(spec_version()));
    assert!(nm.domain.is_empty() && nm.workstation.is_empty());
    let mut first = TsRequest::new(6);
    first.nego_tokens = Some(vec![negotiate.clone()]);
    let wire = first.encode().unwrap();
    assert_eq!(
        TsRequest::decode(&wire).unwrap().nego_tokens,
        Some(vec![negotiate])
    );

    // Step 2: the server's CHALLENGE arrives in a TSRequest; the client answers.
    let mut server = TsRequest::new(6);
    server.nego_tokens = Some(vec![spec_challenge()]);
    let received = TsRequest::decode(&server.encode().unwrap()).unwrap();
    let challenge = &received.nego_tokens.unwrap()[0];
    let out = client.authenticate(challenge, &spec_inputs()).unwrap();
    assert_eq!(
        out.message,
        spec_authenticate(),
        "MS-NLMP 4.2.4.3 AUTHENTICATE_MESSAGE"
    );
    assert_eq!(
        to_hex(out.exported_session_key.expose()),
        "55555555555555555555555555555555",
        "RandomSessionKey of 4.2.1 is the exported key when KEY_EXCH is negotiated"
    );

    // Step 3: the AUTHENTICATE goes back in the next TSRequest.
    let mut last = TsRequest::new(6);
    last.nego_tokens = Some(vec![out.message.clone()]);
    last.client_nonce = Some([7; 32]);
    let back = TsRequest::decode(&last.encode().unwrap()).unwrap();
    assert_eq!(back, last);
}

#[test]
fn mic_is_added_and_verifies_when_the_challenge_has_a_timestamp() {
    // Not a specification vector: a structural check of 3.1.5.1.2's MIC rule using the module's
    // own HMAC (itself checked against RFC 2202 above).
    let target_info = encode_av_pairs(&[
        AvPair {
            id: av::NB_DOMAIN_NAME,
            value: b"D\0".to_vec(),
        },
        AvPair {
            id: av::NB_COMPUTER_NAME,
            value: b"S\0".to_vec(),
        },
        AvPair {
            id: av::TIMESTAMP,
            value: 0x01d9_0000_0000_0000u64.to_le_bytes().to_vec(),
        },
    ])
    .unwrap();
    let challenge = ChallengeMessage {
        flags: 0xe28a_8233,
        server_challenge: [9; 8],
        target_name: b"S\0".to_vec(),
        target_info,
        version: Some(spec_version_challenge()),
    }
    .encode()
    .unwrap();
    let mut client = NtlmClient::new(spec_credentials(), "COMPUTER", Some(spec_version()));
    let negotiate = client.negotiate().unwrap();
    let mut inputs = spec_inputs();
    inputs.flags = None;
    inputs.with_mic = true;
    let out = client.authenticate(&challenge, &inputs).unwrap();
    let auth = AuthenticateMessage::decode(&out.message).unwrap();
    assert_eq!(
        auth.lm_response,
        vec![0; 24],
        "Z(24) when MsvAvTimestamp is present"
    );
    let mic = auth.mic.expect("MIC present");
    let mut zeroed = out.message.clone();
    zeroed[72..88].fill(0);
    assert_eq!(
        mic,
        compute_mic(&out.exported_session_key, &negotiate, &challenge, &zeroed)
    );
    // And the timestamp, not the caller's clock, went into the response.
    let ts = 0x01d9_0000_0000_0000u64.to_le_bytes();
    assert_eq!(&auth.nt_response[16 + 8..16 + 16], &ts);

    let mut c2 = NtlmClient::new(spec_credentials(), "COMPUTER", None);
    assert_eq!(
        c2.authenticate(&challenge, &inputs).unwrap_err(),
        Error::Invalid("MIC requested before negotiate")
    );
}

#[test]
fn authenticate_refuses_what_it_does_not_support() {
    let mut client = NtlmClient::new(spec_credentials(), "W", None);
    let mut ch = ChallengeMessage::decode(&spec_challenge()).unwrap();
    ch.flags &= !flag::NEGOTIATE_UNICODE;
    assert_eq!(
        client
            .authenticate(&ch.encode().unwrap(), &spec_inputs())
            .unwrap_err(),
        Error::Unsupported("OEM character set")
    );
    ch.flags |= flag::NEGOTIATE_UNICODE;
    ch.flags &= !flag::NEGOTIATE_TARGET_INFO;
    assert!(matches!(
        client.authenticate(&ch.encode().unwrap(), &spec_inputs()),
        Err(Error::Unsupported(_))
    ));
    assert_eq!(
        client
            .authenticate(&spec_challenge()[..20], &spec_inputs())
            .unwrap_err(),
        Error::Invalid("field outside message")
    );
    assert_eq!(
        client
            .authenticate(&spec_challenge()[..10], &spec_inputs())
            .unwrap_err(),
        Error::Truncated
    );
    let mut anon = NtlmClient::new(Credentials::new("", "", ""), "W", None);
    assert_eq!(
        anon.authenticate(&spec_challenge(), &spec_inputs())
            .unwrap_err(),
        Error::Unsupported("anonymous NTLM")
    );
}

#[test]
fn ntlm_decoders_reject_malformed_input_without_panicking() {
    let good = spec_authenticate();
    for n in 0..good.len() {
        // Every strict prefix must be an error, not a panic.
        assert!(
            AuthenticateMessage::decode(&good[..n]).is_err(),
            "prefix {n}"
        );
    }
    let challenge = spec_challenge();
    for n in 0..challenge.len() {
        assert!(
            ChallengeMessage::decode(&challenge[..n]).is_err(),
            "prefix {n}"
        );
    }
    let mut bad = good.clone();
    bad[0] = b'X';
    assert_eq!(
        AuthenticateMessage::decode(&bad).unwrap_err(),
        Error::Invalid("NTLM signature")
    );
    let mut bad = good;
    bad[8] = 2;
    assert_eq!(
        AuthenticateMessage::decode(&bad).unwrap_err(),
        Error::Invalid("NTLM message type")
    );
    let mut bad = challenge;
    bad[16] = 0xff; // TargetName offset beyond the message
    assert!(ChallengeMessage::decode(&bad).is_err());
}

#[test]
fn negotiate_message_round_trips() {
    let mut m = NegotiateMessage::client_default(Some(spec_version()));
    m.domain = b"DOM".to_vec();
    m.workstation = b"WS".to_vec();
    let bytes = m.encode().unwrap();
    assert_eq!(&bytes[..8], b"NTLMSSP\0");
    let back = NegotiateMessage::decode(&bytes).unwrap();
    assert_eq!(back.domain, b"DOM");
    assert_eq!(back.workstation, b"WS");
    assert_ne!(back.flags & flag::NEGOTIATE_OEM_DOMAIN_SUPPLIED, 0);
    assert_ne!(back.flags & flag::NEGOTIATE_OEM_WORKSTATION_SUPPLIED, 0);
    assert_eq!(back.version, Some(spec_version()));
    let plain = NegotiateMessage::client_default(None).encode().unwrap();
    assert_eq!(plain.len(), 40, "header only when no names are supplied");
}

// ---- DER / MS-CSSP -------------------------------------------------------------------------

#[test]
fn tsrequest_exact_bytes() {
    let mut r = TsRequest::new(6);
    r.nego_tokens = Some(vec![vec![1, 2, 3]]);
    assert_eq!(
        r.encode().unwrap(),
        hex("30 12 a0 03 02 01 06 a1 0b 30 09 30 07 a0 05 04 03 01 02 03")
    );
    let mut e = TsRequest::new(3);
    e.error_code = Some(0xC000_006D);
    let wire = e.encode().unwrap();
    assert_eq!(wire, hex("30 0d a0 03 02 01 03 a4 06 02 04 c0 00 00 6d"));
    assert_eq!(
        TsRequest::decode(&wire).unwrap().error_code,
        Some(0xC000_006D)
    );
}

#[test]
fn tsrequest_round_trips_every_field() {
    let mut r = TsRequest::new(5);
    r.nego_tokens = Some(vec![vec![0; 300], vec![], vec![9; 5]]);
    r.auth_info = Some(vec![1; 200]);
    r.pub_key_auth = Some(vec![2; 20]);
    r.error_code = Some(5);
    r.client_nonce = Some([3; 32]);
    let wire = r.encode().unwrap();
    assert_eq!(TsRequest::decode(&wire).unwrap(), r);
    let bare = TsRequest::new(2);
    assert_eq!(TsRequest::decode(&bare.encode().unwrap()).unwrap(), bare);
    // A version above 6 decodes (MS-CSSP 2.2.1: treat as the newest understood) but is not encoded.
    let hi = hex("30 05 a0 03 02 01 07");
    assert_eq!(TsRequest::decode(&hi).unwrap().version, 7);
    assert_eq!(
        TsRequest::new(7).encode().unwrap_err(),
        Error::Invalid("CredSSP version")
    );
}

#[test]
fn tsrequest_rejects_malformed_der() {
    let good = {
        let mut r = TsRequest::new(6);
        r.nego_tokens = Some(vec![vec![1, 2, 3]]);
        r.encode().unwrap()
    };
    for n in 0..good.len() {
        assert!(TsRequest::decode(&good[..n]).is_err(), "prefix {n}");
    }
    let mut trailing = good.clone();
    trailing.push(0);
    assert_eq!(
        TsRequest::decode(&trailing).unwrap_err(),
        Error::Invalid("trailing data")
    );
    assert_eq!(
        TsRequest::decode(&hex("30 80 a0 03 02 01 06 00 00")).unwrap_err(),
        Error::Invalid("DER indefinite length")
    );
    assert_eq!(
        TsRequest::decode(&hex("30 81 05 a0 03 02 01 06")).unwrap_err(),
        Error::Invalid("DER length not minimal")
    );
    assert_eq!(
        TsRequest::decode(&hex("30 05 a0 03 02 01 01")).unwrap_err(),
        Error::Invalid("CredSSP version")
    );
    assert_eq!(
        TsRequest::decode(&hex("30 06 a0 04 02 02 00 06")).unwrap_err(),
        Error::Invalid("INTEGER not minimal")
    );
    // pubKeyAuth ([3]) before authInfo ([2]) is out of order.
    assert!(TsRequest::decode(&hex("30 0f a0 03 02 01 06 a3 03 04 01 00 a2 03 04 01 00")).is_err());
    // clientNonce must be 32 octets.
    assert_eq!(
        TsRequest::decode(&hex("30 0c a0 03 02 01 06 a5 05 04 03 00 00 00")).unwrap_err(),
        Error::Invalid("clientNonce length")
    );
}

#[test]
fn ts_password_creds_and_credentials_round_trip() {
    let c = Credentials::new("CORP", "alice", "pw");
    let p = TsPasswordCreds::from_credentials(&c);
    let der = p.encode().unwrap();
    assert_eq!(TsPasswordCreds::decode(&der).unwrap(), p);
    assert_eq!(p.user_name, b"a\0l\0i\0c\0e\0");
    let outer = TsCredentials::from_password(&p).unwrap();
    assert_eq!(outer.cred_type, 1);
    let der2 = outer.encode().unwrap();
    let back = TsCredentials::decode(&der2).unwrap();
    assert_eq!(back, outer);
    assert_eq!(TsPasswordCreds::decode(&back.credentials).unwrap(), p);
}

/// MS-CSSP 4: the unencrypted `authInfo` sample (a `TSCredentials` of type 2, smart card).
#[test]
fn ms_cssp_section_4_auth_info_sample() {
    let sample = hex("30 82 01 0f a0 03 02 01 02 a1 82 01 06 04 82 01
         02 30 81 ff a0 1a 04 18 62 00 62 00 62 00 62 00
         62 00 62 00 62 00 62 00 62 00 62 00 62 00 62 00
         a1 81 e0 30 81 dd a0 03 02 01 01 a2 2e 04 2c 4f
         00 4d 00 4e 00 49 00 4b 00 45 00 59 00 20 00 43
         00 61 00 72 00 64 00 4d 00 61 00 6e 00 20 00 33
         00 78 00 32 00 31 00 20 00 30 00 a3 50 04 4e 6c
         00 65 00 2d 00 4d 00 53 00 53 00 6d 00 61 00 72
         00 74 00 63 00 61 00 72 00 64 00 55 00 73 00 65
         00 72 00 2d 00 38 00 62 00 64 00 61 00 30 00 31
         00 39 00 66 00 2d 00 31 00 32 00 36 00 36 00 2d
         00 2d 00 35 00 33 00 32 00 36 00 38 00 a4 54 04
         52 4d 00 69 00 63 00 72 00 6f 00 73 00 6f 00 66
         00 74 00 20 00 42 00 61 00 73 00 65 00 20 00 53
         00 6d 00 61 00 72 00 74 00 20 00 43 00 61 00 72
         00 64 00 20 00 43 00 72 00 79 00 70 00 74 00 6f
         00 20 00 50 00 72 00 6f 00 76 00 69 00 64 00 65
         00 72 00");
    assert_eq!(sample.len(), 275, "'Total Size: 275' in the specification");
    let c = TsCredentials::decode(&sample).unwrap();
    assert_eq!(c.cred_type, 2);
    assert_eq!(
        c.credentials.len(),
        258,
        "creds_len 0x106 is the [1] wrapper, 4 octets larger"
    );
    assert_eq!(c.encode().unwrap(), sample, "DER round trip is byte-exact");
}

// ---- no credential leaks -------------------------------------------------------------------

fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// Whether `text` shows `pw` as text, as a decimal byte list (what `{:?}` of a `Vec<u8>` prints), or
/// as hex, in UTF-8 or UTF-16LE.
fn leaks(text: &str, pw: &str) -> bool {
    let squashed: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let dec = |b: &[u8]| b.iter().map(u8::to_string).collect::<Vec<_>>().join(",");
    let lower = text.to_lowercase();
    text.contains(pw)
        || squashed.contains(&dec(pw.as_bytes()))
        || squashed.contains(&dec(&utf16le(pw)))
        || lower.contains(&to_hex(pw.as_bytes()))
        || lower.contains(&to_hex(&utf16le(pw)))
}

fn both<T: std::fmt::Debug>(v: &T) -> String {
    format!("{v:?}\n{v:#?}")
}

/// Cross-cutting row: no credential in a log or an exception message.
#[test]
#[allow(clippy::too_many_lines)]
fn no_credential_in_logs_or_exceptions() {
    const PW: &str = "Zq9!distinct-PW-4471";
    // The detector must be able to fail, or the assertions below prove nothing.
    assert!(leaks(&format!("{:?}", PW.as_bytes()), PW));
    assert!(leaks(&format!("{:#?}", utf16le(PW)), PW));
    assert!(leaks(&format!("x {PW} y"), PW));
    assert!(leaks(&to_hex(&utf16le(PW)), PW));

    let creds = Credentials::new("CORP", "alice", PW);
    let mut seen: Vec<String> = Vec::new();
    seen.push(both(&creds));
    seen.push(creds.to_string());

    let pwc = TsPasswordCreds::from_credentials(&creds);
    seen.push(both(&pwc));
    let outer = TsCredentials::from_password(&pwc).unwrap();
    seen.push(both(&outer));
    let der = pwc.encode().unwrap();
    // Sanity: the DER itself does hold the password (UTF-16LE), so that is where leaks would come from.
    assert!(
        der.windows(2 * PW.len())
            .any(|w| w == utf16le(PW).as_slice())
    );

    let mut req = TsRequest::new(6);
    req.nego_tokens = Some(vec![der.clone()]);
    req.auth_info = Some(outer.credentials.clone());
    req.pub_key_auth = Some(vec![1, 2, 3]);
    req.client_nonce = Some([0x42; 32]);
    req.error_code = Some(0xC000_006D);
    seen.push(both(&req));

    let mut client = NtlmClient::new(creds.clone(), "COMPUTER", Some(spec_version()));
    seen.push(both(&client));
    let negotiate = client.negotiate().unwrap();
    seen.push(both(&NegotiateMessage::decode(&negotiate).unwrap()));
    seen.push(both(&client));
    let inputs = spec_inputs();
    seen.push(both(&inputs));
    let out = client.authenticate(&spec_challenge(), &inputs).unwrap();
    seen.push(both(&out));
    seen.push(both(&out.exported_session_key));
    let auth = AuthenticateMessage::decode(&out.message).unwrap();
    seen.push(both(&auth));
    seen.push(both(&ChallengeMessage::decode(&spec_challenge()).unwrap()));
    seen.push(both(&ntowf_v2(&creds)));
    let ch = ChallengeMessage::decode(&spec_challenge()).unwrap();
    let resp = compute_ntlmv2_response(
        &creds,
        &ch.server_challenge,
        &[1; 8],
        0,
        &ch.target_info,
        false,
    )
    .unwrap();
    seen.push(both(&resp));
    seen.push(both(&resp.session_base_key));
    // The wire form of the NTLM AUTHENTICATE must not hold the password either (it holds a proof).
    assert!(
        !out.message
            .windows(2 * PW.len())
            .any(|w| w == utf16le(PW).as_slice())
    );

    // Error paths: every failure that runs with the credentials in scope, and every truncation of
    // the password-bearing DER fed back through each decoder.
    let mut errors: Vec<Error> = Vec::new();
    errors.push(client.authenticate(&[0; 12], &inputs).unwrap_err());
    errors.push(
        client
            .authenticate(&spec_challenge()[..30], &inputs)
            .unwrap_err(),
    );
    let mut oem = ch.clone();
    oem.flags &= !flag::NEGOTIATE_UNICODE;
    errors.push(
        client
            .authenticate(&oem.encode().unwrap(), &inputs)
            .unwrap_err(),
    );
    let mut need_negotiate = NtlmClient::new(creds.clone(), "W", None);
    let mut mic_inputs = spec_inputs();
    mic_inputs.with_mic = true;
    errors.push(
        need_negotiate
            .authenticate(&spec_challenge(), &mic_inputs)
            .unwrap_err(),
    );
    errors.push(
        NtlmClient::new(Credentials::new("", "", ""), "W", None)
            .authenticate(&spec_challenge(), &inputs)
            .unwrap_err(),
    );
    for n in 0..der.len() {
        errors.push(TsRequest::decode(&der[..n]).unwrap_err());
        errors.push(TsCredentials::decode(&der[..n]).unwrap_err());
        errors.push(TsPasswordCreds::decode(&der[..n]).unwrap_err());
        errors.push(AuthenticateMessage::decode(&der[..n]).unwrap_err());
        errors.push(ChallengeMessage::decode(&der[..n]).unwrap_err());
    }
    errors.push(TsRequest::decode(&der).unwrap_err()); // a TSPasswordCreds is not a TSRequest
    errors.push(NegotiateMessage::decode(&der).unwrap_err());
    assert!(errors.len() > 100);
    for e in &errors {
        seen.push(format!("{e}"));
        seen.push(both(e));
    }

    for (i, text) in seen.iter().enumerate() {
        assert!(!leaks(text, PW), "output #{i} leaks the password: {text}");
        assert!(
            !text.contains("distinct-PW"),
            "output #{i} holds a fragment of the password"
        );
    }
    // Redaction is visible, not just absent.
    assert!(seen[0].contains("<redacted>"));
    assert!(seen[1].contains("redacted"));
}

#[test]
#[ignore = "not implemented: NTLM sign/seal, pubKeyAuth and authInfo, SPNEGO, CredSSP state machine"]
fn credssp_exchange_with_sealed_pub_key_auth() {}
