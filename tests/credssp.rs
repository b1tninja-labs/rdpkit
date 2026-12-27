//! Rows `rdp.credssp` and `rdp.no-credential-leak`.
//!
//! Vectors: MS-NLMP 4.2.1 (common values) and 4.2.4 (NTLMv2 example: NTOWFv2, session base key,
//! responses, encrypted session key, CHALLENGE and AUTHENTICATE dumps), MS-CSSP 4 (the `authInfo`
//! dump), RFC 1320 / 1321 / 2202 for the hash primitives. The TSRequest byte strings in
//! `tsrequest_exact_bytes` were derived by hand from the DER rules, not taken from a specification.

#![allow(clippy::doc_markdown)]

use rdpkit::Error;
use rdpkit::credssp::{
    AuthInputs, AuthenticateMessage, AvPair, ChallengeMessage, CredSsp, CredSspConfig, Credentials,
    NegotiateMessage, NtlmClient, NtlmPolicy, NtlmSession, Role, SecretKey, TsCredentials,
    TsPasswordCreds, TsRequest, Version, av, channel_bindings_hash, client_binding_hash,
    compute_mic, compute_ntlmv2_response, crypto, encode_av_pairs, flag, gss_channel_bindings,
    ntowf_v2, parse_av_pairs, public_key_plus_one, seal_key, server_binding_hash, sign_key,
    subject_public_key, try_public_key_plus_one,
};
use rdpkit::spnego::{
    NegState, NegTokenResp, NegotiationToken, OID_KERBEROS_V5, OID_NTLM,
    decode_initial_context_token, decode_negotiation_token,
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

    // Session security and the CredSSP state machine, at every stage, with the password in scope.
    let rsk = SecretKey::new([0x55; 16]);
    seen.push(both(&seal_key(0xe288_8235, &rsk, Role::Client)));
    seen.push(both(&sign_key(0xe288_8235, &rsk, Role::Client)));
    seen.push(both(&crypto::Rc4::new(&[1, 2, 3])));
    let mut session = NtlmSession::new(&rsk, 0xe288_8235, Role::Client).unwrap();
    seen.push(both(&session));
    let sealed = session.seal_message(&der).unwrap();
    seen.push(both(&session));
    let mut errors2: Vec<Error> = vec![session.unseal_message(&sealed).unwrap_err()];
    errors2.push(session.unseal_message(&sealed[..4]).unwrap_err());
    let key = fake_public_key();
    let mut cs = CredSsp::new(CredSspConfig {
        credentials: creds.clone(),
        ..cs_config(6, &key)
    })
    .unwrap();
    seen.push(both(&cs));
    cs.start().unwrap();
    seen.push(both(&cs));
    let mut sp = CredSsp::new(CredSspConfig {
        credentials: creds.clone(),
        ..cs_config(6, &key)
    })
    .unwrap()
    .with_spnego(true);
    sp.start().unwrap();
    seen.push(both(&sp));
    let mut sp_chal = TsRequest::new(6);
    sp_chal.nego_tokens = Some(vec![spec_challenge()]);
    errors2.push(sp.receive(&sp_chal.encode().unwrap()).unwrap_err());
    seen.push(both(&sp));
    let mut chal_req = TsRequest::new(6);
    chal_req.nego_tokens = Some(vec![spec_challenge()]);
    let second = cs.receive(&chal_req.encode().unwrap()).unwrap();
    seen.push(both(&cs));
    // The sealed pubKeyAuth leaves with the AUTHENTICATE, never with the password.
    assert!(!leaks(&to_hex(&second), PW));
    let mut bad = TsRequest::new(6);
    bad.pub_key_auth = Some(vec![0; 40]);
    errors2.push(cs.receive(&bad.encode().unwrap()).unwrap_err());
    errors2.push(cs.receive(&bad.encode().unwrap()).unwrap_err());
    seen.push(both(&cs));
    let mut cs = CredSsp::new(CredSspConfig {
        credentials: creds.clone(),
        ..cs_config(6, &key)
    })
    .unwrap();
    cs.start().unwrap();
    let mut e = TsRequest::new(6);
    e.error_code = Some(0xC000_006D);
    errors2.push(cs.receive(&e.encode().unwrap()).unwrap_err());
    for e in &errors2 {
        seen.push(format!("{e}"));
        seen.push(both(e));
    }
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

// ---- SHA-256 and CRC-32 ----------------------------------------------------------------------

/// RFC 6234 section 8.5 SHA-256 test vectors 1 to 4 and 6 (the bit-length vectors 5, 7 to 10 need
/// partial-byte input, which `sha256` does not take).
#[test]
fn sha256_rfc6234_vectors() {
    let d = |m: &[u8]| to_hex(&crypto::sha256(m)).to_uppercase();
    assert_eq!(
        d(b"abc"),
        "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"
    );
    assert_eq!(
        d(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248D6A61D20638B8E5C026930C3E6039A33CE45964FF2167F6ECEDD419DB06C1"
    );
    assert_eq!(
        d(&vec![b'a'; 1_000_000]),
        "CDC76E5C9914FB9281A1C7E284D73E67F1809A48A497200E046D39CCC7112CD0"
    );
    let t4 = "01234567012345670123456701234567".repeat(2).repeat(10);
    assert_eq!(
        d(t4.as_bytes()),
        "594847328451BDFA85056225462CC1D867D877FB388DF0CE35F25AB5562BFBB5"
    );
    assert_eq!(
        d(&[0x19]),
        "68AA2E2EE5DFF96E3355E6C7EE373E3D6A4E17F75F9518D843709C0C9BC3E3D4"
    );
    // Padding boundaries (55, 56, 63, 64 octets) must not panic and must differ.
    let mut seen = Vec::new();
    for n in [0usize, 55, 56, 63, 64, 65] {
        seen.push(crypto::sha256(&vec![0x61; n]));
    }
    for i in 0..seen.len() {
        for j in 0..i {
            assert_ne!(seen[i], seen[j]);
        }
    }
}

// ---- NTLM sealing: MS-NLMP 3.4 and the 4.2.x GSS_WrapEx vectors ------------------------------------

/// "Plaintext" in UTF-16LE, the plaintext of 4.2.2.4, 4.2.3.4 and 4.2.4.4.
fn wrap_plaintext() -> Vec<u8> {
    hex("50 00 6c 00 61 00 69 00 6e 00 74 00 65 00 78 00 74 00")
}

/// MS-NLMP 4.2.4.4: NTLMv2 with key exchange, 128-bit, extended session security.
#[test]
fn ntlm_seal_ms_nlmp_4_2_4_4() {
    let rsk = SecretKey::new([0x55; 16]);
    let flags = 0xe288_8235; // the AUTHENTICATE flags of 4.2.4.3
    assert_eq!(
        to_hex(seal_key(flags, &rsk, Role::Client).expose()),
        "59f600973cc4960a25480a7c196e4c58",
        "SEALKEY"
    );
    assert_eq!(
        to_hex(sign_key(flags, &rsk, Role::Client).unwrap().expose()),
        "4788dc861b4782f35d43fd98fe1a2d39",
        "SIGNKEY"
    );
    let mut client = NtlmSession::new(&rsk, flags, Role::Client).unwrap();
    let (sig, ct) = client.seal(&wrap_plaintext()).unwrap();
    assert_eq!(to_hex(&ct), "54e50165bf1936dc996020c1811b0f06fb5f");
    assert_eq!(to_hex(&sig), "010000007fb38ec5c55d497600000000");

    // The server opens it with the server-side handles, then answers; sequence numbers advance.
    let mut server = NtlmSession::new(&rsk, flags, Role::Server).unwrap();
    assert_eq!(server.unseal(&sig, &ct).unwrap(), wrap_plaintext());
    let reply = server.seal_message(b"second").unwrap();
    assert_eq!(client.unseal_message(&reply).unwrap(), b"second");
    let (sig2, ct2) = client.seal(b"third").unwrap();
    assert_eq!(&sig2[12..], &[1, 0, 0, 0], "client sequence number is 1");
    assert_eq!(server.unseal(&sig2, &ct2).unwrap(), b"third");
}

/// MS-NLMP 4.2.3.4: extended session security, 56-bit, no key exchange (checksum not encrypted).
/// The vector's keys follow from the key exchange key `eb93...`, not from the `RandomSessionKey`
/// the page names; see `docs/notes/credssp.md`.
#[test]
fn ntlm_seal_ms_nlmp_4_2_3_4() {
    let kxkey = SecretKey::new([
        0xeb, 0x93, 0x42, 0x9a, 0x8b, 0xd9, 0x52, 0xf8, 0xb8, 0x9c, 0x55, 0xb8, 0x7f, 0x47, 0x5e,
        0xdc,
    ]);
    let flags = flag::NEGOTIATE_EXTENDED_SESSIONSECURITY
        | flag::NEGOTIATE_56
        | flag::NEGOTIATE_SEAL
        | flag::NEGOTIATE_SIGN
        | flag::NEGOTIATE_UNICODE;
    assert_eq!(
        to_hex(seal_key(flags, &kxkey, Role::Client).expose()),
        "04dd7f014d8504d265a25cc86a3a7c06"
    );
    assert_eq!(
        to_hex(sign_key(flags, &kxkey, Role::Client).unwrap().expose()),
        "60e799be5c72fc92922ae8ebe961fb8d"
    );
    let mut s = NtlmSession::new(&kxkey, flags, Role::Client).unwrap();
    let (sig, ct) = s.seal(&wrap_plaintext()).unwrap();
    assert_eq!(to_hex(&ct), "a02372f6530273f3aa1eb90190ce5200c99d");
    assert_eq!(to_hex(&sig), "01000000ff2aeb52f681793a00000000");
}

/// MS-NLMP 4.2.2.4: no extended session security, CRC-32 and the RC4-encrypted pad, checksum and
/// sequence number. The page does not give the sealing key or the flags; the 16-octet
/// `RandomSessionKey` as sealing key (no `LM_KEY`, so SEALKEY's last branch) reproduces every
/// printed value, which is how the key was identified.
#[test]
fn ntlm_seal_ms_nlmp_4_2_2_4_without_extended_session_security() {
    assert_eq!(
        to_hex(&crypto::crc32(&wrap_plaintext()).to_le_bytes()),
        "7d84aa93",
        "CRC32(Message)"
    );
    let rsk = SecretKey::new([0x55; 16]);
    let flags = flag::NEGOTIATE_SEAL | flag::NEGOTIATE_SIGN;
    assert!(sign_key(flags, &rsk, Role::Client).is_none());
    let mut s = NtlmSession::new(&rsk, flags, Role::Client).unwrap();
    let (sig, ct) = s.seal(&wrap_plaintext()).unwrap();
    assert_eq!(to_hex(&ct), "56fe04d861f9319af0d7238a2e3b4d457fb8");
    assert_eq!(
        to_hex(&sig),
        "0100000045c844e509dcd1df2e459d36",
        "assembled signature of 4.2.2.4"
    );
    // Half duplex: the single handle serves both directions, so a peer in the same state opens it.
    let mut peer = NtlmSession::new(&rsk, flags, Role::Server).unwrap();
    assert_eq!(peer.unseal(&sig, &ct).unwrap(), wrap_plaintext());
}

/// The two non-vector `SEALKEY` branches (LM key, 56 and 40 bit) by their stated constants.
#[test]
fn seal_key_branches_follow_ms_nlmp_3_4_5_3() {
    let k = SecretKey::new(core::array::from_fn(|i| u8::try_from(i).unwrap()));
    let lm56 = seal_key(
        flag::NEGOTIATE_LM_KEY | flag::NEGOTIATE_56,
        &k,
        Role::Client,
    );
    assert_eq!(to_hex(lm56.expose()), "00010203040506a0");
    let lm40 = seal_key(flag::NEGOTIATE_LM_KEY, &k, Role::Client);
    assert_eq!(to_hex(lm40.expose()), "0001020304e538b0");
    // ESS 40-bit uses the first 5 octets: differs from the 56-bit key.
    let e = flag::NEGOTIATE_EXTENDED_SESSIONSECURITY;
    assert_ne!(
        seal_key(e, &k, Role::Client).expose(),
        seal_key(e | flag::NEGOTIATE_56, &k, Role::Client).expose()
    );
    assert_ne!(
        seal_key(e, &k, Role::Client).expose(),
        seal_key(e, &k, Role::Server).expose()
    );
}

#[test]
fn ntlm_session_rejects_tampering_replay_and_unsupported_modes() {
    let rsk = SecretKey::new([0x55; 16]);
    let flags = 0xe288_8235;
    let mut c = NtlmSession::new(&rsk, flags, Role::Client).unwrap();
    let mut s = NtlmSession::new(&rsk, flags, Role::Server).unwrap();
    let m1 = c.seal_message(b"one").unwrap();
    let m2 = c.seal_message(b"two").unwrap();
    // Flip a ciphertext bit: the signature check must fail.
    let mut bad = m1.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(
        s.unseal_message(&bad),
        Err(Error::Invalid("NTLM message signature"))
    );
    // A fresh server: out-of-order delivery (message 2 first) fails on the sequence number.
    let mut s = NtlmSession::new(&rsk, flags, Role::Server).unwrap();
    assert!(s.unseal_message(&m2).is_err());
    // Reflecting the client's own message back at the client fails (wrong direction keys).
    let mut c2 = NtlmSession::new(&rsk, flags, Role::Client).unwrap();
    assert!(c2.unseal_message(&m1).is_err());
    assert_eq!(c2.unseal_message(&m1[..15]), Err(Error::Truncated));
    assert!(matches!(
        NtlmSession::new(&rsk, flags | flag::NEGOTIATE_DATAGRAM, Role::Client),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        NtlmSession::new(&rsk, flag::NEGOTIATE_UNICODE, Role::Client),
        Err(Error::Unsupported(_))
    ));
    let mut sign_only = NtlmSession::new(
        &rsk,
        flag::NEGOTIATE_SIGN | flag::NEGOTIATE_EXTENDED_SESSIONSECURITY,
        Role::Client,
    )
    .unwrap();
    assert!(matches!(sign_only.seal(b"x"), Err(Error::Unsupported(_))));
    assert_eq!(sign_only.sign(b"x")[..4], [1, 0, 0, 0]);
}

// ---- pubKeyAuth values and the client state machine -------------------------------------------

/// A stand-in `SubjectPublicKey`: 270 octets starting with a SEQUENCE tag, like an RSA-2048 key.
fn fake_public_key() -> Vec<u8> {
    let mut k = vec![0x30, 0x82, 0x01, 0x0a];
    k.extend((0..266u16).map(|i| u8::try_from(i % 251).unwrap()));
    k
}

#[test]
fn binding_hashes_include_the_nul_and_order_magic_nonce_key() {
    // No specification vector exists for these (MS-CSSP 3.1.5 gives no sample); this checks the
    // construction against an independent concatenation, including the terminator.
    let nonce = [9u8; 32];
    let key = fake_public_key();
    let mut m = b"CredSSP Client-To-Server Binding Hash\0".to_vec();
    assert_eq!(m.len(), 38);
    m.extend_from_slice(&nonce);
    m.extend_from_slice(&key);
    assert_eq!(client_binding_hash(&nonce, &key), crypto::sha256(&m));
    let mut m2 = b"CredSSP Server-To-Client Binding Hash\0".to_vec();
    m2.extend_from_slice(&nonce);
    m2.extend_from_slice(&key);
    assert_eq!(server_binding_hash(&nonce, &key), crypto::sha256(&m2));
    assert_ne!(
        client_binding_hash(&nonce, &key),
        server_binding_hash(&nonce, &key)
    );
    // Without the NUL the digest would differ.
    let mut no_nul = b"CredSSP Client-To-Server Binding Hash".to_vec();
    no_nul.extend_from_slice(&nonce);
    no_nul.extend_from_slice(&key);
    assert_ne!(client_binding_hash(&nonce, &key), crypto::sha256(&no_nul));
    // Version 2 to 4: first octet plus one, rest untouched.
    let p = public_key_plus_one(&key);
    assert_eq!(p[0], 0x31);
    assert_eq!(p[1..], key[1..]);
    assert_eq!(public_key_plus_one(&[]), Vec::<u8>::new());
}

#[test]
fn plus_one_is_the_first_octet_without_carry_and_refuses_ff() {
    // MS-CSSP 3.1.5 step 4: "adds 1 to the first byte". Not a big-endian integer: a carry would
    // change the second octet when the first is 0x30 and the second 0xff.
    let k = [0x30, 0xff, 0xff, 0x01];
    assert_eq!(
        try_public_key_plus_one(&k).unwrap(),
        [0x31, 0xff, 0xff, 0x01]
    );
    // 0xff has no defined sum: refused, not wrapped to 0x00 and not carried.
    assert!(try_public_key_plus_one(&[0xff, 0x01]).is_err());
    assert!(try_public_key_plus_one(&[]).is_err());
    assert_eq!(try_public_key_plus_one(&[0xfe]).unwrap(), [0xff]);
    // The state machine refuses such a key up front, at every version.
    for v in [2, 4, 6] {
        assert!(matches!(
            CredSsp::new(cs_config(v, &[0xff, 1, 2])),
            Err(Error::Invalid(_))
        ));
    }
}

#[test]
fn the_binding_covers_the_bit_string_contents_not_the_element() {
    let key = fake_public_key();
    let mut spki = vec![0x30, 0x82, 0x01, 0x18, 0x30, 0x03, 0x06, 0x01, 0x00];
    spki.extend_from_slice(&[0x03, 0x82, 0x01, 0x0f, 0x00]);
    spki.extend_from_slice(&key);
    let spk = subject_public_key(&spki).unwrap();
    // The hash input starts at the SEQUENCE of the key, not at the BIT STRING tag (0x03), its
    // length or the unused-bits octet (0x00).
    assert_eq!(spk[0], 0x30);
    assert_eq!(spk.len(), 270);
    let element = &spki[9..];
    assert_ne!(
        client_binding_hash(&[1; 32], spk),
        client_binding_hash(&[1; 32], element)
    );
    // And the exchange sends the hash of the contents, with the nonce in the same request.
    let mut c = CredSsp::new(cs_config(6, spk)).unwrap();
    c.start().unwrap();
    let mut ch = TsRequest::new(6);
    ch.nego_tokens = Some(vec![spec_challenge()]);
    let t = TsRequest::decode(&c.receive(&ch.encode().unwrap()).unwrap()).unwrap();
    assert_eq!(t.client_nonce, Some([0x42; 32]));
    let mut server =
        NtlmSession::new(&SecretKey::new([0x55; 16]), 0xe288_8235, Role::Server).unwrap();
    let got = server
        .unseal_message(t.pub_key_auth.as_ref().unwrap())
        .unwrap();
    assert_eq!(got, client_binding_hash(&[0x42; 32], spk));
    assert_ne!(got, client_binding_hash(&[0x42; 32], element));
}

#[test]
fn error_code_aborts_at_every_version_and_nonce_follows_the_negotiated_version() {
    // MS-CSSP 2.2.1 lists versions 3, 4 and 6 for errorCode, 3.1.5 says "3 or greater"; the client
    // aborts on a present errorCode whatever the version.
    let key = fake_public_key();
    for v in [2, 3, 4, 5, 6] {
        let mut c = CredSsp::new(cs_config(v, &key)).unwrap();
        c.start().unwrap();
        let mut e = TsRequest::new(v);
        e.error_code = Some(0xC000_0001);
        assert!(c.receive(&e.encode().unwrap()).is_err());
        assert_eq!(c.server_error(), Some(0xC000_0001));
    }
    // clientNonce only when the negotiated (minimum) version is 5 or higher.
    for (cv, sv, nonce) in [(6, 4, false), (6, 5, true), (4, 6, false), (5, 6, true)] {
        let mut c = CredSsp::new(cs_config(cv, &key)).unwrap();
        c.start().unwrap();
        let mut ch = TsRequest::new(sv);
        ch.nego_tokens = Some(vec![spec_challenge()]);
        let t = TsRequest::decode(&c.receive(&ch.encode().unwrap()).unwrap()).unwrap();
        assert_eq!(t.client_nonce.is_some(), nonce, "client {cv}, server {sv}");
    }
}

#[test]
fn subject_public_key_is_the_bit_string_contents() {
    let key = fake_public_key();
    let mut bits = vec![0x00];
    bits.extend_from_slice(&key);
    let mut body = vec![0x30, 0x03, 0x06, 0x01, 0x00]; // an AlgorithmIdentifier, content irrelevant
    body.extend_from_slice(&[0x03, 0x82, 0x01, 0x0f]);
    body.extend_from_slice(&bits);
    let mut spki = vec![0x30, 0x82, 0x01, 0x18];
    spki.extend_from_slice(&body);
    assert_eq!(subject_public_key(&spki).unwrap(), key.as_slice());
    let mut unused = spki.clone();
    unused[4 + 5 + 4] = 3;
    assert!(subject_public_key(&unused).is_err());
    assert!(subject_public_key(&spki[..40]).is_err());
    assert!(subject_public_key(&[]).is_err());
}

fn cs_config(version: u32, key: &[u8]) -> CredSspConfig {
    CredSspConfig {
        version,
        credentials: spec_credentials(),
        workstation: "COMPUTER".into(),
        ntlm_version: Some(spec_version()),
        server_public_key: key.to_vec(),
        client_nonce: [0x42; 32],
        auth_inputs: spec_inputs(),
    }
}

/// A server for the tests: it has the MS-NLMP 4.2.4.3 CHALLENGE and the 4.2.1 session key, so the
/// whole exchange is deterministic and the NTLM leg is checked against the specification dump.
fn run_exchange(version: u32, server_version: u32) -> (CredSsp, Vec<Vec<u8>>) {
    let key = fake_public_key();
    let mut client = CredSsp::new(cs_config(version, &key)).unwrap();
    let mut wire = Vec::new();

    let first = client.start().unwrap();
    let t = TsRequest::decode(&first).unwrap();
    assert_eq!(t.version, version);
    assert!(t.pub_key_auth.is_none() && t.auth_info.is_none() && t.client_nonce.is_none());
    NegotiateMessage::decode(&t.nego_tokens.unwrap()[0]).unwrap();
    wire.push(first);

    let mut challenge = TsRequest::new(server_version);
    challenge.nego_tokens = Some(vec![spec_challenge()]);
    let second = client.receive(&challenge.encode().unwrap()).unwrap();
    let t = TsRequest::decode(&second).unwrap();
    let negotiated = version.min(server_version);
    assert_eq!(t.version, negotiated);
    assert_eq!(
        t.nego_tokens.as_ref().unwrap()[0],
        spec_authenticate(),
        "AUTHENTICATE of MS-NLMP 4.2.4.3"
    );
    assert_eq!(t.client_nonce.is_some(), negotiated >= 5);
    assert!(t.auth_info.is_none() && t.error_code.is_none());
    wire.push(second);

    // The server side: same session key and flags as the AUTHENTICATE dump.
    let rsk = SecretKey::new([0x55; 16]);
    let mut server = NtlmSession::new(&rsk, 0xe288_8235, Role::Server).unwrap();
    let got = server
        .unseal_message(t.pub_key_auth.as_ref().unwrap())
        .unwrap();
    if negotiated >= 5 {
        assert_eq!(got, client_binding_hash(&[0x42; 32], &key));
    } else {
        assert_eq!(got, key, "version 2 to 4 sends the public key itself");
    }
    let mut reply = TsRequest::new(server_version);
    let answer = if negotiated >= 5 {
        server_binding_hash(&[0x42; 32], &key).to_vec()
    } else {
        public_key_plus_one(&key)
    };
    reply.pub_key_auth = Some(server.seal_message(&answer).unwrap());
    let third = client.receive(&reply.encode().unwrap()).unwrap();
    assert!(client.is_complete());
    let t = TsRequest::decode(&third).unwrap();
    assert!(t.nego_tokens.is_none() && t.pub_key_auth.is_none());
    let creds = server.unseal_message(&t.auth_info.unwrap()).unwrap();
    let tsc = TsCredentials::decode(&creds).unwrap();
    assert_eq!(tsc.cred_type, 1);
    let pw = TsPasswordCreds::decode(&tsc.credentials).unwrap();
    assert_eq!(pw, TsPasswordCreds::from_credentials(&spec_credentials()));
    wire.push(third);
    (client, wire)
}

/// Roadmap row `CredSSP exchange beyond the NTLM leg`: NTLM signing and sealing, the
/// `pubKeyAuth` and `authInfo` ciphertexts, the version 5/6 binding hash and the state machine,
/// driven against a test server built from the same primitives and the MS-NLMP 4.2.4.3
/// CHALLENGE. The NTLM leg and the sealing primitive are checked against the specification
/// vectors; the `pubKeyAuth` / `authInfo` ciphertexts have no specification vector, so they are
/// checked by an independent peer (the server side of [`NtlmSession`]) opening them.
#[test]
fn credssp_exchange_with_sealed_pub_key_auth() {
    for (client_v, server_v) in [(6, 6), (5, 5), (6, 4), (4, 4), (3, 6), (2, 2)] {
        let (client, wire) = run_exchange(client_v, server_v);
        assert_eq!(client.negotiated_version(), client_v.min(server_v));
        assert_eq!(wire.len(), 3);
        // The password never appears unencrypted on the wire.
        for w in &wire {
            assert!(!w.windows(16).any(|x| x == utf16le("Password").as_slice()));
        }
    }
}

#[test]
fn credssp_client_rejects_bad_servers() {
    let key = fake_public_key();
    // A server errorCode ends the exchange at once and is readable.
    let mut c = CredSsp::new(cs_config(6, &key)).unwrap();
    c.start().unwrap();
    let mut e = TsRequest::new(6);
    e.error_code = Some(0xC000_006D);
    assert_eq!(
        c.receive(&e.encode().unwrap()),
        Err(Error::Invalid("server errorCode"))
    );
    assert_eq!(c.server_error(), Some(0xC000_006D));
    assert!(!c.is_complete());
    assert!(c.receive(&e.encode().unwrap()).is_err(), "failed is final");

    // State order: receive before start, start twice.
    let mut c = CredSsp::new(cs_config(6, &key)).unwrap();
    assert!(c.receive(&[0x30, 0]).is_err());
    let mut c = CredSsp::new(cs_config(6, &key)).unwrap();
    c.start().unwrap();
    assert!(c.start().is_err());

    // Missing or extra tokens, garbage.
    let mut c = CredSsp::new(cs_config(6, &key)).unwrap();
    c.start().unwrap();
    assert!(c.receive(&TsRequest::new(6).encode().unwrap()).is_err());
    let mut c = CredSsp::new(cs_config(6, &key)).unwrap();
    c.start().unwrap();
    assert!(c.receive(&[1, 2, 3]).is_err());

    // A wrong binding hash, a tampered ciphertext and a reflected client message are refused.
    for case in 0..3 {
        let mut c = CredSsp::new(cs_config(6, &key)).unwrap();
        c.start().unwrap();
        let mut ch = TsRequest::new(6);
        ch.nego_tokens = Some(vec![spec_challenge()]);
        let second = TsRequest::decode(&c.receive(&ch.encode().unwrap()).unwrap()).unwrap();
        let rsk = SecretKey::new([0x55; 16]);
        let mut server = NtlmSession::new(&rsk, 0xe288_8235, Role::Server).unwrap();
        let mut reply = TsRequest::new(6);
        reply.pub_key_auth = Some(match case {
            0 => server
                .seal_message(&server_binding_hash(&[0x43; 32], &key))
                .unwrap(),
            1 => {
                let mut m = server
                    .seal_message(&server_binding_hash(&[0x42; 32], &key))
                    .unwrap();
                m[20] ^= 0x80;
                m
            }
            _ => second.pub_key_auth.clone().unwrap(),
        });
        assert!(c.receive(&reply.encode().unwrap()).is_err(), "case {case}");
        assert!(!c.is_complete());
    }

    // Constructor checks.
    assert!(CredSsp::new(cs_config(1, &key)).is_err());
    assert!(CredSsp::new(cs_config(7, &key)).is_err());
    assert!(CredSsp::new(cs_config(6, &[])).is_err());
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Spnego {
    Good,
    NoClosingMic,
    BadClosingMic,
    ClosingReject,
    NoClosingToken,
    BareChallenge,
    ChallengeWrongMech,
}

/// A test server speaking SPNEGO around the MS-NLMP 4.2.4.3 CHALLENGE. Returns the client's final
/// result and, for `Good`, checks every wire message on the way.
#[allow(clippy::too_many_lines)]
fn run_spnego(version: u32, case: Spnego) -> Result<CredSsp, Error> {
    let key = fake_public_key();
    let mut client = CredSsp::new(cs_config(version, &key))
        .unwrap()
        .with_spnego(true);
    let first = TsRequest::decode(&client.start().unwrap()).unwrap();
    let init = decode_initial_context_token(&first.nego_tokens.unwrap()[0]).unwrap();
    assert_eq!(init.mech_types, vec![OID_NTLM.to_vec()]);
    assert!(init.req_flags.is_none() && init.mech_list_mic.is_none());
    NegotiateMessage::decode(init.mech_token.as_ref().unwrap()).unwrap();
    let mech_list = init.mech_list_der().unwrap();
    assert_eq!(mech_list, hex("30 0c 06 0a 2b 06 01 04 01 82 37 02 02 0a"));

    let mut challenge = TsRequest::new(version);
    let resp = NegTokenResp {
        neg_state: Some(NegState::AcceptIncomplete),
        supported_mech: Some(if case == Spnego::ChallengeWrongMech {
            OID_KERBEROS_V5.to_vec()
        } else {
            OID_NTLM.to_vec()
        }),
        response_token: Some(spec_challenge()),
        mech_list_mic: None,
    };
    challenge.nego_tokens = Some(vec![if case == Spnego::BareChallenge {
        spec_challenge()
    } else {
        resp.encode().unwrap()
    }]);
    let second = client.receive(&challenge.encode().unwrap())?;
    let t = TsRequest::decode(&second).unwrap();
    let NegotiationToken::Resp(r) =
        decode_negotiation_token(&t.nego_tokens.as_ref().unwrap()[0]).unwrap()
    else {
        panic!("AUTHENTICATE must be a NegTokenResp");
    };
    assert_eq!(
        r.response_token.as_deref(),
        Some(spec_authenticate().as_slice())
    );
    assert!(r.neg_state.is_none() && r.supported_mech.is_none());
    let mic: [u8; 16] = r.mech_list_mic.unwrap().try_into().unwrap();

    // The MIC, built by hand: no specification vector exists, so this pins the construction of
    // MS-NLMP 3.4.4.2 (HMAC-MD5 over sequence number 0 and the DER mechanism list, first 8 octets,
    // RC4-encrypted from the start of the sealing key stream).
    let flags = 0xe288_8235;
    let rsk = SecretKey::new([0x55; 16]);
    let sk = sign_key(flags, &rsk, Role::Client).unwrap();
    let mut data = 0u32.to_le_bytes().to_vec();
    data.extend_from_slice(&mech_list);
    let mac = crypto::hmac_md5(sk.expose(), &data);
    let mut want = 1u32.to_le_bytes().to_vec();
    want.extend_from_slice(&crypto::rc4(
        seal_key(flags, &rsk, Role::Client).expose(),
        &mac[..8],
    ));
    want.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(mic.as_slice(), want.as_slice());

    let mut server = NtlmSession::new(&rsk, flags, Role::Server).unwrap();
    server.verify_restoring_handle(&mic, &mech_list).unwrap();
    // pubKeyAuth was sealed from the same RC4 state as the MIC: its keystream starts at octet 0,
    // and it carries sequence number 1.
    let sealed = t.pub_key_auth.clone().unwrap();
    assert_eq!(&sealed[12..16], &1u32.to_le_bytes());
    let plain = server.unseal_message(&sealed).unwrap();
    let ks = crypto::rc4(
        seal_key(flags, &rsk, Role::Client).expose(),
        &vec![0; plain.len()],
    );
    assert!(
        plain
            .iter()
            .zip(&ks)
            .zip(&sealed[16..])
            .all(|((p, k), c)| p ^ k == *c)
    );

    let mut reply = TsRequest::new(version);
    let answer = if client.negotiated_version() >= 5 {
        server_binding_hash(&[0x42; 32], &key).to_vec()
    } else {
        public_key_plus_one(&key)
    };
    let closing = NegTokenResp {
        neg_state: Some(if case == Spnego::ClosingReject {
            NegState::Reject
        } else {
            NegState::AcceptCompleted
        }),
        mech_list_mic: match case {
            Spnego::NoClosingMic => None,
            Spnego::BadClosingMic => {
                let mut m = server.sign_restoring_handle(&mech_list);
                m[5] ^= 1;
                Some(m.to_vec())
            }
            _ => Some(server.sign_restoring_handle(&mech_list).to_vec()),
        },
        ..NegTokenResp::default()
    };
    if case != Spnego::NoClosingToken {
        reply.nego_tokens = Some(vec![closing.encode().unwrap()]);
    }
    reply.pub_key_auth = Some(server.seal_message(&answer).unwrap());
    let third = client.receive(&reply.encode().unwrap())?;
    assert!(client.is_complete());
    let t = TsRequest::decode(&third).unwrap();
    let creds = server.unseal_message(&t.auth_info.unwrap()).unwrap();
    let tsc = TsCredentials::decode(&creds).unwrap();
    let pw = TsPasswordCreds::decode(&tsc.credentials).unwrap();
    assert_eq!(pw, TsPasswordCreds::from_credentials(&spec_credentials()));
    Ok(client)
}

/// Roadmap row `SPNEGO-wrapped NTLM tokens`. The tokens and the MIC have no specification vector
/// beyond the OID bytes (MS-SPNG 4); this drives the client against a test server built from the
/// same primitives, with the MIC recomputed by hand in the test.
#[test]
fn credssp_spnego_wrapped_ntlm_exchange() {
    for (cv, sv) in [(6, 6), (5, 5), (4, 4), (2, 2)] {
        let c = run_spnego(cv, Spnego::Good).unwrap();
        assert_eq!(c.negotiated_version(), cv.min(sv));
    }
    for case in [
        Spnego::NoClosingMic,
        Spnego::BadClosingMic,
        Spnego::ClosingReject,
        Spnego::NoClosingToken,
        Spnego::BareChallenge,
        Spnego::ChallengeWrongMech,
    ] {
        assert!(run_spnego(6, case).is_err(), "{case:?}");
    }
    // The bare path is unchanged and does not accept SPNEGO tokens.
    let key = fake_public_key();
    let mut bare = CredSsp::new(cs_config(6, &key)).unwrap();
    let t = TsRequest::decode(&bare.start().unwrap()).unwrap();
    NegotiateMessage::decode(&t.nego_tokens.unwrap()[0]).unwrap();
}

// ---- review 2026-12-02, findings C1 to C4 --------------------------------------------------------

/// The MS-NLMP 4.2.4.3 challenge with `change` applied to it, re-encoded.
fn challenge_with(change: impl FnOnce(&mut ChallengeMessage)) -> Vec<u8> {
    let mut ch = ChallengeMessage::decode(&spec_challenge()).unwrap();
    change(&mut ch);
    ch.encode().unwrap()
}

fn auth_inputs_default_flags() -> AuthInputs {
    let mut i = spec_inputs();
    i.flags = None;
    i
}

fn names(include_computer: bool, include_domain: bool, timestamp: bool) -> Vec<u8> {
    let mut pairs = Vec::new();
    if include_domain {
        pairs.push(AvPair {
            id: av::NB_DOMAIN_NAME,
            value: b"D\0".to_vec(),
        });
    }
    if include_computer {
        pairs.push(AvPair {
            id: av::NB_COMPUTER_NAME,
            value: b"S\0".to_vec(),
        });
    }
    if timestamp {
        pairs.push(AvPair {
            id: av::TIMESTAMP,
            value: 0x01d9_0000_0000_0000u64.to_le_bytes().to_vec(),
        });
    }
    encode_av_pairs(&pairs).unwrap()
}

/// The `AV_PAIR` list the client echoed inside an AUTHENTICATE's NTLMv2 response: 16 octets of
/// `NTProofStr`, then the 28-octet `NTLMv2_CLIENT_CHALLENGE` header, then the list.
fn echoed_pairs(auth: &AuthenticateMessage) -> Vec<AvPair> {
    parse_av_pairs(&auth.nt_response[16 + 28..]).unwrap()
}

/// C1. The challenge of the review: sealing, signing, 128-bit, key exchange or extended session
/// security cleared by the server. Before the fix every one of them was accepted without a word.
#[test]
fn c1_cleared_strength_flags_fail_when_the_policy_asks_for_it() {
    use rdpkit::credssp::{NtlmPolicy, STRENGTH_FLAGS};
    for f in [
        flag::NEGOTIATE_SEAL,
        flag::NEGOTIATE_SIGN,
        flag::NEGOTIATE_128,
        flag::NEGOTIATE_KEY_EXCH,
        flag::NEGOTIATE_EXTENDED_SESSIONSECURITY,
    ] {
        assert_ne!(STRENGTH_FLAGS & f, 0);
        let challenge = challenge_with(|c| c.flags &= !f);
        // Default policy: the specification leaves "strong enough" to the client, so this still
        // answers (the existing behaviour).
        let mut lax = NtlmClient::new(spec_credentials(), "W", None);
        lax.negotiate().unwrap();
        assert!(
            lax.authenticate(&challenge, &auth_inputs_default_flags())
                .is_ok(),
            "default policy, flag {f:#x}"
        );
        let only_strength = NtlmPolicy {
            require_requested_strength: true,
            ..NtlmPolicy::default()
        };
        let mut c = NtlmClient::new(spec_credentials(), "W", None).with_policy(only_strength);
        c.negotiate().unwrap();
        assert_eq!(
            c.authenticate(&challenge, &auth_inputs_default_flags())
                .unwrap_err(),
            Error::Invalid("server cleared a requested NTLM security flag"),
            "flag {f:#x}"
        );
        // `strict` also requires 128-bit keys, which is the check that fires for that flag.
        let mut c =
            NtlmClient::new(spec_credentials(), "W", None).with_policy(NtlmPolicy::strict());
        c.negotiate().unwrap();
        assert!(
            c.authenticate(&challenge, &auth_inputs_default_flags())
                .is_err(),
            "strict, flag {f:#x}"
        );
    }
    // The unmodified challenge passes the strict policy.
    let mut c = NtlmClient::new(spec_credentials(), "W", None).with_policy(NtlmPolicy::strict());
    c.negotiate().unwrap();
    c.authenticate(&spec_challenge(), &auth_inputs_default_flags())
        .unwrap();
}

/// C1, `ClientRequire128bitEncryption`: SEC_E_UNSUPPORTED_FUNCTION when 128-bit is not negotiated.
#[test]
fn c1_require_128bit_encryption() {
    use rdpkit::credssp::NtlmPolicy;
    let challenge = challenge_with(|c| c.flags &= !flag::NEGOTIATE_128);
    let policy = NtlmPolicy {
        require_128bit: true,
        ..NtlmPolicy::default()
    };
    let mut c = NtlmClient::new(spec_credentials(), "W", None).with_policy(policy.clone());
    assert!(matches!(
        c.authenticate(&challenge, &auth_inputs_default_flags()),
        Err(Error::Unsupported(_))
    ));
    // Present in the challenge but cleared by the caller's own flag override: not negotiated.
    let mut inputs = auth_inputs_default_flags();
    inputs.flags = Some(0xe288_8235 & !flag::NEGOTIATE_128);
    let mut c = NtlmClient::new(spec_credentials(), "W", None).with_policy(policy.clone());
    assert!(c.authenticate(&spec_challenge(), &inputs).is_err());
    let mut c = NtlmClient::new(spec_credentials(), "W", None).with_policy(policy);
    c.authenticate(&spec_challenge(), &auth_inputs_default_flags())
        .unwrap();
}

/// C2. MS-NLMP 3.1.5.1.2: NTLM v2 with integrity or confidentiality and a CHALLENGE without both
/// `MsvAvNbComputerName` and `MsvAvNbDomainName` is `STATUS_LOGON_FAILURE`.
#[test]
fn c2_netbios_names_are_required_with_signing_or_sealing() {
    use rdpkit::credssp::NtlmPolicy;
    for (computer, domain) in [(false, true), (true, false), (false, false)] {
        let challenge = challenge_with(|c| c.target_info = names(computer, domain, false));
        let mut client = NtlmClient::new(spec_credentials(), "W", None);
        assert_eq!(
            client
                .authenticate(&challenge, &auth_inputs_default_flags())
                .unwrap_err(),
            Error::Invalid("NTLM target info lacks MsvAvNbComputerName or MsvAvNbDomainName"),
            "computer {computer} domain {domain}"
        );
        // The switch for a peer known to omit them.
        let relaxed = NtlmPolicy {
            require_nb_names: false,
            ..NtlmPolicy::default()
        };
        let mut client = NtlmClient::new(spec_credentials(), "W", None).with_policy(relaxed);
        client
            .authenticate(&challenge, &auth_inputs_default_flags())
            .unwrap();
        // Neither integrity nor confidentiality: the rule does not apply.
        let no_session = challenge_with(|c| {
            c.target_info = names(computer, domain, false);
            c.flags &= !(flag::NEGOTIATE_SIGN | flag::NEGOTIATE_SEAL);
        });
        let mut client = NtlmClient::new(spec_credentials(), "W", None);
        client
            .authenticate(&no_session, &auth_inputs_default_flags())
            .unwrap();
    }
    // Both present: accepted.
    let ok = challenge_with(|c| c.target_info = names(true, true, false));
    NtlmClient::new(spec_credentials(), "W", None)
        .authenticate(&ok, &auth_inputs_default_flags())
        .unwrap();
}

/// C3. With `MsvAvTimestamp` in the challenge the client SHOULD provide a MIC: it now does by
/// default, without `AuthInputs::with_mic`. The MS-NLMP 4.2.4.3 example has no timestamp and no
/// MIC and still reproduces; `MicPolicy::Explicit` restores the old behaviour for a timestamped
/// challenge.
#[test]
fn c3_mic_defaults_on_when_the_challenge_has_a_timestamp() {
    use rdpkit::credssp::{AV_FLAG_MIC_PROVIDED, MicPolicy, NtlmPolicy};
    let challenge = challenge_with(|c| c.target_info = names(true, true, true));
    let mut inputs = auth_inputs_default_flags();
    assert!(!inputs.with_mic);

    let mut client = NtlmClient::new(spec_credentials(), "W", None);
    let negotiate = client.negotiate().unwrap();
    let out = client.authenticate(&challenge, &inputs).unwrap();
    let auth = AuthenticateMessage::decode(&out.message).unwrap();
    let mic = auth.mic.expect("MIC by default with a timestamp");
    let mut zeroed = out.message.clone();
    zeroed[72..88].fill(0);
    assert_eq!(
        mic,
        compute_mic(&out.exported_session_key, &negotiate, &challenge, &zeroed)
    );
    let flags = echoed_pairs(&auth)
        .into_iter()
        .find(|p| p.id == av::FLAGS)
        .expect("MsvAvFlags")
        .value;
    assert_ne!(
        u32::from_le_bytes(flags.try_into().unwrap()) & AV_FLAG_MIC_PROVIDED,
        0
    );
    // Needs the NEGOTIATE for the MIC, like the explicit option.
    assert_eq!(
        NtlmClient::new(spec_credentials(), "W", None)
            .authenticate(&challenge, &inputs)
            .unwrap_err(),
        Error::Invalid("MIC requested before negotiate")
    );
    // Explicit: no MIC unless the caller asks, as before.
    let explicit = NtlmPolicy {
        mic: MicPolicy::Explicit,
        ..NtlmPolicy::default()
    };
    let mut client = NtlmClient::new(spec_credentials(), "W", None).with_policy(explicit);
    let out = client.authenticate(&challenge, &inputs).unwrap();
    assert!(
        AuthenticateMessage::decode(&out.message)
            .unwrap()
            .mic
            .is_none()
    );
    inputs.with_mic = true;
    client.negotiate().unwrap();
    let out = client.authenticate(&challenge, &inputs).unwrap();
    assert!(
        AuthenticateMessage::decode(&out.message)
            .unwrap()
            .mic
            .is_some()
    );
    // No timestamp: no MIC by default (the 4.2.4.3 case).
    let mut plain = NtlmClient::new(spec_credentials(), "W", None);
    let out = plain
        .authenticate(&spec_challenge(), &auth_inputs_default_flags())
        .unwrap();
    assert!(
        AuthenticateMessage::decode(&out.message)
            .unwrap()
            .mic
            .is_none()
    );
}

/// C3. `MsvAvChannelBindings` and `MsvAvTargetName` (MS-NLMP 3.1.5.1.2, 3.1.1.2).
#[test]
fn c3_channel_binding_and_target_name_pairs() {
    use rdpkit::credssp::{AV_FLAG_UNVERIFIED_TARGET_NAME, NtlmPolicy};
    let challenge = challenge_with(|c| c.target_info = names(true, true, false));
    let inputs = auth_inputs_default_flags();
    let pairs_for = |policy: NtlmPolicy| {
        let mut c = NtlmClient::new(spec_credentials(), "W", None).with_policy(policy);
        let out = c.authenticate(&challenge, &inputs).unwrap();
        echoed_pairs(&AuthenticateMessage::decode(&out.message).unwrap())
    };
    let find =
        |pairs: &[AvPair], id: u16| pairs.iter().find(|p| p.id == id).map(|p| p.value.clone());
    let server_pairs = parse_av_pairs(&names(true, true, false)).unwrap();

    // Default: the server's list is echoed unchanged (every MS-NLMP 4.2.4 vector depends on it).
    assert_eq!(pairs_for(NtlmPolicy::default()), server_pairs);

    // A channel-binding token and an SPN supplied by the caller.
    let pairs = pairs_for(NtlmPolicy {
        channel_bindings: Some(b"tls-server-end-point:test".to_vec()),
        target_name: Some("TERMSRV/host".into()),
        unverified_target_name: true,
        ..NtlmPolicy::default()
    });
    assert_eq!(
        find(&pairs, av::CHANNEL_BINDINGS).unwrap(),
        crypto::md5(b"tls-server-end-point:test").to_vec()
    );
    let spn: Vec<u8> = "TERMSRV/host"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    assert_eq!(find(&pairs, av::TARGET_NAME).unwrap(), spn);
    let flags = u32::from_le_bytes(find(&pairs, av::FLAGS).unwrap().try_into().unwrap());
    assert_eq!(flags, AV_FLAG_UNVERIFIED_TARGET_NAME);

    // The SHOULD with nothing to say: Z(16) and an empty name.
    let pairs = pairs_for(NtlmPolicy {
        send_binding_pairs: true,
        ..NtlmPolicy::default()
    });
    assert_eq!(find(&pairs, av::CHANNEL_BINDINGS).unwrap(), vec![0; 16]);
    assert_eq!(find(&pairs, av::TARGET_NAME).unwrap(), Vec::<u8>::new());
    assert!(find(&pairs, av::FLAGS).is_none());
}

/// `CredSsp` takes the policy: a strict one refuses a server that cleared key exchange.
#[test]
fn c1_credssp_takes_the_policy() {
    use rdpkit::credssp::NtlmPolicy;
    let key = fake_public_key();
    let mut cs = CredSsp::new(cs_config(6, &key))
        .unwrap()
        .with_ntlm_policy(NtlmPolicy::strict());
    cs.start().unwrap();
    let mut t = TsRequest::new(6);
    t.nego_tokens = Some(vec![challenge_with(|c| {
        c.flags &= !flag::NEGOTIATE_KEY_EXCH;
    })]);
    assert!(cs.receive(&t.encode().unwrap()).is_err());
    assert!(!cs.is_complete());
}

/// C4. `UpperCase(User)` is applied per UTF-16 code unit with the simple one-to-one mapping:
/// `str::to_uppercase` turned `ß` into `SS` (and so changed the key), the code-unit mapping leaves
/// it. The specification does not say which mapping is meant (open question,
/// `docs/notes/credssp.md`); ASCII, the vectors' case, is the same under both.
#[test]
fn c4_user_name_is_upper_cased_per_utf16_code_unit() {
    let expect = |user_upper: &str, domain: &str, password: &str| {
        let pw: Vec<u8> = password.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let ident: Vec<u8> = format!("{user_upper}{domain}")
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        crypto::hmac_md5(&crypto::md4(&pw), &ident)
    };
    for (user, upper) in [
        ("User", "USER"),
        ("stra\u{df}e", "STRA\u{df}E"),
        ("\u{e9}mile", "\u{c9}MILE"),
        ("\u{3b1}\u{3b2}", "\u{391}\u{392}"),
        // U+10428 is two code units; neither is mapped.
        ("\u{10428}x", "\u{10428}X"),
    ] {
        let got = ntowf_v2(&Credentials::new("Dom", user, "Pass"));
        assert_eq!(got.expose(), &expect(upper, "Dom", "Pass"), "{user:?}");
    }
    // The old mapping, for the record: it differs for the German sharp s.
    assert_ne!(
        ntowf_v2(&Credentials::new("Dom", "stra\u{df}e", "Pass")).expose(),
        &expect("STRASSE", "Dom", "Pass")
    );
}

/// RFC 4121 4.1.1.2: integers and lengths are four little-endian octets in order of declaration,
/// every length present even when zero, values only when not empty. The expected octets are
/// written out by hand from that text (no specification vector exists).
#[test]
fn gss_channel_bindings_layout_derived_from_rfc4121() {
    let none = gss_channel_bindings(0, &[], 0, &[], &[]).unwrap();
    assert_eq!(none, vec![0; 20]);
    let b = gss_channel_bindings(
        2,
        &[1, 2, 3, 4],
        0x0102_0304,
        &[9],
        b"tls-server-end-point:ab",
    )
    .unwrap();
    let mut want = hex("02 00 00 00 04 00 00 00 01 02 03 04");
    want.extend(hex("04 03 02 01 01 00 00 00 09"));
    want.extend(hex("17 00 00 00"));
    want.extend_from_slice(b"tls-server-end-point:ab");
    assert_eq!(b, want);
    // Only the application data, the usual use: type and length words are zero.
    let app = gss_channel_bindings(0, &[], 0, &[], b"xyz").unwrap();
    assert_eq!(
        app,
        [vec![0; 16], hex("03 00 00 00"), b"xyz".to_vec()].concat()
    );
    // The Bnd field is the MD5 of it; no bindings at all is 16 zero octets, not this hash.
    assert_eq!(channel_bindings_hash(&app), crypto::md5(&app));
    assert_ne!(channel_bindings_hash(&none), [0; 16]);
}

#[test]
#[ignore = "not implemented: Kerberos, SPNEGO server side and fallback, a CredSSP server side"]
fn kerberos_and_credssp_server_side() {}

/// Audit (`docs/notes/audit-conn.md`), mutation: `a.id == id` changed to `!=` in the NetBIOS-name
/// check. `c2` only used target infos with zero or one pair, where the mutant fails the same way;
/// with a timestamp pair next to a single name the check must still refuse (a pair of another id
/// is not a name).
#[test]
fn c2_a_missing_name_is_not_hidden_by_other_pairs() {
    for (computer, domain) in [(true, false), (false, true), (false, false)] {
        let challenge = challenge_with(|c| c.target_info = names(computer, domain, true));
        let mut client = NtlmClient::new(spec_credentials(), "W", None);
        client.negotiate().unwrap();
        assert_eq!(
            client
                .authenticate(&challenge, &auth_inputs_default_flags())
                .unwrap_err(),
            Error::Invalid("NTLM target info lacks MsvAvNbComputerName or MsvAvNbDomainName"),
            "computer {computer} domain {domain} with a timestamp"
        );
    }
    let ok = challenge_with(|c| c.target_info = names(true, true, true));
    let mut client = NtlmClient::new(spec_credentials(), "W", None);
    client.negotiate().unwrap();
    client
        .authenticate(&ok, &auth_inputs_default_flags())
        .unwrap();
}

/// The MS-NLMP 4.2.4.3 challenge with `extra` appended to its `TargetInfo`, and that list.
fn challenge_adding(extra: &[(u16, &[u8])]) -> (Vec<u8>, Vec<u8>) {
    let mut ch = ChallengeMessage::decode(&spec_challenge()).unwrap();
    let mut pairs = parse_av_pairs(&ch.target_info).unwrap();
    pairs.extend(extra.iter().map(|&(id, value)| AvPair {
        id,
        value: value.to_vec(),
    }));
    ch.target_info = encode_av_pairs(&pairs).unwrap();
    (ch.encode().unwrap(), ch.target_info)
}

/// The `AV_PAIR` list an `NtlmClient` with `policy` signs for `challenge`: what follows the proof
/// (16 octets) and the fixed part of `NTLMv2_CLIENT_CHALLENGE` (28 octets).
fn signed_av_list(challenge: &[u8], policy: NtlmPolicy, with_mic: bool) -> Vec<u8> {
    let mut client = NtlmClient::new(spec_credentials(), "W", None).with_policy(policy);
    client.negotiate().unwrap();
    let mut inputs = auth_inputs_default_flags();
    inputs.with_mic = with_mic;
    let out = client.authenticate(challenge, &inputs).unwrap();
    let auth = AuthenticateMessage::decode(&out.message).unwrap();
    auth.nt_response[44..].to_vec()
}

fn values_of(list: &[u8], id: u16) -> Vec<Vec<u8>> {
    let pairs = parse_av_pairs(list).unwrap();
    pairs
        .into_iter()
        .filter(|a| a.id == id)
        .map(|a| a.value)
        .collect()
}

/// A relay must not choose the channel bindings or target name the client signs.
#[test]
fn server_supplied_channel_bindings_and_target_name_are_dropped() {
    let (challenge, _) = challenge_adding(&[
        (av::CHANNEL_BINDINGS, &[7; 16]),
        (av::TARGET_NAME, b"h\0"),
        (av::CHANNEL_BINDINGS, &[8; 16]),
        (av::TARGET_NAME, b"i\0"),
    ]);
    let none: Vec<Vec<u8>> = Vec::new();

    let list = signed_av_list(&challenge, NtlmPolicy::default(), false);
    assert_eq!(values_of(&list, av::CHANNEL_BINDINGS), none);
    assert_eq!(values_of(&list, av::TARGET_NAME), none);

    let bindings_only = NtlmPolicy {
        channel_bindings: Some(b"bindings".to_vec()),
        ..NtlmPolicy::default()
    };
    let list = signed_av_list(&challenge, bindings_only, false);
    let own = vec![crypto::md5(b"bindings").to_vec()];
    assert_eq!(values_of(&list, av::CHANNEL_BINDINGS), own);
    assert_eq!(values_of(&list, av::TARGET_NAME), none);

    let name_only = NtlmPolicy {
        target_name: Some("t".into()),
        ..NtlmPolicy::default()
    };
    let list = signed_av_list(&challenge, name_only, false);
    assert_eq!(values_of(&list, av::CHANNEL_BINDINGS), none);
    assert_eq!(values_of(&list, av::TARGET_NAME), [b"t\0".to_vec()]);
}

/// Bits 0x2 and 0x4 of `MsvAvFlags` are the client's statements, and one pair states them.
#[test]
fn server_supplied_av_flags_are_cleared_and_sent_once() {
    let flags = |values: &[u32], policy: NtlmPolicy, with_mic| {
        let bytes: Vec<[u8; 4]> = values.iter().map(|v| v.to_le_bytes()).collect();
        let extra: Vec<(u16, &[u8])> = bytes.iter().map(|b| (av::FLAGS, &b[..])).collect();
        let (challenge, _) = challenge_adding(&extra);
        values_of(&signed_av_list(&challenge, policy, with_mic), av::FLAGS)
    };
    let one = |v: u32| vec![v.to_le_bytes().to_vec()];
    let unverified = NtlmPolicy {
        target_name: Some("t".into()),
        unverified_target_name: true,
        ..NtlmPolicy::default()
    };

    assert_eq!(flags(&[7], NtlmPolicy::default(), false), one(1));
    assert_eq!(flags(&[0, 6], NtlmPolicy::default(), false), one(0));
    assert_eq!(flags(&[1, 1], NtlmPolicy::default(), false), one(1));
    assert_eq!(flags(&[5, 6], NtlmPolicy::default(), true), one(3));
    assert_eq!(flags(&[3, 6], unverified, false), one(5));
}

#[test]
fn a_target_info_with_nothing_to_drop_or_add_is_echoed_byte_for_byte() {
    let (challenge, mut want) = challenge_adding(&[(av::FLAGS, &[1, 0, 0, 0])]);
    want.extend_from_slice(&[0; 4]);
    assert_eq!(
        signed_av_list(&challenge, NtlmPolicy::default(), false),
        want
    );
}
