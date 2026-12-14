//! The current user authenticating to the current user inside this process. No socket and no other host. No token or
//! message is printed by a failing assertion.

use super::*;

const TARGET: &str = "HOST/localhost";

fn client() -> ClientContext {
    let credentials = Credentials::current_user().expect("outbound credentials");
    ClientContext::new(credentials, TARGET, requirements::CREDSSP).expect("context")
}

fn server() -> ServerContext {
    let credentials = ServerCredentials::current_user().expect("inbound credentials");
    ServerContext::new(credentials, accept_requirements::CREDSSP)
}

/// Runs the exchange until both ends report `SEC_E_OK`.
fn establish() -> (ClientContext, ServerContext) {
    let mut client = client();
    let mut server = server();
    let mut to_client: Option<Vec<u8>> = None;
    for _ in 0..8 {
        let step = client
            .step(to_client.take().as_deref())
            .expect("client step");
        if !step.token.is_empty() {
            let reply = server.step(&step.token).expect("server step");
            to_client = Some(reply.token).filter(|token| !token.is_empty());
        }
        if step.complete {
            assert!(
                server.is_complete(),
                "the client finished and the server did not"
            );
            assert!(
                to_client.is_none(),
                "the server has a token the client will not take"
            );
            return (client, server);
        }
    }
    panic!("the exchange did not finish");
}

fn status<T>(result: Result<T, Error>) -> Status {
    match result {
        Err(Error::Sspi { status, .. }) => status,
        Err(other) => panic!("not an SSPI status: {other}"),
        Ok(_) => panic!("succeeded"),
    }
}

#[test]
fn loopback_establishes_a_context_with_the_current_user() {
    let (mut client, mut server) = establish();
    assert!(client.is_complete());
    let wanted = requirements::CONFIDENTIALITY | requirements::INTEGRITY;
    assert_eq!(client.attributes() & wanted, wanted);
    let wanted = accept_requirements::CONFIDENTIALITY | accept_requirements::INTEGRITY;
    assert_eq!(server.attributes() & wanted, wanted);
    let info = client.negotiation_info().expect("negotiation info");
    assert!(
        info.package == "NTLM" || info.package == "Kerberos",
        "package {}",
        info.package
    );
    assert_eq!(info.state, 0);
    assert_eq!(
        server
            .negotiation_info()
            .expect("server negotiation info")
            .package,
        info.package
    );
    let sizes = client.sizes().expect("sizes");
    assert!(sizes.max_token > 0 && sizes.max_signature > 0 && sizes.security_trailer > 0);
    assert!(matches!(client.step(Some(b"x")), Err(Error::State)));
    assert!(matches!(client.step(None), Err(Error::State)));
    assert!(matches!(server.step(b"x"), Err(Error::State)));
    assert!(
        client.is_complete() && server.is_complete(),
        "a refused call leaves the context as it was"
    );
}

#[test]
fn sealed_messages_round_trip_in_both_directions() {
    let (mut client, mut server) = establish();
    for (sequence, length) in [(0_u32, 1_usize), (1, 32), (2, 4096)] {
        let plain: Vec<u8> = (0..length)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();

        let wrapped = client.encrypt_message(sequence, &plain).expect("seal");
        assert!(wrapped.len() > plain.len());
        assert!(
            length < 16 || !wrapped.windows(length).any(|window| window == plain),
            "sent in the clear"
        );
        let opened = server
            .decrypt_message(sequence, &wrapped)
            .expect("server opens");
        assert!(
            opened.data == plain,
            "server plaintext differs at length {length}"
        );
        assert_ne!(opened.qop, SECQOP_WRAP_NO_ENCRYPT);

        let reply = server
            .encrypt_message(sequence, &plain)
            .expect("server seals");
        let opened = client.decrypt_message(sequence, &reply).expect("open");
        assert!(
            opened.data == plain,
            "client plaintext differs at length {length}"
        );
        assert_ne!(opened.qop, SECQOP_WRAP_NO_ENCRYPT);
    }
}

#[test]
fn an_altered_or_truncated_sealed_message_is_refused() {
    let (mut client, mut server) = establish();
    let mut reply = server
        .encrypt_message(0, b"public key hash")
        .expect("server seals");
    let last = reply.len() - 1;
    reply[last] ^= 1;
    assert_eq!(
        status(client.decrypt_message(0, &reply)),
        Status::MESSAGE_ALTERED
    );

    let (mut client, _server) = establish();
    assert!(client.decrypt_message(0, &[0; 8]).is_err());
    assert!(client.decrypt_message(0, &[]).is_err());
}

#[test]
fn signatures_verify_and_alterations_do_not() {
    let (mut client, mut server) = establish();
    let signature = client.make_signature(0, b"message").expect("sign");
    assert_ne!(signature.len(), 0);
    server
        .verify_signature(0, b"message", &signature)
        .expect("server verifies");

    let reply = server.make_signature(0, b"answer").expect("server signs");
    client
        .verify_signature(0, b"answer", &reply)
        .expect("client verifies");

    let next = server.make_signature(1, b"answer").expect("server signs");
    assert_eq!(
        status(client.verify_signature(1, b"Answer", &next)),
        Status::MESSAGE_ALTERED
    );
}

#[test]
fn a_replayed_signature_is_refused() {
    let (mut client, mut server) = establish();
    let signature = server.make_signature(0, b"once").expect("server signs");
    client
        .verify_signature(0, b"once", &signature)
        .expect("first time");
    let again = status(client.verify_signature(0, b"once", &signature));
    assert!(
        again == Status::OUT_OF_SEQUENCE || again == Status::MESSAGE_ALTERED,
        "{again:?}"
    );
}

#[test]
fn calls_before_the_first_step_are_refused() {
    let mut client = client();
    assert!(!client.is_complete());
    assert!(matches!(client.sizes(), Err(Error::State)));
    assert!(matches!(client.negotiation_info(), Err(Error::State)));
    assert!(matches!(client.encrypt_message(0, b"x"), Err(Error::State)));
    assert!(matches!(client.decrypt_message(0, b"x"), Err(Error::State)));
    assert!(matches!(client.make_signature(0, b"x"), Err(Error::State)));
    assert!(matches!(
        client.verify_signature(0, b"x", b"y"),
        Err(Error::State)
    ));
    assert!(matches!(client.step(Some(b"token")), Err(Error::State)));
    client.step(None).expect("still usable");
}

#[test]
fn a_malformed_token_ends_the_client_context() {
    let mut client = client();
    assert!(!client.step(None).expect("first step").complete);
    let failed = client.step(Some(&[0xFF; 40]));
    assert!(matches!(
        failed,
        Err(Error::Sspi {
            function: "InitializeSecurityContextW",
            ..
        })
    ));
    assert!(matches!(client.step(Some(&[0; 4])), Err(Error::State)));
    assert!(matches!(client.sizes(), Err(Error::State)));
    assert_eq!(client.attributes(), 0);
}

#[test]
fn a_malformed_token_ends_the_server_context() {
    let mut server = server();
    let failed = server.step(&[0xFF; 40]);
    assert!(matches!(
        failed,
        Err(Error::Sspi {
            function: "AcceptSecurityContext",
            ..
        })
    ));
    assert!(matches!(server.step(&[0; 4]), Err(Error::State)));
    assert!(matches!(server.sizes(), Err(Error::State)));
}

#[test]
fn a_bad_target_name_is_refused() {
    for name in ["", "HOST/a\0b"] {
        let credentials = Credentials::current_user().expect("outbound credentials");
        assert!(matches!(
            ClientContext::new(credentials, name, requirements::CREDSSP),
            Err(Error::TargetName)
        ));
    }
}

#[test]
fn debug_output_holds_no_token() {
    let mut client = client();
    let step = client.step(None).expect("first step");
    let shown = format!("{step:?}");
    assert_eq!(
        shown,
        format!(
            "Step {{ token_len: {}, complete: false }}",
            step.token.len()
        )
    );
    // Neither the target name, as text or as UTF-16 units, nor the credential handle is shown.
    assert_eq!(
        format!("{client:?}"),
        "ClientContext { context: SecurityContext { state: Continuing, .. }, .. }"
    );
}

/// An `NTLM` `NEGOTIATE_MESSAGE` ([MS-NLMP] 2.2.1.1) with no names.
fn ntlm_negotiate() -> Vec<u8> {
    let mut message = b"NTLMSSP\0".to_vec();
    message.extend(1u32.to_le_bytes());
    message.extend(0xA208_8207u32.to_le_bytes());
    // Two empty name fields and the version.
    message.extend([0; 24]);
    message
}

/// The `AUTHENTICATE_MESSAGE` ([MS-NLMP] 2.2.1.3) of an anonymous client: empty user name and NT response and an LM
/// response of one zero octet (3.2.5.1.2), which no password goes into.
fn ntlm_anonymous_authenticate(challenge: &[u8]) -> Vec<u8> {
    let flags = u32::from_le_bytes(challenge[20..24].try_into().unwrap());
    // NTLMSSP_NEGOTIATE_ANONYMOUS set, NTLMSSP_NEGOTIATE_KEY_EXCH clear.
    let flags = (flags | 0x0000_0800) & !0x4000_0000;
    // The fixed fields and the version, with no MIC.
    let payload = 72u32;
    let mut message = b"NTLMSSP\0".to_vec();
    message.extend(3u32.to_le_bytes());
    // LM, NT, domain, user, workstation and session key: length, maximum length, offset.
    for (length, offset) in [(1u16, payload), (0, 73), (0, 73), (0, 73), (0, 73), (0, 73)] {
        message.extend(length.to_le_bytes());
        message.extend(length.to_le_bytes());
        message.extend(offset.to_le_bytes());
    }
    message.extend(flags.to_le_bytes());
    message.extend([0; 8]);
    message.push(0);
    message
}

#[test]
fn an_anonymous_client_is_refused() {
    let mut context = server();
    let challenge = context.step(&ntlm_negotiate()).unwrap().token;
    let outcome = context.step(&ntlm_anonymous_authenticate(&challenge));
    assert!(outcome.is_err(), "the server took an anonymous client");
    assert!(!context.is_complete());
}
