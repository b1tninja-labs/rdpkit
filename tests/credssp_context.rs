//! `CredSSP` over a security context the caller supplies (`ContextCredSsp`, MS-CSSP 3.1.5).
//!
//! `NtlmContext` stands in for what a host would build on SSPI: it makes the tokens (SPNEGO, as the
//! Negotiate package does, or bare NTLM) and seals. It is built from this crate's own NTLM, and the
//! peer is [`CredSspServer`], so these tests show self-consistency only: nothing here has met SSPI or
//! Windows. `Scripted` is a mechanism with no cryptography, for the orderings a real one can take.

#![allow(clippy::doc_markdown)]

use rdpkit::Error;
use rdpkit::credssp::{
    AuthInputs, AuthenticateMessage, ContextCredSsp, ContextCredSspConfig, ContextStep, NtlmClient,
    NtlmSession, Role, SecurityContext, TsCredentials, TsPasswordCreds, TsRequest,
    client_binding_hash, ntowf_v2, public_key_plus_one, server_binding_hash,
};
use rdpkit::credssp::{CRED_TYPE_PASSWORD, Credentials, SecretKey};
use rdpkit::credssp_server::{
    CredSspServer, CredSspServerConfig, CredentialLookup, NtlmServerConfig,
};
use rdpkit::spnego::{
    NegTokenInit, NegTokenResp, NegotiationToken, OID_NTLM, decode_negotiation_token,
};

const NONCE: [u8; 32] = [0x42; 32];

fn public_key() -> Vec<u8> {
    (0u8..140).map(|i| i.wrapping_mul(7) ^ 0x30).collect()
}

fn account() -> Credentials {
    Credentials::new("Domain", "User", "correct horse 9!")
}

struct Lookup;

impl CredentialLookup for Lookup {
    fn ntowf_v2(&self, user: &str, domain: &str) -> Option<SecretKey> {
        (user == "User" && domain == "Domain").then(|| ntowf_v2(&account()))
    }
}

fn server(version: u32) -> CredSspServer {
    CredSspServer::new(CredSspServerConfig {
        version,
        public_key: public_key(),
        ntlm: Some(NtlmServerConfig {
            lookup: Box::new(Lookup),
            server_challenge: [1, 2, 3, 4, 5, 6, 7, 8],
            timestamp: Some(0x01d9_0000_0000_0000),
            nb_computer_name: "SERVER".into(),
            nb_domain_name: "Domain".into(),
            version: None,
            require_128bit: true,
        }),
        kerberos: None,
    })
    .unwrap()
}

/// The fake provider: a client security context made of the crate's NTLM.
struct NtlmContext {
    client: NtlmClient,
    session: Option<NtlmSession>,
    spnego: bool,
    mech_list: Vec<u8>,
    steps: u8,
}

impl NtlmContext {
    fn new(spnego: bool) -> Self {
        Self {
            client: NtlmClient::new(account(), "WKS", None),
            session: None,
            spnego,
            mech_list: Vec::new(),
            steps: 0,
        }
    }

    fn authenticate(&mut self, challenge: &[u8]) -> Result<Vec<u8>, Error> {
        let inputs = AuthInputs {
            client_challenge: [0xaa; 8],
            random_session_key: [0x55; 16],
            current_time: 0,
            flags: None,
            with_mic: true,
        };
        let out = self.client.authenticate(challenge, &inputs)?;
        let flags = AuthenticateMessage::decode(&out.message)?.flags;
        self.session = Some(NtlmSession::new(
            &out.exported_session_key,
            flags,
            Role::Client,
        )?);
        Ok(out.message)
    }

    fn session(&mut self) -> Result<&mut NtlmSession, Error> {
        self.session
            .as_mut()
            .ok_or(Error::Invalid("no context yet"))
    }
}

impl SecurityContext for NtlmContext {
    fn step(&mut self, input: Option<&[u8]>) -> Result<ContextStep, Error> {
        let n = self.steps;
        self.steps += 1;
        match (n, input) {
            (0, None) => {
                let negotiate = self.client.negotiate()?;
                if !self.spnego {
                    return Ok(ContextStep::Continue(negotiate));
                }
                let init = NegTokenInit {
                    mech_types: vec![OID_NTLM.to_vec()],
                    mech_token: Some(negotiate),
                    ..NegTokenInit::default()
                };
                self.mech_list = init.mech_list_der()?;
                Ok(ContextStep::Continue(init.encode_initial_context_token()?))
            }
            (1, Some(token)) if !self.spnego => {
                let auth = self.authenticate(token)?;
                Ok(ContextStep::Complete(Some(auth)))
            }
            (1, Some(token)) => {
                let NegotiationToken::Resp(resp) = decode_negotiation_token(token)? else {
                    return Err(Error::Invalid("not a NegTokenResp"));
                };
                let challenge = resp.response_token.ok_or(Error::Invalid("no challenge"))?;
                let auth = self.authenticate(&challenge)?;
                let list = self.mech_list.clone();
                let mic = self.session()?.sign_restoring_handle(&list);
                let out = NegTokenResp {
                    response_token: Some(auth),
                    mech_list_mic: Some(mic.to_vec()),
                    ..NegTokenResp::default()
                };
                Ok(ContextStep::Ready(Some(out.encode()?)))
            }
            (2, Some(token)) if self.spnego => {
                let NegotiationToken::Resp(resp) = decode_negotiation_token(token)? else {
                    return Err(Error::Invalid("not a NegTokenResp"));
                };
                let mic: [u8; 16] = resp
                    .mech_list_mic
                    .as_deref()
                    .and_then(|m| m.try_into().ok())
                    .ok_or(Error::Invalid("no server mechListMIC"))?;
                let list = self.mech_list.clone();
                self.session()?.verify_restoring_handle(&mic, &list)?;
                Ok(ContextStep::Complete(None))
            }
            _ => Err(Error::Invalid("fake context step")),
        }
    }

    fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        self.session()?.seal_message(plaintext)
    }

    fn unseal(&mut self, sealed: &[u8]) -> Result<Vec<u8>, Error> {
        self.session()?.unseal_message(sealed)
    }
}

fn config(version: u32, credentials: TsCredentials) -> ContextCredSspConfig {
    ContextCredSspConfig {
        version,
        credentials,
        server_public_key: public_key(),
        client_nonce: NONCE,
    }
}

/// Run a whole exchange in memory; returns both ends and what the client sent.
fn run(
    client_version: u32,
    server_version: u32,
    spnego: bool,
    credentials: TsCredentials,
) -> (ContextCredSsp<NtlmContext>, CredSspServer, Vec<TsRequest>) {
    let mut client = ContextCredSsp::new(
        config(client_version, credentials),
        NtlmContext::new(spnego),
    )
    .unwrap();
    let mut srv = server(server_version);
    let mut sent = Vec::new();
    let mut message = client.start().unwrap();
    loop {
        sent.push(TsRequest::decode(&message).unwrap());
        match srv.receive(&message).unwrap() {
            Some(reply) => message = client.receive(&reply).unwrap(),
            None => break,
        }
    }
    (client, srv, sent)
}

fn password_credentials() -> TsCredentials {
    TsCredentials::from_password(&TsPasswordCreds::from_credentials(&account())).unwrap()
}

#[test]
fn a_supplied_context_completes_the_exchange_with_the_server_for_every_version() {
    for spnego in [true, false] {
        for (cv, sv) in [(6, 6), (5, 5), (6, 4), (4, 4), (3, 6), (2, 2), (2, 6)] {
            let (client, srv, sent) = run(cv, sv, spnego, TsCredentials::empty_password().unwrap());
            assert!(client.is_complete() && srv.is_complete());
            assert_eq!(client.negotiated_version(), cv.min(sv));
            assert_eq!(sent.len(), 3, "spnego {spnego}, {cv}/{sv}");
            assert!(sent[0].pub_key_auth.is_none() && sent[0].client_nonce.is_none());
            assert!(sent[1].nego_tokens.is_some() && sent[1].pub_key_auth.is_some());
            assert_eq!(sent[1].client_nonce.is_some(), cv.min(sv) >= 5);
            assert!(sent[2].nego_tokens.is_none() && sent[2].pub_key_auth.is_none());
            assert_eq!(
                srv.credentials(),
                Some(&TsCredentials::empty_password().unwrap())
            );
        }
    }
}

#[test]
fn the_callers_credentials_are_what_auth_info_delivers() {
    let (_, srv, _) = run(6, 6, true, password_credentials());
    assert_eq!(srv.credentials(), Some(&password_credentials()));
}

#[test]
fn empty_password_credentials_are_three_empty_octet_strings() {
    let c = TsCredentials::empty_password().unwrap();
    assert_eq!(c.cred_type, CRED_TYPE_PASSWORD);
    assert_eq!(
        c.encode().unwrap(),
        [
            0x30, 0x17, 0xa0, 0x03, 0x02, 0x01, 0x01, 0xa1, 0x10, 0x04, 0x0e, 0x30, 0x0c, 0xa0,
            0x02, 0x04, 0x00, 0xa1, 0x02, 0x04, 0x00, 0xa2, 0x02, 0x04, 0x00,
        ]
    );
}

// ---- orderings and refusals -----------------------------------------------------------------

/// What the scripted mechanism does next. Sealing is a marker prefix, so the tests can read it.
struct Scripted {
    steps: std::vec::IntoIter<Result<ContextStep, Error>>,
    inputs: Vec<Option<Vec<u8>>>,
}

impl Scripted {
    fn new(steps: Vec<Result<ContextStep, Error>>) -> Self {
        Self {
            steps: steps.into_iter(),
            inputs: Vec::new(),
        }
    }
}

impl SecurityContext for Scripted {
    fn step(&mut self, input: Option<&[u8]>) -> Result<ContextStep, Error> {
        self.inputs.push(input.map(<[u8]>::to_vec));
        self.steps
            .next()
            .unwrap_or(Err(Error::Invalid("script over")))
    }

    fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        Ok([b"SEALED".as_slice(), plaintext].concat())
    }

    fn unseal(&mut self, sealed: &[u8]) -> Result<Vec<u8>, Error> {
        sealed
            .strip_prefix(b"SEALED")
            .map(<[u8]>::to_vec)
            .ok_or(Error::Invalid("seal broken"))
    }
}

fn reply(version: u32, token: Option<&[u8]>, pub_key_auth: Option<&[u8]>) -> Vec<u8> {
    let mut r = TsRequest::new(version);
    r.nego_tokens = token.map(|t| vec![t.to_vec()]);
    r.pub_key_auth = pub_key_auth.map(|p| [b"SEALED".as_slice(), p].concat());
    r.encode().unwrap()
}

fn scripted(version: u32, steps: Vec<Result<ContextStep, Error>>) -> ContextCredSsp<Scripted> {
    ContextCredSsp::new(
        config(version, TsCredentials::empty_password().unwrap()),
        Scripted::new(steps),
    )
    .unwrap()
}

fn first() -> ContextStep {
    ContextStep::Continue(b"one".to_vec())
}

#[test]
fn a_context_that_completes_only_after_the_server_token_sends_pub_key_auth_alone() {
    let mut c = scripted(
        6,
        vec![
            Ok(first()),
            Ok(ContextStep::Continue(b"two".to_vec())),
            Ok(ContextStep::Complete(Some(Vec::new()))),
        ],
    );
    c.start().unwrap();
    let second = TsRequest::decode(&c.receive(&reply(6, Some(b"s1"), None)).unwrap()).unwrap();
    assert_eq!(second.nego_tokens, Some(vec![b"two".to_vec()]));
    assert!(second.pub_key_auth.is_none() && second.client_nonce.is_none());
    let third = TsRequest::decode(&c.receive(&reply(6, Some(b"s2"), None)).unwrap()).unwrap();
    assert!(third.nego_tokens.is_none(), "an empty token is no token");
    assert_eq!(third.client_nonce, Some(NONCE));
    let want = client_binding_hash(&NONCE, &public_key());
    assert_eq!(
        third.pub_key_auth,
        Some([b"SEALED".as_slice(), &want].concat())
    );
    let fourth = c
        .receive(&reply(
            6,
            None,
            Some(&server_binding_hash(&NONCE, &public_key())),
        ))
        .unwrap();
    assert!(TsRequest::decode(&fourth).unwrap().auth_info.is_some());
    assert!(c.is_complete());
    assert_eq!(
        c.context().inputs,
        vec![None, Some(b"s1".to_vec()), Some(b"s2".to_vec())]
    );
}

#[test]
fn a_completed_context_is_not_stepped_again() {
    let mut c = scripted(
        2,
        vec![
            Ok(first()),
            Ok(ContextStep::Complete(Some(b"two".to_vec()))),
        ],
    );
    c.start().unwrap();
    let second = TsRequest::decode(&c.receive(&reply(2, Some(b"s1"), None)).unwrap()).unwrap();
    assert_eq!(
        second.pub_key_auth,
        Some([b"SEALED".as_slice(), &public_key()].concat())
    );
    let back = public_key_plus_one(&public_key());
    c.receive(&reply(2, Some(b"late"), Some(&back))).unwrap();
    assert!(c.is_complete());
    assert_eq!(c.context().inputs.len(), 2);
}

#[test]
fn a_context_waiting_for_the_server_token_refuses_a_reply_without_it() {
    let good = server_binding_hash(&NONCE, &public_key());
    let steps = || {
        vec![
            Ok(first()),
            Ok(ContextStep::Ready(Some(b"two".to_vec()))),
            Ok(ContextStep::Complete(None)),
        ]
    };
    let mut c = scripted(6, steps());
    c.start().unwrap();
    c.receive(&reply(6, Some(b"s1"), None)).unwrap();
    assert_eq!(
        c.receive(&reply(6, None, Some(&good))),
        Err(Error::Invalid("context closing token missing"))
    );
    assert!(
        c.receive(&reply(6, Some(b"s2"), Some(&good))).is_err(),
        "failed is final"
    );

    // With the token the same exchange completes.
    let mut c = scripted(6, steps());
    c.start().unwrap();
    c.receive(&reply(6, Some(b"s1"), None)).unwrap();
    c.receive(&reply(6, Some(b"s2"), Some(&good))).unwrap();
    assert!(c.is_complete());

    // A closing token must complete the context and ask for nothing more to be sent.
    for bad in [
        ContextStep::Continue(b"more".to_vec()),
        ContextStep::Ready(None),
        ContextStep::Complete(Some(b"more".to_vec())),
    ] {
        let mut c = scripted(
            6,
            vec![
                Ok(first()),
                Ok(ContextStep::Ready(Some(b"two".to_vec()))),
                Ok(bad),
            ],
        );
        c.start().unwrap();
        c.receive(&reply(6, Some(b"s1"), None)).unwrap();
        assert!(c.receive(&reply(6, Some(b"s2"), Some(&good))).is_err());
        assert!(!c.is_complete());
    }
}

#[test]
fn a_wrong_binding_value_sends_no_credentials() {
    let good = server_binding_hash(&NONCE, &public_key());
    let reflected = client_binding_hash(&NONCE, &public_key());
    for bad in [reflected.as_slice(), &good[..31], &[]] {
        let mut c = scripted(
            6,
            vec![
                Ok(first()),
                Ok(ContextStep::Complete(Some(b"two".to_vec()))),
            ],
        );
        c.start().unwrap();
        c.receive(&reply(6, Some(b"s1"), None)).unwrap();
        assert_eq!(
            c.receive(&reply(6, None, Some(bad))),
            Err(Error::Invalid("server public key binding"))
        );
    }
}

#[test]
fn what_the_context_or_the_server_gets_wrong_ends_the_exchange() {
    // A context must need the server at least once, and Continue must carry a token.
    for bad in [
        ContextStep::Ready(Some(b"t".to_vec())),
        ContextStep::Complete(Some(b"t".to_vec())),
        ContextStep::Continue(Vec::new()),
    ] {
        let mut c = scripted(6, vec![Ok(bad)]);
        assert!(c.start().is_err());
        assert!(c.receive(&reply(6, Some(b"s1"), None)).is_err());
    }

    // The mechanism's own error comes out unchanged.
    let mut c = scripted(
        6,
        vec![Ok(first()), Err(Error::Invalid("SEC_E_LOGON_DENIED"))],
    );
    c.start().unwrap();
    assert!(c.start().is_err(), "start twice");
    assert_eq!(
        c.receive(&reply(6, Some(b"s1"), None)),
        Err(Error::Invalid("SEC_E_LOGON_DENIED"))
    );

    // errorCode, a missing token, and pubKeyAuth before the client sent its own.
    let mut c = scripted(6, vec![Ok(first())]);
    c.start().unwrap();
    let mut e = TsRequest::new(6);
    e.error_code = Some(0xC000_006D);
    assert!(c.receive(&e.encode().unwrap()).is_err());
    assert_eq!(c.server_error(), Some(0xC000_006D));
    for bad in [reply(6, None, None), reply(6, Some(b"s1"), Some(b"early"))] {
        let mut c = scripted(6, vec![Ok(first()), Ok(ContextStep::Complete(None))]);
        c.start().unwrap();
        assert!(c.receive(&bad).is_err());
    }

    // Constructor checks.
    for (version, key) in [(1, public_key()), (7, public_key()), (6, vec![])] {
        let mut cfg = config(version, TsCredentials::empty_password().unwrap());
        cfg.server_public_key = key;
        assert!(ContextCredSsp::new(cfg, Scripted::new(Vec::new())).is_err());
    }
}

#[test]
fn debug_shows_no_token_and_no_credential() {
    let mut c =
        ContextCredSsp::new(config(6, password_credentials()), NtlmContext::new(true)).unwrap();
    c.start().unwrap();
    let text = format!(
        "{c:?} {:?} {:?}",
        config(6, password_credentials()),
        ContextStep::Continue(vec![0xAB; 3])
    );
    assert!(!text.contains("171"), "token octets printed: {text}");
    assert!(!text.contains("correct horse"), "{text}");
    assert!(
        !text.contains("99, 0, 111, 0"),
        "UTF-16 password octets: {text}"
    );
}

#[test]
#[ignore = "not implemented: needs an SSPI host crate and a lab server"]
fn a_host_sspi_context_signs_in_to_a_live_server_without_a_password() {
    unimplemented!("a SecurityContext over SSPI, outside the core, against a lab host");
}
