//! The `CredSSP` server side (`credssp_server`), driven by the crate's own client in memory.
//!
//! Every test is a self-consistency exchange: the client and the server share the crate's
//! primitives and the readings of MS-CSSP, MS-NLMP, MS-SPNG and RFC 4178 documented in
//! `docs/notes/credssp-server.md`. A misreading shared by both would pass. Nothing here was checked
//! against a Windows client or a KDC, and no specification vector exists for these messages.

#![allow(
    clippy::doc_markdown,
    clippy::many_single_char_names,
    clippy::too_many_lines,
    clippy::format_collect
)]

use std::cell::RefCell;
use std::rc::Rc;

use rdpkit::Error;
use rdpkit::credssp::{
    AuthInputs, AuthenticateMessage, CredSsp, CredSspConfig, Credentials, KerberosConfig,
    KerberosOid, NtlmClient, NtlmPolicy, NtlmSession, Role, SecretKey, TsPasswordCreds, TsRequest,
    client_binding_hash, ntowf_v2, server_binding_hash,
};
use rdpkit::credssp_server::{
    AcceptedTicket, CredSspServer, CredSspServerConfig, CredentialLookup, KerberosAcceptor,
    KerberosServerConfig, Mechanism, NtlmServerConfig, STATUS_LOGON_FAILURE,
};
use rdpkit::kerberos::{
    ApReqParams, ETYPE_AES128_CTS_HMAC_SHA1_96, ETYPE_AES256_CTS_HMAC_SHA1_96, ETYPE_RC4_HMAC,
    EncType, EncryptedData, EncryptionKey, GssContext, KerberosTime, OID_MS_KERBEROS_V5,
    PrincipalName, Reply, TOK_AP_REQ, Ticket, WrapStyle, build_ap_req, gss_flag, gss_frame,
    gss_unframe, name_type, process_ap_rep,
};
use rdpkit::spnego::{
    NegState, NegTokenInit, NegTokenResp, NegotiationToken, OID_KERBEROS_V5, OID_NTLM,
    decode_negotiation_token,
};

const PASSWORD: &str = "hunter2-DISTINCT";

fn pubkey() -> Vec<u8> {
    (0..70u8)
        .map(|i| i.wrapping_mul(3).wrapping_add(0x30))
        .collect()
}

fn alice() -> Credentials {
    Credentials::new("DOM", "alice", PASSWORD)
}

// ---------------------------------------------------------------------------------------------
// NTLM
// ---------------------------------------------------------------------------------------------

struct Accounts(Vec<Credentials>);

impl CredentialLookup for Accounts {
    fn ntowf_v2(&self, user: &str, domain: &str) -> Option<SecretKey> {
        self.0
            .iter()
            .find(|c| c.user() == user && c.domain() == domain)
            .map(ntowf_v2)
    }
}

fn ntlm_cfg(timestamp: Option<u64>) -> NtlmServerConfig {
    NtlmServerConfig {
        lookup: Box::new(Accounts(vec![alice()])),
        server_challenge: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
        timestamp,
        nb_computer_name: "SRV".into(),
        nb_domain_name: "DOM".into(),
        version: None,
        require_128bit: true,
    }
}

fn server(
    version: u32,
    ntlm: Option<NtlmServerConfig>,
    krb: Option<KerberosServerConfig>,
) -> CredSspServer {
    CredSspServer::new(CredSspServerConfig {
        version,
        public_key: pubkey(),
        ntlm,
        kerberos: krb,
    })
    .unwrap()
}

fn client_cfg(version: u32, creds: Credentials) -> CredSspConfig {
    CredSspConfig {
        version,
        credentials: creds,
        workstation: "WS".into(),
        ntlm_version: None,
        server_public_key: pubkey(),
        client_nonce: [0x5a; 32],
        auth_inputs: AuthInputs {
            client_challenge: [0xaa; 8],
            random_session_key: [0xbb; 16],
            current_time: 0x01d0_0000_0000_0000,
            flags: None,
            with_mic: false,
        },
    }
}

/// Run the whole exchange; `Ok` carries both ends for inspection.
fn run(mut client: CredSsp, mut server: CredSspServer) -> Result<(CredSsp, CredSspServer), Error> {
    let mut msg = client.start()?;
    loop {
        let Some(reply) = server.receive(&msg)? else {
            return Ok((client, server));
        };
        msg = client.receive(&reply)?;
    }
}

fn assert_delegated(server: &CredSspServer, creds: &Credentials) {
    let tsc = server.credentials().expect("credentials delivered");
    assert_eq!(tsc.cred_type, 1);
    let pw = TsPasswordCreds::decode(&tsc.credentials).unwrap();
    assert_eq!(pw, TsPasswordCreds::from_credentials(creds));
}

#[test]
fn credssp_server_ntlm_bare_and_spnego_all_versions() {
    for spnego in [false, true] {
        for (cv, sv) in [
            (6, 6),
            (5, 6),
            (6, 5),
            (4, 6),
            (3, 6),
            (6, 4),
            (2, 6),
            (2, 2),
        ] {
            for ts in [None, Some(0x01d0_1234_5678_9abc)] {
                let c = CredSsp::new(client_cfg(cv, alice()))
                    .unwrap()
                    .with_ntlm_policy(NtlmPolicy::strict())
                    .with_spnego(spnego);
                let s = server(sv, Some(ntlm_cfg(ts)), None);
                let (client, server) = run(c, s)
                    .unwrap_or_else(|e| panic!("spnego={spnego} client {cv} server {sv}: {e}"));
                assert!(client.is_complete() && server.is_complete());
                assert_eq!(server.negotiated_version(), cv.min(sv));
                assert_delegated(&server, &alice());
                let id = server.identity().unwrap();
                assert_eq!(
                    (id.mechanism, id.name.as_str(), id.realm_or_domain.as_str()),
                    (Mechanism::Ntlm, "alice", "DOM")
                );
            }
        }
    }
}

#[test]
fn credssp_server_rejects_wrong_password_unknown_user_and_wrong_key() {
    // Wrong password and unknown user fail the same way.
    for creds in [
        Credentials::new("DOM", "alice", "not-the-password"),
        Credentials::new("DOM", "mallory", PASSWORD),
        Credentials::new("OTHER", "alice", PASSWORD),
    ] {
        for spnego in [false, true] {
            let c = CredSsp::new(client_cfg(6, creds.clone()))
                .unwrap()
                .with_spnego(spnego);
            let e = run(c, server(6, Some(ntlm_cfg(Some(1))), None)).unwrap_err();
            assert_eq!(e, Error::Invalid("NTLM logon failure"));
        }
    }
    // The client saw a different public key than the server presented (a man in the middle).
    let mut cfg = client_cfg(6, alice());
    cfg.server_public_key = (0..70u8).collect();
    let c = CredSsp::new(cfg).unwrap();
    assert_eq!(
        run(c, server(6, Some(ntlm_cfg(None)), None)).unwrap_err(),
        Error::Invalid("client public key binding")
    );
    // Version 2 binds the key itself.
    let mut cfg = client_cfg(2, alice());
    cfg.server_public_key = (0..70u8).collect();
    let c = CredSsp::new(cfg).unwrap();
    assert!(run(c, server(2, Some(ntlm_cfg(None)), None)).is_err());
}

#[test]
fn credssp_server_error_response_follows_the_client_version() {
    for (cv, expect) in [(6, true), (3, true), (2, false)] {
        let mut c = CredSsp::new(client_cfg(cv, Credentials::new("DOM", "alice", "bad"))).unwrap();
        let mut s = server(6, Some(ntlm_cfg(None)), None);
        assert!(s.error_response().is_none(), "no error before a failure");
        let first = c.start().unwrap();
        let second = c.receive(&s.receive(&first).unwrap().unwrap()).unwrap();
        s.receive(&second).unwrap_err();
        match (s.error_response(), expect) {
            (Some(bytes), true) => {
                let t = TsRequest::decode(&bytes).unwrap();
                assert_eq!(t.error_code, Some(STATUS_LOGON_FAILURE));
                // The client fails at once with that status and stops.
                c.receive(&bytes).unwrap_err();
                assert_eq!(c.server_error(), Some(STATUS_LOGON_FAILURE));
            }
            (None, false) => {}
            (got, _) => panic!("client {cv}: unexpected {got:?}"),
        }
        // Nothing more is accepted after a failure.
        assert!(s.receive(&second).is_err());
    }
}

#[test]
fn credssp_server_refuses_malformed_unexpected_and_downgraded_input() {
    // Garbage, and every truncation of a good first message, never panics.
    let mut c = CredSsp::new(client_cfg(6, alice())).unwrap();
    let first = c.start().unwrap();
    for n in 0..first.len() {
        let mut s = server(6, Some(ntlm_cfg(None)), None);
        assert!(s.receive(&first[..n]).is_err());
    }
    let mut s = server(6, Some(ntlm_cfg(None)), None);
    assert!(s.receive(&[0xff; 40]).is_err());

    // authInfo straight away, in place of the first message.
    let mut t = TsRequest::new(6);
    t.auth_info = Some(vec![1; 40]);
    assert!(
        server(6, Some(ntlm_cfg(None)), None)
            .receive(&t.encode().unwrap())
            .is_err()
    );

    // MIC downgrade and tampering, by hand with an otherwise valid exchange.
    assert!(manual_bare_ntlm(false, false).is_ok());
    assert_eq!(
        manual_bare_ntlm(true, false).unwrap_err(),
        Error::Invalid("NTLM MIC missing")
    );
    assert_eq!(
        manual_bare_ntlm(false, true).unwrap_err(),
        Error::Invalid("NTLM MIC")
    );
}

/// Bare NTLM driven by hand against a server that sends a timestamp. `strip` removes the
/// timestamp from the CHALLENGE the client sees (so it adds no MIC); `tamper` flips a MIC bit.
/// Everything else is valid, so only the MIC rules can make it fail.
fn manual_bare_ntlm(strip: bool, tamper: bool) -> Result<(), Error> {
    let mut s = server(6, Some(ntlm_cfg(Some(77))), None);
    let mut nc = NtlmClient::new(alice(), "WS", None);
    let mut t = TsRequest::new(6);
    t.nego_tokens = Some(vec![nc.negotiate()?]);
    let ch = TsRequest::decode(&s.receive(&t.encode()?)?.unwrap())?;
    let mut challenge = ch.nego_tokens.unwrap().remove(0);
    if strip {
        let mut c = rdpkit::credssp::ChallengeMessage::decode(&challenge)?;
        let mut pairs = rdpkit::credssp::parse_av_pairs(&c.target_info)?;
        pairs.retain(|p| p.id != rdpkit::credssp::av::TIMESTAMP);
        c.target_info = rdpkit::credssp::encode_av_pairs(&pairs)?;
        challenge = c.encode()?;
    }
    let out = nc.authenticate(&challenge, &client_cfg(6, alice()).auth_inputs)?;
    let mut msg = out.message;
    let flags = AuthenticateMessage::decode(&msg)?.flags;
    if tamper {
        msg[75] ^= 1;
    }
    let mut session = NtlmSession::new(&out.exported_session_key, flags, Role::Client)?;
    let nonce = [1; 32];
    let mut t = TsRequest::new(6);
    t.nego_tokens = Some(vec![msg]);
    t.pub_key_auth = Some(session.seal_message(&client_binding_hash(&nonce, &pubkey()))?);
    t.client_nonce = Some(nonce);
    s.receive(&t.encode()?).map(|_| ())
}

#[test]
fn credssp_server_needs_a_mechanism_and_valid_config() {
    let bad = |version, public_key: Vec<u8>, ntlm: bool| {
        CredSspServer::new(CredSspServerConfig {
            version,
            public_key,
            ntlm: ntlm.then(|| ntlm_cfg(None)),
            kerberos: None,
        })
        .is_err()
    };
    assert!(bad(7, pubkey(), true));
    assert!(bad(1, pubkey(), true));
    assert!(bad(6, vec![], true));
    assert!(bad(6, pubkey(), false));
}

#[test]
fn credssp_server_leaks_no_credential() {
    let c = CredSsp::new(client_cfg(6, alice())).unwrap();
    let s = server(6, Some(ntlm_cfg(None)), None);
    let (_, s) = run(c, s).unwrap();
    let shown = format!("{s:?} {:?}", s.credentials());
    assert!(!shown.contains(PASSWORD), "{shown}");
    let utf16: String = PASSWORD.bytes().map(|b| format!("{b:02x}00")).collect();
    assert!(!shown.to_lowercase().contains(&utf16));
    // Failure paths: the error text names no secret either.
    let bad = Credentials::new("DOM", "alice", "wrong-password-XYZ");
    let e = run(
        CredSsp::new(client_cfg(6, bad)).unwrap(),
        server(6, Some(ntlm_cfg(None)), None),
    )
    .unwrap_err();
    let text = format!("{e} {e:?}");
    assert!(!text.contains("wrong-password-XYZ") && !text.contains(PASSWORD));
    assert!(!format!("{:?}", ntlm_cfg(None)).contains("11"));
}

// ---------------------------------------------------------------------------------------------
// SPNEGO mechanism fallback, with a hand-written initiator
// ---------------------------------------------------------------------------------------------

fn resp(token: &[u8]) -> NegTokenResp {
    let NegotiationToken::Resp(r) = decode_negotiation_token(token).unwrap() else {
        panic!("not a NegTokenResp");
    };
    r
}

/// The initiator offers Kerberos then NTLM with an optimistic token for Kerberos; the acceptor
/// has only NTLM. Returns the acceptor's first reply and the next steps' state.
fn fallback_exchange(
    with_mic: bool,
    flip_mic: bool,
) -> Result<(CredSspServer, NegTokenResp), Error> {
    let mut s = server(6, Some(ntlm_cfg(Some(99))), None);
    let init = NegTokenInit {
        mech_types: vec![OID_KERBEROS_V5.to_vec(), OID_NTLM.to_vec()],
        mech_token: Some(b"optimistic kerberos token the acceptor cannot use".to_vec()),
        ..NegTokenInit::default()
    };
    let mech_list = init.mech_list_der().unwrap();
    let mut t = TsRequest::new(6);
    t.nego_tokens = Some(vec![init.encode_initial_context_token().unwrap()]);
    let reply = TsRequest::decode(&s.receive(&t.encode()?)?.unwrap())?;
    let first = resp(&reply.nego_tokens.unwrap()[0]);
    assert_eq!(first.neg_state, Some(NegState::AcceptIncomplete));
    assert_eq!(first.supported_mech.as_deref(), Some(OID_NTLM));
    assert!(
        first.response_token.is_none(),
        "the optimistic token is dropped"
    );

    // The initiator sends NTLM's first token again.
    let mut nc = NtlmClient::new(alice(), "WS", None).with_policy(NtlmPolicy::strict());
    let neg = nc.negotiate()?;
    let mut t = TsRequest::new(6);
    t.nego_tokens = Some(vec![
        NegTokenResp {
            response_token: Some(neg),
            ..NegTokenResp::default()
        }
        .encode()?,
    ]);
    let reply = TsRequest::decode(&s.receive(&t.encode()?)?.unwrap())?;
    let r = resp(&reply.nego_tokens.unwrap()[0]);
    assert!(
        r.supported_mech.is_none(),
        "supportedMech only in the first reply"
    );
    let challenge = r.response_token.unwrap();

    let out = nc.authenticate(&challenge, &client_cfg(6, alice()).auth_inputs)?;
    let flags = AuthenticateMessage::decode(&out.message)?.flags;
    let mut session = NtlmSession::new(&out.exported_session_key, flags, Role::Client)?;
    let mut mic = with_mic.then(|| session.sign_restoring_handle(&mech_list));
    if flip_mic {
        if let Some(m) = mic.as_mut() {
            m[15] ^= 1;
        }
    }
    let nonce = [0x42; 32];
    let sealed = session.seal_message(&client_binding_hash(&nonce, &pubkey()))?;
    let mut t = TsRequest::new(6);
    t.nego_tokens = Some(vec![
        NegTokenResp {
            response_token: Some(out.message),
            mech_list_mic: mic.map(|m| m.to_vec()),
            ..NegTokenResp::default()
        }
        .encode()?,
    ]);
    t.pub_key_auth = Some(sealed);
    t.client_nonce = Some(nonce);
    let reply = TsRequest::decode(&s.receive(&t.encode()?)?.unwrap())?;
    let closing = resp(&reply.nego_tokens.as_ref().unwrap()[0]);
    assert_eq!(closing.neg_state, Some(NegState::AcceptCompleted));
    // The acceptor's own MIC verifies, and the sealed server hash opens (so the MIC came first).
    let sig: [u8; 16] = closing
        .mech_list_mic
        .as_deref()
        .unwrap()
        .try_into()
        .unwrap();
    session.verify_restoring_handle(&sig, &mech_list)?;
    let got = session.unseal_message(&reply.pub_key_auth.unwrap())?;
    assert_eq!(got, server_binding_hash(&nonce, &pubkey()));
    let mut t = TsRequest::new(6);
    t.auth_info = Some(
        session.seal_message(
            &rdpkit::credssp::TsCredentials::from_password(&TsPasswordCreds::from_credentials(
                &alice(),
            ))?
            .encode()?,
        )?,
    );
    assert!(s.receive(&t.encode()?)?.is_none());
    Ok((s, closing))
}

#[test]
fn credssp_server_spnego_falls_back_to_a_later_mechanism() {
    let (s, _) = fallback_exchange(true, false).unwrap();
    assert!(s.is_complete());
    assert_delegated(&s, &alice());
    assert_eq!(s.identity().unwrap().mechanism, Mechanism::Ntlm);
    // Late fallback makes the mechListMIC mandatory (RFC 4178 5): without it the acceptor stops.
    assert_eq!(
        fallback_exchange(false, false).unwrap_err(),
        Error::Invalid("mechListMIC missing")
    );
    // A MIC over the wrong octets fails.
    assert!(fallback_exchange(true, true).is_err());
}

#[test]
fn credssp_server_spnego_without_a_common_mechanism_fails() {
    let mut s = server(6, Some(ntlm_cfg(None)), None);
    let init = NegTokenInit {
        mech_types: vec![OID_KERBEROS_V5.to_vec()],
        mech_token: Some(vec![0x60, 0x00]),
        ..NegTokenInit::default()
    };
    let mut t = TsRequest::new(6);
    t.nego_tokens = Some(vec![init.encode_initial_context_token().unwrap()]);
    assert!(s.receive(&t.encode().unwrap()).is_err());
    assert!(s.error_response().is_some());
}

// ---------------------------------------------------------------------------------------------
// Kerberos AP-REQ acceptance
// ---------------------------------------------------------------------------------------------

const CUSEC: u32 = 31_337;

fn ktime() -> KerberosTime {
    KerberosTime::from_unix(1_780_315_200).unwrap()
}

fn key_of(etype: i32, seed: u8) -> EncryptionKey {
    let len = EncType::from_code(etype).unwrap().key_len();
    EncryptionKey::new(
        etype,
        (0..len)
            .map(|i| seed.wrapping_add(u8::try_from(i).unwrap() * 7))
            .collect(),
    )
}

fn conf_for(etype: i32, seed: u8) -> Vec<u8> {
    let len = EncType::from_code(etype).unwrap().confounder_len();
    (0..len).map(|i| seed ^ u8::try_from(i).unwrap()).collect()
}

/// Opens a ticket whose encrypted part is the session key under the service key (the test
/// fixture of `kerberos_credssp.rs`), and keeps a replay cache.
struct Kdcless {
    etype: i32,
    service_key: EncryptionKey,
    seen: Rc<RefCell<Vec<(String, i64, u32)>>>,
}

impl KerberosAcceptor for Kdcless {
    fn open_ticket(&mut self, ticket: &Ticket) -> Result<AcceptedTicket, Error> {
        let plain = self.service_key.decrypt(2, &ticket.enc_part.cipher)?;
        Ok(AcceptedTicket {
            session_key: EncryptionKey::new(self.etype, plain.to_vec()),
            crealm: "EXAMPLE.COM".into(),
            cname: PrincipalName::new(name_type::PRINCIPAL, &["alice"]),
        })
    }

    fn replayed(
        &mut self,
        crealm: &str,
        cname: &PrincipalName,
        ctime: KerberosTime,
        cusec: u32,
    ) -> bool {
        let id = (
            format!("{crealm}/{}", cname.name_string.join("/")),
            ctime.unix(),
            cusec,
        );
        let mut seen = self.seen.borrow_mut();
        if seen.contains(&id) {
            return true;
        }
        seen.push(id);
        false
    }
}

struct Krb {
    etype: i32,
    service_key: EncryptionKey,
    session: EncryptionKey,
    ticket: Ticket,
    isub: Option<EncryptionKey>,
    seen: Rc<RefCell<Vec<(String, i64, u32)>>>,
}

impl Krb {
    fn new(etype: i32, init_subkey: bool) -> Self {
        let service_key = key_of(etype, 90);
        let session = key_of(etype, 100);
        let ticket = Ticket {
            realm: "EXAMPLE.COM".into(),
            sname: PrincipalName::new(name_type::SRV_HST, &["TERMSRV", "srv.example.com"]),
            enc_part: EncryptedData {
                etype,
                kvno: Some(3),
                cipher: service_key
                    .encrypt(2, &conf_for(etype, 7), session.expose_value())
                    .unwrap(),
            },
        };
        Self {
            etype,
            service_key,
            session,
            ticket,
            isub: init_subkey.then(|| key_of(etype, 130)),
            seen: Rc::default(),
        }
    }

    fn client(&self, version: u32, ctime: KerberosTime, mutual: bool) -> CredSsp {
        let ap_req = build_ap_req(
            &ApReqParams {
                ticket: &self.ticket,
                session_key: &self.session,
                crealm: "EXAMPLE.COM",
                cname: &PrincipalName::new(name_type::PRINCIPAL, &["alice"]),
                ctime,
                cusec: CUSEC,
                subkey: self.isub.as_ref(),
                seq_number: 0x0102_0304,
                gss_flags: gss_flag::MUTUAL
                    | gss_flag::REPLAY
                    | gss_flag::SEQUENCE
                    | gss_flag::CONF
                    | gss_flag::INTEG,
                channel_bindings: [0; 16],
                mutual_required: mutual,
            },
            &conf_for(self.etype, 11),
        )
        .unwrap();
        CredSsp::new(client_cfg(version, alice()))
            .unwrap()
            .with_kerberos(KerberosConfig {
                ap_req,
                session_key: self.session.clone(),
                subkey: self.isub.clone(),
                ctime,
                cusec: CUSEC,
                seq_number: 0x0102_0304,
                oid: KerberosOid::Microsoft,
                confounders: [[0x11; 16], [0x22; 16]],
            })
    }

    fn server_cfg(&self, now: KerberosTime, subkey: Option<EncryptionKey>) -> KerberosServerConfig {
        KerberosServerConfig {
            acceptor: Box::new(Kdcless {
                etype: self.etype,
                service_key: self.service_key.clone(),
                seen: Rc::clone(&self.seen),
            }),
            now,
            max_skew_secs: 300,
            subkey,
            seq_number: 0x0a0b_0c0d,
            ap_rep_confounder: [0x33; 16],
            wrap_confounder: [0x44; 16],
            wrap_style: WrapStyle::default(),
        }
    }
}

#[test]
fn credssp_server_accepts_a_kerberos_ap_req_for_every_key_type() {
    // RC4-HMAC is not driven by `CredSsp`: its client passes 16-octet confounders, which an RC4
    // Wrap refuses (`invalid confounder length`); `credssp_server_kerberos_by_hand_*` covers RC4.
    for etype in [ETYPE_AES128_CTS_HMAC_SHA1_96, ETYPE_AES256_CTS_HMAC_SHA1_96] {
        for (isub, asub) in [(false, false), (true, false), (false, true), (true, true)] {
            for version in [6, 4, 2] {
                let k = Krb::new(etype, isub);
                let sub = asub.then(|| key_of(etype, 150));
                let s = server(6, None, Some(k.server_cfg(ktime(), sub)));
                let (client, server) =
                    run(k.client(version, ktime(), true), s).unwrap_or_else(|e| {
                        panic!("etype {etype} isub {isub} asub {asub} v{version}: {e}")
                    });
                assert!(client.is_complete() && server.is_complete());
                assert_delegated(&server, &alice());
                let id = server.identity().unwrap();
                assert_eq!(id.mechanism, Mechanism::Kerberos);
                assert_eq!(
                    (id.realm_or_domain.as_str(), id.name.as_str()),
                    ("EXAMPLE.COM", "alice")
                );
            }
        }
    }
}

#[test]
fn credssp_server_kerberos_with_ntlm_also_offered_still_picks_kerberos() {
    let k = Krb::new(ETYPE_AES256_CTS_HMAC_SHA1_96, true);
    let s = server(6, Some(ntlm_cfg(None)), Some(k.server_cfg(ktime(), None)));
    let (_, server) = run(k.client(6, ktime(), true), s).unwrap();
    assert_eq!(server.identity().unwrap().mechanism, Mechanism::Kerberos);
}

#[test]
fn credssp_server_refuses_bad_kerberos_requests() {
    let etype = ETYPE_AES256_CTS_HMAC_SHA1_96;
    // Replay: the same authenticator twice, against one acceptor's cache.
    let k = Krb::new(etype, true);
    run(
        k.client(6, ktime(), true),
        server(6, None, Some(k.server_cfg(ktime(), None))),
    )
    .unwrap();
    assert_eq!(
        run(
            k.client(6, ktime(), true),
            server(6, None, Some(k.server_cfg(ktime(), None)))
        )
        .unwrap_err(),
        Error::Invalid("replayed authenticator")
    );
    // Clock skew, either way.
    let k = Krb::new(etype, true);
    for now in [1_780_315_200 + 301, 1_780_315_200 - 301] {
        let now = KerberosTime::from_unix(now).unwrap();
        assert_eq!(
            run(
                k.client(6, ktime(), true),
                server(6, None, Some(k.server_cfg(now, None)))
            )
            .unwrap_err(),
            Error::Invalid("Kerberos clock skew")
        );
    }
    // Just inside the window.
    let now = KerberosTime::from_unix(1_780_315_200 + 300).unwrap();
    run(
        k.client(6, ktime(), true),
        server(6, None, Some(k.server_cfg(now, None))),
    )
    .unwrap();
    // A ticket the service key cannot open.
    let k = Krb::new(etype, false);
    let mut cfg = k.server_cfg(ktime(), None);
    cfg.acceptor = Box::new(Kdcless {
        etype,
        service_key: key_of(etype, 1),
        seen: Rc::default(),
    });
    assert!(run(k.client(6, ktime(), true), server(6, None, Some(cfg))).is_err());
    // The client's public-key binding is checked under Kerberos too.
    let k = Krb::new(etype, false);
    let mut c = k.client(6, ktime(), true);
    let mut s = server(6, None, Some(k.server_cfg(ktime(), None)));
    let m1 = c.start().unwrap();
    let r1 = s.receive(&m1).unwrap().unwrap();
    let m2 = c.receive(&r1).unwrap();
    let mut t = TsRequest::decode(&m2).unwrap();
    t.pub_key_auth.as_mut().unwrap()[20] ^= 0x01;
    assert!(s.receive(&t.encode().unwrap()).is_err());
    // A MIC that does not verify.
    let k = Krb::new(etype, false);
    let mut c = k.client(6, ktime(), true);
    let mut s = server(6, None, Some(k.server_cfg(ktime(), None)));
    let r1 = s.receive(&c.start().unwrap()).unwrap().unwrap();
    let m2 = c.receive(&r1).unwrap();
    let mut t = TsRequest::decode(&m2).unwrap();
    let mut tok = resp(&t.nego_tokens.as_ref().unwrap()[0]);
    tok.mech_list_mic.as_mut().unwrap()[20] ^= 0x01;
    t.nego_tokens = Some(vec![tok.encode().unwrap()]);
    assert!(s.receive(&t.encode().unwrap()).is_err());
}

#[test]
fn credssp_server_kerberos_requires_mutual_authentication() {
    // An AP-REQ without mutual-required cannot be answered with an AP-REP; the client refuses to
    // start with one, so craft the first message from a good client's and clear the option bit.
    let k = Krb::new(ETYPE_AES128_CTS_HMAC_SHA1_96, false);
    let mut c = k.client(6, ktime(), true);
    let first = c.start().unwrap();
    // Authenticator and ticket are untouched; flip ap-options by re-encoding the AP-REQ.
    let t = TsRequest::decode(&first).unwrap();
    let init = rdpkit::spnego::decode_initial_context_token(&t.nego_tokens.unwrap()[0]).unwrap();
    let g = rdpkit::kerberos::gss_unframe(init.mech_token.as_ref().unwrap()).unwrap();
    let mut ap = rdpkit::kerberos::ApReq::decode(&g.message).unwrap();
    ap.ap_options = 0;
    let framed =
        rdpkit::kerberos::gss_frame(&g.mech, rdpkit::kerberos::TOK_AP_REQ, &ap.encode().unwrap())
            .unwrap();
    let init = NegTokenInit {
        mech_token: Some(framed),
        ..init
    };
    let mut t = TsRequest::new(6);
    t.nego_tokens = Some(vec![init.encode_initial_context_token().unwrap()]);
    let mut s = server(6, None, Some(k.server_cfg(ktime(), None)));
    assert_eq!(
        s.receive(&t.encode().unwrap()).unwrap_err(),
        Error::Invalid("AP-REQ without mutual-required")
    );
}

#[test]
fn credssp_server_kerberos_leaks_no_key() {
    let k = Krb::new(ETYPE_AES256_CTS_HMAC_SHA1_96, true);
    let cfg = k.server_cfg(ktime(), Some(key_of(ETYPE_AES256_CTS_HMAC_SHA1_96, 150)));
    let shown = format!("{cfg:?}");
    let key_hex: String = k
        .session
        .expose_value()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(!shown.contains(&key_hex));
    assert!(shown.contains("redacted") || !shown.contains("subkey: Some(EncryptionKey { value"));
    let (_, s) = run(k.client(6, ktime(), true), server(6, None, Some(cfg))).unwrap();
    assert!(!format!("{s:?}").contains(&key_hex));
}

/// A Kerberos initiator written out by hand, so that it can offer any mechanism list and use
/// RC4-HMAC. `mech_types` is the offered list; the Kerberos OID is the one at `krb_at`.
fn krb_by_hand(
    k: &Krb,
    mech_types: &[Vec<u8>],
    krb_at: usize,
    server: &mut CredSspServer,
) -> Result<(), Error> {
    let ct = ktime();
    let cseq = 0x0102_0304u32;
    let ap_req = build_ap_req(
        &ApReqParams {
            ticket: &k.ticket,
            session_key: &k.session,
            crealm: "EXAMPLE.COM",
            cname: &PrincipalName::new(name_type::PRINCIPAL, &["alice"]),
            ctime: ct,
            cusec: CUSEC,
            subkey: k.isub.as_ref(),
            seq_number: cseq,
            gss_flags: gss_flag::MUTUAL | gss_flag::SEQUENCE | gss_flag::CONF | gss_flag::INTEG,
            channel_bindings: [0; 16],
            mutual_required: true,
        },
        &conf_for(k.etype, 11),
    )?;
    let framed = gss_frame(&mech_types[krb_at], TOK_AP_REQ, &ap_req)?;
    let optimistic = krb_at == 0;
    let init = NegTokenInit {
        mech_types: mech_types.to_vec(),
        mech_token: Some(if optimistic {
            framed.clone()
        } else {
            b"NTLMSSP  not a message".to_vec()
        }),
        ..NegTokenInit::default()
    };
    let mech_list = init.mech_list_der()?;
    let mut t = TsRequest::new(6);
    t.nego_tokens = Some(vec![init.encode_initial_context_token()?]);
    let mut reply = TsRequest::decode(&server.receive(&t.encode()?)?.unwrap())?;
    let mut first = resp(&reply.nego_tokens.take().unwrap()[0]);
    assert_eq!(
        first.supported_mech.as_deref(),
        Some(mech_types[krb_at].as_slice())
    );
    if !optimistic {
        // Late fallback: the acceptor named Kerberos and sent no token; send the AP-REQ again.
        assert!(first.response_token.is_none());
        let mut t = TsRequest::new(6);
        t.nego_tokens = Some(vec![
            NegTokenResp {
                response_token: Some(framed),
                ..NegTokenResp::default()
            }
            .encode()?,
        ]);
        reply = TsRequest::decode(&server.receive(&t.encode()?)?.unwrap())?;
        first = resp(&reply.nego_tokens.take().unwrap()[0]);
        assert!(first.supported_mech.is_none());
    }
    assert_eq!(first.neg_state, Some(NegState::AcceptIncomplete));
    let g = gss_unframe(&first.response_token.unwrap())?;
    assert_eq!(
        g.mech, mech_types[krb_at],
        "AP-REP framed with the chosen OID"
    );
    let Reply::Granted(info) = process_ap_rep(&g.message, &k.session, ct, CUSEC)? else {
        panic!("KRB-ERROR");
    };
    let key = info
        .subkey
        .clone()
        .or_else(|| k.isub.clone())
        .unwrap_or_else(|| k.session.clone());
    let mut ctx = GssContext::new(
        key,
        true,
        info.subkey.is_some(),
        u64::from(cseq),
        u64::from(info.seq_number.unwrap()),
    )?;
    ctx.verify_mic(first.mech_list_mic.as_deref().unwrap(), &mech_list)?;
    let mic = ctx.get_mic(&mech_list)?;
    let n = EncType::from_code(k.etype).unwrap().confounder_len();
    let nonce = [0x42; 32];
    let mut t = TsRequest::new(6);
    t.nego_tokens = Some(vec![
        NegTokenResp {
            neg_state: Some(NegState::AcceptCompleted),
            mech_list_mic: Some(mic),
            ..NegTokenResp::default()
        }
        .encode()?,
    ]);
    t.pub_key_auth = Some(ctx.wrap(
        &client_binding_hash(&nonce, &pubkey()),
        true,
        &[0x21; 16][..n],
    )?);
    t.client_nonce = Some(nonce);
    let reply = TsRequest::decode(&server.receive(&t.encode()?)?.unwrap())?;
    let got = ctx.unwrap_sealed(&reply.pub_key_auth.unwrap())?;
    assert_eq!(got, server_binding_hash(&nonce, &pubkey()));
    let creds = rdpkit::credssp::TsCredentials::from_password(&TsPasswordCreds::from_credentials(
        &alice(),
    ))?
    .encode()?;
    let mut t = TsRequest::new(6);
    t.auth_info = Some(ctx.wrap(&creds, true, &[0x22; 16][..n])?);
    assert!(server.receive(&t.encode()?)?.is_none());
    Ok(())
}

#[test]
fn credssp_server_kerberos_by_hand_rc4_and_late_fallback() {
    // RC4-HMAC end to end, optimistic.
    for etype in [ETYPE_RC4_HMAC, ETYPE_AES128_CTS_HMAC_SHA1_96] {
        for isub in [false, true] {
            let k = Krb::new(etype, isub);
            let mut s = server(6, None, Some(k.server_cfg(ktime(), None)));
            krb_by_hand(
                &k,
                &[OID_KERBEROS_V5.to_vec(), OID_NTLM.to_vec()],
                0,
                &mut s,
            )
            .unwrap_or_else(|e| panic!("etype {etype}: {e}"));
            assert_delegated(&s, &alice());
            assert_eq!(s.identity().unwrap().mechanism, Mechanism::Kerberos);
        }
    }
    // The Microsoft OID in the list is answered with the same OID.
    let k = Krb::new(ETYPE_AES256_CTS_HMAC_SHA1_96, false);
    let mut s = server(6, None, Some(k.server_cfg(ktime(), None)));
    krb_by_hand(
        &k,
        &[OID_MS_KERBEROS_V5.to_vec(), OID_KERBEROS_V5.to_vec()],
        0,
        &mut s,
    )
    .unwrap();
    // Late fallback to Kerberos: the initiator's first choice is NTLM, which this acceptor lacks.
    let k = Krb::new(ETYPE_AES256_CTS_HMAC_SHA1_96, true);
    let mut s = server(6, None, Some(k.server_cfg(ktime(), None)));
    krb_by_hand(
        &k,
        &[OID_NTLM.to_vec(), OID_KERBEROS_V5.to_vec()],
        1,
        &mut s,
    )
    .unwrap();
    assert_eq!(s.identity().unwrap().mechanism, Mechanism::Kerberos);
}
