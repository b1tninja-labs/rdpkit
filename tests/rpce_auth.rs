//! `rpce::Auth` over the crate's NTLM and Kerberos (`src/rpce_auth.rs`): a client and a server side
//! in memory. The server side is written here from the public API; it shares the crate's key
//! derivation and token code with the client, so these tests show that the two halves agree, not
//! that a Windows peer would. The pieces that do not rest on that agreement are checked apart: the
//! NTLM sealing against MS-NLMP 4.2.4.4, and the NTLM and AES multi-buffer layouts against a
//! reconstruction from the primitives. MS-KILE gives no octets for an AES `GSS_WrapEx`.

#![allow(
    clippy::doc_markdown,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::cast_possible_truncation
)]

use rdpkit::Error;
use rdpkit::credssp::crypto::{Rc4, hmac_md5, rc4};
use rdpkit::credssp::{
    AuthInputs, AuthenticateMessage, AvPair, ChallengeMessage, Credentials, DEFAULT_CLIENT_FLAGS,
    NtlmClient, NtlmSession, Role, SecretKey, av, compute_ntlmv2_response, encode_av_pairs, flag,
    seal_key, sign_key,
};
use rdpkit::kerberos::{
    ApRep, ApReq, ApReqOptions, ApReqParams, Authenticator, ETYPE_AES128_CTS_HMAC_SHA1_96,
    ETYPE_AES256_CTS_HMAC_SHA1_96, ETYPE_RC4_HMAC, EncApRepPart, EncryptedData, EncryptionKey,
    GssContext, KerberosTime, MIC_TOKEN_LEN, PrincipalName, Ticket, WRAP_EX_TOKEN_LEN, crypto,
    gss_flag, usage,
};
use rdpkit::rpce::{
    AUTHN_GSS_KERBEROS, AUTHN_LEVEL_CONNECT, AUTHN_LEVEL_PKT, AUTHN_LEVEL_PKT_INTEGRITY,
    AUTHN_LEVEL_PKT_PRIVACY, AUTHN_WINNT, Auth, AuthStep, AuthTrailer, BindAckBody, BindState,
    Body, CallKind, Client, ClientConfig, ContextResult, Event, FEATURE_KEEP_CONNECTION_ON_ORPHAN,
    NDR_SYNTAX, PFC_FIRST_FRAG, PFC_LAST_FRAG, PFC_SUPPORT_HEADER_SIGN, PTYPE_ALTER_CONTEXT,
    PTYPE_AUTH3, Pdu, RESULT_ACCEPTANCE, RESULT_NEGOTIATE_ACK, SyntaxId, Uuid, VerificationTrailer,
};
use rdpkit::rpce_auth::{KerberosAuth, NtlmAuth, RandomSource};
use rdpkit::tsgu_rpc::TS_PROXY_INTERFACE;

const CONTEXT_ID: u32 = 79231;

fn creds() -> Credentials {
    Credentials::new("Domain", "User", "Password")
}

fn ntlm_auth(level: u8) -> NtlmAuth {
    let client = NtlmClient::new(creds(), "COMPUTER", None);
    let inputs = AuthInputs {
        client_challenge: [0xaa; 8],
        random_session_key: [0x55; 16],
        current_time: 0,
        flags: None,
        with_mic: false,
    };
    NtlmAuth::new(client, inputs, level, CONTEXT_ID).unwrap()
}

// ---------------------------------------------------------------------------------------------
// The server's side of the RPC exchange
// ---------------------------------------------------------------------------------------------

fn bind_ack(ptype_alter: bool, call_id: u32, flags: u8, auth: Option<AuthTrailer>) -> Vec<u8> {
    let body = BindAckBody {
        max_xmit_frag: 5840,
        max_recv_frag: 5840,
        assoc_group_id: 7,
        sec_addr: Vec::new(),
        results: vec![ContextResult {
            result: RESULT_ACCEPTANCE,
            reason: 0,
            transfer_syntax: NDR_SYNTAX,
        }],
    };
    Pdu {
        pfc_flags: PFC_FIRST_FRAG | PFC_LAST_FRAG | flags,
        call_id,
        body: if ptype_alter {
            Body::AlterContextResp(body)
        } else {
            Body::BindAck(body)
        },
        auth,
    }
    .encode()
    .unwrap()
}

fn trailer(auth_type: u8, level: u8, token: Vec<u8>) -> AuthTrailer {
    AuthTrailer {
        auth_type,
        auth_level: level,
        context_id: CONTEXT_ID,
        token,
    }
}

/// The server's half of a security context.
enum ServerContext {
    Ntlm(Box<NtlmSession>),
    Kerberos(Box<GssContext>, bool),
}

struct Server {
    auth_type: u8,
    level: u8,
    context: ServerContext,
}

impl Server {
    /// Check, and at privacy open, one request fragment; return the PDU with its clear stub.
    fn open(&mut self, raw: &mut [u8]) -> Result<Pdu, Error> {
        let lay = Pdu::auth_layout(raw)?.ok_or(Error::Invalid("no trailer"))?;
        let privacy = self.level == AUTHN_LEVEL_PKT_PRIVACY;
        let (head, tail) = raw.split_at_mut(lay.fixed_end);
        let (body, tail) = tail.split_at_mut(lay.trailer_off - lay.fixed_end);
        let (sec, token) = tail.split_at(8);
        match &mut self.context {
            ServerContext::Ntlm(s) => {
                if privacy {
                    s.unseal_in_place(token, head, body, sec)?;
                } else {
                    s.verify_parts(token, &[head, body, sec])?;
                }
            }
            ServerContext::Kerberos(c, header_signing) => {
                let (head, sec): (&[u8], &[u8]) = if *header_signing {
                    (head, sec)
                } else {
                    (&[], &[])
                };
                if privacy {
                    c.unwrap_in_place(head, body, sec, token)?;
                } else {
                    c.verify_mic(token, &[head, body, sec].concat())?;
                }
            }
        }
        Pdu::decode(raw)
    }

    /// One protected response fragment.
    fn response(&mut self, call_id: u32, flags: u8, stub: &[u8]) -> Vec<u8> {
        let privacy = self.level == AUTHN_LEVEL_PKT_PRIVACY;
        let token_len = match (&self.context, privacy) {
            (ServerContext::Ntlm(_), _) => 16,
            (ServerContext::Kerberos(..), true) => WRAP_EX_TOKEN_LEN,
            (ServerContext::Kerberos(..), false) => MIC_TOKEN_LEN,
        };
        let mut raw = Pdu {
            pfc_flags: flags,
            call_id,
            body: Body::Response {
                alloc_hint: stub.len() as u32,
                context_id: 0,
                cancel_count: 0,
                stub: stub.to_vec(),
            },
            auth: Some(trailer(self.auth_type, self.level, vec![0; token_len])),
        }
        .encode()
        .unwrap();
        let lay = Pdu::auth_layout(&raw).unwrap().unwrap();
        let (head, tail) = raw.split_at_mut(lay.fixed_end);
        let (body, tail) = tail.split_at_mut(lay.trailer_off - lay.fixed_end);
        let (sec, token) = tail.split_at_mut(8);
        match &mut self.context {
            ServerContext::Ntlm(s) => {
                let sig = if privacy {
                    s.seal_in_place(head, body, sec).unwrap()
                } else {
                    s.sign_parts(&[head, body, sec])
                };
                token.copy_from_slice(&sig);
            }
            ServerContext::Kerberos(c, header_signing) => {
                let (head, sec): (&[u8], &[u8]) = if *header_signing {
                    (head, sec)
                } else {
                    (&[], &[])
                };
                if privacy {
                    c.wrap_in_place(head, body, sec, &[9; 16], token).unwrap();
                } else {
                    token.copy_from_slice(&c.get_mic(&[head, body, sec].concat()).unwrap());
                }
            }
        }
        raw
    }
}

// ---------------------------------------------------------------------------------------------
// NTLM
// ---------------------------------------------------------------------------------------------

const SERVER_CHALLENGE: [u8; 8] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];

fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn challenge(flags: u32) -> Vec<u8> {
    let pair = |id, value| AvPair { id, value };
    ChallengeMessage {
        flags,
        server_challenge: SERVER_CHALLENGE,
        target_name: utf16le("Server"),
        target_info: encode_av_pairs(&[
            pair(av::NB_DOMAIN_NAME, utf16le("Domain")),
            pair(av::NB_COMPUTER_NAME, utf16le("Server")),
            pair(
                av::TIMESTAMP,
                0x01d0_0000_0000_0000_u64.to_le_bytes().to_vec(),
            ),
        ])
        .unwrap(),
        version: None,
    }
    .encode()
    .unwrap()
}

const SERVER_FLAGS: u32 =
    DEFAULT_CLIENT_FLAGS & !flag::NEGOTIATE_VERSION | flag::NEGOTIATE_TARGET_INFO;

/// Verify the AUTHENTICATE as a server with the password would and derive the server's session.
fn ntlm_accept(authenticate: &[u8]) -> NtlmSession {
    let auth = AuthenticateMessage::decode(authenticate).unwrap();
    let nt = &auth.nt_response;
    let time = u64::from_le_bytes(nt[24..32].try_into().unwrap());
    let client_challenge: [u8; 8] = nt[32..40].try_into().unwrap();
    let server_name = &nt[44..nt.len() - 4];
    let expected = compute_ntlmv2_response(
        &creds(),
        &SERVER_CHALLENGE,
        &client_challenge,
        time,
        server_name,
        true,
    )
    .unwrap();
    assert_eq!(&expected.nt_response, nt, "the server accepts the response");
    let exported = rc4(
        expected.session_base_key.expose(),
        &auth.encrypted_session_key,
    );
    let exported = SecretKey::new(exported.try_into().unwrap());
    NtlmSession::new(&exported, auth.flags, Role::Server).unwrap()
}

/// The three legs; the client is `Bound` and the server holds the session.
fn ntlm_bound(level: u8, max_frag: u16) -> (Client, Server) {
    let mut cfg = ClientConfig::new(TS_PROXY_INTERFACE);
    cfg.max_xmit_frag = max_frag;
    let mut client = Client::new(cfg, Some(Box::new(ntlm_auth(level)))).unwrap();
    let bind = Pdu::decode(&client.start().unwrap()).unwrap();
    assert_eq!(bind.pfc_flags & PFC_SUPPORT_HEADER_SIGN, 4);
    let t = bind.auth.unwrap();
    assert_eq!(
        (t.auth_type, t.auth_level, t.context_id),
        (AUTHN_WINNT, level, CONTEXT_ID)
    );
    assert!(t.token.starts_with(b"NTLMSSP\0\x01"));
    let ack = bind_ack(
        false,
        1,
        PFC_SUPPORT_HEADER_SIGN,
        Some(trailer(AUTHN_WINNT, level, challenge(SERVER_FLAGS))),
    );
    let out = client.feed(&ack).unwrap();
    assert!(matches!(out.events[..], [Event::Bound { .. }]));
    assert_eq!(out.send[2], PTYPE_AUTH3);
    let auth3 = Pdu::decode(&out.send).unwrap();
    let session = ntlm_accept(&auth3.auth.unwrap().token);
    (
        client,
        Server {
            auth_type: AUTHN_WINNT,
            level,
            context: ServerContext::Ntlm(Box::new(session)),
        },
    )
}

/// Calls in both directions, the request and the response both fragmented.
fn exchange(client: &mut Client, server: &mut Server, privacy: bool) {
    for round in 0..3u8 {
        let stub: Vec<u8> = (0..700u32).map(|i| (i % 251) as u8 ^ round).collect();
        let (id, bytes) = client.call(1, &stub, CallKind::Normal).unwrap();
        let mut rest = &bytes[..];
        let mut got = Vec::new();
        let mut fragments = 0;
        while !rest.is_empty() {
            let n = Pdu::frame_len(rest).unwrap().unwrap();
            let mut one = rest[..n].to_vec();
            let lay = Pdu::auth_layout(&one).unwrap().unwrap();
            // The sealed segment is a whole number of AES blocks.
            assert_eq!((lay.trailer_off - lay.fixed_end) % 16, 0);
            // The last fragment may hold fewer than 32 octets of the stub.
            let head = (stub.len() - got.len()).min(32);
            let clear_on_the_wire =
                one[lay.fixed_end..lay.fixed_end + head] == stub[got.len()..][..head];
            assert_eq!(clear_on_the_wire, !privacy);
            let Body::Request { stub, .. } = server.open(&mut one).unwrap().body else {
                panic!("not a request")
            };
            got.extend_from_slice(&stub);
            rest = &rest[n..];
            fragments += 1;
        }
        assert!(fragments > 1);
        // Without header signing the verification trailer follows the stub (MS-RPCE 2.2.2.13).
        if matches!(server.context, ServerContext::Kerberos(_, false)) {
            let (at, trailer) = VerificationTrailer::find(&got, stub.len())
                .unwrap()
                .expect("a verification trailer");
            // Aligned within its own PDU, so up to three octets past the stub.
            assert!((stub.len()..stub.len() + 4).contains(&at));
            assert_eq!(trailer.header2.map(|h| (h.call_id, h.opnum)), Some((id, 1)));
            got.truncate(stub.len());
        }
        assert_eq!(got, stub);

        let answer: Vec<u8> = stub.iter().rev().copied().collect();
        let mut wire = server.response(id, PFC_FIRST_FRAG, &answer[..321]);
        wire.extend(server.response(id, PFC_LAST_FRAG, &answer[321..]));
        let out = client.feed(&wire).unwrap();
        assert_eq!(
            out.events,
            vec![Event::Response {
                call_id: id,
                stub: answer
            }]
        );
    }
}

#[test]
fn ntlm_bind_and_calls_at_packet_integrity_and_privacy() {
    for level in [AUTHN_LEVEL_PKT_INTEGRITY, AUTHN_LEVEL_PKT_PRIVACY] {
        let (mut client, mut server) = ntlm_bound(level, 256);
        exchange(&mut client, &mut server, level == AUTHN_LEVEL_PKT_PRIVACY);
    }
}

/// Flip one octet of each protected segment and of the token: each is refused and ends the client.
fn assert_tampering_is_refused(mut bound: impl FnMut() -> (Client, Server)) {
    for segment in 0..4 {
        let (mut client, mut server) = bound();
        let (id, _) = client.call(1, b"question", CallKind::Normal).unwrap();
        let mut wire = server.response(id, 3, b"an answer");
        let lay = Pdu::auth_layout(&wire).unwrap().unwrap();
        // The header octet is the response's cancel_count, which nothing else checks.
        let at = [
            22,
            lay.fixed_end,
            lay.trailer_off + 3,
            lay.token_off + 20 % 16,
        ][segment];
        wire[at] ^= 1;
        assert!(client.feed(&wire).is_err(), "segment {segment}");
        assert_eq!(client.state(), BindState::Failed);
    }
}

#[test]
fn ntlm_tampering_is_refused() {
    for level in [AUTHN_LEVEL_PKT_INTEGRITY, AUTHN_LEVEL_PKT_PRIVACY] {
        assert_tampering_is_refused(|| ntlm_bound(level, 5840));
    }
}

#[test]
fn ntlm_refuses_a_server_without_the_capability_the_level_needs() {
    for (level, cleared) in [
        (AUTHN_LEVEL_PKT_PRIVACY, flag::NEGOTIATE_SEAL),
        (AUTHN_LEVEL_PKT_INTEGRITY, flag::NEGOTIATE_SIGN),
        (
            AUTHN_LEVEL_PKT_INTEGRITY,
            flag::NEGOTIATE_EXTENDED_SESSIONSECURITY,
        ),
    ] {
        let mut auth = ntlm_auth(level);
        auth.initiate().unwrap();
        assert!(matches!(
            auth.step(&challenge(SERVER_FLAGS & !cleared)),
            Err(Error::Invalid(_))
        ));
        // Nothing was established, so nothing can be protected.
        assert!(auth.protect(&[], &mut [], &[], &mut [0; 16]).is_err());
    }
    // The caller's own flags do not stand in for the server's.
    let client = NtlmClient::new(creds(), "W", None);
    let inputs = AuthInputs {
        client_challenge: [0; 8],
        random_session_key: [0x55; 16],
        current_time: 0,
        flags: Some(SERVER_FLAGS),
        with_mic: false,
    };
    let mut auth = NtlmAuth::new(client, inputs, AUTHN_LEVEL_PKT_PRIVACY, 0).unwrap();
    auth.initiate().unwrap();
    assert!(
        auth.step(&challenge(SERVER_FLAGS & !flag::NEGOTIATE_SEAL))
            .is_err()
    );
    // CONNECT asks for no capability.
    let mut auth = ntlm_auth(AUTHN_LEVEL_CONNECT);
    auth.initiate().unwrap();
    assert!(matches!(
        auth.step(&challenge(SERVER_FLAGS & !flag::NEGOTIATE_SEAL)),
        Ok(AuthStep::Auth3(_))
    ));
    assert_eq!(auth.token_len(), 0);
}

#[test]
fn levels_without_a_reading_are_refused_and_secrets_do_not_print() {
    let client = NtlmClient::new(creds(), "W", None);
    let inputs = AuthInputs {
        client_challenge: [0; 8],
        random_session_key: [0x55; 16],
        current_time: 0,
        flags: None,
        with_mic: false,
    };
    assert!(matches!(
        NtlmAuth::new(client, inputs, AUTHN_LEVEL_PKT, 0),
        Err(Error::Unsupported(_))
    ));
    let shown = format!("{:?}", ntlm_auth(AUTHN_LEVEL_PKT_PRIVACY));
    assert!(!shown.contains("Password") && !shown.contains("85, 85"));
    let k = kerberos_auth(AUTHN_LEVEL_PKT_PRIVACY, ETYPE_AES256_CTS_HMAC_SHA1_96);
    let shown = format!("{k:?}");
    assert!(!shown.contains("66, 66"));
}

#[test]
fn ntlm_seal_in_place_matches_ms_nlmp_4_2_4_4() {
    let session =
        || NtlmSession::new(&SecretKey::new([0x55; 16]), 0xe28a_8233, Role::Client).unwrap();
    let mut data = utf16le("Plaintext");
    let sig = session().seal_in_place(&[], &mut data, &[]).unwrap();
    assert_eq!(
        data,
        [
            0x54, 0xe5, 0x01, 0x65, 0xbf, 0x19, 0x36, 0xdc, 0x99, 0x60, 0x20, 0xc1, 0x81, 0x1b,
            0x0f, 0x06, 0xfb, 0x5f
        ]
    );
    assert_eq!(
        sig,
        [
            0x01, 0, 0, 0, 0x7f, 0xb3, 0x8e, 0xc5, 0xc5, 0x5d, 0x49, 0x76, 0, 0, 0, 0
        ]
    );
}

/// MS-RPCE 3.3.1.5.2.2 and MS-NLMP 3.4.3, 3.4.6.1: only the body is encrypted; the signature is
/// over the clear header, body and trailer. Rebuilt here from the keys and the primitives.
#[test]
fn ntlm_seal_in_place_signs_all_three_and_encrypts_the_body() {
    let key = SecretKey::new([0x55; 16]);
    let flags = 0xe28a_8233;
    let mut session = NtlmSession::new(&key, flags, Role::Client).unwrap();
    let mut body = *b"the stub and its padding";
    let sig = session
        .seal_in_place(b"header", &mut body, b"trailer!")
        .unwrap();

    let mut handle = Rc4::new(seal_key(flags, &key, Role::Client).expose());
    let ct = handle.apply(b"the stub and its padding");
    assert_eq!(body.to_vec(), ct);
    let mut input = 0u32.to_le_bytes().to_vec();
    input.extend_from_slice(b"headerthe stub and its paddingtrailer!");
    let mac = hmac_md5(
        sign_key(flags, &key, Role::Client).unwrap().expose(),
        &input,
    );
    assert_eq!(sig[4..12], handle.apply(&mac[..8])[..]);
}

// ---------------------------------------------------------------------------------------------
// Kerberos
// ---------------------------------------------------------------------------------------------

const SERVER_SEQ: u32 = 0x2000_0000;
const CLIENT_SEQ: u32 = 0x1000_0000;

fn session_key(etype: i32) -> EncryptionKey {
    let len = if etype == ETYPE_AES256_CTS_HMAC_SHA1_96 {
        32
    } else {
        16
    };
    EncryptionKey::new(etype, vec![0x42; len])
}

fn counting_random() -> RandomSource {
    let mut n = 0u8;
    Box::new(move |out: &mut [u8]| {
        n = n.wrapping_add(1);
        out.fill(n);
    })
}

fn kerberos_auth(level: u8, etype: i32) -> KerberosAuth {
    let ticket = Ticket {
        realm: "EXAMPLE.TEST".into(),
        sname: PrincipalName::new(2, &["host", "server.example.test"]),
        enc_part: EncryptedData {
            etype,
            kvno: Some(1),
            cipher: vec![0; 64],
        },
    };
    let key = session_key(etype);
    let cname = PrincipalName::new(1, &["user"]);
    let params = ApReqParams {
        ticket: &ticket,
        session_key: &key,
        crealm: "EXAMPLE.TEST",
        cname: &cname,
        ctime: KerberosTime::from_unix(1_700_000_000).unwrap(),
        cusec: 123,
        subkey: None,
        seq_number: CLIENT_SEQ,
        gss_flags: 0,
        channel_bindings: [0; 16],
        mutual_required: false,
    };
    KerberosAuth::new(
        &params,
        &ApReqOptions::default(),
        level,
        CONTEXT_ID,
        counting_random(),
    )
    .unwrap()
}

/// Accept the AP-REQ: check what the client asserted, answer with an AP-REP that carries a subkey.
fn kerberos_accept(ap_req: &[u8], level: u8, etype: i32) -> (Vec<u8>, EncryptionKey) {
    let key = session_key(etype);
    let req = ApReq::decode(ap_req).expect("a bare AP-REQ, no GSS framing");
    assert_eq!(req.ap_options, rdpkit::kerberos::flag::MUTUAL_REQUIRED);
    let plain = key
        .decrypt(usage::AP_REQ_AUTH, &req.authenticator.cipher)
        .unwrap();
    let auth = Authenticator::decode(&plain).unwrap();
    let c = auth.cksum.unwrap().checksum;
    let flags = u32::from_le_bytes(c[20..24].try_into().unwrap());
    let mut want = gss_flag::MUTUAL | gss_flag::DCE_STYLE;
    if level >= AUTHN_LEVEL_PKT_INTEGRITY {
        want |= gss_flag::REPLAY | gss_flag::SEQUENCE | gss_flag::INTEG;
    }
    if level == AUTHN_LEVEL_PKT_PRIVACY {
        want |= gss_flag::CONF;
    }
    assert_eq!(flags, want);
    assert_eq!(flags & 0x1000, 0x1000, "GSS_C_DCE_STYLE, RFC 4757 7.1");

    let subkey = EncryptionKey::new(etype, vec![0x17; key.expose_value().len()]);
    let part = EncApRepPart {
        ctime: auth.ctime,
        cusec: auth.cusec,
        subkey: Some(subkey.clone()),
        seq_number: Some(SERVER_SEQ),
    };
    let confounder = vec![3; key.enc_type().unwrap().confounder_len()];
    let rep = ApRep {
        enc_part: EncryptedData {
            etype,
            kvno: None,
            cipher: key
                .encrypt(usage::AP_REP_ENC_PART, &confounder, &part.encode().unwrap())
                .unwrap(),
        },
    };
    (rep.encode().unwrap(), subkey)
}

fn kerberos_bound(level: u8, etype: i32, header_signing: bool, max_frag: u16) -> (Client, Server) {
    let mut cfg = ClientConfig::new(TS_PROXY_INTERFACE);
    cfg.max_xmit_frag = max_frag;
    // The feature context goes out in the bind only; the alter_context answers have one result.
    cfg.bind_time_features = FEATURE_KEEP_CONNECTION_ON_ORPHAN;
    let mut client = Client::new(cfg, Some(Box::new(kerberos_auth(level, etype)))).unwrap();
    let bind = Pdu::decode(&client.start().unwrap()).unwrap();
    let t = bind.auth.unwrap();
    assert_eq!(t.auth_type, AUTHN_GSS_KERBEROS);
    let (ap_rep, subkey) = kerberos_accept(&t.token, level, etype);
    let server_flags = if header_signing {
        PFC_SUPPORT_HEADER_SIGN
    } else {
        0
    };
    let mut ack = Pdu::decode(&bind_ack(
        false,
        1,
        server_flags,
        Some(trailer(AUTHN_GSS_KERBEROS, level, ap_rep)),
    ))
    .unwrap();
    let Body::BindAck(b) = &mut ack.body else {
        panic!()
    };
    b.results.push(ContextResult {
        result: RESULT_NEGOTIATE_ACK,
        reason: u16::from(FEATURE_KEEP_CONNECTION_ON_ORPHAN),
        transfer_syntax: SyntaxId::new(Uuid([0; 16]), 0, 0),
    });
    let out = client.feed(&ack.encode().unwrap()).unwrap();
    assert!(out.events.is_empty(), "not bound until the third leg");
    assert_eq!(client.state(), BindState::AlterSent);
    assert_eq!(out.send[2], PTYPE_ALTER_CONTEXT);
    let alter = Pdu::decode(&out.send).unwrap();
    // The third leg is the client's own AP-REP under the ticket session key.
    let rep = ApRep::decode(&alter.auth.unwrap().token).unwrap();
    let plain = session_key(etype)
        .decrypt(usage::AP_REP_ENC_PART, &rep.enc_part.cipher)
        .unwrap();
    let part = EncApRepPart::decode(&plain).unwrap();
    assert_eq!(
        (part.cusec, part.seq_number, part.subkey),
        (123, Some(CLIENT_SEQ), None)
    );
    // The server SHOULD answer with a zero-length token (MS-RPCE 3.3.1.5.2.1).
    let out = client
        .feed(&bind_ack(true, alter.call_id, 0, None))
        .unwrap();
    assert_eq!(
        out.events,
        vec![Event::Bound {
            assoc_group_id: 7,
            features: FEATURE_KEEP_CONNECTION_ON_ORPHAN
        }]
    );
    let context = GssContext::new(
        subkey,
        false,
        true,
        u64::from(SERVER_SEQ),
        u64::from(CLIENT_SEQ),
    )
    .unwrap();
    (
        client,
        Server {
            auth_type: AUTHN_GSS_KERBEROS,
            level,
            context: ServerContext::Kerberos(Box::new(context), header_signing),
        },
    )
}

#[test]
fn kerberos_bind_and_calls_at_packet_integrity_and_privacy() {
    for etype in [ETYPE_AES128_CTS_HMAC_SHA1_96, ETYPE_AES256_CTS_HMAC_SHA1_96] {
        for level in [AUTHN_LEVEL_PKT_INTEGRITY, AUTHN_LEVEL_PKT_PRIVACY] {
            for header_signing in [true, false] {
                let (mut client, mut server) = kerberos_bound(level, etype, header_signing, 256);
                exchange(&mut client, &mut server, level == AUTHN_LEVEL_PKT_PRIVACY);
            }
        }
    }
}

#[test]
fn kerberos_tampering_is_refused() {
    for level in [AUTHN_LEVEL_PKT_INTEGRITY, AUTHN_LEVEL_PKT_PRIVACY] {
        assert_tampering_is_refused(|| {
            kerberos_bound(level, ETYPE_AES256_CTS_HMAC_SHA1_96, true, 5840)
        });
    }
}

#[test]
fn kerberos_refuses_a_krb_error_an_rc4_context_and_protection_before_the_bind() {
    let mut auth = kerberos_auth(AUTHN_LEVEL_PKT_PRIVACY, ETYPE_AES128_CTS_HMAC_SHA1_96);
    let ap_req = auth.initiate().unwrap();
    assert!(auth.initiate().is_err());
    let mut token = [0; WRAP_EX_TOKEN_LEN];
    assert!(auth.protect(&[], &mut [0; 16], &[], &mut token).is_err());
    // The AP-REQ is not an AP-REP.
    assert!(auth.step(&ap_req).is_err());
    assert!(auth.protect(&[], &mut [0; 16], &[], &mut token).is_err());

    let mut auth = kerberos_auth(AUTHN_LEVEL_PKT_PRIVACY, ETYPE_RC4_HMAC);
    let ap_req = auth.initiate().unwrap();
    let (ap_rep, _) = kerberos_accept(&ap_req, AUTHN_LEVEL_PKT_PRIVACY, ETYPE_RC4_HMAC);
    assert!(matches!(auth.step(&ap_rep), Err(Error::Unsupported(_))));
}

/// MS-KILE 3.4.5.4.1 and 4.3 with RFC 4121 4.2.4: the token and the body rebuilt from the AES
/// primitives. `EC` 16, `RRC` 28, rotated by 44; the signed-only buffers are in the checksum and
/// not in the ciphertext.
#[test]
fn kerberos_wrap_in_place_layout() {
    let key = session_key(ETYPE_AES128_CTS_HMAC_SHA1_96);
    let mut sender = GssContext::new(key.clone(), true, false, 5, 9).unwrap();
    let clear = [0xc3u8; 48];
    let mut body = clear;
    let mut token = [0; WRAP_EX_TOKEN_LEN];
    sender
        .wrap_in_place(b"HEADER", &mut body, b"TRAILER", &[0x77; 16], &mut token)
        .unwrap();
    // The auth_length of a sealed AES PDU is 76.
    assert_eq!(token.len(), 76);
    assert_eq!(token[..8], [0x05, 0x04, 0x02, 0xff, 0x00, 0x10, 0x00, 0x1c]);
    assert_eq!(token[8..16], 5u64.to_be_bytes());

    let mut cipher = [&token[16..], &body[..]].concat();
    cipher.rotate_left(44);
    let (cipher, mac) = cipher.split_at(cipher.len() - 12);
    let derive = |tag: u8| {
        let mut constant = [0u8; 5];
        constant[..4].copy_from_slice(&usage::INITIATOR_SEAL.to_be_bytes());
        constant[4] = tag;
        crypto::derive_key(key.expose_value(), &constant).unwrap()
    };
    let plain = crypto::cts_decrypt(&derive(0xaa), cipher).unwrap();
    let mut header_copy = token[..16].to_vec();
    header_copy[6..8].fill(0);
    let filler = [0u8; 16];
    assert_eq!(
        plain,
        [&[0x77; 16][..], &clear, &filler, &header_copy].concat()
    );
    let signed = [
        &[0x77; 16][..],
        b"HEADER",
        &clear,
        b"TRAILER",
        &filler,
        &header_copy,
    ]
    .concat();
    assert_eq!(crypto::hmac_sha1_96(&derive(0x55), &signed)[..], mac[..]);

    // The receiver refuses a replay, a changed signed-only buffer and a short token, and leaves
    // the data alone when it does.
    let receiver = || GssContext::new(key.clone(), false, false, 9, 5).unwrap();
    for (before, after, t) in [
        (&b"HEADEr"[..], &b"TRAILER"[..], &token[..]),
        (b"HEADER", b"TRAILEr", &token[..]),
        (b"HEADER", b"TRAILER", &token[..75]),
        (b"HEADER", b"TRAILER", &token[..10]),
    ] {
        let mut data = body;
        assert!(
            receiver()
                .unwrap_in_place(before, &mut data, after, t)
                .is_err()
        );
        assert_eq!(data, body);
    }
    let mut r = receiver();
    let mut data = body;
    r.unwrap_in_place(b"HEADER", &mut data, b"TRAILER", &token)
        .unwrap();
    assert_eq!(data, clear);
    let mut data = body;
    assert!(
        r.unwrap_in_place(b"HEADER", &mut data, b"TRAILER", &token)
            .is_err()
    );
}

/// The octets to send carry the authentication tokens (the NTLMv2 response can be attacked
/// offline), so `Debug` of what `feed` returns must not print them.
#[test]
fn debug_of_the_client_output_does_not_print_the_tokens_to_send() {
    let level = AUTHN_LEVEL_PKT_PRIVACY;
    let mut client = Client::new(
        ClientConfig::new(TS_PROXY_INTERFACE),
        Some(Box::new(ntlm_auth(level))),
    )
    .unwrap();
    client.start().unwrap();
    let ack = bind_ack(
        false,
        1,
        PFC_SUPPORT_HEADER_SIGN,
        Some(trailer(AUTHN_WINNT, level, challenge(SERVER_FLAGS))),
    );
    let out = client.feed(&ack).unwrap();
    assert_eq!(out.send[2], PTYPE_AUTH3);
    let shown = format!("{out:?}");
    // "NTLMSSP" as a list of octets.
    assert!(!shown.contains("78, 84, 76, 77, 83, 83, 80"), "{shown}");
    assert!(shown.contains("Bound"));
}

/// MS-RPCE 2.2.2.11: a response belongs to the security context of its request. Without header
/// signing the `sec_trailer` is not signed (3.3.1.5.2.2), so only this check sees a changed
/// `auth_type`, `auth_level` or `auth_context_id`.
#[test]
fn a_response_under_another_security_context_is_refused() {
    let level = AUTHN_LEVEL_PKT_INTEGRITY;
    // auth_type, auth_level, and the four octets of auth_context_id.
    for at in [0, 1, 4, 5, 6, 7] {
        let (mut client, mut server) =
            kerberos_bound(level, ETYPE_AES256_CTS_HMAC_SHA1_96, false, 5840);
        let (id, _) = client.call(1, b"question", CallKind::Normal).unwrap();
        let mut wire = server.response(id, 3, b"an answer");
        let lay = Pdu::auth_layout(&wire).unwrap().unwrap();
        wire[lay.trailer_off + at] ^= 1;
        assert!(client.feed(&wire).is_err(), "sec_trailer octet {at}");
        assert_eq!(client.state(), BindState::Failed);
    }
    // auth_reserved is ignored on read.
    let (mut client, mut server) =
        kerberos_bound(level, ETYPE_AES256_CTS_HMAC_SHA1_96, false, 5840);
    let (id, _) = client.call(1, b"question", CallKind::Normal).unwrap();
    let mut wire = server.response(id, 3, b"an answer");
    let lay = Pdu::auth_layout(&wire).unwrap().unwrap();
    wire[lay.trailer_off + 3] ^= 1;
    assert!(client.feed(&wire).is_ok());
}

fn requiring(level: u8) -> ClientConfig {
    let mut cfg = ClientConfig::new(TS_PROXY_INTERFACE);
    cfg.require_header_signing = level >= AUTHN_LEVEL_PKT_INTEGRITY;
    cfg
}

/// MS-RPCE 2.2.2.3, 3.3.1.5.2.2: the flag that agrees header signing is sent in the clear, so
/// whoever can change a bind_ack can clear it and leave the header and `sec_trailer` unprotected.
/// A caller that requires header signing gets a failed bind and sends no further leg.
#[test]
fn a_required_header_signing_that_the_server_did_not_agree_fails_the_bind() {
    for level in [AUTHN_LEVEL_PKT_INTEGRITY, AUTHN_LEVEL_PKT_PRIVACY] {
        let etype = ETYPE_AES256_CTS_HMAC_SHA1_96;
        for (flags, agreed) in [(0, false), (PFC_SUPPORT_HEADER_SIGN, true)] {
            let mut client = Client::new(
                requiring(level),
                Some(Box::new(kerberos_auth(level, etype))),
            )
            .unwrap();
            let bind = Pdu::decode(&client.start().unwrap()).unwrap();
            assert_eq!(bind.pfc_flags & PFC_SUPPORT_HEADER_SIGN, 4);
            let (ap_rep, _) = kerberos_accept(&bind.auth.unwrap().token, level, etype);
            let ack = bind_ack(
                false,
                1,
                flags,
                Some(trailer(AUTHN_GSS_KERBEROS, level, ap_rep)),
            );
            let out = client.feed(&ack);
            if agreed {
                assert_eq!(out.unwrap().send[2], PTYPE_ALTER_CONTEXT);
                assert_eq!(client.state(), BindState::AlterSent);
            } else {
                assert!(matches!(out, Err(Error::Invalid(_))), "{out:?}");
                assert_eq!(client.state(), BindState::Failed);
            }
        }
        // The requirement holds for any provider, NTLM included.
        let mut client = Client::new(requiring(level), Some(Box::new(ntlm_auth(level)))).unwrap();
        client.start().unwrap();
        let ack = bind_ack(
            false,
            1,
            0,
            Some(trailer(AUTHN_WINNT, level, challenge(SERVER_FLAGS))),
        );
        assert!(client.feed(&ack).is_err());
        assert_eq!(client.state(), BindState::Failed);
    }
}

/// Requiring header signing where no PDU is protected would promise what is not there.
#[test]
fn requiring_header_signing_needs_a_protecting_level() {
    let mut cfg = ClientConfig::new(TS_PROXY_INTERFACE);
    assert!(!cfg.require_header_signing, "off unless the caller asks");
    cfg.require_header_signing = true;
    assert!(Client::new(cfg.clone(), None).is_err());
    let connect = ntlm_auth(AUTHN_LEVEL_CONNECT);
    assert!(Client::new(cfg.clone(), Some(Box::new(connect))).is_err());
    let integrity = ntlm_auth(AUTHN_LEVEL_PKT_INTEGRITY);
    assert!(Client::new(cfg, Some(Box::new(integrity))).is_ok());
}

/// MS-RPCE 2.2.2.11, 3.3.1.5.2.1: the bind_ack and alter_context_resp carry the token of the
/// context the client named. Another `auth_type` or `auth_context_id` is not that context's leg.
#[test]
fn a_bind_answer_under_another_security_context_is_refused() {
    let level = AUTHN_LEVEL_PKT_INTEGRITY;
    let etype = ETYPE_AES256_CTS_HMAC_SHA1_96;
    let wrong = [(AUTHN_WINNT, CONTEXT_ID), (AUTHN_GSS_KERBEROS, 1)];
    for (auth_type, context_id) in wrong {
        for alter in [false, true] {
            let mut client = Client::new(
                ClientConfig::new(TS_PROXY_INTERFACE),
                Some(Box::new(kerberos_auth(level, etype))),
            )
            .unwrap();
            let bind = Pdu::decode(&client.start().unwrap()).unwrap();
            let (ap_rep, _) = kerberos_accept(&bind.auth.unwrap().token, level, etype);
            let other = AuthTrailer {
                auth_type,
                auth_level: level,
                context_id,
                token: ap_rep.clone(),
            };
            let answer = if alter {
                let good = trailer(AUTHN_GSS_KERBEROS, level, ap_rep);
                let out = client.feed(&bind_ack(false, 1, 0, Some(good))).unwrap();
                let id = Pdu::decode(&out.send).unwrap().call_id;
                bind_ack(true, id, 0, Some(other))
            } else {
                bind_ack(false, 1, 0, Some(other))
            };
            assert!(
                client.feed(&answer).is_err(),
                "auth_type {auth_type}, context {context_id}, alter {alter}"
            );
            assert_eq!(client.state(), BindState::Failed);
        }
    }
}
