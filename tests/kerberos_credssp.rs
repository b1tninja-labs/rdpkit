//! The Kerberos mechanism of the `CredSSP` client (`CredSsp::with_kerberos`).
//!
//! Every test here is a self-consistency exchange against an acceptor written in this file from
//! the crate's own primitives (`GssContext` as acceptor, the AP-REP encoder, the SPNEGO encoder).
//! A misreading shared by the client and this acceptor would pass. Nothing here was checked against
//! a real KDC or a Windows server, and no specification vector exists for these messages.

#![allow(clippy::doc_markdown)]

use rdpkit::Error;
use rdpkit::credssp::{
    AuthInputs, CredSsp, CredSspConfig, Credentials, KerberosConfig, KerberosOid, TsCredentials,
    TsPasswordCreds, TsRequest, client_binding_hash, public_key_plus_one, server_binding_hash,
};
use rdpkit::kerberos::{
    ApRep, ApReq, ApReqParams, Authenticator, ETYPE_AES128_CTS_HMAC_SHA1_96,
    ETYPE_AES256_CTS_HMAC_SHA1_96, ETYPE_RC4_HMAC, EncApRepPart, EncType, EncryptedData,
    EncryptionKey, GssContext, KerberosTime, OID_MS_KERBEROS_V5, PrincipalName, TOK_AP_REP,
    TOK_AP_REQ, TOK_ERROR, Ticket, build_ap_req, gss_flag, gss_frame, gss_unframe, name_type,
    usage,
};
use rdpkit::spnego::{
    NegState, NegTokenResp, NegotiationToken, OID_KERBEROS_V5, OID_NTLM,
    decode_initial_context_token, decode_negotiation_token,
};

/// A checksum (type and body, or none) and the error text it must provoke.
type Case = (Option<(i32, Vec<u8>)>, &'static str);

const PASSWORD: &str = "hunter2-DISTINCT";
const CUSEC: u32 = 31_337;
const CLIENT_SEQ: u32 = 0x0102_0304;
const SERVER_SEQ: u32 = 0x0a0b_0c0d;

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

fn public_key() -> Vec<u8> {
    (0..70u8)
        .map(|i| i.wrapping_mul(3).wrapping_add(0x30))
        .collect()
}

fn ctime() -> KerberosTime {
    KerberosTime::from_unix(1_780_315_200).unwrap()
}

/// A service ticket whose encrypted part is just the session key under the service key: a client
/// cannot open it and the test acceptor needs nothing else from it.
struct Fixture {
    etype: i32,
    service_key: EncryptionKey,
    session: EncryptionKey,
    ticket: Ticket,
    isub: Option<EncryptionKey>,
}

impl Fixture {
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
        }
    }

    fn ap_req(&self, cusec: u32, mutual: bool) -> Vec<u8> {
        build_ap_req(
            &ApReqParams {
                ticket: &self.ticket,
                session_key: &self.session,
                crealm: "EXAMPLE.COM",
                cname: &PrincipalName::new(name_type::PRINCIPAL, &["alice"]),
                ctime: ctime(),
                cusec,
                subkey: self.isub.as_ref(),
                seq_number: CLIENT_SEQ,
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
        .unwrap()
    }

    fn config(&self, oid: KerberosOid) -> KerberosConfig {
        KerberosConfig {
            ap_req: self.ap_req(CUSEC, true),
            session_key: self.session.clone(),
            subkey: self.isub.clone(),
            ctime: ctime(),
            cusec: CUSEC,
            seq_number: CLIENT_SEQ,
            oid,
            confounders: [[0x11; 16], [0x22; 16]],
        }
    }
}

fn client(version: u32, cfg: KerberosConfig) -> CredSsp {
    CredSsp::new(CredSspConfig {
        version,
        credentials: Credentials::new("DOM", "alice", PASSWORD),
        workstation: "WS".into(),
        ntlm_version: None,
        server_public_key: public_key(),
        client_nonce: [0x5a; 32],
        auth_inputs: AuthInputs {
            client_challenge: [0; 8],
            random_session_key: [0; 16],
            current_time: 0,
            flags: None,
            with_mic: false,
        },
    })
    .unwrap()
    .with_kerberos(cfg)
}

/// The AP-REP of an acceptor, framed.
fn ap_rep_token(
    session: &EncryptionKey,
    cusec: u32,
    subkey: Option<&EncryptionKey>,
    oid: &[u8],
) -> Vec<u8> {
    let part = EncApRepPart {
        ctime: ctime(),
        cusec,
        subkey: subkey.cloned(),
        seq_number: Some(SERVER_SEQ),
    };
    let rep = ApRep {
        enc_part: EncryptedData {
            etype: session.keytype,
            kvno: None,
            cipher: session
                .encrypt(
                    usage::AP_REP_ENC_PART,
                    &conf_for(session.keytype, 10),
                    &part.encode().unwrap(),
                )
                .unwrap(),
        },
    };
    gss_frame(oid, TOK_AP_REP, &rep.encode().unwrap()).unwrap()
}

struct Acceptor {
    service_key: EncryptionKey,
    asub: Option<EncryptionKey>,
    ctx: Option<GssContext>,
    mech_list: Vec<u8>,
    oid: Vec<u8>,
    session: Option<EncryptionKey>,
    /// The MIC of the first reply, for replay tests.
    first_mic: Vec<u8>,
    /// Compute the first MIC over this instead of the offered list.
    mic_input: Option<Vec<u8>>,
    /// The shape of the first reply (RFC 4178 section 5 case b).
    shape: Shape,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    /// accept-incomplete with the MIC.
    Normal,
    /// accept-completed with the MIC.
    CompletedWithMic,
    /// accept-completed without a MIC (the legacy Windows form, MS-SPNG note 8).
    CompletedNoMic,
}

fn resp_of(req: &TsRequest) -> NegTokenResp {
    let NegotiationToken::Resp(r) =
        decode_negotiation_token(&req.nego_tokens.as_ref().unwrap()[0]).unwrap()
    else {
        panic!("not a NegTokenResp")
    };
    r
}

impl Acceptor {
    fn new(fx: &Fixture, acceptor_subkey: bool) -> Self {
        Self {
            service_key: fx.service_key.clone(),
            asub: acceptor_subkey.then(|| key_of(fx.etype, 140)),
            ctx: None,
            mech_list: Vec::new(),
            oid: Vec::new(),
            session: None,
            first_mic: Vec::new(),
            mic_input: None,
            shape: Shape::Normal,
        }
    }

    /// Accept the client's first `TSRequest`; answer with the AP-REP and the acceptor's MIC.
    fn step1(&mut self, bytes: &[u8], version: u32) -> TsRequest {
        let req = TsRequest::decode(bytes).unwrap();
        let init = decode_initial_context_token(&req.nego_tokens.as_ref().unwrap()[0]).unwrap();
        assert_eq!(init.mech_types.len(), 2, "both Kerberos OIDs are offered");
        assert_eq!(
            [init.mech_types[0].as_slice(), init.mech_types[1].as_slice()]
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<_>>(),
            [OID_KERBEROS_V5, OID_MS_KERBEROS_V5]
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<_>>()
        );
        self.mech_list = init.mech_list_der().unwrap();
        let g = gss_unframe(init.mech_token.as_ref().unwrap()).unwrap();
        // A Windows initiator and acceptor frame the GSS token with the standard OID whatever the
        // list says; the acceptor's `supportedMech` is the first OID of the list.
        assert_eq!(g.mech, OID_KERBEROS_V5, "framed with the standard OID");
        assert_eq!(g.tok_id, TOK_AP_REQ);
        self.oid = init.mech_types[0].clone();
        let ap = ApReq::decode(&g.message).unwrap();
        let session = EncryptionKey::new(
            ap.ticket.enc_part.etype,
            self.service_key
                .decrypt(2, &ap.ticket.enc_part.cipher)
                .unwrap()
                .into_vec(),
        );
        let auth = Authenticator::decode(
            &session
                .decrypt(usage::AP_REQ_AUTH, &ap.authenticator.cipher)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(auth.cname.name_string, ["alice"]);
        let cksum = auth.cksum.unwrap();
        assert_eq!(cksum.cksumtype, 0x8003);
        assert_eq!(
            u32::from_le_bytes(cksum.checksum[20..24].try_into().unwrap()) & gss_flag::MUTUAL,
            gss_flag::MUTUAL
        );
        let base = self
            .asub
            .clone()
            .or_else(|| auth.subkey.clone())
            .unwrap_or_else(|| session.clone());
        let mut ctx = GssContext::new(
            base,
            false,
            self.asub.is_some(),
            u64::from(SERVER_SEQ),
            u64::from(auth.seq_number.unwrap()),
        )
        .unwrap();
        let mic = (self.shape != Shape::CompletedNoMic).then(|| {
            ctx.get_mic(self.mic_input.as_ref().unwrap_or(&self.mech_list))
                .unwrap()
        });
        self.first_mic = mic.clone().unwrap_or_default();
        self.ctx = Some(ctx);
        let token = NegTokenResp {
            neg_state: Some(if self.shape == Shape::Normal {
                NegState::AcceptIncomplete
            } else {
                NegState::AcceptCompleted
            }),
            supported_mech: Some(self.oid.clone()),
            response_token: Some(ap_rep_token(
                &session,
                auth.cusec,
                self.asub.as_ref(),
                OID_KERBEROS_V5,
            )),
            mech_list_mic: mic,
        }
        .encode()
        .unwrap();
        self.session = Some(session);
        let mut out = TsRequest::new(version);
        out.nego_tokens = Some(vec![token]);
        out
    }

    /// Check the client's MIC and `pubKeyAuth`; answer with the server's.
    fn step2(&mut self, bytes: &[u8]) -> TsRequest {
        let req = TsRequest::decode(bytes).unwrap();
        let ctx = self.ctx.as_mut().unwrap();
        if self.shape == Shape::CompletedNoMic {
            // RFC 4178 5 case b III: the initiator has no output token and sends no MIC.
            assert!(req.nego_tokens.is_none(), "no MIC, no SPNEGO token");
        } else {
            let resp = resp_of(&req);
            assert_eq!(resp.neg_state, Some(NegState::AcceptCompleted));
            assert!(resp.response_token.is_none());
            ctx.verify_mic(&resp.mech_list_mic.unwrap(), &self.mech_list)
                .unwrap();
        }
        let got = ctx.unwrap(&req.pub_key_auth.unwrap()).unwrap();
        let pk = public_key();
        let reply = if req.version >= 5 {
            let nonce = req.client_nonce.expect("nonce at version 5 and 6");
            assert_eq!(got, client_binding_hash(&nonce, &pk));
            server_binding_hash(&nonce, &pk).to_vec()
        } else {
            assert!(req.client_nonce.is_none());
            assert_eq!(got, pk);
            public_key_plus_one(&pk)
        };
        assert!(req.auth_info.is_none());
        let mut out = TsRequest::new(req.version);
        let n = ctx.wrap_confounder_len();
        out.pub_key_auth = Some(ctx.wrap(&reply, true, &[0x33; 16][..n]).unwrap());
        out
    }

    /// Open `authInfo` and return the delegated credentials.
    fn step3(&mut self, bytes: &[u8]) -> TsPasswordCreds {
        let req = TsRequest::decode(bytes).unwrap();
        assert!(req.pub_key_auth.is_none() && req.nego_tokens.is_none());
        let plain = self
            .ctx
            .as_mut()
            .unwrap()
            .unwrap(&req.auth_info.unwrap())
            .unwrap();
        let tsc = TsCredentials::decode(&plain).unwrap();
        assert_eq!(tsc.cred_type, 1);
        TsPasswordCreds::decode(&tsc.credentials).unwrap()
    }
}

fn run(version: u32, etype: i32, init_sub: bool, acc_sub: bool, oid: KerberosOid) {
    run_shaped(version, etype, init_sub, acc_sub, oid, Shape::Normal);
}

fn run_shaped(
    version: u32,
    etype: i32,
    init_sub: bool,
    acc_sub: bool,
    oid: KerberosOid,
    shape: Shape,
) {
    let fx = Fixture::new(etype, init_sub);
    let mut c = client(version, fx.config(oid));
    let mut a = Acceptor::new(&fx, acc_sub);
    a.shape = shape;
    let first = c.start().unwrap();
    let r1 = a.step1(&first, version).encode().unwrap();
    let second = c.receive(&r1).unwrap();
    assert!(!c.is_complete());
    let r2 = a.step2(&second).encode().unwrap();
    let third = c.receive(&r2).unwrap();
    assert!(c.is_complete());
    assert_eq!(c.negotiated_version(), version);
    let got = a.step3(&third);
    assert_eq!(
        got,
        TsPasswordCreds::from_credentials(&Credentials::new("DOM", "alice", PASSWORD))
    );
}

#[test]
fn kerberos_credssp_exchange_versions_6_5_2() {
    for version in [6, 5, 2] {
        for etype in [ETYPE_AES256_CTS_HMAC_SHA1_96, ETYPE_AES128_CTS_HMAC_SHA1_96] {
            for (isub, asub) in [(false, false), (true, false), (true, true), (false, true)] {
                for oid in [KerberosOid::Microsoft, KerberosOid::Standard] {
                    run(version, etype, isub, asub, oid);
                }
            }
        }
    }
}

#[test]
fn kerberos_credssp_exchange_with_an_rc4_session_key() {
    // Regression: the client sealed `pubKeyAuth` and `authInfo` with 16-octet confounders, which the
    // RC4-HMAC Wrap (8 octets, RFC 4757 7.3) refuses, so every RC4 exchange failed after the AP-REP.
    for version in [6, 5, 2] {
        for (isub, asub) in [(false, false), (true, false), (true, true), (false, true)] {
            for oid in [KerberosOid::Microsoft, KerberosOid::Standard] {
                run(version, ETYPE_RC4_HMAC, isub, asub, oid);
            }
        }
    }
}

#[test]
fn kerberos_credssp_first_token_shape() {
    let fx = Fixture::new(ETYPE_AES256_CTS_HMAC_SHA1_96, true);
    // The mechanism list leads with the chosen OID, but the GSS framing of the token always names
    // the standard Kerberos OID: a Windows acceptor answered a token framed with the Microsoft OID
    // with STATUS_INSUFFICIENT_RESOURCES (0xC000009A) and accepted the standard one, which is what a
    // Windows initiator sends too (`docs/notes/kerberos-live.md`).
    for (oid, first) in [
        (KerberosOid::Microsoft, OID_MS_KERBEROS_V5),
        (KerberosOid::Standard, OID_KERBEROS_V5),
    ] {
        let mut c = client(6, fx.config(oid));
        let req = TsRequest::decode(&c.start().unwrap()).unwrap();
        assert_eq!(req.version, 6);
        assert!(req.pub_key_auth.is_none() && req.auth_info.is_none());
        let init = decode_initial_context_token(&req.nego_tokens.unwrap()[0]).unwrap();
        assert_eq!(init.mech_types[0], first);
        assert_eq!(
            gss_unframe(&init.mech_token.unwrap()).unwrap().mech,
            OID_KERBEROS_V5
        );
        assert!(init.mech_list_mic.is_none());
        // A second start is refused.
        assert!(c.start().is_err());
    }
}

/// Drive the client to the point where it expects the AP-REP and hand back the pieces.
fn after_start(version: u32) -> (Fixture, CredSsp, Acceptor, TsRequest) {
    let fx = Fixture::new(ETYPE_AES256_CTS_HMAC_SHA1_96, true);
    let mut c = client(version, fx.config(KerberosOid::Microsoft));
    let mut a = Acceptor::new(&fx, true);
    let first = c.start().unwrap();
    let r1 = a.step1(&first, version);
    (fx, c, a, r1)
}

fn expect_failure(c: &mut CredSsp, req: &TsRequest, msg: &str) {
    let err = c.receive(&req.encode().unwrap()).unwrap_err();
    assert!(
        format!("{err:?}").contains(msg),
        "expected {msg:?}, got {err:?}"
    );
    assert!(!c.is_complete());
    // The state machine does not recover.
    assert_eq!(
        c.receive(&req.encode().unwrap()),
        Err(Error::Invalid("CredSSP state"))
    );
}

fn with_resp(r1: &TsRequest, f: impl FnOnce(&mut NegTokenResp)) -> TsRequest {
    let mut resp = resp_of(r1);
    f(&mut resp);
    let mut out = r1.clone();
    out.nego_tokens = Some(vec![resp.encode().unwrap()]);
    out
}

#[test]
fn kerberos_credssp_wrong_server_mic_fails() {
    let (_fx, mut c, _a, r1) = after_start(6);
    let bad = with_resp(&r1, |r| {
        let m = r.mech_list_mic.as_mut().unwrap();
        let n = m.len();
        m[n - 1] ^= 1;
    });
    expect_failure(&mut c, &bad, "Invalid");
}

#[test]
fn kerberos_credssp_server_mic_over_another_list_fails() {
    // A MIC that is genuine for the context but computed over a different mechanism list.
    let fx = Fixture::new(ETYPE_AES256_CTS_HMAC_SHA1_96, true);
    let mut c = client(6, fx.config(KerberosOid::Microsoft));
    let mut a = Acceptor::new(&fx, true);
    a.mic_input = Some(rdpkit::spnego::mech_list_der(&[OID_KERBEROS_V5.to_vec()]).unwrap());
    let first = c.start().unwrap();
    let r1 = a.step1(&first, 6);
    expect_failure(&mut c, &r1, "Invalid");
}

#[test]
fn kerberos_credssp_replayed_ap_rep_fails() {
    // An AP-REP of an earlier exchange (another cusec) under the same key must not authenticate
    // the acceptor to this one.
    let (fx, mut c, _a, r1) = after_start(6);
    let stale = ap_rep_token(&fx.session, CUSEC + 1, fx.isub.as_ref(), OID_MS_KERBEROS_V5);
    let bad = with_resp(&r1, |r| r.response_token = Some(stale));
    expect_failure(&mut c, &bad, "mutual authentication");
}

#[test]
fn kerberos_credssp_missing_ap_rep_or_mic_fails() {
    for (what, msg) in [
        ("token", "responseToken missing"),
        ("mic", "mechListMIC missing"),
    ] {
        let (_fx, mut c, _a, r1) = after_start(6);
        let bad = with_resp(&r1, |r| {
            if what == "token" {
                r.response_token = None;
            } else {
                r.mech_list_mic = None;
            }
        });
        expect_failure(&mut c, &bad, msg);
    }
    // No negoTokens at all.
    let (_fx, mut c, _a, mut r1) = after_start(6);
    r1.nego_tokens = None;
    expect_failure(&mut c, &r1, "negoTokens missing");
}

#[test]
fn kerberos_credssp_other_acceptor_answers_fail() {
    // KRB-ERROR instead of AP-REP.
    let (_fx, mut c, _a, r1) = after_start(6);
    let bad = with_resp(&r1, |r| {
        r.response_token = Some(gss_frame(OID_MS_KERBEROS_V5, TOK_ERROR, &[0x7e, 0x00]).unwrap());
    });
    expect_failure(&mut c, &bad, "KRB-ERROR");
    // The acceptor answers with another mechanism: fallback is not built. (The other Kerberos OID
    // is accepted, MS-SPNG 3.2.5; see kerberos_credssp_accepts_either_kerberos_oid_in_supported_mech.)
    let (_fx, mut c, _a, r1) = after_start(6);
    let bad = with_resp(&r1, |r| r.supported_mech = Some(OID_NTLM.to_vec()));
    expect_failure(&mut c, &bad, "Unsupported");
    // A reject without a KRB-ERROR ends it; no negState at all is not a valid first reply.
    let (_fx, mut c, _a, r1) = after_start(6);
    let bad = with_resp(&r1, |r| r.neg_state = Some(NegState::Reject));
    expect_failure(&mut c, &bad, "rejected the mechanism");
    let (_fx, mut c, _a, r1) = after_start(6);
    let bad = with_resp(&r1, |r| r.neg_state = None);
    expect_failure(&mut c, &bad, "negState");
    // A server errorCode ends it at once.
    let (_fx, mut c, _a, _r1) = after_start(6);
    let mut e = TsRequest::new(6);
    e.error_code = Some(0xc000_0022);
    expect_failure(&mut c, &e, "errorCode");
    assert_eq!(c.server_error(), Some(0xc000_0022));
}

#[test]
fn kerberos_credssp_final_token_failures() {
    for version in [6u32, 2] {
        // The server echoes the client's own pubKeyAuth (reflection): wrong direction.
        let (_fx, mut c, mut a, r1) = after_start(version);
        let second_bytes = c.receive(&r1.encode().unwrap()).unwrap();
        let second = TsRequest::decode(&second_bytes).unwrap();
        let _ = a.step2(&second_bytes);
        let mut reflect = TsRequest::new(version);
        reflect.pub_key_auth = second.pub_key_auth.clone();
        expect_failure(&mut c, &reflect, "token direction");

        // No pubKeyAuth.
        let (_fx, mut c, mut a, r1) = after_start(version);
        let second_bytes = c.receive(&r1.encode().unwrap()).unwrap();
        let mut none = a.step2(&second_bytes);
        none.pub_key_auth = None;
        expect_failure(&mut c, &none, "pubKeyAuth missing");
    }
}

#[test]
fn kerberos_credssp_wrong_binding_value_fails_exactly() {
    // As above, but with the value wrapped at the sequence number the client expects, so the only
    // fault is the binding value.
    for version in [6u32, 5, 2] {
        let (fx, mut c, mut a, r1) = after_start(version);
        let second_bytes = c.receive(&r1.encode().unwrap()).unwrap();
        let req = TsRequest::decode(&second_bytes).unwrap();
        // Advance the acceptor context exactly as step2 would, but wrap a wrong value.
        let ctx = a.ctx.as_mut().unwrap();
        let resp = resp_of(&req);
        ctx.verify_mic(&resp.mech_list_mic.unwrap(), &a.mech_list)
            .unwrap();
        ctx.unwrap(&req.pub_key_auth.unwrap()).unwrap();
        let mut wrong = public_key();
        wrong[0] ^= 0x80;
        let mut out = TsRequest::new(version);
        out.pub_key_auth = Some(ctx.wrap(&wrong, true, &[0x33; 16]).unwrap());
        let _ = fx;
        expect_failure(&mut c, &out, "server public key binding");
    }
}

#[test]
fn kerberos_credssp_replayed_server_mic_fails() {
    // The acceptor's first MIC, valid once, is sent again in the closing token.
    let (_fx, mut c, mut a, r1) = after_start(6);
    let second_bytes = c.receive(&r1.encode().unwrap()).unwrap();
    let mut fin = a.step2(&second_bytes);
    fin.nego_tokens = Some(vec![
        NegTokenResp {
            neg_state: Some(NegState::AcceptCompleted),
            mech_list_mic: Some(a.first_mic.clone()),
            ..NegTokenResp::default()
        }
        .encode()
        .unwrap(),
    ]);
    expect_failure(&mut c, &fin, "sequence number");
}

#[test]
fn kerberos_credssp_nothing_is_accepted_after_completion() {
    let (_fx, mut c, mut a, r1) = after_start(6);
    let second_bytes = c.receive(&r1.encode().unwrap()).unwrap();
    let fin = a.step2(&second_bytes);
    c.receive(&fin.encode().unwrap()).unwrap();
    assert!(c.is_complete());
    assert_eq!(
        c.receive(&fin.encode().unwrap()),
        Err(Error::Invalid("CredSSP state"))
    );
}

#[test]
fn kerberos_credssp_closing_token_rules() {
    // RFC 4178 5 case b I needs no acceptor reply. One that only completes the negotiation is
    // accepted; one that still carries a responseToken is not a close.
    let (_fx, mut c, mut a, r1) = after_start(6);
    let sb = c.receive(&r1.encode().unwrap()).unwrap();
    let mut fin = a.step2(&sb);
    fin.nego_tokens = Some(vec![
        NegTokenResp {
            neg_state: Some(NegState::AcceptCompleted),
            ..NegTokenResp::default()
        }
        .encode()
        .unwrap(),
    ]);
    c.receive(&fin.encode().unwrap()).unwrap();
    assert!(c.is_complete());

    let (_fx, mut c, mut a, r1) = after_start(6);
    let sb = c.receive(&r1.encode().unwrap()).unwrap();
    let mut fin = a.step2(&sb);
    fin.nego_tokens = Some(vec![
        NegTokenResp {
            neg_state: Some(NegState::AcceptCompleted),
            response_token: Some(vec![1]),
            ..NegTokenResp::default()
        }
        .encode()
        .unwrap(),
    ]);
    expect_failure(&mut c, &fin, "closing token");
}

#[test]
fn kerberos_credssp_refuses_a_mismatched_configuration() {
    let fx = Fixture::new(ETYPE_AES256_CTS_HMAC_SHA1_96, true);
    let mismatches: Vec<(KerberosConfig, &str)> = vec![
        (
            KerberosConfig {
                cusec: CUSEC + 1,
                ..fx.config(KerberosOid::Microsoft)
            },
            "does not match",
        ),
        (
            KerberosConfig {
                seq_number: CLIENT_SEQ + 1,
                ..fx.config(KerberosOid::Microsoft)
            },
            "does not match",
        ),
        (
            KerberosConfig {
                subkey: None,
                ..fx.config(KerberosOid::Microsoft)
            },
            "does not match",
        ),
        (
            KerberosConfig {
                ap_req: fx.ap_req(CUSEC, false),
                ..fx.config(KerberosOid::Microsoft)
            },
            "mutual-required",
        ),
        (
            KerberosConfig {
                session_key: key_of(ETYPE_AES256_CTS_HMAC_SHA1_96, 1),
                ..fx.config(KerberosOid::Microsoft)
            },
            "Invalid",
        ),
        (
            KerberosConfig {
                ap_req: vec![1, 2, 3],
                ..fx.config(KerberosOid::Microsoft)
            },
            "",
        ),
    ];
    for (cfg, msg) in mismatches {
        let mut c = client(6, cfg);
        let err = c.start().unwrap_err();
        assert!(format!("{err:?}").contains(msg), "{err:?} vs {msg:?}");
    }
}

#[test]
fn kerberos_credssp_rc4_session_key_is_accepted_and_a_bogus_mic_is_refused() {
    // RC4-HMAC GSS tokens exist now (RFC 4757 section 7, MS-KILE 4.5): an RC4 session key is no longer refused,
    // and the all-zero acceptor MIC below fails as a malformed GSS token, not as an unsupported key type.
    let fx = Fixture::new(ETYPE_RC4_HMAC, false);
    let mut c = client(6, fx.config(KerberosOid::Microsoft));
    c.start().unwrap();
    let resp = NegTokenResp {
        neg_state: Some(NegState::AcceptIncomplete),
        supported_mech: Some(OID_MS_KERBEROS_V5.to_vec()),
        response_token: Some(ap_rep_token(&fx.session, CUSEC, None, OID_MS_KERBEROS_V5)),
        mech_list_mic: Some(vec![0; 28]),
    };
    let mut r = TsRequest::new(6);
    r.nego_tokens = Some(vec![resp.encode().unwrap()]);
    expect_failure(&mut c, &r, "GSS token tag");
}

#[test]
fn kerberos_credssp_secrets_never_appear_in_debug() {
    let fx = Fixture::new(ETYPE_AES256_CTS_HMAC_SHA1_96, true);
    let cfg = fx.config(KerberosOid::Microsoft);
    let ap_req = cfg.ap_req.clone();
    let mut texts = vec![format!("{cfg:?}"), format!("{cfg:#?}")];
    let mut c = client(6, cfg);
    texts.push(format!("{c:?}"));
    let mut a = Acceptor::new(&fx, true);
    let first = c.start().unwrap();
    texts.push(format!("{c:?}"));
    let r1 = a.step1(&first, 6);
    let second = c.receive(&r1.encode().unwrap()).unwrap();
    texts.push(format!("{c:?}"));
    texts.push(format!("{c:#?}"));
    let r2 = a.step2(&second);
    c.receive(&r2.encode().unwrap()).unwrap();
    texts.push(format!("{c:?}"));

    let mut secrets: Vec<(&str, Vec<u8>)> = vec![
        ("session key", fx.session.expose_value().to_vec()),
        (
            "initiator subkey",
            fx.isub.as_ref().unwrap().expose_value().to_vec(),
        ),
        (
            "acceptor subkey",
            a.asub.as_ref().unwrap().expose_value().to_vec(),
        ),
        ("service key", fx.service_key.expose_value().to_vec()),
        ("ticket cipher", fx.ticket.enc_part.cipher.clone()),
        ("ap-req", ap_req),
        ("password", PASSWORD.as_bytes().to_vec()),
    ];
    secrets.push((
        "password utf16",
        PASSWORD.encode_utf16().flat_map(u16::to_le_bytes).collect(),
    ));
    for t in &texts {
        for (name, s) in &secrets {
            let hex = s.iter().fold(String::new(), |mut a, b| {
                use std::fmt::Write;
                write!(a, "{b:02x}").unwrap();
                a
            });
            let list = format!("{s:?}");
            let inner = &list[1..list.len() - 1];
            assert!(!t.to_lowercase().contains(&hex), "{name} as hex in {t}");
            assert!(!t.contains(inner), "{name} as a byte list in {t}");
            if *name == "password" {
                assert!(!t.contains(PASSWORD), "password in {t}");
            }
        }
    }
    assert!(texts[0].contains("<redacted"));
}

#[test]
fn kerberos_credssp_accept_completed_with_or_without_a_mic() {
    // RFC 4178 5 case b: with the preferred mechanism chosen the MIC exchange is optional, so an
    // acceptor may answer accept-completed with no MIC (III) or with one (I, verified and
    // answered). Without a MIC no sequence number is used for it: the wraps are the first tokens.
    for shape in [Shape::CompletedNoMic, Shape::CompletedWithMic] {
        for version in [6, 5, 2] {
            for (isub, asub) in [(false, false), (true, true)] {
                for oid in [KerberosOid::Microsoft, KerberosOid::Standard] {
                    run_shaped(
                        version,
                        ETYPE_AES256_CTS_HMAC_SHA1_96,
                        isub,
                        asub,
                        oid,
                        shape,
                    );
                }
            }
        }
    }
}

#[test]
fn kerberos_credssp_no_mic_uses_no_sequence_number() {
    let fx = Fixture::new(ETYPE_AES256_CTS_HMAC_SHA1_96, true);
    let mut c = client(6, fx.config(KerberosOid::Microsoft));
    let mut a = Acceptor::new(&fx, true);
    a.shape = Shape::CompletedNoMic;
    let first = c.start().unwrap();
    let r1 = a.step1(&first, 6);
    let second = TsRequest::decode(&c.receive(&r1.encode().unwrap()).unwrap()).unwrap();
    let w = second.pub_key_auth.unwrap();
    assert_eq!(
        u64::from_be_bytes(w[8..16].try_into().unwrap()),
        u64::from(CLIENT_SEQ),
        "the pubKeyAuth wrap is the first token"
    );
}

#[test]
fn kerberos_credssp_mic_is_still_required_where_rfc4178_requires_it() {
    // accept-incomplete and request-mic without a MIC: case b IV.
    for st in [NegState::AcceptIncomplete, NegState::RequestMic] {
        let (_fx, mut c, _a, r1) = after_start(6);
        let bad = with_resp(&r1, |r| {
            r.neg_state = Some(st);
            r.mech_list_mic = None;
        });
        expect_failure(&mut c, &bad, "mechListMIC missing");
    }
    // accept-completed with a wrong MIC: case b II.
    let (_fx, mut c, _a, r1) = after_start(6);
    let bad = with_resp(&r1, |r| {
        r.neg_state = Some(NegState::AcceptCompleted);
        let m = r.mech_list_mic.as_mut().unwrap();
        let n = m.len();
        m[n - 1] ^= 1;
    });
    expect_failure(&mut c, &bad, "Invalid");
    // A non-preferred mechanism is not accepted even when completed (fallback is not built).
    let (_fx, mut c, _a, r1) = after_start(6);
    let bad = with_resp(&r1, |r| {
        r.neg_state = Some(NegState::AcceptCompleted);
        r.mech_list_mic = None;
        r.supported_mech = Some(OID_NTLM.to_vec());
    });
    expect_failure(&mut c, &bad, "Unsupported");
    // accept-completed without a MIC but with no responseToken is not an AP-REP.
    let (_fx, mut c, _a, r1) = after_start(6);
    let bad = with_resp(&r1, |r| {
        r.neg_state = Some(NegState::AcceptCompleted);
        r.mech_list_mic = None;
        r.response_token = None;
    });
    expect_failure(&mut c, &bad, "responseToken missing");
}

#[test]
fn kerberos_credssp_unsealed_pub_key_auth_is_refused() {
    // MS-CSSP 2.2.1: pubKeyAuth is encrypted. A correctly checksummed but unsealed Wrap is not.
    for version in [6u32, 2] {
        let (_fx, mut c, mut a, r1) = after_start(version);
        let second_bytes = c.receive(&r1.encode().unwrap()).unwrap();
        let req = TsRequest::decode(&second_bytes).unwrap();
        let ctx = a.ctx.as_mut().unwrap();
        ctx.verify_mic(&resp_of(&req).mech_list_mic.unwrap(), &a.mech_list)
            .unwrap();
        ctx.unwrap(&req.pub_key_auth.unwrap()).unwrap();
        let pk = public_key();
        let reply = if version >= 5 {
            server_binding_hash(&[0x5a; 32], &pk).to_vec()
        } else {
            public_key_plus_one(&pk)
        };
        let mut out = TsRequest::new(version);
        out.pub_key_auth = Some(ctx.wrap(&reply, false, &[]).unwrap());
        expect_failure(&mut c, &out, "not sealed");
    }
}

#[test]
fn kerberos_credssp_authenticator_checksum_is_checked() {
    // Authenticators that decrypt and match the configuration but carry a bad checksum.
    let fx = Fixture::new(ETYPE_AES256_CTS_HMAC_SHA1_96, true);
    let good = gss_flag::MUTUAL | gss_flag::SEQUENCE | gss_flag::CONF | gss_flag::INTEG;
    let body = |lgth: u32, flags: u32, len: usize| {
        let mut v = lgth.to_le_bytes().to_vec();
        v.extend_from_slice(&[0; 16]);
        v.extend_from_slice(&flags.to_le_bytes());
        v.resize(len, 0);
        v
    };
    let cases: Vec<Case> = vec![
        (None, "checksum missing"),
        (Some((0x8004, body(16, good, 24))), "GSS checksum"),
        (Some((0x8003, body(16, good, 23))), "GSS checksum"),
        (Some((0x8003, body(15, good, 24))), "GSS checksum"),
        (
            Some((0x8003, body(16, good & !gss_flag::INTEG, 24))),
            "GSS flags",
        ),
        (
            Some((0x8003, body(16, good & !gss_flag::CONF, 24))),
            "GSS flags",
        ),
        (
            Some((0x8003, body(16, good & !gss_flag::MUTUAL, 24))),
            "GSS flags",
        ),
        (
            Some((0x8003, body(16, good & !gss_flag::SEQUENCE, 24))),
            "GSS flags",
        ),
        (
            Some((0x8003, body(16, good | gss_flag::DELEG, 24))),
            "GSS flags",
        ),
    ];
    for (cksum, msg) in cases {
        let auth = Authenticator {
            crealm: "EXAMPLE.COM".into(),
            cname: PrincipalName::new(name_type::PRINCIPAL, &["alice"]),
            cksum: cksum.map(|(t, c)| rdpkit::kerberos::Checksum {
                cksumtype: t,
                checksum: c,
            }),
            cusec: CUSEC,
            ctime: ctime(),
            subkey: fx.isub.clone(),
            seq_number: Some(CLIENT_SEQ),
            authorization_data: None,
        };
        let ap = ApReq {
            ap_options: rdpkit::kerberos::flag::MUTUAL_REQUIRED,
            ticket: fx.ticket.clone(),
            authenticator: EncryptedData {
                etype: fx.etype,
                kvno: None,
                cipher: fx
                    .session
                    .encrypt(
                        usage::AP_REQ_AUTH,
                        &conf_for(fx.etype, 11),
                        &auth.encode().unwrap(),
                    )
                    .unwrap(),
            },
        };
        let cfg = KerberosConfig {
            ap_req: ap.encode().unwrap(),
            ..fx.config(KerberosOid::Microsoft)
        };
        let err = client(6, cfg).start().unwrap_err();
        assert!(format!("{err:?}").contains(msg), "{err:?} vs {msg:?}");
    }
}

#[test]
fn kerberos_credssp_identical_confounders_are_refused_in_debug_builds() {
    if !cfg!(debug_assertions) {
        return;
    }
    let fx = Fixture::new(ETYPE_AES256_CTS_HMAC_SHA1_96, true);
    let cfg = KerberosConfig {
        confounders: [[0x44; 16], [0x44; 16]],
        ..fx.config(KerberosOid::Microsoft)
    };
    let r = std::panic::catch_unwind(move || client(6, cfg).start());
    assert!(r.is_err(), "debug_assert on equal confounders");
}

#[test]
fn kerberos_credssp_accepts_either_kerberos_oid_in_supported_mech() {
    // MS-SPNG 3.2.5 and RFC 4178 Appendix C: the acceptor may name either Kerberos OID. Whatever
    // the client chose, both are the same mechanism, and the exchange completes.
    for chosen in [KerberosOid::Microsoft, KerberosOid::Standard] {
        for answer in [OID_KERBEROS_V5, OID_MS_KERBEROS_V5] {
            let fx = Fixture::new(ETYPE_AES256_CTS_HMAC_SHA1_96, true);
            let mut c = client(6, fx.config(chosen));
            let mut a = Acceptor::new(&fx, true);
            let first = c.start().unwrap();
            let r1 = with_resp(&a.step1(&first, 6), |r| {
                r.supported_mech = Some(answer.to_vec());
            });
            let second = c.receive(&r1.encode().unwrap()).unwrap();
            let r2 = a.step2(&second).encode().unwrap();
            c.receive(&r2).unwrap();
            assert!(c.is_complete());
        }
    }
}

#[test]
fn kerberos_credssp_exposes_a_krb_error_for_a_caller_driven_retry() {
    use rdpkit::kerberos::{ErrorKind, KRB_AP_ERR_SKEW, KerbErrorData, KrbError};
    let (_fx, mut c, _a, r1) = after_start(6);
    assert!(c.kerberos_error().is_none());
    let err = KrbError {
        ctime: None,
        cusec: None,
        stime: KerberosTime::from_unix(1_780_315_300).unwrap(),
        susec: 77,
        error_code: KRB_AP_ERR_SKEW,
        crealm: None,
        cname: None,
        realm: "EXAMPLE.COM".into(),
        sname: PrincipalName::new(name_type::SRV_HST, &["TERMSRV", "srv.example.com"]),
        e_text: None,
        e_data: Some(
            KerbErrorData {
                data_type: 2,
                data_value: None,
            }
            .encode()
            .unwrap(),
        ),
    };
    let bad = with_resp(&r1, |r| {
        r.response_token =
            Some(gss_frame(OID_MS_KERBEROS_V5, TOK_ERROR, &err.encode().unwrap()).unwrap());
    });
    expect_failure(&mut c, &bad, "KRB-ERROR");
    let got = c.kerberos_error().expect("the error is kept");
    assert_eq!(
        got.classify().unwrap(),
        ErrorKind::ClockSkew {
            server_time: KerberosTime::from_unix(1_780_315_300).unwrap(),
            server_usec: 77,
            recovery_offered: true
        }
    );
    assert_eq!(
        got.skew_retry_time(),
        Some((KerberosTime::from_unix(1_780_315_300).unwrap(), 77))
    );
}

#[test]
fn kerberos_credssp_wrap_style_is_switchable_and_every_style_completes() {
    use rdpkit::kerberos::WrapStyle;
    for style in [
        WrapStyle::MsKile,
        WrapStyle::Rfc4121Plain,
        WrapStyle::MsKileLiteral,
        WrapStyle::WindowsSspi,
    ] {
        let fx = Fixture::new(ETYPE_AES256_CTS_HMAC_SHA1_96, true);
        let mut c = client(6, fx.config(KerberosOid::Microsoft)).with_kerberos_wrap_style(style);
        let mut a = Acceptor::new(&fx, true);
        let first = c.start().unwrap();
        let r1 = a.step1(&first, 6).encode().unwrap();
        let second = c.receive(&r1).unwrap();
        let ec_rrc = TsRequest::decode(&second).unwrap().pub_key_auth.unwrap()[4..8].to_vec();
        let want: [u8; 4] = if style == WrapStyle::Rfc4121Plain {
            [0, 0, 0, 0]
        } else if style == WrapStyle::WindowsSspi {
            [0, 0, 0, 28]
        } else {
            [0, 16, 0, 28]
        };
        assert_eq!(ec_rrc, want, "{style:?}");
        let r2 = a.step2(&second).encode().unwrap();
        let third = c.receive(&r2).unwrap();
        a.step3(&third);
    }
}

#[test]
fn kerberos_credssp_matches_the_exchange_observed_against_windows_server_2025() {
    // The shape of a CredSSP exchange that a Windows Server 2025 domain controller completed
    // (`docs/notes/kerberos-live.md`): the mechanism list leads with the Microsoft OID, the GSS
    // framing of the AP-REQ names the standard OID, the acceptor answers `accept-completed` with
    // `supportedMech` the Microsoft OID, the AP-REP (framed with the standard OID) and no
    // `mechListMIC`, and the sealed `pubKeyAuth` it accepts has Sealed + AcceptorSubkey flags, `EC` 0
    // and `RRC` 28. Nothing in this test is a captured secret; the keys are the fixture's.
    let fx = Fixture::new(ETYPE_AES256_CTS_HMAC_SHA1_96, true);
    let mut c = client(6, fx.config(KerberosOid::Microsoft));
    let mut a = Acceptor::new(&fx, true);
    a.shape = Shape::CompletedNoMic;
    let first = c.start().unwrap();
    let init =
        decode_initial_context_token(&TsRequest::decode(&first).unwrap().nego_tokens.unwrap()[0])
            .unwrap();
    assert_eq!(init.mech_types, [OID_MS_KERBEROS_V5, OID_KERBEROS_V5]);
    assert_eq!(
        gss_unframe(&init.mech_token.unwrap()).unwrap().mech,
        OID_KERBEROS_V5
    );
    let r1 = a.step1(&first, 6);
    let resp = resp_of(&r1);
    assert_eq!(resp.supported_mech.as_deref(), Some(OID_MS_KERBEROS_V5));
    assert_eq!(resp.neg_state, Some(NegState::AcceptCompleted));
    assert!(resp.mech_list_mic.is_none());
    let second = c.receive(&r1.encode().unwrap()).unwrap();
    let pka = TsRequest::decode(&second).unwrap().pub_key_auth.unwrap();
    assert_eq!(pka[..8], [0x05, 0x04, 0x06, 0xff, 0, 0, 0, 28]);
    // 16 header + (16 confounder + 32 hash + 0 filler + 16 header copy) + 12 checksum.
    assert_eq!(pka.len(), 92);
    let r2 = a.step2(&second).encode().unwrap();
    let third = c.receive(&r2).unwrap();
    assert!(c.is_complete());
    a.step3(&third);
}
