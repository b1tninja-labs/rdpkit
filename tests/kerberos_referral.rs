//! Cross-realm referrals (RFC 6806 7 to 9), the move to TCP (RFC 4120 7.2) and clock correction
//! after `KRB_AP_ERR_SKEW`, through `AsExchange` and `TgsExchange`.
//!
//! The DER marked "hand-assembled" is built here from the ASN.1 of RFC 4120, not by the crate's
//! encoder. The KDC replies are built from the crate's own primitives, so a misreading shared by
//! both sides would pass. No specification gives a vector for any of these exchanges.

#![allow(clippy::doc_markdown)]

use rdpkit::Error;
use rdpkit::kerberos::{
    ApReq, AsClient, AsExchange, AsParams, AsPolicy, Authenticator, ClientSecret, ClockOffset,
    ETYPE_AES128_CTS_HMAC_SHA1_96, ETYPE_AES256_CTS_HMAC_SHA1_96, ETYPE_RC4_HMAC, EncKdcRepPart,
    EncryptedData, EncryptionKey, ErrorKind, EtypeInfoEntry, Exchange, KDC_ERR_PREAUTH_FAILED,
    KDC_ERR_PREAUTH_REQUIRED, KDC_ERR_WRONG_REALM, KRB_AP_ERR_SKEW, KRB_ERR_RESPONSE_TOO_BIG,
    KdcPolicy, KdcRep, KdcReq, KdcStep, KdcTransport, KerberosTime, KrbError, MAX_MESSAGE,
    PA_ENC_TIMESTAMP, PaEncTsEnc, PrincipalName, TgsExchange, Ticket, TicketGrant, flag, name_type,
    string_to_key, tcp_frame, tcp_unframe, usage,
};

const NOW: &str = "20260601120000Z";
const TILL: &str = "20260601220000Z";
const PASSWORD: &str = "correct horse battery";

fn t(s: &str) -> KerberosTime {
    KerberosTime::parse(s.as_bytes()).unwrap()
}

fn later(secs: i64) -> KerberosTime {
    KerberosTime::from_unix(t(NOW).unix() + secs).unwrap()
}

fn key(etype: i32, seed: u8) -> EncryptionKey {
    let len = if etype == ETYPE_AES256_CTS_HMAC_SHA1_96 {
        32
    } else {
        16
    };
    EncryptionKey::new(etype, (0..len).map(|i| seed.wrapping_add(i)).collect())
}

fn service() -> PrincipalName {
    PrincipalName::new(name_type::SRV_HST, &["TERMSRV", "host.dev.example"])
}

fn alice() -> PrincipalName {
    PrincipalName::new(name_type::PRINCIPAL, &["alice"])
}

/// A `KRB-ERROR` from the KDC of `realm` whose clock reads `stime`.
fn error(code: i32, realm: &str, stime: KerberosTime) -> KrbError {
    KrbError {
        ctime: None,
        cusec: None,
        stime,
        susec: 0,
        error_code: code,
        crealm: None,
        cname: None,
        realm: realm.into(),
        sname: PrincipalName::krbtgt(realm),
        e_text: None,
        e_data: None,
    }
}

fn wrong_realm(from: &str, to: &str) -> Vec<u8> {
    let mut e = error(KDC_ERR_WRONG_REALM, from, t(NOW));
    e.crealm = Some(to.into());
    e.encode().unwrap()
}

fn too_big(realm: &str) -> Vec<u8> {
    error(KRB_ERR_RESPONSE_TOO_BIG, realm, t(NOW))
        .encode()
        .unwrap()
}

fn skew(realm: &str, stime: KerberosTime) -> Vec<u8> {
    error(KRB_AP_ERR_SKEW, realm, stime).encode().unwrap()
}

fn preauth_required(realm: &str, etype: i32) -> Vec<u8> {
    preauth_required_with(realm, etype, 4096)
}

fn preauth_required_with(realm: &str, etype: i32, iterations: u32) -> Vec<u8> {
    let info = EtypeInfoEntry::encode_list(
        &[EtypeInfoEntry {
            etype,
            salt: Some(format!("{realm}alice").into_bytes()),
            s2kparams: Some(iterations.to_be_bytes().to_vec()),
        }],
        true,
    )
    .unwrap();
    // METHOD-DATA: SEQUENCE { PA-DATA { [1] 19, [2] OCTET STRING info } }.
    let pa = der(
        0x30,
        &[
            der(0xa1, &[der(0x02, &[vec![19]])]),
            der(0xa2, &[der(0x04, &[info])]),
        ],
    );
    let mut e = error(KDC_ERR_PREAUTH_REQUIRED, realm, t(NOW));
    e.e_data = Some(der(0x30, &[pa]));
    e.encode().unwrap()
}

/// DER with short and one- or two-octet long lengths.
fn der(tag: u8, parts: &[Vec<u8>]) -> Vec<u8> {
    let body = parts.concat();
    let mut out = vec![tag];
    match body.len() {
        n if n < 0x80 => out.push(u8::try_from(n).unwrap()),
        n if n < 0x100 => out.extend_from_slice(&[0x81, u8::try_from(n).unwrap()]),
        n => {
            out.push(0x82);
            out.extend_from_slice(&u16::try_from(n).unwrap().to_be_bytes());
        }
    }
    out.extend_from_slice(&body);
    out
}

fn as_client(realm: &str) -> AsClient {
    let mut params = AsParams::for_tgt("alice", realm, t(TILL), 1);
    params.etypes = vec![ETYPE_AES128_CTS_HMAC_SHA1_96];
    AsClient::new(params, ClientSecret::password(PASSWORD)).unwrap()
}

fn trusting(realms: &[&str]) -> KdcPolicy {
    KdcPolicy {
        client_referral_realms: realms.iter().map(|r| (*r).into()).collect(),
        ..KdcPolicy::default()
    }
}

fn request(x: &mut AsExchange, now: KerberosTime, nonce: u32) -> KdcReq {
    let confounder = vec![9; x.confounder_len()];
    KdcReq::decode(&x.request(now, 0, nonce, &confounder).unwrap()).unwrap()
}

/// The first TLV of `b` (short and long lengths) and what follows it.
fn split(b: &[u8]) -> (&[u8], &[u8]) {
    let (head, len) = match b[1] {
        n if n < 0x80 => (2, usize::from(n)),
        0x81 => (3, usize::from(b[2])),
        _ => (4, usize::from(u16::from_be_bytes([b[2], b[3]]))),
    };
    b.split_at(head + len)
}

/// The contents of the first TLV of `b`.
fn contents(b: &[u8]) -> &[u8] {
    let (whole, _) = split(b);
    let head = match b[1] {
        n if n < 0x80 => 2,
        0x81 => 3,
        _ => 4,
    };
    &whole[head..]
}

/// The time inside the `PA-ENC-TIMESTAMP` of an AS-REQ, opened with alice's key in `realm`.
fn preauth_time(req: &KdcReq, realm: &str) -> KerberosTime {
    let pa = req
        .padata
        .iter()
        .find(|p| p.padata_type == PA_ENC_TIMESTAMP)
        .expect("PA-ENC-TIMESTAMP");
    // EncryptedData ::= SEQUENCE { [0] etype, [2] OCTET STRING }.
    let fields = contents(&pa.padata_value);
    let (etype, rest) = split(fields);
    assert_eq!(etype[0], 0xa0);
    let cipher = contents(contents(rest)).to_vec();
    let client = client_key(realm);
    let plain = client
        .decrypt(usage::AS_REQ_PA_ENC_TIMESTAMP, &cipher)
        .unwrap();
    PaEncTsEnc::decode(&plain).unwrap().patimestamp
}

fn client_key(realm: &str) -> EncryptionKey {
    string_to_key(
        ETYPE_AES128_CTS_HMAC_SHA1_96,
        PASSWORD.as_bytes(),
        format!("{realm}alice").as_bytes(),
        Some(&[0, 0, 0x10, 0]),
    )
    .unwrap()
}

/// What goes into a KDC reply; the `clear_*` fields are the unprotected copies.
struct Rep {
    exchange: Exchange,
    nonce: u32,
    srealm: String,
    sname: PrincipalName,
    clear_realm: String,
    clear_sname: PrincipalName,
    session: EncryptionKey,
}

impl Rep {
    fn new(
        exchange: Exchange,
        nonce: u32,
        srealm: &str,
        sname: PrincipalName,
        session: EncryptionKey,
    ) -> Self {
        Self {
            exchange,
            nonce,
            srealm: srealm.into(),
            clear_realm: srealm.into(),
            clear_sname: sname.clone(),
            sname,
            session,
        }
    }

    fn encode(&self, reply_key: &EncryptionKey, key_usage: u32) -> Vec<u8> {
        let part = EncKdcRepPart {
            exchange: self.exchange,
            key: self.session.clone(),
            last_req: vec![],
            nonce: self.nonce,
            key_expiration: None,
            flags: flag::FORWARDABLE,
            authtime: t(NOW),
            starttime: None,
            endtime: t(TILL),
            renew_till: None,
            srealm: self.srealm.clone(),
            sname: self.sname.clone(),
            caddr: None,
        };
        let confounder = vec![3; reply_key.enc_type().unwrap().confounder_len()];
        KdcRep {
            exchange: self.exchange,
            padata: vec![],
            crealm: "ADMIN.EXAMPLE".into(),
            cname: alice(),
            ticket: Ticket {
                realm: self.clear_realm.clone(),
                sname: self.clear_sname.clone(),
                enc_part: EncryptedData {
                    etype: ETYPE_AES128_CTS_HMAC_SHA1_96,
                    kvno: None,
                    cipher: vec![0x5a; 40],
                },
            },
            enc_part: EncryptedData {
                etype: reply_key.keytype,
                kvno: None,
                cipher: reply_key
                    .encrypt(key_usage, &confounder, &part.encode().unwrap())
                    .unwrap(),
            },
        }
        .encode()
        .unwrap()
    }
}

// ---------------------------------------------------------------------------------------------
// Transport and clock
// ---------------------------------------------------------------------------------------------

#[test]
fn kerberos_tcp_framing_rfc4120_7_2_2() {
    let framed = tcp_frame(&[0x7e, 0x01, 0x02]).unwrap();
    assert_eq!(framed, [0, 0, 0, 3, 0x7e, 0x01, 0x02]);
    for short in 0..framed.len() {
        assert_eq!(tcp_unframe(&framed[..short]).unwrap(), None);
    }
    let mut two = framed.clone();
    two.extend_from_slice(&[0, 0, 0, 1, 0xff]);
    assert_eq!(tcp_unframe(&two).unwrap(), Some((&framed[4..], 7)));
    assert_eq!(
        tcp_unframe(&[0x80, 0, 0, 1, 0]),
        Err(Error::Invalid("TCP length high bit"))
    );
    assert_eq!(
        tcp_unframe(&[0, 0, 0, 0]),
        Err(Error::Invalid("empty KDC message"))
    );
    // Refused from the length alone, before any of the body is there.
    let over = u32::try_from(MAX_MESSAGE + 1).unwrap().to_be_bytes();
    assert_eq!(tcp_unframe(&over), Err(Error::TooLong("KDC message")));
    assert!(tcp_frame(&[]).is_err());
    assert!(tcp_frame(&vec![0; MAX_MESSAGE + 1]).is_err());
}

#[test]
fn kerberos_clock_offset_arithmetic_and_bounds() {
    let off = ClockOffset::between(t(NOW), 100, later(-600), 900_000).unwrap();
    assert_eq!(off.micros(), 599_100_100);
    // The microseconds carry into the seconds.
    assert_eq!(off.apply(later(-600), 900_000).unwrap(), (t(NOW), 100));
    let back = ClockOffset::between(later(-600), 0, t(NOW), 1).unwrap();
    assert_eq!(back.apply(t(NOW), 1).unwrap(), (later(-600), 0));
    assert_eq!(back.apply(t(NOW), 0).unwrap(), (later(-601), 999_999));
    assert!(ClockOffset::ZERO.apply(t(NOW), 1_000_000).is_err());
    let epoch = KerberosTime::from_unix(0).unwrap();
    assert!(back.apply(epoch, 0).is_err(), "before 1970");

    let e = error(KRB_AP_ERR_SKEW, "R", t(NOW));
    let at = |secs, max| ClockOffset::from_error(&e, later(secs), 0, max);
    assert_eq!(at(-300, 300).unwrap().micros(), 300_000_000);
    assert_eq!(at(300, 300).unwrap().micros(), -300_000_000);
    assert_eq!(at(-301, 300), None);
    assert_eq!(at(301, 300), None);
    let other = error(KDC_ERR_PREAUTH_FAILED, "R", t(NOW));
    assert_eq!(ClockOffset::from_error(&other, later(0), 0, 300), None);

    assert_eq!(
        error(KRB_ERR_RESPONSE_TOO_BIG, "R", t(NOW)).classify(),
        Ok(ErrorKind::ResponseTooBig)
    );
}

// ---------------------------------------------------------------------------------------------
// AS exchange
// ---------------------------------------------------------------------------------------------

#[test]
fn kerberos_as_client_referral_is_followed_only_to_a_trusted_realm() {
    // Hand-assembled KRB-ERROR 68: crealm B.EXAMPLE, a cname the client MUST NOT use, and a
    // `realm` field that is not the referral.
    let gs = |s: &str| der(0x1b, &[s.as_bytes().to_vec()]);
    let int = |v: u8| der(0x02, &[vec![v]]);
    let name = |ty: u8, parts: &[&str]| {
        let parts: Vec<_> = parts.iter().map(|p| gs(p)).collect();
        der(
            0x30,
            &[der(0xa0, &[int(ty)]), der(0xa1, &[der(0x30, &parts)])],
        )
    };
    let time = |s: &str| der(0x18, &[s.as_bytes().to_vec()]);
    let reply = der(
        0x7e,
        &[der(
            0x30,
            &[
                der(0xa0, &[int(5)]),
                der(0xa1, &[int(30)]),
                der(0xa4, &[time(NOW)]),
                der(0xa5, &[int(0)]),
                der(0xa6, &[int(68)]),
                der(0xa7, &[gs("B.EXAMPLE")]),
                der(0xa8, &[name(1, &["mallory"])]),
                der(0xa9, &[gs("A.EXAMPLE")]),
                der(0xaa, &[name(2, &["krbtgt", "A.EXAMPLE"])]),
            ],
        )],
    );

    // Default policy: no client referral is followed.
    let mut x = AsExchange::new(as_client("A.EXAMPLE"), KdcPolicy::default());
    let _ = request(&mut x, t(NOW), 7);
    let KdcStep::Failed(e) = x.process(&reply).unwrap() else {
        panic!("followed an untrusted referral")
    };
    assert_eq!(e.crealm.as_deref(), Some("B.EXAMPLE"));
    assert_eq!(x.realm(), "A.EXAMPLE");
    assert_eq!(
        x.request(t(NOW), 0, 8, &[]),
        Err(Error::Invalid("KDC exchange is over"))
    );
    // Trust is by exact name.
    let mut x = AsExchange::new(as_client("A.EXAMPLE"), trusting(&["b.example"]));
    let _ = request(&mut x, t(NOW), 7);
    assert!(matches!(x.process(&reply), Ok(KdcStep::Failed(_))));

    let mut x = AsExchange::new(as_client("A.EXAMPLE"), trusting(&["B.EXAMPLE"]));
    let _ = request(&mut x, t(NOW), 7);
    assert_eq!(x.process(&reply), Ok(KdcStep::Send));
    assert_eq!(x.realm(), "B.EXAMPLE");
    assert_eq!(x.realm_path(), ["A.EXAMPLE", "B.EXAMPLE"]);
    assert_eq!(
        x.process(&reply),
        Err(Error::Invalid("no request awaits a reply"))
    );
    // Hand-assembled AS-REQ: same client name, new realm, the new realm's krbtgt, new nonce.
    let body = der(
        0x30,
        &[
            // forwardable | renewable-ok | canonicalize (bits 1, 27 and 15).
            der(0xa0, &[der(0x03, &[vec![0, 0x40, 0x01, 0x00, 0x10]])]),
            der(0xa1, &[name(1, &["alice"])]),
            der(0xa2, &[gs("B.EXAMPLE")]),
            der(0xa3, &[name(2, &["krbtgt", "B.EXAMPLE"])]),
            der(0xa5, &[time(TILL)]),
            der(0xa7, &[int(8)]),
            der(0xa8, &[der(0x30, &[int(17)])]),
        ],
    );
    let expected = der(
        0x6a,
        &[der(
            0x30,
            &[
                der(0xa1, &[int(5)]),
                der(0xa2, &[int(10)]),
                der(0xa4, &[body]),
            ],
        )],
    );
    assert_eq!(x.request(t(NOW), 0, 8, &[]).unwrap(), expected);
}

#[test]
fn kerberos_as_referral_then_preauthentication_to_a_ticket() {
    let mut x = AsExchange::new(as_client("A.EXAMPLE"), trusting(&["B.EXAMPLE"]));
    let _ = request(&mut x, t(NOW), 1);
    let pre = preauth_required("A.EXAMPLE", ETYPE_AES128_CTS_HMAC_SHA1_96);
    assert_eq!(x.process(&pre), Ok(KdcStep::Send));
    assert_eq!(x.confounder_len(), 16);
    let _ = request(&mut x, t(NOW), 2);
    assert_eq!(
        x.process(&wrong_realm("A.EXAMPLE", "B.EXAMPLE")),
        Ok(KdcStep::Send)
    );
    // The old realm's salt is forgotten: the new realm starts without pre-authentication.
    assert_eq!(x.confounder_len(), 0);
    assert_eq!(request(&mut x, t(NOW), 3).padata, []);
    let pre = preauth_required("B.EXAMPLE", ETYPE_AES128_CTS_HMAC_SHA1_96);
    assert_eq!(x.process(&pre), Ok(KdcStep::Send));
    let req = request(&mut x, t(NOW), 4);
    assert_eq!(preauth_time(&req, "B.EXAMPLE"), t(NOW));
    let rep = |realm: &str, nonce| {
        Rep::new(
            Exchange::As,
            nonce,
            realm,
            PrincipalName::krbtgt(realm),
            key(ETYPE_AES128_CTS_HMAC_SHA1_96, 4),
        )
    };
    // crealm of the test reply is ADMIN.EXAMPLE: the strict realm check of AsPolicy refuses it,
    // and the exchange stays where it was.
    let reply = rep("B.EXAMPLE", 4).encode(&client_key("B.EXAMPLE"), usage::AS_REP_ENC_PART);
    assert_eq!(
        x.process(&reply),
        Err(Error::Invalid(
            "reply client realm differs from the request"
        ))
    );
    let mut ok = KdcRep::decode(&reply).unwrap();
    ok.crealm = "B.EXAMPLE".into();
    let Ok(KdcStep::Granted(g)) = x.process(&ok.encode().unwrap()) else {
        panic!("not granted")
    };
    assert_eq!(g.sname, PrincipalName::krbtgt("B.EXAMPLE"));
}

#[test]
fn kerberos_as_client_referrals_are_bounded_and_loop_free() {
    let policy = |max| KdcPolicy {
        max_referrals: max,
        ..trusting(&["A", "a", "B", "C", "D"])
    };
    for back in ["A", "a"] {
        let mut x = AsExchange::new(as_client("A"), policy(5));
        let _ = request(&mut x, t(NOW), 1);
        assert_eq!(x.process(&wrong_realm("A", "B")), Ok(KdcStep::Send));
        let _ = request(&mut x, t(NOW), 2);
        assert_eq!(
            x.process(&wrong_realm("B", back)),
            Err(Error::Invalid("referral loop"))
        );
        assert_eq!(x.realm(), "B");
    }
    let mut x = AsExchange::new(as_client("A"), policy(2));
    for (from, to) in [("A", "B"), ("B", "C")] {
        let _ = request(&mut x, t(NOW), 1);
        assert_eq!(x.process(&wrong_realm(from, to)), Ok(KdcStep::Send));
    }
    let _ = request(&mut x, t(NOW), 1);
    assert_eq!(
        x.process(&wrong_realm("C", "D")),
        Err(Error::TooLong("referral chain"))
    );
    // Without `canonicalize` there is no referral to follow (RFC 6806 7).
    let mut params = AsParams::for_tgt("alice", "A", t(TILL), 1);
    params.kdc_options &= !flag::CANONICALIZE;
    let client = AsClient::new(params, ClientSecret::password(PASSWORD)).unwrap();
    let mut x = AsExchange::new(client, policy(5));
    let _ = request(&mut x, t(NOW), 1);
    assert!(matches!(
        x.process(&wrong_realm("A", "B")),
        Ok(KdcStep::Failed(_))
    ));
}

#[test]
fn kerberos_as_exchange_never_resends_a_refused_preauthentication() {
    let pre = preauth_required("A", ETYPE_AES128_CTS_HMAC_SHA1_96);
    let failed = error(KDC_ERR_PREAUTH_FAILED, "A", t(NOW)).encode().unwrap();
    for second in [&pre, &failed] {
        let mut x = AsExchange::new(as_client("A"), KdcPolicy::default());
        let _ = request(&mut x, t(NOW), 1);
        assert_eq!(x.process(&pre), Ok(KdcStep::Send));
        let _ = request(&mut x, t(NOW), 2);
        assert!(matches!(x.process(second), Ok(KdcStep::Failed(_))));
        assert!(x.request(t(NOW), 0, 3, &[9; 16]).is_err());
        assert!(x.process(&pre).is_err());
    }
}

#[test]
fn kerberos_as_exchange_moves_to_tcp_once() {
    let mut x = AsExchange::new(as_client("A"), KdcPolicy::default());
    assert_eq!(x.transport(), KdcTransport::Udp);
    let first = x.request(t(NOW), 0, 1, &[]).unwrap();
    assert_eq!(x.process(&too_big("A")), Ok(KdcStep::Send));
    assert_eq!(x.transport(), KdcTransport::Tcp);
    assert_eq!(x.request(t(NOW), 0, 1, &[]).unwrap(), first);
    assert!(matches!(x.process(&too_big("A")), Ok(KdcStep::Failed(_))));
}

#[test]
fn kerberos_as_exchange_corrects_the_clock_once_and_within_the_bound() {
    // The local clock is an hour slow.
    let local = later(-3600);
    let mut x = AsExchange::new(as_client("A"), KdcPolicy::default());
    let _ = request(&mut x, local, 1);
    let pre = preauth_required("A", ETYPE_AES128_CTS_HMAC_SHA1_96);
    assert_eq!(x.process(&pre), Ok(KdcStep::Send));
    let req = request(&mut x, local, 2);
    assert_eq!(preauth_time(&req, "A"), local);
    assert_eq!(x.process(&skew("A", t(NOW))), Ok(KdcStep::Send));
    assert_eq!(x.clock_offset().micros(), 3_600_000_000);
    let req = request(&mut x, local, 3);
    assert_eq!(preauth_time(&req, "A"), t(NOW));
    // The requested end time moves with the clock, and only once.
    assert_eq!(req.req_body.till, later(10 * 3600 + 3600));
    assert_eq!(request(&mut x, local, 3).req_body.till, req.req_body.till);
    assert!(matches!(
        x.process(&skew("A", later(60))),
        Ok(KdcStep::Failed(_))
    ));
    assert_eq!(x.clock_offset().micros(), 3_600_000_000);

    // Further off than the policy allows: no correction.
    let mut x = AsExchange::new(as_client("A"), KdcPolicy::default());
    let _ = request(&mut x, t(NOW), 1);
    assert!(matches!(
        x.process(&skew("A", later(86_401))),
        Ok(KdcStep::Failed(_))
    ));
    assert_eq!(x.clock_offset(), ClockOffset::ZERO);
}

// ---------------------------------------------------------------------------------------------
// TGS exchange
// ---------------------------------------------------------------------------------------------

/// The home TGT in ADMIN.EXAMPLE, with an AES-128 session key.
fn home_tgt() -> TicketGrant {
    let realm = "ADMIN.EXAMPLE";
    TicketGrant {
        ticket: Ticket {
            realm: realm.into(),
            sname: PrincipalName::krbtgt(realm),
            enc_part: EncryptedData {
                etype: ETYPE_AES128_CTS_HMAC_SHA1_96,
                kvno: None,
                cipher: vec![0x11; 40],
            },
        },
        ticket_der: Vec::new(),
        session_key: key(ETYPE_AES128_CTS_HMAC_SHA1_96, 1),
        crealm: realm.into(),
        cname: alice(),
        srealm: realm.into(),
        sname: PrincipalName::krbtgt(realm),
        flags: flag::FORWARDABLE,
        authtime: t(NOW),
        starttime: None,
        endtime: t(TILL),
        renew_till: None,
    }
}

fn tgs(policy: KdcPolicy) -> TgsExchange {
    TgsExchange::new(
        home_tgt(),
        service(),
        flag::FORWARDABLE,
        t(TILL),
        vec![ETYPE_AES256_CTS_HMAC_SHA1_96, ETYPE_AES128_CTS_HMAC_SHA1_96],
        policy,
    )
    .unwrap()
}

fn ask(x: &mut TgsExchange, now: KerberosTime, nonce: u32) -> KdcReq {
    let confounder = vec![9; x.confounder_len()];
    KdcReq::decode(&x.request(now, 0, nonce, None, &confounder).unwrap()).unwrap()
}

/// The authenticator of a TGS-REQ and the ticket it came with.
fn presented(req: &KdcReq, session: &EncryptionKey) -> (Ticket, Authenticator) {
    let ap = ApReq::decode(&req.padata[0].padata_value).unwrap();
    let plain = session
        .decrypt(usage::TGS_REQ_AUTH, &ap.authenticator.cipher)
        .unwrap();
    (ap.ticket, Authenticator::decode(&plain).unwrap())
}

fn referral(nonce: u32, from: &str, to: &str, session: &EncryptionKey) -> Rep {
    Rep::new(
        Exchange::Tgs,
        nonce,
        from,
        PrincipalName::krbtgt(to),
        session.clone(),
    )
}

fn reply(rep: &Rep, under: &EncryptionKey) -> Vec<u8> {
    rep.encode(under, usage::TGS_REP_ENC_PART_SESSION)
}

#[test]
fn kerberos_tgs_server_referrals_of_rfc6806_8_reach_the_service() {
    let home = home_tgt().session_key;
    let second = key(ETYPE_AES256_CTS_HMAC_SHA1_96, 2);
    let third = key(ETYPE_RC4_HMAC, 3);
    let mut x = tgs(KdcPolicy::default());

    let req = ask(&mut x, t(NOW), 10);
    assert_eq!(req.req_body.realm, "ADMIN.EXAMPLE");
    assert_eq!(req.req_body.sname, Some(service()));
    assert_ne!(req.req_body.kdc_options & flag::CANONICALIZE, 0);
    let step = x.process(&reply(
        &referral(10, "ADMIN.EXAMPLE", "EXAMPLE", &second),
        &home,
    ));
    assert_eq!(step, Ok(KdcStep::Send));
    assert_eq!(x.realm(), "EXAMPLE");

    let req = ask(&mut x, t(NOW), 11);
    assert_eq!(req.req_body.realm, "EXAMPLE");
    assert_eq!(req.req_body.sname, Some(service()));
    let (ticket, auth) = presented(&req, &second);
    assert_eq!(ticket.sname, PrincipalName::krbtgt("EXAMPLE"));
    assert_eq!(auth.crealm, "ADMIN.EXAMPLE");
    let step = x.process(&reply(
        &referral(11, "EXAMPLE", "DEV.EXAMPLE", &third),
        &second,
    ));
    assert_eq!(step, Ok(KdcStep::Send));
    assert_eq!(x.confounder_len(), 8, "RC4 session key");

    let req = ask(&mut x, t(NOW), 12);
    assert_eq!(req.req_body.realm, "DEV.EXAMPLE");
    let last = Rep::new(
        Exchange::Tgs,
        12,
        "DEV.EXAMPLE",
        service(),
        key(ETYPE_AES128_CTS_HMAC_SHA1_96, 4),
    );
    let Ok(KdcStep::Granted(g)) = x.process(&reply(&last, &third)) else {
        panic!("not granted")
    };
    assert_eq!((g.srealm.as_str(), g.sname), ("DEV.EXAMPLE", service()));
    assert_eq!(x.realm_path(), ["ADMIN.EXAMPLE", "EXAMPLE", "DEV.EXAMPLE"]);
    assert_eq!(
        x.request(t(NOW), 0, 13, None, &[9; 8]),
        Err(Error::Invalid("KDC exchange is over"))
    );
}

#[test]
fn kerberos_tgs_referral_is_taken_only_from_the_protected_part() {
    let home = home_tgt().session_key;
    let next = key(ETYPE_AES128_CTS_HMAC_SHA1_96, 2);
    let genuine = |nonce| referral(nonce, "ADMIN.EXAMPLE", "EXAMPLE", &next);
    let mut x = tgs(KdcPolicy::default());
    let _ = ask(&mut x, t(NOW), 10);

    let refused = |x: &mut TgsExchange, bytes: Vec<u8>, why: &'static str| {
        assert_eq!(x.process(&bytes), Err(Error::Invalid(why)));
        assert_eq!(x.realm(), "ADMIN.EXAMPLE");
    };
    // The cleartext ticket names another realm than the encrypted part.
    let mut r = genuine(10);
    r.clear_sname = PrincipalName::krbtgt("EVIL");
    refused(
        &mut x,
        reply(&r, &home),
        "ticket names differ from the encrypted part",
    );
    // The cleartext ticket alone claims a referral; the encrypted part names something else.
    let mut r = genuine(10);
    r.sname = PrincipalName::new(name_type::SRV_HST, &["TERMSRV", "evil"]);
    refused(
        &mut x,
        reply(&r, &home),
        "ticket names differ from the encrypted part",
    );
    r.clear_sname = r.sname.clone();
    refused(
        &mut x,
        reply(&r, &home),
        "reply server name differs from the request",
    );
    refused(&mut x, reply(&genuine(99), &home), "nonce");
    let forger = key(ETYPE_AES128_CTS_HMAC_SHA1_96, 77);
    refused(&mut x, reply(&genuine(10), &forger), "integrity check");
    let other = referral(10, "ELSEWHERE", "EXAMPLE", &next);
    refused(
        &mut x,
        reply(&other, &home),
        "reply was issued by another realm",
    );

    // Every truncation of the genuine reply, and every octet of it flipped, is refused or leaves
    // the referral as the encrypted part has it.
    let good = reply(&genuine(10), &home);
    for n in 0..good.len() {
        assert!(x.process(&good[..n]).is_err());
        let mut bad = good.clone();
        bad[n] ^= 0x01;
        let mut probe = tgs(KdcPolicy::default());
        let _ = ask(&mut probe, t(NOW), 10);
        if probe.process(&bad) == Ok(KdcStep::Send) {
            assert_eq!(probe.realm(), "EXAMPLE", "octet {n}");
        }
    }
    assert_eq!(x.process(&good), Ok(KdcStep::Send));
    assert_eq!(
        x.process(&good),
        Err(Error::Invalid("no request awaits a reply"))
    );
}

#[test]
fn kerberos_tgs_referrals_are_bounded_loop_free_and_policed() {
    let k = key(ETYPE_AES128_CTS_HMAC_SHA1_96, 1);
    // Each referral TGT here carries the same session key, so `k` opens every reply.
    let hop = |x: &mut TgsExchange, to: &str| {
        let from = x.realm().to_string();
        let _ = ask(x, t(NOW), 5);
        x.process(&reply(&referral(5, &from, to, &k), &k))
    };
    let mut x = tgs(KdcPolicy::default());
    assert_eq!(
        hop(&mut x, "ADMIN.EXAMPLE"),
        Err(Error::Invalid("referral loop"))
    );
    assert_eq!(hop(&mut x, "B"), Ok(KdcStep::Send));
    assert_eq!(
        hop(&mut x, "admin.example"),
        Err(Error::Invalid("referral loop"))
    );
    for realm in ["C", "D", "E", "F"] {
        assert_eq!(hop(&mut x, realm), Ok(KdcStep::Send));
    }
    assert_eq!(hop(&mut x, "G"), Err(Error::TooLong("referral chain")));
    assert_eq!(x.realm(), "F");

    let mut x = tgs(KdcPolicy {
        server_referral_realms: Some(vec!["B".into()]),
        ..KdcPolicy::default()
    });
    assert_eq!(
        hop(&mut x, "b"),
        Err(Error::Invalid("referral realm not allowed by policy"))
    );
    assert_eq!(hop(&mut x, "B"), Ok(KdcStep::Send));

    // A TGT that is not krbtgt/REALM cannot start an exchange.
    let mut not_tgt = home_tgt();
    not_tgt.sname = service();
    assert!(
        TgsExchange::new(
            not_tgt,
            service(),
            0,
            t(TILL),
            vec![ETYPE_AES128_CTS_HMAC_SHA1_96],
            KdcPolicy::default()
        )
        .is_err()
    );
}

#[test]
fn kerberos_tgs_exchange_moves_to_tcp_and_corrects_the_clock_per_realm() {
    let home = home_tgt().session_key;
    let next = key(ETYPE_AES128_CTS_HMAC_SHA1_96, 2);
    let local = later(-3600);
    let mut x = tgs(KdcPolicy::default());
    let _ = ask(&mut x, local, 1);
    assert_eq!(x.process(&too_big("ADMIN.EXAMPLE")), Ok(KdcStep::Send));
    assert_eq!(x.transport(), KdcTransport::Tcp);
    let _ = ask(&mut x, local, 2);
    assert_eq!(x.process(&skew("ADMIN.EXAMPLE", t(NOW))), Ok(KdcStep::Send));
    let req = ask(&mut x, local, 3);
    assert_eq!(presented(&req, &home).1.ctime, t(NOW));
    let step = x.process(&reply(
        &referral(3, "ADMIN.EXAMPLE", "EXAMPLE", &next),
        &home,
    ));
    assert_eq!(step, Ok(KdcStep::Send));
    // The correction is kept, and the new realm may correct it once more.
    let req = ask(&mut x, local, 4);
    assert_eq!(presented(&req, &next).1.ctime, t(NOW));
    assert_eq!(x.process(&skew("EXAMPLE", later(600))), Ok(KdcStep::Send));
    let req = ask(&mut x, local, 5);
    assert_eq!(presented(&req, &next).1.ctime, later(600));
    assert!(matches!(
        x.process(&skew("EXAMPLE", later(1200))),
        Ok(KdcStep::Failed(_))
    ));

    // An offset learned by the AS exchange carries over.
    let off = ClockOffset::between(t(NOW), 0, local, 0).unwrap();
    let mut x = tgs(KdcPolicy::default()).with_clock_offset(off);
    let req = ask(&mut x, local, 1);
    assert_eq!(presented(&req, &home).1.ctime, t(NOW));
}

#[test]
fn kerberos_exchange_debug_holds_no_secret() {
    let mut a = AsExchange::new(as_client("A"), KdcPolicy::default());
    let _ = request(&mut a, t(NOW), 1);
    let mut x = tgs(KdcPolicy::default());
    let confounder = vec![9; x.confounder_len()];
    let subkey = key(ETYPE_AES128_CTS_HMAC_SHA1_96, 0xc0);
    x.request(t(NOW), 0, 1, Some(subkey.clone()), &confounder)
        .unwrap();
    let out = format!("{a:?} {x:?}");
    assert!(out.contains("redacted"));
    for secret in [PASSWORD.as_bytes(), subkey.expose_value()] {
        let list = format!("{secret:?}");
        assert!(!out.contains(&list[1..list.len() - 1]));
    }
    assert!(!out.contains(PASSWORD));
    let session = format!("{:?}", home_tgt().session_key.expose_value());
    assert!(!out.contains(&session[1..session.len() - 1]));
}

// ---------------------------------------------------------------------------------------------
// What a forged reply must not achieve
// ---------------------------------------------------------------------------------------------

#[test]
fn kerberos_as_exchange_refuses_a_forged_iteration_count_and_stays_usable() {
    let aes = ETYPE_AES128_CTS_HMAC_SHA1_96;
    let mut x = AsExchange::new(as_client("A"), KdcPolicy::default());
    let _ = request(&mut x, t(NOW), 1);
    // RFC 3962 8: a low count makes the captured PA-ENC-TIMESTAMP cheap to search; a huge one
    // costs the client. Zero means 2^32.
    for count in [1, 4095, 0, 1_000_001, u32::MAX] {
        let forged = preauth_required_with("A", aes, count);
        assert!(x.process(&forged).is_err(), "{count}");
        assert_eq!(x.confounder_len(), 0, "{count}");
    }
    // The genuine answer to the same request is still taken.
    assert_eq!(x.process(&preauth_required("A", aes)), Ok(KdcStep::Send));
    let _ = request(&mut x, t(NOW), 2);

    // A site whose KDC uses fewer iterations says so.
    let client = as_client("A").with_policy(AsPolicy {
        min_s2k_iterations: 1,
        ..AsPolicy::default()
    });
    let mut x = AsExchange::new(client, KdcPolicy::default());
    let _ = request(&mut x, t(NOW), 1);
    assert_eq!(
        x.process(&preauth_required_with("A", aes, 2)),
        Ok(KdcStep::Send)
    );
    let _ = request(&mut x, t(NOW), 2);
}

/// An AS-REP for alice in ADMIN.EXAMPLE that opens with her password.
fn as_rep(nonce: u32, srealm: &str, sname: PrincipalName) -> Vec<u8> {
    Rep::new(
        Exchange::As,
        nonce,
        srealm,
        sname,
        key(ETYPE_AES128_CTS_HMAC_SHA1_96, 4),
    )
    .encode(&client_key("ADMIN.EXAMPLE"), usage::AS_REP_ENC_PART)
}

#[test]
fn kerberos_as_reply_must_not_change_the_server_name() {
    let realm = "ADMIN.EXAMPLE";
    let mut x = AsExchange::new(as_client(realm), KdcPolicy::default());
    let _ = request(&mut x, t(NOW), 1);
    // RFC 6806 6: the sname of an AS-REQ is unauthenticated, so a KDC may have been asked for
    // another service than the client meant.
    for other in [service(), PrincipalName::krbtgt("EVIL.EXAMPLE")] {
        assert_eq!(
            x.process(&as_rep(1, realm, other)),
            Err(Error::Invalid("reply server name differs from the request"))
        );
    }
    assert!(matches!(
        x.process(&as_rep(1, realm, PrincipalName::krbtgt("admin.example"))),
        Ok(KdcStep::Granted(_))
    ));
}

#[test]
fn kerberos_as_reply_authtime_replaces_an_unauthenticated_clock_correction() {
    let realm = "ADMIN.EXAMPLE";
    let mut x = AsExchange::new(as_client(realm), KdcPolicy::default());
    let _ = request(&mut x, t(NOW), 1);
    // A forged skew error: the local clock is right.
    assert_eq!(x.process(&skew(realm, later(3600))), Ok(KdcStep::Send));
    assert_eq!(x.clock_offset().micros(), 3_600_000_000);
    let _ = request(&mut x, t(NOW), 2);
    // RFC 4120 3.1.5: the authtime of the reply is the KDC's clock, under the user's key.
    let step = x.process(&as_rep(2, realm, PrincipalName::krbtgt(realm)));
    assert!(matches!(step, Ok(KdcStep::Granted(_))), "{step:?}");
    assert_eq!(x.clock_offset(), ClockOffset::ZERO);
}

#[test]
fn kerberos_as_exchange_takes_an_iteration_count_exactly_at_the_cap() {
    // The ceiling is the caller's policy (at most MAX_S2K_ITERATIONS): a count equal to it is taken,
    // one above is not. 5000 keeps the key derivation cheap.
    let aes = ETYPE_AES128_CTS_HMAC_SHA1_96;
    let client = as_client("A").with_policy(AsPolicy {
        max_s2k_iterations: 5000,
        ..AsPolicy::default()
    });
    let mut x = AsExchange::new(client, KdcPolicy::default());
    let _ = request(&mut x, t(NOW), 1);
    assert!(x.process(&preauth_required_with("A", aes, 5001)).is_err());
    assert_eq!(
        x.process(&preauth_required_with("A", aes, 5000)),
        Ok(KdcStep::Send)
    );
}

#[test]
fn kerberos_tcp_framing_takes_a_message_of_exactly_max_message() {
    // MAX_MESSAGE is this crate's bound (RFC 4120 7.2.2 sets none); the test pins where it falls.
    let body = vec![0x7e; MAX_MESSAGE];
    let framed = tcp_frame(&body).unwrap();
    assert_eq!(
        framed[..4],
        u32::try_from(MAX_MESSAGE).unwrap().to_be_bytes()
    );
    assert_eq!(
        tcp_unframe(&framed).unwrap(),
        Some((&body[..], 4 + MAX_MESSAGE))
    );
    // The length alone is judged: four octets saying MAX_MESSAGE wait for the body.
    assert_eq!(tcp_unframe(&framed[..4]).unwrap(), None);
}
