//! SPNEGO tokens (RFC 4178 4.2, MS-SPNG 2.2). The only byte-exact vector is the MS-SPNG 4
//! `NegTokenInit2` dump; the rest is self-consistency and malformed-input handling.

use rdpkit::spnego::{
    NegState, NegTokenInit, NegTokenResp, NegotiationToken, OID_KERBEROS_V5, OID_NTLM, OID_SPNEGO,
    decode_initial_context_token, decode_negotiation_token, mech_list_der,
};

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

/// MS-SPNG 4: annotated hex dump of a `NegTokenInit2`, 0x00 to 0x160.
fn spec_init2() -> Vec<u8> {
    hex("60 82 01 5d 06 06 2b 06 01 05 05 02 a0 82 01 51
         30 82 01 4d a0 1a 30 18 06 0a 2b 06 01 04 01 82
         37 02 02 1e 06 0a 2b 06 01 04 01 82 37 02 02 0a
         a2 82 01 01 04 81 fe 4e 45 47 4f 45 58 54 53 01
         00 00 00 00 00 00 00 60 00 00 00 70 00 00 00 cf
         fa 11 76 5e 12 59 9a 34 7d 76 68 52 bf ce 70 97
         45 87 10 bb 82 42 b4 c7 df ba d2 da 89 7a a3 11
         a7 d8 68 46 34 30 95 25 62 dc 13 c5 54 f2 01 00
         00 00 00 00 00 00 00 60 00 00 00 01 00 00 00 00
         00 00 00 00 00 00 00 5c 33 53 0d ea f9 0d 4d b2
         ec 4a e3 78 6e c3 08 4e 45 47 4f 45 58 54 53 03
         00 00 00 01 00 00 00 40 00 00 00 8e 00 00 00 cf
         fa 11 76 5e 12 59 9a 34 7d 76 68 52 bf ce 70 5c
         33 53 0d ea f9 0d 4d b2 ec 4a e3 78 6e c3 08 40
         00 00 00 4e 00 00 00 30 4c a0 4a 30 48 30 2a 80
         28 30 26 31 24 30 22 06 03 55 04 03 13 1b 58 4d
         4c 50 72 6f 76 69 64 65 72 20 49 6e 74 65 72 6d
         65 64 69 61 74 65 20 43 41 30 1a 80 18 30 16 31
         14 30 12 06 03 55 04 03 13 0b 58 4d 4c 50 72 6f
         76 69 64 65 72 a3 2a 30 28 a0 26 1b 24 6e 6f 74
         5f 64 65 66 69 6e 65 64 5f 69 6e 5f 52 46 43 34
         31 37 38 40 70 6c 65 61 73 65 5f 69 67 6e 6f 72
         65")
}

#[test]
fn spnego_ms_spng_4_negtokeninit2_vector() {
    let bytes = spec_init2();
    assert_eq!(bytes.len(), 0x161);
    let t = decode_initial_context_token(&bytes).unwrap();
    // The dump offers SPNEGOEX (...2.2.30) then NLMP (...2.2.10).
    assert_eq!(t.mech_types.len(), 2);
    assert_eq!(
        t.mech_types[0],
        [0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x1e]
    );
    assert_eq!(t.mech_types[1], OID_NTLM);
    assert_eq!(t.mech_token.as_ref().unwrap().len(), 0xfe);
    assert!(t.mech_token.as_ref().unwrap().starts_with(b"NEGOEXTS"));
    assert!(t.req_flags.is_none() && t.mech_list_mic.is_none());
    let hints = t.neg_hints.as_ref().unwrap();
    assert!(hints.ends_with(b"not_defined_in_RFC4178@please_ignore"));
    // Strict DER: re-encoding gives the input back.
    assert_eq!(t.encode_initial_context_token().unwrap(), bytes);
    // Every truncation is an error, not a panic.
    for n in 0..bytes.len() {
        assert!(decode_initial_context_token(&bytes[..n]).is_err(), "{n}");
    }
}

#[test]
fn spnego_ntlm_negtokeninit_exact_bytes() {
    // Hand-derived from the DER rules and the OID bytes of the MS-SPNG 4 dump; not a spec vector.
    let init = NegTokenInit {
        mech_types: vec![OID_NTLM.to_vec()],
        mech_token: Some(b"NTLMSSP".to_vec()),
        ..NegTokenInit::default()
    };
    let want = hex(
        "60 29 06 06 2b 06 01 05 05 02 a0 1f 30 1d a0 0e 30 0c 06 0a 2b 06 01 04 01 82 37 02 02 0a
         a2 0b 04 09 4e 54 4c 4d 53 53 50 00 00",
    );
    // mechToken of 9 octets here: 7 characters plus two zero octets.
    let init9 = NegTokenInit {
        mech_token: Some(b"NTLMSSP\0\0".to_vec()),
        ..init
    };
    assert_eq!(init9.encode_initial_context_token().unwrap(), want);
    assert_eq!(decode_initial_context_token(&want).unwrap(), init9);
    assert_eq!(
        init9.mech_list_der().unwrap(),
        hex("30 0c 06 0a 2b 06 01 04 01 82 37 02 02 0a")
    );
    assert_eq!(
        mech_list_der(&[OID_KERBEROS_V5.to_vec()]).unwrap(),
        hex("30 0b 06 09 2a 86 48 86 f7 12 01 02 02")
    );
}

#[test]
fn spnego_negtokenresp_roundtrip_and_fields() {
    let r = NegTokenResp {
        neg_state: Some(NegState::AcceptIncomplete),
        supported_mech: Some(OID_NTLM.to_vec()),
        response_token: Some(vec![1, 2, 3]),
        mech_list_mic: Some(vec![9; 16]),
    };
    let der = r.encode().unwrap();
    assert_eq!(der[0], 0xa1);
    assert_eq!(
        decode_negotiation_token(&der).unwrap(),
        NegotiationToken::Resp(r.clone())
    );
    for s in [
        NegState::AcceptCompleted,
        NegState::AcceptIncomplete,
        NegState::Reject,
        NegState::RequestMic,
    ] {
        let r = NegTokenResp {
            neg_state: Some(s),
            ..NegTokenResp::default()
        };
        assert_eq!(
            decode_negotiation_token(&r.encode().unwrap()).unwrap(),
            NegotiationToken::Resp(r)
        );
    }
    // negState bytes: [0] { ENUMERATED 1 }.
    let one = NegTokenResp {
        neg_state: Some(NegState::AcceptIncomplete),
        ..NegTokenResp::default()
    };
    assert_eq!(one.encode().unwrap(), hex("a1 07 30 05 a0 03 0a 01 01"));
    // A bare Init round-trips through the unframed form too.
    let init = NegTokenInit {
        mech_types: vec![OID_NTLM.to_vec(), OID_KERBEROS_V5.to_vec()],
        req_flags: Some(vec![0x01, 0x40]),
        mech_token: Some(vec![7; 300]),
        neg_hints: None,
        mech_list_mic: Some(vec![5; 16]),
    };
    let der = init.encode().unwrap();
    assert_eq!(
        decode_negotiation_token(&der).unwrap(),
        NegotiationToken::Init(init)
    );
}

#[test]
fn spnego_rejects_malformed() {
    let good = NegTokenResp {
        neg_state: Some(NegState::Reject),
        response_token: Some(vec![1]),
        ..NegTokenResp::default()
    }
    .encode()
    .unwrap();
    assert!(decode_negotiation_token(&good).is_ok());
    // Trailing octet, indefinite length, non-minimal length, bad enumerated value, wrong tag.
    let mut t = good.clone();
    t.push(0);
    assert!(decode_negotiation_token(&t).is_err());
    assert!(decode_negotiation_token(&hex("a1 80 30 00 00 00")).is_err());
    assert!(decode_negotiation_token(&hex("a1 81 07 30 05 a0 03 0a 01 01")).is_err());
    assert!(decode_negotiation_token(&hex("a1 07 30 05 a0 03 0a 01 09")).is_err());
    assert!(decode_negotiation_token(&hex("a2 00")).is_err());
    assert!(decode_negotiation_token(&[]).is_err());
    // Out of order: responseToken before negState.
    assert!(decode_negotiation_token(&hex("a1 0c 30 0a a2 03 04 01 01 a0 03 0a 01 01")).is_err());
    // Repeated field.
    assert!(decode_negotiation_token(&hex("a1 0c 30 0a a0 03 0a 01 01 a0 03 0a 01 01")).is_err());
    // Empty mechTypes, non-minimal OID, reqFlags with set padding bits.
    assert!(decode_negotiation_token(&hex("a0 06 30 04 a0 02 30 00")).is_err());
    assert!(decode_negotiation_token(&hex("a0 0a 30 08 a0 06 30 04 06 02 80 01")).is_err());
    assert!(
        decode_negotiation_token(&hex(
            "a0 19 30 17 a0 0e 30 0c 06 0a 2b 06 01 04 01 82 37 02 02 0a a1 05 03 03 05 ff ff"
        ))
        .is_err()
    );
    // Framing: missing, wrong mechanism, Resp inside the framing.
    assert!(decode_initial_context_token(&good).is_err());
    let mut wrong = NegTokenInit {
        mech_types: vec![OID_NTLM.to_vec()],
        ..NegTokenInit::default()
    }
    .encode_initial_context_token()
    .unwrap();
    wrong[9] ^= 1;
    assert!(decode_initial_context_token(&wrong).is_err());
    let mut framed = vec![0x60, 0, 0x06, 0x06];
    framed.extend_from_slice(OID_SPNEGO);
    framed.extend_from_slice(&good);
    framed[1] = u8::try_from(framed.len() - 2).unwrap();
    assert!(decode_initial_context_token(&framed).is_err());
    // Encoder limits.
    assert!(
        NegTokenInit {
            mech_types: vec![],
            ..NegTokenInit::default()
        }
        .encode()
        .is_err()
    );
    assert!(
        NegTokenResp {
            supported_mech: Some(vec![]),
            ..NegTokenResp::default()
        }
        .encode()
        .is_err()
    );
    // No byte flip or truncation of a valid token panics.
    for n in 0..good.len() {
        let _ = decode_negotiation_token(&good[..n]);
        let mut f = good.clone();
        f[n] ^= 0xff;
        let _ = decode_negotiation_token(&f);
    }
}

#[test]
fn spnego_debug_shows_lengths_only() {
    let secret = vec![0x5a; 16];
    let r = NegTokenResp {
        response_token: Some(secret.clone()),
        mech_list_mic: Some(secret.clone()),
        ..NegTokenResp::default()
    };
    let i = NegTokenInit {
        mech_token: Some(secret.clone()),
        mech_list_mic: Some(secret),
        ..NegTokenInit::default()
    };
    for s in [format!("{r:?}"), format!("{r:#?}"), format!("{i:?}")] {
        assert!(!s.contains("90") && !s.contains("0x5a"), "{s}");
    }
}

/// C7. Negotiate Late Fallback (MS-SPNG 2.2.2, 3.1.5.1, 3.1.5.4) is announced by an acceptor's
/// first `negTokenResp` carrying `mechTypes [4]`, "only ... when both parties support" it. This
/// crate never offers the Late Fallback OID, so a server has no basis to use it; if one sends the
/// field anyway the decoder fails closed (unknown field) rather than ignoring it, because the
/// `mechListMIC` input would then be the extended list this crate does not build.
#[test]
fn c7_negtokenresp_with_late_fallback_mech_types_is_refused() {
    let base = NegTokenResp {
        neg_state: Some(NegState::AcceptIncomplete),
        supported_mech: Some(OID_NTLM.to_vec()),
        ..NegTokenResp::default()
    }
    .encode()
    .unwrap();
    // a1 L 30 L2 body, every length short-form.
    assert_eq!((base[0], base[2]), (0xa1, 0x30));
    let wrap = |body: &[u8]| {
        let mut t = vec![0xa1, u8::try_from(body.len() + 2).unwrap(), 0x30];
        t.push(u8::try_from(body.len()).unwrap());
        t.extend_from_slice(body);
        t
    };
    let plain = base[4..].to_vec();
    let mut with_field = plain.clone();
    let mut mech_types = vec![0x30, 0x0c, 0x06, 0x0a];
    mech_types.extend_from_slice(OID_NTLM);
    with_field.push(0xa4);
    with_field.push(u8::try_from(mech_types.len()).unwrap());
    with_field.extend_from_slice(&mech_types);
    // The rebuilt token without the [4] field decodes (so the builder is sound); with it, not.
    assert_eq!(wrap(&plain), base);
    decode_negotiation_token(&wrap(&plain)).unwrap();
    assert!(decode_negotiation_token(&wrap(&with_field)).is_err());
}

/// RFC 4178 section 6: "Implementations receiving unknown fields MUST ignore these fields."
/// Unknown context fields after the known ones are skipped; known-field order and DER strictness
/// stay.
#[test]
fn spnego_unknown_extension_fields_are_ignored() {
    let resp = NegTokenResp {
        neg_state: Some(NegState::AcceptIncomplete),
        supported_mech: Some(OID_NTLM.to_vec()),
        response_token: Some(vec![1, 2]),
        mech_list_mic: Some(vec![3]),
    };
    let base = resp.encode().unwrap();
    let body = base[4..].to_vec();
    let wrap = |body: &[u8]| {
        let mut t = vec![0xa1, u8::try_from(body.len() + 2).unwrap(), 0x30];
        t.push(u8::try_from(body.len()).unwrap());
        t.extend_from_slice(body);
        t
    };
    assert_eq!(wrap(&body), base);
    // Unknown [5] and [9] (one holding a nested structure) after the known fields.
    let mut ext = body.clone();
    ext.extend_from_slice(&hex("a5 03 04 01 ff"));
    ext.extend_from_slice(&hex("a9 04 30 02 05 00"));
    assert_eq!(
        decode_negotiation_token(&wrap(&ext)).unwrap(),
        NegotiationToken::Resp(resp)
    );
    // Unknown fields with no optional known field present.
    let only_state = hex("a0 03 0a 01 01 a6 00");
    assert_eq!(
        decode_negotiation_token(&wrap(&only_state)).unwrap(),
        NegotiationToken::Resp(NegTokenResp {
            neg_state: Some(NegState::AcceptIncomplete),
            ..NegTokenResp::default()
        })
    );
    // Still strict: the unknown field must be well-formed DER, a primitive or application tag is
    // not an extension, a known field after an unknown one is out of order, and a repeat fails.
    assert!(decode_negotiation_token(&wrap(&hex("a0 03 0a 01 01 a5 05 04"))).is_err());
    assert!(decode_negotiation_token(&wrap(&hex("a0 03 0a 01 01 85 01 00"))).is_err());
    assert!(decode_negotiation_token(&wrap(&hex("a0 03 0a 01 01 45 01 00"))).is_err());
    assert!(decode_negotiation_token(&wrap(&hex("a0 03 0a 01 01 a5 00 a2 03 04 01 01"))).is_err());
    assert!(decode_negotiation_token(&wrap(&hex("a0 03 0a 01 01 a5 00 a0 03 0a 01 01"))).is_err());
    // A NegTokenInit takes the same rule.
    let init = NegTokenInit {
        mech_types: vec![OID_NTLM.to_vec()],
        mech_token: Some(vec![9]),
        ..NegTokenInit::default()
    };
    let der = init.encode().unwrap();
    // a0 L 30 L2 body: rebuild with an unknown [6] appended.
    let mut inner = der[4..].to_vec();
    inner.extend_from_slice(&hex("a6 02 05 00"));
    let mut t = vec![0xa0, u8::try_from(inner.len() + 2).unwrap(), 0x30];
    t.push(u8::try_from(inner.len()).unwrap());
    t.extend_from_slice(&inner);
    assert_eq!(
        decode_negotiation_token(&t).unwrap(),
        NegotiationToken::Init(init)
    );
    // No byte flip or truncation of such a token panics.
    for n in 0..t.len() {
        let _ = decode_negotiation_token(&t[..n]);
        let mut f = t.clone();
        f[n] ^= 0xff;
        let _ = decode_negotiation_token(&f);
    }
}
