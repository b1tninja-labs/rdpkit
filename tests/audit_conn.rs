//! Mutation audit of the connection, security and authentication modules (`docs/notes/audit-conn.md`).
//!
//! Every test here was written to kill a mutant that survived the existing suites: a one-token
//! change to `src/` that no test noticed. The comment on each test names the mutation. The
//! mutant was applied once, the test failed, and the source was restored.

#![allow(clippy::assert_is_empty)]

use rdpkit::Error;
use rdpkit::mcs::ConnectResponse;

// ---- mcs ----------------------------------------------------------------------------------

/// A minimal Connect-Response with a raw `domainParameters` body and raw `calledConnectId` TLV.
/// Lengths use the one-octet form, so the pieces stay under 128 octets.
fn response_raw(called_id: &[u8], domain_body: &[u8], tail: &[u8]) -> Vec<u8> {
    let mut seq = vec![0x30, u8::try_from(domain_body.len()).unwrap()];
    seq.extend_from_slice(domain_body);
    let mut body = vec![0x0a, 0x01, 0x00];
    body.extend_from_slice(called_id);
    body.extend_from_slice(&seq);
    body.extend_from_slice(&[0x04, 0x00]);
    body.extend_from_slice(tail);
    let mut pdu = vec![0x7f, 0x66, u8::try_from(body.len()).unwrap()];
    pdu.extend_from_slice(&body);
    let mut out = vec![0x03, 0x00, 0x00, u8::try_from(4 + 3 + pdu.len()).unwrap()];
    out.extend_from_slice(&[0x02, 0xf0, 0x80]);
    out.extend_from_slice(&pdu);
    out
}

fn eight_integers(n: usize) -> Vec<u8> {
    let mut v = Vec::new();
    for _ in 0..n {
        v.extend_from_slice(&[0x02, 0x01, 0x01]);
    }
    v
}

/// Mutation: `seq.finish()?` deleted in `DomainParameters::decode_from`. A ninth INTEGER inside
/// the SEQUENCE is trailing data (T.125 clause 7 defines exactly eight) and must be refused.
#[test]
fn domain_parameters_with_a_ninth_integer_is_refused() {
    let ok = response_raw(&[0x02, 0x01, 0x00], &eight_integers(8), &[]);
    assert!(ConnectResponse::decode(&ok).is_ok());
    let bad = response_raw(&[0x02, 0x01, 0x00], &eight_integers(9), &[]);
    assert_eq!(
        ConnectResponse::decode(&bad),
        Err(Error::Invalid("trailing octets in BER structure"))
    );
}

/// Mutation: `r.finish()?` deleted in `ConnectResponse::decode`. An element after `userData`
/// inside the application tag is trailing data.
#[test]
fn connect_response_with_an_element_after_user_data_is_refused() {
    let bad = response_raw(&[0x02, 0x01, 0x00], &eight_integers(8), &[0x04, 0x00]);
    assert_eq!(
        ConnectResponse::decode(&bad),
        Err(Error::Invalid("trailing octets in BER structure"))
    );
}

/// Mutation: `0x7F` to `0x7E` in the BER length decoder. The length octet `0xFF` (the reserved
/// value 127) is `Invalid`, not the `Unsupported` that a width above four octets gets.
#[test]
fn ber_length_octet_ff_is_invalid_and_wide_lengths_are_unsupported() {
    let mut d = response_raw(&[0x02, 0x01, 0x00], &eight_integers(8), &[]);
    d[9] = 0xFF;
    assert_eq!(
        ConnectResponse::decode(&d),
        Err(Error::Invalid("BER length octet"))
    );
    let mut d = response_raw(&[0x02, 0x01, 0x00], &eight_integers(8), &[]);
    d[9] = 0x85;
    assert_eq!(
        ConnectResponse::decode(&d),
        Err(Error::Unsupported("BER length wider than four octets"))
    );
}

/// Mutation: `rest.len() < n` to `<=` in the BER length decoder. A long-form length whose octets
/// are the last octets of the buffer is complete: the outer length `81 xx` ends the TPKT only
/// when the content is empty, so use a nested zero-length OCTET STRING written as `04 81 00`.
#[test]
fn long_form_length_may_end_exactly_at_the_buffer() {
    // userData as `04 81 00` (a zero length in the long form, one length octet).
    let mut body = vec![0x0a, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 24];
    body.extend_from_slice(&eight_integers(8));
    body.extend_from_slice(&[0x04, 0x81, 0x00]);
    let mut pdu = vec![0x7f, 0x66, u8::try_from(body.len()).unwrap()];
    pdu.extend_from_slice(&body);
    let mut d = vec![0x03, 0x00, 0x00, u8::try_from(4 + 3 + pdu.len()).unwrap()];
    d.extend_from_slice(&[0x02, 0xf0, 0x80]);
    d.extend_from_slice(&pdu);
    let r = ConnectResponse::decode(&d).expect("complete long-form length");
    assert!(r.user_data.is_empty());
}

// ---- gcc ----------------------------------------------------------------------------------

/// Mutation: the `_ => (0, 0)` arm of `virtual_desktop_size` changed to `(1, 0)`. An empty monitor
/// list has no desktop; the size is `(0, 0)`.
#[test]
fn virtual_desktop_of_no_monitors_is_zero() {
    let none = rdpkit::gcc::ClientMonitorData { monitors: vec![] };
    assert_eq!(none.virtual_desktop_size(), (0, 0));
}

// ---- redirect -----------------------------------------------------------------------------

/// Mutation: the per-unit `out.extend_from_slice(&u.to_le_bytes())` deleted in
/// `encode_unicode_string`. UTF-16LE with a terminator: `"A\u{20ac}"` is `41 00 AC 20 00 00`, and a
/// code point above the BMP is a surrogate pair.
#[test]
fn unicode_string_is_utf16le_with_a_terminator() {
    use rdpkit::redirect::{decode_unicode_string, encode_unicode_string};
    assert_eq!(
        encode_unicode_string("A\u{20ac}"),
        [0x41, 0x00, 0xAC, 0x20, 0x00, 0x00]
    );
    assert_eq!(encode_unicode_string(""), [0x00, 0x00]);
    assert_eq!(
        encode_unicode_string("\u{1F600}"),
        [0x3D, 0xD8, 0x00, 0xDE, 0x00, 0x00]
    );
    let enc = encode_unicode_string("host\u{20ac}");
    assert_eq!(decode_unicode_string(&enc).unwrap(), "host\u{20ac}");
}

/// Mutation: `SEC_HEARTBEAT` in `redirect` changed from 0x4000 to 0x4001. The security header flag
/// values of MS-RDPBCGR 2.2.8.1.1.2.1 are pinned in both modules that export them.
#[test]
fn security_header_flag_constants_of_the_message_channel() {
    use rdpkit::{info, redirect};
    assert_eq!(redirect::SEC_REDIRECTION_PKT, 0x0400);
    assert_eq!(redirect::SEC_TRANSPORT_REQ, 0x0002);
    assert_eq!(redirect::SEC_TRANSPORT_RSP, 0x0004);
    assert_eq!(redirect::SEC_AUTODETECT_REQ, 0x1000);
    assert_eq!(redirect::SEC_AUTODETECT_RSP, 0x2000);
    assert_eq!(redirect::SEC_HEARTBEAT, 0x4000);
    assert_eq!(info::SEC_HEARTBEAT, 0x4000);
    assert_eq!(info::SEC_HEARTBEAT, redirect::SEC_HEARTBEAT);
}

// ---- session: the client's default capability sets --------------------------------------------

/// Mutation: `remote_detach_flag: 0` changed to 1 in `default_capabilities`. `tests/session_flow.rs`
/// compares the Confirm Active with `default_capabilities` itself, so the values are pinned here
/// from MS-RDPBCGR 2.2.7.2.2 (Control: `controlFlags` zero, `remoteDetachFlag` FALSE,
/// `controlInterest` and `detachInterest` `CONTROLPRIORITY_NEVER` 2) and 2.2.7.2.3 (Window
/// Activation: all four flags FALSE).
#[test]
fn default_control_and_window_activation_sets_follow_the_should_values() {
    use rdpkit::caps::{CapabilitySet, Control, WindowActivation};
    let sets = rdpkit::session::default_capabilities(1024, 768);
    let control = sets
        .iter()
        .find_map(|s| match s {
            CapabilitySet::Control(c) => Some(*c),
            _ => None,
        })
        .expect("a Control set");
    assert_eq!(
        control,
        Control {
            control_flags: 0,
            remote_detach_flag: 0,
            control_interest: 2,
            detach_interest: 2,
        }
    );
    let win = sets
        .iter()
        .find_map(|s| match s {
            CapabilitySet::WindowActivation(w) => Some(*w),
            _ => None,
        })
        .expect("a Window Activation set");
    assert_eq!(
        win,
        WindowActivation {
            help_key_flag: 0,
            help_key_index_flag: 0,
            help_extended_key_flag: 0,
            window_manager_key_flag: 0,
        }
    );
}

// ---- channel ------------------------------------------------------------------------------

/// Mutation: `total > self.max_message` made `>=` in `Reassembler::push`. A message of exactly
/// `max_message` octets is accepted; one octet more is refused before any memory is reserved.
#[test]
fn reassembler_limit_is_inclusive() {
    use rdpkit::channel::{Reassembler, encode_chunks};
    let at = vec![7u8; 100];
    let mut r = Reassembler::new(100);
    let chunks = encode_chunks(&at, 1600).unwrap();
    assert_eq!(r.push(&chunks[0]).unwrap().as_deref(), Some(&at[..]));
    let over = vec![7u8; 101];
    let mut r = Reassembler::new(100);
    let chunks = encode_chunks(&over, 1600).unwrap();
    assert_eq!(r.push(&chunks[0]), Err(Error::TooLong("channel message")));
}

// ---- kerberos -----------------------------------------------------------------------------

use rdpkit::kerberos::{Exchange, HostAddress, KdcReq, KdcReqBody, KerberosTime};

fn req_with(realm: &str, addresses: Option<Vec<HostAddress>>) -> KdcReq {
    KdcReq {
        exchange: Exchange::As,
        padata: vec![],
        req_body: KdcReqBody {
            kdc_options: 0,
            cname: None,
            realm: realm.into(),
            sname: None,
            from: None,
            till: KerberosTime::parse(b"20260102000000Z").unwrap(),
            rtime: None,
            nonce: 1,
            etype: vec![],
            addresses,
            enc_authorization_data: None,
            additional_tickets: None,
        },
    }
}

/// Mutations: `MAX_STRING` changed from 1024 to 1023. A `KerberosString` of exactly 1024 octets
/// is written and read back; 1025 is refused on both sides.
#[test]
fn kerberos_string_limit_is_1024_octets() {
    let ok = req_with(&"r".repeat(1024), None);
    let der = ok.encode().unwrap();
    assert_eq!(KdcReq::decode(&der).unwrap(), ok);
    assert_eq!(
        req_with(&"r".repeat(1025), None).encode(),
        Err(Error::TooLong("KerberosString"))
    );
    // A 1025-octet string on the wire: lengthen the 1-octet realm of a small request by hand.
    let small = req_with("r", None).encode().unwrap();
    let long = grow_der(&small, &[0x1b, 0x01, b'r'], &{
        let mut v = vec![0x1b, 0x82, 0x04, 0x01];
        v.extend(std::iter::repeat_n(b'r', 1025));
        v
    });
    assert_eq!(KdcReq::decode(&long), Err(Error::TooLong("KerberosString")));
}

/// One TLV: tag, length and content, at the start of `b`; returns (tag, content, total length).
fn tlv(b: &[u8]) -> (u8, &[u8], usize) {
    let (len, hdr) = if b[1] < 0x80 {
        (usize::from(b[1]), 2)
    } else {
        let n = usize::from(b[1] & 0x7f);
        (
            b[2..2 + n]
                .iter()
                .fold(0, |a, &x| (a << 8) | usize::from(x)),
            2 + n,
        )
    };
    (b[0], &b[hdr..hdr + len], hdr + len)
}

fn put_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap());
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|&x| x == 0)
            .collect();
        out.push(0x80 | u8::try_from(bytes.len()).unwrap());
        out.extend(bytes);
    }
}

/// Replace the TLV `old` (anywhere in the tree of constructed elements of `der`) by `new` and
/// re-length every element above it.
fn grow_der(der: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
    if der == old {
        return new.to_vec();
    }
    let (tag, content, total) = tlv(der);
    assert_eq!(total, der.len());
    if tag & 0x20 == 0 {
        return der.to_vec();
    }
    let mut body = Vec::new();
    let mut at = 0;
    while at < content.len() {
        let (_, _, n) = tlv(&content[at..]);
        body.extend(grow_der(&content[at..at + n], old, new));
        at += n;
    }
    let mut out = vec![tag];
    put_len(&mut out, body.len());
    out.extend(body);
    out
}

/// Mutation: `f.finish(1)?` deleted in `HostAddress::parse`. After the two fields of RFC 4120
/// 5.2.5 only a later context field (a `[2]`, which a newer peer may add) is skipped; a repeated
/// `[1]` or a field out of order is refused as a trailing field.
#[test]
fn host_address_trailing_fields_are_checked_for_order() {
    let req = req_with(
        "R",
        Some(vec![HostAddress {
            addr_type: 2,
            address: vec![1],
        }]),
    );
    let der = req.encode().unwrap();
    assert_eq!(KdcReq::decode(&der).unwrap(), req);
    let old = [
        0x30, 0x0a, 0xa0, 0x03, 0x02, 0x01, 0x02, 0xa1, 0x03, 0x04, 0x01, 0x01,
    ];
    assert!(der.windows(old.len()).any(|w| w == old), "fixture bytes");
    // A later field is tolerated.
    let later = [
        0x30, 0x0f, 0xa0, 0x03, 0x02, 0x01, 0x02, 0xa1, 0x03, 0x04, 0x01, 0x01, 0xa2, 0x03, 0x02,
        0x01, 0x00,
    ];
    assert_eq!(KdcReq::decode(&grow_der(&der, &old, &later)).unwrap(), req);
    // A repeated `[1]` is not.
    let repeated = [
        0x30, 0x0f, 0xa0, 0x03, 0x02, 0x01, 0x02, 0xa1, 0x03, 0x04, 0x01, 0x01, 0xa1, 0x03, 0x04,
        0x01, 0x01,
    ];
    assert_eq!(
        KdcReq::decode(&grow_der(&der, &old, &repeated)),
        Err(Error::Invalid("trailing field"))
    );
}

/// Mutation: `MAX_PBKDF2_LEN` changed from 1024 to 1023. An output of exactly 1024 octets is
/// produced; 1025 is refused (`TooLong`), and the unchecked form returns an empty vector.
#[test]
fn pbkdf2_output_limit_is_1024_octets() {
    use rdpkit::kerberos::crypto::{MAX_PBKDF2_LEN, pbkdf2_hmac_sha1, pbkdf2_hmac_sha1_limited};
    assert_eq!(MAX_PBKDF2_LEN, 1024);
    assert_eq!(pbkdf2_hmac_sha1(b"p", b"s", 1, 1024).len(), 1024);
    assert_eq!(
        pbkdf2_hmac_sha1_limited(b"p", b"s", 1, 1025, 10),
        Err(Error::TooLong("PBKDF2 output"))
    );
    assert!(pbkdf2_hmac_sha1(b"p", b"s", 1, 1025).is_empty());
}

// ---- credssp ------------------------------------------------------------------------------

/// Mutation: `body.is_empty() || body.len() > 8` made `&&` in the DER INTEGER reader. An INTEGER
/// of zero octets or of more than eight is refused (the second would otherwise wrap silently).
#[test]
fn der_integer_of_zero_or_nine_octets_is_refused() {
    use rdpkit::credssp::TsRequest;
    let empty = [0x30, 0x04, 0xa0, 0x02, 0x02, 0x00];
    assert_eq!(
        TsRequest::decode(&empty),
        Err(Error::Invalid("INTEGER length"))
    );
    let nine = [
        0x30, 0x0d, 0xa0, 0x0b, 0x02, 0x09, 0x01, 0, 0, 0, 0, 0, 0, 0, 0x06,
    ];
    assert_eq!(
        TsRequest::decode(&nine),
        Err(Error::Invalid("INTEGER length"))
    );
}

// ---- rdsaad -------------------------------------------------------------------------------

/// Mutation: `self.fail()` deleted where an Authentication Result does not decode. A result
/// object without `authentication_result` fails the client for good, as a bad nonce does.
#[test]
fn rdsaad_bad_result_fails_the_client_for_good() {
    use rdpkit::rdsaad::{Assertion, Client, ServerNonce, State};
    let mut c = Client::new();
    c.feed(
        &ServerNonce {
            ts_nonce: "x".into(),
        }
        .encode(),
    )
    .unwrap();
    c.send_assertion(&Assertion::new("a.b.c".into())).unwrap();
    assert_eq!(c.state(), State::AwaitResult);
    assert!(c.feed(br#"{"other":"1"}"#).is_err());
    assert_eq!(c.state(), State::Failed);
    assert!(c.feed(b"{}").is_err());
}

/// Mutation: `self.ws()` deleted after an array element in the JSON reader. White space is
/// allowed around the elements and separators of a skipped array (RFC 8259 2), so a result with an
/// unknown array member still parses.
#[test]
fn rdsaad_json_arrays_may_have_white_space_around_elements() {
    use rdpkit::rdsaad::AuthResult;
    for text in [
        &br#"{"x":[1 , 2 ],"authentication_result":"0"}"#[..],
        br#"{"x":[ 1,2],"authentication_result":"0"}"#,
        br#"{"x":[ ],"authentication_result":"0"}"#,
        br#"{"x":[[ 1 ] , 3] ,"authentication_result":"0"}"#,
    ] {
        assert_eq!(
            AuthResult::decode(text).map(|r| r.code),
            Ok(0),
            "{}",
            String::from_utf8_lossy(text)
        );
    }
    assert!(AuthResult::decode(br#"{"x":[1 2],"authentication_result":"0"}"#).is_err());
}

// ---- spnego -------------------------------------------------------------------------------

/// Append `extra` to the content of the element at `path` (child indices from `der`, which is
/// itself the root) and re-length every element above it.
fn append_at(der: &[u8], path: &[usize], extra: &[u8]) -> Vec<u8> {
    let (tag, content, total) = tlv(der);
    assert_eq!(total, der.len());
    let mut body = Vec::new();
    match path.split_first() {
        None => {
            body.extend_from_slice(content);
            body.extend_from_slice(extra);
        }
        Some((&i, rest)) => {
            let mut at = 0;
            let mut n = 0;
            while at < content.len() {
                let (_, _, len) = tlv(&content[at..]);
                let child = &content[at..at + len];
                if n == i {
                    body.extend(append_at(child, rest, extra));
                } else {
                    body.extend_from_slice(child);
                }
                at += len;
                n += 1;
            }
        }
    }
    let mut out = vec![tag];
    put_len(&mut out, body.len());
    out.extend(body);
    out
}

/// Mutations: `finish()?` deleted at the five places of the SPNEGO token reader that check a
/// wrapper for a second element (the `NegTokenInit` SEQUENCE, its `mechTypes` list, `reqFlags`,
/// the `[3]` field in both of its meanings, and the `NegTokenResp` SEQUENCE and `negState`). An
/// element after the one a wrapper holds is refused, not ignored.
#[test]
fn spnego_wrappers_with_a_second_element_are_refused() {
    use rdpkit::spnego::{
        NegState, NegTokenInit, NegTokenResp, OID_NTLM, decode_negotiation_token,
    };
    let junk = [0x05, 0x00];
    let init = |hints: bool, mic: bool, flags: bool| NegTokenInit {
        mech_types: vec![OID_NTLM.to_vec()],
        req_flags: flags.then(|| vec![0, 0x80]),
        mech_token: None,
        neg_hints: hints.then(|| vec![0x05, 0x00]),
        mech_list_mic: mic.then(|| vec![1, 2, 3]),
    };
    // (token, path of the wrapper that gets a second element, what it is)
    let cases: Vec<(Vec<u8>, Vec<usize>, &str)> = vec![
        (
            init(false, false, false).encode().unwrap(),
            vec![],
            "NegTokenInit",
        ),
        (
            init(false, false, false).encode().unwrap(),
            vec![0, 0],
            "mechTypes",
        ),
        (
            init(false, false, true).encode().unwrap(),
            vec![0, 1],
            "reqFlags",
        ),
        (
            init(true, false, false).encode().unwrap(),
            vec![0, 1],
            "negHints",
        ),
        (
            init(false, true, false).encode().unwrap(),
            vec![0, 1],
            "mechListMIC",
        ),
        (
            NegTokenResp {
                neg_state: Some(NegState::AcceptCompleted),
                ..NegTokenResp::default()
            }
            .encode()
            .unwrap(),
            vec![],
            "NegTokenResp",
        ),
        (
            NegTokenResp {
                neg_state: Some(NegState::AcceptCompleted),
                ..NegTokenResp::default()
            }
            .encode()
            .unwrap(),
            vec![0, 0],
            "negState",
        ),
    ];
    for (token, path, what) in cases {
        assert!(
            decode_negotiation_token(&token).is_ok(),
            "{what}: the fixture decodes"
        );
        let bad = append_at(&token, &path, &junk);
        assert!(
            decode_negotiation_token(&bad).is_err(),
            "{what}: a second element is refused"
        );
    }
}

/// Mutation: `mechs.len() > MAX_MECHS` made `>=`. A `MechTypeList` of exactly `MAX_MECHS` entries
/// is written; one more is refused.
#[test]
fn mech_list_limit_is_inclusive() {
    use rdpkit::spnego::{MAX_MECHS, OID_NTLM, mech_list_der};
    let list = |n: usize| vec![OID_NTLM.to_vec(); n];
    assert!(mech_list_der(&list(MAX_MECHS)).is_ok());
    assert_eq!(
        mech_list_der(&list(MAX_MECHS + 1)),
        Err(Error::Invalid("mechTypes count"))
    );
    assert_eq!(
        mech_list_der(&list(0)),
        Err(Error::Invalid("mechTypes count"))
    );
}

/// `EncTicketPart` of `tests/kerberos.rs` (RFC 4120 5.3, assembled by hand there), as octets.
const ENC_TICKET_PART: [u8; 128] = [
    0x63, 0x7e, 0x30, 0x7c, 0xa0, 0x07, 0x03, 0x05, 0x00, 0x40, 0xc0, 0x00, 0x00, 0xa1, 0x1b, 0x30,
    0x19, 0xa0, 0x03, 0x02, 0x01, 0x17, 0xa1, 0x12, 0x04, 0x10, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
    0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0xa2, 0x0d, 0x1b, 0x0b, 0x45, 0x58,
    0x41, 0x4d, 0x50, 0x4c, 0x45, 0x2e, 0x43, 0x4f, 0x4d, 0xa3, 0x12, 0x30, 0x10, 0xa0, 0x03, 0x02,
    0x01, 0x01, 0xa1, 0x09, 0x30, 0x07, 0x1b, 0x05, 0x61, 0x6c, 0x69, 0x63, 0x65, 0xa4, 0x0b, 0x30,
    0x09, 0xa0, 0x03, 0x02, 0x01, 0x01, 0xa1, 0x02, 0x04, 0x00, 0xa5, 0x11, 0x18, 0x0f, 0x32, 0x30,
    0x32, 0x36, 0x30, 0x36, 0x30, 0x31, 0x31, 0x32, 0x30, 0x30, 0x30, 0x30, 0x5a, 0xa7, 0x11, 0x18,
    0x0f, 0x32, 0x30, 0x32, 0x36, 0x30, 0x36, 0x30, 0x31, 0x32, 0x32, 0x30, 0x30, 0x30, 0x30, 0x5a,
];

/// Mutation: `t.finish(1)?` made `t.finish(2)?` in the `TransitedEncoding` reader. After its two
/// fields only a later context field (an extension of a later RFC) is skipped: a `[2]` is
/// tolerated and a repeated `[1]` is refused.
#[test]
fn transited_encoding_tolerates_a_field_after_its_two() {
    use rdpkit::kerberos::EncTicketPart;
    let base = EncTicketPart::decode(&ENC_TICKET_PART).unwrap();
    let old = [
        0x30, 0x09, 0xa0, 0x03, 0x02, 0x01, 0x01, 0xa1, 0x02, 0x04, 0x00,
    ];
    assert!(
        ENC_TICKET_PART.windows(old.len()).any(|w| w == old),
        "fixture bytes"
    );
    // An extension field `[2]` is skipped.
    let mut ext = old.to_vec();
    ext[1] += 5;
    ext.extend_from_slice(&[0xa2, 0x03, 0x02, 0x01, 0x00]);
    let der = grow_der(&ENC_TICKET_PART, &old, &ext);
    assert_eq!(EncTicketPart::decode(&der).unwrap(), base);
    // A repeated `[1]` is a trailing field out of order.
    let mut dup = old.to_vec();
    dup[1] += 4;
    dup.extend_from_slice(&[0xa1, 0x02, 0x04, 0x00]);
    let der = grow_der(&ENC_TICKET_PART, &old, &dup);
    assert_eq!(
        EncTicketPart::decode(&der),
        Err(Error::Invalid("trailing field"))
    );
}
