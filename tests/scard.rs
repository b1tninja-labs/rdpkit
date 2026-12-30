//! Tests for `rdpkit::scard` (MS-RDPESC).
//!
//! The specification's examples (4.1 to 4.18) are symbolic, not hex dumps, so the octets below are derived by hand from
//! the IDL of Appendix A and the NDR and type serialization rules (MS-RPCE 2.2.6), written word by word here and not
//! produced by the encoder. They are a second reading of the layout, not a capture from a Windows peer (see the ignored
//! stub at the end).

#![allow(
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::needless_pass_by_value,
    clippy::unreadable_literal,
    clippy::items_after_statements,
    clippy::type_complexity,
    clippy::doc_markdown,
    clippy::many_single_char_names,
    clippy::manual_assert,
    clippy::assert_is_empty
)]

use rdpkit::Error;
use rdpkit::rdpdr::{DeviceHandler, NtStatus, RequestBody};
use rdpkit::scard::{
    AtrMask, Blocking, Bytes, Call, CardState, CardStatus, Charset, ControlOutcome, IoRequest,
    Output, PendingToken, Policy, ReaderStateCall, ReaderStateReturn, Return, SCARD_AUTOALLOCATE,
    ScardClient, ScardCode, ScardContext, ScardDevice, ScardHandle, SmartCardBackend, StringOp,
    TransmitResponse, TwoStringOp, decode_multistring, encode_multistring, ioctl, reader_state,
    scope, value,
};

// ---------------------------------------------------------------------------------------------
// Independent byte builders.
// ---------------------------------------------------------------------------------------------

fn words(w: &[u32]) -> Vec<u8> {
    w.iter().flat_map(|x| x.to_le_bytes()).collect()
}

fn wide(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// A conformant and varying string of `s` (with its NUL) as 2.2 and Appendix A describe a `[string]` pointee.
fn wstring(s: &str) -> Vec<u8> {
    let n = u32::try_from(s.encode_utf16().count() + 1).unwrap();
    let mut v = words(&[n, 0, n]);
    v.extend(wide(s));
    v.extend([0, 0]);
    v
}

fn pad4(v: &mut Vec<u8>) {
    while v.len() % 4 != 0 {
        v.push(0);
    }
}

/// Type serialization version 1: common header, private header, the body padded to eight octets.
fn pickle(mut body: Vec<u8>) -> Vec<u8> {
    while body.len() % 8 != 0 {
        body.push(0);
    }
    let mut v = vec![1, 0x10, 8, 0, 0xCC, 0xCC, 0xCC, 0xCC];
    v.extend((body.len() as u32).to_le_bytes());
    v.extend([0; 4]);
    v.extend(body);
    v
}

const CTX: [u8; 4] = [0x00, 0x00, 0x01, 0xCD];
const HND: [u8; 4] = [0x00, 0x00, 0x01, 0xEA];
const READER: &str = "Gemplus USB Smart Card Reader 0";
const ATR: [u8; 9] = [0x3B, 0x16, 0x94, 0x41, 0x73, 0x74, 0x72, 0x69, 0x64];

fn ctx() -> ScardContext {
    ScardContext::new(&CTX).unwrap()
}

fn hnd() -> ScardHandle {
    ScardHandle::new(ctx(), &HND).unwrap()
}

fn atr36(a: &[u8]) -> Vec<u8> {
    let mut v = a.to_vec();
    v.resize(36, 0);
    v
}

// ---------------------------------------------------------------------------------------------
// Rows.
// ---------------------------------------------------------------------------------------------

#[test]
fn ndr_headers_alignment_and_pointers() {
    // EstablishContext_Call { dwScope = SCARD_SCOPE_SYSTEM } (4.1): one word, padded to eight octets.
    let want = pickle(words(&[2]));
    assert_eq!(
        want,
        [
            1, 0x10, 8, 0, 0xCC, 0xCC, 0xCC, 0xCC, 8, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0
        ]
    );
    let call = Call::EstablishContext {
        scope: scope::SCARD_SCOPE_SYSTEM,
    };
    assert_eq!(call.encode().unwrap(), want);
    assert_eq!(
        Call::decode(ioctl::SCARD_IOCTL_ESTABLISHCONTEXT, &want).unwrap(),
        call
    );

    // The filler of the common header is ignored on receipt; the padding after the body need not be zero.
    let mut other = want.clone();
    other[4..8].copy_from_slice(&[0, 1, 2, 3]);
    other[12..16].copy_from_slice(&[9, 9, 9, 9]);
    other[20..].copy_from_slice(&[7, 7, 7, 7]);
    assert_eq!(
        Call::decode(ioctl::SCARD_IOCTL_ESTABLISHCONTEXT, &other).unwrap(),
        call
    );

    // Wrong version, big-endian, wrong header length, an ObjectBufferLength past the data and a short input.
    let io = ioctl::SCARD_IOCTL_ESTABLISHCONTEXT;
    let mut v = want.clone();
    v[0] = 2;
    assert!(matches!(Call::decode(io, &v), Err(Error::Invalid(_))));
    let mut v = want.clone();
    v[1] = 0;
    assert!(matches!(Call::decode(io, &v), Err(Error::Unsupported(_))));
    let mut v = want.clone();
    v[2] = 16;
    assert!(matches!(Call::decode(io, &v), Err(Error::Invalid(_))));
    let mut v = want.clone();
    v[8] = 0x40;
    assert_eq!(Call::decode(io, &v), Err(Error::Truncated));
    assert_eq!(Call::decode(io, &want[..12]), Err(Error::Truncated));
    assert_eq!(Call::decode(io, &[]), Err(Error::Truncated));

    // The body of a top-level type is padded to a multiple of eight octets and the length counts the padding.
    let ret = Return::EstablishContext {
        code: ScardCode::S_SUCCESS,
        context: ctx(),
    }
    .encode()
    .unwrap();
    assert_eq!(ret.len() % 8, 0);
    assert_eq!(u32::from_le_bytes(ret[8..12].try_into().unwrap()), 24);
}

#[test]
fn spec_examples_hand_encoded() {
    // 4.2 EstablishContext_Return.
    let mut body = words(&[0, 4, 0x2_0000, 4]);
    body.extend(CTX);
    let want = pickle(body);
    let ret = Return::EstablishContext {
        code: ScardCode::S_SUCCESS,
        context: ctx(),
    };
    assert_eq!(ret.encode().unwrap(), want);
    assert_eq!(
        Return::decode(ioctl::SCARD_IOCTL_ESTABLISHCONTEXT, &want).unwrap(),
        ret
    );

    // 4.3 ListReaders_Call (W): cBytes = 44 for L"SCard$DefaultReaders\0\0", cchReaders = SCARD_AUTOALLOCATE.
    let mut msz = wide("SCard$DefaultReaders");
    msz.extend([0; 4]);
    assert_eq!(msz.len(), 44);
    let mut body = words(&[4, 0x2_0000, 44, 0x2_0004, 0, 0xFFFF_FFFF]);
    body.extend(words(&[4]));
    body.extend(CTX);
    body.extend(words(&[44]));
    body.extend(&msz);
    let want = pickle(body);
    let call = Call::ListReaders {
        charset: Charset::Unicode,
        context: ctx(),
        groups: vec!["SCard$DefaultReaders".into()],
        readers_is_null: false,
        cch_readers: SCARD_AUTOALLOCATE,
    };
    assert_eq!(call.encode().unwrap(), want);
    assert_eq!(
        Call::decode(ioctl::SCARD_IOCTL_LISTREADERSW, &want).unwrap(),
        call
    );

    // 4.4 ListReaders_Return: 4.4 prints "cReaders = 66" for what the structure calls cBytes; 66 is 33 characters.
    let mut msz = wide(READER);
    msz.extend([0; 4]);
    assert_eq!(msz.len(), 66);
    let mut body = words(&[0, 66, 0x2_0000, 66]);
    body.extend(&msz);
    let want = pickle(body);
    let ret = Return::List {
        code: ScardCode::S_SUCCESS,
        msz: Output::Data(msz.clone().into()),
    };
    assert_eq!(ret.encode().unwrap(), want);
    assert_eq!(
        Return::decode(ioctl::SCARD_IOCTL_LISTREADERSW, &want).unwrap(),
        ret
    );
    assert_eq!(
        decode_multistring(&msz, Charset::Unicode).unwrap(),
        vec![READER.to_owned()]
    );

    // 4.5 GetStatusChangeW_Call: an array of one ReaderStateW, whose string follows the array.
    let mut body = words(&[4, 0x2_0000, 0, 1, 0x2_0004]);
    body.extend(words(&[4]));
    body.extend(CTX);
    body.extend(words(&[1, 0x2_0008, 0, 0, 0]));
    body.extend(atr36(&[]));
    body.extend(wstring(READER));
    let want = pickle(body);
    let call = Call::GetStatusChange {
        charset: Charset::Unicode,
        context: ctx(),
        timeout: 0,
        readers: vec![ReaderStateCall {
            reader: READER.into(),
            current_state: reader_state::SCARD_STATE_UNAWARE,
            event_state: 0,
            atr: Bytes::default(),
        }],
    };
    assert_eq!(call.encode().unwrap(), want);
    assert_eq!(
        Call::decode(ioctl::SCARD_IOCTL_GETSTATUSCHANGEW, &want).unwrap(),
        call
    );

    // 4.6 GetStatusChange_Return.
    let event = reader_state::SCARD_STATE_CHANGED
        | reader_state::SCARD_STATE_PRESENT
        | reader_state::SCARD_STATE_INUSE;
    assert_eq!(event, 0x122);
    let mut body = words(&[0, 1, 0x2_0000, 1, 0, event, 9]);
    body.extend(atr36(&ATR));
    let want = pickle(body);
    let ret = Return::StatusChange {
        code: ScardCode::S_SUCCESS,
        readers: vec![ReaderStateReturn {
            current_state: 0,
            event_state: event,
            atr: ATR.as_slice().into(),
        }],
    };
    assert_eq!(ret.encode().unwrap(), want);
    assert_eq!(
        Return::decode(ioctl::SCARD_IOCTL_GETSTATUSCHANGEW, &want).unwrap(),
        ret
    );

    // 4.7 ConnectW_Call: szReader is the first field, so its string comes before the context's bytes.
    let mut body = words(&[0x2_0000, 4, 0x2_0004, value::SCARD_SHARE_SHARED, 3]);
    body.extend(wstring(READER));
    pad4(&mut body);
    body.extend(words(&[4]));
    body.extend(CTX);
    let want = pickle(body);
    let call = Call::Connect {
        charset: Charset::Unicode,
        context: ctx(),
        reader: READER.into(),
        share_mode: value::SCARD_SHARE_SHARED,
        preferred_protocols: value::SCARD_PROTOCOL_T0 | value::SCARD_PROTOCOL_T1,
    };
    assert_eq!(call.encode().unwrap(), want);
    assert_eq!(
        Call::decode(ioctl::SCARD_IOCTL_CONNECTW, &want).unwrap(),
        call
    );

    // 4.8 Connect_Return: the context's bytes, then the handle's.
    let mut body = words(&[0, 4, 0x2_0000, 4, 0x2_0004, value::SCARD_PROTOCOL_T0]);
    body.extend(words(&[4]));
    body.extend(CTX);
    body.extend(words(&[4]));
    body.extend(HND);
    let want = pickle(body);
    let ret = Return::Connect {
        code: ScardCode::S_SUCCESS,
        handle: hnd(),
        active_protocol: value::SCARD_PROTOCOL_T0,
    };
    assert_eq!(ret.encode().unwrap(), want);
    assert_eq!(
        Return::decode(ioctl::SCARD_IOCTL_CONNECTW, &want).unwrap(),
        ret
    );

    // 4.9 BeginTransaction_Call (HCardAndDisposition_Call with dwDisposition 0), 4.15 Disconnect with SCARD_RESET_CARD.
    for (io, disp, call) in [
        (
            ioctl::SCARD_IOCTL_BEGINTRANSACTION,
            0,
            Call::BeginTransaction {
                handle: hnd(),
                disposition: 0,
            },
        ),
        (
            ioctl::SCARD_IOCTL_DISCONNECT,
            value::SCARD_RESET_CARD,
            Call::Disconnect {
                handle: hnd(),
                disposition: value::SCARD_RESET_CARD,
            },
        ),
    ] {
        let mut body = words(&[4, 0x2_0000, 4, 0x2_0004, disp]);
        body.extend(words(&[4]));
        body.extend(CTX);
        body.extend(words(&[4]));
        body.extend(HND);
        let want = pickle(body);
        assert_eq!(call.encode().unwrap(), want);
        assert_eq!(Call::decode(io, &want).unwrap(), call);
    }

    // 4.11 StatusW_Call: cbAtrLen = 36 is unused and ignored; the encoder writes zero, a peer's 36 is accepted.
    let mut body = words(&[4, 0x2_0000, 4, 0x2_0004, 0, 0xFFFF_FFFF, 36]);
    body.extend(words(&[4]));
    body.extend(CTX);
    body.extend(words(&[4]));
    body.extend(HND);
    let from_peer = pickle(body);
    let call = Call::Status {
        charset: Charset::Unicode,
        handle: hnd(),
        reader_names_is_null: false,
        cch_reader_len: SCARD_AUTOALLOCATE,
    };
    assert_eq!(
        Call::decode(ioctl::SCARD_IOCTL_STATUSW, &from_peer).unwrap(),
        call
    );
    let ours = call.encode().unwrap();
    assert_eq!(ours.len(), from_peer.len());

    // 4.12 Status_Return: pbAtr is a 32-octet array in the fixed part, the multistring follows.
    let mut msz = wide(READER);
    msz.extend([0; 4]);
    let mut body = words(&[0, 66, 0x2_0000, value::SCARD_SPECIFICMODE, 1]);
    let mut atr32 = ATR.to_vec();
    atr32.resize(32, 0);
    body.extend(atr32);
    body.extend(words(&[9, 66]));
    body.extend(&msz);
    let want = pickle(body);
    let ret = Return::Status {
        code: ScardCode::S_SUCCESS,
        names: Output::Data(msz.into()),
        state: value::SCARD_SPECIFICMODE,
        protocol: value::SCARD_PROTOCOL_T0,
        atr: ATR.as_slice().into(),
    };
    assert_eq!(ret.encode().unwrap(), want);
    assert_eq!(
        Return::decode(ioctl::SCARD_IOCTL_STATUSW, &want).unwrap(),
        ret
    );

    // 4.10, 4.14, 4.16, 4.18: Long_Return with the return code alone.
    let want = pickle(words(&[0]));
    let ret = Return::Long {
        code: ScardCode::S_SUCCESS,
    };
    assert_eq!(ret.encode().unwrap(), want);
    assert_eq!(
        Return::decode(ioctl::SCARD_IOCTL_BEGINTRANSACTION, &want).unwrap(),
        ret
    );

    // 4.17 ReleaseContext_Call is a Context_Call.
    let mut body = words(&[4, 0x2_0000, 4]);
    body.extend(CTX);
    let want = pickle(body);
    let call = Call::ReleaseContext { context: ctx() };
    assert_eq!(call.encode().unwrap(), want);
    assert_eq!(
        Call::decode(ioctl::SCARD_IOCTL_RELEASECONTEXT, &want).unwrap(),
        call
    );
}

/// One sample of every call, in both character sets where the IOCTL has both.
fn samples() -> Vec<Call> {
    let mut v = vec![
        Call::EstablishContext { scope: 2 },
        Call::ReleaseContext { context: ctx() },
        Call::IsValidContext { context: ctx() },
        Call::Cancel { context: ctx() },
        Call::AccessStartedEvent,
        Call::Reconnect {
            handle: hnd(),
            share_mode: 2,
            preferred_protocols: 3,
            initialization: 1,
        },
        Call::Disconnect {
            handle: hnd(),
            disposition: 3,
        },
        Call::BeginTransaction {
            handle: hnd(),
            disposition: 0,
        },
        Call::EndTransaction {
            handle: hnd(),
            disposition: 0,
        },
        Call::State {
            handle: hnd(),
            atr_is_null: false,
            cb_atr_len: 36,
        },
        Call::Transmit {
            handle: hnd(),
            send_pci: IoRequest {
                protocol: 1,
                extra: vec![1, 2, 3].into(),
            },
            send: vec![0x00, 0xA4, 0x04, 0x00, 0x00].into(),
            recv_pci: Some(IoRequest {
                protocol: 2,
                extra: vec![9; 5].into(),
            }),
            recv_buffer_is_null: false,
            cb_recv_length: 258,
        },
        Call::Control {
            handle: hnd(),
            control_code: 0x0031_3520,
            input: vec![0xAA; 7].into(),
            out_buffer_is_null: false,
            cb_out_buffer_size: 64,
        },
        Call::GetAttrib {
            handle: hnd(),
            attr_id: 0x0009_0303,
            attr_is_null: false,
            cb_attr_len: SCARD_AUTOALLOCATE,
        },
        Call::SetAttrib {
            handle: hnd(),
            attr_id: 0x0009_0303,
            attr: vec![1, 2, 3, 4, 5].into(),
        },
        Call::GetTransmitCount { handle: hnd() },
        Call::GetReaderIcon {
            context: ctx(),
            reader: READER.into(),
        },
        Call::GetDeviceTypeId {
            context: ctx(),
            reader: READER.into(),
        },
    ];
    let rs = |name: &str| ReaderStateCall {
        reader: name.into(),
        current_state: 0x0001_0000 | reader_state::SCARD_STATE_PRESENT,
        event_state: 0,
        atr: ATR.as_slice().into(),
    };
    for cs in [Charset::Ascii, Charset::Unicode] {
        v.extend([
            Call::ListReaderGroups {
                charset: cs,
                context: ctx(),
                groups_is_null: false,
                cch_groups: 0,
            },
            Call::ListReaders {
                charset: cs,
                context: ctx(),
                groups: vec!["SCard$DefaultReaders".into(), "Other".into()],
                readers_is_null: true,
                cch_readers: 0,
            },
            Call::ContextAndString {
                op: StringOp::IntroduceReaderGroup,
                charset: cs,
                context: ctx(),
                sz: "grp".into(),
            },
            Call::ContextAndString {
                op: StringOp::ForgetReaderGroup,
                charset: cs,
                context: ctx(),
                sz: "grp".into(),
            },
            Call::ContextAndString {
                op: StringOp::ForgetReader,
                charset: cs,
                context: ctx(),
                sz: READER.into(),
            },
            Call::ContextAndTwoStrings {
                op: TwoStringOp::IntroduceReader,
                charset: cs,
                context: ctx(),
                sz1: READER.into(),
                sz2: "device".into(),
            },
            Call::ContextAndTwoStrings {
                op: TwoStringOp::AddReaderToGroup,
                charset: cs,
                context: ctx(),
                sz1: READER.into(),
                sz2: "grp".into(),
            },
            Call::ContextAndTwoStrings {
                op: TwoStringOp::RemoveReaderFromGroup,
                charset: cs,
                context: ctx(),
                sz1: READER.into(),
                sz2: "grp".into(),
            },
            Call::LocateCards {
                charset: cs,
                context: ctx(),
                cards: vec!["Card A".into(), "Card B".into()],
                readers: vec![rs("R0"), rs("R1")],
            },
            Call::LocateCardsByAtr {
                charset: cs,
                context: ctx(),
                atr_masks: vec![
                    AtrMask {
                        atr: ATR.as_slice().into(),
                        mask: vec![0xFF; 9].into(),
                    },
                    AtrMask {
                        atr: Bytes::default(),
                        mask: Bytes::default(),
                    },
                ],
                readers: vec![rs("R0")],
            },
            Call::GetStatusChange {
                charset: cs,
                context: ctx(),
                timeout: 0xFFFF_FFFF,
                readers: vec![rs("\\\\?PnP?\\Notification"), rs("R1")],
            },
            Call::Connect {
                charset: cs,
                context: ctx(),
                reader: READER.into(),
                share_mode: 1,
                preferred_protocols: 0x8000_0003,
            },
            Call::Status {
                charset: cs,
                handle: hnd(),
                reader_names_is_null: true,
                cch_reader_len: 0,
            },
            Call::ReadCache {
                charset: cs,
                lookup_name: "Cached_CardProperties".into(),
                context: ctx(),
                card_identifier: (0u8..16).collect::<Vec<_>>().into(),
                freshness_counter: 7,
                data_is_null: false,
                cb_data_len: SCARD_AUTOALLOCATE,
            },
            Call::WriteCache {
                charset: cs,
                lookup_name: "Cached_CardProperties".into(),
                context: ctx(),
                card_identifier: (0u8..16).collect::<Vec<_>>().into(),
                freshness_counter: 7,
                data: vec![5; 300].into(),
            },
        ]);
    }
    v
}

#[test]
fn every_ioctl_has_a_call_and_round_trips() {
    let all = samples();
    assert_eq!(all.len(), 47);
    assert_eq!(ioctl::ALL.len(), 47);
    let mut seen: Vec<u32> = all.iter().map(Call::ioctl).collect();
    seen.sort_unstable();
    seen.dedup();
    let mut want = ioctl::ALL.to_vec();
    want.sort_unstable();
    assert_eq!(seen, want);
    for c in &all {
        let bytes = c.encode().unwrap();
        if matches!(c, Call::AccessStartedEvent) {
            assert_eq!(bytes.len(), 4);
        } else {
            assert_eq!(bytes[..8], [1, 0x10, 8, 0, 0xCC, 0xCC, 0xCC, 0xCC]);
            assert_eq!(bytes.len() % 8, 0);
        }
        assert_eq!(&Call::decode(c.ioctl(), &bytes).unwrap(), c, "{c:?}");
    }
    // The function numbers 5 to 66 without 57 map to 0x00090000 + 4 * n (3.1.4's table).
    let derived: Vec<u32> = (5u32..=66)
        .filter(|n| *n != 57)
        .map(|n| 0x0009_0000 + 4 * n)
        .collect();
    assert_eq!(derived.len(), 61);
    for io in ioctl::ALL {
        assert!(derived.contains(io), "{io:#x}");
    }
    assert!(!ioctl::is_known(ioctl::SCARD_IOCTL_RELEASETARTEDEVENT));
    assert!(!ioctl::is_known(0));
}

/// One return of every shape, success and failure.
fn return_samples() -> Vec<(u32, Return)> {
    let ok = ScardCode::S_SUCCESS;
    let rr = |c, e| ReaderStateReturn {
        current_state: c,
        event_state: e,
        atr: ATR.as_slice().into(),
    };
    let mut v = vec![
        (ioctl::SCARD_IOCTL_RELEASECONTEXT, Return::Long { code: ok }),
        (
            ioctl::SCARD_IOCTL_ESTABLISHCONTEXT,
            Return::EstablishContext {
                code: ok,
                context: ctx(),
            },
        ),
        (
            ioctl::SCARD_IOCTL_LISTREADERSA,
            Return::List {
                code: ok,
                msz: Output::LengthOnly(66),
            },
        ),
        (
            ioctl::SCARD_IOCTL_LISTREADERGROUPSW,
            Return::List {
                code: ok,
                msz: Output::Data(vec![0; 4].into()),
            },
        ),
        (
            ioctl::SCARD_IOCTL_LOCATECARDSA,
            Return::StatusChange {
                code: ok,
                readers: vec![rr(1, 2), rr(3, 4)],
            },
        ),
        (
            ioctl::SCARD_IOCTL_GETSTATUSCHANGEW,
            Return::StatusChange {
                code: ok,
                readers: (0..11).map(|i| rr(i, i + 1)).collect(),
            },
        ),
        (
            ioctl::SCARD_IOCTL_CONNECTA,
            Return::Connect {
                code: ok,
                handle: hnd(),
                active_protocol: 2,
            },
        ),
        (
            ioctl::SCARD_IOCTL_RECONNECT,
            Return::Reconnect {
                code: ok,
                active_protocol: 1,
            },
        ),
        (
            ioctl::SCARD_IOCTL_STATE,
            Return::State {
                code: ok,
                state: 6,
                protocol: 1,
                atr: Output::Data(ATR.as_slice().into()),
            },
        ),
        (
            ioctl::SCARD_IOCTL_STATE,
            Return::State {
                code: ok,
                state: 6,
                protocol: 1,
                atr: Output::LengthOnly(9),
            },
        ),
        (
            ioctl::SCARD_IOCTL_STATUSA,
            Return::Status {
                code: ok,
                names: Output::Data(b"R0\0\0".as_slice().into()),
                state: 4,
                protocol: 2,
                atr: ATR.as_slice().into(),
            },
        ),
        (
            ioctl::SCARD_IOCTL_TRANSMIT,
            Return::Transmit {
                code: ok,
                recv_pci: Some(IoRequest {
                    protocol: 1,
                    extra: vec![4, 5].into(),
                }),
                recv: Output::Data(vec![0x90, 0x00].into()),
            },
        ),
        (
            ioctl::SCARD_IOCTL_TRANSMIT,
            Return::Transmit {
                code: ok,
                recv_pci: None,
                recv: Output::LengthOnly(2),
            },
        ),
        (
            ioctl::SCARD_IOCTL_CONTROL,
            Return::Control {
                code: ok,
                out: Output::Data(vec![1; 70].into()),
            },
        ),
        (
            ioctl::SCARD_IOCTL_GETATTRIB,
            Return::GetAttrib {
                code: ok,
                attr: Output::Data(b"Gemplus".as_slice().into()),
            },
        ),
        (
            ioctl::SCARD_IOCTL_READCACHEW,
            Return::ReadCache {
                code: ok,
                data: Output::Data(vec![3; 5].into()),
            },
        ),
        (
            ioctl::SCARD_IOCTL_GETTRANSMITCOUNT,
            Return::GetTransmitCount {
                code: ok,
                count: 12,
            },
        ),
        (
            ioctl::SCARD_IOCTL_GETREADERICON,
            Return::GetReaderIcon {
                code: ok,
                data: Output::Data(vec![0x42; 1000].into()),
            },
        ),
        (
            ioctl::SCARD_IOCTL_GETDEVICETYPEID,
            Return::GetDeviceTypeId {
                code: ok,
                device_id: 0x0003_0000,
            },
        ),
    ];
    // The failure form of every shape.
    for io in ioctl::ALL {
        v.push((*io, Return::failure(*io, ScardCode::E_NO_SERVICE)));
    }
    v
}

#[test]
fn returns_round_trip_and_failures_carry_nothing() {
    for (io, r) in return_samples() {
        let bytes = r.encode().unwrap();
        assert_eq!(bytes.len() % 8, 0, "{r:?}");
        assert_eq!(Return::decode(io, &bytes).unwrap(), r, "{io:#x} {r:?}");
    }
    // 2.2.3: with a non-zero ReturnCode every other field is zero, whatever the caller put in the structure.
    let dirty = Return::Connect {
        code: ScardCode::E_UNKNOWN_READER,
        handle: hnd(),
        active_protocol: 3,
    };
    let clean = Return::failure(ioctl::SCARD_IOCTL_CONNECTW, ScardCode::E_UNKNOWN_READER);
    assert_eq!(dirty.encode().unwrap(), clean.encode().unwrap());
    // A failure Connect_Return is the code and eight zero words' worth: context, handle, protocol.
    let want = pickle(words(&[0x8010_0009, 0, 0, 0, 0, 0]));
    assert_eq!(clean.encode().unwrap(), want);
    // Status_Return keeps its 32-octet array in the failure form.
    let st = Return::failure(ioctl::SCARD_IOCTL_STATUSA, ScardCode::E_NO_SMARTCARD)
        .encode()
        .unwrap();
    assert_eq!(st.len(), 16 + 56);
    // Ranges: 12 reader states, a 33 octet Status ATR and an over-long State ATR are refused when encoding.
    let too_many = Return::StatusChange {
        code: ScardCode::S_SUCCESS,
        readers: vec![ReaderStateReturn::default(); 12],
    };
    assert!(too_many.encode().is_err());
    let long_atr = Return::Status {
        code: ScardCode::S_SUCCESS,
        names: Output::LengthOnly(0),
        state: 0,
        protocol: 0,
        atr: vec![0; 33].into(),
    };
    assert!(long_atr.encode().is_err());
    let state = Return::State {
        code: ScardCode::S_SUCCESS,
        state: 0,
        protocol: 0,
        atr: Output::Data(vec![0; 37].into()),
    };
    assert!(state.encode().is_err());
}

#[test]
fn return_codes_match_spec_table() {
    // 2.2.8, typed again here from the specification's table.
    let table: &[(&str, u32)] = &[
        ("SCARD_S_SUCCESS", 0x0000_0000),
        ("SCARD_F_INTERNAL_ERROR", 0x8010_0001),
        ("SCARD_E_CANCELLED", 0x8010_0002),
        ("SCARD_E_INVALID_HANDLE", 0x8010_0003),
        ("SCARD_E_INVALID_PARAMETER", 0x8010_0004),
        ("SCARD_E_INVALID_TARGET", 0x8010_0005),
        ("SCARD_E_NO_MEMORY", 0x8010_0006),
        ("SCARD_F_WAITED_TOO_LONG", 0x8010_0007),
        ("SCARD_E_INSUFFICIENT_BUFFER", 0x8010_0008),
        ("SCARD_E_UNKNOWN_READER", 0x8010_0009),
        ("SCARD_E_TIMEOUT", 0x8010_000A),
        ("SCARD_E_SHARING_VIOLATION", 0x8010_000B),
        ("SCARD_E_NO_SMARTCARD", 0x8010_000C),
        ("SCARD_E_UNKNOWN_CARD", 0x8010_000D),
        ("SCARD_E_CANT_DISPOSE", 0x8010_000E),
        ("SCARD_E_PROTO_MISMATCH", 0x8010_000F),
        ("SCARD_E_NOT_READY", 0x8010_0010),
        ("SCARD_E_INVALID_VALUE", 0x8010_0011),
        ("SCARD_E_SYSTEM_CANCELLED", 0x8010_0012),
        ("SCARD_F_COMM_ERROR", 0x8010_0013),
        ("SCARD_F_UNKNOWN_ERROR", 0x8010_0014),
        ("SCARD_E_INVALID_ATR", 0x8010_0015),
        ("SCARD_E_NOT_TRANSACTED", 0x8010_0016),
        ("SCARD_E_READER_UNAVAILABLE", 0x8010_0017),
        ("SCARD_P_SHUTDOWN", 0x8010_0018),
        ("SCARD_E_PCI_TOO_SMALL", 0x8010_0019),
        ("SCARD_E_ICC_INSTALLATION", 0x8010_0020),
        ("SCARD_E_ICC_CREATEORDER", 0x8010_0021),
        ("SCARD_E_UNSUPPORTED_FEATURE", 0x8010_0022),
        ("SCARD_E_DIR_NOT_FOUND", 0x8010_0023),
        ("SCARD_E_FILE_NOT_FOUND", 0x8010_0024),
        ("SCARD_E_NO_DIR", 0x8010_0025),
        ("SCARD_E_READER_UNSUPPORTED", 0x8010_001A),
        ("SCARD_E_DUPLICATE_READER", 0x8010_001B),
        ("SCARD_E_CARD_UNSUPPORTED", 0x8010_001C),
        ("SCARD_E_NO_SERVICE", 0x8010_001D),
        ("SCARD_E_SERVICE_STOPPED", 0x8010_001E),
        ("SCARD_E_UNEXPECTED", 0x8010_001F),
        ("SCARD_E_NO_FILE", 0x8010_0026),
        ("SCARD_E_NO_ACCESS", 0x8010_0027),
        ("SCARD_E_WRITE_TOO_MANY", 0x8010_0028),
        ("SCARD_E_BAD_SEEK", 0x8010_0029),
        ("SCARD_E_INVALID_CHV", 0x8010_002A),
        ("SCARD_E_UNKNOWN_RES_MSG", 0x8010_002B),
        ("SCARD_E_NO_SUCH_CERTIFICATE", 0x8010_002C),
        ("SCARD_E_CERTIFICATE_UNAVAILABLE", 0x8010_002D),
        ("SCARD_E_NO_READERS_AVAILABLE", 0x8010_002E),
        ("SCARD_E_COMM_DATA_LOST", 0x8010_002F),
        ("SCARD_E_NO_KEY_CONTAINER", 0x8010_0030),
        ("SCARD_E_SERVER_TOO_BUSY", 0x8010_0031),
        ("SCARD_E_PIN_CACHE_EXPIRED", 0x8010_0032),
        ("SCARD_E_NO_PIN_CACHE", 0x8010_0033),
        ("SCARD_E_READ_ONLY_CARD", 0x8010_0034),
        ("SCARD_W_UNSUPPORTED_CARD", 0x8010_0065),
        ("SCARD_W_UNRESPONSIVE_CARD", 0x8010_0066),
        ("SCARD_W_UNPOWERED_CARD", 0x8010_0067),
        ("SCARD_W_RESET_CARD", 0x8010_0068),
        ("SCARD_W_REMOVED_CARD", 0x8010_0069),
        ("SCARD_W_SECURITY_VIOLATION", 0x8010_006A),
        ("SCARD_W_WRONG_CHV", 0x8010_006B),
        ("SCARD_W_CHV_BLOCKED", 0x8010_006C),
        ("SCARD_W_EOF", 0x8010_006D),
        ("SCARD_W_CANCELLED_BY_USER", 0x8010_006E),
        ("SCARD_W_CARD_NOT_AUTHENTICATED", 0x8010_006F),
        ("SCARD_W_CACHE_ITEM_NOT_FOUND", 0x8010_0070),
        ("SCARD_W_CACHE_ITEM_STALE", 0x8010_0071),
        ("SCARD_W_CACHE_ITEM_TOO_BIG", 0x8010_0072),
    ];
    assert_eq!(ScardCode::TABLE.len(), table.len());
    for (name, v) in table {
        assert_eq!(ScardCode(*v).name(), Some(*name), "{v:#x}");
        assert!(ScardCode::TABLE.contains(&ScardCode(*v)));
    }
    assert_eq!(ScardCode(0x8010_0099).name(), None);
    assert!(ScardCode::S_SUCCESS.is_success());
    assert!(!ScardCode::E_CANCELLED.is_success());
    // 2.2.4 to 2.2.7 values the typed calls name.
    assert_eq!(value::SCARD_SPECIFICMODE, 6);
    assert_eq!(value::SCARD_PROTOCOL_RAW, 0x0001_0000);
    assert_eq!(value::SCARD_PROTOCOL_DEFAULT, 0x8000_0000);
    assert_eq!(reader_state::SCARD_STATE_UNPOWERED, 0x0400);
    assert_eq!(reader_state::SCARD_STATE_ATRMATCH, 0x0040);
}

#[test]
fn multistrings_and_character_sets() {
    let items = vec!["Reader A".to_owned(), "Reader B".to_owned()];
    for cs in [Charset::Ascii, Charset::Unicode] {
        let enc = encode_multistring(&items, cs).unwrap();
        assert_eq!(enc.len(), (8 + 1 + 8 + 1 + 1) * cs.unit());
        assert_eq!(decode_multistring(&enc, cs).unwrap(), items);
        // The empty list is the terminator pair; the list ends at the first empty string.
        let empty = encode_multistring(&[], cs).unwrap();
        assert_eq!(empty, vec![0; 2 * cs.unit()]);
        assert_eq!(
            decode_multistring(&empty, cs).unwrap(),
            Vec::<String>::new()
        );
    }
    // A missing final terminator is tolerated; an odd wide length and an unpaired surrogate are not.
    assert_eq!(
        decode_multistring(b"abc\0def", Charset::Ascii).unwrap(),
        vec!["abc".to_owned(), "def".to_owned()]
    );
    assert!(decode_multistring(&[0x61, 0], Charset::Unicode).is_ok());
    assert!(decode_multistring(&[0x61, 0, 0], Charset::Unicode).is_err());
    assert!(decode_multistring(&[0x00, 0xD8, 0, 0, 0, 0], Charset::Unicode).is_err());
    // A string with a NUL, an empty string and an A string with a character above U+00FF cannot be encoded.
    assert!(encode_multistring(&["a\0b".to_owned()], Charset::Unicode).is_err());
    assert!(encode_multistring(&[String::new()], Charset::Unicode).is_err());
    assert!(encode_multistring(&["\u{263A}".to_owned()], Charset::Ascii).is_err());
    assert!(encode_multistring(&["\u{263A}".to_owned()], Charset::Unicode).is_ok());
    // Strings round-trip through a whole call, including a non-BMP character and an A octet above 0x7F.
    for (cs, name) in [
        (Charset::Unicode, "R\u{1F4B3} \u{e9}"),
        (Charset::Ascii, "R\u{e9}"),
    ] {
        let c = Call::ContextAndString {
            op: StringOp::ForgetReader,
            charset: cs,
            context: ctx(),
            sz: name.into(),
        };
        let b = c.encode().unwrap();
        assert_eq!(Call::decode(c.ioctl(), &b).unwrap(), c);
    }
}

// ---------------------------------------------------------------------------------------------
// The client.
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Mock {
    log: Vec<&'static str>,
    next_ctx: u8,
    readers: Vec<String>,
    atr: Vec<u8>,
    response: Vec<u8>,
    states: Vec<ReaderStateReturn>,
    release_fails: bool,
    defer: bool,
    cancel_fails: bool,
    told_pending: Vec<PendingToken>,
    told_abandoned: Vec<PendingToken>,
}

impl SmartCardBackend for Mock {
    fn establish_context(&mut self, _scope: u32) -> Result<ScardContext, ScardCode> {
        self.log.push("establish");
        self.next_ctx = self.next_ctx.wrapping_add(1);
        ScardContext::new(&[0, 0, 1, 0xCCu8.wrapping_add(self.next_ctx)])
            .map_err(|_| ScardCode::E_NO_MEMORY)
    }
    fn release_context(&mut self, _c: &ScardContext) -> Result<(), ScardCode> {
        self.log.push("release");
        if self.release_fails {
            Err(ScardCode::E_SERVICE_STOPPED)
        } else {
            Ok(())
        }
    }
    fn cancel(&mut self, _c: &ScardContext) -> Result<(), ScardCode> {
        self.log.push("cancel");
        if self.cancel_fails {
            Err(ScardCode::E_SERVICE_STOPPED)
        } else {
            Ok(())
        }
    }
    fn list_readers(
        &mut self,
        _c: &ScardContext,
        groups: &[String],
    ) -> Result<Vec<String>, ScardCode> {
        self.log.push("list_readers");
        assert!(groups.len() <= 2);
        Ok(self.readers.clone())
    }
    fn get_status_change(
        &mut self,
        _c: &ScardContext,
        _t: u32,
        readers: &[ReaderStateCall],
    ) -> Result<Vec<ReaderStateReturn>, ScardCode> {
        self.log.push("status_change");
        if self.states.is_empty() {
            return Ok(readers
                .iter()
                .map(|_| ReaderStateReturn::default())
                .collect());
        }
        Ok(self.states.clone())
    }
    fn connect(
        &mut self,
        c: &ScardContext,
        reader: &str,
        _share: u32,
        _protocols: u32,
    ) -> Result<(ScardHandle, u32), ScardCode> {
        self.log.push("connect");
        if reader != READER {
            return Err(ScardCode::E_UNKNOWN_READER);
        }
        Ok((
            ScardHandle::new(c.clone(), &HND).unwrap(),
            value::SCARD_PROTOCOL_T1,
        ))
    }
    fn reconnect(&mut self, _h: &ScardHandle, _s: u32, _p: u32, _i: u32) -> Result<u32, ScardCode> {
        self.log.push("reconnect");
        Ok(value::SCARD_PROTOCOL_T0)
    }
    fn disconnect(&mut self, _h: &ScardHandle, _d: u32) -> Result<(), ScardCode> {
        self.log.push("disconnect");
        Ok(())
    }
    fn begin_transaction(&mut self, _h: &ScardHandle) -> Result<(), ScardCode> {
        self.log.push("begin");
        Ok(())
    }
    fn get_status_change_deferred(
        &mut self,
        c: &ScardContext,
        t: u32,
        readers: &[ReaderStateCall],
    ) -> Blocking<Vec<ReaderStateReturn>> {
        self.log.push("status_change_deferred");
        if self.defer {
            Blocking::Pending
        } else {
            Blocking::Ready(self.get_status_change(c, t, readers))
        }
    }
    fn call_pending(&mut self, token: PendingToken) {
        self.told_pending.push(token);
    }
    fn call_abandoned(&mut self, token: PendingToken) {
        self.told_abandoned.push(token);
    }
    fn begin_transaction_deferred(&mut self, h: &ScardHandle) -> Blocking<()> {
        self.log.push("begin_deferred");
        if self.defer {
            Blocking::Pending
        } else {
            Blocking::Ready(self.begin_transaction(h))
        }
    }
    fn end_transaction(&mut self, _h: &ScardHandle, _d: u32) -> Result<(), ScardCode> {
        self.log.push("end");
        Ok(())
    }
    fn state(&mut self, _h: &ScardHandle) -> Result<CardState, ScardCode> {
        self.log.push("state");
        Ok(CardState {
            state: value::SCARD_SPECIFICMODE,
            protocol: value::SCARD_PROTOCOL_T1,
            atr: self.atr.clone().into(),
        })
    }
    fn status(&mut self, _h: &ScardHandle) -> Result<CardStatus, ScardCode> {
        self.log.push("status");
        Ok(CardStatus {
            reader_names: self.readers.clone(),
            state: value::SCARD_SPECIFICMODE,
            protocol: value::SCARD_PROTOCOL_T1,
            atr: self.atr.clone().into(),
        })
    }
    fn transmit(
        &mut self,
        _h: &ScardHandle,
        _pci: &IoRequest,
        send: &[u8],
        recv_pci: Option<&IoRequest>,
    ) -> Result<TransmitResponse, ScardCode> {
        self.log.push("transmit");
        assert_ne!(send.len(), 0);
        Ok(TransmitResponse {
            recv_pci: recv_pci.cloned(),
            data: self.response.clone().into(),
        })
    }
    fn control(&mut self, _h: &ScardHandle, code: u32, input: &[u8]) -> Result<Vec<u8>, ScardCode> {
        self.log.push("control");
        let mut v = code.to_le_bytes().to_vec();
        v.extend_from_slice(input);
        Ok(v)
    }
    fn get_attrib(&mut self, _h: &ScardHandle, _id: u32) -> Result<Vec<u8>, ScardCode> {
        self.log.push("get_attrib");
        Ok(b"Gemplus".to_vec())
    }
}

fn run(c: &mut ScardClient<Mock>, call: &Call) -> Return {
    let (st, out) = c
        .handle_device_control(call.ioctl(), &call.encode().unwrap())
        .unwrap();
    assert_eq!(st, NtStatus::SUCCESS);
    Return::decode(call.ioctl(), &out).unwrap()
}

fn mock() -> ScardClient<Mock> {
    ScardClient::new(Mock {
        readers: vec![READER.to_owned()],
        atr: ATR.to_vec(),
        response: vec![0x6F, 0x00],
        ..Mock::default()
    })
}

fn establish(c: &mut ScardClient<Mock>) -> ScardContext {
    match run(c, &Call::EstablishContext { scope: 2 }) {
        Return::EstablishContext { code, context } => {
            assert!(code.is_success());
            context
        }
        other => panic!("{other:?}"),
    }
}

/// Captured from Windows Server 2025 (`docs/notes/live-devices.md`): `SCardListReaders` with a NULL buffer arrives as
/// `fmszReadersIsNULL` 1 and `cchReaders` 0, and a reply with a NULL `msz` (the length only, as 2.2.2.4 reads) was refused
/// with RPC_X_NULL_REF_POINTER; the whole multistring was taken.
#[test]
fn a_list_call_with_the_null_flag_is_answered_with_the_data() {
    let mut c = mock();
    let context = establish(&mut c);
    for (is_null, cch) in [(true, 0), (true, 5), (true, SCARD_AUTOALLOCATE)] {
        let call = Call::ListReaders {
            charset: Charset::Unicode,
            context: context.clone(),
            groups: Vec::new(),
            readers_is_null: is_null,
            cch_readers: cch,
        };
        let Return::List { code, msz } = run(&mut c, &call) else {
            panic!()
        };
        assert!(code.is_success());
        assert!(matches!(msz, Output::Data(d) if d.len() == 66));
    }
}

#[test]
fn client_dispatches_to_the_backend() {
    let mut c = mock();
    let context = establish(&mut c);
    assert_eq!(context.as_bytes(), [0, 0, 1, 0xCD]);
    assert_eq!(c.contexts(), std::slice::from_ref(&context));

    // ListReaders (W) with the buffer rules of 2.2.2.4: 66 octets are 33 characters.
    let list = |is_null, cch| Call::ListReaders {
        charset: Charset::Unicode,
        context: context.clone(),
        groups: vec!["SCard$DefaultReaders".into()],
        readers_is_null: is_null,
        cch_readers: cch,
    };
    let data = |r: Return| match r {
        Return::List { code, msz } => (code, msz),
        other => panic!("{other:?}"),
    };
    let (code, msz) = data(run(&mut c, &list(false, SCARD_AUTOALLOCATE)));
    assert!(code.is_success());
    let Output::Data(d) = msz else { panic!() };
    assert_eq!(d.len(), 66);
    assert_eq!(
        decode_multistring(d.as_slice(), Charset::Unicode).unwrap(),
        vec![READER.to_owned()]
    );
    // `fmszReadersIsNULL` set: 2.2.2.4 says the length only, but a Windows Server 2025 answered that with
    // RPC_X_NULL_REF_POINTER (0x6F7) and took the data (captured from Windows Server 2025,
    // docs/notes/live-devices.md): the data is returned and `cchReaders` is ignored.
    for cch in [0, 5] {
        let (_, msz) = data(run(&mut c, &list(true, cch)));
        assert!(matches!(&msz, Output::Data(d) if d.len() == 66), "{msz:?}");
    }
    assert_eq!(data(run(&mut c, &list(false, 0))).1, Output::LengthOnly(66));
    assert!(matches!(
        data(run(&mut c, &list(false, 33))).1,
        Output::Data(_)
    ));
    let (code, msz) = data(run(&mut c, &list(false, 32)));
    assert_eq!(code, ScardCode::E_INSUFFICIENT_BUFFER);
    assert_eq!(msz, Output::LengthOnly(0));
    // The A form counts characters, which are octets.
    let a = Call::ListReaders {
        charset: Charset::Ascii,
        context: context.clone(),
        groups: Vec::new(),
        readers_is_null: false,
        cch_readers: 33,
    };
    let (code, msz) = data(run(&mut c, &a));
    assert!(code.is_success());
    assert_eq!(msz.len(), 33);

    // GetStatusChange: one state per reader.
    let rs = ReaderStateCall {
        reader: READER.into(),
        current_state: 0,
        event_state: 0,
        atr: Bytes::default(),
    };
    c.backend_mut().states = vec![ReaderStateReturn {
        current_state: 0,
        event_state: 0x122,
        atr: ATR.as_slice().into(),
    }];
    let r = run(
        &mut c,
        &Call::GetStatusChange {
            charset: Charset::Unicode,
            context: context.clone(),
            timeout: 0,
            readers: vec![rs.clone()],
        },
    );
    assert!(matches!(&r, Return::StatusChange { readers, .. } if readers[0].event_state == 0x122));

    // Connect, an unknown reader, transactions, state and status.
    let Return::Connect {
        code,
        handle,
        active_protocol,
    } = run(
        &mut c,
        &Call::Connect {
            charset: Charset::Unicode,
            context: context.clone(),
            reader: READER.into(),
            share_mode: 2,
            preferred_protocols: 3,
        },
    )
    else {
        panic!()
    };
    assert!(code.is_success());
    assert_eq!(active_protocol, value::SCARD_PROTOCOL_T1);
    assert_eq!(handle, hnd());
    let r = run(
        &mut c,
        &Call::Connect {
            charset: Charset::Ascii,
            context: context.clone(),
            reader: "nope".into(),
            share_mode: 2,
            preferred_protocols: 3,
        },
    );
    assert_eq!(
        r,
        Return::failure(ioctl::SCARD_IOCTL_CONNECTA, ScardCode::E_UNKNOWN_READER)
    );
    for call in [
        Call::BeginTransaction {
            handle: handle.clone(),
            disposition: 0,
        },
        Call::EndTransaction {
            handle: handle.clone(),
            disposition: 0,
        },
        Call::Disconnect {
            handle: handle.clone(),
            disposition: 0,
        },
        Call::Cancel {
            context: context.clone(),
        },
        Call::AccessStartedEvent,
    ] {
        assert_eq!(
            run(&mut c, &call),
            Return::Long {
                code: ScardCode::S_SUCCESS
            }
        );
    }
    let r = run(
        &mut c,
        &Call::State {
            handle: handle.clone(),
            atr_is_null: false,
            cb_atr_len: 36,
        },
    );
    assert_eq!(
        r,
        Return::State {
            code: ScardCode::S_SUCCESS,
            state: 6,
            protocol: 2,
            atr: Output::Data(ATR.as_slice().into())
        }
    );
    // State: length only, a zero buffer, SCARD_AUTOALLOCATE and a buffer that is too small.
    let st = |is_null, cb| Call::State {
        handle: handle.clone(),
        atr_is_null: is_null,
        cb_atr_len: cb,
    };
    let atr_of = |r: Return| match r {
        Return::State { code, atr, .. } => (code, atr),
        other => panic!("{other:?}"),
    };
    assert_eq!(atr_of(run(&mut c, &st(true, 36))).1, Output::LengthOnly(9));
    assert_eq!(atr_of(run(&mut c, &st(false, 0))).1, Output::LengthOnly(9));
    assert!(matches!(
        atr_of(run(&mut c, &st(false, SCARD_AUTOALLOCATE))).1,
        Output::Data(_)
    ));
    assert_eq!(
        atr_of(run(&mut c, &st(false, 8))).0,
        ScardCode::E_INSUFFICIENT_BUFFER
    );
    let r = run(
        &mut c,
        &Call::Status {
            charset: Charset::Unicode,
            handle: handle.clone(),
            reader_names_is_null: false,
            cch_reader_len: SCARD_AUTOALLOCATE,
        },
    );
    let Return::Status {
        names, atr, state, ..
    } = r
    else {
        panic!()
    };
    assert_eq!(names.len(), 66);
    assert_eq!(atr.as_slice(), ATR);
    assert_eq!(state, 6);

    // Transmit, Control and GetAttrib, with the pioRecvPci passed back only when asked for.
    let tx = |pci: Option<IoRequest>, cb| Call::Transmit {
        handle: handle.clone(),
        send_pci: IoRequest {
            protocol: 2,
            extra: Bytes::default(),
        },
        send: vec![0x00, 0xA4, 0x04, 0x00].into(),
        recv_pci: pci,
        recv_buffer_is_null: false,
        cb_recv_length: cb,
    };
    let pci = IoRequest {
        protocol: 2,
        extra: vec![1].into(),
    };
    assert_eq!(
        run(&mut c, &tx(Some(pci.clone()), 258)),
        Return::Transmit {
            code: ScardCode::S_SUCCESS,
            recv_pci: Some(pci),
            recv: Output::Data(vec![0x6F, 0x00].into())
        }
    );
    assert_eq!(
        run(&mut c, &tx(None, 1)),
        Return::failure(
            ioctl::SCARD_IOCTL_TRANSMIT,
            ScardCode::E_INSUFFICIENT_BUFFER
        )
    );
    let r = run(
        &mut c,
        &Call::Control {
            handle: handle.clone(),
            control_code: 7,
            input: vec![9, 9].into(),
            out_buffer_is_null: false,
            cb_out_buffer_size: 100,
        },
    );
    assert_eq!(
        r,
        Return::Control {
            code: ScardCode::S_SUCCESS,
            out: Output::Data(vec![7, 0, 0, 0, 9, 9].into())
        }
    );
    let ga = |is_null, cb| Call::GetAttrib {
        handle: handle.clone(),
        attr_id: 1,
        attr_is_null: is_null,
        cb_attr_len: cb,
    };
    assert!(matches!(
        run(&mut c, &ga(false, SCARD_AUTOALLOCATE)),
        Return::GetAttrib {
            attr: Output::Data(_),
            ..
        }
    ));
    assert!(matches!(
        run(&mut c, &ga(false, 0)),
        Return::GetAttrib {
            attr: Output::LengthOnly(7),
            ..
        }
    ));
    assert_eq!(
        run(&mut c, &ga(false, 3)),
        Return::failure(
            ioctl::SCARD_IOCTL_GETATTRIB,
            ScardCode::E_INSUFFICIENT_BUFFER
        )
    );

    // Calls the backend leaves at their defaults answer SCARD_E_UNSUPPORTED_FEATURE.
    assert_eq!(
        run(
            &mut c,
            &Call::GetTransmitCount {
                handle: handle.clone()
            }
        ),
        Return::failure(
            ioctl::SCARD_IOCTL_GETTRANSMITCOUNT,
            ScardCode::E_UNSUPPORTED_FEATURE
        )
    );
    assert_eq!(
        run(
            &mut c,
            &Call::ContextAndString {
                op: StringOp::ForgetReader,
                charset: Charset::Unicode,
                context: context.clone(),
                sz: "x".into()
            }
        ),
        Return::Long {
            code: ScardCode::E_UNSUPPORTED_FEATURE
        }
    );

    // ReleaseContext removes the context; a second release and later calls on it are SCARD_E_INVALID_HANDLE.
    let release = Call::ReleaseContext {
        context: context.clone(),
    };
    assert_eq!(
        run(&mut c, &release),
        Return::Long {
            code: ScardCode::S_SUCCESS
        }
    );
    assert_eq!(c.contexts().len(), 0);
    assert_eq!(
        run(&mut c, &release),
        Return::Long {
            code: ScardCode::E_INVALID_HANDLE
        }
    );
}

#[test]
fn client_checks_contexts_and_bounds() {
    let mut c = ScardClient::with_policy(
        Mock::default(),
        Policy {
            max_contexts: 2,
            max_input: 4096,
        },
    );
    let a = establish(&mut c);
    let b = establish(&mut c);
    assert_ne!(a, b);
    // The third context is refused without reaching the backend.
    let before = c.backend().log.len();
    let r = run(&mut c, &Call::EstablishContext { scope: 0 });
    assert_eq!(
        r,
        Return::failure(ioctl::SCARD_IOCTL_ESTABLISHCONTEXT, ScardCode::E_NO_MEMORY)
    );
    assert_eq!(c.backend().log.len(), before);
    assert_eq!(c.contexts().len(), 2);

    // A context the client did not establish never reaches the backend.
    let stranger = ScardContext::new(&[9, 9]).unwrap();
    let before = c.backend().log.len();
    for call in [
        Call::IsValidContext {
            context: stranger.clone(),
        },
        Call::Cancel {
            context: stranger.clone(),
        },
        Call::ReleaseContext {
            context: stranger.clone(),
        },
    ] {
        assert_eq!(
            run(&mut c, &call),
            Return::Long {
                code: ScardCode::E_INVALID_HANDLE
            }
        );
    }
    let r = run(
        &mut c,
        &Call::Transmit {
            handle: ScardHandle::new(stranger.clone(), &[1]).unwrap(),
            send_pci: IoRequest::default(),
            send: vec![1].into(),
            recv_pci: None,
            recv_buffer_is_null: false,
            cb_recv_length: 10,
        },
    );
    assert_eq!(r.code(), ScardCode::E_INVALID_HANDLE);
    assert_eq!(c.backend().log.len(), before);
    assert_eq!(
        run(&mut c, &Call::IsValidContext { context: a.clone() }),
        Return::Long {
            code: ScardCode::S_SUCCESS
        }
    );

    // A release the backend refuses keeps the context in the list; release_all empties it either way.
    c.backend_mut().release_fails = true;
    assert_eq!(
        run(&mut c, &Call::ReleaseContext { context: a.clone() }),
        Return::Long {
            code: ScardCode::E_SERVICE_STOPPED
        }
    );
    assert_eq!(c.contexts().len(), 2);
    c.release_all();
    assert_eq!(c.contexts().len(), 0);

    // An unknown IOCTL is dropped without a reply (3.1.4), an undecodable input is an NTSTATUS with no data, an input over
    // the policy is STATUS_NO_MEMORY.
    for io in [
        ioctl::SCARD_IOCTL_RELEASETARTEDEVENT,
        0,
        0x0009_0010,
        0x0009_010C,
        0xFFFF_FFFF,
    ] {
        assert!(matches!(
            c.handle_device_control(io, &pickle(words(&[0]))),
            Err(Error::Unsupported(_))
        ));
    }
    assert_eq!(
        c.handle_device_control(ioctl::SCARD_IOCTL_ESTABLISHCONTEXT, &[1, 2, 3])
            .unwrap(),
        (NtStatus::UNSUCCESSFUL, Vec::new())
    );
    assert_eq!(
        c.handle_device_control(ioctl::SCARD_IOCTL_ESTABLISHCONTEXT, &vec![0; 5000])
            .unwrap(),
        (NtStatus(0xC000_0017), Vec::new())
    );
    // Any four octets are an AccessStartedEvent call (2.2.2.30).
    let (st, out) = c
        .handle_device_control(
            ioctl::SCARD_IOCTL_ACCESSSTARTEDEVENT,
            &[0xDE, 0xAD, 0xBE, 0xEF],
        )
        .unwrap();
    assert_eq!(st, NtStatus::SUCCESS);
    assert_eq!(
        Return::decode(ioctl::SCARD_IOCTL_ACCESSSTARTEDEVENT, &out).unwrap(),
        Return::Long {
            code: ScardCode::S_SUCCESS
        }
    );
}

#[test]
fn backend_contract_violations_are_the_clients_own_failure() {
    let mut c = mock();
    let context = establish(&mut c);
    // One state asked for, two answered.
    c.backend_mut().states = vec![ReaderStateReturn::default(); 2];
    let r = run(
        &mut c,
        &Call::GetStatusChange {
            charset: Charset::Unicode,
            context: context.clone(),
            timeout: 0,
            readers: vec![ReaderStateCall {
                reader: "r".into(),
                current_state: 0,
                event_state: 0,
                atr: Bytes::default(),
            }],
        },
    );
    assert_eq!(r.code(), ScardCode::F_INTERNAL_ERROR);
    // An ATR over 36 octets, a multistring over 65536 octets and a reader name with a NUL.
    c.backend_mut().atr = vec![1; 37];
    let h = hnd();
    let r = run(
        &mut c,
        &Call::State {
            handle: h,
            atr_is_null: false,
            cb_atr_len: SCARD_AUTOALLOCATE,
        },
    );
    assert_eq!(r.code(), ScardCode::F_INTERNAL_ERROR);
    c.backend_mut().readers = (0..5000).map(|i| format!("reader number {i:06}")).collect();
    let list = Call::ListReaders {
        charset: Charset::Unicode,
        context: context.clone(),
        groups: Vec::new(),
        readers_is_null: false,
        cch_readers: SCARD_AUTOALLOCATE,
    };
    assert_eq!(run(&mut c, &list).code(), ScardCode::F_INTERNAL_ERROR);
    c.backend_mut().readers = vec!["a\0b".to_owned()];
    assert_eq!(run(&mut c, &list).code(), ScardCode::F_INTERNAL_ERROR);
}

#[test]
fn hostile_input_is_an_error_not_a_panic() {
    // Ranges of the IDL.
    let io = ioctl::SCARD_IOCTL_RELEASECONTEXT;
    let mut body = words(&[17, 0x2_0000, 17]);
    body.extend([0u8; 17]);
    assert!(matches!(
        Call::decode(io, &pickle(body)),
        Err(Error::Invalid(_))
    ));
    // A maximum count that differs from cbContext.
    let mut body = words(&[4, 0x2_0000, 5]);
    body.extend([0u8; 8]);
    assert!(matches!(
        Call::decode(io, &pickle(body)),
        Err(Error::Invalid(_))
    ));
    // A NULL pointer with a non-zero count (MS-RPCE 3.1.1.5.3.3.1.2).
    assert!(matches!(
        Call::decode(io, &pickle(words(&[4, 0]))),
        Err(Error::Invalid(_))
    ));
    // Eleven reader states are the most GetStatusChange takes; LocateCards takes ten.
    let one = |n: u32| {
        let mut body = words(&[4, 0x2_0000, 0, n, 0x2_0004, 4]);
        body.extend(CTX);
        pickle(body)
    };
    assert_eq!(
        Call::decode(ioctl::SCARD_IOCTL_GETSTATUSCHANGEW, &one(12)),
        Err(Error::Invalid("count outside its range"))
    );
    // A claimed 11 states with no data behind them is an error, and nothing large is allocated first.
    assert!(Call::decode(ioctl::SCARD_IOCTL_GETSTATUSCHANGEW, &one(11)).is_err());
    // A multistring count of 65536 with nothing behind it.
    let mut body = words(&[4, 0x2_0000, 65536, 0x2_0004, 0, 0, 4]);
    body.extend(CTX);
    body.extend(words(&[65536]));
    assert_eq!(
        Call::decode(ioctl::SCARD_IOCTL_LISTREADERSW, &pickle(body)),
        Err(Error::Truncated)
    );
    // A count over its range.
    let body = words(&[4, 0x2_0000, 65537, 0x2_0004, 0, 0]);
    assert!(Call::decode(ioctl::SCARD_IOCTL_LISTREADERSW, &pickle(body)).is_err());
    // A string whose offset is not zero, whose actual count exceeds its maximum, or that is 5000 characters long.
    for counts in [[4u32, 1, 4], [4, 0, 5], [5000, 0, 5000]] {
        let mut body = words(&[4, 0x2_0000, 0x2_0004]);
        body.extend(words(&[4]));
        body.extend(CTX);
        body.extend(words(&counts));
        body.extend(vec![0x41u8; 20000]);
        assert!(matches!(
            Call::decode(ioctl::SCARD_IOCTL_FORGETREADERA, &pickle(body)),
            Err(Error::Invalid(_))
        ));
    }
    // A NULL string pointer and a NULL card identifier.
    let mut body = words(&[4, 0x2_0000, 0]);
    body.extend(words(&[4]));
    body.extend(CTX);
    assert!(Call::decode(ioctl::SCARD_IOCTL_FORGETREADERW, &pickle(body)).is_err());
    // Return structures are checked the same way.
    assert!(
        Return::decode(
            ioctl::SCARD_IOCTL_LISTREADERSW,
            &pickle(words(&[0, 70000, 0]))
        )
        .is_err()
    );
    assert!(Return::decode(ioctl::SCARD_IOCTL_STATE, &pickle(words(&[0, 0, 0, 37, 0]))).is_err());
    assert!(Return::decode(ioctl::SCARD_IOCTL_RELEASETARTEDEVENT, &pickle(words(&[0]))).is_err());
    assert_eq!(
        Return::decode(ioctl::SCARD_IOCTL_CONNECTA, &pickle(words(&[0, 4]))),
        Err(Error::Truncated)
    );
}

#[test]
fn hostile_input_never_panics() {
    // Every prefix of every sample, every byte replaced by 0x00, 0xFF and 0x7F, and every aligned word replaced by a
    // huge count, through the decoders and through the client.
    let mut c = mock();
    let _ = establish(&mut c);
    let mut seeds: Vec<(u32, Vec<u8>)> = samples()
        .iter()
        .map(|s| (s.ioctl(), s.encode().unwrap()))
        .collect();
    seeds.extend(
        return_samples()
            .into_iter()
            .map(|(io, r)| (io, r.encode().unwrap())),
    );
    let mut runs = 0usize;
    for (io, bytes) in &seeds {
        let mut cases: Vec<Vec<u8>> = (0..bytes.len()).map(|n| bytes[..n].to_vec()).collect();
        for i in 0..bytes.len() {
            for fill in [0x00u8, 0xFF, 0x7F] {
                let mut m = bytes.clone();
                m[i] = fill;
                cases.push(m);
            }
        }
        for i in (16..bytes.len().saturating_sub(3)).step_by(4) {
            let mut m = bytes.clone();
            m[i..i + 4].copy_from_slice(&0x7FFF_FFF0u32.to_le_bytes());
            cases.push(m);
        }
        for m in cases {
            let _ = Call::decode(*io, &m);
            let _ = Return::decode(*io, &m);
            let _ = c.handle_device_control(*io, &m);
            runs += 1;
        }
    }
    assert!(runs > 10_000);
}

#[test]
fn debug_output_redacts_card_data() {
    let secret = [0xDEu8, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE];
    let mut texts = vec![
        format!(
            "{:?}",
            Call::Transmit {
                handle: hnd(),
                send_pci: IoRequest {
                    protocol: 1,
                    extra: secret.as_slice().into()
                },
                send: secret.as_slice().into(),
                recv_pci: None,
                recv_buffer_is_null: false,
                cb_recv_length: 10,
            }
        ),
        format!(
            "{:?}",
            Call::WriteCache {
                charset: Charset::Unicode,
                lookup_name: "n".into(),
                context: ctx(),
                card_identifier: secret.as_slice().into(),
                freshness_counter: 0,
                data: secret.as_slice().into(),
            }
        ),
        format!(
            "{:?}",
            Return::Transmit {
                code: ScardCode::S_SUCCESS,
                recv_pci: None,
                recv: Output::Data(secret.as_slice().into())
            }
        ),
        format!(
            "{:?}",
            Return::Status {
                code: ScardCode::S_SUCCESS,
                names: Output::LengthOnly(0),
                state: 0,
                protocol: 0,
                atr: secret.as_slice().into()
            }
        ),
        format!(
            "{:?}",
            ReaderStateCall {
                reader: "r".into(),
                current_state: 0,
                event_state: 0,
                atr: secret.as_slice().into()
            }
        ),
        format!("{:?}", Bytes::from(secret.as_slice())),
        format!("{:?}", ScardHandle::new(ctx(), &secret).unwrap()),
        format!(
            "{:?}",
            TransmitResponse {
                recv_pci: None,
                data: secret.as_slice().into()
            }
        ),
    ];
    texts.push(format!("{:?}", mock()));
    for t in &texts {
        for needle in [
            "222", "173", "190", "239", "202", "254", "DE", "AD", "BE", "EF", "CA", "FE",
        ] {
            assert!(!t.contains(needle), "{needle} in {t}");
        }
    }
    assert!(texts[5].contains("6 octets"));
}

// ---------------------------------------------------------------------------------------------
// Open rows.
// ---------------------------------------------------------------------------------------------

/// One deferred device control: the call is encoded and handed to the client.
fn deferred(c: &mut ScardClient<Mock>, call: &Call) -> rdpkit::scard::ControlResult {
    c.handle_device_control_deferred(call.ioctl(), &call.encode().unwrap())
        .unwrap()
}

fn pending_token(r: &rdpkit::scard::ControlResult) -> PendingToken {
    match &r.outcome {
        ControlOutcome::Pending(t) => *t,
        other @ ControlOutcome::Done { .. } => panic!("not pending: {other:?}"),
    }
}

fn status_change_call(context: &ScardContext) -> Call {
    Call::GetStatusChange {
        charset: Charset::Unicode,
        context: context.clone(),
        timeout: 0xFFFF_FFFF,
        readers: vec![ReaderStateCall {
            reader: READER.into(),
            current_state: 0,
            event_state: 0,
            atr: Bytes::default(),
        }],
    }
}

fn status_return(n: usize) -> Return {
    Return::StatusChange {
        code: ScardCode::S_SUCCESS,
        readers: (0..n)
            .map(|_| ReaderStateReturn {
                current_state: reader_state::SCARD_STATE_UNAWARE,
                event_state: reader_state::SCARD_STATE_CHANGED | reader_state::SCARD_STATE_PRESENT,
                atr: ATR.to_vec().into(),
            })
            .collect(),
    }
}

#[test]
fn blocking_calls_complete_asynchronously() {
    let mut c = mock();
    c.backend_mut().defer = true;
    let context = establish(&mut c);
    let handle = ScardHandle::new(context.clone(), &HND).unwrap();
    let gsc = status_change_call(&context);
    let gsc_io = gsc.ioctl();
    let begin = Call::BeginTransaction {
        handle: handle.clone(),
        disposition: 0,
    };
    let ok = Return::Long {
        code: ScardCode::S_SUCCESS,
    };

    // The synchronous path never asks the backend to defer: it answers from `get_status_change`.
    let r = run(&mut c, &gsc);
    assert!(matches!(r, Return::StatusChange { .. }));
    assert!(!c.backend().log.contains(&"status_change_deferred"));
    assert_eq!(c.pending_calls(), 0);

    // GetStatusChange with an infinite timeout and BeginTransaction stay pending: no answer yet.
    let r1 = deferred(&mut c, &gsc);
    let t1 = pending_token(&r1);
    assert!(r1.cancelled.is_empty());
    let r2 = deferred(&mut c, &begin);
    let t2 = pending_token(&r2);
    assert_ne!(t1, t2);
    assert_eq!(c.pending_calls(), 2);
    assert!(
        c.backend()
            .log
            .ends_with(&["status_change_deferred", "begin_deferred"])
    );

    // The caller finishes the status change: the output decodes as GetStatusChange_Return and the call is gone.
    let out = c.complete(t1, status_return(1)).unwrap();
    assert_eq!(Return::decode(gsc_io, &out).unwrap(), status_return(1));
    assert_eq!(c.pending_calls(), 1);
    assert!(c.complete(t1, status_return(1)).is_err(), "finished once");
    // A structure of another call is refused and the call stays pending.
    assert!(c.complete(t2, status_return(1)).is_err());
    assert_eq!(c.pending_calls(), 1);
    let out = c.complete(t2, ok.clone()).unwrap();
    assert_eq!(Return::decode(begin.ioctl(), &out).unwrap(), ok);
    // A timeout is the caller's to report.
    let t3 = pending_token(&deferred(&mut c, &gsc));
    let out = c
        .complete(t3, Return::failure(gsc_io, ScardCode::E_TIMEOUT))
        .unwrap();
    assert_eq!(
        Return::decode(gsc_io, &out).unwrap(),
        Return::failure(gsc_io, ScardCode::E_TIMEOUT)
    );
    // A status change that answers another number of readers is the client's own failure.
    let t4 = pending_token(&deferred(&mut c, &gsc));
    let out = c.complete(t4, status_return(2)).unwrap();
    assert_eq!(
        Return::decode(gsc_io, &out).unwrap().code(),
        ScardCode::F_INTERNAL_ERROR
    );
    assert_eq!(c.pending_calls(), 0);

    // Cancel on the context ends every call pending on it with SCARD_E_CANCELLED and succeeds itself.
    let other = establish(&mut c);
    let other_gsc = status_change_call(&other);
    let keep = pending_token(&deferred(&mut c, &other_gsc));
    let a = pending_token(&deferred(&mut c, &gsc));
    let b = pending_token(&deferred(&mut c, &begin));
    let cancel = Call::Cancel {
        context: context.clone(),
    };
    let r = deferred(&mut c, &cancel);
    let ControlOutcome::Done { status, out } = &r.outcome else {
        panic!("{r:?}")
    };
    assert_eq!(*status, NtStatus::SUCCESS);
    assert_eq!(Return::decode(cancel.ioctl(), out).unwrap(), ok);
    let ended: Vec<PendingToken> = r.cancelled.iter().map(|x| x.token).collect();
    assert_eq!(
        ended,
        [a, b],
        "only the calls of that context, oldest first"
    );
    assert_eq!(
        Return::decode(gsc_io, &r.cancelled[0].out).unwrap(),
        Return::failure(gsc_io, ScardCode::E_CANCELLED)
    );
    assert_eq!(
        Return::decode(begin.ioctl(), &r.cancelled[1].out).unwrap(),
        Return::failure(begin.ioctl(), ScardCode::E_CANCELLED)
    );
    assert_eq!(c.backend().log.last(), Some(&"cancel"));
    assert_eq!(
        c.pending_calls(),
        1,
        "the other context's call is untouched"
    );
    assert!(
        c.complete(a, status_return(1)).is_err(),
        "a cancelled call cannot be finished"
    );
    assert!(c.complete(keep, status_return(1)).is_ok());

    // A Cancel the backend fails leaves the calls pending.
    let t = pending_token(&deferred(&mut c, &gsc));
    c.backend_mut().cancel_fails = true;
    let r = deferred(&mut c, &cancel);
    assert!(r.cancelled.is_empty());
    assert_eq!(c.pending_calls(), 1);
    c.backend_mut().cancel_fails = false;

    // Releasing a context ends its pending calls too.
    let release = Call::ReleaseContext {
        context: context.clone(),
    };
    let r = deferred(&mut c, &release);
    assert_eq!(r.cancelled.len(), 1);
    assert_eq!(r.cancelled[0].token, t);
    assert_eq!(c.pending_calls(), 0);
    // A call on a context that is gone never reaches the backend.
    let before = c.backend().log.len();
    let r = deferred(&mut c, &gsc);
    assert!(matches!(r.outcome, ControlOutcome::Done { .. }));
    assert_eq!(c.backend().log.len(), before);

    // The bound on pending calls: one more is SCARD_E_NO_MEMORY and does not reach the backend.
    c.set_max_pending(1);
    let begin_other = Call::BeginTransaction {
        handle: ScardHandle::new(other.clone(), &HND).unwrap(),
        disposition: 0,
    };
    let _ = pending_token(&deferred(&mut c, &other_gsc));
    let before = c.backend().log.len();
    let r = deferred(&mut c, &other_gsc);
    let ControlOutcome::Done { out, .. } = &r.outcome else {
        panic!()
    };
    assert_eq!(
        Return::decode(other_gsc.ioctl(), out).unwrap(),
        Return::failure(other_gsc.ioctl(), ScardCode::E_NO_MEMORY)
    );
    assert_eq!(c.backend().log.len(), before);
    let r = deferred(&mut c, &begin_other);
    let ControlOutcome::Done { out, .. } = &r.outcome else {
        panic!()
    };
    assert_eq!(
        Return::decode(begin.ioctl(), out).unwrap(),
        Return::failure(begin.ioctl(), ScardCode::E_NO_MEMORY)
    );
    assert_eq!(c.backend().log.len(), before);

    // Protocol termination (3.1.6): cancel every context, answer what was pending, release the contexts.
    let log_before = c.backend().log.len();
    let ended = c.terminate();
    assert_eq!(c.backend().log[log_before..], ["cancel", "release"]);
    assert_eq!(ended.len(), 1);
    assert_eq!(
        Return::decode(gsc_io, &ended[0].out).unwrap(),
        Return::failure(gsc_io, ScardCode::E_CANCELLED)
    );
    assert!(c.contexts().is_empty());
    assert_eq!(c.pending_calls(), 0);
    assert!(!c.abandon(t1));
}

#[test]
#[ignore = "not implemented: the calls Windows Server 2025 sent in one session are compared below (EstablishContext, ListReaders, AccessStartedEvent); the rest of the 47 calls, other Windows versions and a card's calls (Connect, Transmit, Status) have no capture"]
fn windows_capture_vectors() {
    unreachable!("only a part of the calls was captured: see windows_server_2025_capture_vectors");
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Octets captured from Windows Server 2025 (the `InputBuffer` of the device control requests it sent to a redirected
/// smart card device, 2026-12-05, `rdpconnect --smartcard --device-trace`; the reader name is this tool's, the
/// context tokens are the ones the tool handed out) and the replies this crate sent that the server accepted
/// (`certutil -scinfo` listed the reader).
#[test]
fn windows_server_2025_capture_vectors() {
    // EstablishContext: scope 2 (SCARD_SCOPE_SYSTEM), 24 octets.
    let call = Call::decode(
        ioctl::SCARD_IOCTL_ESTABLISHCONTEXT,
        &unhex("01100800cccccccc08000000000000000200000000000000"),
    )
    .unwrap();
    assert_eq!(call, Call::EstablishContext { scope: 2 });
    // The reply accepted by the server: context token 1, 0, 0, 0.
    let ctx1 = ScardContext::new(&[1, 0, 0, 0]).unwrap();
    assert_eq!(
        Return::EstablishContext {
            code: ScardCode::S_SUCCESS,
            context: ctx1.clone()
        }
        .encode()
        .unwrap(),
        unhex(
            "01100800cccccccc18000000000000000000000004000000000002000400000001000000" /* then */
        )
        .into_iter()
        .chain([0, 0, 0, 0])
        .collect::<Vec<u8>>()
    );

    // ListReadersW with the group SCard$AllReaders and SCARD_AUTOALLOCATE.
    let call = Call::decode(
        ioctl::SCARD_IOCTL_LISTREADERSW,
        &unhex(
            "01100800cccccccc48000000000000000400000000000200240000000400020000000000ffffffff04000000010000002400000053004300610072006400240041006c006c00520065006100640065007200730000000000",
        ),
    )
    .unwrap();
    assert_eq!(
        call,
        Call::ListReaders {
            charset: Charset::Unicode,
            context: ctx1.clone(),
            groups: vec!["SCard$AllReaders".into()],
            readers_is_null: false,
            cch_readers: SCARD_AUTOALLOCATE,
        }
    );
    // The length query: fmszReadersIsNULL set, cchReaders 0, an empty group multistring of 4 octets.
    let ctx4 = ScardContext::new(&[4, 0, 0, 0]).unwrap();
    let call = Call::decode(
        ioctl::SCARD_IOCTL_LISTREADERSW,
        &unhex(
            "01100800cccccccc280000000000000004000000000002000400000004000200010000000000000004000000040000000400000000000000",
        ),
    )
    .unwrap();
    assert_eq!(
        call,
        Call::ListReaders {
            charset: Charset::Unicode,
            context: ctx4,
            groups: Vec::new(),
            readers_is_null: true,
            cch_readers: 0,
        }
    );
    // The reply the server accepted: the whole multistring (80 octets with the 4 of padding).
    let reply = Return::List {
        code: ScardCode::S_SUCCESS,
        msz: Output::Data(Bytes(
            encode_multistring(&["rdpkit Fake Reader 0".to_owned()], Charset::Unicode).unwrap(),
        )),
    }
    .encode()
    .unwrap();
    assert_eq!(
        reply,
        unhex(
            "01100800cccccccc4000000000000000000000002c000000000002002c0000007200640070006b00690074002000460061006b0065002000520065006100640065007200200030000000000000000000"
        )
    );
    // Only the length (a NULL pointer) is what the specification describes and Windows refused with 0x6F7.
    assert_ne!(
        Return::List {
            code: ScardCode::S_SUCCESS,
            msz: Output::LengthOnly(44)
        }
        .encode()
        .unwrap(),
        reply
    );

    // AccessStartedEvent: four octets that are not decoded (the values seen: d9f57712, 02000000, 49f4fffd).
    assert_eq!(
        Call::decode(ioctl::SCARD_IOCTL_ACCESSSTARTEDEVENT, &unhex("02000000")).unwrap(),
        Call::AccessStartedEvent
    );
}

#[test]
fn a_group_list_over_the_multistring_bound_is_not_encoded() {
    // Mutation audit (scard.rs 1751): the encoded multi-string of ListReaders holds at most 65536 octets.
    let call = |n: usize| Call::ListReaders {
        charset: Charset::Ascii,
        context: ctx(),
        groups: vec!["a".repeat(n)],
        readers_is_null: false,
        cch_readers: 0,
    };
    // n characters, a terminator, and the final empty string: n + 2 octets.
    assert!(call(65_534).encode().is_ok());
    assert!(call(65_535).encode().is_err());
}

#[test]
fn a_handle_token_holds_at_most_sixteen_octets() {
    // Mutation audit (scard.rs 240): range(0,16) of cbHandle.
    assert!(ScardHandle::new(ctx(), &[7; 16]).is_ok());
    assert!(ScardHandle::new(ctx(), &[7; 17]).is_err());
}

#[test]
fn locate_cards_by_atr_encodes_at_most_a_thousand_masks() {
    // Mutation audit (scard.rs 1815): the same bound the decoder applies.
    let call = |n: usize| Call::LocateCardsByAtr {
        charset: Charset::Unicode,
        context: ctx(),
        atr_masks: vec![
            AtrMask {
                atr: Bytes::default(),
                mask: Bytes::default(),
            };
            n
        ],
        readers: vec![],
    };
    assert!(call(1000).encode().is_ok());
    assert!(call(1001).encode().is_err());
}

#[test]
fn a_backend_is_told_the_token_of_a_pending_call_and_of_one_abandoned() {
    let mut c = mock();
    let context = establish(&mut c);
    let gsc = status_change_call(&context);
    let begin = Call::BeginTransaction {
        handle: ScardHandle::new(context.clone(), &HND).unwrap(),
        disposition: 0,
    };
    // A call answered at once has no token.
    let _ = deferred(&mut c, &gsc);
    assert!(c.backend().told_pending.is_empty());

    c.backend_mut().defer = true;
    let a = pending_token(&deferred(&mut c, &gsc));
    let b = pending_token(&deferred(&mut c, &begin));
    assert_eq!(c.backend().told_pending, [a, b]);
    assert!(c.abandon(b));
    assert!(!c.abandon(b));
    assert_eq!(c.backend().told_abandoned, [b]);
}

#[test]
fn a_device_names_the_request_held_under_a_token() {
    let mut c = mock();
    c.backend_mut().defer = true;
    let context = establish(&mut c);
    let gsc = status_change_call(&context);
    let mut device = ScardDevice::new(5, c);
    let request = rdpkit::rdpdr::IoRequest {
        device_id: 5,
        file_id: 1,
        completion_id: 42,
        body: RequestBody::DeviceControl {
            output_buffer_length: 2048,
            io_control_code: gsc.ioctl(),
            input: gsc.encode().unwrap(),
        },
    };
    device.handle_io(&request).unwrap();
    let token = device.client().backend().told_pending[0];
    assert_eq!(device.completion_of(token), Some(42));
    device.complete(42, status_return(1)).unwrap();
    assert_eq!(device.completion_of(token), None);
}
