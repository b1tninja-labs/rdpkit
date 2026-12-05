//! Second independent reading, part 13 (see `docs/notes/second-reader.md`): what the device redirection server
//! counterparts SEND and the layouts they decode. `scard_server` (MS-RDPESC 2.2, 6, with MS-RPCE 2.2.6 type
//! serialization), `rdpdr_server` (MS-RDPEFS 2.2.1.4, 2.2.3.3), `rdpepc_server` (MS-RDPEPC 2.2.2),
//! `rdpesp_server` (MS-RDPESP 2.2.2.6, 4.4), `rdpepnp_server` (MS-RDPEPNP 2.2) and `rdpexps_server`
//! (MS-RDPEXPS 2.2), with the `rdpdr::fsctl` and `rdpdr::notify` layouts against MS-FSCC 2.3 and 2.7.1.
//!
//! Written on 2026-12-04 from the specification text read in the same session (`openspecs_read`), not from the
//! code or the module tests. Every expectation is a hand-typed octet string or constant with values different
//! from the specification dumps and from `tests/scard_server.rs`, `tests/rdpepc_server.rs`,
//! `tests/rdpesp_server.rs`, `tests/rdpepnp_server.rs`, `tests/rdpexps_server.rs` and `tests/rdpdr_server.rs`.
//!
//! # The NDR rules used for the smart card octets, and which could not be read
//!
//! MS-RDPESC 6 gives the IDL; MS-RPCE 2.2.6.1 to 2.2.6.3 the type serialization (an 8-octet common header
//! `01 10 08 00 CC CC CC CC`, an 8-octet private header with `ObjectBufferLength` counting the padding and not
//! the header, the body padded to a multiple of 8). The NDR 2.0 rules themselves are DCE 1.1 RPC (C706) chapter
//! 14, which the store does not hold (`MS-RPCE` 2.2.5 is NDR64). What the store does show is MS-RPCE 4.7, the
//! `UNICODE_STRING` example: two 16-bit counts, then a 4-octet pointer identifier aligned to 4, and after the
//! structure the conformant varying array as maximum count, offset, actual count and the elements. From that
//! and from the IDL the rules used here are:
//!
//! * a primitive is aligned to its own size within the NDR stream (the octets after the private header);
//! * a unique pointer is a 4-octet referent identifier, 0 for NULL (the text of 4.7 shows the field, not the
//!   values); **could not be read: the values of the non-null identifiers** (0x00020000, then 4 more for each, is
//!   the runtime's habit and is what the expectations here type; the decoders are fed other values);
//! * the referents are written after the whole top-level structure, in the order of their pointers, nested
//!   structures included (**could not be read**: that nested structures defer to the top-level structure, C706
//!   14.3.12 style);
//! * a conformant array through a pointer is the 4-octet maximum count and then the elements; the elements of an
//!   array of structures come first, then the referents of the pointers inside them (**could not be read**);
//! * a `[string] wchar_t *` is maximum count, offset 0, actual count (the terminator counted) and the 16-bit
//!   characters; what follows is aligned again.

#![allow(
    clippy::assert_is_empty,
    clippy::doc_markdown,
    clippy::many_single_char_names,
    clippy::too_many_lines,
    clippy::type_complexity,
    clippy::unreadable_literal
)]

use rdpkit::rdpdr::fsctl::{AllocatedRange, FsctlRequest, code as fsctl_code};
use rdpkit::rdpdr::notify::{FileAction, FileNotifyInformation, filter};
use rdpkit::rdpdr::{CreateRequest, Pdu, RequestBody};
use rdpkit::rdpdr_server::{Server, ServerPolicy, ServerState};
use rdpkit::rdpepc_server::PrinterServer;
use rdpkit::rdpepnp_server::{PnpOpen, PnpServer};
use rdpkit::rdpesp_server::{PortServer, PortServerPolicy};
use rdpkit::rdpexps::Request as XpsRequest;
use rdpkit::rdpexps_server::{XpsServer, XpsServerLimits};
use rdpkit::scard::{
    Bytes, Call, Charset, IoRequest, Output, ReaderStateCall, ReaderStateReturn, Return, ScardCode,
    ScardContext, ScardHandle,
};
use rdpkit::scard_server::{ScardServer, calls};

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    assert_eq!(digits.len() % 2, 0, "odd number of hex digits");
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

// ---------------------------------------------------------------------------------------------------------
// MS-RDPESC with MS-RPCE 2.2.6
// ---------------------------------------------------------------------------------------------------------

/// The type serialization of a body typed with its padding: 2.2.6.1 and 2.2.6.2.
fn ser(body_hex: &str) -> Vec<u8> {
    let body = hex(body_hex);
    assert_eq!(body.len() % 8, 0, "the body must be padded to 8");
    let mut v = hex("01 10 08 00 CCCCCCCC");
    v.extend_from_slice(&u32::try_from(body.len()).unwrap().to_le_bytes());
    v.extend_from_slice(&[0; 4]);
    v.extend(body);
    v
}

/// `n` zero octets as hex.
fn z(n: usize) -> String {
    "00".repeat(n)
}

fn ctx(token: &[u8]) -> ScardContext {
    ScardContext::new(token).unwrap()
}

#[test]
fn scard_call_octets_follow_the_idl_and_the_ndr_rules() {
    let parts = |c: &Call| ScardServer::request_parts(c).unwrap();

    // 2.2.2.1: EstablishContext_Call is a single dwScope (SCARD_SCOPE_SYSTEM 2).
    let (_, b) = parts(&calls::establish_context(2));
    assert_eq!(b, ser("02000000 00000000"));

    // Context_Call: cbContext, the pointer id, then the referent (maximum count, the 6 octets), the body padded
    // from 18 to 24.
    let (_, b) = parts(&calls::release_context(&ctx(&[1, 2, 3, 4, 5, 6])));
    assert_eq!(
        b,
        ser("06000000 00000200 06000000 010203040506 000000000000")
    );

    // ListReaders_Call, Unicode: Context (4 + 4), cBytes 10, the mszGroups pointer, fmszReadersIsNULL 0,
    // cchReaders SCARD_AUTOALLOCATE; then the context referent, then the multistring "Grp\0\0" (5 wide
    // characters = 10 octets); 46 octets padded to 48.
    let (_, b) = parts(&calls::list_readers(
        &ctx(&[0xA1, 0xA2, 0xA3, 0xA4]),
        &["Grp"],
        Charset::Unicode,
    ));
    assert_eq!(
        b,
        ser("04000000 00000200 0A000000 04000200 00000000 FFFFFFFF \
             04000000 A1A2A3A4 \
             0A000000 4700 7200 7000 0000 0000 \
             0000")
    );

    // ConnectW_Call: the reader pointer comes first, then Common (Context, dwShareMode 2,
    // dwPreferredProtocols 3). The reader string referent (maximum 5, offset 0, actual 5, "Rdr1\0") is first,
    // then the context referent aligned to 4 again (2 octets of padding), 52 padded to 56.
    let (_, b) = parts(&calls::connect(
        &ctx(&[0xB1, 0xB2, 0xB3, 0xB4]),
        "Rdr1",
        2,
        3,
        Charset::Unicode,
    ));
    assert_eq!(
        b,
        ser("00000200 04000000 04000200 02000000 03000000 \
             05000000 00000000 05000000 5200 6400 7200 3100 0000 \
             0000 \
             04000000 B1B2B3B4 \
             00000000")
    );

    // Transmit_Call: the handle (Context, cbHandle 2, pbHandle pointer), ioSendPci (dwProtocol 2, no extra bytes:
    // a NULL pointer), cbSendLength 5, the send buffer pointer, pioRecvPci NULL, fpbRecvBufferIsNULL 0,
    // cbRecvLength 0x102. Referents: context, handle, send buffer; 73 octets padded to 80.
    let handle = ScardHandle::new(ctx(&[0xC1, 0xC2, 0xC3, 0xC4]), &[0xD1, 0xD2]).unwrap();
    let (_, b) = parts(&calls::transmit(
        &handle,
        2,
        &[0x00, 0xB0, 0x00, 0x00, 0x10],
        0x102,
    ));
    assert_eq!(
        b,
        ser("04000000 00000200 02000000 04000200 \
             02000000 00000000 00000000 \
             05000000 08000200 \
             00000000 00000000 02010000 \
             04000000 C1C2C3C4 \
             02000000 D1D2 0000 \
             05000000 00B0000010 \
             00000000000000")
    );

    // GetStatusChangeW_Call: Context, dwTimeOut 0x2710, cReaders 1, the array pointer; the referents are the
    // context, then the array (maximum count 1, the element with its szReader pointer, dwCurrentState,
    // dwEventState, cbAtr 3, rgbAtr[36]), then the reader string (3 characters with the terminator).
    let (_, b) = parts(&calls::get_status_change(
        &ctx(&[0xE1, 0xE2, 0xE3, 0xE4]),
        0x2710,
        vec![ReaderStateCall {
            reader: "R1".into(),
            current_state: 0x10,
            event_state: 0x22,
            atr: Bytes(vec![0x3B, 0x8F, 0x01]),
        }],
        Charset::Unicode,
    ));
    assert_eq!(
        b,
        ser("04000000 00000200 10270000 01000000 04000200 \
             04000000 E1E2E3E4 \
             01000000 \
             08000200 10000000 22000000 03000000 3B8F01 \
             000000000000000000000000000000000000000000000000000000000000000000 \
             03000000 00000000 03000000 5200 3100 0000 \
             0000")
    );
}

#[test]
fn scard_returns_decode_from_hand_typed_ndr_with_other_referent_ids() {
    let io = |c: Call| c.ioctl();
    let c0 = ctx(&[0]);

    // EstablishContext_Return: ReturnCode, Context (8-octet token, pointer id 0x0002AB00 - the decoder must not
    // insist on the runtime's habit), maximum count 8, the token.
    let r = Return::decode(
        io(calls::establish_context(2)),
        &ser("00000000 08000000 00AB0200 08000000 1122334455667788"),
    )
    .unwrap();
    assert_eq!(
        r,
        Return::EstablishContext {
            code: ScardCode(0),
            context: ctx(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88])
        }
    );

    // Long_Return with SCARD_E_INSUFFICIENT_BUFFER (0x80100008), 4 octets padded to 8.
    let r = Return::decode(io(calls::release_context(&c0)), &ser("08001080 00000000")).unwrap();
    assert_eq!(
        r,
        Return::Long {
            code: ScardCode(0x8010_0008)
        }
    );

    // ListReaders_Return: ReturnCode, cBytes 7, the pointer, maximum count 7, seven octets, one of padding.
    let r = Return::decode(
        io(calls::list_readers(&c0, &["x"], Charset::Ascii)),
        &ser("00000000 07000000 00000200 07000000 41420043440000 00"),
    )
    .unwrap();
    assert_eq!(
        r,
        Return::List {
            code: ScardCode(0),
            msz: Output::Data(Bytes(vec![0x41, 0x42, 0x00, 0x43, 0x44, 0x00, 0x00]))
        }
    );

    // Connect_Return: ReturnCode, hCard (Context 2 octets, pointer; cbHandle 3, pointer), dwActiveProtocol 2;
    // referents: the context (maximum count 2, E1 E2, 2 octets of padding), the handle (3, F1 F2 F3, padding).
    let r = Return::decode(
        io(calls::connect(&c0, "x", 1, 1, Charset::Ascii)),
        &ser("00000000 02000000 00000200 03000000 04000200 02000000 \
              02000000 E1E2 0000 \
              03000000 F1F2F3 00"),
    )
    .unwrap();
    assert_eq!(
        r,
        Return::Connect {
            code: ScardCode(0),
            handle: ScardHandle::new(ctx(&[0xE1, 0xE2]), &[0xF1, 0xF2, 0xF3]).unwrap(),
            active_protocol: 2
        }
    );

    // Transmit_Return with a receive PCI: ReturnCode, pioRecvPci pointer, cbRecvLength 4, pbRecvBuffer pointer;
    // referents: the SCardIO_Request (dwProtocol 2, cbExtraBytes 0, NULL), then the buffer.
    let h = ScardHandle::new(ctx(&[1]), &[2]).unwrap();
    let r = Return::decode(
        io(calls::transmit(&h, 2, &[0], 0x100)),
        &ser("00000000 00000200 04000000 04000200 \
              02000000 00000000 00000000 \
              04000000 61109000 \
              00000000"),
    )
    .unwrap();
    assert_eq!(
        r,
        Return::Transmit {
            code: ScardCode(0),
            recv_pci: Some(IoRequest {
                protocol: 2,
                extra: Bytes::default()
            }),
            recv: Output::Data(Bytes(vec![0x61, 0x10, 0x90, 0x00]))
        }
    );

    // Status_Return: ReturnCode, cBytes 5, the pointer, dwState 6, dwProtocol 2, pbAtr[32], cbAtrLen 4, then the
    // names (maximum count 5, five octets), 65 octets padded to 72.
    let r = Return::decode(
        io(calls::status(&h, Charset::Ascii)),
        &ser(&format!(
            "00000000 05000000 00000200 06000000 02000000 3B8F8001 {} 04000000 \
             05000000 5264720000 {}",
            z(28),
            z(7)
        )),
    )
    .unwrap();
    assert_eq!(
        r,
        Return::Status {
            code: ScardCode(0),
            names: Output::Data(Bytes(vec![0x52, 0x64, 0x72, 0x00, 0x00])),
            state: 6,
            protocol: 2,
            atr: Bytes(vec![0x3B, 0x8F, 0x80, 0x01])
        }
    );

    // GetStatusChange_Return: ReturnCode, cReaders 1, the pointer, then maximum count 1 and one ReaderState_Return
    // (dwCurrentState 0x10, dwEventState 0x22, cbAtr 3, rgbAtr[36]).
    let r = Return::decode(
        io(calls::get_status_change(&c0, 0, vec![], Charset::Unicode)),
        &ser(&format!(
            "00000000 01000000 00000200 01000000 10000000 22000000 03000000 3B8F01 {}",
            z(33)
        )),
    )
    .unwrap();
    assert_eq!(
        r,
        Return::StatusChange {
            code: ScardCode(0),
            readers: vec![ReaderStateReturn {
                current_state: 0x10,
                event_state: 0x22,
                atr: Bytes(vec![0x3B, 0x8F, 0x01])
            }]
        }
    );
}

// ---------------------------------------------------------------------------------------------------------
// MS-RDPEFS: the server's requests
// ---------------------------------------------------------------------------------------------------------

// The exchange of MS-RDPEFS 4.3 to 4.9 gets a server to Ready: the dumps are the client's side only.
const CLIENT_ANNOUNCE_REPLY: &str = "72444343 01000c00 01000000";
const CLIENT_NAME: &str = "72444e43 01000000 00000000 1e000000 54005300 44004500 56002d00 \
    53004500 4c004600 48004f00 53005400 0000";
const CLIENT_CAPS: &str = "72445043 05000000 01002c00 02000000 02000000 00000600 01000c00 \
    ffff0000 00000000 07000000 00000000 00000000 00000000 02000800 01000000 03000800 01000000 \
    04000800 01000000 05000800 01000000";

/// A device list announce (2.2.2.9): `(type, id, dos name)` with no device data.
fn device_list(devices: &[(u32, u32, &[u8; 8])]) -> Vec<u8> {
    let mut v = hex("72444144");
    v.extend_from_slice(&u32::try_from(devices.len()).unwrap().to_le_bytes());
    for (t, id, name) in devices {
        v.extend_from_slice(&t.to_le_bytes());
        v.extend_from_slice(&id.to_le_bytes());
        v.extend_from_slice(*name);
        v.extend_from_slice(&0u32.to_le_bytes());
    }
    v
}

fn ready(list: &[u8]) -> Server {
    let mut s = Server::new(ServerPolicy::default()).unwrap();
    s.start().unwrap();
    s.receive(&hex(CLIENT_ANNOUNCE_REPLY)).unwrap();
    s.receive(&hex(CLIENT_NAME)).unwrap();
    s.receive(&hex(CLIENT_CAPS)).unwrap();
    assert_eq!(s.state(), ServerState::Ready);
    s.receive(list).unwrap();
    s
}

fn completion(device: u32, id: u32, status: u32, body: &str) -> Vec<u8> {
    let mut v = hex("72444349");
    v.extend_from_slice(&device.to_le_bytes());
    v.extend_from_slice(&id.to_le_bytes());
    v.extend_from_slice(&status.to_le_bytes());
    v.extend(hex(body));
    v
}

/// `v` with the given `(start, end)` ranges zeroed: the padding fields "can be set to any value".
fn unpadded(v: &[u8], pads: &[(usize, usize)]) -> Vec<u8> {
    let mut v = v.to_vec();
    for &(a, b) in pads {
        for x in &mut v[a..b] {
            *x = 0;
        }
    }
    v
}

#[test]
fn rdpdr_server_requests_are_the_tables_of_2_2_1_4_and_2_2_3_3() {
    let mut s = ready(&device_list(&[(8, 3, b"E:\0\0\0\0\0\0")]));
    // 2.2.1.4.1: the header (RDPDR_CTYP_CORE 0x4472, PAKID_CORE_DEVICE_IOREQUEST 0x4952), DeviceId, FileId 0 for a
    // create, CompletionId, MajorFunction 0, MinorFunction 0, then the create fields and the path.
    let mut create = CreateRequest {
        desired_access: 0x0012_0089,
        allocation_size: 0x0000_0002_0000_0010,
        file_attributes: 0x80,
        shared_access: 3,
        create_disposition: 3,
        create_options: 0x40,
        path: Vec::new(),
    };
    create.set_path("\\dir\\f1");
    let (cid, out) = s
        .send_request(0, 3, 0, RequestBody::Create(create))
        .unwrap();
    let want = {
        let mut w = hex("72445249 03000000 00000000");
        w.extend_from_slice(&cid.to_le_bytes());
        w.extend(hex(
            "00000000 00000000 89001200 1000000002000000 80000000 03000000 03000000 40000000 \
             10000000 5C00 6400 6900 7200 5C00 6600 3100 0000",
        ));
        w
    };
    assert_eq!(out.send, vec![want]);
    // The create response: FileId 9, Information 1.
    s.receive(&completion(3, cid, 0, "09000000 01")).unwrap();
    assert!(s.is_open(3, 9));

    let id_of = |pdu: &[u8]| u32::from_le_bytes([pdu[12], pdu[13], pdu[14], pdu[15]]);
    let hdr = |cid: u32, major: &str, minor: &str| {
        let mut w = hex("72445249 03000000 09000000");
        w.extend_from_slice(&cid.to_le_bytes());
        w.extend(hex(major));
        w.extend(hex(minor));
        w
    };

    // 2.2.1.4.3: Length, Offset (64 bits), 20 octets of padding.
    let (cid, out) = s
        .send_request(
            0,
            3,
            9,
            RequestBody::Read {
                length: 0x1000,
                offset: 0x0000_0001_0000_0020,
            },
        )
        .unwrap();
    let pdu = &out.send[0];
    assert_eq!(id_of(pdu), cid);
    let mut want = hdr(cid, "03000000", "00000000");
    want.extend(hex("00100000 2000000001000000"));
    want.extend([0; 20]);
    assert_eq!(unpadded(pdu, &[(36, 56)]), want);
    assert_eq!(pdu.len(), 56);
    s.receive(&completion(3, cid, 0, "00000000")).unwrap();

    // 2.2.1.4.4: Length, Offset, 20 octets of padding, WriteData.
    let (cid, out) = s
        .send_request(
            0,
            3,
            9,
            RequestBody::Write {
                offset: 0x10,
                data: vec![1, 2, 3, 4, 5],
            },
        )
        .unwrap();
    let pdu = &out.send[0];
    let mut want = hdr(cid, "04000000", "00000000");
    want.extend(hex("05000000 1000000000000000"));
    want.extend([0; 20]);
    want.extend(hex("0102030405"));
    assert_eq!(unpadded(pdu, &[(36, 56)]), want);
    s.receive(&completion(3, cid, 0, "05000000 00")).unwrap();

    // 2.2.1.4.5: OutputBufferLength, InputBufferLength, IoControlCode, 20 octets of padding, InputBuffer.
    let (cid, out) = s
        .send_request(
            0,
            3,
            9,
            RequestBody::DeviceControl {
                output_buffer_length: 0x100,
                io_control_code: 0x0009_00C4,
                input: vec![0xAA, 0xBB, 0xCC, 0xDD],
            },
        )
        .unwrap();
    let pdu = &out.send[0];
    let mut want = hdr(cid, "0E000000", "00000000");
    want.extend(hex("00010000 04000000 C4000900"));
    want.extend([0; 20]);
    want.extend(hex("AABBCCDD"));
    assert_eq!(unpadded(pdu, &[(36, 56)]), want);
    s.receive(&completion(3, cid, 0, "00000000")).unwrap();

    // 2.2.3.3.10: IRP_MJ_DIRECTORY_CONTROL 0x0C with IRP_MN_QUERY_DIRECTORY 1; FsInformationClass 3, InitialQuery
    // (one octet), PathLength (four octets), 23 octets of padding, the path "\*".
    let (cid, out) = s
        .send_request(
            0,
            3,
            9,
            RequestBody::QueryDirectory {
                class: 3,
                initial_query: true,
                path: hex("5C00 2A00 0000"),
            },
        )
        .unwrap();
    let pdu = &out.send[0];
    let mut want = hdr(cid, "0C000000", "01000000");
    want.extend(hex("03000000 01 06000000"));
    want.extend([0; 23]);
    want.extend(hex("5C00 2A00 0000"));
    assert_eq!(unpadded(pdu, &[(33, 56)]), want);
    s.receive(&completion(3, cid, 0xC000_0000 | 0x10F, "00000000"))
        .ok();

    // 2.2.3.3.11: MinorFunction IRP_MN_NOTIFY_CHANGE_DIRECTORY 2; WatchTree (one octet), CompletionFilter, 27
    // octets of padding. The octets follow the table (1 + 4 + 27 = 32 after the 24 of the header).
    let (cid, out) = s
        .send_request(
            0,
            3,
            9,
            RequestBody::NotifyChangeDirectory {
                watch_tree: true,
                completion_filter: 0x0000_0015,
            },
        )
        .unwrap();
    let pdu = &out.send[0];
    let mut want = hdr(cid, "0C000000", "02000000");
    want.extend(hex("01 15000000"));
    want.extend([0; 27]);
    assert_eq!(unpadded(pdu, &[(29, 56)]), want);
    assert_eq!(pdu.len(), 56);

    // 2.2.3.3.12 with 2.2.1.6: Operation RDP_LOWIO_OP_EXCLUSIVELOCK 3, the F bit in the low bit of the next 32
    // bits, NumLocks 2, 20 octets of padding, then RDP_LOCK_INFO as Length and Offset (64 bits each).
    let (cid, out) = s
        .send_request(
            0,
            3,
            9,
            RequestBody::LockControl {
                operation: 3,
                wait: true,
                locks: vec![
                    rdpkit::rdpdr::LockInfo {
                        length: 0x100,
                        offset: 0x20,
                    },
                    rdpkit::rdpdr::LockInfo {
                        length: 0,
                        offset: 8,
                    },
                ],
            },
        )
        .unwrap();
    let pdu = &out.send[0];
    let mut want = hdr(cid, "11000000", "00000000");
    want.extend(hex("03000000 01000000 02000000"));
    want.extend([0; 20]);
    want.extend(hex(
        "0001000000000000 2000000000000000 0000000000000000 0800000000000000",
    ));
    assert_eq!(unpadded(pdu, &[(36, 56)]), want);

    // 2.2.1.4.2: the close request is the header and 32 octets of padding.
    let (cid, out) = s.send_request(0, 3, 9, RequestBody::Close).unwrap();
    let pdu = &out.send[0];
    let mut want = hdr(cid, "02000000", "00000000");
    want.extend([0; 32]);
    assert_eq!(unpadded(pdu, &[(24, 56)]), want);
}

// ---------------------------------------------------------------------------------------------------------
// MS-RDPEPC
// ---------------------------------------------------------------------------------------------------------

#[test]
fn rdpepc_xps_mode_and_cache_data_octets() {
    // 2.2.2.2: RDPDR_CTYP_PRN 0x5052 then PAKID_PRN_USING_XPS 0x5543, PrinterId, Flags (unused).
    let mut s = ready(&device_list(&[(4, 0x0102, b"PRN1\0\0\0\0")]));
    let out = s.send_xps_mode(0x0102).unwrap();
    assert_eq!(out.send.len(), 1);
    let p = &out.send[0];
    assert_eq!(p[..8], hex("52504355 02010000")[..]);
    assert_eq!(p.len(), 12);

    // 2.2.2.3: PAKID_PRN_CACHE_DATA 0x5043, EventId 1, PortDosName (8 octets), PnPNameLen, DriverNameLen,
    // PrintNameLen, CachedFieldsLen, the three null-terminated names, the configuration blob.
    let add =
        PrinterServer::cache_add(b"LPT1\0\0\0\0", "P", "D1", "Prn", &[0xAA, 0xBB, 0xCC]).unwrap();
    assert_eq!(
        add,
        hex(
            "52504350 01000000 4C50543100000000 04000000 06000000 08000000 03000000 \
             5000 0000  4400 3100 0000  5000 7200 6E00 0000  AABBCC"
        )
    );
    // 2.2.2.4: EventId 2, PrinterNameLen, ConfigDataLen, the name, the data.
    assert_eq!(
        PrinterServer::cache_update("Q1", &[1, 2]).unwrap(),
        hex("52504350 02000000 06000000 02000000 5100 3100 0000 0102")
    );
    // 2.2.2.5: EventId 3, PrinterNameLen, the name.
    assert_eq!(
        PrinterServer::cache_delete("Q1").unwrap(),
        hex("52504350 03000000 06000000 5100 3100 0000")
    );
    // 2.2.2.6: EventId 4, both lengths first, then the two names.
    assert_eq!(
        PrinterServer::cache_rename("A", "Bc").unwrap(),
        hex("52504350 04000000 04000000 06000000 4100 0000 4200 6300 0000")
    );
}

// ---------------------------------------------------------------------------------------------------------
// MS-RDPESP
// ---------------------------------------------------------------------------------------------------------

#[test]
fn rdpesp_port_requests_carry_the_listed_ioctl_codes() {
    let mut s = ready(&device_list(&[(1, 2, b"COM2\0\0\0\0")]));
    let mut ps = PortServer::new(PortServerPolicy::default()).unwrap();
    // The announce reaches the port server as an event of the channel.
    let out = s.receive(&device_list(&[(1, 5, b"COM5\0\0\0\0")])).unwrap();
    for e in &out.events {
        ps.on_event(e);
    }
    assert!(ps.port(5).is_some());

    // 3.3.5.1.2 passes the create parameters; 2.2.1.4.1 with 3.1: the disposition of a port is FILE_OPEN 1 and
    // the path is empty here (PathLength 0).
    let (cid, out) = ps.open(&mut s, 0, 5).unwrap();
    let p = &out.send[0];
    assert_eq!(p[..8], hex("72445249 05000000")[..]);
    assert_eq!(p[16..24], hex("00000000 00000000")[..]);
    assert_eq!(p[12..16], cid.to_le_bytes()[..]);
    assert_eq!(p.len(), 56);
    assert_eq!(
        p[44..48],
        hex("01000000")[..],
        "CreateDisposition FILE_OPEN"
    );
    assert_eq!(p[52..56], hex("00000000")[..], "PathLength");
    let ev = s.receive(&completion(5, cid, 0, "07000000 01")).unwrap();
    for e in &ev.events {
        ps.on_event(e);
    }
    assert!(ps.is_open(5, 7));

    // 4.4: the write request: Length, Offset 0, 20 octets of padding, the data.
    let (cid, out) = ps.write(&mut s, 0, 5, 7, &[0x41, 0x42, 0x43]).unwrap();
    let mut want = hex("72445249 05000000 07000000");
    want.extend_from_slice(&cid.to_le_bytes());
    want.extend(hex("04000000 00000000 03000000 0000000000000000"));
    want.extend([0; 20]);
    want.extend(hex("414243"));
    assert_eq!(unpadded(&out.send[0], &[(36, 56)]), want);

    // 4.4: the read request: Length 0x208, Offset 0, padding.
    let (cid, out) = ps.read(&mut s, 0, 5, 7, 0x208).unwrap();
    let mut want = hex("72445249 05000000 07000000");
    want.extend_from_slice(&cid.to_le_bytes());
    want.extend(hex("03000000 00000000 08020000 0000000000000000"));
    want.extend([0; 20]);
    assert_eq!(unpadded(&out.send[0], &[(36, 56)]), want);

    // 2.2.2.6: IOCTL_SERIAL_GET_BAUD_RATE 0x001B0050 with an output buffer of 4 and no input (the 4.4 dump);
    // IOCTL_SERIAL_SET_BAUD_RATE 0x001B0004 with a 4-octet input.
    let (cid, out) = ps.control(&mut s, 0, 5, 7, 0x001B_0050, &[], 4).unwrap();
    let mut want = hex("72445249 05000000 07000000");
    want.extend_from_slice(&cid.to_le_bytes());
    want.extend(hex("0E000000 00000000 04000000 00000000 5000 1B00"));
    want.extend([0; 20]);
    assert_eq!(unpadded(&out.send[0], &[(36, 56)]), want);
    let (cid, out) = ps
        .control(&mut s, 0, 5, 7, 0x001B_0004, &hex("00C20100"), 0)
        .unwrap();
    let mut want = hex("72445249 05000000 07000000");
    want.extend_from_slice(&cid.to_le_bytes());
    want.extend(hex("0E000000 00000000 00000000 04000000 0400 1B00"));
    want.extend([0; 20]);
    want.extend(hex("00C20100"));
    assert_eq!(unpadded(&out.send[0], &[(36, 56)]), want);

    // A parallel-port code on a serial port, and a code outside the table, are refused (the table of 2.2.2.6
    // lists IOCTL_PAR_QUERY_INFORMATION 0x00160004 for parallel ports by name).
    assert!(ps.control(&mut s, 0, 5, 7, 0x0016_0004, &[], 4).is_err());
    assert!(ps.control(&mut s, 0, 5, 7, 0x001B_FFFC, &[], 4).is_err());

    // 4.4: the close request: the header and 32 octets of padding.
    let (cid, out) = ps.close(&mut s, 0, 5, 7).unwrap();
    let mut want = hex("72445249 05000000 07000000");
    want.extend_from_slice(&cid.to_le_bytes());
    want.extend(hex("02000000 00000000"));
    want.extend([0; 32]);
    assert_eq!(unpadded(&out.send[0], &[(24, 56)]), want);
}

// ---------------------------------------------------------------------------------------------------------
// MS-RDPEPNP
// ---------------------------------------------------------------------------------------------------------

fn dvc_id(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], 0])
}

#[test]
fn rdpepnp_info_and_io_messages_are_byte_for_byte() {
    let srv = PnpServer::new();
    let mut info = srv.info_handler();
    // 2.2.1.2.1: Size 20, PacketId IRPDR_ID_VERSION 0x65, MajorVersion, MinorVersion, Capabilities 1.
    let o = info.open(3);
    assert_eq!(o.len(), 1);
    assert_eq!(o[0][..8], hex("14000000 65000000")[..]);
    assert_eq!(o[0][16..20], hex("01000000")[..]);
    assert_eq!(o[0].len(), 20);
    // 2.2.1.2.2: the client's Version message; then 2.2.1.2.3 once the user is logged on: Size 8, 0x67, no
    // payload.
    assert!(
        info.message(3, &hex("14000000 65000000 01000000 00000000 01000000"))
            .is_empty()
    );
    srv.user_logged_on();
    assert_eq!(info.outgoing(3), vec![hex("08000000 67000000")]);

    // 2.2.1.3.1 and 2.2.1.3.1.1: Size, 0x66, DeviceCount 1, then the description for ClientDeviceID 7: DataSize,
    // an interface GUID, a multisz hardware id "HW", no compatibility id, the unterminated description "Dev",
    // CustomFlagLength 4 and CustomFlag 0, the container id (16 and a GUID), the capabilities (4 and 5).
    let mut add = hex("66000000 66000000 01000000");
    add.extend(hex("07000000 52000000 10000000 \
         00112233 44556677 8899AABB CCDDEEFF \
         08000000 4800 5700 0000 0000 \
         00000000 \
         06000000 4400 6500 7600 \
         04000000 00000000 \
         10000000 FFEEDDCC BBAA9988 77665544 33221100 \
         04000000 05000000"));
    assert_eq!(add.len(), 0x66);
    assert!(info.message(3, &add).is_empty());
    assert_eq!(srv.devices().len(), 1, "{:?}", srv.take_events());

    // The I/O channel: 2.2.2.2.1: SERVER_IO_HEADER (RequestId 3 octets, an unused octet, FunctionId
    // CAPABILITIES_REQUEST 5) and a 16-bit version 4 or 6.
    let mut io = srv
        .io_handler(PnpOpen {
            device_id: 7,
            desired_access: 0xC000_0000,
            share_mode: 3,
            creation_disposition: 3,
            flags_and_attributes: 0x4000_0080,
        })
        .unwrap();
    let o = io.open(9);
    assert_eq!(o.len(), 1);
    assert_eq!(o[0][4..8], hex("05000000")[..]);
    assert_eq!(o[0].len(), 10);
    assert!(matches!(o[0][8], 4 | 6) && o[0][9] == 0);
    let id = dvc_id(&o[0]);
    // 2.2.2.1.2 and 2.2.2.2.2: the reply header is the RequestId and PacketType 0, then the 16-bit version 6.
    let mut rep = id.to_le_bytes()[..3].to_vec();
    rep.push(0);
    rep.extend(hex("0600"));
    let o = io.message(9, &rep);
    // 2.2.2.3.1: the header with FunctionId 4, DeviceId, dwDesiredAccess, dwShareMode, dwCreationDisposition,
    // dwFlagsAndAttributes.
    assert_eq!(o.len(), 1);
    assert_eq!(o[0].len(), 28);
    assert_eq!(o[0][4..8], hex("04000000")[..]);
    assert_eq!(
        o[0][8..],
        hex("07000000 000000C0 03000000 03000000 80000040")[..]
    );
    let cid = dvc_id(&o[0]);
    let mut rep = cid.to_le_bytes()[..3].to_vec();
    rep.push(0);
    rep.extend(hex("00000000"));
    io.message(9, &rep);
    assert!(srv.is_open(9));

    // 2.2.2.3.3: FunctionId 0, cbBytesToRead, OffsetHigh, OffsetLow.
    let r = srv.read(9, 0x200, 0x0000_0001_0000_0010).unwrap();
    // 2.2.2.3.5: FunctionId 1, cbWrite, OffsetHigh, OffsetLow, the data, one unused octet.
    let w = srv.write(9, 0x0000_0002_0000_0020, &[9, 8, 7]).unwrap();
    // 2.2.2.3.7: FunctionId 2, IoCode, cbIn, cbOut, DataIn, one unused octet.
    let c = srv.io_control(9, 0x0022_2004, &[1, 2], 8).unwrap();
    let o = io.outgoing(9);
    assert_eq!(o.len(), 3);
    let mut want = r.to_le_bytes()[..3].to_vec();
    want.push(0);
    want.extend(hex("00000000 00020000 01000000 10000000"));
    assert_eq!(o[0], want);
    let mut want = w.to_le_bytes()[..3].to_vec();
    want.push(0);
    want.extend(hex("01000000 03000000 02000000 20000000 090807"));
    assert_eq!(o[1][..want.len()], want[..]);
    assert!(o[1].len() <= want.len() + 1);
    let mut want = c.to_le_bytes()[..3].to_vec();
    want.push(0);
    want.extend(hex("02000000 04202200 02000000 08000000 0102"));
    assert_eq!(o[2][..want.len()], want[..]);
    assert!(o[2].len() <= want.len() + 1);

    // 2.2.2.3.9: FunctionId 6; the payload is an unused octet FIRST and then the 24-bit idToCancel (row 3 of
    // the table: UnusedBits 0-7, idToCancel 8-31), the reverse of the request header.
    assert_ne!(c, 0, "a nonzero id shows the octet order");
    srv.cancel(9, c).unwrap();
    let o = io.outgoing(9);
    assert_eq!(o.len(), 1);
    assert_eq!(o[0][4..8], hex("06000000")[..]);
    let mut want = vec![0u8];
    want.extend_from_slice(&c.to_le_bytes()[..3]);
    assert_eq!(o[0][8..], want[..], "idToCancel follows the unused octet");
}

// ---------------------------------------------------------------------------------------------------------
// MS-RDPEXPS
// ---------------------------------------------------------------------------------------------------------

#[test]
fn rdpexps_requests_are_interface_message_function_then_payload() {
    let srv = XpsServer::with_limits(XpsServerLimits {
        strict_order: false,
        ..XpsServerLimits::default()
    });
    let mut t = srv.ticket_handler(0x21).unwrap();
    t.open(4);
    // 2.2.3.1.1: InterfaceId 0, MessageId, FunctionId GET_SUPPORTED_VERSIONS_REQ 0x100, ClientPrinterId.
    let m = srv
        .call(
            4,
            XpsRequest::GetSupportedVersions {
                client_printer_id: 0x21,
            },
        )
        .unwrap();
    // 2.2.3.1.3: BIND_PRINTER_REQ 0x101, ClientPrinterId, Version.
    let b = srv
        .call(
            4,
            XpsRequest::BindPrinter {
                client_printer_id: 0x21,
                version: 0x77,
            },
        )
        .unwrap();
    // 2.2.3.2.1: QUERY_DEV_NS_REQ 0x102, no payload.
    let q = srv.call(4, XpsRequest::QueryDevNs).unwrap();
    let o = t.outgoing(4);
    assert_eq!(o.len(), 3);
    let with = |mid: u32, func: &str, payload: &str| {
        let mut v = hex("00000000");
        v.extend_from_slice(&mid.to_le_bytes());
        v.extend(hex(func));
        v.extend(hex(payload));
        v
    };
    assert_eq!(o[0], with(m, "00010000", "21000000"));
    assert_eq!(o[1], with(b, "01010000", "21000000 77000000"));
    assert_eq!(o[2], with(q, "02010000", ""));

    // The driver interface: 2.2.4.1.1 INIT_PRINTER_REQ 0x100; 2.2.4.2.5 GET_DEVICE_CAP_REQ 0x104 with cbDevmodeIn,
    // DevmodeIn, DeviceCap (16 bits), InputBufferSize (32 bits), no padding between; 2.2.4.2.3 CONVERT_DEVMODE_REQ
    // 0x102 with fMode, cbDevmodeIn, DevmodeIn, cbDevmodeOut, DevmodeOut, cbProvided.
    let mut d = srv.driver_handler(0x21).unwrap();
    d.open(6);
    let i = srv
        .call(
            6,
            XpsRequest::InitPrinter {
                client_printer_id: 0x21,
            },
        )
        .unwrap();
    let g = srv
        .call(
            6,
            XpsRequest::GetDeviceCap {
                devmode_in: vec![1, 2, 3],
                device_cap: 0x0004,
                input_buffer_size: 0x1234,
            },
        )
        .unwrap();
    let c = srv
        .call(
            6,
            XpsRequest::ConvertDevmode {
                f_mode: 5,
                devmode_in: vec![1, 2],
                devmode_out: vec![3],
                cb_provided: 0x100,
            },
        )
        .unwrap();
    let o = d.outgoing(6);
    assert_eq!(o.len(), 3);
    assert_eq!(o[0], with(i, "00010000", "21000000"));
    assert_eq!(o[1], with(g, "04010000", "03000000 010203 0400 34120000"));
    assert_eq!(
        o[2],
        with(c, "02010000", "05000000 02000000 0102 01000000 03 00010000")
    );
}

// ---------------------------------------------------------------------------------------------------------
// MS-FSCC: rdpdr::fsctl and rdpdr::notify
// ---------------------------------------------------------------------------------------------------------

#[test]
fn fsctl_codes_and_buffers_match_ms_fscc_2_3() {
    // The table of 2.3: every FSCTL of the crate's list that the table names.
    let table: [(u32, u32); 27] = [
        (fsctl_code::FSCTL_CREATE_OR_GET_OBJECT_ID, 0x900C0),
        (fsctl_code::FSCTL_DELETE_OBJECT_ID, 0x900A0),
        (fsctl_code::FSCTL_DELETE_REPARSE_POINT, 0x900AC),
        (fsctl_code::FSCTL_FILESYSTEM_GET_STATISTICS, 0x90060),
        (fsctl_code::FSCTL_FIND_FILES_BY_SID, 0x9008F),
        (fsctl_code::FSCTL_GET_COMPRESSION, 0x9003C),
        (fsctl_code::FSCTL_GET_NTFS_VOLUME_DATA, 0x90064),
        (fsctl_code::FSCTL_GET_OBJECT_ID, 0x9009C),
        (fsctl_code::FSCTL_GET_REPARSE_POINT, 0x900A8),
        (fsctl_code::FSCTL_GET_RETRIEVAL_POINTERS, 0x90073),
        (fsctl_code::FSCTL_IS_PATHNAME_VALID, 0x9002C),
        (
            fsctl_code::FSCTL_LMR_SET_LINK_TRACKING_INFORMATION,
            0x1400EC,
        ),
        (fsctl_code::FSCTL_PIPE_TRANSCEIVE, 0x11C017),
        (fsctl_code::FSCTL_PIPE_WAIT, 0x110018),
        (fsctl_code::FSCTL_QUERY_ALLOCATED_RANGES, 0x940CF),
        (fsctl_code::FSCTL_READ_FILE_USN_DATA, 0x900EB),
        (fsctl_code::FSCTL_RECALL_FILE, 0x90117),
        (fsctl_code::FSCTL_SET_COMPRESSION, 0x9C040),
        (fsctl_code::FSCTL_SET_ENCRYPTION, 0x900D7),
        (fsctl_code::FSCTL_SET_OBJECT_ID, 0x90098),
        (fsctl_code::FSCTL_SET_OBJECT_ID_EXTENDED, 0x900BC),
        (fsctl_code::FSCTL_SET_REPARSE_POINT, 0x900A4),
        (fsctl_code::FSCTL_SET_SPARSE, 0x900C4),
        (fsctl_code::FSCTL_SET_ZERO_DATA, 0x980C8),
        (fsctl_code::FSCTL_SET_ZERO_ON_DEALLOCATION, 0x90194),
        (fsctl_code::FSCTL_SIS_COPYFILE, 0x90100),
        (fsctl_code::FSCTL_WRITE_USN_CLOSE_RECORD, 0x900EF),
    ];
    for (got, want) in table {
        assert_eq!(got, want);
    }

    // 2.3.83: FILE_SET_SPARSE_BUFFER is one Boolean octet; no data element means TRUE.
    assert_eq!(
        FsctlRequest::decode(0x900C4, &[0x00]).unwrap(),
        FsctlRequest::SetSparse(false)
    );
    assert_eq!(
        FsctlRequest::decode(0x900C4, &[0x01]).unwrap(),
        FsctlRequest::SetSparse(true)
    );
    assert_eq!(
        FsctlRequest::decode(0x900C4, &[]).unwrap(),
        FsctlRequest::SetSparse(true)
    );
    // 2.3.85: FILE_ZERO_DATA_INFORMATION is FileOffset and BeyondFinalZero, 64-bit signed, both >= 0.
    let z = FsctlRequest::decode(0x980C8, &hex("0010000000000000 0020000000000000")).unwrap();
    assert_eq!(
        z,
        FsctlRequest::SetZeroData {
            file_offset: 0x1000,
            beyond_final_zero: 0x2000
        }
    );
    assert_eq!(
        z.encode_input().unwrap(),
        hex("0010000000000000 0020000000000000")
    );
    assert!(FsctlRequest::decode(0x980C8, &hex("FFFFFFFFFFFFFFFF 0020000000000000")).is_err());
    // 2.3.51: FILE_ALLOCATED_RANGE_BUFFER is FileOffset then Length.
    assert_eq!(
        FsctlRequest::decode(0x940CF, &hex("2000000000000000 0001000000000000")).unwrap(),
        FsctlRequest::QueryAllocatedRanges(AllocatedRange {
            file_offset: 0x20,
            length: 0x100
        })
    );
    // 2.3.67: CompressionState is a 16-bit value of 0, 1 or 2; others are reserved.
    assert_eq!(
        FsctlRequest::decode(0x9C040, &hex("0200")).unwrap(),
        FsctlRequest::SetCompression(2)
    );
    assert!(FsctlRequest::decode(0x9C040, &hex("0300")).is_err());
    // 2.3.49: Timeout (64 bits), NameLength, TimeoutSpecified, one padding octet, Name.
    assert_eq!(
        FsctlRequest::decode(0x110018, &hex("0A00000000000000 04000000 01 00 6100 6200")).unwrap(),
        FsctlRequest::PipeWait {
            timeout: 10,
            timeout_specified: true,
            name: "ab".into()
        }
    );
    // 2.3.35: PathNameLength, then the path.
    assert_eq!(
        FsctlRequest::decode(0x9002C, &hex("06000000 5C00 6100 6200")).unwrap(),
        FsctlRequest::IsPathnameValid("\\ab".into())
    );
}

#[test]
fn notify_buffers_are_next_offset_action_length_name_with_four_octet_padding() {
    // 2.7.1: NextEntryOffset (a multiple of 4), Action, FileNameLength, FileName padded to the next 4-octet
    // boundary counted from the structure. FILE_ACTION_MODIFIED is 3 and FILE_ACTION_REMOVED 2.
    let a = FileNotifyInformation {
        action: FileAction::Modified,
        file_name: "abc".into(),
    };
    let b = FileNotifyInformation {
        action: FileAction::Removed,
        file_name: "x".into(),
    };
    let buf = FileNotifyInformation::encode_buffer(&[a.clone(), b.clone()]).unwrap();
    // 12 + 6 = 18, padded to 20.
    assert_eq!(
        buf[..20],
        hex("14000000 03000000 06000000 6100 6200 6300 0000")[..]
    );
    assert_eq!(buf[20..34], hex("00000000 02000000 02000000 7800")[..]);
    assert!(buf.len() == 34 || buf.len() == 36);
    // Both the padded and the unpadded final record parse.
    for tail in ["0000", ""] {
        let mut v = buf[..34].to_vec();
        v.extend(hex(tail));
        assert_eq!(
            FileNotifyInformation::decode_buffer(&v, 8).unwrap(),
            vec![a.clone(), b.clone()]
        );
    }
    // The action values of 2.7.1.
    for (a, v) in [
        (FileAction::Added, 1),
        (FileAction::Removed, 2),
        (FileAction::Modified, 3),
        (FileAction::RenamedOldName, 4),
        (FileAction::RenamedNewName, 5),
        (FileAction::AddedStream, 6),
        (FileAction::RemovedStream, 7),
        (FileAction::ModifiedStream, 8),
        (FileAction::RemovedByDelete, 9),
        (FileAction::IdNotTunnelled, 0xA),
        (FileAction::TunnelledIdCollision, 0xB),
    ] {
        assert_eq!(a.value(), v);
    }
    // MS-SMB2 2.2.35: the CompletionFilter bits.
    assert_eq!(filter::FILE_NOTIFY_CHANGE_FILE_NAME, 0x1);
    assert_eq!(filter::FILE_NOTIFY_CHANGE_DIR_NAME, 0x2);
    assert_eq!(filter::FILE_NOTIFY_CHANGE_ATTRIBUTES, 0x4);
    assert_eq!(filter::FILE_NOTIFY_CHANGE_SIZE, 0x8);
    assert_eq!(filter::FILE_NOTIFY_CHANGE_LAST_WRITE, 0x10);
    assert_eq!(filter::FILE_NOTIFY_CHANGE_LAST_ACCESS, 0x20);
    assert_eq!(filter::FILE_NOTIFY_CHANGE_CREATION, 0x40);
    assert_eq!(filter::FILE_NOTIFY_CHANGE_EA, 0x80);
    assert_eq!(filter::FILE_NOTIFY_CHANGE_SECURITY, 0x100);
    assert_eq!(filter::FILE_NOTIFY_CHANGE_STREAM_NAME, 0x200);
    assert_eq!(filter::FILE_NOTIFY_CHANGE_STREAM_SIZE, 0x400);
    assert_eq!(filter::FILE_NOTIFY_CHANGE_STREAM_WRITE, 0x800);
    let _ = Pdu::ClientCapability;
}
