//! Rows `rdpdr_fsctl.*`: the typed FSCTL bodies of the drive device control (MS-RDPEFS 2.2.3.3.5,
//! MS-FSCC 2.3) and the directory change notification records (MS-RDPEFS 2.2.3.3.11 and 2.2.3.4.11,
//! MS-FSCC 2.7.1, MS-SMB2 2.2.35 and 2.2.36).
//!
//! The MS-FSCC pages carry no octet dumps for these structures, so every vector is hand-typed from the
//! field tables read through `openspecs` (DERIVED, as the notes say).

#![allow(
    clippy::many_single_char_names,
    clippy::too_many_lines,
    clippy::unreadable_literal,
    clippy::similar_names,
    clippy::doc_markdown,
    clippy::assert_is_empty,
    clippy::manual_let_else,
    clippy::single_match_else
)]

use rdpkit::Error;
use rdpkit::rdpdr::fsctl::{self, AllocatedRange, FileObjectIdBuffer, FsctlReply, FsctlRequest};
use rdpkit::rdpdr::notify::{self, FileAction, FileNotifyInformation};
use rdpkit::rdpdr::{
    Capabilities, CapabilitySet, CompletionBody, CompletionKind, DeviceReply, DriveBackend,
    DriveSpec, Event, GeneralCaps, IoCompletion, IoRequest, NotifyResult, NtStatus, OpenRequest,
    Output, Pdu, Policy, RequestBody, Session, SessionError, VersionInfo, WriteOffset,
};

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

// ----------------------------------------------------------------------------------------------
// Codes.
// ----------------------------------------------------------------------------------------------

#[test]
fn fsctl_numbers_are_the_table_of_ms_fscc_2_3() {
    use fsctl::code::*;
    // Typed by hand from the MS-FSCC 2.3 table.
    let table: [(u32, u32); 27] = [
        (FSCTL_CREATE_OR_GET_OBJECT_ID, 0x900C0),
        (FSCTL_DELETE_OBJECT_ID, 0x900A0),
        (FSCTL_DELETE_REPARSE_POINT, 0x900AC),
        (FSCTL_FILESYSTEM_GET_STATISTICS, 0x90060),
        (FSCTL_FIND_FILES_BY_SID, 0x9008F),
        (FSCTL_GET_COMPRESSION, 0x9003C),
        (FSCTL_GET_NTFS_VOLUME_DATA, 0x90064),
        (FSCTL_GET_OBJECT_ID, 0x9009C),
        (FSCTL_GET_REPARSE_POINT, 0x900A8),
        (FSCTL_GET_RETRIEVAL_POINTERS, 0x90073),
        (FSCTL_IS_PATHNAME_VALID, 0x9002C),
        (FSCTL_LMR_SET_LINK_TRACKING_INFORMATION, 0x1400EC),
        (FSCTL_PIPE_TRANSCEIVE, 0x11C017),
        (FSCTL_PIPE_WAIT, 0x110018),
        (FSCTL_QUERY_ALLOCATED_RANGES, 0x940CF),
        (FSCTL_READ_FILE_USN_DATA, 0x900EB),
        (FSCTL_RECALL_FILE, 0x90117),
        (FSCTL_SET_COMPRESSION, 0x9C040),
        (FSCTL_SET_ENCRYPTION, 0x900D7),
        (FSCTL_SET_OBJECT_ID, 0x90098),
        (FSCTL_SET_OBJECT_ID_EXTENDED, 0x900BC),
        (FSCTL_SET_REPARSE_POINT, 0x900A4),
        (FSCTL_SET_SPARSE, 0x900C4),
        (FSCTL_SET_ZERO_DATA, 0x980C8),
        (FSCTL_SET_ZERO_ON_DEALLOCATION, 0x90194),
        (FSCTL_SIS_COPYFILE, 0x90100),
        (FSCTL_WRITE_USN_CLOSE_RECORD, 0x900EF),
    ];
    for (got, want) in table {
        assert_eq!(got, want);
    }
    // MS-RDPEFS 2.2.3.3.5 lists exactly these (the other two names it lists have no number in the
    // table as read).
    let listed: Vec<u32> = table.iter().map(|t| t.1).collect();
    assert_eq!(listed, fsctl::LISTED_BY_RDPEFS);
    assert_eq!(
        (
            COMPRESSION_FORMAT_NONE,
            COMPRESSION_FORMAT_DEFAULT,
            COMPRESSION_FORMAT_LZNT1
        ),
        (0, 1, 2)
    );
}

// ----------------------------------------------------------------------------------------------
// Request and reply bodies.
// ----------------------------------------------------------------------------------------------

fn type1_octets() -> Vec<u8> {
    let mut v = Vec::new();
    for n in 1u8..=4 {
        v.extend_from_slice(&[n; 16]);
    }
    v
}

#[test]
fn typed_fsctl_bodies() {
    use fsctl::code::*;
    let dec = |c: u32, input: &[u8]| FsctlRequest::decode(c, input);

    // No input at all.
    for (c, want) in [
        (
            FSCTL_CREATE_OR_GET_OBJECT_ID,
            FsctlRequest::CreateOrGetObjectId,
        ),
        (FSCTL_DELETE_OBJECT_ID, FsctlRequest::DeleteObjectId),
        (FSCTL_GET_OBJECT_ID, FsctlRequest::GetObjectId),
        (FSCTL_GET_COMPRESSION, FsctlRequest::GetCompression),
        (
            FSCTL_SET_ZERO_ON_DEALLOCATION,
            FsctlRequest::SetZeroOnDeallocation,
        ),
        (FSCTL_RECALL_FILE, FsctlRequest::RecallFile),
    ] {
        assert_eq!(dec(c, &[]).unwrap(), want);
        assert_eq!(want.control_code(), c);
        assert_eq!(want.encode_input().unwrap(), Vec::<u8>::new());
    }

    // Compression: 2.3.67, two octets, 0, 1 or 2.
    assert_eq!(
        dec(FSCTL_SET_COMPRESSION, &hex("0200")).unwrap(),
        FsctlRequest::SetCompression(2)
    );
    assert_eq!(
        dec(FSCTL_SET_COMPRESSION, &hex("0000")).unwrap(),
        FsctlRequest::SetCompression(0)
    );
    assert_eq!(
        dec(FSCTL_SET_COMPRESSION, &hex("0100")).unwrap(),
        FsctlRequest::SetCompression(1)
    );
    assert_eq!(
        dec(FSCTL_SET_COMPRESSION, &hex("0300")),
        Err(Error::Invalid("compression state"))
    );
    assert_eq!(
        dec(FSCTL_SET_COMPRESSION, &hex("02")),
        Err(Error::Truncated)
    );
    assert_eq!(
        FsctlRequest::SetCompression(2).encode_input().unwrap(),
        hex("0200")
    );

    // Sparse: no data element is TRUE (2.3.83).
    assert_eq!(
        dec(FSCTL_SET_SPARSE, &[]).unwrap(),
        FsctlRequest::SetSparse(true)
    );
    assert_eq!(
        dec(FSCTL_SET_SPARSE, &hex("00")).unwrap(),
        FsctlRequest::SetSparse(false)
    );
    assert_eq!(
        dec(FSCTL_SET_SPARSE, &hex("01")).unwrap(),
        FsctlRequest::SetSparse(true)
    );
    assert_eq!(
        FsctlRequest::SetSparse(false).encode_input().unwrap(),
        hex("00")
    );

    // Zero data (2.3.85): FileOffset then BeyondFinalZero, signed 64-bit, both at least 0.
    let zd = hex("0010000000000000 0030000000000000");
    assert_eq!(
        dec(FSCTL_SET_ZERO_DATA, &zd).unwrap(),
        FsctlRequest::SetZeroData {
            file_offset: 0x1000,
            beyond_final_zero: 0x3000
        }
    );
    assert_eq!(
        FsctlRequest::SetZeroData {
            file_offset: 0x1000,
            beyond_final_zero: 0x3000
        }
        .encode_input()
        .unwrap(),
        zd
    );
    assert!(
        dec(
            FSCTL_SET_ZERO_DATA,
            &hex("ffffffffffffffff 0030000000000000")
        )
        .is_err()
    );
    assert!(
        dec(
            FSCTL_SET_ZERO_DATA,
            &hex("0010000000000000 ffffffffffffffff")
        )
        .is_err()
    );
    assert_eq!(dec(FSCTL_SET_ZERO_DATA, &zd[..15]), Err(Error::Truncated));

    // Allocated ranges (2.3.51): FileOffset then Length; the sum must not pass i64::MAX.
    let q = hex("0000000000000000 0001000000000000");
    assert_eq!(
        dec(FSCTL_QUERY_ALLOCATED_RANGES, &q).unwrap(),
        FsctlRequest::QueryAllocatedRanges(AllocatedRange {
            file_offset: 0,
            length: 256
        })
    );
    assert!(
        dec(
            FSCTL_QUERY_ALLOCATED_RANGES,
            &hex("ffffffffffffff7f 0200000000000000")
        )
        .is_err()
    );
    assert!(
        dec(
            FSCTL_QUERY_ALLOCATED_RANGES,
            &hex("0000000000000000 ffffffffffffffff")
        )
        .is_err()
    );
    assert_eq!(
        dec(FSCTL_QUERY_ALLOCATED_RANGES, &q[..8]),
        Err(Error::Truncated)
    );

    // Path name validity (2.3.35): PathNameLength in octets then the UTF-16 name.
    let p = hex("06000000 5c00 4100 6200");
    assert_eq!(
        dec(FSCTL_IS_PATHNAME_VALID, &p).unwrap(),
        FsctlRequest::IsPathnameValid("\\Ab".into())
    );
    assert_eq!(
        FsctlRequest::IsPathnameValid("\\Ab".into())
            .encode_input()
            .unwrap(),
        p
    );
    assert!(
        dec(FSCTL_IS_PATHNAME_VALID, &hex("03000000 5c0041")).is_err(),
        "odd length"
    );
    assert_eq!(
        dec(FSCTL_IS_PATHNAME_VALID, &hex("06000000 5c00")),
        Err(Error::Truncated)
    );
    assert!(
        dec(FSCTL_IS_PATHNAME_VALID, &hex("02000000 00d8")).is_err(),
        "lone surrogate"
    );

    // Pipe wait (2.3.49): Timeout 8, NameLength 4, TimeoutSpecified 1, Padding 1, Name.
    let mut w = hex("3200000000000000 08000000 01 00");
    w.extend_from_slice(&utf16("pipe"));
    let want = FsctlRequest::PipeWait {
        timeout: 0x32,
        timeout_specified: true,
        name: "pipe".into(),
    };
    assert_eq!(dec(FSCTL_PIPE_WAIT, &w).unwrap(), want);
    assert_eq!(want.encode_input().unwrap(), w);
    // A padding octet that is not zero is ignored (the server MUST ignore it).
    w[13] = 0x7f;
    assert_eq!(dec(FSCTL_PIPE_WAIT, &w).unwrap(), want);
    assert_eq!(dec(FSCTL_PIPE_WAIT, &w[..13]), Err(Error::Truncated));
    w.truncate(w.len() - 1);
    assert!(dec(FSCTL_PIPE_WAIT, &w).is_err());

    // Object ids (2.1.3): both types are 64 octets and cannot be told apart on the wire.
    let t1 = type1_octets();
    let FsctlRequest::SetObjectId(b) = dec(FSCTL_SET_OBJECT_ID, &t1).unwrap() else {
        panic!()
    };
    assert_eq!(b.object_id, [1; 16]);
    assert_eq!(b.birth_volume_id(), [2; 16]);
    assert_eq!(b.birth_object_id(), [3; 16]);
    assert_eq!(b.domain_id(), [4; 16]);
    assert_eq!(b.extended_info[..16], [2; 16]);
    assert_eq!(b.encode(), t1);
    assert_eq!(
        b,
        FileObjectIdBuffer::type1([1; 16], [2; 16], [3; 16], [4; 16])
    );
    assert_eq!(dec(FSCTL_SET_OBJECT_ID, &t1[..63]), Err(Error::Truncated));
    let ext = [9u8; 48];
    assert_eq!(
        dec(FSCTL_SET_OBJECT_ID_EXTENDED, &ext).unwrap(),
        FsctlRequest::SetObjectIdExtended(ext)
    );
    assert_eq!(
        dec(FSCTL_SET_OBJECT_ID_EXTENDED, &ext[..47]),
        Err(Error::Truncated)
    );

    // A code that is not typed keeps its octets, whether or not MS-RDPEFS lists it.
    for c in [FSCTL_SET_REPARSE_POINT, FSCTL_PIPE_TRANSCEIVE, 0x1234] {
        assert_eq!(
            dec(c, &[1, 2, 3]).unwrap(),
            FsctlRequest::Other {
                code: c,
                input: vec![1, 2, 3]
            }
        );
        assert_eq!(dec(c, &[1, 2, 3]).unwrap().control_code(), c);
        assert_eq!(
            dec(c, &[1, 2, 3]).unwrap().encode_input().unwrap(),
            [1, 2, 3]
        );
    }

    // Replies.
    assert_eq!(FsctlReply::Compression(2).encode(), hex("0200"));
    assert_eq!(
        FsctlReply::decode(FSCTL_GET_COMPRESSION, &hex("0200")).unwrap(),
        FsctlReply::Compression(2)
    );
    assert_eq!(
        FsctlReply::decode(FSCTL_GET_COMPRESSION, &hex("0000")).unwrap(),
        FsctlReply::Compression(0)
    );
    assert!(
        FsctlReply::decode(FSCTL_GET_COMPRESSION, &hex("0100")).is_err(),
        "DEFAULT is not a reply value"
    );
    assert_eq!(
        FsctlReply::decode(FSCTL_GET_COMPRESSION, &hex("00")),
        Err(Error::Truncated)
    );
    for c in [FSCTL_CREATE_OR_GET_OBJECT_ID, FSCTL_GET_OBJECT_ID] {
        assert_eq!(FsctlReply::decode(c, &t1).unwrap(), FsctlReply::ObjectId(b));
        assert_eq!(FsctlReply::ObjectId(b).encode(), t1);
        assert_eq!(FsctlReply::decode(c, &t1[..10]), Err(Error::Truncated));
    }
    let ranges = hex("0000000000000000 0010000000000000 0030000000000000 0010000000000000");
    let want = FsctlReply::AllocatedRanges(vec![
        AllocatedRange {
            file_offset: 0,
            length: 0x1000,
        },
        AllocatedRange {
            file_offset: 0x3000,
            length: 0x1000,
        },
    ]);
    assert_eq!(
        FsctlReply::decode(FSCTL_QUERY_ALLOCATED_RANGES, &ranges).unwrap(),
        want
    );
    assert_eq!(want.encode(), ranges);
    assert_eq!(
        FsctlReply::decode(FSCTL_QUERY_ALLOCATED_RANGES, &[]).unwrap(),
        FsctlReply::AllocatedRanges(vec![]),
        "zero ranges are a valid answer"
    );
    assert!(FsctlReply::decode(FSCTL_QUERY_ALLOCATED_RANGES, &ranges[..20]).is_err());
    assert!(
        FsctlReply::decode(
            FSCTL_QUERY_ALLOCATED_RANGES,
            &hex("0000000000000000 0000000000000000")
        )
        .is_err(),
        "a reply range has a length above 0"
    );
    assert_eq!(
        FsctlReply::decode(FSCTL_SET_SPARSE, &[]).unwrap(),
        FsctlReply::Empty
    );
    assert_eq!(FsctlReply::Empty.encode(), Vec::<u8>::new());
    assert_eq!(
        FsctlReply::decode(0x1234, &[5]).unwrap(),
        FsctlReply::Raw(vec![5])
    );
    assert_eq!(FsctlReply::Raw(vec![5]).encode(), [5]);
    // No octets in Debug.
    assert!(!format!("{:?}", FsctlReply::Raw(vec![0x53, 0x45])).contains("83"));
}

// ----------------------------------------------------------------------------------------------
// Through the session.
// ----------------------------------------------------------------------------------------------

const DRIVE: u32 = 3;

#[derive(Default)]
struct Fs {
    seen: Vec<FsctlRequest>,
    raw_calls: Vec<(u32, Vec<u8>)>,
    notify: Option<NotifyResult>,
    notify_calls: Vec<(bool, u32)>,
}

impl DriveBackend for Fs {
    type Handle = ();

    fn open(&mut self, _r: &OpenRequest) -> Result<(), NtStatus> {
        Ok(())
    }

    fn close(&mut self, _h: (), _delete: bool) -> Result<(), NtStatus> {
        Ok(())
    }

    fn read(&mut self, _h: &mut (), _o: u64, _l: u32) -> Result<Vec<u8>, NtStatus> {
        Err(NtStatus::NOT_SUPPORTED)
    }

    fn write(&mut self, _h: &mut (), _o: WriteOffset, _d: &[u8]) -> Result<u32, NtStatus> {
        Err(NtStatus::NOT_SUPPORTED)
    }

    fn device_control(
        &mut self,
        _h: &mut (),
        code: u32,
        input: &[u8],
        _max: u32,
    ) -> Result<Vec<u8>, NtStatus> {
        self.raw_calls.push((code, input.to_vec()));
        Ok(input.to_vec())
    }

    fn fsctl(
        &mut self,
        _h: &mut (),
        request: &FsctlRequest,
        raw_input: &[u8],
        max_output: u32,
    ) -> Result<FsctlReply, NtStatus> {
        self.seen.push(request.clone());
        match request {
            FsctlRequest::CreateOrGetObjectId | FsctlRequest::GetObjectId => {
                Ok(FsctlReply::ObjectId(FileObjectIdBuffer::type1(
                    [1; 16], [2; 16], [3; 16], [4; 16],
                )))
            }
            FsctlRequest::GetCompression => Ok(FsctlReply::Compression(2)),
            FsctlRequest::QueryAllocatedRanges(r) => Ok(FsctlReply::AllocatedRanges(vec![*r])),
            FsctlRequest::IsPathnameValid(p) if p.contains('?') => {
                Err(NtStatus::OBJECT_NAME_INVALID)
            }
            FsctlRequest::Other { code, .. } => self
                .device_control(&mut (), *code, raw_input, max_output)
                .map(FsctlReply::Raw),
            _ => Ok(FsctlReply::Empty),
        }
    }

    fn notify_change(
        &mut self,
        _h: &mut (),
        watch_tree: bool,
        filter: u32,
    ) -> Result<NotifyResult, NtStatus> {
        self.notify_calls.push((watch_tree, filter));
        Ok(self.notify.take().unwrap_or(NotifyResult::Pending))
    }
}

fn bring_up(read_only: bool) -> Session<Fs> {
    let mut s = Session::new(
        Fs::default(),
        Policy::default(),
        vec![DriveSpec {
            device_id: DRIVE,
            name: "Share".into(),
            read_only,
        }],
    )
    .unwrap();
    s.receive(
        &Pdu::ServerAnnounce(VersionInfo {
            major: 1,
            minor: 12,
            client_id: 1,
        })
        .encode()
        .unwrap(),
    )
    .unwrap();
    let caps = Capabilities {
        sets: vec![
            CapabilitySet::General(GeneralCaps {
                version: 2,
                os_type: 2,
                os_version: 2,
                protocol_major: 1,
                protocol_minor: 12,
                io_code1: 0xFFFF,
                io_code2: 0,
                extended_pdu: 7,
                extra_flags1: 0,
                extra_flags2: 0,
                special_type_device_cap: 2,
            }),
            CapabilitySet::Drive(2),
        ],
    };
    s.receive(&Pdu::ServerCapability(caps).encode().unwrap())
        .unwrap();
    s.receive(
        &Pdu::ClientIdConfirm(VersionInfo {
            major: 1,
            minor: 12,
            client_id: 1,
        })
        .encode()
        .unwrap(),
    )
    .unwrap();
    s.receive(&hex("72444c55")).unwrap();
    s.receive(
        &Pdu::DeviceReply(DeviceReply {
            device_id: DRIVE,
            result_code: NtStatus::SUCCESS,
        })
        .encode()
        .unwrap(),
    )
    .unwrap();
    s
}

fn send(s: &mut Session<Fs>, id: u32, file: u32, body: RequestBody) -> Output {
    s.receive(
        &IoRequest {
            device_id: DRIVE,
            file_id: file,
            completion_id: id,
            body,
        }
        .encode()
        .unwrap(),
    )
    .unwrap()
}

fn one(o: &Output, kind: CompletionKind) -> IoCompletion {
    assert_eq!(o.send.len(), 1, "{o:?}");
    IoCompletion::decode(&o.send[0], kind).unwrap()
}

fn open(s: &mut Session<Fs>, id: u32) -> u32 {
    // Hand-typed Device Create Request body: access 0x80, no path (a plain open of the root).
    let o = send(
        s,
        id,
        0,
        RequestBody::Create(rdpkit::rdpdr::CreateRequest {
            desired_access: 0x80,
            allocation_size: 0,
            file_attributes: 0,
            shared_access: 7,
            create_disposition: 1,
            create_options: 0,
            path: utf16("\0"),
        }),
    );
    match one(&o, CompletionKind::Create).body {
        CompletionBody::Create { file_id, .. } => file_id,
        b => panic!("{b:?}"),
    }
}

fn ctl(code: u32, input: Vec<u8>, out: u32) -> RequestBody {
    RequestBody::DeviceControl {
        output_buffer_length: out,
        io_control_code: code,
        input,
    }
}

#[test]
fn fsctl_requests_reach_the_backend_typed() {
    use fsctl::code::*;
    let mut s = bring_up(false);
    let f = open(&mut s, 1);

    // A device control request typed by hand: header, DeviceId 3, FileId f, CompletionId 9,
    // IRP_MJ_DEVICE_CONTROL (0x0E), minor 0, OutputBufferLength 64, InputBufferLength 0,
    // IoControlCode 0x900C0 and 20 octets of padding.
    let mut pdu = hex("72445249 03000000");
    pdu.extend_from_slice(&f.to_le_bytes());
    pdu.extend_from_slice(&hex(
        "09000000 0e000000 00000000 40000000 00000000 c0000900",
    ));
    pdu.extend_from_slice(&[0; 20]);
    let o = s.receive(&pdu).unwrap();
    let c = one(&o, CompletionKind::DeviceControl);
    assert_eq!((c.completion_id, c.io_status), (9, NtStatus::SUCCESS));
    assert_eq!(c.body, CompletionBody::DeviceControl(type1_octets()));
    assert_eq!(s.backend().seen, [FsctlRequest::CreateOrGetObjectId]);
    assert!(s.backend().raw_calls.is_empty());

    // GetCompression, the reply is the two octets; an output buffer of one octet is too small.
    let o = send(&mut s, 10, f, ctl(FSCTL_GET_COMPRESSION, vec![], 2));
    assert_eq!(
        one(&o, CompletionKind::DeviceControl).body,
        CompletionBody::DeviceControl(hex("0200"))
    );
    let o = send(&mut s, 11, f, ctl(FSCTL_GET_COMPRESSION, vec![], 1));
    assert_eq!(
        one(&o, CompletionKind::DeviceControl).io_status,
        NtStatus::BUFFER_TOO_SMALL
    );

    // Allocated ranges and a backend failure status.
    let o = send(
        &mut s,
        12,
        f,
        ctl(
            FSCTL_QUERY_ALLOCATED_RANGES,
            hex("1000000000000000 0010000000000000"),
            16,
        ),
    );
    assert_eq!(
        one(&o, CompletionKind::DeviceControl).body,
        CompletionBody::DeviceControl(hex("1000000000000000 0010000000000000"))
    );
    let o = send(
        &mut s,
        13,
        f,
        ctl(FSCTL_IS_PATHNAME_VALID, hex("04000000 3f00 3f00"), 0),
    );
    assert_eq!(
        one(&o, CompletionKind::DeviceControl).io_status,
        NtStatus::OBJECT_NAME_INVALID
    );
    let o = send(
        &mut s,
        14,
        f,
        ctl(FSCTL_IS_PATHNAME_VALID, hex("02000000 4100"), 0),
    );
    assert_eq!(
        one(&o, CompletionKind::DeviceControl).io_status,
        NtStatus::SUCCESS
    );

    // A typed code whose body is wrong is answered at the session; the backend never sees it.
    let before = s.backend().seen.len();
    let o = send(&mut s, 15, f, ctl(FSCTL_SET_COMPRESSION, hex("0900"), 0));
    assert_eq!(
        one(&o, CompletionKind::DeviceControl).io_status,
        NtStatus::INVALID_PARAMETER
    );
    let o = send(&mut s, 16, f, ctl(FSCTL_SET_ZERO_DATA, hex("01"), 0));
    assert_eq!(
        one(&o, CompletionKind::DeviceControl).io_status,
        NtStatus::INVALID_PARAMETER
    );
    assert_eq!(s.backend().seen.len(), before);

    // An untyped code passes through with its octets untouched (the opaque path).
    let o = send(&mut s, 17, f, ctl(0x1234, vec![7, 8, 9], 8));
    assert_eq!(
        one(&o, CompletionKind::DeviceControl).body,
        CompletionBody::DeviceControl(vec![7, 8, 9])
    );
    assert_eq!(s.backend().raw_calls, [(0x1234, vec![7, 8, 9])]);
    // A typed code a backend does not override reaches `device_control` with the octets as sent:
    // an empty SetSparse is not rewritten into one octet.
    let o = send(&mut s, 18, f, ctl(FSCTL_SET_SPARSE, vec![], 4));
    assert_eq!(
        one(&o, CompletionKind::DeviceControl).io_status,
        NtStatus::SUCCESS
    );
    assert_eq!(
        s.backend().seen.last(),
        Some(&FsctlRequest::SetSparse(true))
    );
}

#[test]
fn read_only_drives_serve_only_the_queries() {
    use fsctl::code::*;
    let mut s = bring_up(true);
    let f = open(&mut s, 1);
    let status = |s: &mut Session<Fs>, id, body| {
        one(&send(s, id, f, body), CompletionKind::DeviceControl).io_status
    };
    for (id, c, input) in [
        (10, FSCTL_GET_OBJECT_ID, vec![]),
        (11, FSCTL_GET_COMPRESSION, vec![]),
        (
            12,
            FSCTL_QUERY_ALLOCATED_RANGES,
            hex("0000000000000000 0010000000000000"),
        ),
        (13, FSCTL_IS_PATHNAME_VALID, hex("02000000 4100")),
    ] {
        assert_eq!(
            status(&mut s, id, ctl(c, input, 64)),
            NtStatus::SUCCESS,
            "{c:#x}"
        );
    }
    let served = s.backend().seen.len();
    assert_eq!(served, 4);
    for (id, c, input) in [
        (20, FSCTL_CREATE_OR_GET_OBJECT_ID, vec![]),
        (21, FSCTL_DELETE_OBJECT_ID, vec![]),
        (22, FSCTL_SET_OBJECT_ID, type1_octets()),
        (23, FSCTL_SET_COMPRESSION, hex("0200")),
        (24, FSCTL_SET_SPARSE, vec![]),
        (
            25,
            FSCTL_SET_ZERO_DATA,
            hex("0000000000000000 0010000000000000"),
        ),
        (26, FSCTL_SET_ZERO_ON_DEALLOCATION, vec![]),
        (27, FSCTL_SET_REPARSE_POINT, vec![1]),
        (28, 0x1234, vec![1]),
        (29, FSCTL_PIPE_WAIT, vec![0; 14]),
    ] {
        assert_eq!(
            status(&mut s, id, ctl(c, input, 64)),
            NtStatus::ACCESS_DENIED,
            "{c:#x}"
        );
    }
    assert_eq!(
        s.backend().seen.len(),
        served,
        "the backend saw none of them"
    );
    assert!(s.backend().raw_calls.is_empty());
}

// ----------------------------------------------------------------------------------------------
// Directory change notifications.
// ----------------------------------------------------------------------------------------------

#[test]
fn notify_change_buffers_are_typed() {
    // The twelve filter bits of MS-SMB2 2.2.35, typed by hand.
    use notify::filter::*;
    let bits = [
        (FILE_NOTIFY_CHANGE_FILE_NAME, 0x001),
        (FILE_NOTIFY_CHANGE_DIR_NAME, 0x002),
        (FILE_NOTIFY_CHANGE_ATTRIBUTES, 0x004),
        (FILE_NOTIFY_CHANGE_SIZE, 0x008),
        (FILE_NOTIFY_CHANGE_LAST_WRITE, 0x010),
        (FILE_NOTIFY_CHANGE_LAST_ACCESS, 0x020),
        (FILE_NOTIFY_CHANGE_CREATION, 0x040),
        (FILE_NOTIFY_CHANGE_EA, 0x080),
        (FILE_NOTIFY_CHANGE_SECURITY, 0x100),
        (FILE_NOTIFY_CHANGE_STREAM_NAME, 0x200),
        (FILE_NOTIFY_CHANGE_STREAM_SIZE, 0x400),
        (FILE_NOTIFY_CHANGE_STREAM_WRITE, 0x800),
    ];
    for (got, want) in bits {
        assert_eq!(got, want);
        assert!(notify::filter_is_valid(got));
    }
    assert_eq!(ALL, 0xFFF);
    assert!(notify::filter_is_valid(0x17));
    assert!(notify::filter_is_valid(ALL));
    assert!(!notify::filter_is_valid(0));
    assert!(!notify::filter_is_valid(0x1000));
    assert!(!notify::filter_is_valid(0x8000_0001));

    // Actions, 2.7.1.
    for (v, a) in [
        (1, FileAction::Added),
        (2, FileAction::Removed),
        (3, FileAction::Modified),
        (4, FileAction::RenamedOldName),
        (5, FileAction::RenamedNewName),
        (6, FileAction::AddedStream),
        (7, FileAction::RemovedStream),
        (8, FileAction::ModifiedStream),
        (9, FileAction::RemovedByDelete),
        (10, FileAction::IdNotTunnelled),
        (11, FileAction::TunnelledIdCollision),
    ] {
        assert_eq!(FileAction::from_value(v), Some(a));
        assert_eq!(a.value(), v);
    }
    assert_eq!(FileAction::from_value(0), None);
    assert_eq!(FileAction::from_value(12), None);

    // Two records: "a" (2 octets of name, padded to 16) then "bc" (4 octets, 16).
    let buf = hex("10000000 01000000 02000000 6100 0000   00000000 05000000 04000000 6200 6300");
    let want = vec![
        FileNotifyInformation {
            action: FileAction::Added,
            file_name: "a".into(),
        },
        FileNotifyInformation {
            action: FileAction::RenamedNewName,
            file_name: "bc".into(),
        },
    ];
    assert_eq!(FileNotifyInformation::decode_buffer(&buf, 8).unwrap(), want);
    assert_eq!(FileNotifyInformation::encode_buffer(&want).unwrap(), buf);
    // A name whose length leaves two octets of padding, and a record with an empty name.
    let one = vec![FileNotifyInformation {
        action: FileAction::Modified,
        file_name: "x".into(),
    }];
    assert_eq!(
        FileNotifyInformation::encode_buffer(&one).unwrap(),
        hex("00000000 03000000 02000000 7800 0000")
    );
    let e = vec![FileNotifyInformation {
        action: FileAction::Removed,
        file_name: String::new(),
    }];
    assert_eq!(
        FileNotifyInformation::encode_buffer(&e).unwrap(),
        hex("00000000 02000000 00000000")
    );
    // Non-BMP names are surrogate pairs: 4 octets.
    let n = vec![FileNotifyInformation {
        action: FileAction::Added,
        file_name: "\u{1F600}".into(),
    }];
    let enc = FileNotifyInformation::encode_buffer(&n).unwrap();
    assert_eq!(enc, hex("00000000 01000000 04000000 3dd8 00de"));
    assert_eq!(FileNotifyInformation::decode_buffer(&enc, 1).unwrap(), n);
    // The last record needs no padding when read.
    assert_eq!(
        FileNotifyInformation::decode_buffer(&hex("00000000 03000000 02000000 7800"), 1).unwrap(),
        one
    );
    assert_eq!(
        FileNotifyInformation::decode_buffer(&[], 1).unwrap(),
        vec![]
    );
    assert_eq!(
        FileNotifyInformation::encode_buffer(&[]).unwrap(),
        Vec::<u8>::new()
    );

    // Hostile buffers.
    let bad = |h: &str| FileNotifyInformation::decode_buffer(&hex(h), 8);
    assert_eq!(bad("00000000 01000000"), Err(Error::Truncated));
    assert_eq!(
        bad("00000000 01000000 04000000 6100"),
        Err(Error::Truncated),
        "name past the end"
    );
    assert_eq!(
        bad("00000000 0c000000 00000000"),
        Err(Error::Invalid("file notify action"))
    );
    assert_eq!(
        bad("00000000 00000000 00000000"),
        Err(Error::Invalid("file notify action"))
    );
    assert_eq!(
        bad("00000000 01000000 01000000 6100"),
        Err(Error::Invalid("UTF-16 field of odd length"))
    );
    assert!(
        bad("00000000 01000000 02000000 00d8").is_err(),
        "lone surrogate"
    );
    // NextEntryOffset not a multiple of four, too small for its own record, or leading nowhere.
    assert_eq!(
        bad("0d000000 01000000 00000000 00000000 00"),
        Err(Error::Invalid("NextEntryOffset"))
    );
    assert_eq!(
        bad("08000000 01000000 02000000 6100 0000"),
        Err(Error::Invalid("NextEntryOffset"))
    );
    assert_eq!(
        bad("0c000000 01000000 00000000"),
        Err(Error::Truncated),
        "next record missing"
    );
    assert_eq!(
        bad("10000000 01000000 02000000 6100 0000"),
        Err(Error::Truncated)
    );
    // A chain longer than the caller allows.
    assert_eq!(
        FileNotifyInformation::decode_buffer(&buf, 1),
        Err(Error::TooLong("notify records"))
    );
    let mut many = Vec::new();
    for _ in 0..5 {
        many.extend_from_slice(&hex("0c000000 03000000 00000000"));
    }
    many.extend_from_slice(&hex("00000000 03000000 00000000"));
    assert_eq!(
        FileNotifyInformation::decode_buffer(&many, 6)
            .unwrap()
            .len(),
        6
    );
    assert_eq!(
        FileNotifyInformation::decode_buffer(&many, 5),
        Err(Error::TooLong("notify records"))
    );

    // The completion body reads its records; another body is refused.
    assert_eq!(
        CompletionBody::NotifyChangeDirectory(buf.clone())
            .notify_changes(8)
            .unwrap(),
        want
    );
    assert_eq!(
        CompletionBody::NotifyChangeDirectory(buf.clone()).notify_changes(1),
        Err(Error::TooLong("notify records")),
        "the caller's bound reaches the decoder"
    );
    assert!(CompletionBody::Close.notify_changes(8).is_err());
    assert_eq!(
        CompletionBody::NotifyChangeDirectory(vec![])
            .notify_changes(8)
            .unwrap(),
        vec![]
    );
}

fn notify_body(filter: u32) -> RequestBody {
    RequestBody::NotifyChangeDirectory {
        watch_tree: true,
        completion_filter: filter,
    }
}

#[test]
fn notify_requests_are_checked_and_completed_with_records() {
    let mut s = bring_up(false);
    let f = open(&mut s, 1);

    // An invalid filter never reaches the backend.
    for (id, filter) in [(2, 0), (3, 0x1000), (4, 0xFFFF_FFFF)] {
        let o = send(&mut s, id, f, notify_body(filter));
        let c = one(&o, CompletionKind::NotifyChangeDirectory);
        assert_eq!(c.io_status, NtStatus::INVALID_PARAMETER);
        assert_eq!(c.body, CompletionBody::NotifyChangeDirectory(vec![]));
    }
    assert!(s.backend().notify_calls.is_empty());

    // Hand-typed request: WatchTree 1, CompletionFilter 0x17, 27 octets of padding.
    let mut pdu = hex("72445249 03000000");
    pdu.extend_from_slice(&f.to_le_bytes());
    pdu.extend_from_slice(&hex("05000000 0c000000 02000000 01 17000000"));
    pdu.extend_from_slice(&[0; 27]);
    let o = s.receive(&pdu).unwrap();
    assert!(o.send.is_empty());
    assert_eq!(
        o.events,
        [Event::NotifyPending {
            device_id: DRIVE,
            completion_id: 5
        }]
    );
    assert_eq!(s.backend().notify_calls, [(true, 0x17)]);

    // The caller completes it with records: the completion carries the encoded array.
    let changes = [
        FileNotifyInformation {
            action: FileAction::Added,
            file_name: "new.txt".into(),
        },
        FileNotifyInformation {
            action: FileAction::Modified,
            file_name: "dir\\a".into(),
        },
    ];
    let o = s.complete_notify_changes(DRIVE, 5, &changes).unwrap();
    let c = one(&o, CompletionKind::NotifyChangeDirectory);
    assert_eq!((c.completion_id, c.io_status), (5, NtStatus::SUCCESS));
    assert_eq!(c.body.notify_changes(8).unwrap(), changes);
    let CompletionBody::NotifyChangeDirectory(b) = &c.body else {
        panic!()
    };
    assert_eq!(b, &FileNotifyInformation::encode_buffer(&changes).unwrap());
    assert_eq!(s.pending_requests(), 0);
    assert!(matches!(
        s.complete_notify_changes(DRIVE, 5, &changes),
        Err(SessionError::NotAvailable(_))
    ));

    // A backend that already knows the changes answers at once.
    s.backend_mut().notify = Some(NotifyResult::Changes(changes.to_vec()));
    let o = send(
        &mut s,
        6,
        f,
        notify_body(notify::filter::FILE_NOTIFY_CHANGE_FILE_NAME),
    );
    let c = one(&o, CompletionKind::NotifyChangeDirectory);
    assert_eq!(c.io_status, NtStatus::SUCCESS);
    assert_eq!(c.body.notify_changes(8).unwrap(), changes);
    assert_eq!(s.pending_requests(), 0);

    // A close cancels a pending notification with an empty buffer (2.2.3.4.11).
    let o = send(&mut s, 7, f, notify_body(0x1));
    assert!(o.send.is_empty());
    let o = send(&mut s, 8, f, RequestBody::Close);
    assert_eq!(o.send.len(), 2);
    let c = IoCompletion::decode(&o.send[0], CompletionKind::NotifyChangeDirectory).unwrap();
    assert_eq!((c.completion_id, c.io_status), (7, NtStatus::CANCELLED));
    assert_eq!(c.body.notify_changes(8).unwrap(), vec![]);

    // An unknown completion id leaves the pending request alone.
    let f = open(&mut s, 9);
    let _ = send(&mut s, 10, f, notify_body(0x1));
    assert_eq!(s.pending_requests(), 1);
    assert_eq!(
        s.complete_notify_changes(DRIVE, 99, &changes).map(|_| ()),
        Err(SessionError::NotAvailable("pending request"))
    );
    assert_eq!(s.pending_requests(), 1);
}

#[test]
#[ignore = "not implemented: the MS-FSCC 2.3 structures of the remaining FSCTLs, and the security, cleanup, flush and shutdown requests"]
fn remaining_fsctl_structures() {
    unimplemented!("those codes pass through as FsctlRequest::Other with their octets");
}
