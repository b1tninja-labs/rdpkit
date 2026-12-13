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
use rdpkit::rdpdr::fsctl::{
    self, AllocatedRange, Extent, FatStatistics, FileObjectIdBuffer, FilesystemStatistics,
    FsctlReply, FsctlRequest, MountPoint, NtfsStatistics, NtfsVolumeData, PipeData,
    RemoteLinkTracking, ReparseData, RetrievalPointers, Sid, SisCopyFile, Statistics, SymbolicLink,
    TargetLinkTracking, UsnFileIds, UsnRecord, UsnVersions,
};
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
    for c in [FSCTL_LMR_SET_LINK_TRACKING_INFORMATION, 0x1234] {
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
        (27, FSCTL_SET_REPARSE_POINT, hex("030000a0 0000 0000")),
        (30, FSCTL_DELETE_REPARSE_POINT, hex("030000a0 0000 0000")),
        (31, FSCTL_WRITE_USN_CLOSE_RECORD, vec![]),
        (32, FSCTL_SET_ENCRYPTION, hex("01000000 00 000000")),
        (
            33,
            FSCTL_SIS_COPYFILE,
            hex("04000000 04000000 00000000 61000000 62000000"),
        ),
        (34, FSCTL_PIPE_TRANSCEIVE, vec![1]),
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
#[ignore = "not implemented: not defined by the specifications read - the security, cleanup, flush and shutdown requests, the link tracking form and two unnumbered FSCTLs"]
fn remaining_fsctl_structures() {
    unimplemented!("those codes pass through as FsctlRequest::Other with their octets");
}

// ----------------------------------------------------------------------------------------------
// The structures of the other requests and replies. Vectors are typed by hand from the MS-FSCC
// field tables; the only number the specification works out itself is the statistics size of
// MS-FSCC 2.3.12.1.
// ----------------------------------------------------------------------------------------------

/// Decode `octets` as the request of `code`, compare, and write it back.
fn request_is(code: u32, octets: &[u8], want: &FsctlRequest) {
    assert_eq!(&FsctlRequest::decode(code, octets).unwrap(), want);
    assert_eq!(want.control_code(), code);
    assert_eq!(want.encode_input().unwrap(), octets);
}

fn reply_is(code: u32, octets: &[u8], want: &FsctlReply) {
    assert_eq!(&FsctlReply::decode(code, octets).unwrap(), want);
    assert_eq!(want.encode(), octets);
}

/// Every shorter prefix of a request is refused.
fn request_prefixes_fail(code: u32, octets: &[u8], from: usize) {
    for n in from..octets.len() {
        assert!(
            FsctlRequest::decode(code, &octets[..n]).is_err(),
            "{code:#x} accepted {n} octets"
        );
    }
}

fn reply_prefixes_fail(code: u32, octets: &[u8], from: usize) {
    for n in from..octets.len() {
        assert!(
            FsctlReply::decode(code, &octets[..n]).is_err(),
            "{code:#x} accepted {n} octets"
        );
    }
}

#[test]
fn requests_without_input() {
    use fsctl::code::*;
    for (code, want) in [
        (FSCTL_GET_REPARSE_POINT, FsctlRequest::GetReparsePoint),
        (
            FSCTL_FILESYSTEM_GET_STATISTICS,
            FsctlRequest::FilesystemGetStatistics,
        ),
        (FSCTL_GET_NTFS_VOLUME_DATA, FsctlRequest::GetNtfsVolumeData),
        (
            FSCTL_WRITE_USN_CLOSE_RECORD,
            FsctlRequest::WriteUsnCloseRecord,
        ),
    ] {
        request_is(code, &[], &want);
    }
}

#[test]
fn reparse_point_buffers() {
    use fsctl::code::*;
    // A symbolic link: substitute name "a", print name "bc", relative.
    let link = hex("0c0000a0 1200 0000  0000 0200 0200 0400  01000000  6100 62006300");
    let data = ReparseData::decode(&link).unwrap();
    assert_eq!(data.tag(), IO_REPARSE_TAG_SYMLINK);
    assert_eq!(data.guid(), None);
    let want = SymbolicLink {
        substitute_name: "a".into(),
        print_name: "bc".into(),
        relative: true,
    };
    assert_eq!(data.symbolic_link().unwrap(), want);
    assert_eq!(want.to_reparse().unwrap(), data);
    assert_eq!(data.encode(), link);
    assert!(data.mount_point().is_err(), "another tag");
    request_is(
        FSCTL_SET_REPARSE_POINT,
        &link,
        &FsctlRequest::SetReparsePoint(data.clone()),
    );
    reply_is(
        FSCTL_GET_REPARSE_POINT,
        &link,
        &FsctlReply::ReparsePoint(data),
    );
    request_prefixes_fail(FSCTL_SET_REPARSE_POINT, &link, 0);
    reply_prefixes_fail(FSCTL_GET_REPARSE_POINT, &link, 0);
    let mut long = link.clone();
    long.push(0);
    assert!(FsctlReply::decode(FSCTL_GET_REPARSE_POINT, &long).is_err());

    // The names may come in either order, with terminators the lengths do not count.
    let swapped = hex("030000a0 1200 0000  0600 0200 0000 0400  62006300 0000 6100 0000");
    let mount = ReparseData::decode(&swapped)
        .unwrap()
        .mount_point()
        .unwrap();
    assert_eq!(
        mount,
        MountPoint {
            substitute_name: "a".into(),
            print_name: "bc".into()
        }
    );
    assert_eq!(
        mount.to_reparse().unwrap().encode(),
        hex("030000a0 0e00 0000  0000 0200 0200 0400  6100 62006300")
    );
    // A name past the buffer, at an odd offset, or of odd length; unknown symlink flags.
    for bad in [
        "030000a0 0a00 0000 0000 0400 0000 0000 6100",
        "030000a0 0c00 0000 0100 0200 0000 0000 00610000",
        "030000a0 0a00 0000 0000 0100 0000 0000 6100",
    ] {
        let d = ReparseData::decode(&hex(bad)).unwrap();
        assert!(d.mount_point().is_err(), "{bad}");
    }
    let flags =
        ReparseData::decode(&hex("0c0000a0 0c00 0000 0000 0000 0000 0000 02000000")).unwrap();
    assert_eq!(
        flags.symbolic_link(),
        Err(Error::Invalid("symbolic link flags"))
    );

    // A tag with the high bit clear carries a GUID that ReparseDataLength does not count.
    let third = hex("42000000 0200 0000 000102030405060708090a0b0c0d0e0f aabb");
    let guid = core::array::from_fn(|i| u8::try_from(i).unwrap());
    let want = ReparseData::new(0x42, Some(guid), vec![0xaa, 0xbb]).unwrap();
    assert_eq!(ReparseData::decode(&third).unwrap(), want);
    assert_eq!(want.encode(), third);
    assert!(ReparseData::new(0x42, None, vec![]).is_err());
    assert!(ReparseData::new(IO_REPARSE_TAG_SYMLINK, Some(guid), vec![]).is_err());
    assert_eq!(
        ReparseData::new(IO_REPARSE_TAG_SYMLINK, None, vec![0; 0x1_0000]),
        Err(Error::TooLong("reparse data"))
    );

    // Delete carries the header (and GUID) alone.
    let empty = hex("030000a0 0000 0000");
    request_is(
        FSCTL_DELETE_REPARSE_POINT,
        &empty,
        &FsctlRequest::DeleteReparsePoint(ReparseData::decode(&empty).unwrap()),
    );
    assert_eq!(
        FsctlRequest::decode(FSCTL_DELETE_REPARSE_POINT, &third),
        Err(Error::Invalid("reparse data on delete"))
    );
}

#[test]
fn usn_and_retrieval_pointers() {
    use fsctl::code::*;
    // The request's versions are optional.
    request_is(
        FSCTL_READ_FILE_USN_DATA,
        &[],
        &FsctlRequest::ReadFileUsnData(None),
    );
    let v = hex("0200 0300");
    request_is(
        FSCTL_READ_FILE_USN_DATA,
        &v,
        &FsctlRequest::ReadFileUsnData(Some(UsnVersions {
            min_major_version: 2,
            max_major_version: 3,
        })),
    );
    request_prefixes_fail(FSCTL_READ_FILE_USN_DATA, &v, 1);

    // USN_RECORD_V2, 60 fixed octets and the name "ab".
    let v2 = hex("40000000 0200 0000 \
         1100000000000000 2200000000000000 \
         3300000000000000 4400000000000000 \
         55000000 66000000 77000000 88000000 \
         0400 3c00 61006200");
    let mut want = UsnRecord::new(
        UsnFileIds::V2 {
            file: 0x11,
            parent: 0x22,
        },
        "ab",
    )
    .unwrap();
    (want.usn, want.time_stamp) = (0x33, 0x44);
    (want.reason, want.source_info) = (0x55, 0x66);
    (want.security_id, want.file_attributes) = (0x77, 0x88);
    assert_eq!(want.file_name(), "ab");
    reply_is(
        FSCTL_READ_FILE_USN_DATA,
        &v2,
        &FsctlReply::UsnRecord(want.clone()),
    );
    reply_prefixes_fail(FSCTL_READ_FILE_USN_DATA, &v2, 0);

    // USN_RECORD_V3 has 128-bit ids: 76 fixed octets.
    let v3 = hex("4e000000 0300 0000 \
         01010101010101010101010101010101 02020202020202020202020202020202 \
         0000000000000000 0000000000000000 \
         00000000 00000000 00000000 00000000 \
         0200 4c00 7800");
    let want = UsnRecord::new(
        UsnFileIds::V3 {
            file: [1; 16],
            parent: [2; 16],
        },
        "x",
    )
    .unwrap();
    reply_is(FSCTL_READ_FILE_USN_DATA, &v3, &FsctlReply::UsnRecord(want));
    reply_prefixes_fail(FSCTL_READ_FILE_USN_DATA, &v3, 0);

    let changed = |at: usize, to: u8| {
        let mut b = v2.clone();
        b[at] = to;
        FsctlReply::decode(FSCTL_READ_FILE_USN_DATA, &b)
    };
    assert_eq!(changed(0, 0x42), Err(Error::Invalid("USN record length")));
    assert_eq!(changed(4, 4), Err(Error::Invalid("USN major version")));
    assert_eq!(changed(6, 1), Err(Error::Invalid("USN minor version")));
    assert_eq!(changed(31, 0x80), Err(Error::Invalid("negative USN")));
    assert_eq!(
        changed(58, 0x3a),
        Err(Error::Invalid("USN file name offset"))
    );
    assert_eq!(changed(56, 6), Err(Error::Truncated), "name past the end");

    // WRITE_USN_CLOSE_RECORD answers with one USN.
    reply_is(
        FSCTL_WRITE_USN_CLOSE_RECORD,
        &hex("3930000000000000"),
        &FsctlReply::Usn(12345),
    );
    reply_prefixes_fail(FSCTL_WRITE_USN_CLOSE_RECORD, &[0; 8], 0);
    assert!(FsctlReply::decode(FSCTL_WRITE_USN_CLOSE_RECORD, &[0xff; 8]).is_err());

    // Retrieval pointers.
    let start = hex("1000000000000000");
    request_is(
        FSCTL_GET_RETRIEVAL_POINTERS,
        &start,
        &FsctlRequest::GetRetrievalPointers { starting_vcn: 16 },
    );
    request_prefixes_fail(FSCTL_GET_RETRIEVAL_POINTERS, &start, 0);
    assert!(FsctlRequest::decode(FSCTL_GET_RETRIEVAL_POINTERS, &[0xff; 8]).is_err());
    let out = hex("02000000 00000000 0000000000000000 \
         0400000000000000 6400000000000000 \
         0800000000000000 ffffffffffffffff");
    let want = FsctlReply::RetrievalPointers(RetrievalPointers {
        starting_vcn: 0,
        extents: vec![
            Extent {
                next_vcn: 4,
                lcn: 100,
            },
            Extent {
                next_vcn: 8,
                lcn: -1,
            },
        ],
    });
    reply_is(FSCTL_GET_RETRIEVAL_POINTERS, &out, &want);
    reply_prefixes_fail(FSCTL_GET_RETRIEVAL_POINTERS, &out, 0);
    // A forged count is refused before anything is allocated for it.
    let mut forged = out.clone();
    forged[..4].fill(0xff);
    assert_eq!(
        FsctlReply::decode(FSCTL_GET_RETRIEVAL_POINTERS, &forged),
        Err(Error::Truncated)
    );
    let mut fewer = out;
    fewer[0] = 1;
    assert!(FsctlReply::decode(FSCTL_GET_RETRIEVAL_POINTERS, &fewer).is_err());
}

#[test]
fn ntfs_volume_data_is_96_octets_in_field_order() {
    use fsctl::code::FSCTL_GET_NTFS_VOLUME_DATA as CODE;
    let octets = hex("0100000000000000 0200000000000000 0300000000000000 \
         0400000000000000 0500000000000000 \
         06000000 07000000 08000000 09000000 \
         0a00000000000000 0b00000000000000 0c00000000000000 \
         0d00000000000000 0e00000000000000");
    let want = NtfsVolumeData {
        volume_serial_number: 1,
        number_sectors: 2,
        total_clusters: 3,
        free_clusters: 4,
        total_reserved: 5,
        bytes_per_sector: 6,
        bytes_per_cluster: 7,
        bytes_per_file_record_segment: 8,
        clusters_per_file_record_segment: 9,
        mft_valid_data_length: 10,
        mft_start_lcn: 11,
        mft2_start_lcn: 12,
        mft_zone_start: 13,
        mft_zone_end: 14,
    };
    assert_eq!(octets.len(), NtfsVolumeData::LEN);
    reply_is(CODE, &octets, &FsctlReply::NtfsVolumeData(want));
    reply_prefixes_fail(CODE, &octets, 0);
}

/// An `NTFS_STATISTICS` whose 16-bit word at every even offset holds that offset, the three
/// padding words 0.
fn ntfs_words() -> Vec<u8> {
    (0u16..212)
        .step_by(2)
        .flat_map(|at| {
            let word = if [38, 62, 138].contains(&at) { 0 } else { at };
            word.to_le_bytes()
        })
        .collect()
}

#[test]
fn file_system_statistics() {
    use fsctl::code::*;
    // The sizes MS-FSCC 2.3.12.1 works its example with.
    assert_eq!(FilesystemStatistics::LEN + 8, 0x38);
    assert_eq!(NtfsStatistics::LEN, 0xD4);
    assert_eq!(FatStatistics::LEN, 36);

    // One NTFS processor: the header at 0, NTFS_STATISTICS at 64, padded to 320.
    let mut one = hex("0100 0100 40010000");
    for n in 1u32..=12 {
        one.extend_from_slice(&n.to_le_bytes());
    }
    one.resize(64, 0);
    one.extend_from_slice(&ntfs_words());
    one.resize(320, 0);
    let reply = FsctlReply::decode(FSCTL_FILESYSTEM_GET_STATISTICS, &one).unwrap();
    assert_eq!(reply.encode(), one);
    let FsctlReply::Statistics(Statistics::Ntfs(entries)) = &reply else {
        panic!("{reply:?}")
    };
    let (common, ntfs) = entries[0];
    assert_eq!(
        (common.user_file_reads, common.meta_data_disk_writes),
        (1, 12)
    );
    let pair = |at: u32| at | ((at + 2) << 16);
    assert_eq!(ntfs.log_file_full_exceptions, pair(0));
    assert_eq!(ntfs.mft_write_bytes, pair(20));
    assert_eq!(ntfs.mft_writes_user_level.write, 24);
    assert_eq!(ntfs.mft_writes_user_level.flush, 30);
    assert_eq!(ntfs.mft_writes_user_request, 36);
    assert_eq!(ntfs.mft2_writes, pair(40));
    assert_eq!(ntfs.mft2_writes_user_request, 60);
    assert_eq!(ntfs.root_index_reads, pair(64));
    assert_eq!(ntfs.bitmap_write_bytes, pair(92));
    assert_eq!(ntfs.bitmap_writes_user_level.set_info, 106);
    assert_eq!(ntfs.mft_bitmap_reads, pair(108));
    assert_eq!(ntfs.mft_bitmap_writes_user_level.flush, 136);
    assert_eq!(ntfs.user_index_reads, pair(140));
    assert_eq!(ntfs.log_file_write_bytes, pair(168));
    assert_eq!(ntfs.allocate.calls, pair(172));
    assert_eq!(ntfs.allocate.cache_miss_clusters, pair(208));
    reply_prefixes_fail(FSCTL_FILESYSTEM_GET_STATISTICS, &one, 0);

    // Two processors need 0x280 octets, and each says so.
    let two = FsctlReply::Statistics(Statistics::Ntfs(vec![entries[0]; 2])).encode();
    assert_eq!(two.len(), 0x280);
    assert_eq!(two[4..8], 0x280u32.to_le_bytes());
    assert_eq!(two[320 + 4..320 + 8], 0x280u32.to_le_bytes());

    // FAT and exFAT: 36 octets padded to 64. ReFS has the generic structure alone.
    let fat = (
        FilesystemStatistics::default(),
        FatStatistics {
            create_hits: 1,
            non_cached_disk_writes: 9,
            ..FatStatistics::default()
        },
    );
    for (kind, value) in [
        (2u8, Statistics::Fat(vec![fat])),
        (3, Statistics::ExFat(vec![fat])),
        (4, Statistics::Refs(vec![FilesystemStatistics::default()])),
    ] {
        let octets = FsctlReply::Statistics(value.clone()).encode();
        assert_eq!(octets.len(), if kind == 4 { 64 } else { 128 });
        assert_eq!(octets[..4], [kind, 0, 1, 0]);
        if kind != 4 {
            assert_eq!(
                (octets[64], octets[96], octets[100]),
                (1, 9, 0),
                "the FAT counters start at 64"
            );
        }
        reply_is(
            FSCTL_FILESYSTEM_GET_STATISTICS,
            &octets,
            &FsctlReply::Statistics(value),
        );
    }

    // An unknown type, another version, a type that changes between processors.
    for (at, to) in [(0, 5), (0, 0), (2, 2), (320, 2)] {
        let mut b = two.clone();
        b[at] = to;
        assert!(
            FsctlReply::decode(FSCTL_FILESYSTEM_GET_STATISTICS, &b).is_err(),
            "octet {at} = {to}"
        );
    }
}

#[test]
fn find_files_by_sid() {
    use fsctl::code::*;
    // Restart, then S-1-5-32-544.
    let req = hex("01000000 01 02 000000000005 20000000 20020000");
    let sid = Sid::new([0, 0, 0, 0, 0, 5], vec![32, 544]).unwrap();
    request_is(
        FSCTL_FIND_FILES_BY_SID,
        &req,
        &FsctlRequest::FindFilesBySid {
            restart: true,
            sid: sid.clone(),
        },
    );
    assert_eq!(sid.sub_authorities(), [32, 544]);
    assert_eq!(sid.identifier_authority(), [0, 0, 0, 0, 0, 5]);
    request_prefixes_fail(FSCTL_FIND_FILES_BY_SID, &req, 0);
    for (at, to, what) in [
        (0, 2, "restart value"),
        (4, 2, "SID revision"),
        (5, 16, "SID sub authority count"),
    ] {
        let mut b = req.clone();
        b[at] = to;
        assert_eq!(
            FsctlRequest::decode(FSCTL_FIND_FILES_BY_SID, &b),
            Err(Error::Invalid(what))
        );
    }
    assert!(Sid::new([0; 6], vec![0; 15]).is_ok());
    assert!(Sid::new([0; 6], vec![0; 16]).is_err());

    let names = |v: &[&str]| FsctlReply::FoundFiles(v.iter().map(|&s| s.into()).collect());
    let out = hex("02000000 6100 0000  06000000 620063006400");
    reply_is(FSCTL_FIND_FILES_BY_SID, &out, &names(&["a", "bcd"]));
    reply_is(FSCTL_FIND_FILES_BY_SID, &[], &names(&[]));
    // Windows pads every entry by 2 to 8 octets: after a name ending on a boundary, a whole 8.
    let padded = hex("04000000 61006200 0000000000000000  02000000 6300 0000");
    assert_eq!(
        FsctlReply::decode(FSCTL_FIND_FILES_BY_SID, &padded).unwrap(),
        names(&["ab", "c"])
    );
    assert_eq!(
        FsctlReply::decode(FSCTL_FIND_FILES_BY_SID, &hex("f0ffffff 6100")),
        Err(Error::Truncated)
    );
    assert!(FsctlReply::decode(FSCTL_FIND_FILES_BY_SID, &hex("03000000 610062")).is_err());
    // No name in Debug.
    assert!(!format!("{:?}", names(&["SECRET"])).contains("SECRET"));
}

#[test]
fn sis_copy_encryption_and_pipe_transceive() {
    use fsctl::code::*;
    let copy = hex("04000000 06000000 03000000 61000000 620063000000");
    request_is(
        FSCTL_SIS_COPYFILE,
        &copy,
        &FsctlRequest::SisCopyFile(SisCopyFile {
            source: "a".into(),
            destination: "bc".into(),
            flags: COPYFILE_SIS_LINK | COPYFILE_SIS_REPLACE,
        }),
    );
    request_prefixes_fail(FSCTL_SIS_COPYFILE, &copy, 0);
    for bad in [
        // No terminator, a length of 0, an odd length, a NUL inside a name.
        "02000000 04000000 00000000 6100 62000000",
        "00000000 04000000 00000000 62000000",
        "03000000 04000000 00000000 610000 62000000",
        "06000000 04000000 00000000 610000000000 62000000",
    ] {
        assert!(
            FsctlRequest::decode(FSCTL_SIS_COPYFILE, &hex(bad)).is_err(),
            "{bad}"
        );
    }
    reply_is(FSCTL_SIS_COPYFILE, &[], &FsctlReply::Empty);

    let enc = hex("03000000 07 000000");
    request_is(
        FSCTL_SET_ENCRYPTION,
        &enc,
        &FsctlRequest::SetEncryption {
            operation: STREAM_SET_ENCRYPTION,
            private: 7,
        },
    );
    request_prefixes_fail(FSCTL_SET_ENCRYPTION, &enc, 0);
    for op in ["00000000", "05000000"] {
        assert_eq!(
            FsctlRequest::decode(FSCTL_SET_ENCRYPTION, &hex(&format!("{op} 00 000000"))),
            Err(Error::Invalid("encryption operation"))
        );
    }
    reply_is(
        FSCTL_SET_ENCRYPTION,
        &[1],
        &FsctlReply::DecryptionStatus(true),
    );
    reply_is(
        FSCTL_SET_ENCRYPTION,
        &[0],
        &FsctlReply::DecryptionStatus(false),
    );
    reply_is(FSCTL_SET_ENCRYPTION, &[], &FsctlReply::Empty);

    let blob = b"SECRET".to_vec();
    let want = FsctlRequest::PipeTransceive(PipeData(blob.clone()));
    request_is(FSCTL_PIPE_TRANSCEIVE, &blob, &want);
    assert!(!format!("{want:?}").contains("83"), "no octets in Debug");
    reply_is(FSCTL_PIPE_TRANSCEIVE, &blob, &FsctlReply::Raw(blob.clone()));
}

#[test]
fn link_tracking_has_an_smb_and_an_smb2_form() {
    // Under 36 octets the buffer is a name alone.
    let smb = hex("07000000 03000000 504300");
    let want = RemoteLinkTracking {
        target_file_object: 7,
        target: TargetLinkTracking::Name("PC".into()),
    };
    assert_eq!(RemoteLinkTracking::decode_smb(&smb).unwrap(), want);
    assert_eq!(want.encode_smb().unwrap(), smb);
    assert_eq!(want.encode_smb2(), Err(Error::Invalid("TargetFileObject")));

    let smb2 = hex("0000000000000000 27000000 01000000 \
         11111111111111111111111111111111 22222222222222222222222222222222 504300");
    let want = RemoteLinkTracking {
        target_file_object: 0,
        target: TargetLinkTracking::Ids {
            file_system_type: 1,
            volume_id: [0x11; 16],
            object_id: [0x22; 16],
            net_bios_name: "PC".into(),
        },
    };
    assert_eq!(RemoteLinkTracking::decode_smb2(&smb2).unwrap(), want);
    assert_eq!(want.encode_smb2().unwrap(), smb2);
    for n in 0..smb2.len() {
        assert!(RemoteLinkTracking::decode_smb2(&smb2[..n]).is_err());
    }
    let mut bad = smb2.clone();
    bad[12] = 2;
    assert!(RemoteLinkTracking::decode_smb2(&bad).is_err(), "type 2");
    let mut bad = smb2;
    bad[0] = 1;
    assert!(
        RemoteLinkTracking::decode_smb2(&bad).is_err(),
        "file object"
    );

    // 34 characters and the terminator are the longest name of the first form.
    let name = |n: usize| RemoteLinkTracking {
        target_file_object: 0,
        target: TargetLinkTracking::Name("A".repeat(n)),
    };
    let longest = name(34).encode_smb().unwrap();
    assert_eq!(RemoteLinkTracking::decode_smb(&longest).unwrap(), name(34));
    assert!(name(35).encode_smb().is_err());
    assert!(RemoteLinkTracking::decode_smb(&hex("00000000 02000000 5043")).is_err());
    // The code itself stays opaque, since a device request does not say which form it holds.
    let code = fsctl::code::FSCTL_LMR_SET_LINK_TRACKING_INFORMATION;
    assert!(matches!(
        FsctlRequest::decode(code, &smb),
        Ok(FsctlRequest::Other { .. })
    ));
}

#[test]
fn damaged_structures_never_panic_and_survive_re_encoding() {
    use fsctl::code::*;
    let requests: [(u32, Vec<u8>); 4] = [
        (
            FSCTL_SET_REPARSE_POINT,
            hex("0c0000a0 1200 0000 0000 0200 0200 0400 01000000 6100 62006300"),
        ),
        (
            FSCTL_FIND_FILES_BY_SID,
            hex("01000000 01 02 000000000005 20000000 20020000"),
        ),
        (
            FSCTL_SIS_COPYFILE,
            hex("04000000 06000000 03000000 61000000 620063000000"),
        ),
        (FSCTL_SET_ENCRYPTION, hex("03000000 07 000000")),
    ];
    let replies: [(u32, Vec<u8>); 3] = [
        (
            FSCTL_GET_RETRIEVAL_POINTERS,
            hex("01000000 00000000 0000000000000000 0400000000000000 6400000000000000"),
        ),
        (
            FSCTL_FIND_FILES_BY_SID,
            hex("02000000 6100 0000 06000000 620063006400"),
        ),
        (
            FSCTL_FILESYSTEM_GET_STATISTICS,
            FsctlReply::Statistics(Statistics::Refs(vec![FilesystemStatistics::default(); 2]))
                .encode(),
        ),
    ];
    for (code, seed) in requests {
        for at in 0..seed.len() {
            for to in [0, 1, 2, 0x10, 0x7f, 0x80, 0xff] {
                let mut b = seed.clone();
                b[at] = to;
                if let Ok(r) = FsctlRequest::decode(code, &b) {
                    let again = r.encode_input().unwrap();
                    assert_eq!(FsctlRequest::decode(code, &again).unwrap(), r);
                }
            }
        }
    }
    for (code, seed) in replies {
        for at in 0..seed.len() {
            for to in [0, 1, 2, 0x10, 0x7f, 0x80, 0xff] {
                let mut b = seed.clone();
                b[at] = to;
                if let Ok(r) = FsctlReply::decode(code, &b) {
                    assert_eq!(FsctlReply::decode(code, &r.encode()).unwrap(), r);
                }
            }
        }
    }
}

#[test]
fn a_read_only_drive_serves_the_new_queries() {
    use fsctl::code::*;
    let mut s = bring_up(true);
    let f = open(&mut s, 1);
    for (id, c, input) in [
        (10, FSCTL_GET_REPARSE_POINT, vec![]),
        (11, FSCTL_FILESYSTEM_GET_STATISTICS, vec![]),
        (12, FSCTL_GET_NTFS_VOLUME_DATA, vec![]),
        (13, FSCTL_GET_RETRIEVAL_POINTERS, vec![0; 8]),
        (14, FSCTL_READ_FILE_USN_DATA, vec![]),
        (
            15,
            FSCTL_FIND_FILES_BY_SID,
            hex("01000000 01 01 000000000005 12000000"),
        ),
    ] {
        let o = send(&mut s, id, f, ctl(c, input, 64));
        assert_eq!(
            one(&o, CompletionKind::DeviceControl).io_status,
            NtStatus::SUCCESS,
            "{c:#x}"
        );
    }
    assert_eq!(s.backend().seen.len(), 6);
}
