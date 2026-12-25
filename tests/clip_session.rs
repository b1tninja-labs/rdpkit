//! Row `rdp.clipboard.session`. The initialization sequence is driven with the octets of the
//! MS-RDPECLIP 4.1.1 to 4.1.6 dumps, the paste with 4.4.1 and 4.4.2; everything else is
//! constructed.

use rdpkit::Error;
use rdpkit::clip::{
    CB_CAN_LOCK_CLIPDATA, CB_FILECLIP_NO_FILE_PATHS, CB_HUGE_FILE_SUPPORT_ENABLED,
    CB_STREAM_FILECLIP_ENABLED, CB_USE_LONG_FORMAT_NAMES, ClipPdu, FD_ATTRIBUTES, FD_FILESIZE,
    FILE_ATTRIBUTE_NORMAL, FileContentsOp, FileContentsRequest, FileDescriptor, FileList,
    FormatList, LongFormatName, ResponseStatus,
};
use rdpkit::clip_session::{
    ClipError, ClipSession, Event, Output, Policy, RemoteFile, Role, encode_for_channel,
};

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

fn fmt(id: u32, name: &str) -> LongFormatName {
    LongFormatName {
        format_id: id,
        name: name.into(),
    }
}

const ALL: u32 = CB_USE_LONG_FORMAT_NAMES | CB_STREAM_FILECLIP_ENABLED | CB_CAN_LOCK_CLIPDATA;

fn policy(flags: u32) -> Policy {
    Policy {
        general_flags: flags,
        ..Policy::default()
    }
}

/// Run the initialization sequence between a client and a server and return both, active, with
/// the server's view of the client's list already consumed.
fn connected(client_flags: u32, server_flags: u32) -> (ClipSession, ClipSession) {
    let mut client = ClipSession::new(Role::Client, policy(client_flags)).unwrap();
    let mut server = ClipSession::new(Role::Server, policy(server_flags)).unwrap();
    assert_eq!(client.start().unwrap(), Vec::<ClipPdu>::new());
    let mut to_client = server.start().unwrap();
    let mut to_server = Vec::new();
    for pdu in to_client.drain(..) {
        to_server.extend(client.receive(pdu).unwrap().send);
    }
    for pdu in to_server {
        let out = server.receive(pdu).unwrap();
        for r in out.send {
            client.receive(r).unwrap();
        }
    }
    (client, server)
}

/// Deliver the PDUs one party sent to the other; return what the receiver answers and sees.
fn deliver(to: &mut ClipSession, pdus: impl IntoIterator<Item = ClipPdu>) -> Output {
    let mut all = Output::default();
    for p in pdus {
        let o = to.receive(p).unwrap();
        all.send.extend(o.send);
        all.events.extend(o.events);
    }
    all
}

#[test]
fn client_session_runs_init_copy_and_paste() {
    // 4.1.1 / 4.1.3 carry the same octets (flags 0x0e): the server's and the client's capabilities.
    let caps = hex("07 00 00 00 10 00 00 00 01 00 00 00 01 00 0c 00 02 00 00 00 0e 00 00 00");
    let list_dump = hex("02 00 00 00 24 00 00 00 04 c0 00 00 4e 00 61 00
         74 00 69 00 76 00 65 00 00 00 03 00 00 00 00 00
         08 00 00 00 00 00 11 00 00 00 00 00");
    let temp_path = "C:\\DOCUME~1\\ELTONS~1.NTD\\LOCALS~1\\Temp\\cdepotslhrdp_1\\_TSABD.tmp";
    let mut p = policy(0x0e);
    p.temp_dir = Some(temp_path.into());
    p.initial_formats = vec![fmt(0xc004, "Native"), fmt(3, ""), fmt(8, ""), fmt(0x11, "")];
    let mut client = ClipSession::new(Role::Client, p).unwrap();

    // 1.3.2.1 steps 1 and 2: server capabilities, Monitor Ready (4.1.2).
    let out = client.receive_bytes(&caps).unwrap();
    assert_eq!(out.events, vec![Event::PeerCapabilities { flags: 0x0e }]);
    assert_eq!(out.send, Vec::<ClipPdu>::new());
    let out = client
        .receive_bytes(&hex("01 00 00 00 00 00 00 00"))
        .unwrap();
    assert!(client.is_active());
    // Steps 3 to 5: capabilities (4.1.3), temporary directory (4.1.4), Format List (4.1.5).
    let sent: Vec<Vec<u8>> = out.send.iter().map(|p| p.encode().unwrap()).collect();
    assert_eq!(sent.len(), 3);
    assert_eq!(sent[0], caps);
    assert_eq!(&sent[1][..8], &hex("06 00 00 00 08 02 00 00")[..]);
    assert_eq!(sent[1].len(), 8 + 520);
    assert_eq!(sent[2], list_dump);
    // Step 6: Format List Response (4.1.6).
    let out = client
        .receive_bytes(&hex("03 00 01 00 00 00 00 00"))
        .unwrap();
    assert_eq!(
        out.events,
        vec![Event::FormatListAnswered { accepted: true }]
    );

    // Paste (4.4.1, 4.4.2): the server announces format 0x0d, the client asks for it.
    let list = ClipPdu::FormatList(FormatList::Long(vec![fmt(0x0d, "")]));
    let out = client.receive(list).unwrap();
    assert_eq!(
        out.send,
        vec![ClipPdu::FormatListResponse(ResponseStatus::Ok)]
    );
    let req = client.request_data(0x0d).unwrap();
    assert_eq!(
        req.encode().unwrap(),
        hex("04 00 00 00 04 00 00 00 0d 00 00 00")
    );
    let response = hex("05 00 01 00 18 00 00 00 68 00 65 00 6c 00 6c 00
         6f 00 20 00 77 00 6f 00 72 00 6c 00 64 00 00 00");
    let out = client.receive_bytes(&response).unwrap();
    assert!(matches!(
        &out.events[..],
        [Event::Data { format_id: 0x0d, data }] if data.as_bytes() == &response[8..]
    ));
}

#[test]
fn server_start_sends_caps_then_monitor_ready() {
    let mut s = ClipSession::new(Role::Server, policy(ALL)).unwrap();
    assert!(matches!(
        s.receive(ClipPdu::MonitorReady),
        Err(ClipError::Unexpected(_))
    ));
    let sent = s.start().unwrap();
    assert_eq!(sent.len(), 2);
    assert!(matches!(&sent[0], ClipPdu::Capabilities(c) if c.general_flags() == ALL));
    assert_eq!(sent[1], ClipPdu::MonitorReady);
    assert!(matches!(s.start(), Err(ClipError::Unexpected(_))));
}

#[test]
fn client_claims_only_what_the_server_offered() {
    let mut c = ClipSession::new(Role::Client, policy(ALL)).unwrap();
    c.receive(ClipPdu::Capabilities(rdpkit::clip::ClipCaps {
        sets: vec![rdpkit::clip::CapabilitySet::General {
            version: 2,
            general_flags: CB_USE_LONG_FORMAT_NAMES,
        }],
    }))
    .unwrap();
    let out = c.receive(ClipPdu::MonitorReady).unwrap();
    assert!(
        matches!(&out.send[0], ClipPdu::Capabilities(k) if k.general_flags() == CB_USE_LONG_FORMAT_NAMES)
    );
    assert_eq!(c.local_flags(), CB_USE_LONG_FORMAT_NAMES);
}

#[test]
fn client_without_server_caps_sends_none_and_uses_short_names() {
    let mut p = policy(ALL);
    p.initial_formats = vec![fmt(0xc004, "Native")];
    let mut c = ClipSession::new(Role::Client, p).unwrap();
    let out = c.receive(ClipPdu::MonitorReady).unwrap();
    assert_eq!(out.send.len(), 1);
    assert!(matches!(
        &out.send[0],
        ClipPdu::FormatList(FormatList::Short { ascii: false, formats }) if formats.len() == 1
    ));
}

#[test]
fn a_short_format_name_keeps_fifteen_characters_and_a_terminator() {
    // Mutation audit (clip_session.rs 358): the 32 octet name field holds 15 UTF-16 units and a terminator.
    let mut p = policy(ALL);
    p.initial_formats = vec![fmt(0xc004, "ABCDEFGHIJKLMNOPQRST")];
    let mut c = ClipSession::new(Role::Client, p).unwrap();
    let out = c.receive(ClipPdu::MonitorReady).unwrap();
    let ClipPdu::FormatList(FormatList::Short { formats, .. }) = &out.send[0] else {
        panic!()
    };
    let mut want = [0u8; 32];
    for (i, u) in "ABCDEFGHIJKLMNO".encode_utf16().enumerate() {
        want[i * 2..i * 2 + 2].copy_from_slice(&u.to_le_bytes());
    }
    assert_eq!(formats[0].name, want);
}

#[test]
fn copy_and_paste_both_ways() {
    let (mut client, mut server) = connected(ALL, ALL);
    // Client copies, server pastes.
    let list = client
        .local_copy(&[fmt(13, ""), fmt(0xc004, "Native")])
        .unwrap();
    let out = deliver(&mut server, [list]);
    assert_eq!(
        out.send,
        vec![ClipPdu::FormatListResponse(ResponseStatus::Ok)]
    );
    assert!(
        matches!(&out.events[0], Event::RemoteFormats(v) if v.len() == 2 && v[1].name == "Native")
    );
    deliver(&mut client, out.send);
    let req = server.request_data(13).unwrap();
    let out = deliver(&mut client, [req]);
    assert_eq!(out.events, vec![Event::DataRequested { format_id: 13 }]);
    let resp = client.respond_data(13, Some(b"hi".to_vec())).unwrap();
    let out = deliver(&mut server, [resp]);
    assert!(
        matches!(&out.events[0], Event::Data { format_id: 13, data } if data.as_bytes() == b"hi")
    );

    // Server copies, client pastes; the answer is a failure.
    let list = server.local_copy(&[fmt(1, "")]).unwrap();
    let out = deliver(&mut client, [list]);
    deliver(&mut server, out.send);
    let req = client.request_data(1).unwrap();
    deliver(&mut server, [req]);
    let resp = server.respond_data(1, None).unwrap();
    let out = deliver(&mut client, [resp]);
    assert_eq!(out.events, vec![Event::DataFailed { format_id: 1 }]);
}

#[test]
fn data_responses_pair_in_request_order() {
    let (mut client, mut server) = connected(ALL, ALL);
    let l = client.local_copy(&[fmt(1, ""), fmt(2, "")]).unwrap();
    let r = deliver(&mut server, [l]).send;
    deliver(&mut client, r);
    let a = server.request_data(1).unwrap();
    let b = server.request_data(2).unwrap();
    deliver(&mut client, [a, b]);
    // Out of order is refused and consumes nothing.
    assert_eq!(
        client.respond_data(2, Some(vec![])),
        Err(ClipError::NotAvailable("not the oldest pending request"))
    );
    let r1 = client.respond_data(1, Some(vec![1])).unwrap();
    let r2 = client.respond_data(2, Some(vec![2])).unwrap();
    let out = deliver(&mut server, [r1, r2]);
    assert!(matches!(&out.events[0], Event::Data { format_id: 1, .. }));
    assert!(matches!(&out.events[1], Event::Data { format_id: 2, .. }));
}

#[test]
fn unsolicited_and_out_of_order_pdus_are_errors() {
    // Before Monitor Ready a client takes only capabilities.
    let mut c = ClipSession::new(Role::Client, policy(ALL)).unwrap();
    for pdu in [
        ClipPdu::FormatListResponse(ResponseStatus::Ok),
        ClipPdu::FormatList(FormatList::Long(vec![])),
        ClipPdu::FormatDataRequest { format_id: 1 },
        ClipPdu::LockClipData { clip_data_id: 1 },
    ] {
        assert!(matches!(c.receive(pdu), Err(ClipError::Unexpected(_))));
    }
    assert!(matches!(c.local_copy(&[]), Err(ClipError::Unexpected(_))));
    // A client never takes Temporary Directory, a server never Monitor Ready.
    assert!(matches!(
        c.receive(ClipPdu::TempDirectory("x".into())),
        Err(ClipError::Unexpected(_))
    ));
    let (mut client, mut server) = connected(ALL, ALL);
    assert!(matches!(
        server.receive(ClipPdu::MonitorReady),
        Err(ClipError::Unexpected(_))
    ));
    // Responses with no request.
    for pdu in [
        ClipPdu::FormatListResponse(ResponseStatus::Ok),
        ClipPdu::FormatDataResponse {
            status: ResponseStatus::Ok,
            data: b"secret".to_vec(),
        },
        ClipPdu::FileContentsResponse {
            status: ResponseStatus::Ok,
            stream_id: 9,
            data: vec![0; 8],
        },
    ] {
        let err = client.receive(pdu).unwrap_err();
        assert!(matches!(err, ClipError::Unsolicited(_)), "{err}");
    }
    // Capabilities twice, opaque types, a request for a format never announced.
    assert!(matches!(
        client.receive(ClipPdu::Capabilities(rdpkit::clip::ClipCaps::default())),
        Err(ClipError::Unexpected(_))
    ));
    assert!(matches!(
        client.receive(ClipPdu::Opaque {
            msg_type: 0x0c,
            flags: 0,
            data: vec![]
        }),
        Err(ClipError::Unexpected(_))
    ));
    assert_eq!(
        server.request_data(77),
        Err(ClipError::NotAvailable("format not in the peer's list"))
    );
    // The session is still usable after all of that.
    let l = client.local_copy(&[fmt(1, "")]).unwrap();
    let out = deliver(&mut server, [l]);
    assert!(matches!(out.events[0], Event::RemoteFormats(_)));
}

#[test]
fn a_response_is_not_accepted_twice() {
    let (mut client, mut server) = connected(ALL, ALL);
    let l = client.local_copy(&[fmt(1, "")]).unwrap();
    let r = deliver(&mut server, [l]).send;
    deliver(&mut client, r);
    let q = server.request_data(1).unwrap();
    deliver(&mut client, [q]);
    let resp = client.respond_data(1, Some(vec![1, 2, 3])).unwrap();
    deliver(&mut server, [resp.clone()]);
    assert!(matches!(
        server.receive(resp),
        Err(ClipError::Unsolicited(_))
    ));
}

#[test]
fn refused_format_list_fails_later_requests() {
    let (mut client, mut server) = connected(ALL, ALL);
    // The server refuses the client's list (policy), so it answers with failure.
    let mut p = policy(ALL);
    p.accept_remote_formats = false;
    let mut picky = ClipSession::new(Role::Server, p).unwrap();
    picky.start().unwrap();
    let l = client.local_copy(&[fmt(1, "")]).unwrap();
    let out = deliver(&mut picky, [l]);
    assert_eq!(
        out.send,
        vec![ClipPdu::FormatListResponse(ResponseStatus::Fail)]
    );
    assert!(matches!(out.events[0], Event::Refused(_)));
    assert!(matches!(
        picky.request_data(1),
        Err(ClipError::NotAvailable(_))
    ));
    // The client sees the failure and answers the server's later request with failure itself.
    let out = deliver(&mut client, out.send);
    assert_eq!(
        out.events,
        vec![Event::FormatListAnswered { accepted: false }]
    );
    // (`server` is the connected pair's server; the picky one stands in for the refusing peer.)
    let _ = &mut server;
    let out = deliver(&mut client, [ClipPdu::FormatDataRequest { format_id: 1 }]);
    assert!(matches!(
        &out.send[0],
        ClipPdu::FormatDataResponse { status: ResponseStatus::Fail, data } if data.is_empty()
    ));
}

#[test]
fn request_for_a_format_not_in_our_list_is_answered_with_failure() {
    let (mut client, _server) = connected(ALL, ALL);
    let out = deliver(
        &mut client,
        [ClipPdu::FormatDataRequest { format_id: 424_242 }],
    );
    assert!(matches!(
        &out.send[0],
        ClipPdu::FormatDataResponse {
            status: ResponseStatus::Fail,
            ..
        }
    ));
    assert!(matches!(out.events[0], Event::Refused(_)));
}

#[test]
fn caps_are_enforced() {
    // Format count: received list over the cap is refused with a failure response.
    let mut p = policy(ALL);
    p.max_formats = 2;
    assert!(
        ClipSession::new(Role::Client, {
            let mut q = p.clone();
            q.initial_formats = vec![fmt(1, ""), fmt(2, ""), fmt(3, "")];
            q
        })
        .is_err()
    );
    let mut server = ClipSession::new(Role::Server, p).unwrap();
    server.start().unwrap();
    let list = ClipPdu::FormatList(FormatList::Long(vec![fmt(1, ""), fmt(2, ""), fmt(3, "")]));
    let out = server.receive(list).unwrap();
    assert_eq!(
        out.send,
        vec![ClipPdu::FormatListResponse(ResponseStatus::Fail)]
    );
    assert!(matches!(
        server.local_copy(&[fmt(1, ""), fmt(2, ""), fmt(3, "")]),
        Err(ClipError::LimitExceeded(_))
    ));

    // Outstanding requests and response size, on the requesting side.
    let mut p = policy(ALL);
    p.max_outstanding = 2;
    p.max_format_data = 4;
    let mut client = ClipSession::new(Role::Client, p).unwrap();
    client.receive(ClipPdu::MonitorReady).unwrap();
    client
        .receive(ClipPdu::FormatList(FormatList::Long(vec![fmt(1, "")])))
        .unwrap();
    client.request_data(1).unwrap();
    client.request_data(1).unwrap();
    assert!(matches!(
        client.request_data(1),
        Err(ClipError::LimitExceeded(_))
    ));
    let too_big = |n| ClipPdu::FormatDataResponse {
        status: ResponseStatus::Ok,
        data: vec![0; n],
    };
    assert!(matches!(
        client.receive(too_big(5)),
        Err(ClipError::LimitExceeded(_))
    ));
    // The over-size response consumed its request; the next one is accepted at the cap.
    let out = client.receive(too_big(4)).unwrap();
    assert!(matches!(out.events[0], Event::Data { .. }));
    assert!(matches!(
        client.receive(too_big(0)),
        Err(ClipError::Unsolicited(_))
    ));

    // Outstanding requests from the peer, and our own response size.
    let mut p = policy(ALL);
    p.max_outstanding = 1;
    p.max_format_data = 3;
    let mut s = ClipSession::new(Role::Server, p).unwrap();
    s.start().unwrap();
    s.local_copy(&[fmt(1, "")]).unwrap();
    s.receive(ClipPdu::FormatListResponse(ResponseStatus::Ok))
        .unwrap();
    s.receive(ClipPdu::FormatDataRequest { format_id: 1 })
        .unwrap();
    assert!(matches!(
        s.receive(ClipPdu::FormatDataRequest { format_id: 1 }),
        Err(ClipError::LimitExceeded(_))
    ));
    assert!(matches!(
        s.respond_data(1, Some(vec![0; 4])),
        Err(ClipError::LimitExceeded(_))
    ));
    s.respond_data(1, Some(vec![0; 3])).unwrap();
}

#[test]
fn lock_and_unlock_bookkeeping_and_gating() {
    // Neither side advertised locking: sending and receiving are both refused.
    let (mut c0, _) = connected(CB_USE_LONG_FORMAT_NAMES, CB_USE_LONG_FORMAT_NAMES);
    deliver(
        &mut c0,
        [ClipPdu::FormatList(FormatList::Long(vec![fmt(1, "")]))],
    );
    assert!(matches!(c0.lock(1), Err(ClipError::NotAllowed(_))));
    assert!(matches!(
        c0.receive(ClipPdu::LockClipData { clip_data_id: 1 }),
        Err(ClipError::NotAllowed(_))
    ));

    let (mut client, mut server) = connected(ALL, ALL);
    // Locking needs a remote list first.
    assert!(matches!(client.lock(7), Err(ClipError::NotAvailable(_))));
    let l = server.local_copy(&[fmt(1, "")]).unwrap();
    let r = deliver(&mut client, [l]).send;
    deliver(&mut server, r);
    let lock = client.lock(7).unwrap();
    assert!(matches!(client.lock(7), Err(ClipError::Duplicate(_))));
    let out = deliver(&mut server, [lock.clone()]);
    assert_eq!(out.events, vec![Event::Locked { clip_data_id: 7 }]);
    assert!(matches!(server.receive(lock), Err(ClipError::Duplicate(_))));
    // Unlock of an id never locked: ignored when received (3.1.5.3.4), refused when sent.
    let out = deliver(&mut server, [ClipPdu::UnlockClipData { clip_data_id: 99 }]);
    assert_eq!(out, Output::default());
    assert!(matches!(client.unlock(99), Err(ClipError::NotAvailable(_))));
    let un = client.unlock(7).unwrap();
    let out = deliver(&mut server, [un.clone()]);
    assert_eq!(out.events, vec![Event::Unlocked { clip_data_id: 7 }]);
    assert_eq!(deliver(&mut server, [un]).events, Vec::<Event>::new());
    // Lock cap.
    let mut p = policy(ALL);
    p.max_locks = 1;
    let mut s = ClipSession::new(Role::Server, p).unwrap();
    s.start().unwrap();
    s.receive(ClipPdu::Capabilities(rdpkit::clip::ClipCaps {
        sets: vec![rdpkit::clip::CapabilitySet::General {
            version: 2,
            general_flags: ALL,
        }],
    }))
    .unwrap();
    s.receive(ClipPdu::LockClipData { clip_data_id: 1 })
        .unwrap();
    assert!(matches!(
        s.receive(ClipPdu::LockClipData { clip_data_id: 2 }),
        Err(ClipError::LimitExceeded(_))
    ));
}

fn range(stream_id: u32, length: u32, clip: Option<u32>) -> FileContentsRequest {
    FileContentsRequest {
        stream_id,
        index: 0,
        op: FileContentsOp::Range { offset: 0, length },
        clip_data_id: clip,
    }
}

#[test]
fn file_contents_pair_by_stream_id() {
    let (mut client, mut server) = connected(ALL, ALL);
    let l = server.local_copy(&[fmt(1, "")]).unwrap();
    let r = deliver(&mut client, [l]).send;
    deliver(&mut server, r);
    // A clipDataId must be one we locked.
    assert!(matches!(
        client.request_file_contents(range(1, 4, Some(5))),
        Err(ClipError::NotAvailable(_))
    ));
    let lock = client.lock(5).unwrap();
    deliver(&mut server, [lock]);
    let size = FileContentsRequest {
        stream_id: 1,
        index: 0,
        op: FileContentsOp::Size,
        clip_data_id: Some(5),
    };
    let q1 = client.request_file_contents(size).unwrap();
    let q2 = client.request_file_contents(range(2, 4, Some(5))).unwrap();
    assert!(matches!(
        client.request_file_contents(range(2, 4, None)),
        Err(ClipError::Duplicate(_))
    ));
    let out = deliver(&mut server, [q1, q2]);
    assert_eq!(out.events.len(), 2);
    // Answered out of order, as streamId allows.
    assert!(matches!(
        server.respond_file_size(2, 1),
        Err(ClipError::Invalid(_))
    ));
    assert!(matches!(
        server.respond_file_contents(2, Some(vec![0; 5])),
        Err(ClipError::Invalid(_))
    ));
    let a2 = server
        .respond_file_contents(2, Some(b"abcd".to_vec()))
        .unwrap();
    let a1 = server.respond_file_size(1, 0x2c).unwrap();
    let out = deliver(&mut client, [a2, a1]);
    assert!(
        matches!(&out.events[0], Event::FileData { stream_id: 2, data } if data.as_bytes() == b"abcd")
    );
    assert_eq!(
        out.events[1],
        Event::FileSize {
            stream_id: 1,
            size: 0x2c
        }
    );
    // Nothing left to answer.
    assert!(matches!(
        server.respond_file_size(1, 0),
        Err(ClipError::Unsolicited(_))
    ));
    // Unlocked id: the peer fails the request itself.
    let q = client.request_file_contents(range(3, 1, Some(5))).unwrap();
    let un = client.unlock(5).unwrap();
    deliver(&mut server, [un]);
    let out = deliver(&mut server, [q]);
    assert!(matches!(
        &out.send[0],
        ClipPdu::FileContentsResponse {
            status: ResponseStatus::Fail,
            stream_id: 3,
            ..
        }
    ));
    let out = deliver(&mut client, out.send);
    assert_eq!(out.events, vec![Event::FileFailed { stream_id: 3 }]);
}

#[test]
fn file_responses_are_checked_against_their_request() {
    let (mut client, mut server) = connected(ALL, ALL);
    let l = server.local_copy(&[fmt(1, "")]).unwrap();
    let r = deliver(&mut client, [l]).send;
    deliver(&mut server, r);
    let ok = |stream_id, data: Vec<u8>| ClipPdu::FileContentsResponse {
        status: ResponseStatus::Ok,
        stream_id,
        data,
    };
    client.request_file_contents(range(1, 4, None)).unwrap();
    // More than requested.
    assert!(matches!(
        client.receive(ok(1, vec![0; 5])),
        Err(ClipError::Invalid(_))
    ));
    // A size response of the wrong width.
    let size = FileContentsRequest {
        stream_id: 2,
        index: 0,
        op: FileContentsOp::Size,
        clip_data_id: None,
    };
    client.request_file_contents(size).unwrap();
    assert!(matches!(
        client.receive(ok(2, vec![0; 4])),
        Err(ClipError::Invalid(_))
    ));
    // Range data over the policy cap.
    let mut p = policy(ALL);
    p.max_file_data = 2;
    let mut c = ClipSession::new(Role::Client, p).unwrap();
    c.receive(ClipPdu::Capabilities(rdpkit::clip::ClipCaps {
        sets: vec![rdpkit::clip::CapabilitySet::General {
            version: 2,
            general_flags: ALL,
        }],
    }))
    .unwrap();
    c.receive(ClipPdu::MonitorReady).unwrap();
    c.receive(ClipPdu::FormatList(FormatList::Long(vec![fmt(1, "")])))
        .unwrap();
    c.request_file_contents(range(1, 100, None)).unwrap();
    assert!(matches!(
        c.receive(ok(1, vec![0; 3])),
        Err(ClipError::LimitExceeded(_))
    ));
}

#[test]
fn file_requests_need_the_stream_capability() {
    let (mut client, mut server) = connected(CB_USE_LONG_FORMAT_NAMES, CB_USE_LONG_FORMAT_NAMES);
    let l = server.local_copy(&[fmt(1, "")]).unwrap();
    let r = deliver(&mut client, [l]).send;
    deliver(&mut server, r);
    assert!(matches!(
        client.request_file_contents(range(1, 4, None)),
        Err(ClipError::NotAllowed(_))
    ));
    assert!(matches!(
        server.receive(ClipPdu::FileContentsRequest(range(1, 4, None))),
        Err(ClipError::NotAllowed(_))
    ));
    // A range at 2^31 needs the huge-file flag even with streaming.
    let (mut c2, mut s2) = connected(ALL, ALL);
    let l = s2.local_copy(&[fmt(1, "")]).unwrap();
    let r = deliver(&mut c2, [l]).send;
    deliver(&mut s2, r);
    let far = FileContentsRequest {
        stream_id: 1,
        index: 0,
        op: FileContentsOp::Range {
            offset: 0x8000_0000,
            length: 1,
        },
        clip_data_id: None,
    };
    assert!(matches!(
        c2.request_file_contents(far),
        Err(ClipError::NotAllowed(_))
    ));
}

#[test]
fn temp_directory_reaches_the_server_once() {
    let mut s = ClipSession::new(Role::Server, policy(ALL)).unwrap();
    s.start().unwrap();
    let out = s.receive(ClipPdu::TempDirectory("C:\\t".into())).unwrap();
    assert_eq!(out.events, vec![Event::TempDirectory("C:\\t".into())]);
    assert!(matches!(
        s.receive(ClipPdu::TempDirectory("C:\\u".into())),
        Err(ClipError::Unexpected(_))
    ));
    // Capabilities after the first Format List are too late.
    s.receive(ClipPdu::FormatList(FormatList::Long(vec![])))
        .unwrap();
    assert!(matches!(
        s.receive(ClipPdu::Capabilities(rdpkit::clip::ClipCaps::default())),
        Err(ClipError::Unexpected(_))
    ));
}

#[test]
fn debug_output_never_shows_clipboard_bytes() {
    let secret = b"hunter2-clipboard".to_vec();
    let pdus = [
        ClipPdu::FormatDataResponse {
            status: ResponseStatus::Ok,
            data: secret.clone(),
        },
        ClipPdu::FileContentsResponse {
            status: ResponseStatus::Ok,
            stream_id: 1,
            data: secret.clone(),
        },
        ClipPdu::Opaque {
            msg_type: 0x0c,
            flags: 0,
            data: secret.clone(),
        },
    ];
    for p in &pdus {
        let s = format!("{p:?}");
        assert!(!s.contains("104") && !s.contains("hunter"), "{s}");
        assert!(s.contains("data_len"), "{s}");
    }
    let (mut c, _s) = connected(ALL, ALL);
    deliver(
        &mut c,
        [ClipPdu::FormatList(FormatList::Long(vec![fmt(1, "")]))],
    );
    c.request_data(1).unwrap();
    let out = c.receive(pdus[0].clone()).unwrap();
    let s = format!("{out:?}");
    assert!(
        s.contains("redacted") && !s.contains("hunter") && !s.contains("104"),
        "{s}"
    );
    // Errors carry static text only.
    let e = c.receive(pdus[0].clone()).unwrap_err();
    assert!(!format!("{e} {e:?}").contains("hunter"));
}

#[test]
fn malformed_input_never_panics() {
    let valid: Vec<Vec<u8>> = [
        ClipPdu::MonitorReady,
        ClipPdu::FormatList(FormatList::Long(vec![fmt(1, "a"), fmt(2, "")])),
        ClipPdu::FormatListResponse(ResponseStatus::Ok),
        ClipPdu::FormatDataRequest { format_id: 1 },
        ClipPdu::FormatDataResponse {
            status: ResponseStatus::Ok,
            data: vec![1, 2, 3],
        },
        ClipPdu::LockClipData { clip_data_id: 1 },
        ClipPdu::FileContentsRequest(range(1, 4, Some(1))),
        ClipPdu::FileContentsResponse {
            status: ResponseStatus::Ok,
            stream_id: 1,
            data: vec![0; 8],
        },
        ClipPdu::TempDirectory("C:\\x".into()),
    ]
    .iter()
    .map(|p| p.encode().unwrap())
    .collect();
    let mut seed = 0x1234_5678_u32;
    let mut next = move || {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        seed >> 8
    };
    for role in [Role::Client, Role::Server] {
        for base in &valid {
            for cut in 0..=base.len() {
                feed(role, &base[..cut]);
            }
            for _ in 0..200 {
                let mut m = base.clone();
                let i = (next() as usize) % m.len();
                m[i] = (next() & 0xff) as u8;
                feed(role, &m);
            }
        }
        for _ in 0..500 {
            let n = (next() % 64) as usize;
            let junk: Vec<u8> = (0..n).map(|_| (next() & 0xff) as u8).collect();
            feed(role, &junk);
        }
    }
}

fn feed(role: Role, bytes: &[u8]) {
    // Fresh, started, and fully connected sessions all see the same input.
    let mut a = ClipSession::new(role, policy(ALL)).unwrap();
    let _ = a.receive_bytes(bytes);
    let _ = a.start();
    let _ = a.receive_bytes(bytes);
    let (mut c, mut s) = connected(ALL, ALL);
    let x = if role == Role::Client { &mut c } else { &mut s };
    let _ = x.receive_bytes(bytes);
    let _ = x.receive_bytes(bytes);
}

#[test]
fn truncated_bytes_report_a_codec_error() {
    let mut c = ClipSession::new(Role::Client, policy(ALL)).unwrap();
    assert_eq!(
        c.receive_bytes(&[1, 0, 0]),
        Err(ClipError::Codec(Error::Truncated))
    );
}

#[test]
fn encode_for_channel_chunks_a_large_response() {
    let pdu = ClipPdu::FormatDataResponse {
        status: ResponseStatus::Ok,
        data: vec![7; 5000],
    };
    let chunks = encode_for_channel(&pdu, 1600).unwrap();
    assert_eq!(chunks.len(), 4);
    assert!(encode_for_channel(&pdu, 0).is_err());
}

const FGD: &str = "FileGroupDescriptorW";
const NO_PATHS: u32 = CB_FILECLIP_NO_FILE_PATHS;
const HUGE: u32 = CB_HUGE_FILE_SUPPORT_ENABLED;

/// `from` copies `formats` and `to` accepts the list, so `to` knows the peer's formats.
fn copy_to(from: &mut ClipSession, to: &mut ClipSession, formats: &[LongFormatName]) {
    let list = from.local_copy(formats).unwrap();
    let answer = deliver(to, [list]).send;
    deliver(from, answer);
}

fn descriptor(name: &str, size: u64, flags: u32) -> FileDescriptor {
    FileDescriptor {
        flags,
        attributes: FILE_ATTRIBUTE_NORMAL,
        last_write_time: 0,
        size,
        name: name.into(),
    }
}

/// The server offers a file list; the client fetches it. Returns both ends and what the client
/// was handed.
fn fetched_file_list(
    client_flags: u32,
    server_flags: u32,
    files: Vec<FileDescriptor>,
) -> (ClipSession, ClipSession, Vec<RemoteFile>) {
    let (mut client, mut server) = connected(client_flags, server_flags);
    copy_to(&mut server, &mut client, &[fmt(0xc001, FGD)]);
    let req = client.request_file_list().unwrap();
    assert_eq!(req, ClipPdu::FormatDataRequest { format_id: 0xc001 });
    deliver(&mut server, [req]);
    let data = FileList { files }.encode().unwrap();
    let resp = server.respond_data(0xc001, Some(data)).unwrap();
    let mut out = deliver(&mut client, [resp]);
    assert_eq!(out.events.len(), 1);
    let Event::FileList(files) = out.events.remove(0) else {
        panic!("not a file list event");
    };
    (client, server, files)
}

fn range_at(stream_id: u32, index: i32, offset: u64, length: u32) -> FileContentsRequest {
    FileContentsRequest {
        stream_id,
        index,
        op: FileContentsOp::Range { offset, length },
        clip_data_id: None,
    }
}

#[test]
fn format_id_map_applies_fixed_ids_for_metafile_and_palette() {
    let (mut client, mut server) = connected(ALL, ALL);
    // The client names the metafile and the palette, as a platform with its own names might; the
    // server lists them unnamed. 3.1.5.4.1 fixes the ids, so the names do not matter.
    let local = [
        fmt(0xc111, FGD),
        fmt(0xc222, "Format X"),
        fmt(0xc333, "Only Here"),
        fmt(3, "LocalMetafile"),
        fmt(9, "LocalPalette"),
        fmt(13, ""),
    ];
    let remote = [
        fmt(0xc999, FGD),
        fmt(0xc888, "Format X"),
        fmt(3, ""),
        fmt(9, ""),
        fmt(13, ""),
    ];
    copy_to(&mut client, &mut server, &local);
    copy_to(&mut server, &mut client, &remote);

    assert_eq!(client.remote_id_for(3), Some(3));
    assert_eq!(client.remote_id_for(9), Some(9));
    // A named format maps by name, the file list included.
    assert_eq!(client.remote_id_for(0xc111), Some(0xc999));
    assert_eq!(client.remote_id_for(0xc222), Some(0xc888));
    // An unnamed (predefined) format keeps its id; a name the peer lacks has no mapping.
    assert_eq!(client.remote_id_for(13), Some(13));
    assert_eq!(client.remote_id_for(0xc333), None);

    assert_eq!(
        client.request_mapped(9).unwrap(),
        ClipPdu::FormatDataRequest { format_id: 9 }
    );
    assert_eq!(
        client.request_mapped(3).unwrap(),
        ClipPdu::FormatDataRequest { format_id: 3 }
    );
    assert_eq!(
        client.request_mapped(0xc222).unwrap(),
        ClipPdu::FormatDataRequest { format_id: 0xc888 }
    );
    assert_eq!(
        client.request_file_list().unwrap(),
        ClipPdu::FormatDataRequest { format_id: 0xc999 }
    );
    assert!(matches!(
        client.request_mapped(0xc333),
        Err(ClipError::NotAvailable(_))
    ));

    // 3.1.1.1: a new Format List clears the map. The server now offers no file list and renames
    // "Format X".
    copy_to(&mut server, &mut client, &[fmt(0xc777, "Format X")]);
    assert_eq!(client.remote_id_for(0xc111), None);
    assert_eq!(client.remote_id_for(0xc222), Some(0xc777));
    assert!(matches!(
        client.request_file_list(),
        Err(ClipError::NotAvailable(_))
    ));
    // The fixed ids are still fixed, but the peer must have offered the format.
    assert!(matches!(
        client.request_mapped(9),
        Err(ClipError::NotAvailable(_))
    ));
}

#[test]
fn file_range_is_checked_against_the_known_file_size() {
    let sized = FD_FILESIZE | FD_ATTRIBUTES;
    let files = vec![
        descriptor("a.bin", 100, sized),
        descriptor("b.bin", 7, FD_ATTRIBUTES),
    ];
    let (mut client, mut server, got) = fetched_file_list(ALL | HUGE, ALL | HUGE, files);
    assert_eq!(
        got,
        vec![
            RemoteFile {
                name: "a.bin".into(),
                size: Some(100),
                attributes: Some(FILE_ATTRIBUTE_NORMAL),
            },
            RemoteFile {
                name: "b.bin".into(),
                size: None,
                attributes: Some(FILE_ATTRIBUTE_NORMAL),
            },
        ]
    );

    // File 0 is 100 octets: the last octet is reachable, one more is not (2.2.5.2.3.1, 3.1.5.4.5).
    assert!(client.request_file_contents(range_at(1, 0, 90, 10)).is_ok());
    assert!(client.request_file_contents(range_at(2, 0, 100, 0)).is_ok());
    for (stream, offset, length) in [(3, 90, 11), (3, 101, 0), (3, 0, 101), (3, u64::MAX, 1)] {
        assert!(
            matches!(
                client.request_file_contents(range_at(stream, 0, offset, length)),
                Err(ClipError::Invalid(_))
            ),
            "{offset}+{length}"
        );
    }
    // An index the list does not have.
    for index in [2, -1] {
        assert!(matches!(
            client.request_file_contents(range_at(3, index, 0, 1)),
            Err(ClipError::NotAvailable(_))
        ));
    }
    // A refused request is not kept: its streamId is free.
    assert!(client.request_file_contents(range_at(3, 0, 0, 1)).is_ok());

    // File 1 has no valid size in the list, so nothing bounds it until a size request is answered.
    assert!(
        client
            .request_file_contents(range_at(4, 1, 0, 1000))
            .is_ok()
    );
    let ask = FileContentsRequest {
        stream_id: 5,
        index: 1,
        op: FileContentsOp::Size,
        clip_data_id: None,
    };
    let q = client.request_file_contents(ask).unwrap();
    deliver(&mut server, [q]);
    let a = server.respond_file_size(5, 50).unwrap();
    deliver(&mut client, [a]);
    assert!(client.request_file_contents(range_at(6, 1, 40, 10)).is_ok());
    assert!(matches!(
        client.request_file_contents(range_at(7, 1, 40, 11)),
        Err(ClipError::Invalid(_))
    ));

    // A new Format List from the peer replaces the clipboard and the sizes with it.
    copy_to(&mut server, &mut client, &[fmt(1, "")]);
    assert!(
        client
            .request_file_contents(range_at(8, 0, 1000, 1000))
            .is_ok()
    );
}

#[test]
fn no_file_paths_flag_is_applied_to_descriptors() {
    let names = [
        "C:\\Users\\me\\a.txt",
        "\\\\srv\\share\\dir\\b.txt",
        "/home/me/c.txt",
        "C:\\Users\\me\\",
        "C:d.txt",
        "sub\\e.txt",
        "plain.txt",
    ];
    let files = || {
        names
            .iter()
            .map(|n| descriptor(n, 1, FD_FILESIZE))
            .collect::<Vec<_>>()
    };
    let names_of = |v: Vec<RemoteFile>| v.into_iter().map(|f| f.name).collect::<Vec<_>>();

    // With the flag, an absolute source path is cut to its last component; a relative name, which
    // describes a directory's child, stays.
    let (_, _, got) = fetched_file_list(ALL | NO_PATHS, ALL | NO_PATHS, files());
    assert_eq!(
        names_of(got),
        [
            "a.txt",
            "b.txt",
            "c.txt",
            "me",
            "d.txt",
            "sub\\e.txt",
            "plain.txt"
        ]
    );
    // One end advertising it is enough.
    let (_, _, got) = fetched_file_list(ALL, ALL | NO_PATHS, files());
    assert_eq!(names_of(got)[0], "a.txt");
    // Without it the peer's names pass through unchanged.
    let (_, _, got) = fetched_file_list(ALL, ALL, files());
    assert_eq!(names_of(got), names);

    // A file list that does not decode is an error and surfaces no data.
    let (mut client, mut server) = connected(ALL, ALL);
    copy_to(&mut server, &mut client, &[fmt(0xc001, FGD)]);
    let req = client.request_file_list().unwrap();
    deliver(&mut server, [req]);
    let resp = server.respond_data(0xc001, Some(vec![1, 2, 3])).unwrap();
    assert!(matches!(client.receive(resp), Err(ClipError::Codec(_))));
}

#[test]
fn a_file_contents_request_needs_a_remote_format_list() {
    // Mutation audit (clip_session.rs 1082): until the peer has sent a Format List nothing can be requested.
    let (mut client, _server) = connected(ALL, ALL);
    assert!(matches!(
        client.request_file_contents(range(1, 4, None)),
        Err(ClipError::NotAvailable(_))
    ));
}

#[test]
fn no_file_paths_advertised_by_this_end_alone_is_applied() {
    // The server's own capabilities carry the flag and the client's do not (the server's local flags
    // are its policy, its remote flags the client's): the server hands up the names cut, as the
    // client does when only the peer advertised it.
    let (mut client, mut server) = connected(ALL, ALL | NO_PATHS);
    assert_eq!(server.local_flags() & NO_PATHS, NO_PATHS);
    copy_to(&mut client, &mut server, &[fmt(0xc001, FGD)]);
    let req = server.request_file_list().unwrap();
    deliver(&mut client, [req]);
    let data = FileList {
        files: vec![descriptor("C:\\Users\\me\\a.txt", 1, FD_FILESIZE)],
    }
    .encode()
    .unwrap();
    let resp = client.respond_data(0xc001, Some(data)).unwrap();
    let mut out = deliver(&mut server, [resp]);
    let Event::FileList(files) = out.events.remove(0) else {
        panic!("not a file list event");
    };
    assert_eq!(
        files.into_iter().map(|f| f.name).collect::<Vec<_>>(),
        ["a.txt"]
    );
}
