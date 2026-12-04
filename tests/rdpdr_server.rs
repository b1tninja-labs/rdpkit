//! Row `rdpdr_server.*`: the server role of the RDPDR channel (MS-RDPEFS 3.3).
//!
//! Vectors are the dumps of MS-RDPEFS 4.3 to 4.11 where they apply (the server announce, the capability
//! request and the confirm are byte-equal to them); the I/O request octets are hand-typed from the
//! field tables of 2.2.1.4. The client of this crate ([`Session`]) is the peer in the whole-exchange
//! tests.

#![allow(
    clippy::many_single_char_names,
    clippy::format_collect,
    clippy::too_many_lines,
    clippy::unreadable_literal,
    clippy::similar_names,
    clippy::doc_markdown,
    clippy::type_complexity,
    clippy::assert_is_empty,
    clippy::manual_let_else,
    clippy::single_match_else,
    clippy::needless_pass_by_value,
    clippy::redundant_closure_for_method_calls,
    clippy::cast_possible_truncation
)]

use std::collections::BTreeMap;

use rdpkit::rdpdr::fsctl::{FsctlReply, FsctlRequest, code as fsctl_code};
use rdpkit::rdpdr::notify::{FileAction, FileNotifyInformation, filter};
use rdpkit::rdpdr::{
    Capabilities, CapabilitySet, CompletionBody, DeviceAnnounce, DeviceReply, DriveBackend,
    DriveSpec, GeneralCaps, IoCompletion, NotifyResult, NtStatus, OpenRequest, Pdu, Policy,
    RequestBody, Session, SessionError, VersionInfo, WriteOffset, code,
};
use rdpkit::rdpdr_server::{AbortReason, Server, ServerEvent, ServerPolicy, ServerState};

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

// MS-RDPEFS 4.3 to 4.11.
const SERVER_ANNOUNCE: &str = "72446e49 01000c00 01000000";
const CLIENT_ANNOUNCE_REPLY: &str = "72444343 01000c00 01000000";
const SERVER_CLIENTID_CONFIRM: &str = "72444343 01000c00 01000000";
const CLIENT_NAME: &str = "72444e43 01000000 00000000 1e000000 54005300 44004500 56002d00 \
    53004500 4c004600 48004f00 53005400 0000";
const SERVER_CAPS: &str = "72445053 05000000 01002c00 02000000 02000000 00000000 01000c00 \
    ffff0000 00000000 07000000 00000000 00000000 02000000 02000800 01000000 03000800 01000000 \
    04000800 02000000 05000800 01000000";
const CLIENT_CAPS: &str = "72445043 05000000 01002c00 02000000 02000000 00000600 01000c00 \
    ffff0000 00000000 07000000 00000000 00000000 00000000 02000800 01000000 03000800 01000000 \
    04000800 01000000 05000800 01000000";
const DEVICE_LIST: &str = "72444144 03000000 08000000 03000000 453a0000 00000000 00000000 \
    08000000 02000000 443a0000 00000000 00000000 08000000 01000000 433a0000 00000000 00000000";
const DEVICE_REMOVE: &str = "7244 4d44 01000000 01000000";

fn server(policy: ServerPolicy) -> Server {
    Server::new(policy).unwrap()
}

fn caps_with(io_code1: u32, extended_pdu: u32, extra_flags1: u32) -> Vec<u8> {
    Pdu::ClientCapability(Capabilities {
        sets: vec![
            CapabilitySet::General(GeneralCaps {
                version: 2,
                os_type: 2,
                os_version: 0,
                protocol_major: 1,
                protocol_minor: 12,
                io_code1,
                io_code2: 0,
                extended_pdu,
                extra_flags1,
                extra_flags2: 0,
                special_type_device_cap: 0,
            }),
            CapabilitySet::Drive(2),
        ],
    })
    .encode()
    .unwrap()
}

/// A server taken through the exchange with the dumps of 4.3 to 4.9, ready for devices.
fn ready_server(policy: ServerPolicy, caps: &[u8]) -> Server {
    let mut s = server(policy);
    s.start().unwrap();
    s.receive(&hex(CLIENT_ANNOUNCE_REPLY)).unwrap();
    s.receive(&hex(CLIENT_NAME)).unwrap();
    s.receive(caps).unwrap();
    assert_eq!(s.state(), ServerState::Ready);
    s
}

fn ready_with_drive(policy: ServerPolicy, caps: &[u8]) -> Server {
    let mut s = ready_server(policy, caps);
    s.receive(&hex(DEVICE_LIST)).unwrap();
    assert!(s.has_device(3));
    s
}

fn open_file(s: &mut Server, device: u32, file_id: u32) -> u32 {
    let (id, _) = s
        .send_request(0, device, 0, RequestBody::Create(default_create()))
        .unwrap();
    complete(s, device, id, 0, &format!("{} 01", le(file_id)));
    id
}

fn le(v: u32) -> String {
    v.to_le_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

/// Hand-typed completion: header, DeviceId, CompletionId, IoStatus, then `body`.
fn complete(
    s: &mut Server,
    device: u32,
    completion: u32,
    status: u32,
    body_hex: &str,
) -> Vec<ServerEvent> {
    s.receive(&completion_pdu(device, completion, status, body_hex))
        .unwrap()
        .events
}

fn completion_pdu(device: u32, completion: u32, status: u32, body_hex: &str) -> Vec<u8> {
    let mut v = hex("72444349");
    v.extend_from_slice(&device.to_le_bytes());
    v.extend_from_slice(&completion.to_le_bytes());
    v.extend_from_slice(&status.to_le_bytes());
    v.extend_from_slice(&hex(body_hex));
    v
}

fn read_body(length: u32) -> RequestBody {
    RequestBody::Read { length, offset: 0 }
}

// ----------------------------------------------------------------------------------------------
// The exchange.
// ----------------------------------------------------------------------------------------------

#[test]
fn server_role_state_machine() {
    // The sequence of 3.1.3 with the dumps of MS-RDPEFS 4.3 to 4.11.
    let mut s = server(ServerPolicy::default());
    assert_eq!(s.state(), ServerState::Created);
    let o = s.start().unwrap();
    assert_eq!(o.send, [hex(SERVER_ANNOUNCE)]);
    assert_eq!(s.state(), ServerState::AnnounceSent);
    assert!(s.start().is_err(), "once");

    let o = s.receive(&hex(CLIENT_ANNOUNCE_REPLY)).unwrap();
    assert!(o.send.is_empty());
    assert_eq!(
        o.events,
        [ServerEvent::ClientAnnounced(VersionInfo {
            major: 1,
            minor: 12,
            client_id: 1
        })]
    );
    assert_eq!(s.state(), ServerState::AwaitName);

    // The Client Name Request is answered with the capability request then the confirm.
    let o = s.receive(&hex(CLIENT_NAME)).unwrap();
    assert_eq!(o.send, [hex(SERVER_CAPS), hex(SERVER_CLIENTID_CONFIRM)]);
    assert_eq!(
        o.events,
        [ServerEvent::ClientNamed("TSDEV-SELFHOST".into())]
    );
    assert_eq!(s.client_name(), Some("TSDEV-SELFHOST"));
    assert_eq!(s.state(), ServerState::AwaitCapabilities);

    // The client's capabilities complete the exchange; the user has not logged on yet.
    let o = s.receive(&hex(CLIENT_CAPS)).unwrap();
    assert!(o.send.is_empty());
    assert_eq!(o.events.len(), 2);
    assert!(
        matches!(&o.events[0], ServerEvent::ClientCapabilities(c) if c.drive_version() == Some(1))
    );
    assert_eq!(o.events[1], ServerEvent::Ready);
    assert_eq!(s.state(), ServerState::Ready);
    assert!(s.client_capabilities().is_some());

    // The user logs on: 2.2.2.5 is the header alone, sent once.
    let o = s.user_logged_on().unwrap();
    assert_eq!(o.send, [hex("72444c55")]);
    assert_eq!(o.events, [ServerEvent::UserLoggedOnSent]);
    assert!(s.user_logged_on().unwrap().send.is_empty());

    // Three drives (4.10): one Server Device Announce Response each (2.2.2.1, STATUS_SUCCESS).
    let o = s.receive(&hex(DEVICE_LIST)).unwrap();
    assert_eq!(
        o.send,
        [
            hex("72447264 03000000 00000000"),
            hex("72447264 02000000 00000000"),
            hex("72447264 01000000 00000000"),
        ]
    );
    assert_eq!(o.events.len(), 3);
    assert_eq!(
        s.devices().map(|d| d.device_id).collect::<Vec<_>>(),
        [1, 2, 3]
    );

    // The Client Drive Device List Remove (4.11).
    let o = s.receive(&hex(DEVICE_REMOVE)).unwrap();
    assert_eq!(o.events, [ServerEvent::DeviceRemoved { device_id: 1 }]);
    assert!(!s.has_device(1));
    // An id that was never announced is ignored (3.3.5.2.2).
    let o = s.receive(&hex("7244 4d44 01000000 63000000")).unwrap();
    assert!(o.events.is_empty() && o.send.is_empty());
}

#[test]
fn announce_carries_the_policy_and_the_confirm_echoes_the_client() {
    let mut s = server(ServerPolicy {
        minor: 13,
        client_id: 0xAABB_CCDD,
        ..ServerPolicy::default()
    });
    assert_eq!(
        s.start().unwrap().send,
        [hex("72446e49 0100 0d00 ddccbbaa")]
    );
    // The confirm repeats the client's id, not the server's (3.3.5.1.3), under the server's minor.
    s.receive(&hex("72444343 0100 0a00 78563412")).unwrap();
    let o = s.receive(&hex(CLIENT_NAME)).unwrap();
    assert_eq!(o.send[1], hex("72444343 0100 0d00 78563412"));
}

#[test]
fn clients_without_the_capability_exchange_get_the_confirm_only() {
    // Minor below 5 (3.1.5.2, 3.3.5.1.6): the confirm alone, and devices may follow at once.
    for reply in ["72444343 0100 0200 01000000", "72444343 0100 0000 01000000"] {
        let mut s = server(ServerPolicy::default());
        s.start().unwrap();
        s.receive(&hex(reply)).unwrap();
        let o = s.receive(&hex(CLIENT_NAME)).unwrap();
        assert_eq!(o.send.len(), 1, "{reply}");
        assert_eq!(o.send[0][..4], hex("72444343"));
        assert_eq!(o.events.last(), Some(&ServerEvent::Ready));
        assert_eq!(s.state(), ServerState::Ready);
        s.receive(&hex(DEVICE_LIST)).unwrap();
        assert!(s.has_device(2));
        // No capabilities were exchanged, so nothing gates the requests and no logged-on PDU goes.
        assert!(s.client_capabilities().is_none());
        assert!(s.user_logged_on().unwrap().send.is_empty());
        s.send_request(0, 3, 0, RequestBody::Create(default_create()))
            .unwrap();
    }
    // Minor 5 starts the exchange.
    let mut s = server(ServerPolicy::default());
    s.start().unwrap();
    s.receive(&hex("72444343 0100 0500 01000000")).unwrap();
    assert_eq!(s.receive(&hex(CLIENT_NAME)).unwrap().send.len(), 2);
    // A higher major version than the server's gets no capability request either.
    let mut s = server(ServerPolicy::default());
    s.start().unwrap();
    s.receive(&hex("72444343 0200 0c00 01000000")).unwrap();
    assert_eq!(s.receive(&hex(CLIENT_NAME)).unwrap().send.len(), 1);
    assert_eq!(s.state(), ServerState::Ready);
}

fn default_create() -> rdpkit::rdpdr::CreateRequest {
    rdpkit::rdpdr::CreateRequest {
        desired_access: 0,
        allocation_size: 0,
        file_attributes: 0,
        shared_access: 0,
        create_disposition: 1,
        create_options: 0,
        path: vec![0, 0],
    }
}

#[test]
fn out_of_sequence_pdus_are_errors_and_change_nothing() {
    let mut s = server(ServerPolicy::default());
    for p in [CLIENT_ANNOUNCE_REPLY, CLIENT_NAME, CLIENT_CAPS, DEVICE_LIST] {
        assert!(matches!(
            s.receive(&hex(p)),
            Err(SessionError::Unexpected(_))
        ));
    }
    assert_eq!(s.state(), ServerState::Created);
    s.start().unwrap();
    // Before the reply: the name, capabilities, devices and completions are out of order.
    for p in [CLIENT_NAME, CLIENT_CAPS, DEVICE_LIST] {
        assert!(s.receive(&hex(p)).is_err());
    }
    assert_eq!(s.state(), ServerState::AnnounceSent);
    s.receive(&hex(CLIENT_ANNOUNCE_REPLY)).unwrap();
    // A repeated reply, capabilities before the name, devices before the capabilities.
    for p in [CLIENT_ANNOUNCE_REPLY, CLIENT_CAPS, DEVICE_LIST] {
        assert!(s.receive(&hex(p)).is_err());
    }
    assert_eq!(s.state(), ServerState::AwaitName);
    s.receive(&hex(CLIENT_NAME)).unwrap();
    for p in [CLIENT_NAME, DEVICE_LIST, DEVICE_REMOVE] {
        assert!(s.receive(&hex(p)).is_err());
    }
    assert!(
        matches!(
            s.send_request(0, 3, 0, read_body(1)),
            Err(SessionError::Unexpected(_))
        ),
        "no requests before the exchange is done"
    );
    assert!(s.send_xps_mode(1).is_err());
    assert_eq!(s.state(), ServerState::AwaitCapabilities);
    s.receive(&hex(CLIENT_CAPS)).unwrap();
    // PDUs that only a server sends, and a repeated capability response.
    for p in [
        SERVER_ANNOUNCE,
        SERVER_CAPS,
        CLIENT_CAPS,
        CLIENT_NAME,
        "72444c55",
        "72447264 03000000 00000000",
    ] {
        assert!(s.receive(&hex(p)).is_err(), "{p}");
    }
    let io = rdpkit::rdpdr::IoRequest {
        device_id: 3,
        file_id: 0,
        completion_id: 1,
        body: RequestBody::Close,
    }
    .encode()
    .unwrap();
    assert!(s.receive(&io).is_err());
    // Malformed, truncated and unknown packets, and an oversize one.
    assert!(matches!(
        s.receive(&hex("7244")),
        Err(SessionError::Codec(_))
    ));
    assert!(matches!(
        s.receive(&hex("1234 5678")),
        Err(SessionError::Codec(_))
    ));
    let mut small = server(ServerPolicy {
        max_pdu: 12,
        ..ServerPolicy::default()
    });
    small.start().unwrap();
    small.receive(&hex(CLIENT_ANNOUNCE_REPLY)).unwrap();
    assert_eq!(
        small.receive(&hex(CLIENT_NAME)),
        Err(SessionError::LimitExceeded("PDU size"))
    );
    assert_eq!(small.state(), ServerState::AwaitName);
    // Termination ends everything.
    s.terminate();
    assert_eq!(s.state(), ServerState::Terminated);
    assert!(s.receive(&hex(DEVICE_LIST)).is_err());
    assert!(s.user_logged_on().is_err());
}

#[test]
fn policy_is_validated() {
    for minor in [0, 1, 3, 11, 14] {
        assert!(
            Server::new(ServerPolicy {
                minor,
                ..ServerPolicy::default()
            })
            .is_err()
        );
    }
    for minor in [2, 5, 10, 12, 13] {
        assert!(
            Server::new(ServerPolicy {
                minor,
                ..ServerPolicy::default()
            })
            .is_ok()
        );
    }
    for p in [
        ServerPolicy {
            max_pdu: 0,
            ..ServerPolicy::default()
        },
        ServerPolicy {
            max_devices: 0,
            ..ServerPolicy::default()
        },
        ServerPolicy {
            max_open_files: 0,
            ..ServerPolicy::default()
        },
        ServerPolicy {
            max_outstanding: 0,
            ..ServerPolicy::default()
        },
    ] {
        assert!(Server::new(p).is_err());
    }
}

#[test]
fn user_logged_on_waits_for_the_client_to_allow_it() {
    // Already logged on when the exchange ends and the client allows it: sent with the capabilities.
    let mut s = server(ServerPolicy {
        user_logged_on: true,
        ..ServerPolicy::default()
    });
    s.start().unwrap();
    s.receive(&hex(CLIENT_ANNOUNCE_REPLY)).unwrap();
    s.receive(&hex(CLIENT_NAME)).unwrap();
    let o = s.receive(&hex(CLIENT_CAPS)).unwrap();
    assert_eq!(o.send, [hex("72444c55")]);
    assert_eq!(o.events.last(), Some(&ServerEvent::UserLoggedOnSent));
    assert!(s.user_logged_on().unwrap().send.is_empty(), "once");

    // Logging on before the capabilities: held until they arrive.
    let mut s = server(ServerPolicy::default());
    s.start().unwrap();
    s.receive(&hex(CLIENT_ANNOUNCE_REPLY)).unwrap();
    s.receive(&hex(CLIENT_NAME)).unwrap();
    assert!(s.user_logged_on().unwrap().send.is_empty());
    assert_eq!(
        s.receive(&hex(CLIENT_CAPS)).unwrap().send,
        [hex("72444c55")]
    );

    // A client that does not set RDPDR_USER_LOGGEDON_PDU is never sent it.
    let mut s = server(ServerPolicy {
        user_logged_on: true,
        ..ServerPolicy::default()
    });
    s.start().unwrap();
    s.receive(&hex(CLIENT_ANNOUNCE_REPLY)).unwrap();
    s.receive(&hex(CLIENT_NAME)).unwrap();
    let o = s
        .receive(&caps_with(
            0xFFFF,
            code::RDPDR_DEVICE_REMOVE_PDUS | code::RDPDR_CLIENT_DISPLAY_NAME_PDU,
            0,
        ))
        .unwrap();
    assert!(o.send.is_empty());
    assert!(!o.events.contains(&ServerEvent::UserLoggedOnSent));
    assert!(s.user_logged_on().unwrap().send.is_empty());
}

// ----------------------------------------------------------------------------------------------
// Devices.
// ----------------------------------------------------------------------------------------------

fn announce(device_type: u32, id: u32, dos: &[u8]) -> DeviceAnnounce {
    let mut name = [0u8; 8];
    name[..dos.len()].copy_from_slice(dos);
    DeviceAnnounce {
        device_type,
        device_id: id,
        preferred_dos_name: name,
        device_data: vec![],
    }
}

fn list(devs: Vec<DeviceAnnounce>) -> Vec<u8> {
    Pdu::DeviceListAnnounce(devs).encode().unwrap()
}

fn status_of(pdu: &[u8]) -> (u32, u32) {
    match Pdu::decode(pdu).unwrap() {
        Pdu::DeviceReply(DeviceReply {
            device_id,
            result_code,
        }) => (device_id, result_code.0),
        p => panic!("{p:?}"),
    }
}

#[test]
fn device_announcements_are_answered_one_by_one() {
    let mut s = ready_server(ServerPolicy::default(), &hex(CLIENT_CAPS));
    // A drive, a smart card, a printer, a serial port; a type nobody defined is refused (3.1.5.2),
    // and a name 2.2.1.3 does not allow (a slash) is refused with INVALID_PARAMETER.
    let o = s
        .receive(&list(vec![
            announce(8, 1, b"C:"),
            announce(32, 2, b"SCARD"),
            announce(4, 3, b"LPT1"),
            announce(1, 4, b"COM1"),
            announce(0x77, 5, b"X"),
            announce(8, 6, b"A/B"),
        ]))
        .unwrap();
    let got: Vec<(u32, u32)> = o.send.iter().map(|p| status_of(p)).collect();
    assert_eq!(
        got,
        [
            (1, 0),
            (2, 0),
            (3, 0),
            (4, 0),
            (5, NtStatus::NOT_SUPPORTED.0),
            (6, NtStatus::INVALID_PARAMETER.0)
        ]
    );
    assert_eq!(s.devices().count(), 4);
    assert!(!s.has_device(5) && !s.has_device(6));
    assert!(matches!(
        &o.events[4],
        ServerEvent::DeviceAnnounced { status, .. } if *status == NtStatus::NOT_SUPPORTED
    ));

    // The policy chooses the types: no printers, no ports.
    let mut s = ready_server(
        ServerPolicy {
            accepted_device_types: code::RDPDR_DTYP_FILESYSTEM | code::RDPDR_DTYP_SMARTCARD,
            ..ServerPolicy::default()
        },
        &hex(CLIENT_CAPS),
    );
    let o = s
        .receive(&list(vec![announce(4, 1, b"LPT1"), announce(8, 2, b"C:")]))
        .unwrap();
    assert_eq!(
        o.send.iter().map(|p| status_of(p)).collect::<Vec<_>>(),
        [(1, NtStatus::NOT_SUPPORTED.0), (2, 0)]
    );

    // More announcements later are allowed (3.2.5.1.9); an id used before and not removed ends
    // the protocol (3.3.5.2.1) and the whole list is refused with the state unchanged.
    s.receive(&list(vec![announce(8, 3, b"D:")])).unwrap();
    for bad in [
        list(vec![announce(8, 9, b"E:"), announce(8, 2, b"F:")]),
        list(vec![announce(8, 7, b"E:"), announce(8, 7, b"F:")]),
    ] {
        assert!(matches!(s.receive(&bad), Err(SessionError::Duplicate(_))));
    }
    assert!(!s.has_device(9) && !s.has_device(7));
    assert_eq!(s.devices().count(), 2);
    // A removed id may be announced again.
    s.receive(&hex("7244 4d44 01000000 02000000")).unwrap();
    s.receive(&list(vec![announce(8, 2, b"F:")])).unwrap();
    assert!(s.has_device(2));
}

#[test]
fn a_pdu_over_the_size_limit_is_refused_before_it_is_read() {
    let mut s = ready_server(
        ServerPolicy {
            max_pdu: 100,
            ..ServerPolicy::default()
        },
        &hex(CLIENT_CAPS),
    );
    // Ten drives: a well-formed list of 208 octets, which the server may not take.
    let big = list((1..=10).map(|i| announce(8, i, b"C:")).collect());
    assert!(big.len() > 100);
    assert_eq!(
        s.receive(&big),
        Err(SessionError::LimitExceeded("PDU size"))
    );
    assert_eq!(s.devices().count(), 0);
    // Under the limit the same kind of list is taken.
    let ok = list((1..=3).map(|i| announce(8, i, b"C:")).collect());
    assert!(ok.len() <= 100);
    s.receive(&ok).unwrap();
    assert_eq!(s.devices().count(), 3);
}

#[test]
fn the_device_limit_is_enforced_before_anything_changes() {
    let mut s = ready_server(
        ServerPolicy {
            max_devices: 2,
            ..ServerPolicy::default()
        },
        &hex(CLIENT_CAPS),
    );
    s.receive(&list(vec![announce(8, 1, b"C:")])).unwrap();
    assert_eq!(
        s.receive(&list(vec![announce(8, 2, b"D:"), announce(8, 3, b"E:")])),
        Err(SessionError::LimitExceeded("devices"))
    );
    assert_eq!(s.devices().count(), 1);
    // Refused devices do not count against the limit.
    s.receive(&list(vec![announce(0x55, 2, b"Z"), announce(8, 3, b"E:")]))
        .unwrap();
    assert_eq!(s.devices().count(), 2);
}

// ----------------------------------------------------------------------------------------------
// Requests and completions.
// ----------------------------------------------------------------------------------------------

#[test]
fn requests_are_sent_with_fresh_completion_ids_and_matched_by_device_and_id() {
    let mut s = ready_with_drive(ServerPolicy::default(), &hex(CLIENT_CAPS));
    // A create: FileId 0 whatever the caller passed, CompletionId 1 (the 4.12 layout, DERIVED).
    let (id1, o) = s
        .send_request(
            0,
            3,
            99,
            RequestBody::Create(rdpkit::rdpdr::CreateRequest {
                desired_access: 0x80,
                allocation_size: 0,
                file_attributes: 0,
                shared_access: 7,
                create_disposition: 1,
                create_options: 1,
                path: vec![],
            }),
        )
        .unwrap();
    assert_eq!(id1, 1);
    assert_eq!(
        o.send,
        [hex(
            "72445249 03000000 00000000 01000000 00000000 00000000 80000000 00000000 00000000 \
             00000000 07000000 01000000 01000000 00000000"
        )]
    );
    assert_eq!(s.outstanding(), 1);

    // Completions are matched by DeviceId and CompletionId together.
    assert!(
        s.receive(&completion_pdu(3, 2, 0, "07000000 01")).is_err(),
        "an id that was not sent"
    );
    assert!(
        s.receive(&completion_pdu(2, 1, 0, "07000000 01")).is_err(),
        "right id, other device"
    );
    assert_eq!(s.outstanding(), 1, "errors change nothing");
    let ev = complete(&mut s, 3, 1, 0, "07000000 01");
    assert_eq!(ev.len(), 1);
    let ServerEvent::Completion {
        file_id,
        completion,
    } = &ev[0]
    else {
        panic!()
    };
    assert_eq!(*file_id, 7);
    assert_eq!(
        completion.body,
        CompletionBody::Create {
            file_id: 7,
            information: 1
        }
    );
    assert_eq!((completion.device_id, completion.completion_id), (3, 1));
    assert_eq!(s.outstanding(), 0);
    assert!(s.is_open(3, 7) && s.open_files() == 1);
    // Completed once: a second completion is an error.
    assert!(s.receive(&completion_pdu(3, 1, 0, "07000000 01")).is_err());

    // A read on the file: the 4.14 request layout, CompletionId 2, the answer typed as a read.
    let (id2, o) = s
        .send_request(
            0,
            3,
            7,
            RequestBody::Read {
                length: 0x600,
                offset: 0x2c00,
            },
        )
        .unwrap();
    assert_eq!(id2, 2);
    assert_eq!(
        o.send,
        [hex(
            "72445249 03000000 07000000 02000000 03000000 00000000 00060000 002c0000 00000000 \
             00000000 00000000 00000000 00000000 00000000"
        )]
    );
    let ev = complete(&mut s, 3, 2, 0, "05000000 6865 6c6c6f");
    let ServerEvent::Completion { completion, .. } = &ev[0] else {
        panic!()
    };
    assert_eq!(completion.body, CompletionBody::Read(b"hello".to_vec()));

    // A failure status completes the request too, and a create that failed opens nothing.
    let (id3, _) = s
        .send_request(0, 3, 0, RequestBody::Create(default_create()))
        .unwrap();
    let ev = complete(
        &mut s,
        3,
        id3,
        NtStatus::OBJECT_NAME_NOT_FOUND.0,
        "00000000 00",
    );
    let ServerEvent::Completion { completion, .. } = &ev[0] else {
        panic!()
    };
    assert_eq!(completion.io_status, NtStatus::OBJECT_NAME_NOT_FOUND);
    assert_eq!(s.open_files(), 1);

    // A body that does not decode as the request's kind leaves the request outstanding.
    let (id4, _) = s
        .send_request(
            0,
            3,
            7,
            RequestBody::Write {
                offset: 0,
                data: vec![1, 2, 3],
            },
        )
        .unwrap();
    assert!(s.receive(&completion_pdu(3, id4, 0, "")).is_err());
    assert_eq!(s.outstanding(), 1);
    let ev = complete(&mut s, 3, id4, 0, "03000000 00");
    assert!(matches!(
        &ev[0],
        ServerEvent::Completion { completion, .. } if completion.body == CompletionBody::Write { length: 3 }
    ));

    // Closing: the file goes away with the completion, not with the request.
    let (id5, o) = s.send_request(0, 3, 7, RequestBody::Close).unwrap();
    assert_eq!(
        o.send,
        [hex(
            "72445249 03000000 07000000 05000000 02000000 00000000 00000000 00000000 00000000 \
             00000000 00000000 00000000 00000000 00000000"
        )]
    );
    assert!(s.is_open(3, 7));
    complete(&mut s, 3, id5, 0, "00000000");
    assert!(!s.is_open(3, 7));
    assert!(
        s.send_request(0, 3, 7, read_body(1)).is_err(),
        "the FileId is no longer valid"
    );
}

#[test]
fn completions_may_not_exceed_what_the_request_allowed() {
    let mut s = ready_with_drive(ServerPolicy::default(), &hex(CLIENT_CAPS));
    let f = open_file(&mut s, 3, 7);
    let _ = f;
    // A read answered with more than it asked for.
    let (r, _) = s.send_request(0, 3, 7, read_body(2)).unwrap();
    assert!(matches!(
        s.receive(&completion_pdu(3, r, 0, "03000000 616263")),
        Err(SessionError::Invalid(_))
    ));
    assert_eq!(s.outstanding(), 1);
    complete(&mut s, 3, r, 0, "02000000 6162");
    // Control output beyond OutputBufferLength.
    let (c, _) = s
        .send_request(
            0,
            3,
            7,
            RequestBody::DeviceControl {
                output_buffer_length: 1,
                io_control_code: 0x1234,
                input: vec![],
            },
        )
        .unwrap();
    assert!(
        s.receive(&completion_pdu(3, c, 0, "02000000 0102"))
            .is_err()
    );
    complete(&mut s, 3, c, 0, "01000000 01");
    // A write count above the data sent.
    let (w, _) = s
        .send_request(
            0,
            3,
            7,
            RequestBody::Write {
                offset: 0,
                data: vec![0; 4],
            },
        )
        .unwrap();
    assert!(s.receive(&completion_pdu(3, w, 0, "05000000 00")).is_err());
    complete(&mut s, 3, w, 0, "04000000 00");
    // Set information must report the length of its buffer; set volume likewise.
    for body in [
        RequestBody::SetInformation {
            class: 4,
            buffer: vec![0; 36],
        },
        RequestBody::SetVolumeInformation {
            class: 2,
            buffer: vec![0; 10],
        },
    ] {
        let (i, _) = s.send_request(0, 3, 7, body).unwrap();
        assert!(s.receive(&completion_pdu(3, i, 0, "05000000 00")).is_err());
        assert_eq!(s.outstanding(), 1);
        // A failure status carries no meaningful length and is accepted.
        let ev = complete(&mut s, 3, i, NtStatus::ACCESS_DENIED.0, "00000000 00");
        assert_eq!(ev.len(), 1);
    }
    let (i, _) = s
        .send_request(
            0,
            3,
            7,
            RequestBody::SetInformation {
                class: 4,
                buffer: vec![0; 36],
            },
        )
        .unwrap();
    complete(&mut s, 3, i, 0, "24000000 00");
}

#[test]
fn what_the_server_may_send_is_bounded() {
    let mut s = ready_server(ServerPolicy::default(), &hex(CLIENT_CAPS));
    // No device yet.
    assert_eq!(
        s.send_request(0, 3, 0, RequestBody::Create(default_create()))
            .map(|_| ()),
        Err(SessionError::NotAvailable("device"))
    );
    s.receive(&list(vec![
        announce(8, 3, b"C:"),
        announce(4, 4, b"LPT1"),
        announce(32, 5, b"SCARD"),
    ]))
    .unwrap();
    // A file that was never opened.
    assert_eq!(
        s.send_request(0, 3, 5, read_body(1)).map(|_| ()),
        Err(SessionError::NotAvailable("file id"))
    );
    // A function the protocol does not describe.
    assert!(matches!(
        s.send_request(
            0,
            3,
            0,
            RequestBody::Other {
                major: 0x14,
                minor: 0,
                body: vec![]
            }
        ),
        Err(SessionError::NotAllowed(_))
    ));
    // File system functions only go to file system devices.
    let _ = open_file(&mut s, 4, 1);
    for body in [
        RequestBody::QueryInformation {
            class: 4,
            buffer: vec![],
        },
        RequestBody::QueryVolumeInformation {
            class: 1,
            buffer: vec![],
        },
        RequestBody::QueryDirectory {
            class: 1,
            initial_query: true,
            path: vec![],
        },
        RequestBody::NotifyChangeDirectory {
            watch_tree: false,
            completion_filter: 1,
        },
        RequestBody::LockControl {
            operation: 2,
            wait: false,
            locks: vec![],
        },
        RequestBody::SetInformation {
            class: 4,
            buffer: vec![],
        },
        RequestBody::SetVolumeInformation {
            class: 2,
            buffer: vec![],
        },
    ] {
        assert!(matches!(
            s.send_request(0, 4, 1, body),
            Err(SessionError::NotAllowed(_))
        ));
    }
    // Read, write, control and close are for every device.
    s.send_request(
        0,
        4,
        1,
        RequestBody::Write {
            offset: 0,
            data: vec![1],
        },
    )
    .unwrap();
    s.send_request(
        0,
        4,
        1,
        RequestBody::DeviceControl {
            output_buffer_length: 0,
            io_control_code: 1,
            input: vec![],
        },
    )
    .unwrap();
    s.send_request(0, 4, 1, RequestBody::Close).unwrap();

    // The client's ioCode1 gates the requests: here no read and no directory control.
    let mut s = ready_with_drive(
        ServerPolicy::default(),
        &caps_with(
            0xFFFF & !code::RDPDR_IRP_MJ_READ & !code::RDPDR_IRP_MJ_DIRECTORY_CONTROL,
            7,
            0,
        ),
    );
    let _ = open_file(&mut s, 3, 1);
    assert!(matches!(
        s.send_request(0, 3, 1, read_body(1)),
        Err(SessionError::NotAllowed(_))
    ));
    assert!(matches!(
        s.send_request(
            0,
            3,
            1,
            RequestBody::NotifyChangeDirectory {
                watch_tree: false,
                completion_filter: 1
            }
        ),
        Err(SessionError::NotAllowed(_))
    ));
    assert!(matches!(
        s.send_request(
            0,
            3,
            1,
            RequestBody::QueryDirectory {
                class: 1,
                initial_query: true,
                path: vec![]
            }
        ),
        Err(SessionError::NotAllowed(_))
    ));
    s.send_request(
        0,
        3,
        1,
        RequestBody::Write {
            offset: 0,
            data: vec![],
        },
    )
    .unwrap();
    // A bit that is not set blocks only its own function: create needs RDPDR_IRP_MJ_CREATE.
    let mut s = ready_with_drive(
        ServerPolicy::default(),
        &caps_with(0xFFFF & !code::RDPDR_IRP_MJ_CREATE, 7, 0),
    );
    assert!(matches!(
        s.send_request(0, 3, 0, RequestBody::Create(default_create())),
        Err(SessionError::NotAllowed(_))
    ));
    for (mask, body) in [
        (
            code::RDPDR_IRP_MJ_WRITE,
            RequestBody::Write {
                offset: 0,
                data: vec![],
            },
        ),
        (
            code::RDPDR_IRP_MJ_DEVICE_CONTROL,
            RequestBody::DeviceControl {
                output_buffer_length: 0,
                io_control_code: 1,
                input: vec![],
            },
        ),
        (
            code::RDPDR_IRP_MJ_QUERY_VOLUME_INFORMATION,
            RequestBody::QueryVolumeInformation {
                class: 1,
                buffer: vec![],
            },
        ),
        (
            code::RDPDR_IRP_MJ_SET_VOLUME_INFORMATION,
            RequestBody::SetVolumeInformation {
                class: 2,
                buffer: vec![],
            },
        ),
        (
            code::RDPDR_IRP_MJ_QUERY_INFORMATION,
            RequestBody::QueryInformation {
                class: 4,
                buffer: vec![],
            },
        ),
        (
            code::RDPDR_IRP_MJ_SET_INFORMATION,
            RequestBody::SetInformation {
                class: 4,
                buffer: vec![],
            },
        ),
        (
            code::RDPDR_IRP_MJ_LOCK_CONTROL,
            RequestBody::LockControl {
                operation: 2,
                wait: false,
                locks: vec![],
            },
        ),
        (code::RDPDR_IRP_MJ_CLOSE, RequestBody::Close),
    ] {
        let mut s = ready_with_drive(ServerPolicy::default(), &caps_with(0xFFFF & !mask, 7, 0));
        let _ = open_file(&mut s, 3, 1);
        assert!(
            matches!(
                s.send_request(0, 3, 1, body.clone()),
                Err(SessionError::NotAllowed(_))
            ),
            "{body:?}"
        );
    }

    // Outstanding requests are capped, and an error sends nothing.
    let mut s = ready_with_drive(
        ServerPolicy {
            max_outstanding: 2,
            ..ServerPolicy::default()
        },
        &caps_with(0xFFFF, 7, 1),
    );
    let _ = open_file(&mut s, 3, 1);
    s.send_request(0, 3, 1, read_body(1)).unwrap();
    s.send_request(0, 3, 1, read_body(1)).unwrap();
    assert_eq!(
        s.send_request(0, 3, 1, read_body(1)).map(|_| ()),
        Err(SessionError::LimitExceeded("outstanding requests"))
    );
    assert_eq!(s.outstanding(), 2);
    // Files are capped: the create completes, the next file is refused.
    let mut s = ready_with_drive(
        ServerPolicy {
            max_open_files: 1,
            ..ServerPolicy::default()
        },
        &hex(CLIENT_CAPS),
    );
    let _ = open_file(&mut s, 3, 1);
    let (id, _) = s
        .send_request(0, 3, 0, RequestBody::Create(default_create()))
        .unwrap();
    assert_eq!(
        s.receive(&completion_pdu(3, id, 0, "02000000 01")),
        Err(SessionError::LimitExceeded("open files"))
    );
    assert_eq!(s.open_files(), 1);
    assert_eq!(s.outstanding(), 1);
    // A PDU over max_pdu is not sent and nothing is remembered.
    let mut s = ready_with_drive(
        ServerPolicy {
            max_pdu: 100,
            ..ServerPolicy::default()
        },
        &hex(CLIENT_CAPS),
    );
    let _ = open_file(&mut s, 3, 1);
    assert_eq!(
        s.send_request(
            0,
            3,
            1,
            RequestBody::Write {
                offset: 0,
                data: vec![0; 64]
            }
        )
        .map(|_| ()),
        Err(SessionError::LimitExceeded("PDU size"))
    );
    assert_eq!(s.outstanding(), 0);
}

#[test]
fn reads_and_writes_overlap_only_with_enable_asyncio() {
    // 3.3.5.2.8 and 3.3.5.2.9: one read and one write at a time per file unless ENABLE_ASYNCIO.
    let mut s = ready_with_drive(ServerPolicy::default(), &caps_with(0xFFFF, 7, 0));
    let _ = open_file(&mut s, 3, 1);
    let _ = open_file(&mut s, 3, 2);
    let (r, _) = s.send_request(0, 3, 1, read_body(1)).unwrap();
    assert!(matches!(
        s.send_request(0, 3, 1, read_body(1)),
        Err(SessionError::NotAllowed(_))
    ));
    // Another file, and a write on the same file, are not blocked by the read.
    s.send_request(0, 3, 2, read_body(1)).unwrap();
    let (w, _) = s
        .send_request(
            0,
            3,
            1,
            RequestBody::Write {
                offset: 0,
                data: vec![1],
            },
        )
        .unwrap();
    assert!(matches!(
        s.send_request(
            0,
            3,
            1,
            RequestBody::Write {
                offset: 0,
                data: vec![1]
            }
        ),
        Err(SessionError::NotAllowed(_))
    ));
    complete(&mut s, 3, r, 0, "01000000 00");
    s.send_request(0, 3, 1, read_body(1)).unwrap();
    complete(&mut s, 3, w, 0, "01000000 00");
    s.send_request(
        0,
        3,
        1,
        RequestBody::Write {
            offset: 0,
            data: vec![1],
        },
    )
    .unwrap();

    let mut s = ready_with_drive(
        ServerPolicy::default(),
        &caps_with(0xFFFF, 7, code::ENABLE_ASYNCIO),
    );
    let _ = open_file(&mut s, 3, 1);
    for _ in 0..3 {
        s.send_request(0, 3, 1, read_body(1)).unwrap();
        s.send_request(
            0,
            3,
            1,
            RequestBody::Write {
                offset: 0,
                data: vec![1],
            },
        )
        .unwrap();
    }
    assert_eq!(s.outstanding(), 6);
}

#[test]
fn removing_a_device_aborts_its_requests_and_forgets_its_files() {
    let mut s = ready_server(ServerPolicy::default(), &caps_with(0xFFFF, 7, 1));
    s.receive(&list(vec![announce(8, 1, b"C:"), announce(8, 2, b"D:")]))
        .unwrap();
    let _ = open_file(&mut s, 1, 5);
    let _ = open_file(&mut s, 2, 5);
    let (a, _) = s.send_request(0, 1, 5, read_body(1)).unwrap();
    let (b, _) = s.send_request(0, 2, 5, read_body(1)).unwrap();
    let o = s.receive(&hex("7244 4d44 01000000 01000000")).unwrap();
    assert_eq!(
        o.events,
        [
            ServerEvent::Aborted {
                device_id: 1,
                completion_id: a,
                reason: AbortReason::DeviceRemoved
            },
            ServerEvent::DeviceRemoved { device_id: 1 },
        ]
    );
    assert_eq!(s.outstanding(), 1);
    assert_eq!(s.open_files(), 1);
    assert!(!s.is_open(1, 5) && s.is_open(2, 5));
    // The other device is untouched; the removed one is gone.
    assert!(s.receive(&completion_pdu(1, a, 0, "00000000")).is_err());
    complete(&mut s, 2, b, 0, "00000000");
    assert!(s.send_request(0, 1, 5, read_body(1)).is_err());
    // Terminating the channel aborts the rest.
    s.send_request(0, 2, 5, read_body(1)).unwrap();
    let o = s.terminate();
    assert_eq!(o.events.len(), 1);
    assert!(matches!(
        o.events[0],
        ServerEvent::Aborted {
            reason: AbortReason::ChannelClosed,
            ..
        }
    ));
    assert_eq!(s.outstanding(), 0);
    assert_eq!(s.devices().count(), 0);
}

// ----------------------------------------------------------------------------------------------
// Time.
// ----------------------------------------------------------------------------------------------

#[test]
fn timeouts_come_from_the_callers_clock() {
    let policy = ServerPolicy {
        request_timeout: Some(10),
        max_abandoned: 2,
        ..ServerPolicy::default()
    };
    let mut s = ready_with_drive(policy, &caps_with(0xFFFF, 7, 1));
    let _ = open_file(&mut s, 3, 1);
    let (a, _) = s.send_request(100, 3, 1, read_body(4)).unwrap();
    let (b, _) = s.send_request(105, 3, 1, read_body(4)).unwrap();
    // Nothing is due, a clock that went backwards expires nothing.
    assert!(s.poll_timeouts(109).events.is_empty());
    assert!(s.poll_timeouts(0).events.is_empty());
    assert_eq!(s.outstanding(), 2);
    // `a` is due at exactly 110, `b` at 115.
    let o = s.poll_timeouts(110);
    assert_eq!(
        o.events,
        [ServerEvent::TimedOut {
            device_id: 3,
            completion_id: a
        }]
    );
    assert!(o.send.is_empty());
    assert_eq!(s.outstanding(), 1);
    // A late answer is recognised and reported apart; the id is not reused meanwhile.
    let (c, _) = s.send_request(111, 3, 1, read_body(4)).unwrap();
    assert!(c != a && c != b);
    let ev = complete(&mut s, 3, a, 0, "02000000 6162");
    assert!(matches!(
        &ev[0],
        ServerEvent::LateCompletion { completion, .. } if completion.body == CompletionBody::Read(b"ab".to_vec())
    ));
    // Once answered it is forgotten: a second answer is an error.
    assert!(s.receive(&completion_pdu(3, a, 0, "00000000")).is_err());
    // A late create still opens the file, so that the caller can close it.
    let (cr, _) = s
        .send_request(120, 3, 0, RequestBody::Create(default_create()))
        .unwrap();
    s.poll_timeouts(130);
    assert!(!s.is_open(3, 9));
    let ev = complete(&mut s, 3, cr, 0, "09000000 01");
    assert!(matches!(
        &ev[0],
        ServerEvent::LateCompletion { file_id: 9, .. }
    ));
    assert!(s.is_open(3, 9));
    // A late read is not held to the bound of its request: only on time answers are checked, but
    // it is still read as a read.
    // The memory of abandoned requests is bounded: with a cap of two the oldest is forgotten.
    let mut s = ready_with_drive(
        ServerPolicy {
            request_timeout: Some(1),
            max_abandoned: 2,
            ..ServerPolicy::default()
        },
        &caps_with(0xFFFF, 7, 1),
    );
    let _ = open_file(&mut s, 3, 1);
    let ids: Vec<u32> = (0..3)
        .map(|_| s.send_request(0, 3, 1, read_body(1)).unwrap().0)
        .collect();
    assert_eq!(s.poll_timeouts(5).events.len(), 3);
    assert!(
        s.receive(&completion_pdu(3, ids[0], 0, "00000000"))
            .is_err(),
        "evicted"
    );
    complete(&mut s, 3, ids[1], 0, "00000000");
    complete(&mut s, 3, ids[2], 0, "00000000");

    // Without a timeout nothing ever expires (3.1.5.2).
    let mut s = ready_with_drive(ServerPolicy::default(), &caps_with(0xFFFF, 7, 1));
    let _ = open_file(&mut s, 3, 1);
    s.send_request(0, 3, 1, read_body(1)).unwrap();
    assert!(s.poll_timeouts(u64::MAX).events.is_empty());
    assert_eq!(s.outstanding(), 1);
    // A request sent in the far future does not overflow.
    let mut s = ready_with_drive(
        ServerPolicy {
            request_timeout: Some(5),
            ..ServerPolicy::default()
        },
        &caps_with(0xFFFF, 7, 1),
    );
    let _ = open_file(&mut s, 3, 1);
    s.send_request(u64::MAX, 3, 1, read_body(1)).unwrap();
    assert!(s.poll_timeouts(0).events.is_empty());
}

// ----------------------------------------------------------------------------------------------
// Printer PDUs.
// ----------------------------------------------------------------------------------------------

#[test]
fn xps_mode_and_printer_cache_pdus() {
    let mut s = ready_server(ServerPolicy::default(), &hex(CLIENT_CAPS));
    // MS-RDPEPC 2.2.2.2 over the RDPDR header with RDPDR_CTYP_PRN (0x5052) and PAKID_PRN_USING_XPS (0x5543).
    assert_eq!(
        s.send_xps_mode(7).unwrap().send,
        [hex("52504355 07000000 00000000")]
    );
    let c = Pdu::PrnCacheData(rdpkit::rdpdr::PrnCacheData::Delete {
        printer_name: vec![0x41, 0, 0, 0],
    });
    let o = s.receive(&c.encode().unwrap()).unwrap();
    assert!(matches!(&o.events[0], ServerEvent::PrinterCache(_)));
}

// ----------------------------------------------------------------------------------------------
// The server against the client of this crate.
// ----------------------------------------------------------------------------------------------

#[derive(Default)]
struct Mem {
    files: BTreeMap<String, Vec<u8>>,
}

impl DriveBackend for Mem {
    type Handle = String;

    fn open(&mut self, r: &OpenRequest) -> Result<String, NtStatus> {
        let p = r.path.to_backslash_string();
        if r.create_disposition == code::FILE_OPEN
            && !self.files.contains_key(&p)
            && !r.path.is_root()
        {
            return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
        }
        if !r.path.is_root() {
            self.files.entry(p.clone()).or_default();
        }
        Ok(p)
    }

    fn close(&mut self, _h: String, _delete: bool) -> Result<(), NtStatus> {
        Ok(())
    }

    fn read(&mut self, h: &mut String, offset: u64, length: u32) -> Result<Vec<u8>, NtStatus> {
        let f = self.files.get(h.as_str()).ok_or(NtStatus::UNSUCCESSFUL)?;
        let at = usize::try_from(offset).unwrap().min(f.len());
        let end = (at + length as usize).min(f.len());
        Ok(f[at..end].to_vec())
    }

    fn write(&mut self, h: &mut String, at: WriteOffset, data: &[u8]) -> Result<u32, NtStatus> {
        let f = self
            .files
            .get_mut(h.as_str())
            .ok_or(NtStatus::UNSUCCESSFUL)?;
        let start = match at {
            WriteOffset::At(o) => usize::try_from(o).unwrap(),
            WriteOffset::Append => f.len(),
        };
        if f.len() < start + data.len() {
            f.resize(start + data.len(), 0);
        }
        f[start..start + data.len()].copy_from_slice(data);
        Ok(u32::try_from(data.len()).unwrap())
    }

    fn fsctl(
        &mut self,
        _h: &mut String,
        request: &FsctlRequest,
        _raw: &[u8],
        _max: u32,
    ) -> Result<FsctlReply, NtStatus> {
        match request {
            FsctlRequest::GetCompression => Ok(FsctlReply::Compression(2)),
            FsctlRequest::SetSparse(_) => Ok(FsctlReply::Empty),
            _ => Err(NtStatus::NOT_SUPPORTED),
        }
    }

    fn notify_change(
        &mut self,
        _h: &mut String,
        _w: bool,
        _f: u32,
    ) -> Result<NotifyResult, NtStatus> {
        Ok(NotifyResult::Pending)
    }
}

/// Deliver PDUs between the two ends until both are quiet; return the server's events.
fn pump(srv: &mut Server, cli: &mut Session<Mem>, mut to_client: Vec<Vec<u8>>) -> Vec<ServerEvent> {
    let mut events = Vec::new();
    for _ in 0..50 {
        if to_client.is_empty() {
            return events;
        }
        let mut to_server = Vec::new();
        for p in to_client.drain(..) {
            to_server.extend(cli.receive(&p).unwrap().send);
        }
        for p in to_server {
            let o = srv.receive(&p).unwrap();
            events.extend(o.events);
            to_client.extend(o.send);
        }
    }
    panic!("the ends did not go quiet");
}

fn pair(client_minor: u16) -> (Server, Session<Mem>) {
    let mut srv = server(ServerPolicy {
        user_logged_on: true,
        ..ServerPolicy::default()
    });
    let mut mem = Mem::default();
    mem.files
        .insert("\\hello.txt".into(), b"hello world".to_vec());
    let mut cli = Session::new(
        mem,
        Policy {
            protocol_minor: client_minor,
            ..Policy::default()
        },
        vec![DriveSpec {
            device_id: 3,
            name: "Share".into(),
            read_only: false,
        }],
    )
    .unwrap();
    let first = srv.start().unwrap().send;
    let ev = pump(&mut srv, &mut cli, first);
    assert_eq!(srv.state(), ServerState::Ready);
    assert!(ev.contains(&ServerEvent::Ready));
    assert!(srv.has_device(3), "the drive was announced and accepted");
    assert!(
        cli.drive_accepted(3),
        "the server's reply reached the client"
    );
    (srv, cli)
}

/// Send a request, run it through the client, return the server's events.
fn roundtrip(
    srv: &mut Server,
    cli: &mut Session<Mem>,
    file: u32,
    body: RequestBody,
) -> (u32, Vec<ServerEvent>) {
    let (id, o) = srv.send_request(0, 3, file, body).unwrap();
    let ev = pump_to_client(srv, cli, o.send);
    (id, ev)
}

fn pump_to_client(
    srv: &mut Server,
    cli: &mut Session<Mem>,
    send: Vec<Vec<u8>>,
) -> Vec<ServerEvent> {
    pump(srv, cli, send)
}

fn completion_of(events: &[ServerEvent]) -> IoCompletion {
    match events {
        [ServerEvent::Completion { completion, .. }] => completion.clone(),
        e => panic!("{e:?}"),
    }
}

#[test]
fn the_server_and_the_client_of_this_crate_run_the_whole_exchange() {
    for minor in [12, 13, 10, 5, 2] {
        let (srv, _) = pair(minor);
        assert_eq!(srv.client_name(), Some("RDPKIT"));
        assert_eq!(srv.devices().count(), 1);
        let d = srv.devices().next().unwrap();
        assert_eq!(d.device_type, code::RDPDR_DTYP_FILESYSTEM);
        assert_eq!(srv.client_version().unwrap().minor, minor);
    }
    let (mut srv, mut cli) = pair(12);

    // Open, read and write through the client's backend.
    let mut create = default_create();
    create.desired_access = 0x80;
    create.shared_access = 7;
    create.set_path("\\hello.txt");
    let (_, ev) = roundtrip(&mut srv, &mut cli, 0, RequestBody::Create(create));
    let c = completion_of(&ev);
    let CompletionBody::Create {
        file_id,
        information,
    } = c.body
    else {
        panic!()
    };
    assert_eq!(c.io_status, NtStatus::SUCCESS);
    let _ = information;
    assert!(srv.is_open(3, file_id));

    let (_, ev) = roundtrip(
        &mut srv,
        &mut cli,
        file_id,
        RequestBody::Read {
            length: 5,
            offset: 6,
        },
    );
    assert_eq!(
        completion_of(&ev).body,
        CompletionBody::Read(b"world".to_vec())
    );
    let (_, ev) = roundtrip(
        &mut srv,
        &mut cli,
        file_id,
        RequestBody::Write {
            offset: 0,
            data: b"HELLO".to_vec(),
        },
    );
    assert_eq!(completion_of(&ev).body, CompletionBody::Write { length: 5 });
    let (_, ev) = roundtrip(
        &mut srv,
        &mut cli,
        file_id,
        RequestBody::Read {
            length: 100,
            offset: 0,
        },
    );
    assert_eq!(
        completion_of(&ev).body,
        CompletionBody::Read(b"HELLO world".to_vec())
    );
    assert_eq!(cli.backend().files["\\hello.txt"], b"HELLO world");

    // A typed FSCTL round trip, both directions through this crate's codecs.
    let req = FsctlRequest::GetCompression;
    let (_, ev) = roundtrip(
        &mut srv,
        &mut cli,
        file_id,
        RequestBody::DeviceControl {
            output_buffer_length: 2,
            io_control_code: req.control_code(),
            input: req.encode_input().unwrap(),
        },
    );
    let c = completion_of(&ev);
    let CompletionBody::DeviceControl(out) = c.body else {
        panic!()
    };
    assert_eq!(
        FsctlReply::decode(fsctl_code::FSCTL_GET_COMPRESSION, &out).unwrap(),
        FsctlReply::Compression(2)
    );
    // A request the backend refuses comes back with its status.
    let (_, ev) = roundtrip(
        &mut srv,
        &mut cli,
        file_id,
        RequestBody::DeviceControl {
            output_buffer_length: 0,
            io_control_code: fsctl_code::FSCTL_RECALL_FILE,
            input: vec![],
        },
    );
    assert_eq!(completion_of(&ev).io_status, NtStatus::NOT_SUPPORTED);
    // A path the client refuses.
    let mut bad = default_create();
    bad.set_path("..\\x");
    let (_, ev) = roundtrip(&mut srv, &mut cli, 0, RequestBody::Create(bad));
    assert_eq!(completion_of(&ev).io_status, NtStatus::OBJECT_NAME_INVALID);

    // A change notification: the client holds it, the caller completes it with records, and the
    // server reads them back; a close cancels another.
    let (id, o) = srv
        .send_request(
            0,
            3,
            file_id,
            RequestBody::NotifyChangeDirectory {
                watch_tree: true,
                completion_filter: filter::FILE_NOTIFY_CHANGE_FILE_NAME
                    | filter::FILE_NOTIFY_CHANGE_SIZE,
            },
        )
        .unwrap();
    assert!(pump(&mut srv, &mut cli, o.send).is_empty());
    assert_eq!(srv.outstanding(), 1);
    assert_eq!(cli.pending_requests(), 1);
    let changes = [
        FileNotifyInformation {
            action: FileAction::RenamedOldName,
            file_name: "a.txt".into(),
        },
        FileNotifyInformation {
            action: FileAction::RenamedNewName,
            file_name: "b.txt".into(),
        },
    ];
    let out = cli.complete_notify_changes(3, id, &changes).unwrap();
    let mut events = Vec::new();
    for p in out.send {
        events.extend(srv.receive(&p).unwrap().events);
    }
    let c = completion_of(&events);
    assert_eq!(c.completion_id, id);
    assert_eq!(c.body.notify_changes(8).unwrap(), changes);
    assert_eq!(srv.outstanding(), 0);

    let (id, o) = srv
        .send_request(
            0,
            3,
            file_id,
            RequestBody::NotifyChangeDirectory {
                watch_tree: false,
                completion_filter: 1,
            },
        )
        .unwrap();
    pump(&mut srv, &mut cli, o.send);
    let (close_id, o) = srv.send_request(0, 3, file_id, RequestBody::Close).unwrap();
    let ev = pump(&mut srv, &mut cli, o.send);
    assert_eq!(
        ev.len(),
        2,
        "the cancelled notification and the close: {ev:?}"
    );
    let ServerEvent::Completion {
        completion: cancelled,
        ..
    } = &ev[0]
    else {
        panic!()
    };
    assert_eq!(
        (cancelled.completion_id, cancelled.io_status),
        (id, NtStatus::CANCELLED)
    );
    assert_eq!(cancelled.body.notify_changes(8).unwrap(), vec![]);
    let ServerEvent::Completion {
        completion: closed, ..
    } = &ev[1]
    else {
        panic!()
    };
    assert_eq!(closed.completion_id, close_id);
    assert!(!srv.is_open(3, file_id));
    assert_eq!(srv.outstanding(), 0);

    // The client removes its drive: the server forgets it.
    let out = cli.remove_drive(3).unwrap();
    for p in out.send {
        srv.receive(&p).unwrap();
    }
    assert!(!srv.has_device(3));
    // Events carry no file data in their Debug output.
    let secret = ServerEvent::Completion {
        file_id: 1,
        completion: IoCompletion {
            device_id: 3,
            completion_id: 1,
            io_status: NtStatus::SUCCESS,
            body: CompletionBody::Read(b"SECRETDATA".to_vec()),
        },
    };
    assert!(!format!("{secret:?}").contains("SECRET"));
}
