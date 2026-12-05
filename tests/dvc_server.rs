//! The DVC server manager (`rdpkit::dvc_server`) against the client manager (`rdpkit::dvc_manager`), with
//! echo handlers on several channels. Rules follow MS-RDPEDYC 3.3.3.1, 3.3.3.2, 3.3.5.2, 3.3.5.3, 3.3.2 and
//! the shared 3.1.5. Wire values are built with the crate's own encoder, which `tests/dvc.rs` checks against
//! the dumps of MS-RDPEDYC 4.

#![allow(
    clippy::too_many_lines,
    clippy::assert_is_empty,
    clippy::cast_possible_truncation,
    clippy::type_complexity,
    clippy::let_and_return,
    clippy::struct_field_names,
    clippy::unused_self
)]

use std::cell::RefCell;
use std::rc::Rc;

use rdpkit::Error;
use rdpkit::bulk::Rdp8LiteCompressor;
use rdpkit::channel::{CHANNEL_FLAG_FIRST, CHANNEL_FLAG_LAST};
use rdpkit::dvc::{
    CapsRequest, DvcPdu, Sender, SoftSyncChannelList, TUNNELTYPE_UDPFECL, TUNNELTYPE_UDPFECR,
};
use rdpkit::dvc_manager::{
    CREATE_STATUS_FAILED, DvcHandler, DvcLimits, DvcManager, Outbound, Route, StaticChunk,
};
use rdpkit::dvc_server::{DvcServerHandler, DvcServerLimits, DvcServerManager};

// ---------------------------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------------------------

/// The client's echo handler: every message goes straight back.
struct ClientEcho {
    closed: Rc<RefCell<Vec<u32>>>,
    opened: Rc<RefCell<Vec<(u32, u8)>>>,
}

impl DvcHandler for ClientEcho {
    fn open(&mut self, channel_id: u32, priority: u8) -> bool {
        self.opened.borrow_mut().push((channel_id, priority));
        true
    }
    fn message(&mut self, _channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        vec![data.to_vec()]
    }
    fn closed(&mut self, channel_id: u32) {
        self.closed.borrow_mut().push(channel_id);
    }
}

#[derive(Default)]
struct ProbeState {
    opened: Vec<u32>,
    rejected: Vec<(u32, Option<i32>)>,
    received: Vec<Vec<u8>>,
    closed: Vec<u32>,
    to_send: Vec<Vec<u8>>,
    initial: Vec<Vec<u8>>,
    close_when_received: bool,
    close_after_poll: bool,
}

/// The server's handler: records what happens and sends what the test queues.
#[derive(Clone, Default)]
struct Probe(Rc<RefCell<ProbeState>>);

impl DvcServerHandler for Probe {
    fn open(&mut self, channel_id: u32) -> Vec<Vec<u8>> {
        let mut s = self.0.borrow_mut();
        s.opened.push(channel_id);
        std::mem::take(&mut s.initial)
    }
    fn rejected(&mut self, channel_id: u32, status: Option<i32>) {
        self.0.borrow_mut().rejected.push((channel_id, status));
    }
    fn message(&mut self, _channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        self.0.borrow_mut().received.push(data.to_vec());
        Vec::new()
    }
    fn close(&mut self, channel_id: u32) {
        self.0.borrow_mut().closed.push(channel_id);
    }
    fn outgoing(&mut self, _channel_id: u32) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.0.borrow_mut().to_send)
    }
    fn close_requested(&mut self, _channel_id: u32) -> bool {
        let mut s = self.0.borrow_mut();
        let r = s.close_when_received && !s.received.is_empty()
            || std::mem::take(&mut s.close_after_poll);
        r
    }
}

struct Pair {
    server: DvcServerManager,
    client: DvcManager,
    client_closed: Rc<RefCell<Vec<u32>>>,
    client_opened: Rc<RefCell<Vec<(u32, u8)>>>,
}

fn pair(server_limits: DvcServerLimits, client_limits: DvcLimits, names: &[&[u8]]) -> Pair {
    let client_closed = Rc::new(RefCell::new(Vec::new()));
    let client_opened = Rc::new(RefCell::new(Vec::new()));
    let mut client = DvcManager::new(client_limits);
    for n in names {
        client
            .register(
                n,
                Box::new(ClientEcho {
                    closed: client_closed.clone(),
                    opened: client_opened.clone(),
                }),
            )
            .unwrap();
    }
    Pair {
        server: DvcServerManager::new(server_limits),
        client,
        client_closed,
        client_opened,
    }
}

/// Shuttles `drdynvc` messages until neither side has anything to say.
fn pump(p: &mut Pair, mut to_client: Vec<Vec<u8>>) {
    for _ in 0..64 {
        let mut to_server = Vec::new();
        for m in to_client.drain(..) {
            to_server.extend(p.client.handle(&m).unwrap());
        }
        if to_server.is_empty() {
            return;
        }
        for m in to_server {
            to_client.extend(p.server.handle(&m).unwrap());
        }
        if to_client.is_empty() {
            return;
        }
    }
    panic!("the two managers never went quiet");
}

fn start(p: &mut Pair) {
    let req = p.server.start().unwrap();
    pump(p, vec![req]);
}

fn open_channel(p: &mut Pair, name: &[u8]) -> (u32, Probe) {
    let probe = Probe::default();
    let (id, out) = p
        .server
        .create_channel(name, 0, Box::new(probe.clone()))
        .unwrap();
    pump(p, out);
    (id, probe)
}

fn message(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from(i * 7 % 251).unwrap())
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Capabilities (3.3.3.1)
// ---------------------------------------------------------------------------------------------

#[test]
fn capabilities_request_follows_the_limit_and_adjusts_to_the_client() {
    for (limit, client_max, want_version) in [(3u16, 3u16, 3u16), (3, 2, 2), (3, 1, 1), (2, 3, 2)] {
        let mut p = pair(
            DvcServerLimits {
                max_version: limit,
                ..DvcServerLimits::default()
            },
            DvcLimits {
                max_version: client_max,
                ..DvcLimits::default()
            },
            &[],
        );
        let req = p.server.start().unwrap();
        let decoded = DvcPdu::decode(&req, Sender::Server).unwrap();
        match (limit, decoded) {
            (1, DvcPdu::CapsRequest(CapsRequest::V1)) => {}
            (2, DvcPdu::CapsRequest(CapsRequest::V2(c)))
            | (3, DvcPdu::CapsRequest(CapsRequest::V3(c))) => {
                assert_eq!(c, [0x3333, 0x1111, 0x0a3d, 0x04a7]);
            }
            (l, other) => panic!("limit {l} sent {other:?}"),
        }
        assert_eq!(p.server.version(), None);
        pump(&mut p, vec![req]);
        assert_eq!(
            p.server.version(),
            Some(want_version),
            "{limit}/{client_max}"
        );
    }
    // Started twice, and a limit outside 1..=3, are refused.
    let mut m = DvcServerManager::new(DvcServerLimits::default());
    m.start().unwrap();
    assert!(m.start().is_err());
    let mut bad = DvcServerManager::new(DvcServerLimits {
        max_version: 4,
        ..DvcServerLimits::default()
    });
    assert!(bad.start().is_err());
}

#[test]
fn a_capabilities_response_above_the_request_or_repeated_ends_the_manager() {
    let mut m = DvcServerManager::new(DvcServerLimits {
        max_version: 2,
        ..DvcServerLimits::default()
    });
    m.start().unwrap();
    let v3 = DvcPdu::CapsResponse { version: 3 }.encode().unwrap();
    assert!(m.handle(&v3).is_err());
    assert!(m.is_dead());
    assert!(m.handle(&v3).is_err());
    assert!(
        m.create_channel(b"x", 0, Box::new(Probe::default()))
            .is_err()
    );

    let mut m = DvcServerManager::new(DvcServerLimits::default());
    m.start().unwrap();
    let v2 = DvcPdu::CapsResponse { version: 2 }.encode().unwrap();
    m.handle(&v2).unwrap();
    assert_eq!(m.version(), Some(2));
    assert!(m.handle(&v2).is_err(), "a second response");
    assert!(m.is_dead());
}

#[test]
fn the_capabilities_timeout_fails_waiting_channels_and_stops_creates() {
    let mut p = pair(DvcServerLimits::default(), DvcLimits::default(), &[b"echo"]);
    let first = Probe::default();
    // Created before the request is even sent: held.
    let (id1, out) = p
        .server
        .create_channel(b"echo", 0, Box::new(first.clone()))
        .unwrap();
    assert!(out.is_empty());
    let req = p.server.start().unwrap();
    let second = Probe::default();
    let (id2, out) = p
        .server
        .create_channel(b"echo", 0, Box::new(second.clone()))
        .unwrap();
    assert!(out.is_empty(), "no create request before the response");
    assert_ne!(id1, id2);
    // The ten seconds pass with no answer.
    assert_eq!(p.server.capabilities_timeout(), vec![id1, id2]);
    assert_eq!(first.0.borrow().rejected, vec![(id1, None)]);
    assert_eq!(second.0.borrow().rejected, vec![(id2, None)]);
    assert!(p.server.channel_ids().is_empty());
    assert!(
        p.server
            .create_channel(b"echo", 0, Box::new(Probe::default()))
            .is_err(),
        "no further create request (3.3.3.1.4)"
    );
    // A late answer changes nothing and does not end the manager.
    let rsp = p.client.handle(&req).unwrap();
    assert!(p.server.handle(&rsp[0]).unwrap().is_empty());
    assert_eq!(p.server.version(), None);
    assert!(!p.server.is_dead());
    // After the client answered in time, the timeout does nothing.
    let mut q = pair(DvcServerLimits::default(), DvcLimits::default(), &[]);
    start(&mut q);
    assert!(q.server.capabilities_timeout().is_empty());
    assert_eq!(q.server.version(), Some(3));
}

// ---------------------------------------------------------------------------------------------
// Creating, echoing, fragmentation (3.3.3.2, 3.1.5)
// ---------------------------------------------------------------------------------------------

#[test]
fn echo_handlers_on_several_channels_round_trip_against_the_client_manager() {
    let mut p = pair(
        DvcServerLimits::default(),
        DvcLimits::default(),
        &[b"alpha", b"beta", b"gamma"],
    );
    // Created before the exchange: held, then sent when the response arrives, in order.
    let probes: Vec<Probe> = (0..3).map(|_| Probe::default()).collect();
    let mut ids = Vec::new();
    for (name, probe) in [&b"alpha"[..], b"beta", b"gamma"].iter().zip(&probes) {
        let (id, out) = p
            .server
            .create_channel(name, 2, Box::new(probe.clone()))
            .unwrap();
        assert!(out.is_empty());
        ids.push(id);
    }
    assert_eq!(ids, vec![1, 2, 3]);
    start(&mut p);
    for (id, probe) in ids.iter().zip(&probes) {
        assert!(p.server.is_open(*id));
        assert_eq!(probe.0.borrow().opened, vec![*id]);
    }
    assert_eq!(
        *p.client_opened.borrow(),
        vec![(1, 2), (2, 2), (3, 2)],
        "the priority travels with a version 2 or 3 request"
    );
    // Short messages, interleaved across the channels, come back to the right one.
    for round in 0..3u8 {
        for (i, id) in ids.iter().enumerate() {
            let msg = vec![round, u8::try_from(i).unwrap(), 0xAB];
            let out = p.server.send(*id, &msg).unwrap();
            pump(&mut p, out);
        }
    }
    for (i, probe) in probes.iter().enumerate() {
        let want: Vec<Vec<u8>> = (0..3u8)
            .map(|r| vec![r, u8::try_from(i).unwrap(), 0xAB])
            .collect();
        assert_eq!(probe.0.borrow().received, want, "channel {i}");
    }
    // The handler is told on creation of an opened channel and can send at once.
    let hello = Probe::default();
    hello.0.borrow_mut().initial = vec![b"hello".to_vec()];
    let (id, out) = p
        .server
        .create_channel(b"alpha", 0, Box::new(hello.clone()))
        .unwrap();
    pump(&mut p, out);
    assert_eq!(hello.0.borrow().received, vec![b"hello".to_vec()]);
    assert!(p.server.is_open(id));
}

#[test]
fn a_failed_create_rejects_the_handler_and_the_id_is_reused() {
    let mut p = pair(
        DvcServerLimits::default(),
        DvcLimits::default(),
        &[b"known"],
    );
    start(&mut p);
    let nobody = Probe::default();
    let (id, out) = p
        .server
        .create_channel(b"unknown", 0, Box::new(nobody.clone()))
        .unwrap();
    pump(&mut p, out);
    let rejected = nobody.0.borrow().rejected.clone();
    assert_eq!(rejected.len(), 1);
    assert_eq!(rejected[0].0, id);
    assert!(rejected[0].1.unwrap() < 0, "a negative CreationStatus");
    assert!(!p.server.is_open(id));
    assert!(p.server.channel_ids().is_empty());
    // 3.3.3.2: the id of a failed channel is reused.
    let ok = Probe::default();
    let (id2, out) = p
        .server
        .create_channel(b"known", 0, Box::new(ok.clone()))
        .unwrap();
    pump(&mut p, out);
    assert_eq!(id2, id);
    assert!(p.server.is_open(id2));
    // Names and priorities the encoder cannot send, and the channel cap, are refused up front.
    for (name, pri) in [(&b""[..], 0u8), (b"a\0b", 0), (b"known", 4)] {
        assert!(
            p.server
                .create_channel(name, pri, Box::new(Probe::default()))
                .is_err()
        );
    }
    let mut capped = DvcServerManager::new(DvcServerLimits {
        max_channels: 1,
        ..DvcServerLimits::default()
    });
    capped
        .create_channel(b"a", 0, Box::new(Probe::default()))
        .unwrap();
    assert!(
        capped
            .create_channel(b"b", 0, Box::new(Probe::default()))
            .is_err()
    );
}

#[test]
fn version_1_carries_no_priority() {
    let mut p = pair(
        DvcServerLimits::default(),
        DvcLimits {
            max_version: 1,
            ..DvcLimits::default()
        },
        &[b"echo"],
    );
    start(&mut p);
    assert_eq!(p.server.version(), Some(1));
    let (_, out) = p
        .server
        .create_channel(b"echo", 3, Box::new(Probe::default()))
        .unwrap();
    match DvcPdu::decode(&out[0], Sender::Server).unwrap() {
        DvcPdu::CreateRequest { priority, .. } => assert_eq!(priority, 0),
        other => panic!("{other:?}"),
    }
}

#[test]
fn fragmentation_round_trips_in_both_directions_with_the_length_rules() {
    let mut p = pair(
        DvcServerLimits::default(),
        DvcLimits::default(),
        &[b"big", b"small"],
    );
    start(&mut p);
    let (big, big_probe) = open_channel(&mut p, b"big");
    let (small, small_probe) = open_channel(&mut p, b"small");
    for len in [0usize, 1, 1590, 1598, 1599, 1600, 3195, 5000, 70_000] {
        let msg = message(len);
        let out = p.server.send(big, &msg).unwrap();
        // 2.2.3.1, 2.2.3.2: no PDU is longer than 1,600 octets; a Data First announces the whole length.
        for (i, pdu) in out.iter().enumerate() {
            assert!(pdu.len() <= 1600, "len {len} pdu {i}");
        }
        match DvcPdu::decode(&out[0], Sender::Server).unwrap() {
            DvcPdu::DataFirst { total_length, .. } => {
                assert!(len > 1598);
                assert_eq!(total_length as usize, len);
            }
            DvcPdu::Data { data, .. } => {
                assert!(len <= 1598);
                assert_eq!(data, msg);
                assert_eq!(out.len(), 1);
            }
            other => panic!("{other:?}"),
        }
        pump(&mut p, out);
        assert_eq!(
            big_probe.0.borrow().received.last().unwrap(),
            &msg,
            "len {len}"
        );
    }
    // Client to server: a message the client sends on its own, via a handler that returns it, arrives whole
    // even when interleaved with another channel's message.
    let a = message(4000);
    let b = message(100);
    let out_a = p.server.send(big, &a).unwrap();
    let out_b = p.server.send(small, &b).unwrap();
    let mut to_server = Vec::new();
    for m in out_a.iter().take(1) {
        to_server.extend(p.client.handle(m).unwrap());
    }
    for m in &out_b {
        to_server.extend(p.client.handle(m).unwrap());
    }
    for m in out_a.iter().skip(1) {
        to_server.extend(p.client.handle(m).unwrap());
    }
    for m in to_server {
        p.server.handle(&m).unwrap();
    }
    assert_eq!(big_probe.0.borrow().received.last().unwrap(), &a);
    assert_eq!(small_probe.0.borrow().received.last().unwrap(), &b);
}

#[test]
fn a_message_over_the_cap_closes_the_channel_and_keeps_the_manager() {
    let mut p = pair(
        DvcServerLimits {
            max_message: 1000,
            ..DvcServerLimits::default()
        },
        DvcLimits::default(),
        &[b"a", b"b"],
    );
    start(&mut p);
    let (a, a_probe) = open_channel(&mut p, b"a");
    let (b, b_probe) = open_channel(&mut p, b"b");
    // The client announces 5,000 octets on channel `a` by hand.
    let first = DvcPdu::DataFirst {
        channel_id: a,
        total_length: 5000,
        data: message(1500),
    }
    .encode()
    .unwrap();
    let replies = p.server.handle(&first).unwrap();
    assert_eq!(replies.len(), 1);
    assert_eq!(
        DvcPdu::decode(&replies[0], Sender::Server).unwrap(),
        DvcPdu::Close { channel_id: a }
    );
    assert_eq!(a_probe.0.borrow().closed, vec![a]);
    assert!(!p.server.is_dead());
    // Data crossing the close is ignored; the client's Close reply frees the id.
    let late = DvcPdu::Data {
        channel_id: a,
        data: vec![1, 2, 3],
    }
    .encode()
    .unwrap();
    assert!(p.server.handle(&late).unwrap().is_empty());
    p.server
        .handle(&DvcPdu::Close { channel_id: a }.encode().unwrap())
        .unwrap();
    assert_eq!(p.server.channel_ids(), vec![b]);
    // The other channel still works.
    let out = p.server.send(b, b"still here").unwrap();
    pump(&mut p, out);
    assert_eq!(b_probe.0.borrow().received, vec![b"still here".to_vec()]);
}

/// Mutations (resample, `dvc_server.rs` 144 and 145): the default `max_message` of 4 MiB made
/// `4 * 1025 * 1024`, and the default `max_channels` of 64 made 65. These are the crate's own
/// defaults, documented on `DvcServerLimits`, not specification values, so the test pins them by
/// what they do: the 64th channel is created and the 65th refused; a message announced as exactly
/// 4 MiB is accepted and one octet more closes the channel.
#[test]
fn default_limits_are_64_channels_and_a_4_mib_message() {
    let mut p = pair(DvcServerLimits::default(), DvcLimits::default(), &[]);
    let d = DvcServerLimits::default();
    assert_eq!((d.max_channels, d.max_message), (64, 4 * 1024 * 1024));
    start(&mut p);
    for i in 0..64 {
        assert!(
            p.server
                .create_channel(b"c", 0, Box::new(Probe::default()))
                .is_ok(),
            "channel {i}"
        );
    }
    assert!(
        p.server
            .create_channel(b"c", 0, Box::new(Probe::default()))
            .is_err()
    );

    let mut p = pair(DvcServerLimits::default(), DvcLimits::default(), &[b"a"]);
    start(&mut p);
    let (a, _probe) = open_channel(&mut p, b"a");
    let announce = |total_length: u32| {
        DvcPdu::DataFirst {
            channel_id: a,
            total_length,
            data: message(1500),
        }
        .encode()
        .unwrap()
    };
    // Exactly 4 MiB announced: accepted, nothing to answer.
    assert!(
        p.server
            .handle(&announce(4 * 1024 * 1024))
            .unwrap()
            .is_empty()
    );
    assert!(p.server.is_open(a));
    // One octet more: refused with a Close, as a message over any other cap.
    let mut p = pair(DvcServerLimits::default(), DvcLimits::default(), &[b"a"]);
    start(&mut p);
    let (a, probe) = open_channel(&mut p, b"a");
    let over = DvcPdu::DataFirst {
        channel_id: a,
        total_length: 4 * 1024 * 1024 + 1,
        data: message(1500),
    }
    .encode()
    .unwrap();
    let replies = p.server.handle(&over).unwrap();
    assert_eq!(replies.len(), 1);
    assert_eq!(
        DvcPdu::decode(&replies[0], Sender::Server).unwrap(),
        DvcPdu::Close { channel_id: a }
    );
    assert_eq!(probe.0.borrow().closed, vec![a]);
}

#[test]
fn compressed_data_goes_both_ways_with_version_3_and_not_otherwise() {
    let compressible = vec![b'q'; 6000];
    let mut p = pair(
        DvcServerLimits {
            compress: true,
            ..DvcServerLimits::default()
        },
        DvcLimits {
            compress: true,
            ..DvcLimits::default()
        },
        &[b"echo"],
    );
    start(&mut p);
    assert_eq!(p.server.version(), Some(3));
    let (id, probe) = open_channel(&mut p, b"echo");
    for round in 0..3 {
        let out = p.server.send(id, &compressible).unwrap();
        assert!(
            out.iter().all(|pdu| matches!(
                DvcPdu::decode(pdu, Sender::Server).unwrap(),
                DvcPdu::DataFirstCompressed { .. } | DvcPdu::DataCompressed { .. }
            )),
            "round {round}: every PDU is a compressed kind"
        );
        assert!(out.iter().map(Vec::len).sum::<usize>() < 600, "it shrank");
        // The client's echo is compressed too (its own limit), and the server reads it back.
        pump(&mut p, out);
        assert_eq!(probe.0.borrow().received.len(), round + 1);
        assert_eq!(probe.0.borrow().received.last().unwrap(), &compressible);
    }
    // A mixed message: a Data First (plain) followed by compressed blocks is reassembled (3.1.5.2.6).
    let mut comp = Rdp8LiteCompressor::new();
    let first = DvcPdu::DataFirst {
        channel_id: id,
        total_length: 20,
        data: vec![1; 10],
    }
    .encode()
    .unwrap();
    let rest = DvcPdu::DataCompressed {
        channel_id: id,
        data: comp.compress(&[2; 10]).unwrap(),
    }
    .encode()
    .unwrap();
    // A fresh context on the server for this channel: the earlier echoes used the client's context, so use a
    // new pair for exactness.
    let mut q = pair(DvcServerLimits::default(), DvcLimits::default(), &[b"echo"]);
    start(&mut q);
    let (qid, qprobe) = open_channel(&mut q, b"echo");
    assert_eq!(qid, id);
    q.server.handle(&first).unwrap();
    q.server.handle(&rest).unwrap();
    let mut want = vec![1u8; 10];
    want.extend_from_slice(&[2; 10]);
    assert_eq!(qprobe.0.borrow().received, vec![want]);

    // Version 2: compressed data from the client is a protocol error, and the server sends none.
    let mut v2 = pair(
        DvcServerLimits {
            compress: true,
            max_version: 2,
            ..DvcServerLimits::default()
        },
        DvcLimits::default(),
        &[b"echo"],
    );
    start(&mut v2);
    let (vid, _) = open_channel(&mut v2, b"echo");
    let out = v2.server.send(vid, &compressible).unwrap();
    assert!(out.iter().all(|pdu| matches!(
        DvcPdu::decode(pdu, Sender::Server).unwrap(),
        DvcPdu::DataFirst { .. } | DvcPdu::Data { .. }
    )));
    let bad = DvcPdu::DataCompressed {
        channel_id: vid,
        data: Rdp8LiteCompressor::new().compress(&[1, 2, 3]).unwrap(),
    }
    .encode()
    .unwrap();
    assert!(v2.server.handle(&bad).is_err());
    assert!(v2.server.is_dead());
}

// ---------------------------------------------------------------------------------------------
// Close (3.3.5.2)
// ---------------------------------------------------------------------------------------------

#[test]
fn close_from_the_server_waits_for_the_reply_and_frees_the_id() {
    let mut p = pair(DvcServerLimits::default(), DvcLimits::default(), &[b"echo"]);
    start(&mut p);
    let (id, probe) = open_channel(&mut p, b"echo");
    let (other, other_probe) = open_channel(&mut p, b"echo");
    let close = p.server.close(id).unwrap();
    assert_eq!(
        DvcPdu::decode(&close, Sender::Server).unwrap(),
        DvcPdu::Close { channel_id: id }
    );
    assert_eq!(probe.0.borrow().closed, vec![id]);
    assert!(!p.server.is_open(id));
    // The id is held until the client's reply: a new channel does not take it.
    assert!(p.server.close(id).is_err(), "closing twice");
    assert!(p.server.send(id, b"x").is_err());
    let (third, _) = p
        .server
        .create_channel(b"echo", 0, Box::new(Probe::default()))
        .unwrap();
    assert_ne!(third, id);
    // The client answers with its own Close; the server does not answer that (3.3.5.2).
    let reply = p.client.handle(&close).unwrap();
    assert_eq!(*p.client_closed.borrow(), vec![id]);
    assert_eq!(reply.len(), 1);
    assert!(p.server.handle(&reply[0]).unwrap().is_empty());
    assert!(!p.server.channel_ids().contains(&id));
    // The freed id comes back to the next channel, and the sibling channel was untouched.
    let (reused, out) = p
        .server
        .create_channel(b"echo", 0, Box::new(Probe::default()))
        .unwrap();
    assert_eq!(reused, id);
    pump(&mut p, out);
    let msg = p.server.send(other, b"alive").unwrap();
    pump(&mut p, msg);
    assert_eq!(other_probe.0.borrow().received, vec![b"alive".to_vec()]);
}

#[test]
fn close_from_the_client_is_not_answered() {
    let mut p = pair(DvcServerLimits::default(), DvcLimits::default(), &[b"echo"]);
    start(&mut p);
    let (id, probe) = open_channel(&mut p, b"echo");
    let close = p.client.close(id).unwrap();
    assert!(p.server.handle(&close).unwrap().is_empty());
    assert_eq!(probe.0.borrow().closed, vec![id]);
    assert!(p.server.channel_ids().is_empty());
    assert!(!p.server.is_dead());
    // A repeated close of a channel the server no longer holds is ignored (it can cross ours).
    assert!(p.server.handle(&close).unwrap().is_empty());
    assert!(!p.server.is_dead());
    // And the id is reusable.
    let (again, _) = open_channel(&mut p, b"echo");
    assert_eq!(again, id);
}

#[test]
fn handlers_can_close_and_send_through_the_manager() {
    let mut p = pair(DvcServerLimits::default(), DvcLimits::default(), &[b"echo"]);
    start(&mut p);
    let (id, probe) = open_channel(&mut p, b"echo");
    // `outgoing` is collected by poll and echoed by the client.
    probe.0.borrow_mut().to_send = vec![b"one".to_vec(), message(3000)];
    let out = p.server.poll().unwrap();
    assert!(!out.is_empty());
    assert!(out.iter().all(|o| o.route == Route::Static));
    pump(&mut p, out.into_iter().map(|o| o.pdu).collect());
    assert_eq!(
        probe.0.borrow().received,
        vec![b"one".to_vec(), message(3000)]
    );
    assert!(p.server.poll().unwrap().is_empty());
    // A handler that asks to close after a message gets a Close PDU after its replies.
    probe.0.borrow_mut().close_when_received = true;
    let out = p.server.send(id, b"bye").unwrap();
    let mut to_server = Vec::new();
    for m in out {
        to_server.extend(p.client.handle(&m).unwrap());
    }
    let mut back = Vec::new();
    for m in to_server {
        back.extend(p.server.handle(&m).unwrap());
    }
    assert_eq!(back.len(), 1);
    assert_eq!(
        DvcPdu::decode(&back[0], Sender::Server).unwrap(),
        DvcPdu::Close { channel_id: id }
    );
    assert_eq!(probe.0.borrow().closed, vec![id]);
    // Close requested from poll.
    let (id2, probe2) = open_channel(&mut p, b"echo");
    probe2.0.borrow_mut().close_after_poll = true;
    let out = p.server.poll().unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(probe2.0.borrow().closed, vec![id2]);
}

// ---------------------------------------------------------------------------------------------
// Soft-sync (3.3.5.3)
// ---------------------------------------------------------------------------------------------

#[test]
fn soft_sync_moves_listed_channels_to_the_tunnel_and_gates_tunnel_reads() {
    let mut p = pair(DvcServerLimits::default(), DvcLimits::default(), &[b"echo"]);
    start(&mut p);
    let (on_tunnel, tunnel_probe) = open_channel(&mut p, b"echo");
    let (on_static, static_probe) = open_channel(&mut p, b"echo");
    let list = |ids: Vec<u32>| SoftSyncChannelList {
        tunnel_type: TUNNELTYPE_UDPFECR,
        dvc_ids: ids,
    };
    // Not before the tunnel is ready (3.3.5.3.1), not for a channel that is not open, not twice in a list.
    assert!(
        p.server
            .soft_sync_request(vec![list(vec![on_tunnel])])
            .is_err()
    );
    p.server.tunnel_ready(TUNNELTYPE_UDPFECR).unwrap();
    p.client.tunnel_ready(TUNNELTYPE_UDPFECR).unwrap();
    assert!(p.server.tunnel_ready(0x77).is_err());
    assert!(p.server.soft_sync_request(vec![list(vec![99])]).is_err());
    assert!(
        p.server
            .soft_sync_request(vec![list(vec![on_tunnel, on_tunnel])])
            .is_err()
    );
    // A tunnel read before the request, and before the response, is a non-fatal error.
    assert!(
        p.server
            .handle_routed(Route::Tunnel(TUNNELTYPE_UDPFECR), &[0x30, 1, 9])
            .is_err()
    );
    let req = p
        .server
        .soft_sync_request(vec![list(vec![on_tunnel])])
        .unwrap();
    match DvcPdu::decode(&req, Sender::Server).unwrap() {
        DvcPdu::SoftSyncRequest {
            flags,
            channel_lists,
        } => {
            assert_eq!(flags, 0x03, "TCP flushed and channel list present");
            assert_eq!(channel_lists, vec![list(vec![on_tunnel])]);
        }
        other => panic!("{other:?}"),
    }
    assert!(p.server.soft_sync_request(vec![]).is_err(), "only once");
    // From now on the server writes the listed channel on the tunnel and the other on the static channel.
    assert_eq!(
        p.server.route_of(on_tunnel),
        Some(Route::Tunnel(TUNNELTYPE_UDPFECR))
    );
    assert_eq!(p.server.route_of(on_static), Some(Route::Static));
    assert!(
        p.server.send(on_tunnel, b"x").is_err(),
        "send() is for the static channel"
    );
    assert!(
        p.server
            .handle_routed(Route::Tunnel(TUNNELTYPE_UDPFECR), &[0x30, 1, 9])
            .is_err(),
        "no reads before the response (3.3.5.3.2)"
    );
    // Even a datagram no channel could object to (an unknown id) is refused until the response is in.
    let unknown = DvcPdu::Data {
        channel_id: 99,
        data: vec![1],
    }
    .encode()
    .unwrap();
    assert!(
        p.server
            .handle_routed(Route::Tunnel(TUNNELTYPE_UDPFECR), &unknown)
            .is_err()
    );
    assert!(!p.server.is_dead());
    // The client answers, listing the tunnel; the server may now read it.
    let rsp = p.client.handle(&req).unwrap();
    assert_eq!(
        DvcPdu::decode(&rsp[0], Sender::Client).unwrap(),
        DvcPdu::SoftSyncResponse {
            tunnels: vec![TUNNELTYPE_UDPFECR]
        }
    );
    assert!(p.server.handle(&rsp[0]).unwrap().is_empty());
    assert!(p.server.soft_synced());
    // Echo over the tunnel, both directions.
    let msg = message(4000);
    let out = p.server.send_routed(on_tunnel, &msg).unwrap();
    assert!(
        out.iter()
            .all(|o| o.route == Route::Tunnel(TUNNELTYPE_UDPFECR))
    );
    let mut back: Vec<Outbound> = Vec::new();
    for o in &out {
        back.extend(p.client.handle_routed(o.route, &o.pdu).unwrap());
    }
    assert!(
        back.iter()
            .all(|o| o.route == Route::Tunnel(TUNNELTYPE_UDPFECR))
    );
    for o in &back {
        assert!(p.server.handle_routed(o.route, &o.pdu).unwrap().is_empty());
    }
    assert_eq!(tunnel_probe.0.borrow().received, vec![msg]);
    // The channel not listed stays on the static channel and still works.
    let out = p.server.send(on_static, b"static").unwrap();
    pump(&mut p, out);
    assert_eq!(static_probe.0.borrow().received, vec![b"static".to_vec()]);
    // A tunnel datagram for the static channel's channel, on a tunnel nobody switched, or that is not data,
    // is an error that does not end the manager.
    let data = |id: u32| {
        DvcPdu::Data {
            channel_id: id,
            data: vec![1],
        }
        .encode()
        .unwrap()
    };
    assert!(
        p.server
            .handle_routed(Route::Tunnel(TUNNELTYPE_UDPFECR), &data(on_static))
            .is_err()
    );
    assert!(
        p.server
            .handle_routed(Route::Tunnel(TUNNELTYPE_UDPFECL), &data(on_tunnel))
            .is_err()
    );
    assert!(
        p.server
            .handle_routed(
                Route::Tunnel(TUNNELTYPE_UDPFECR),
                &DvcPdu::Close {
                    channel_id: on_tunnel
                }
                .encode()
                .unwrap()
            )
            .is_err()
    );
    assert!(!p.server.is_dead());
    // The client's data for the switched channel on the static channel breaks the flush: fatal.
    assert!(p.server.handle(&data(on_tunnel)).is_err());
    assert!(p.server.is_dead());
}

#[test]
fn a_soft_sync_response_naming_an_unrequested_tunnel_ends_the_manager() {
    let mut p = pair(DvcServerLimits::default(), DvcLimits::default(), &[b"echo"]);
    start(&mut p);
    let (id, _) = open_channel(&mut p, b"echo");
    // A response with no request.
    let stray = DvcPdu::SoftSyncResponse { tunnels: vec![] }
        .encode()
        .unwrap();
    let mut m = DvcServerManager::new(DvcServerLimits::default());
    m.start().unwrap();
    m.handle(&DvcPdu::CapsResponse { version: 3 }.encode().unwrap())
        .unwrap();
    assert!(m.handle(&stray).is_err());
    // A response listing a tunnel that was not in the request.
    p.server.tunnel_ready(TUNNELTYPE_UDPFECR).unwrap();
    p.server
        .soft_sync_request(vec![SoftSyncChannelList {
            tunnel_type: TUNNELTYPE_UDPFECR,
            dvc_ids: vec![id],
        }])
        .unwrap();
    let wrong = DvcPdu::SoftSyncResponse {
        tunnels: vec![TUNNELTYPE_UDPFECL],
    }
    .encode()
    .unwrap();
    assert!(p.server.handle(&wrong).is_err());
    assert!(p.server.is_dead());
}

#[test]
fn a_client_that_switches_no_tunnel_leaves_its_data_on_the_static_channel() {
    // The client's tunnel is not ready, so its response lists none; the server wrote on the tunnel anyway
    // (it must, 3.3.5.3.1) but still reads the client's data from the static channel.
    let mut p = pair(DvcServerLimits::default(), DvcLimits::default(), &[b"echo"]);
    start(&mut p);
    let (id, probe) = open_channel(&mut p, b"echo");
    p.server.tunnel_ready(TUNNELTYPE_UDPFECR).unwrap();
    let req = p
        .server
        .soft_sync_request(vec![SoftSyncChannelList {
            tunnel_type: TUNNELTYPE_UDPFECR,
            dvc_ids: vec![id],
        }])
        .unwrap();
    let rsp = p.client.handle(&req).unwrap();
    assert_eq!(
        DvcPdu::decode(&rsp[0], Sender::Client).unwrap(),
        DvcPdu::SoftSyncResponse { tunnels: vec![] }
    );
    p.server.handle(&rsp[0]).unwrap();
    let echo = DvcPdu::Data {
        channel_id: id,
        data: b"from the client".to_vec(),
    }
    .encode()
    .unwrap();
    p.server.handle(&echo).unwrap();
    assert_eq!(probe.0.borrow().received, vec![b"from the client".to_vec()]);
    assert!(
        p.server
            .handle_routed(Route::Tunnel(TUNNELTYPE_UDPFECR), &echo)
            .is_err(),
        "the client switched no tunnel"
    );
}

// ---------------------------------------------------------------------------------------------
// Packet errors (3.1.5.2.4)
// ---------------------------------------------------------------------------------------------

#[test]
fn out_of_sequence_and_malformed_pdus_end_the_manager() {
    let caps_rsp = DvcPdu::CapsResponse { version: 3 }.encode().unwrap();
    let cases: Vec<(&str, Vec<Vec<u8>>)> = vec![
        (
            "anything before the request",
            vec![
                DvcPdu::Data {
                    channel_id: 1,
                    data: vec![1],
                }
                .encode()
                .unwrap(),
            ],
        ),
        (
            "a create response for a channel never requested",
            vec![
                caps_rsp.clone(),
                DvcPdu::CreateResponse {
                    channel_id: 9,
                    status: 0,
                }
                .encode()
                .unwrap(),
            ],
        ),
        (
            "a server-bound PDU of the server's own kind",
            vec![
                caps_rsp.clone(),
                DvcPdu::CreateRequest {
                    channel_id: 1,
                    priority: 0,
                    name: b"x".to_vec(),
                }
                .encode()
                .unwrap(),
            ],
        ),
        (
            "a capabilities request from the client",
            vec![
                caps_rsp.clone(),
                DvcPdu::CapsRequest(CapsRequest::V1).encode().unwrap(),
            ],
        ),
        (
            "an unrecognized command",
            vec![caps_rsp.clone(), vec![0xF0, 0]],
        ),
        ("an empty message", vec![caps_rsp.clone(), vec![]]),
        ("a truncated message", vec![caps_rsp.clone(), vec![0x20]]),
    ];
    for (what, msgs) in cases {
        let mut m = DvcServerManager::new(DvcServerLimits::default());
        m.start().unwrap();
        let mut failed = false;
        for (i, msg) in msgs.iter().enumerate() {
            // The first case is sent before the request: start() was called, so use a fresh manager.
            if what == "anything before the request" && i == 0 {
                let mut fresh = DvcServerManager::new(DvcServerLimits::default());
                assert!(fresh.handle(msg).is_err(), "{what}");
                assert!(fresh.is_dead());
                failed = true;
                break;
            }
            if m.handle(msg).is_err() {
                failed = true;
                assert!(m.is_dead(), "{what}");
                assert!(m.handle(&caps_rsp).is_err(), "{what}: dead stays dead");
                break;
            }
        }
        assert!(failed, "{what}");
    }
    // Data for a channel whose create response has not arrived is out of sequence.
    let mut m = DvcServerManager::new(DvcServerLimits::default());
    m.start().unwrap();
    m.handle(&caps_rsp).unwrap();
    let (id, out) = m
        .create_channel(b"x", 0, Box::new(Probe::default()))
        .unwrap();
    assert_eq!(out.len(), 1);
    let data = DvcPdu::Data {
        channel_id: id,
        data: vec![1],
    }
    .encode()
    .unwrap();
    assert!(m.handle(&data).is_err());
    // A repeated create response (the channel is already open) is out of sequence.
    let mut m = DvcServerManager::new(DvcServerLimits::default());
    m.start().unwrap();
    m.handle(&caps_rsp).unwrap();
    let (id, _) = m
        .create_channel(b"x", 0, Box::new(Probe::default()))
        .unwrap();
    let ok = DvcPdu::CreateResponse {
        channel_id: id,
        status: 0,
    }
    .encode()
    .unwrap();
    m.handle(&ok).unwrap();
    assert!(m.handle(&ok).is_err());
    // Data for a channel the server does not hold crosses a close: ignored.
    let mut m = DvcServerManager::new(DvcServerLimits::default());
    m.start().unwrap();
    m.handle(&caps_rsp).unwrap();
    assert!(m.handle(&data).unwrap().is_empty());
    assert!(!m.is_dead());
}

#[test]
fn malformed_input_never_panics() {
    let mut seed = 0x1234_5678u32;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed
    };
    for round in 0..300 {
        let mut m = DvcServerManager::new(DvcServerLimits::default());
        m.start().unwrap();
        m.handle(&DvcPdu::CapsResponse { version: 3 }.encode().unwrap())
            .unwrap();
        let (id, out) = m
            .create_channel(b"x", 0, Box::new(Probe::default()))
            .unwrap();
        let _ = out;
        let _ = m.handle(
            &DvcPdu::CreateResponse {
                channel_id: id,
                status: 0,
            }
            .encode()
            .unwrap(),
        );
        for _ in 0..6 {
            let len = (next() % 40) as usize;
            let mut bytes: Vec<u8> = (0..len).map(|_| (next() & 0xFF) as u8).collect();
            if round % 2 == 0 && !bytes.is_empty() {
                bytes[0] = (bytes[0] & 0x0F) | (0x20 + ((next() % 8) as u8) * 0x10);
            }
            let _ = m.handle(&bytes);
            let _ = m.handle_routed(Route::Tunnel(TUNNELTYPE_UDPFECR), &bytes);
            let _ = m.poll();
            let _ = m.send(id, &bytes);
        }
    }
}

#[test]
fn handlers_can_be_read_back_through_the_manager() {
    struct Counter {
        n: u32,
    }
    impl DvcServerHandler for Counter {
        fn message(&mut self, _channel_id: u32, _data: &[u8]) -> Vec<Vec<u8>> {
            self.n += 1;
            Vec::new()
        }
        fn close(&mut self, _channel_id: u32) {}
        fn as_any(&self) -> Option<&dyn std::any::Any> {
            Some(self)
        }
        fn as_any_mut(&mut self) -> Option<&mut dyn std::any::Any> {
            Some(self)
        }
    }
    let mut p = pair(DvcServerLimits::default(), DvcLimits::default(), &[b"echo"]);
    start(&mut p);
    let (id, out) = p
        .server
        .create_channel(b"echo", 0, Box::new(Counter { n: 0 }))
        .unwrap();
    pump(&mut p, out);
    let out = p.server.send(id, b"a").unwrap();
    pump(&mut p, out);
    assert_eq!(p.server.handler_as::<Counter>(id).unwrap().n, 1);
    p.server.handler_as_mut::<Counter>(id).unwrap().n = 7;
    assert_eq!(p.server.handler_as::<Counter>(id).unwrap().n, 7);
    assert!(p.server.handler_as::<String>(id).is_none());
    assert_eq!(p.server.channel_name(id), Some(&b"echo"[..]));
}

// ---------------------------------------------------------------------------------------------
// Static virtual channels over dynamic channels (3.1.5.4)
// ---------------------------------------------------------------------------------------------

/// What a static channel end saw: each block as `(flags, total_length, data)`, and the reassembly the
/// application does from the flags (MS-RDPBCGR 3.1.5.2.2.1).
#[derive(Default)]
struct StaticLog {
    chunks: Vec<(u32, u32, Vec<u8>)>,
    acc: Vec<u8>,
    messages: Vec<Vec<u8>>,
    closed: Vec<u32>,
    rejected: Vec<(u32, Option<i32>)>,
}

fn record(log: &Rc<RefCell<StaticLog>>, c: &StaticChunk<'_>) -> Option<Vec<u8>> {
    let mut l = log.borrow_mut();
    l.chunks.push((c.flags, c.total_length, c.data.to_vec()));
    l.acc.extend_from_slice(c.data);
    if c.last() {
        let m = std::mem::take(&mut l.acc);
        l.messages.push(m.clone());
        Some(m)
    } else {
        None
    }
}

/// The client's end: reassembles from the flags and, with `echo`, sends each whole message back.
struct ClientStatic {
    log: Rc<RefCell<StaticLog>>,
    echo: bool,
}

impl DvcHandler for ClientStatic {
    fn open(&mut self, _channel_id: u32, _priority: u8) -> bool {
        true
    }
    fn message(&mut self, _channel_id: u32, _data: &[u8]) -> Vec<Vec<u8>> {
        panic!("a tunnelled static channel gets blocks, not messages");
    }
    fn closed(&mut self, channel_id: u32) {
        self.log.borrow_mut().closed.push(channel_id);
    }
    fn chunk(&mut self, _channel_id: u32, chunk: &StaticChunk<'_>) -> Vec<Vec<u8>> {
        match record(&self.log, chunk) {
            Some(m) if self.echo => vec![m],
            _ => Vec::new(),
        }
    }
}

/// The server's end of a tunnelled static channel.
#[derive(Clone, Default)]
struct ServerStatic(Rc<RefCell<StaticLog>>);

impl DvcServerHandler for ServerStatic {
    fn rejected(&mut self, channel_id: u32, status: Option<i32>) {
        self.0.borrow_mut().rejected.push((channel_id, status));
    }
    fn message(&mut self, _channel_id: u32, _data: &[u8]) -> Vec<Vec<u8>> {
        panic!("a tunnelled static channel gets blocks, not messages");
    }
    fn close(&mut self, channel_id: u32) {
        self.0.borrow_mut().closed.push(channel_id);
    }
    fn chunk(&mut self, _channel_id: u32, chunk: &StaticChunk<'_>) -> Vec<Vec<u8>> {
        let _ = record(&self.0, chunk);
        Vec::new()
    }
}

/// A pair with `name` registered as a static channel on the client (echoing) and tunnelling enabled on both.
fn static_pair(
    server_limits: DvcServerLimits,
    client_limits: DvcLimits,
    name: &[u8],
) -> (Pair, Rc<RefCell<StaticLog>>) {
    let mut p = pair(server_limits, client_limits, &[]);
    let client_log = Rc::new(RefCell::new(StaticLog::default()));
    p.client
        .register_static_channel(
            name,
            Box::new(ClientStatic {
                log: client_log.clone(),
                echo: true,
            }),
        )
        .unwrap();
    p.client.enable_static_channel_tunnelling();
    p.server.enable_static_channel_tunnelling();
    start(&mut p);
    (p, client_log)
}

fn open_static(p: &mut Pair, name: &[u8]) -> (u32, ServerStatic) {
    let h = ServerStatic::default();
    let (id, out) = p
        .server
        .create_static_channel(name, Box::new(h.clone()))
        .unwrap();
    pump(p, out);
    (id, h)
}

#[test]
fn static_channel_tunnelling_server_side() {
    let (mut p, client_log) =
        static_pair(DvcServerLimits::default(), DvcLimits::default(), b"rdpsnd");
    // The Create Request is named after the static channel (3.1.5.4.2).
    let h = ServerStatic::default();
    let (id, out) = p
        .server
        .create_static_channel(b"rdpsnd", Box::new(h.clone()))
        .unwrap();
    match DvcPdu::decode(&out[0], Sender::Server).unwrap() {
        DvcPdu::CreateRequest {
            channel_id, name, ..
        } => {
            assert_eq!(channel_id, id);
            assert_eq!(name, b"rdpsnd");
        }
        other => panic!("{other:?}"),
    }
    pump(&mut p, out);
    assert!(p.server.is_open(id));
    assert!(p.server.is_static_channel(id));
    assert!(p.client.is_static_channel(id));

    // A short message is one block, FIRST and LAST, its own length the total (3.1.5.4.4).
    let short = message(10);
    let out = p.server.send(id, &short).unwrap();
    pump(&mut p, out);
    assert_eq!(
        client_log.borrow().chunks,
        vec![(CHANNEL_FLAG_FIRST | CHANNEL_FLAG_LAST, 10, short.clone())]
    );
    // The echo came back as the server's own block, with the same flags.
    assert_eq!(
        h.0.borrow().chunks,
        vec![(CHANNEL_FLAG_FIRST | CHANNEL_FLAG_LAST, 10, short.clone())]
    );

    // A long one is a Data First (FIRST), Data blocks (no flag) and a last Data (LAST), delivered as they
    // arrive, the announced total on each; the application's reassembly gives the message back, both ways.
    client_log.borrow_mut().chunks.clear();
    h.0.borrow_mut().chunks.clear();
    let long = message(4000);
    let out = p.server.send(id, &long).unwrap();
    pump(&mut p, out);
    for log in [&*client_log, &h.0] {
        let l = log.borrow();
        assert!(l.chunks.len() >= 3, "{} blocks", l.chunks.len());
        assert_eq!(l.chunks[0].0, CHANNEL_FLAG_FIRST);
        assert_eq!(l.chunks.last().unwrap().0, CHANNEL_FLAG_LAST);
        assert!(l.chunks[1..l.chunks.len() - 1].iter().all(|c| c.0 == 0));
        assert!(l.chunks.iter().all(|c| c.1 == 4000));
        let joined: Vec<u8> = l.chunks.iter().flat_map(|c| c.2.clone()).collect();
        assert_eq!(joined, long);
        assert_eq!(l.messages.last(), Some(&long));
    }
    // Nothing went to the ordinary message path (the handlers panic if it did) and the channel is still open.
    assert!(p.server.is_open(id));
}

#[test]
fn the_message_cap_does_not_apply_to_a_tunnelled_static_channel() {
    // Nothing is reassembled, so a message over `max_message` is delivered in blocks, not closed.
    let (mut p, client_log) = static_pair(
        DvcServerLimits {
            max_message: 100,
            ..DvcServerLimits::default()
        },
        DvcLimits::default(),
        b"cliprdr",
    );
    let (id, h) = open_static(&mut p, b"cliprdr");
    let long = message(5000);
    let out = p.server.send(id, &long).unwrap();
    pump(&mut p, out);
    assert!(p.server.is_open(id));
    assert_eq!(h.0.borrow().messages, vec![long.clone()]);
    assert_eq!(client_log.borrow().messages, vec![long]);
    assert!(h.0.borrow().closed.is_empty());
}

#[test]
fn drdynvc_and_an_unenabled_tunnelling_are_refused() {
    let mut p = pair(DvcServerLimits::default(), DvcLimits::default(), &[]);
    // "MUST continue to be used as a static virtual channel", compared without regard to case.
    p.server.enable_static_channel_tunnelling();
    for name in [&b"drdynvc"[..], b"DRDYNVC", b"DrDynVc"] {
        assert!(
            p.server
                .create_static_channel(name, Box::new(ServerStatic::default()))
                .is_err()
        );
    }
    assert!(
        p.server
            .create_static_channel(b"", Box::new(ServerStatic::default()))
            .is_err()
    );
    assert!(p.server.channel_ids().is_empty());
    // Not supported by both: no tunnelling (3.1.5.4.1).
    let mut q = pair(DvcServerLimits::default(), DvcLimits::default(), &[]);
    assert!(
        q.server
            .create_static_channel(b"rdpsnd", Box::new(ServerStatic::default()))
            .is_err()
    );
    assert!(q.server.channel_ids().is_empty());
    // A server's ordinary channels are not static channels.
    let (id, _) = {
        let probe = Probe::default();
        let r = q
            .server
            .create_channel(b"x", 0, Box::new(probe.clone()))
            .unwrap();
        (r.0, probe)
    };
    assert!(!q.server.is_static_channel(id));
    assert!(q.server.discard_static_channel(id).is_err());
}

#[test]
fn a_client_that_did_not_enable_tunnelling_refuses_the_create() {
    let mut p = pair(DvcServerLimits::default(), DvcLimits::default(), &[]);
    p.client
        .register_static_channel(
            b"rdpsnd",
            Box::new(ClientStatic {
                log: Rc::default(),
                echo: false,
            }),
        )
        .unwrap();
    p.server.enable_static_channel_tunnelling();
    start(&mut p);
    let h = ServerStatic::default();
    let (id, out) = p
        .server
        .create_static_channel(b"rdpsnd", Box::new(h.clone()))
        .unwrap();
    pump(&mut p, out);
    assert!(!p.server.is_open(id));
    assert_eq!(
        h.0.borrow().rejected,
        vec![(id, Some(CREATE_STATUS_FAILED))]
    );
    assert!(p.server.channel_ids().is_empty());
}

#[test]
fn a_tunnelled_static_channel_takes_a_reliable_tunnel_and_refuses_the_lossy_one() {
    let (mut p, client_log) =
        static_pair(DvcServerLimits::default(), DvcLimits::default(), b"rdpsnd");
    let (id, h) = open_static(&mut p, b"rdpsnd");
    p.server.tunnel_ready(TUNNELTYPE_UDPFECL).unwrap();
    p.server.tunnel_ready(TUNNELTYPE_UDPFECR).unwrap();
    p.client.tunnel_ready(TUNNELTYPE_UDPFECR).unwrap();
    // 3.1.5.4.3: a request naming the channel MUST name a reliable transport.
    assert!(
        p.server
            .soft_sync_request(vec![SoftSyncChannelList {
                tunnel_type: TUNNELTYPE_UDPFECL,
                dvc_ids: vec![id],
            }])
            .is_err()
    );
    assert!(!p.server.is_dead());
    assert_eq!(p.server.route_of(id), Some(Route::Static));
    let req = p
        .server
        .soft_sync_request(vec![SoftSyncChannelList {
            tunnel_type: TUNNELTYPE_UDPFECR,
            dvc_ids: vec![id],
        }])
        .unwrap();
    let rsp = p.client.handle(&req).unwrap();
    p.server.handle(&rsp[0]).unwrap();
    assert_eq!(
        p.server.route_of(id),
        Some(Route::Tunnel(TUNNELTYPE_UDPFECR))
    );
    // Blocks and their echo travel on the tunnel and reach the application ends with the same flags.
    let msg = message(3500);
    let out = p.server.send_routed(id, &msg).unwrap();
    let mut back: Vec<Outbound> = Vec::new();
    for o in &out {
        assert_eq!(o.route, Route::Tunnel(TUNNELTYPE_UDPFECR));
        back.extend(p.client.handle_routed(o.route, &o.pdu).unwrap());
    }
    for o in &back {
        assert_eq!(o.route, Route::Tunnel(TUNNELTYPE_UDPFECR));
        p.server.handle_routed(o.route, &o.pdu).unwrap();
    }
    assert_eq!(client_log.borrow().messages, vec![msg.clone()]);
    assert_eq!(h.0.borrow().messages, vec![msg]);
    assert_eq!(h.0.borrow().chunks[0].0, CHANNEL_FLAG_FIRST);
    // Static channel data after the switch is out of sequence and ends the manager.
    let stray = DvcPdu::Data {
        channel_id: id,
        data: vec![1],
    }
    .encode()
    .unwrap();
    assert!(p.server.handle(&stray).is_err());
    assert!(p.server.is_dead());
}

/// Mutation (resample, `dvc_server.rs` 552): `if tunnel == TUNNELTYPE_UDPFECL` negated in the
/// handling of a compressed PDU from a tunnel. MS-RDPEDYC 2.2.3.3 and 2.2.3.4: compressed data is for
/// reliable transports only, so a compressed PDU on the lossy tunnel is refused with that reason
/// (and the manager lives), and on the reliable tunnel it is not refused for that reason.
#[test]
fn a_compressed_pdu_on_the_lossy_tunnel_is_refused_as_such_and_not_on_the_reliable_one() {
    let mut p = pair(DvcServerLimits::default(), DvcLimits::default(), &[b"echo"]);
    start(&mut p);
    let (reliable, _) = open_channel(&mut p, b"echo");
    let (lossy, _) = open_channel(&mut p, b"echo");
    for t in [TUNNELTYPE_UDPFECR, TUNNELTYPE_UDPFECL] {
        p.server.tunnel_ready(t).unwrap();
        p.client.tunnel_ready(t).unwrap();
    }
    let req = p
        .server
        .soft_sync_request(vec![
            SoftSyncChannelList {
                tunnel_type: TUNNELTYPE_UDPFECR,
                dvc_ids: vec![reliable],
            },
            SoftSyncChannelList {
                tunnel_type: TUNNELTYPE_UDPFECL,
                dvc_ids: vec![lossy],
            },
        ])
        .unwrap();
    let rsp = p.client.handle(&req).unwrap();
    p.server.handle(&rsp[0]).unwrap();
    let compressed = |channel_id: u32| {
        DvcPdu::DataCompressed {
            channel_id,
            data: vec![0x00],
        }
        .encode()
        .unwrap()
    };
    let refused = Err(Error::Invalid("compressed DVC data on the lossy tunnel"));
    assert_eq!(
        p.server
            .handle_routed(Route::Tunnel(TUNNELTYPE_UDPFECL), &compressed(lossy))
            .map(|_| ()),
        refused
    );
    assert!(!p.server.is_dead());
    assert_ne!(
        p.server
            .handle_routed(Route::Tunnel(TUNNELTYPE_UDPFECR), &compressed(reliable))
            .map(|_| ()),
        refused
    );
    assert!(!p.server.is_dead());
}

/// Mutation (resample, `dvc_server.rs` 741, 735): `ids.sort_unstable()` and `types.sort_unstable()`
/// deleted in `soft_sync_request`. A channel id (or tunnel type) repeated across lists is refused
/// (2.2.5.1.1) even when the repeats are not next to each other as listed; the refusal leaves the
/// manager able to send a good request afterwards.
#[test]
fn soft_sync_lists_repeating_a_value_apart_from_each_other_are_refused() {
    let mut p = pair(DvcServerLimits::default(), DvcLimits::default(), &[b"echo"]);
    start(&mut p);
    let (a, _) = open_channel(&mut p, b"echo");
    let (b, _) = open_channel(&mut p, b"echo");
    let (c, _) = open_channel(&mut p, b"echo");
    for t in [TUNNELTYPE_UDPFECR, TUNNELTYPE_UDPFECL] {
        p.server.tunnel_ready(t).unwrap();
    }
    let list = |tunnel_type: u32, dvc_ids: Vec<u32>| SoftSyncChannelList {
        tunnel_type,
        dvc_ids,
    };
    // Channel ids flatten to [b, c, a, b]: the repeat of b is not adjacent until sorted.
    assert!(
        p.server
            .soft_sync_request(vec![
                list(TUNNELTYPE_UDPFECR, vec![b, c]),
                list(TUNNELTYPE_UDPFECL, vec![a, b]),
            ])
            .is_err()
    );
    // Tunnel types [R, L, R]: the repeat of R is not adjacent until sorted.
    assert!(
        p.server
            .soft_sync_request(vec![
                list(TUNNELTYPE_UDPFECR, vec![a]),
                list(TUNNELTYPE_UDPFECL, vec![b]),
                list(TUNNELTYPE_UDPFECR, vec![c]),
            ])
            .is_err()
    );
    assert!(!p.server.is_dead());
    assert!(
        p.server
            .soft_sync_request(vec![
                list(TUNNELTYPE_UDPFECR, vec![a, b]),
                list(TUNNELTYPE_UDPFECL, vec![c]),
            ])
            .is_ok()
    );
}

#[test]
fn an_ordinary_channel_may_still_take_the_lossy_tunnel() {
    // The refusal is for tunnelled static channels only.
    let mut p = pair(DvcServerLimits::default(), DvcLimits::default(), &[b"echo"]);
    p.client
        .register_static_channel(
            b"rdpsnd",
            Box::new(ClientStatic {
                log: Rc::default(),
                echo: true,
            }),
        )
        .unwrap();
    p.client.enable_static_channel_tunnelling();
    p.server.enable_static_channel_tunnelling();
    start(&mut p);
    let (plain, _) = open_channel(&mut p, b"echo");
    let (stat, _) = open_static(&mut p, b"rdpsnd");
    p.server.tunnel_ready(TUNNELTYPE_UDPFECL).unwrap();
    p.server.tunnel_ready(TUNNELTYPE_UDPFECR).unwrap();
    p.server
        .soft_sync_request(vec![
            SoftSyncChannelList {
                tunnel_type: TUNNELTYPE_UDPFECL,
                dvc_ids: vec![plain],
            },
            SoftSyncChannelList {
                tunnel_type: TUNNELTYPE_UDPFECR,
                dvc_ids: vec![stat],
            },
        ])
        .unwrap();
}

#[test]
fn a_closed_static_channel_keeps_its_dynamic_channel_and_drops_what_arrives() {
    let (mut p, client_log) =
        static_pair(DvcServerLimits::default(), DvcLimits::default(), b"rdpsnd");
    let (id, h) = open_static(&mut p, b"rdpsnd");
    // Half a message, then the application closes the static channel.
    let out = p.server.send(id, &message(4000)).unwrap();
    assert!(out.len() >= 3);
    for m in &out[..2] {
        for reply in p.client.handle(m).unwrap() {
            p.server.handle(&reply).unwrap();
        }
    }
    let seen = h.0.borrow().chunks.len();
    p.server.discard_static_channel(id).unwrap();
    assert!(p.server.is_open(id), "SHOULD remain open (3.1.5.4.5)");
    // The rest of the client's data, and a new message, are dropped silently, and nothing is sent back.
    let rest: Vec<Vec<u8>> = out[2..].to_vec();
    let mut replies = Vec::new();
    for m in rest {
        replies.extend(p.client.handle(&m).unwrap());
    }
    assert!(!replies.is_empty(), "the client echoes the whole message");
    for r in &replies {
        assert!(p.server.handle(r).unwrap().is_empty());
    }
    assert_eq!(h.0.borrow().chunks.len(), seen, "dropped, not delivered");
    assert!(p.server.is_open(id));
    assert!(!p.server.is_dead());
    // Sending and the handler's outgoing queue are shut; a poll reports nothing.
    assert!(p.server.send(id, b"x").is_err());
    assert!(p.server.poll().unwrap().is_empty());
    // An unknown channel is refused.
    assert!(p.server.discard_static_channel(id + 100).is_err());
    // The client's own end saw the message before the discard.
    assert_eq!(client_log.borrow().messages.len(), 1);
    // The dynamic channel is still closed in the ordinary way by either side.
    let close = p.server.close(id).unwrap();
    pump(&mut p, vec![close]);
    assert!(p.server.channel_ids().is_empty());
}

#[test]
fn compressed_blocks_of_a_static_channel_are_decompressed_and_flagged_the_same() {
    let (mut p, client_log) = static_pair(
        DvcServerLimits {
            compress: true,
            ..DvcServerLimits::default()
        },
        DvcLimits {
            compress: true,
            max_version: 3,
            ..DvcLimits::default()
        },
        b"rdpsnd",
    );
    assert_eq!(p.server.version(), Some(3));
    let (id, h) = open_static(&mut p, b"rdpsnd");
    let msg = vec![b'q'; 4000];
    let out = p.server.send(id, &msg).unwrap();
    assert!(matches!(
        DvcPdu::decode(&out[0], Sender::Server).unwrap(),
        DvcPdu::DataFirstCompressed { .. }
    ));
    pump(&mut p, out);
    for log in [&*client_log, &h.0] {
        let l = log.borrow();
        assert_eq!(l.messages, vec![msg.clone()]);
        assert_eq!(l.chunks[0].0, CHANNEL_FLAG_FIRST);
        assert_eq!(l.chunks.last().unwrap().0, CHANNEL_FLAG_LAST);
        assert!(l.chunks.iter().all(|c| c.1 == 4000));
    }
}

#[test]
fn a_static_channel_block_past_its_announced_total_is_a_protocol_error() {
    let (mut p, _client_log) =
        static_pair(DvcServerLimits::default(), DvcLimits::default(), b"rdpsnd");
    let (id, _h) = open_static(&mut p, b"rdpsnd");
    let first = DvcPdu::DataFirst {
        channel_id: id,
        total_length: 10,
        data: vec![0; 4],
    }
    .encode()
    .unwrap();
    let over = DvcPdu::Data {
        channel_id: id,
        data: vec![0; 8],
    }
    .encode()
    .unwrap();
    p.server.handle(&first).unwrap();
    assert!(p.server.handle(&over).is_err());
    assert!(p.server.is_dead());

    // A Data First inside a message is the same.
    let (mut p, _l) = static_pair(DvcServerLimits::default(), DvcLimits::default(), b"rdpsnd");
    let (id, _h) = open_static(&mut p, b"rdpsnd");
    let first = DvcPdu::DataFirst {
        channel_id: id,
        total_length: 10,
        data: vec![0; 4],
    }
    .encode()
    .unwrap();
    p.server.handle(&first).unwrap();
    assert!(p.server.handle(&first).is_err());
    assert!(p.server.is_dead());

    // A Data First that already holds its whole total is one block, FIRST and LAST.
    let (mut p, _l) = static_pair(DvcServerLimits::default(), DvcLimits::default(), b"rdpsnd");
    let (id, h) = open_static(&mut p, b"rdpsnd");
    let whole = DvcPdu::DataFirst {
        channel_id: id,
        total_length: 4,
        data: vec![7; 4],
    }
    .encode()
    .unwrap();
    p.server.handle(&whole).unwrap();
    assert_eq!(
        h.0.borrow().chunks,
        vec![(CHANNEL_FLAG_FIRST | CHANNEL_FLAG_LAST, 4, vec![7; 4])]
    );
}

#[test]
#[ignore = "not implemented: the server manager has not met a live client; the readings in docs/notes/dvc-server.md stay unverified until it does"]
fn server_manager_against_a_real_client_confirms_the_readings() {
    unimplemented!(
        "a captured session with a real client settles byte order of ChannelId and CreationStatus, the optional Close after a failed create and the soft-sync response"
    );
}
