//! Rows `rdp.rdpevor.server.*`: the video optimized remoting server (`src/rdpevor_server.rs`, MS-RDPEVOR 3.3)
//! against this crate's own `VideoClient`, through the real `DvcServerManager` and `DvcManager` pair with the
//! control and the data channel. The octets of single messages are the dumps of MS-RDPEVOR 4.1 (the start), 4.2
//! (the response), 4.3 (the head of the video data) and 4.4 (the stop), each of which ends in one octet beyond
//! `cbSize` that the encoder does not write; the client notifications have no dump (DERIVED from 2.2.1.4 and
//! 2.2.1.5). What the text leaves open (one presentation at a time, the packet size, the frame rate cap by
//! timestamps) is a CHOSEN reading marked in `docs/notes/rdpevor-server.md`.

#![allow(clippy::too_many_lines, clippy::assert_is_empty)]

use std::cell::RefCell;
use std::rc::Rc;

use rdpkit::dvc::{DvcPdu, Sender};
use rdpkit::dvc_manager::{DvcLimits, DvcManager};
use rdpkit::dvc_server::{DvcServerLimits, DvcServerManager};
use rdpkit::rdpevor::{
    CONTROL_CHANNEL_NAME, DATA_CHANNEL_NAME, MF_VIDEO_FORMAT_H264, PresentationRequest,
    VideoClient, VideoLimits, VideoSample, VideoSink,
};
use rdpkit::rdpevor_server::{Event, Sent, StartParams, VideoServer, VideoServerLimits};

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

/// 4.1: the presentation request of the dump, `cbSize` 105.
const START_DUMP: &str = "69000000 01000000 0301011D C0120000 E0010000 F4000000 E0010000 F4000000 \
     A47A3B82 0F000000 22020400 BA7A0080 48323634 00001000 800000AA 00389B71 \
     25000000 00000001 6742C015 95A07821 F9E10000 03000100 0003003C 0DA08846 A0000000 \
     0168CE3C 80";

fn dump_params() -> StartParams {
    StartParams {
        source_width: 480,
        source_height: 244,
        scaled_width: 480,
        scaled_height: 244,
        hns_timestamp_offset: 66_609_445_540,
        geometry_mapping_id: 0x8000_7ABA_0004_0222,
        video_subtype_id: MF_VIDEO_FORMAT_H264,
        extra_data: hex(
            "00000001 6742C015 95A07821 F9E10000 03000100 0003003C 0DA08846 A0000000 0168CE3C 80",
        ),
        frame_rate: 29,
        average_bitrate_kbps: 4800,
    }
}

/// The client notifications, DERIVED from the field tables.
const NETWORK_ERROR: &str = "10000000 03000000 03010000 00000000";
const OVERRIDE_15: &str = "20000000 03000000 03020000 10000000 02000000 0f000000 00000000 00000000";
const UNRESTRICTED: &str =
    "20000000 03000000 03020000 10000000 01000000 00000000 00000000 00000000";

#[derive(Default)]
struct Log {
    calls: Vec<String>,
    samples: Vec<VideoSample>,
}

struct Sink {
    log: Rc<RefCell<Log>>,
    accept: bool,
}

impl VideoSink for Sink {
    fn start(&mut self, r: &PresentationRequest) -> bool {
        self.log.borrow_mut().calls.push(format!(
            "start {} {}",
            r.presentation_id,
            r.extra_data.len()
        ));
        self.accept
    }
    fn sample(&mut self, s: &VideoSample) {
        self.log.borrow_mut().samples.push(s.clone());
    }
    fn stop(&mut self, id: u8) {
        self.log.borrow_mut().calls.push(format!("stop {id}"));
    }
}

struct Rig {
    server: DvcServerManager,
    client: DvcManager,
    cli: VideoClient,
    srv: VideoServer,
    log: Rc<RefCell<Log>>,
    control: u32,
    data: u32,
}

impl Rig {
    fn new() -> Self {
        Self::build(true, VideoServerLimits::default())
    }

    fn build(accept: bool, limits: VideoServerLimits) -> Self {
        let log = Rc::new(RefCell::new(Log::default()));
        let cli = VideoClient::with_limits(
            Box::new(Sink {
                log: Rc::clone(&log),
                accept,
            }),
            VideoLimits::default(),
        );
        let mut client = DvcManager::new(DvcLimits::default());
        client
            .register(CONTROL_CHANNEL_NAME, cli.control_handler())
            .unwrap();
        client
            .register(DATA_CHANNEL_NAME, cli.data_handler())
            .unwrap();
        let srv = VideoServer::with_limits(limits);
        let mut server = DvcServerManager::new(DvcServerLimits::default());
        let caps = server.start().unwrap();
        let (control, o1) = server
            .create_channel(CONTROL_CHANNEL_NAME, 0, srv.control_handler().unwrap())
            .unwrap();
        let (data, o2) = server
            .create_channel(DATA_CHANNEL_NAME, 0, srv.data_handler().unwrap())
            .unwrap();
        assert!(o1.is_empty() && o2.is_empty());
        let mut r = Self {
            server,
            client,
            cli,
            srv,
            log,
            control,
            data,
        };
        r.pump(vec![caps]);
        r
    }

    fn pump(&mut self, mut to_client: Vec<Vec<u8>>) {
        for _ in 0..500 {
            for o in self.server.poll().unwrap() {
                to_client.push(o.pdu);
            }
            let mut to_server = Vec::new();
            for m in to_client.drain(..) {
                to_server.extend(self.client.handle(&m).unwrap());
            }
            if let Some(id) = self.cli.control_channel_id() {
                for d in self.cli.take_outgoing() {
                    to_server.extend(self.client.send(id, &d).unwrap());
                }
            }
            if to_server.is_empty() {
                let polled = self.server.poll().unwrap();
                if polled.is_empty() {
                    return;
                }
                to_client.extend(polled.into_iter().map(|o| o.pdu));
                continue;
            }
            for m in to_server {
                to_client.extend(self.server.handle(&m).unwrap());
            }
        }
        panic!("never quiet");
    }

    fn go(&mut self) {
        self.pump(Vec::new());
    }

    fn started(&mut self) -> u8 {
        let id = self
            .srv
            .start_presentation(StartParams::h264(640, 360))
            .unwrap();
        self.go();
        assert!(self.srv.is_streaming());
        id
    }
}

/// Both channels opened by hand on a server, to read the octets that leave it.
fn hand(
    srv: &VideoServer,
) -> (
    Box<dyn rdpkit::dvc_server::DvcServerHandler>,
    Box<dyn rdpkit::dvc_server::DvcServerHandler>,
) {
    let mut c = srv.control_handler().unwrap();
    let mut d = srv.data_handler().unwrap();
    c.open(1);
    d.open(2);
    (c, d)
}

// ---------------------------------------------------------------------------------------------
// The dumps
// ---------------------------------------------------------------------------------------------

#[test]
fn the_servers_octets_are_the_dumps_of_4_1_to_4_4() {
    let srv = VideoServer::new();
    let (mut c, mut d) = hand(&srv);
    // 4.1: the start, presentation id 3.
    srv.start_presentation_with_id(3, dump_params()).unwrap();
    assert_eq!(c.outgoing(1), vec![hex(START_DUMP)]);
    assert_eq!(srv.active_presentation(), Some(3));
    assert!(!srv.is_streaming(), "no data until the response");
    assert!(srv.send_sample(&[1], None, 0, false).is_err());
    // 4.2: the response.
    assert!(c.message(1, &hex("0C000000 02000000 03000000")).is_empty());
    assert!(srv.is_streaming());
    assert_eq!(srv.take_events(), vec![Event::Started(3)]);
    // 4.3: the head of the video data (flags 3: timestamps and keyframe, timestamp 0x6C6C7, sample 1 of 779
    // octets in one packet).
    let mut sample = hex("00000001 6742C015");
    sample.resize(779, 0xAB);
    assert_eq!(
        srv.send_sample(&sample, Some(0x6_C6C7), 0, true).unwrap(),
        Sent::Sent(1)
    );
    let packets = d.outgoing(2);
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0].len(), 819);
    let head = hex(
        "33030000 04000000 03010300 C7C60600 00000000 00000000 00000000 01000100 \
         01000000 0B030000 00000001 6742C015",
    );
    assert_eq!(&packets[0][..head.len()], &head[..]);
    assert_eq!(&packets[0][40..], &sample[..]);
    // 4.4: the stop is the whole 68 octets with zeros.
    srv.stop_presentation().unwrap();
    assert_eq!(
        c.outgoing(1),
        vec![hex(&format!(
            "44000000 01000000 03010200 {}",
            "00000000 ".repeat(14)
        ))]
    );
    assert_eq!(srv.take_events(), vec![Event::Stopped(3)]);
}

#[test]
fn notifications_have_the_derived_octets_and_act_on_the_server() {
    let srv = VideoServer::new();
    let (mut c, _d) = hand(&srv);
    srv.start_presentation_with_id(3, dump_params()).unwrap();
    let _ = c.outgoing(1);
    c.message(1, &hex("0C000000 02000000 03000000"));
    let _ = srv.take_events();
    assert!(c.message(1, &hex(NETWORK_ERROR)).is_empty());
    assert!(srv.needs_keyframe());
    assert!(c.message(1, &hex(OVERRIDE_15)).is_empty());
    assert_eq!(srv.frame_rate_cap(), Some(15));
    assert!(c.message(1, &hex(UNRESTRICTED)).is_empty());
    assert_eq!(srv.frame_rate_cap(), None);
    assert_eq!(
        srv.take_events(),
        vec![
            Event::NetworkError(3),
            Event::FrameRate(Some(15)),
            Event::FrameRate(None)
        ]
    );
}

// ---------------------------------------------------------------------------------------------
// End to end against the client driver
// ---------------------------------------------------------------------------------------------

#[test]
fn a_presentation_streams_packetised_samples_to_the_clients_sink() {
    let mut r = Rig::build(
        true,
        VideoServerLimits {
            max_packet: 100,
            ..VideoServerLimits::default()
        },
    );
    let id = r
        .srv
        .start_presentation(StartParams {
            extra_data: vec![9; 8],
            ..dump_params()
        })
        .unwrap();
    assert_eq!(id, 0);
    // The client's sink was asked to start with the extra data; the response made the server stream.
    r.go();
    assert_eq!(r.log.borrow().calls, vec!["start 0 8"]);
    assert_eq!(r.cli.active_presentation(), Some(0));
    assert!(r.srv.is_streaming());
    // A sample of 1,000 octets is ten packets of 100; one of 50 is one; one of 101 is two.
    let first: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
    assert_eq!(
        r.srv.send_sample(&first, Some(10), 33, true).unwrap(),
        Sent::Sent(1)
    );
    assert_eq!(
        r.srv.send_sample(&[7; 50], Some(43), 33, false).unwrap(),
        Sent::Sent(2)
    );
    assert_eq!(
        r.srv.send_sample(&[8; 101], None, 0, false).unwrap(),
        Sent::Sent(3)
    );
    r.go();
    let got = r.log.borrow().samples.clone();
    assert_eq!(got.len(), 3);
    assert_eq!(got[0].data, first);
    assert_eq!(
        (
            got[0].sample_number,
            got[0].hns_timestamp,
            got[0].hns_duration,
            got[0].keyframe
        ),
        (1, Some(10), 33, true)
    );
    assert_eq!(got[1].data, vec![7; 50]);
    assert_eq!((got[1].hns_timestamp, got[1].keyframe), (Some(43), false));
    assert_eq!(got[2].data, vec![8; 101]);
    assert_eq!(
        got[2].hns_timestamp, None,
        "no timestamp, no HAS_TIMESTAMPS"
    );
    assert!(
        got.iter()
            .all(|s| s.presentation_id == 0 && !s.new_frame_rate)
    );
    assert_eq!(r.srv.last_sample_number(), 3);
    // The stop reaches the sink; a second presentation gets a new id (ids are unique in the session).
    r.srv.stop_presentation().unwrap();
    r.go();
    assert_eq!(r.log.borrow().calls, vec!["start 0 8", "stop 0"]);
    assert_eq!(r.cli.active_presentation(), None);
    assert!(r.srv.send_sample(&[1], None, 0, false).is_err(), "stopped");
    let second = r
        .srv
        .start_presentation(StartParams::h264(320, 240))
        .unwrap();
    assert_eq!(second, 1);
    r.go();
    assert_eq!(
        r.srv.send_sample(&[1], None, 0, false).unwrap(),
        Sent::Sent(1),
        "numbers restart"
    );
    r.go();
    assert_eq!(r.log.borrow().samples.last().unwrap().presentation_id, 1);
    assert!(
        !format!("{:?}{:?}", r.srv.take_events(), r.srv).contains("251"),
        "no sample in Debug or events"
    );
}

#[test]
fn the_clients_frame_rate_override_caps_the_rate_and_flags_the_next_sample() {
    let mut r = Rig::new();
    r.started();
    let hns = 10_000_000u64;
    assert_eq!(
        r.srv.send_sample(&[1], Some(0), 1, true).unwrap(),
        Sent::Sent(1)
    );
    // The decoder cannot keep up: 15 frames a second at most (2.2.1.5).
    r.cli.request_frame_rate(Some(15)).unwrap();
    r.go();
    assert_eq!(r.srv.frame_rate_cap(), Some(15));
    let min = hns / 15;
    // Closer than the minimum interval to the previous sample: skipped, and it takes no sample number.
    assert_eq!(
        r.srv.send_sample(&[2], Some(min - 1), 1, false).unwrap(),
        Sent::Skipped
    );
    assert_eq!(r.srv.last_sample_number(), 1);
    // At the interval: sent, with NEW_FRAMERATE (2.2.1.6: the first sample after the override); the next
    // is flagged no more.
    assert_eq!(
        r.srv.send_sample(&[3], Some(min), 1, false).unwrap(),
        Sent::Sent(2)
    );
    assert_eq!(
        r.srv.send_sample(&[4], Some(2 * min), 1, false).unwrap(),
        Sent::Sent(3)
    );
    // A sample with no timestamp is never skipped.
    assert_eq!(
        r.srv.send_sample(&[5], None, 1, false).unwrap(),
        Sent::Sent(4)
    );
    r.go();
    let flags: Vec<bool> = r
        .log
        .borrow()
        .samples
        .iter()
        .map(|s| s.new_frame_rate)
        .collect();
    assert_eq!(flags, vec![false, true, false, false]);
    assert_eq!(r.log.borrow().samples[1].sample_number, 2);
    // Unrestricted lifts the cap; the next sample is flagged again.
    r.cli.request_frame_rate(None).unwrap();
    r.go();
    assert_eq!(r.srv.frame_rate_cap(), None);
    assert_eq!(
        r.srv
            .send_sample(&[6], Some(2 * min + 1), 1, false)
            .unwrap(),
        Sent::Sent(5)
    );
    r.go();
    assert!(r.log.borrow().samples.last().unwrap().new_frame_rate);
}

#[test]
fn a_network_error_asks_for_a_keyframe_until_one_is_sent() {
    let mut r = Rig::new();
    r.started();
    r.srv.send_sample(&[1], None, 0, true).unwrap();
    // The client sees a gap in the sample numbers (here: the data channel loses a packet) and sends a Network
    // Error notification. A packet of sample 3 sent by hand skips sample 2.
    let _ = r.srv.take_events();
    let skip = rdpkit::rdpevor::Message::VideoData(rdpkit::rdpevor::VideoData {
        presentation_id: 0,
        version: 1,
        flags: 0,
        reserved: 0,
        hns_timestamp: 0,
        hns_duration: 0,
        current_packet_index: 1,
        packets_in_sample: 1,
        sample_number: 3,
        sample: vec![5],
    })
    .encode()
    .unwrap();
    r.go();
    let pdu = r.server.send(r.data, &skip).unwrap();
    r.pump(pdu);
    assert!(r.srv.needs_keyframe());
    assert_eq!(r.srv.take_events(), vec![Event::NetworkError(0)]);
    // A sample that is not a keyframe does not answer it.
    r.srv.send_sample(&[2], None, 0, false).unwrap();
    assert!(r.srv.needs_keyframe());
    r.srv.send_sample(&[3], None, 0, true).unwrap();
    assert!(!r.srv.needs_keyframe());
}

// ---------------------------------------------------------------------------------------------
// States, refusals, malformed input
// ---------------------------------------------------------------------------------------------

#[test]
fn a_refused_start_gets_no_data_and_can_be_stopped() {
    let mut r = Rig::build(false, VideoServerLimits::default());
    let id = r
        .srv
        .start_presentation(StartParams::h264(640, 360))
        .unwrap();
    r.go();
    // 3.3.3: no response from the client, so the server MUST NOT send video data.
    assert_eq!(r.srv.active_presentation(), Some(id));
    assert!(!r.srv.is_streaming());
    assert!(r.srv.send_sample(&[1], None, 0, false).is_err());
    assert!(
        r.srv
            .start_presentation(StartParams::h264(640, 360))
            .is_err(),
        "one at a time"
    );
    // The stop of 3.3.5.2 may be sent for the start sent earlier.
    r.srv.stop_presentation().unwrap();
    assert_eq!(r.srv.active_presentation(), None);
    assert!(r.srv.stop_presentation().is_err());
}

#[test]
fn starts_are_checked_before_anything_is_sent() {
    let srv = VideoServer::new();
    assert!(
        srv.start_presentation(StartParams::h264(640, 360)).is_err(),
        "no channel"
    );
    let (mut c, _d) = hand(&srv);
    // Scaled size zero or above 1920 by 1080 (2.2.1.2); a zero source size.
    for (w, h) in [(0, 10), (10, 0), (1921, 10), (10, 1081)] {
        let mut p = StartParams::h264(640, 360);
        p.scaled_width = w;
        p.scaled_height = h;
        assert!(srv.start_presentation(p).is_err(), "{w}x{h}");
    }
    let mut p = StartParams::h264(640, 360);
    p.source_width = 0;
    assert!(srv.start_presentation(p).is_err());
    let mut big = StartParams::h264(640, 360);
    big.extra_data = vec![0; 64 * 1024 + 1];
    assert!(srv.start_presentation(big).is_err());
    assert!(c.outgoing(1).is_empty(), "a refusal sends nothing");
    // The largest allowed.
    srv.start_presentation(StartParams::h264(1920, 1080))
        .unwrap();
    assert_eq!(c.outgoing(1).len(), 1);
    // Ids are never reused: 256 starts use them all; a chosen id that was used is refused.
    srv.stop_presentation().unwrap();
    assert!(
        srv.start_presentation_with_id(0, StartParams::h264(1, 1))
            .is_err()
    );
    for expected in 1..=255u8 {
        assert_eq!(
            srv.start_presentation(StartParams::h264(1, 1)).unwrap(),
            expected
        );
        srv.stop_presentation().unwrap();
    }
    assert!(
        srv.start_presentation(StartParams::h264(1, 1)).is_err(),
        "all ids used"
    );
}

#[test]
fn messages_that_do_not_fit_are_ignored_and_malformed_ones_end_the_channel() {
    let srv = VideoServer::new();
    let (mut c, mut d) = hand(&srv);
    // Valid but unexpected (3.1.5.1): ignored.
    for raw in [
        "0C000000 02000000 03000000",          // a response with nothing started
        NETWORK_ERROR,                         // a notification for no presentation
        "10000000 63000000 03010000 00000000", // an unlisted packet type
    ] {
        assert!(c.message(1, &hex(raw)).is_empty());
    }
    srv.start_presentation_with_id(3, dump_params()).unwrap();
    let _ = c.outgoing(1);
    let _ = srv.take_events();
    for raw in [
        "0C000000 02000000 04000000",          // a response for another id
        "10000000 03000000 09010000 00000000", // a notification for another id
        START_DUMP,                            // a request: the client does not send those
        "10000000 03000000 03090000 00000000", // a notification type that is not listed
    ] {
        assert!(c.message(1, &hex(raw)).is_empty());
    }
    assert!(
        d.message(2, &hex("01")).is_empty(),
        "the client sends nothing on the data channel"
    );
    let events = srv.take_events();
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, Event::Ignored(_)))
            .count(),
        5,
        "{events:?}"
    );
    assert!(!srv.is_failed());
    assert!(!c.close_requested(1));
    // Malformed (3.1.5.1): the length does not match the type; the driver asks for the close and goes deaf.
    assert!(
        c.message(1, &hex("0D000000 02000000 03000000 00"))
            .is_empty()
    );
    assert!(srv.is_failed());
    assert!(c.close_requested(1));
    assert_eq!(srv.take_events(), vec![Event::Malformed]);
    assert!(c.message(1, &hex("0C000000 02000000 03000000")).is_empty());
    assert!(!srv.is_streaming(), "ignored after the failure");
    assert!(srv.start_presentation_with_id(9, dump_params()).is_err());
}

#[test]
fn a_malformed_message_has_the_manager_close_the_control_channel() {
    let mut r = Rig::new();
    r.started();
    let bad = r
        .client
        .send(
            r.cli.control_channel_id().unwrap(),
            &hex("0D000000 02000000 03000000 00"),
        )
        .unwrap();
    let mut out = Vec::new();
    for m in bad {
        out.extend(r.server.handle(&m).unwrap());
    }
    assert!(
        out.iter()
            .any(|m| matches!(DvcPdu::decode(m, Sender::Server), Ok(DvcPdu::Close { .. })))
    );
    assert!(!r.server.is_open(r.control));
    assert_eq!(
        r.srv.active_presentation(),
        None,
        "the presentation ended with the channel"
    );
    assert!(r.srv.take_events().contains(&Event::Malformed));
}

#[test]
fn closing_the_channels_ends_the_presentation_and_a_reopen_starts_clean() {
    let mut r = Rig::new();
    r.started();
    let _ = r.srv.take_events();
    // The data channel closing leaves the presentation but no video can go.
    let close = r.server.close(r.data).unwrap();
    r.pump(vec![close]);
    assert!(r.srv.send_sample(&[1], None, 0, false).is_err());
    assert!(r.srv.is_streaming());
    let (id, out) = r
        .server
        .create_channel(DATA_CHANNEL_NAME, 0, r.srv.data_handler().unwrap())
        .unwrap();
    r.data = id;
    r.pump(out);
    r.srv.send_sample(&[1], None, 0, false).unwrap();
    // The control channel closing stops the presentation (client and server).
    let close = r.server.close(r.control).unwrap();
    r.pump(vec![close]);
    assert_eq!(r.srv.active_presentation(), None);
    assert_eq!(r.cli.active_presentation(), None);
    assert_eq!(r.srv.take_events(), vec![Event::Stopped(0)]);
    assert!(
        r.srv.start_presentation(StartParams::h264(1, 1)).is_err(),
        "no control channel"
    );
    // One handler at a time per channel.
    assert!(r.srv.control_handler().is_ok());
    assert!(r.srv.control_handler().is_err());
    assert!(r.srv.data_handler().is_err());
}

#[test]
fn bounds_hold() {
    let srv = VideoServer::with_limits(VideoServerLimits {
        max_packet: 4,
        max_sample: 20,
        max_outgoing: 6,
        max_events: 2,
    });
    let (mut c, mut d) = hand(&srv);
    srv.start_presentation_with_id(1, StartParams::h264(2, 2))
        .unwrap();
    let _ = c.outgoing(1);
    c.message(1, &hex("0C000000 02000000 01000000"));
    // Over the sample bound; empty; the queue holds six packets (a sample of 20 octets is five).
    assert!(srv.send_sample(&[0; 21], None, 0, false).is_err());
    assert!(srv.send_sample(&[], None, 0, false).is_err());
    assert_eq!(
        srv.send_sample(&[0; 20], None, 0, false).unwrap(),
        Sent::Sent(1)
    );
    assert!(
        srv.send_sample(&[0; 8], None, 0, false).is_err(),
        "queue full"
    );
    assert_eq!(srv.last_sample_number(), 1, "a refusal takes no number");
    assert_eq!(d.outgoing(2).len(), 5);
    assert_eq!(
        srv.send_sample(&[0; 8], None, 0, false).unwrap(),
        Sent::Sent(2)
    );
    // The event queue keeps the newest two.
    assert!(srv.take_events().len() <= 2);
    // More than 65,535 packets in one sample is refused.
    let wide = VideoServer::with_limits(VideoServerLimits {
        max_packet: 1,
        max_sample: 1 << 20,
        max_outgoing: 1 << 20,
        max_events: 8,
    });
    let (mut wc, _wd) = hand(&wide);
    wide.start_presentation_with_id(1, StartParams::h264(2, 2))
        .unwrap();
    let _ = wc.outgoing(1);
    wc.message(1, &hex("0C000000 02000000 01000000"));
    assert!(wide.send_sample(&vec![0; 65_536], None, 0, false).is_err());
    assert_eq!(
        wide.send_sample(&vec![0; 65_535], None, 0, false).unwrap(),
        Sent::Sent(1)
    );
}

#[test]
fn random_input_never_panics() {
    let srv = VideoServer::new();
    let (mut c, mut d) = hand(&srv);
    let mut x = 0x2468_ace1_u32;
    for round in 0..5000u32 {
        let len = (round % 60) as usize;
        let mut m: Vec<u8> = (0..len)
            .map(|_| {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (x >> 24) as u8
            })
            .collect();
        if m.len() >= 8 {
            let total = u32::try_from(m.len()).unwrap();
            m[..4].copy_from_slice(&total.to_le_bytes());
            m[4..8].copy_from_slice(&(round % 6).to_le_bytes());
        }
        let _ = c.message(1, &m);
        let _ = d.message(2, &m);
        let _ = c.outgoing(1);
        let _ = d.outgoing(2);
        if round % 7 == 0 {
            let _ = srv.start_presentation(StartParams::h264(8, 8));
        }
        if round % 11 == 0 {
            let _ = c.message(1, &hex("0C000000 02000000 00000000"));
            let _ = srv.send_sample(&[1, 2, 3], Some(u64::from(round)), 0, round % 2 == 0);
        }
        if round % 13 == 0 {
            let _ = srv.stop_presentation();
        }
        let _ = srv.take_events();
    }
}

#[test]
#[ignore = "not implemented: needs a capture of a real Windows client taking this server's stream"]
fn live_client_exchange() {}
