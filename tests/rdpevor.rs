//! Rows `rdp.rdpevor.*`: MS-RDPEVOR. The PDU vectors are the dumps of MS-RDPEVOR 4.1 to 4.4 (each
//! ends in one octet beyond `cbSize`, kept here and ignored by the decoder, and the 4.3 sample is
//! shortened). The driver is exercised through a real `DvcManager` with the control and the data
//! channel; the behaviours the specification leaves open (what a refused start sends, what counts as
//! packet loss, bounds) are CHOSEN readings, marked in `docs/notes/rdpevor.md`.

#![allow(clippy::too_many_lines, clippy::assert_is_empty)] // one assertion per annotated PDU

use std::cell::RefCell;
use std::rc::Rc;

use rdpkit::Error;
use rdpkit::dvc::{CapsRequest, DvcPdu, Sender};
use rdpkit::dvc_manager::{DvcLimits, DvcManager};
use rdpkit::rdpevor::{
    COMMAND_START, COMMAND_STOP, CONTROL_CHANNEL_NAME, ClientNotification, DATA_CHANNEL_NAME,
    DATA_FLAG_HAS_TIMESTAMPS, DATA_FLAG_KEYFRAME, Event, FramerateOverride, MF_VIDEO_FORMAT_H264,
    Message, Notification, PresentationRequest, PresentationResponse, VideoClient, VideoData,
    VideoLimits, VideoSample, VideoSink,
};

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

const START_DUMP: &str = "69000000 01000000 0301011D C0120000 E0010000 F4000000 E0010000 F4000000 \
     A47A3B82 0F000000 22020400 BA7A0080 48323634 00001000 800000AA 00389B71 \
     25000000 00000001 6742C015 95A07821 F9E10000 03000100 0003003C 0DA08846 A0000000 \
     0168CE3C 80";

fn start_request() -> PresentationRequest {
    PresentationRequest {
        presentation_id: 3,
        version: 1,
        command: COMMAND_START,
        frame_rate: 29,
        average_bitrate_kbps: 4800,
        reserved: 0,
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
    }
}

#[test]
fn spec_dumps_decode_and_encode_to_the_same_octets() {
    // 4.1: the dump has one octet after cbSize (105); the decoder ignores it.
    let raw = hex(START_DUMP);
    assert_eq!(raw.len(), 105);
    let mut with_trailer = raw.clone();
    with_trailer.push(0);
    for bytes in [&raw, &with_trailer] {
        assert_eq!(
            Message::decode(bytes).unwrap(),
            Message::PresentationRequest(start_request())
        );
    }
    assert_eq!(
        Message::PresentationRequest(start_request())
            .encode()
            .unwrap(),
        raw
    );
    assert_eq!(
        MF_VIDEO_FORMAT_H264,
        hex("48323634 00001000 800000AA 00389B71")[..]
    );

    // 4.2.
    let raw = hex("0C000000 02000000 03000000");
    let m = Message::PresentationResponse(PresentationResponse {
        presentation_id: 3,
        response_flags: 0,
        result_flags: 0,
    });
    assert_eq!(Message::decode(&raw).unwrap(), m);
    assert_eq!(m.encode().unwrap(), raw);

    // 4.4: a stop is the whole 68-octet request with zeros.
    let raw = hex(&format!(
        "44000000 01000000 03010200 {}",
        "00000000 ".repeat(14)
    ));
    assert_eq!(raw.len(), 68);
    let m = Message::decode(&raw).unwrap();
    assert_eq!(
        m,
        Message::PresentationRequest(PresentationRequest {
            presentation_id: 3,
            version: 1,
            command: COMMAND_STOP,
            frame_rate: 0,
            average_bitrate_kbps: 0,
            reserved: 0,
            source_width: 0,
            source_height: 0,
            scaled_width: 0,
            scaled_height: 0,
            hns_timestamp_offset: 0,
            geometry_mapping_id: 0,
            video_subtype_id: [0; 16],
            extra_data: vec![],
        })
    );
    assert_eq!(m.encode().unwrap(), raw);

    // 4.3: the header, flags 0x03, timestamp 0x6C6C7, one packet of one, sample 1, 779 octets.
    let mut sample = hex("00000001 6742C015");
    sample.resize(779, 0xAB);
    let d = VideoData {
        presentation_id: 3,
        version: 1,
        flags: DATA_FLAG_HAS_TIMESTAMPS | DATA_FLAG_KEYFRAME,
        reserved: 0,
        hns_timestamp: 0x6_C6C7,
        hns_duration: 0,
        current_packet_index: 1,
        packets_in_sample: 1,
        sample_number: 1,
        sample,
    };
    let bytes = Message::VideoData(d.clone()).encode().unwrap();
    let head = hex(
        "33030000 04000000 03010300 C7C60600 00000000 00000000 00000000 01000100 \
         01000000 0B030000 00000001 6742C015",
    );
    assert_eq!(&bytes[..head.len()], &head[..]);
    assert_eq!(bytes.len(), 819);
    assert_eq!(Message::decode(&bytes).unwrap(), Message::VideoData(d));
}

#[test]
fn notifications_follow_the_field_tables() {
    // DERIVED from 2.2.1.4 and 2.2.1.5 (no dump).
    let net = Message::ClientNotification(ClientNotification {
        presentation_id: 3,
        notification: Notification::NetworkError,
        reserved: 0,
    });
    let raw = hex("10000000 03000000 03010000 00000000");
    assert_eq!(net.encode().unwrap(), raw);
    assert_eq!(Message::decode(&raw).unwrap(), net);

    let over = Message::ClientNotification(ClientNotification {
        presentation_id: 3,
        notification: Notification::FrameRateOverride(FramerateOverride::limit_to(15).unwrap()),
        reserved: 0,
    });
    let raw = hex("20000000 03000000 03020000 10000000 02000000 0f000000 00000000 00000000");
    assert_eq!(over.encode().unwrap(), raw);
    assert_eq!(Message::decode(&raw).unwrap(), over);
    let free = Message::ClientNotification(ClientNotification {
        presentation_id: 3,
        notification: Notification::FrameRateOverride(FramerateOverride::unrestricted()),
        reserved: 0,
    });
    let raw = hex("20000000 03000000 03020000 10000000 01000000 00000000 00000000 00000000");
    assert_eq!(free.encode().unwrap(), raw);
    // An unlisted type is carried with its data.
    let other = Message::ClientNotification(ClientNotification {
        presentation_id: 3,
        notification: Notification::Other {
            notification_type: 9,
            data: vec![1, 2],
        },
        reserved: 0,
    });
    assert_eq!(Message::decode(&other.encode().unwrap()).unwrap(), other);
    // The override is validated on encode: unknown flags, both flags, a rate outside 1 to 30.
    for (flags, rate) in [(0, 0), (3, 10), (2, 0), (2, 31)] {
        let bad = Message::ClientNotification(ClientNotification {
            presentation_id: 3,
            notification: Notification::FrameRateOverride(FramerateOverride {
                flags,
                desired_frame_rate: rate,
                reserved1: 0,
                reserved2: 0,
            }),
            reserved: 0,
        });
        assert_eq!(bad.encode(), Err(Error::Invalid("frame rate override")));
    }
    assert!(FramerateOverride::limit_to(0).is_err());
    assert!(FramerateOverride::limit_to(31).is_err());
}

#[test]
fn malformed_messages_are_errors_not_panics() {
    let good = hex(START_DUMP);
    for n in 0..good.len() {
        assert!(Message::decode(&good[..n]).is_err(), "cut at {n}");
    }
    // cbSize below the header; unknown packet type; cbExtra that disagrees; a response of the
    // wrong size; a network error with data; an override of the wrong size.
    assert_eq!(
        Message::decode(&hex("04000000 01000000")),
        Err(Error::Invalid("cbSize"))
    );
    assert_eq!(
        Message::decode(&hex("08000000 09000000")),
        Err(Error::Unsupported("packet type"))
    );
    let mut bad = good.clone();
    bad[64] = 0x24;
    assert_eq!(Message::decode(&bad), Err(Error::Invalid("cbExtra")));
    assert_eq!(
        Message::decode(&hex("0D000000 02000000 03000000 00")),
        Err(Error::Invalid("response length"))
    );
    assert!(Message::decode(&hex("11000000 03000000 03010000 01000000 00")).is_err());
    assert!(Message::decode(&hex("11000000 03000000 03020000 01000000 00")).is_err());
    // A video data packet whose cbSample disagrees with cbSize.
    let d = Message::VideoData(VideoData {
        presentation_id: 1,
        version: 1,
        flags: 0,
        reserved: 0,
        hns_timestamp: 0,
        hns_duration: 0,
        current_packet_index: 1,
        packets_in_sample: 1,
        sample_number: 1,
        sample: vec![1, 2, 3],
    })
    .encode()
    .unwrap();
    let mut bad = d.clone();
    bad[36] = 2;
    assert_eq!(Message::decode(&bad), Err(Error::Invalid("cbSample")));
    // No single-octet corruption or cut of any message type panics.
    for m in [good, d] {
        for i in 0..m.len() {
            for v in [0u8, 0xff, 0x80] {
                let mut c = m.clone();
                c[i] = v;
                let _ = Message::decode(&c);
            }
        }
    }
    // Encoding refuses oversize extra data.
    let mut big = start_request();
    big.extra_data = vec![0; 64 * 1024 + 1];
    assert_eq!(
        Message::PresentationRequest(big).encode(),
        Err(Error::TooLong("extra data"))
    );
}

// ----------------------------------------------------------------------------------------------
// The driver
// ----------------------------------------------------------------------------------------------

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

const CTRL: u32 = 1;
const DATA: u32 = 2;

struct Rig {
    manager: DvcManager,
    client: VideoClient,
    log: Rc<RefCell<Log>>,
}

fn data_of(pdu: &[u8]) -> Option<Vec<u8>> {
    match DvcPdu::decode(pdu, Sender::Client).unwrap() {
        DvcPdu::Data { data, .. } => Some(data),
        _ => None,
    }
}

impl Rig {
    fn with(accept: bool, limits: VideoLimits) -> Self {
        let log = Rc::new(RefCell::new(Log::default()));
        let client = VideoClient::with_limits(
            Box::new(Sink {
                log: Rc::clone(&log),
                accept,
            }),
            limits,
        );
        let mut manager = DvcManager::new(DvcLimits::default());
        manager
            .register(CONTROL_CHANNEL_NAME, client.control_handler())
            .unwrap();
        manager
            .register(DATA_CHANNEL_NAME, client.data_handler())
            .unwrap();
        manager
            .handle(&DvcPdu::CapsRequest(CapsRequest::V1).encode().unwrap())
            .unwrap();
        let mut r = Self {
            manager,
            client,
            log,
        };
        r.open(CTRL, CONTROL_CHANNEL_NAME);
        r.open(DATA, DATA_CHANNEL_NAME);
        r
    }

    fn new() -> Self {
        Self::with(true, VideoLimits::default())
    }

    fn open(&mut self, id: u32, name: &[u8]) {
        let rsp = self
            .manager
            .handle(
                &DvcPdu::CreateRequest {
                    channel_id: id,
                    priority: 0,
                    name: name.to_vec(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        assert!(matches!(
            DvcPdu::decode(&rsp[0], Sender::Client).unwrap(),
            DvcPdu::CreateResponse { status: 0, .. }
        ));
    }

    /// Send raw octets on a channel; returns the data replies and whether the manager closed it.
    fn raw(&mut self, channel_id: u32, data: Vec<u8>) -> (Vec<Vec<u8>>, bool) {
        let rsp = self
            .manager
            .handle(&DvcPdu::Data { channel_id, data }.encode().unwrap())
            .unwrap();
        let closed = rsp.iter().any(|p| {
            matches!(
                DvcPdu::decode(p, Sender::Client).unwrap(),
                DvcPdu::Close { .. }
            )
        });
        (rsp.iter().filter_map(|p| data_of(p)).collect(), closed)
    }

    fn control(&mut self, m: &Message) -> Vec<Vec<u8>> {
        self.raw(CTRL, m.encode().unwrap()).0
    }

    fn data(&mut self, m: &Message) {
        self.raw(DATA, m.encode().unwrap());
    }

    fn start(&mut self) {
        let rsp = self.control(&Message::PresentationRequest(start_request()));
        assert_eq!(rsp, vec![hex("0C000000 02000000 03000000")]);
    }

    fn calls(&self) -> Vec<String> {
        std::mem::take(&mut self.log.borrow_mut().calls)
    }

    fn samples(&self) -> Vec<VideoSample> {
        std::mem::take(&mut self.log.borrow_mut().samples)
    }
}

fn packet(sample_number: u32, index: u16, of: u16, flags: u8, payload: &[u8]) -> Message {
    Message::VideoData(VideoData {
        presentation_id: 3,
        version: 1,
        flags,
        reserved: 0,
        hns_timestamp: 1000 * u64::from(sample_number),
        hns_duration: 333,
        current_packet_index: index,
        packets_in_sample: of,
        sample_number,
        sample: payload.to_vec(),
    })
}

fn stop() -> Message {
    let mut r = start_request();
    r.command = COMMAND_STOP;
    Message::PresentationRequest(r)
}

#[test]
fn start_answers_when_the_sink_is_ready_and_stop_releases_it() {
    let mut r = Rig::new();
    assert_eq!(r.client.control_channel_id(), Some(CTRL));
    r.start();
    assert_eq!(r.client.active_presentation(), Some(3));
    assert_eq!(r.calls(), vec!["start 3 37"]);
    // A second start while streaming, and a stop for another presentation, are ignored (3.2.5.1).
    let _ = r.client.take_events();
    assert!(
        r.control(&Message::PresentationRequest(start_request()))
            .is_empty()
    );
    let mut other = stop();
    if let Message::PresentationRequest(p) = &mut other {
        p.presentation_id = 4;
    }
    assert!(r.control(&other).is_empty());
    assert_eq!(
        r.client.take_events(),
        vec![
            Event::Ignored("start while a presentation is active"),
            Event::Ignored("stop for no active presentation")
        ]
    );
    assert!(r.calls().is_empty());
    assert!(r.control(&stop()).is_empty());
    assert_eq!(r.calls(), vec!["stop 3"]);
    assert_eq!(r.client.active_presentation(), None);
    assert_eq!(r.client.take_events(), vec![Event::Stopped(3)]);
    // A stop with nothing streaming is ignored; a new start works again.
    assert!(r.control(&stop()).is_empty());
    r.start();
    assert_eq!(r.calls(), vec!["start 3 37"]);
}

#[test]
fn a_refused_start_sends_no_response_and_bad_sizes_are_ignored() {
    let mut r = Rig::with(false, VideoLimits::default());
    assert!(
        r.control(&Message::PresentationRequest(start_request()))
            .is_empty()
    );
    assert_eq!(r.client.take_events(), vec![Event::StartRefused(3)]);
    assert_eq!(r.client.active_presentation(), None);

    // Scaled sizes above 1920 by 1080 (2.2.1.2) or zero never reach the sink.
    let mut r = Rig::new();
    for (w, h) in [(1921, 1080), (1920, 1081), (0, 100), (100, 0)] {
        let mut q = start_request();
        q.scaled_width = w;
        q.scaled_height = h;
        assert!(r.control(&Message::PresentationRequest(q)).is_empty());
    }
    assert!(r.calls().is_empty());
    let mut q = start_request();
    q.scaled_width = 1920;
    q.scaled_height = 1080;
    assert_eq!(r.control(&Message::PresentationRequest(q)).len(), 1);
    // An unknown command is ignored.
    let mut r = Rig::new();
    let mut q = start_request();
    q.command = 7;
    assert!(r.control(&Message::PresentationRequest(q)).is_empty());
    assert_eq!(r.client.take_events(), vec![Event::Ignored("command")]);
}

#[test]
fn packets_are_reassembled_into_samples_in_order() {
    let mut r = Rig::new();
    r.start();
    // One packet, flags: timestamps and key frame.
    r.data(&packet(
        1,
        1,
        1,
        DATA_FLAG_HAS_TIMESTAMPS | DATA_FLAG_KEYFRAME,
        b"abc",
    ));
    // Three packets; the flags and timestamp are the first packet's.
    r.data(&packet(2, 1, 3, 0, b"AA"));
    r.data(&packet(2, 2, 3, 3, b"BB"));
    assert_eq!(r.samples().len(), 1);
    r.data(&packet(2, 3, 3, 3, b"C"));
    let s = r.samples();
    assert_eq!(
        s,
        vec![VideoSample {
            presentation_id: 3,
            sample_number: 2,
            hns_timestamp: None,
            hns_duration: 333,
            keyframe: false,
            new_frame_rate: false,
            data: b"AABBC".to_vec(),
        }]
    );
    r.data(&packet(3, 1, 1, 0x07, b"z"));
    let s = r.samples();
    assert!(s[0].keyframe && s[0].new_frame_rate && s[0].hns_timestamp == Some(3000));
    assert!(r.client.take_outgoing().is_empty());
    assert!(!r.client.is_failed());
}

#[test]
fn a_missing_or_out_of_order_packet_drops_the_sample_and_queues_a_network_error() {
    let net = hex("10000000 03000000 03010000 00000000");
    let mut r = Rig::new();
    r.start();
    r.data(&packet(1, 1, 1, 0, b"a"));
    r.samples();
    let _ = r.client.take_events();
    // Packet 2 of 3 never arrives: packet 3 is out of order.
    r.data(&packet(2, 1, 3, 0, b"A"));
    r.data(&packet(2, 3, 3, 0, b"C"));
    assert!(r.samples().is_empty());
    assert_eq!(r.client.take_outgoing(), vec![net.clone()]);
    assert_eq!(r.client.take_events(), vec![Event::PacketLoss(2)]);
    // The rest of the broken sample's packets are dropped, one notification each time? No: once the
    // partial sample is gone, a stray packet is a loss again; the next whole sample recovers.
    let _ = r.client.take_outgoing();
    r.data(&packet(3, 1, 1, 0, b"ok"));
    assert_eq!(r.samples().len(), 1);
    assert!(r.client.take_outgoing().is_empty());

    // A sample that never completed before the next one starts.
    r.data(&packet(4, 1, 2, 0, b"A"));
    r.data(&packet(5, 1, 1, 0, b"B"));
    assert_eq!(r.samples().len(), 1);
    assert_eq!(r.client.take_outgoing().len(), 1);

    // A skipped sample number is a lost sample; the new one is still delivered.
    r.data(&packet(7, 1, 1, 0, b"C"));
    assert_eq!(r.samples().len(), 1);
    assert_eq!(r.client.take_outgoing(), vec![net]);

    // A duplicate of a packet already taken is out of order.
    r.data(&packet(8, 1, 2, 0, b"A"));
    r.data(&packet(8, 1, 2, 0, b"A"));
    assert!(r.samples().is_empty());
    assert!(!r.client.take_outgoing().is_empty());
}

#[test]
fn data_outside_the_state_is_ignored_and_bounded() {
    let mut r = Rig::new();
    // No presentation yet.
    r.data(&packet(1, 1, 1, 0, b"a"));
    assert_eq!(
        r.client.take_events(),
        vec![Event::Ignored("video data with no active presentation")]
    );
    r.start();
    let _ = r.client.take_events();
    // Another presentation id; index zero, beyond the total, and zero packets.
    let mut p = packet(1, 1, 1, 0, b"a");
    if let Message::VideoData(d) = &mut p {
        d.presentation_id = 9;
    }
    r.data(&p);
    for (i, n) in [(0, 1), (2, 1), (1, 0)] {
        r.data(&packet(1, i, n, 0, b"a"));
    }
    assert!(r.samples().is_empty());
    assert_eq!(r.client.take_events().len(), 4);
    // After the stop, data is ignored again.
    r.control(&stop());
    r.data(&packet(1, 1, 1, 0, b"a"));
    assert!(r.samples().is_empty());

    // A sample beyond the limit is dropped, with no sample and no panic.
    let mut r = Rig::with(
        true,
        VideoLimits {
            max_sample: 4,
            ..VideoLimits::default()
        },
    );
    r.start();
    let _ = r.client.take_events();
    r.data(&packet(1, 1, 2, 0, b"abc"));
    r.data(&packet(1, 2, 2, 0, b"de"));
    assert!(r.samples().is_empty());
    assert!(
        r.client
            .take_events()
            .contains(&Event::Ignored("sample too large"))
    );
}

#[test]
fn the_control_channel_closing_stops_the_presentation() {
    let mut r = Rig::new();
    r.start();
    r.calls();
    r.manager
        .handle(&DvcPdu::Close { channel_id: CTRL }.encode().unwrap())
        .unwrap();
    assert_eq!(r.calls(), vec!["stop 3"]);
    assert_eq!(r.client.active_presentation(), None);
    assert_eq!(r.client.control_channel_id(), None);
}

#[test]
fn frame_rate_requests_are_notifications_on_the_control_channel() {
    let mut r = Rig::new();
    assert!(
        r.client.request_frame_rate(Some(15)).is_err(),
        "nothing streaming"
    );
    r.start();
    r.client.request_frame_rate(Some(15)).unwrap();
    r.client.request_frame_rate(None).unwrap();
    assert!(r.client.request_frame_rate(Some(0)).is_err());
    assert!(r.client.request_frame_rate(Some(31)).is_err());
    let out = r.client.take_outgoing();
    assert_eq!(
        out,
        vec![
            hex("20000000 03000000 03020000 10000000 02000000 0f000000 00000000 00000000"),
            hex("20000000 03000000 03020000 10000000 01000000 00000000 00000000 00000000"),
        ]
    );
}

#[test]
fn a_malformed_message_ends_the_channel_and_unlisted_ones_do_not() {
    let mut r = Rig::new();
    // cbExtra disagrees: malformed, the manager closes the channel (3.1.5.1).
    let mut bad = hex(START_DUMP);
    bad[64] = 0x30;
    let (rsp, closed) = r.raw(CTRL, bad);
    assert!(rsp.is_empty() && closed);
    assert!(r.client.is_failed());
    assert_eq!(r.client.take_events(), vec![Event::Malformed]);
    assert!(r.calls().is_empty());

    // An unknown packet type is valid but unexpected: ignored.
    let mut r = Rig::new();
    let (rsp, closed) = r.raw(CTRL, hex("08000000 09000000"));
    assert!(rsp.is_empty() && !closed);
    assert!(!r.client.is_failed());
    // A message of the other channel's kind, or one a server does not send, is ignored.
    let answer = Message::PresentationResponse(PresentationResponse {
        presentation_id: 3,
        response_flags: 0,
        result_flags: 0,
    });
    assert!(r.control(&answer).is_empty());
    r.start();
    r.raw(
        DATA,
        Message::PresentationRequest(start_request())
            .encode()
            .unwrap(),
    );
    assert!(!r.client.is_failed());
    let events = r.client.take_events();
    assert!(events.contains(&Event::Ignored("message not sent on the data channel")));
    assert!(events.contains(&Event::Ignored(
        "message not sent by a server on the control channel"
    )));
    // Truncated video data on the data channel ends it.
    let (_, closed) = r.raw(DATA, hex("33030000 04000000 03"));
    assert!(closed);
}

#[test]
#[ignore = "not implemented: no live-server capture of the video optimized remoting channels; every vector is a specification dump or derived"]
fn live_server_exchange() {}

#[test]
#[ignore = "not implemented: H.264 decoding of the samples is a separate project (its specification is not in the corpus); the crate carries opaque octets"]
fn media_decoding() {}
