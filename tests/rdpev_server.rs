//! Rows `rdp.rdpev.server.*`: the video redirection server (`src/rdpev_server.rs`, MS-RDPEV 3.2) against this
//! crate's own `VideoClient`, through the real `DvcServerManager` and `DvcManager` pair. The octets of single
//! messages are typed by hand from the annotated dumps of 4.1.1 (Set Channel Parameters, Exchange Capabilities),
//! 4.1.2 (New Presentation, Set Topology, Remove Stream, Shut Down) and the field tables; the rules the text
//! states as MUST are those of 3.2.5, the rest is a CHOSEN reading marked in `docs/notes/rdpev-server.md`.

#![allow(
    clippy::assert_is_empty,
    clippy::too_many_lines,
    clippy::type_complexity,
    clippy::float_cmp
)]

use std::cell::RefCell;
use std::rc::Rc;

use rdpkit::dvc_manager::{DvcLimits, DvcManager};
use rdpkit::dvc_server::{DvcServerHandler, DvcServerLimits, DvcServerManager};
use rdpkit::rdpev::{
    Allocator, CHANNEL_NAME, DataSample, FormatSupport, GeometryInfo, MediaType, Platform,
    PlaybackCommand, Rect, SampleOutcome, VideoBackend, VideoClient, VideoConfig, VideoLimits,
    capability, client_event, platform_cookie, window_flag,
};
use rdpkit::rdpev_server::{ChannelRef, Event, VideoServer, VideoServerConfig, VideoServerLimits};

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

fn guid(s: &str) -> [u8; 16] {
    hex(s).try_into().unwrap()
}

/// The presentation GUIDs of the dumps, in wire order.
const SCP_GUID: &str = "4a2afd28 c7efa044 bbcaf317 89969fd2";
const NEW_GUID: &str = "9f0486e0 26d9ae45 8c0f3e05 6af3f7d4";
const TOPO_GUID: &str = "fc7d2ed8 3463d649 90a7347d f08a5665";
const REMOVE_GUID: &str = "99acf131 0c839743 9228dcff 1a451dd1";
const SHUT_GUID: &str = "9ef9484e 467b8e4a b77ae40f b59ecc63";
const P1: [u8; 16] = [1; 16];

fn audio_mt() -> MediaType {
    MediaType {
        major_type: guid("61756473 00001000 800000aa 00389b71"),
        sub_type: guid("62010000 00001000 800000aa 00389b71"),
        fixed_size_samples: 0,
        temporal_compression: 1,
        sample_size: 0,
        format_type: guid("819f5805 56c3ce11 bf0100aa 0055595a"),
        format: hex(
            "62010200 00770100 c05d0000 00101800 12001800 03000000 00000000 00000000 e0000000",
        ),
    }
}

fn sample(len: usize) -> DataSample {
    DataSample {
        start_time: 0,
        end_time: 10,
        throttle_duration: 7,
        sample_flags: 0,
        sample_extensions: 0,
        data: vec![0xAA; len],
    }
}

#[derive(Default)]
struct Log {
    calls: Vec<String>,
    fail_stream: Option<u32>,
}

struct Mock(Rc<RefCell<Log>>);

impl Mock {
    fn note(&self, s: String) {
        self.0.borrow_mut().calls.push(s);
    }
}

impl VideoBackend for Mock {
    fn platforms(&self) -> u32 {
        capability::PLATFORM_MF | capability::PLATFORM_DSHOW
    }
    fn audio_supported(&self) -> bool {
        true
    }
    fn check_format(&mut self, mt: &MediaType, preferred: u32, no_rollover: bool) -> FormatSupport {
        self.note(format!(
            "check {preferred} {no_rollover} {}",
            mt.format.len()
        ));
        if mt.sub_type[0] == 0x62 {
            FormatSupport::Supported(Platform::MediaFoundation)
        } else {
            FormatSupport::Unsupported
        }
    }
    fn new_presentation(&mut self, _id: &[u8; 16], cookie: u32) -> Result<(), u32> {
        self.note(format!("new {cookie}"));
        Ok(())
    }
    fn add_stream(&mut self, _id: &[u8; 16], stream_id: u32, _mt: &MediaType) -> Result<(), u32> {
        self.note(format!("add {stream_id}"));
        if self.0.borrow().fail_stream == Some(stream_id) {
            Err(0x8007_000e)
        } else {
            Ok(())
        }
    }
    fn shutdown_presentation(&mut self, _id: &[u8; 16]) {
        self.note("shutdown".into());
    }
    fn playback(&mut self, _id: &[u8; 16], c: PlaybackCommand) {
        self.note(format!("playback {c:?}"));
    }
    fn set_allocator(&mut self, _id: &[u8; 16], s: u32, a: Allocator) {
        self.note(format!("allocator {s} {} {}", a.buffers, a.buffer_size));
    }
    fn notify_preroll(&mut self, _id: &[u8; 16], s: u32) {
        self.note(format!("preroll {s}"));
    }
    fn sample(&mut self, _id: &[u8; 16], s: u32, sample: &DataSample) -> SampleOutcome {
        self.note(format!("sample {s} {}", sample.data.len()));
        SampleOutcome::Queued
    }
    fn flush(&mut self, _id: &[u8; 16], s: u32) {
        self.note(format!("flush {s}"));
    }
    fn end_of_stream(&mut self, _id: &[u8; 16], s: u32) {
        self.note(format!("eos {s}"));
    }
    fn set_video_window(&mut self, _id: &[u8; 16], w: u64, p: u64) {
        self.note(format!("window {w} {p}"));
    }
    fn update_geometry(&mut self, _id: &[u8; 16], g: &GeometryInfo, v: &[Rect]) {
        self.note(format!(
            "geometry {} {}x{} {}",
            g.video_window_id,
            g.width,
            g.height,
            v.len()
        ));
    }
    fn set_source_rect(&mut self, _id: &[u8; 16], l: f32, _t: f32, r: f32, _b: f32) {
        self.note(format!("rect {l} {r}"));
    }
    fn stream_volume(&mut self, _id: &[u8; 16], v: u32, muted: bool) {
        self.note(format!("volume {v} {muted}"));
    }
    fn channel_volume(&mut self, _id: &[u8; 16], v: u32, ch: u32) {
        self.note(format!("channel volume {v} {ch}"));
    }
}

struct Rig {
    server: DvcServerManager,
    client: DvcManager,
    cli: VideoClient,
    srv: VideoServer,
    log: Rc<RefCell<Log>>,
}

impl Rig {
    fn new() -> Self {
        Self::build(
            VideoConfig::default(),
            VideoServerConfig::default(),
            VideoServerLimits::default(),
        )
    }

    fn build(cc: VideoConfig, sc: VideoServerConfig, limits: VideoServerLimits) -> Self {
        let log = Rc::new(RefCell::new(Log::default()));
        let cli = VideoClient::with_config(Box::new(Mock(log.clone())), cc, VideoLimits::default());
        let mut client = DvcManager::new(DvcLimits::default());
        client.register(CHANNEL_NAME, cli.handler()).unwrap();
        let srv = VideoServer::with_config(sc, limits);
        let mut server = DvcServerManager::new(DvcServerLimits::default());
        let caps = server.start().unwrap();
        let (_, out) = server
            .create_channel(
                CHANNEL_NAME,
                0,
                srv.control_handler(hex(SCP_GUID).try_into().unwrap())
                    .unwrap(),
            )
            .unwrap();
        assert!(out.is_empty());
        let mut r = Self {
            server,
            client,
            cli,
            srv,
            log,
        };
        r.settle(vec![caps]);
        r
    }

    /// Moves messages until both ends are quiet: stream channels are created as the driver asks, the client's
    /// unprompted messages (acknowledgments, events) are sent on their channels.
    fn settle(&mut self, mut to_client: Vec<Vec<u8>>) {
        for _ in 0..300 {
            for q in self.srv.take_channel_requests() {
                let (_, out) = self
                    .server
                    .create_channel(CHANNEL_NAME, 0, q.handler)
                    .unwrap();
                to_client.extend(out);
            }
            for o in self.server.poll().unwrap() {
                to_client.push(o.pdu);
            }
            let mut to_server = Vec::new();
            for m in to_client.drain(..) {
                to_server.extend(self.client.handle(&m).unwrap());
            }
            for (ch, bytes) in self.cli.take_outgoing() {
                to_server.extend(self.client.send(ch, &bytes).unwrap());
            }
            if to_server.is_empty() {
                let more = self.srv.take_channel_requests();
                let polled = self.server.poll().unwrap();
                if more.is_empty() && polled.is_empty() {
                    return;
                }
                for q in more {
                    let (_, out) = self
                        .server
                        .create_channel(CHANNEL_NAME, 0, q.handler)
                        .unwrap();
                    to_client.extend(out);
                }
                to_client.extend(polled.into_iter().map(|o| o.pdu));
                continue;
            }
            for m in to_server {
                to_client.extend(self.server.handle(&m).unwrap());
            }
        }
        panic!("the two ends never went quiet");
    }

    fn go(&mut self) {
        self.settle(Vec::new());
    }

    /// A presentation with one audio stream (id 2) up to a ready topology.
    fn ready(&mut self, presentation: [u8; 16], has_video: bool) {
        self.srv
            .new_presentation(presentation, platform_cookie::MF, has_video)
            .unwrap();
        self.srv.add_stream(presentation, 2, audio_mt()).unwrap();
        self.go();
        self.srv.set_topology(presentation).unwrap();
        self.go();
        assert!(self.srv.is_ready(&presentation));
    }

    fn calls(&self) -> Vec<String> {
        self.log.borrow().calls.clone()
    }
}

/// A control channel driven by hand: opened and past the Interface Manipulation exchange, so requests can be
/// queued and their octets read. Returns the handler.
fn hand_ready(srv: &VideoServer) -> Box<dyn DvcServerHandler> {
    let mut h = srv
        .control_handler(hex(SCP_GUID).try_into().unwrap())
        .unwrap();
    let first = h.open(1);
    assert_eq!(first, vec![hex("02000000 00000000 00010000 01000000")]);
    let setup = h.message(1, &hex("02000000 00000000 01000000 00000000"));
    assert_eq!(setup.len(), 2);
    // The Exchange Capabilities Response, as in 4.1.1: version 2, platform 3.
    assert!(
        h.message(
            1,
            &hex("00000080 00000000 02000000 01000000 04000000 02000000 02000000 04000000 03000000 00000000")
        )
        .is_empty()
    );
    h
}

// ---------------------------------------------------------------------------------------------
// Channel setup (3.2.5.3, 3.2.5.2.1)
// ---------------------------------------------------------------------------------------------

#[test]
fn channel_setup_has_the_octets_of_4_1_1() {
    let srv = VideoServer::new();
    let mut h = srv
        .control_handler(hex(SCP_GUID).try_into().unwrap())
        .unwrap();
    // 3.2.5.3.1: the Interface Manipulation Exchange Capabilities Request goes out when the channel is
    // connected: interface 2, mask none, message id 0, function 0x100, RIM_CAPABILITY_VERSION_01.
    assert_eq!(h.open(1), vec![hex("02000000 00000000 00010000 01000000")]);
    // Nothing else before the answer (3.2.5.2.1.1: Set Channel Parameters follows the RIM messages).
    assert!(h.outgoing(1).is_empty());
    // The answer: Set Channel Parameters (4.1.1) and the Exchange Capabilities Request (4.1.1).
    let setup = h.message(1, &hex("02000000 00000000 01000000 00000000"));
    assert_eq!(
        setup,
        vec![
            hex(&format!("00000040 00000000 01010000 {SCP_GUID} 00000000")),
            hex(
                "00000040 00000000 00010000 02000000 01000000 04000000 02000000 02000000 04000000 01000000"
            ),
        ]
    );
    // One control channel only.
    assert!(srv.control_handler([0; 16]).is_err());
    // A client without the capability ends the channel: the handler asks for a close.
    let bad = VideoServer::new();
    let mut hb = bad.control_handler([0; 16]).unwrap();
    hb.open(1);
    assert!(
        hb.message(1, &hex("02000000 00000000 00000000 00000000"))
            .is_empty()
    );
    assert!(hb.close_requested(1));
    let failed = VideoServer::new();
    let mut hf = failed.control_handler([0; 16]).unwrap();
    hf.open(1);
    assert!(
        hf.message(1, &hex("02000000 00000000 01000000 05000080"))
            .is_empty()
    );
    assert!(hf.close_requested(1));
}

#[test]
fn channel_setup_runs_end_to_end_and_stream_channels_follow_the_control_channel() {
    let mut r = Rig::new();
    let events = r.srv.take_events();
    let ctl = ChannelRef {
        presentation_id: hex(SCP_GUID).try_into().unwrap(),
        stream_id: 0,
    };
    assert_eq!(events[0], Event::ChannelReady(ctl));
    match &events[1] {
        Event::ClientCapabilities(c, caps) => {
            assert_eq!(*c, ctl);
            assert!(
                caps.iter()
                    .any(|k| k.capability_type == capability::VERSION && k.value() == Some(2))
            );
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(r.srv.client_version(), Some(2));
    assert_eq!(r.srv.client_platforms(), Some(3));
    // A stream channel gets the same exchange, with its own Set Channel Parameters.
    r.srv
        .new_presentation(P1, platform_cookie::MF, false)
        .unwrap();
    r.srv.add_stream(P1, 2, audio_mt()).unwrap();
    r.go();
    let events = r.srv.take_events();
    assert!(events.contains(&Event::ChannelReady(ChannelRef {
        presentation_id: P1,
        stream_id: 2
    })));
    let cli_events = r.cli.take_events();
    assert!(cli_events.iter().any(|e| matches!(
        e,
        rdpkit::rdpev::Event::ChannelParams { presentation_id, stream_id: 2, .. } if *presentation_id == P1
    )));
    // With the capabilities only on the control channel, the stream channel has no Exchange Capabilities.
    let mut only = Rig::build(
        VideoConfig::default(),
        VideoServerConfig {
            capabilities_on_stream_channels: false,
            ..VideoServerConfig::default()
        },
        VideoServerLimits::default(),
    );
    let _ = only.srv.take_events();
    only.srv.new_presentation(P1, 1, false).unwrap();
    only.srv.add_stream(P1, 2, audio_mt()).unwrap();
    only.go();
    let caps_events = only
        .srv
        .take_events()
        .into_iter()
        .filter(|e| matches!(e, Event::ClientCapabilities(..)))
        .count();
    assert_eq!(caps_events, 0);
}

// ---------------------------------------------------------------------------------------------
// Presentations (3.2.5.2.2)
// ---------------------------------------------------------------------------------------------

#[test]
fn presentation_messages_have_the_octets_of_4_1_2() {
    let srv = VideoServer::new();
    let mut h = hand_ready(&srv);
    // New Presentation, DShow preferred (4.1.2).
    srv.new_presentation(
        hex(NEW_GUID).try_into().unwrap(),
        platform_cookie::DSHOW,
        false,
    )
    .unwrap();
    assert_eq!(
        h.outgoing(1),
        vec![hex(&format!(
            "00000040 00000000 05010000 {NEW_GUID} 02000000"
        ))]
    );
    // The stream channel for Add Stream: the driver wants it. Open it by hand.
    srv.add_stream(hex(NEW_GUID).try_into().unwrap(), 1, audio_mt())
        .unwrap();
    let add = h.outgoing(1);
    assert_eq!(add.len(), 1);
    assert_eq!(&add[0][..12], &hex("00000040 00000000 02010000")[..]);
    assert_eq!(&add[0][12..28], &hex(NEW_GUID)[..]);
    assert_eq!(&add[0][28..32], &hex("01000000")[..]);
    let mut reqs = srv.take_channel_requests();
    assert_eq!(reqs.len(), 1);
    assert!(srv.take_channel_requests().is_empty());
    let mut sh = reqs.remove(0).handler;
    assert_eq!(sh.open(2), vec![hex("02000000 00000000 00010000 01000000")]);
    let setup = sh.message(2, &hex("02000000 00000000 01000000 00000000"));
    assert_eq!(setup.len(), 2);
    // Not ready: the stream channel did not answer yet... it did; Set Topology (4.1.2).
    srv.set_topology(hex(NEW_GUID).try_into().unwrap()).unwrap();
    assert_eq!(
        h.outgoing(1),
        vec![hex(&format!("00000040 00000000 07010000 {NEW_GUID}"))]
    );
    let _ = (TOPO_GUID, REMOVE_GUID);
    // The topology answer of 4.1.2 (ready, S_OK) makes it ready.
    assert!(
        h.message(1, &hex("00000080 00000000 01000000 00000000"))
            .is_empty()
    );
    assert!(srv.is_ready(&hex(NEW_GUID).try_into().unwrap()));
    // Remove Stream (4.1.2) for a stream of this presentation: the octets for stream 1.
    srv.remove_stream(hex(NEW_GUID).try_into().unwrap(), 1)
        .unwrap();
    assert_eq!(
        h.outgoing(1),
        vec![hex(&format!(
            "00000040 00000000 15010000 {NEW_GUID} 01000000"
        ))]
    );
    // Shut Down Presentation Request (4.1.2) and its response (4.1.2: S_OK).
    srv.shutdown_presentation(hex(NEW_GUID).try_into().unwrap())
        .unwrap();
    assert_eq!(
        h.outgoing(1),
        vec![hex(&format!("00000040 00000000 06010000 {NEW_GUID}"))]
    );
    assert!(h.message(1, &hex("00000080 00000000 00000000")).is_empty());
    assert!(srv.presentations().is_empty());
    let _ = SHUT_GUID;
}

#[test]
fn a_full_presentation_runs_end_to_end() {
    let mut r = Rig::new();
    let _ = r.srv.take_events();
    r.srv
        .new_presentation(P1, platform_cookie::MF, false)
        .unwrap();
    r.srv
        .check_format(platform_cookie::MF, 1, audio_mt())
        .unwrap();
    // A format the client does not support.
    let mut other = audio_mt();
    other.sub_type[0] = 0x01;
    r.srv.check_format(platform_cookie::MF, 0, other).unwrap();
    r.srv.add_stream(P1, 2, audio_mt()).unwrap();
    r.srv.add_stream(P1, 3, audio_mt()).unwrap();
    r.go();
    let events = r.srv.take_events();
    assert!(events.contains(&Event::FormatSupport {
        supported: true,
        platform_cookie: platform_cookie::MF,
        result: 0
    }));
    assert!(events.contains(&Event::FormatSupport {
        supported: false,
        platform_cookie: 0,
        result: 0
    }));
    // Streams are added before the topology: no more once it was requested.
    r.srv.set_topology(P1).unwrap();
    assert!(r.srv.add_stream(P1, 4, audio_mt()).is_err());
    assert!(r.srv.set_topology(P1).is_err(), "once");
    r.go();
    assert!(r.srv.take_events().contains(&Event::TopologyReady(P1)));
    assert_eq!(
        r.calls(),
        vec![
            "new 1",
            "check 1 true 36",
            "check 1 false 36",
            "add 2",
            "add 3"
        ]
    );
    // Playback state (3.2.5.2.3): started, paused, restarted, a rate change, stopped.
    r.srv.playback_started(P1, 0, false).unwrap();
    r.srv.playback_paused(P1).unwrap();
    r.srv.playback_restarted(P1).unwrap();
    r.srv.playback_rate_changed(P1, 2.0).unwrap();
    r.srv.playback_stopped(P1).unwrap();
    r.go();
    let calls = r.calls();
    assert_eq!(
        calls[5..],
        [
            "playback Start { offset: 0, seek: false }",
            "playback Pause",
            "playback Restart",
            "playback Rate(2.0)",
            "playback Stop"
        ]
    );
    // The client announced start and stop completed on stream 0 (3.2.5.1.2).
    let events = r.srv.take_events();
    let done: Vec<u32> = events
        .iter()
        .filter_map(|e| match e {
            Event::ClientEvent {
                event_id,
                stream_id: 0,
                ..
            } => Some(*event_id),
            _ => None,
        })
        .collect();
    assert_eq!(
        done,
        vec![client_event::START_COMPLETED, client_event::STOP_COMPLETED]
    );
    // Volume (3.2.5.2.6).
    r.srv.stream_volume(P1, 500, true).unwrap();
    r.srv.channel_volume(P1, 300, 1).unwrap();
    r.go();
    let calls = r.calls();
    assert_eq!(
        calls[calls.len() - 2..],
        ["volume 500 true", "channel volume 300 1"]
    );
    // Remove a stream and shut down: the client's player stops, the stream channels close.
    let stream_channels = r.server.channel_ids();
    assert_eq!(stream_channels.len(), 3);
    r.srv.remove_stream(P1, 3).unwrap();
    r.srv.shutdown_presentation(P1).unwrap();
    assert!(
        r.srv.playback_started(P1, 0, false).is_err(),
        "nothing after the shutdown request"
    );
    r.go();
    assert!(r.srv.presentations().is_empty());
    assert!(r.cli.presentations().is_empty());
    assert!(
        r.srv
            .take_events()
            .contains(&Event::PresentationShutDown(P1, 0))
    );
    assert_eq!(
        r.server.channel_ids().len(),
        1,
        "only the control channel remains"
    );
}

#[test]
fn data_streaming_follows_the_acknowledgments() {
    let mut r = Rig::new();
    r.ready(P1, false);
    let _ = r.srv.take_events();
    // Preroll and allocator before playback (3.2.5.2.4.1, 3.2.5.2.4.2), then samples.
    r.srv.set_allocator(P1, 2, 4, 1024, 8, 0).unwrap();
    r.srv.notify_preroll(P1, 2).unwrap();
    r.srv.on_sample(P1, 2, sample(100)).unwrap();
    r.srv.on_sample(P1, 2, sample(50)).unwrap();
    assert_eq!(r.srv.unacknowledged(&P1, 2), Some(2));
    r.go();
    assert_eq!(
        r.calls()[2..],
        [
            "allocator 2 4 1024",
            "preroll 2",
            "sample 2 100",
            "sample 2 50"
        ]
    );
    // The client plays the first sample: the acknowledgment arrives on the stream's channel with the sample's
    // ThrottleDuration and size (2.2.4.1).
    r.cli.sample_played(&P1, 2).unwrap();
    r.go();
    assert_eq!(r.srv.unacknowledged(&P1, 2), Some(1));
    assert_eq!(
        r.srv.take_events(),
        vec![Event::PlaybackAck {
            channel: ChannelRef {
                presentation_id: P1,
                stream_id: 2
            },
            stream_id: 2,
            data_duration: 7,
            cb_data: 100
        }]
    );
    // A flush discards the queue: the count is reset.
    r.srv.flush(P1, 2).unwrap();
    assert_eq!(r.srv.unacknowledged(&P1, 2), Some(0));
    // End of stream: no more samples until playback starts again (3.2.5.2.4.5).
    r.srv.end_of_stream(P1, 2).unwrap();
    assert!(r.srv.on_sample(P1, 2, sample(1)).is_err());
    r.srv.playback_started(P1, 0, false).unwrap();
    r.srv.on_sample(P1, 2, sample(1)).unwrap();
    r.go();
    let calls = r.calls();
    assert!(calls.contains(&"flush 2".to_string()) && calls.contains(&"eos 2".to_string()));
    // A client event notification on the control channel (3.2.5.1.2).
    r.cli
        .notify_event(&P1, 2, client_event::END_OF_STREAM, &[1, 2])
        .unwrap();
    r.go();
    assert!(r.srv.take_events().contains(&Event::ClientEvent {
        channel: ChannelRef {
            presentation_id: hex(SCP_GUID).try_into().unwrap(),
            stream_id: 0
        },
        stream_id: 2,
        event_id: client_event::END_OF_STREAM,
        data: vec![1, 2]
    }));
}

#[test]
fn video_needs_its_window_before_playback_and_geometry_after_it() {
    let mut r = Rig::build(
        VideoConfig {
            version: 3,
            latency_ms: None,
        },
        VideoServerConfig::default(),
        VideoServerLimits::default(),
    );
    r.ready(P1, true);
    assert_eq!(r.srv.client_version(), Some(3));
    // 3.2.5.2.5.1, 3.2.5.2.5.2: Set Video Window before On Playback Started; geometry only after the window.
    assert!(r.srv.playback_started(P1, 0, false).is_err());
    let g = GeometryInfo {
        video_window_id: 5,
        video_window_state: window_flag::NEW | window_flag::VISRGN,
        width: 640,
        height: 480,
        left: 10,
        top: 20,
        reserved: 0,
        client_left: 0,
        client_top: 0,
        padding: None,
    };
    let vis = vec![Rect {
        top: 0,
        left: 0,
        bottom: 480,
        right: 640,
    }];
    assert!(r.srv.update_geometry(P1, g.clone(), vis.clone()).is_err());
    r.srv.set_video_window(P1, 5, 9).unwrap();
    r.srv.update_geometry(P1, g, vis).unwrap();
    r.srv.playback_started(P1, 0, false).unwrap();
    // A source rectangle, to a client that advertised version 3.
    r.srv
        .set_source_video_rect(P1, 0.0, 0.25, 0.5, 1.0)
        .unwrap();
    r.go();
    let calls = r.calls();
    assert!(calls.contains(&"window 5 9".to_string()));
    assert!(calls.contains(&"geometry 5 640x480 1".to_string()));
    assert!(calls.contains(&"rect 0 0.5".to_string()));
    // The rectangle must be a sub-rectangle of the unit square.
    for (l, t, rr, b) in [
        (0.5, 0.0, 0.5, 1.0),
        (0.0, 0.5, 1.0, 0.5),
        (-0.1, 0.0, 1.0, 1.0),
        (0.0, 0.0, 1.5, 1.0),
        (f32::NAN, 0.0, 1.0, 1.0),
    ] {
        assert!(r.srv.set_source_video_rect(P1, l, t, rr, b).is_err());
    }
    // At version 2 the message is not sent (the client ignores it at "2 or lower", 3.3.5.3.2.10).
    let mut low = Rig::new();
    low.ready(P1, false);
    assert!(
        low.srv
            .set_source_video_rect(P1, 0.0, 0.0, 1.0, 1.0)
            .is_err()
    );
}

#[test]
fn messages_outside_their_sequence_are_refused_and_send_nothing() {
    let srv = VideoServer::new();
    // No control channel, then one that is not ready.
    assert!(srv.new_presentation(P1, 1, false).is_err());
    let mut h = srv.control_handler([0; 16]).unwrap();
    assert!(srv.new_presentation(P1, 1, false).is_err());
    h.open(1);
    assert!(
        srv.new_presentation(P1, 1, false).is_err(),
        "before the RIM answer"
    );
    h.message(1, &hex("02000000 00000000 01000000 00000000"));
    srv.new_presentation(P1, 1, true).unwrap();
    assert!(srv.new_presentation(P1, 1, true).is_err(), "unique ids");
    assert!(
        srv.add_stream(P1, 0, audio_mt()).is_err(),
        "stream 0 is the control channel"
    );
    assert!(srv.add_stream([9; 16], 1, audio_mt()).is_err());
    srv.add_stream(P1, 1, audio_mt()).unwrap();
    assert!(
        srv.add_stream(P1, 1, audio_mt()).is_err(),
        "stream ids are unique"
    );
    assert!(srv.set_topology([9; 16]).is_err());
    assert!(
        srv.set_topology(P1).is_err(),
        "the stream channel is not ready"
    );
    let _ = h.outgoing(1);
    // Everything that needs a ready topology is refused until the client says so.
    assert!(srv.playback_started(P1, 0, false).is_err());
    assert!(srv.playback_paused(P1).is_err());
    assert!(srv.playback_restarted(P1).is_err());
    assert!(srv.playback_stopped(P1).is_err());
    assert!(srv.playback_rate_changed(P1, 1.0).is_err());
    assert!(srv.set_allocator(P1, 1, 1, 1, 1, 1).is_err());
    assert!(srv.notify_preroll(P1, 1).is_err());
    assert!(srv.on_sample(P1, 1, sample(1)).is_err());
    assert!(srv.flush(P1, 1).is_err());
    assert!(srv.end_of_stream(P1, 1).is_err());
    // Messages that do not need it: window, volume.
    srv.set_video_window(P1, 1, 1).unwrap();
    srv.stream_volume(P1, 1, false).unwrap();
    assert!(
        srv.update_geometry([9; 16], dummy_geometry(), vec![])
            .is_err()
    );
    assert_eq!(
        h.outgoing(1).len(),
        2,
        "only the two accepted messages went out"
    );
    // A rate that is not finite.
    assert!(srv.playback_rate_changed(P1, f32::INFINITY).is_err());
}

fn dummy_geometry() -> GeometryInfo {
    GeometryInfo {
        video_window_id: 1,
        video_window_state: 0,
        width: 1,
        height: 1,
        left: 0,
        top: 0,
        reserved: 0,
        client_left: 0,
        client_top: 0,
        padding: None,
    }
}

#[test]
fn the_playback_state_machine_is_enforced() {
    let mut r = Rig::new();
    r.ready(P1, false);
    assert!(r.srv.playback_paused(P1).is_err(), "not playing");
    assert!(r.srv.playback_restarted(P1).is_err(), "not paused");
    assert!(r.srv.playback_stopped(P1).is_err(), "not playing");
    r.srv.playback_started(P1, 0, false).unwrap();
    assert!(
        r.srv.playback_started(P1, 0, false).is_err(),
        "already playing"
    );
    r.srv.playback_started(P1, 500, true).unwrap();
    assert!(r.srv.playback_restarted(P1).is_err(), "not paused");
    r.srv.playback_paused(P1).unwrap();
    assert!(r.srv.playback_paused(P1).is_err());
    r.srv.playback_restarted(P1).unwrap();
    r.srv.playback_paused(P1).unwrap();
    r.srv.playback_stopped(P1).unwrap();
    assert!(r.srv.playback_stopped(P1).is_err());
    r.srv.playback_started(P1, 0, false).unwrap();
    r.go();
    assert_eq!(
        r.calls()[2..4],
        [
            "playback Start { offset: 0, seek: false }",
            "playback Start { offset: 500, seek: true }"
        ]
    );
}

#[test]
fn a_topology_the_client_cannot_set_up_is_reported_and_blocks_playback() {
    let mut r = Rig::new();
    r.log.borrow_mut().fail_stream = Some(3);
    r.srv.new_presentation(P1, 1, false).unwrap();
    r.srv.add_stream(P1, 2, audio_mt()).unwrap();
    r.srv.add_stream(P1, 3, audio_mt()).unwrap();
    r.go();
    let _ = r.srv.take_events();
    r.srv.set_topology(P1).unwrap();
    r.go();
    assert_eq!(
        r.srv.take_events(),
        vec![Event::TopologyFailed(P1, 0x8007_000e)]
    );
    assert!(!r.srv.is_ready(&P1));
    assert!(r.srv.playback_started(P1, 0, false).is_err());
    // 3.2.5.2.2.6: the server MAY shut the presentation down.
    r.srv.remove_stream(P1, 2).unwrap();
    r.srv.remove_stream(P1, 3).unwrap();
    r.srv.shutdown_presentation(P1).unwrap();
    r.go();
    assert!(r.srv.presentations().is_empty());
}

// ---------------------------------------------------------------------------------------------
// Closing, malformed input, bounds
// ---------------------------------------------------------------------------------------------

#[test]
fn closing_the_control_channel_drops_the_presentations_and_closes_their_streams() {
    let mut r = Rig::new();
    r.ready(P1, false);
    let ids = r.server.channel_ids();
    assert_eq!(ids.len(), 2);
    let _ = r.srv.take_events();
    let close = r.server.close(ids[0]).unwrap();
    r.settle(vec![close]);
    assert!(r.srv.presentations().is_empty());
    assert_eq!(
        r.server.channel_ids().len(),
        0,
        "the stream channel followed"
    );
    let events = r.srv.take_events();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::ChannelClosed(c) if c.stream_id == 0))
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::ChannelClosed(c) if c.stream_id == 2))
    );
    assert!(r.srv.new_presentation(P1, 1, false).is_err());
}

#[test]
fn a_closed_stream_channel_refuses_its_data_and_the_rest_continues() {
    let mut r = Rig::new();
    r.ready(P1, false);
    let ids = r.server.channel_ids();
    let close = r.server.close(ids[1]).unwrap();
    r.settle(vec![close]);
    assert!(r.srv.on_sample(P1, 2, sample(1)).is_err());
    assert!(r.srv.stream_volume(P1, 1, false).is_ok());
    r.go();
}

#[test]
fn unexpected_and_malformed_client_messages_are_discarded() {
    let srv = VideoServer::new();
    let mut h = hand_ready(&srv);
    let _ = srv.take_events();
    for raw in [
        "",                                         // empty
        "000000",                                   // truncated header
        "000000c0 00000000",                        // mask 3
        "00000080 00000007 01000000 00000000",      // an answer to nothing
        "02000000 00000009 01000000 00000000",      // a RIM answer to nothing
        "00000040 00000000 ff010000",               // a request that is not a notification
        "00000040 00000000 00010000 01000000 0000", // a playback ack, truncated
    ] {
        assert!(h.message(1, &hex(raw)).is_empty(), "{raw}");
    }
    let events = srv.take_events();
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, Event::Discarded(_)))
            .count(),
        7,
        "{events:?}"
    );
    // An answer with the wrong layout for its request is discarded and the request stays pending.
    srv.new_presentation(P1, 1, false).unwrap();
    srv.add_stream(P1, 1, audio_mt()).unwrap();
    let mut sh = srv.take_channel_requests().remove(0).handler;
    sh.open(2);
    let _ = sh.message(2, &hex("02000000 00000000 01000000 00000000"));
    srv.set_topology(P1).unwrap();
    let _ = h.outgoing(1);
    let _ = srv.take_events();
    assert!(h.message(1, &hex("00000080 00000000 01000000")).is_empty());
    assert!(!srv.is_ready(&P1));
    assert!(
        h.message(1, &hex("00000080 00000000 01000000 00000000"))
            .is_empty()
    );
    assert!(srv.is_ready(&P1));
    // Not the same answer twice.
    assert!(
        h.message(1, &hex("00000080 00000000 01000000 00000000"))
            .is_empty()
    );
    assert!(
        srv.take_events()
            .iter()
            .any(|e| matches!(e, Event::Discarded(_)))
    );
}

#[test]
fn bounds_hold() {
    let limits = VideoServerLimits {
        max_presentations: 1,
        max_streams: 1,
        max_sample: 10,
        max_unacked_samples: 2,
        max_outgoing: 4,
        max_events: 2,
    };
    let mut r = Rig::build(VideoConfig::default(), VideoServerConfig::default(), limits);
    r.srv.new_presentation(P1, 1, false).unwrap();
    assert!(
        r.srv.new_presentation([2; 16], 1, false).is_err(),
        "presentation cap"
    );
    r.srv.add_stream(P1, 2, audio_mt()).unwrap();
    assert!(r.srv.add_stream(P1, 3, audio_mt()).is_err(), "stream cap");
    r.go();
    r.srv.set_topology(P1).unwrap();
    r.go();
    assert!(r.srv.is_ready(&P1));
    // A sample over the size bound, and over the unacknowledged bound.
    assert!(r.srv.on_sample(P1, 2, sample(11)).is_err());
    r.srv.on_sample(P1, 2, sample(10)).unwrap();
    r.srv.on_sample(P1, 2, sample(1)).unwrap();
    assert!(
        r.srv.on_sample(P1, 2, sample(1)).is_err(),
        "unacknowledged cap"
    );
    r.go();
    r.cli.sample_played(&P1, 2).unwrap();
    r.go();
    r.srv.on_sample(P1, 2, sample(1)).unwrap();
    // The channel queue holds four messages.
    for _ in 0..4 {
        r.srv.stream_volume(P1, 1, false).unwrap();
    }
    assert!(r.srv.stream_volume(P1, 1, false).is_err());
    r.go();
    // The event queue keeps the newest two.
    assert!(r.srv.take_events().len() <= 2);
    // Unknown stream and presentation.
    assert!(r.srv.flush(P1, 9).is_err());
    assert!(r.srv.on_sample([7; 16], 2, sample(1)).is_err());
    assert!(r.srv.remove_stream(P1, 9).is_err());
    assert!(r.srv.shutdown_presentation([7; 16]).is_err());
    assert!(r.srv.unacknowledged(&[7; 16], 2).is_none());
}

#[test]
fn random_input_never_panics() {
    let srv = VideoServer::new();
    let mut h = hand_ready(&srv);
    srv.new_presentation(P1, 1, false).unwrap();
    srv.add_stream(P1, 1, audio_mt()).unwrap();
    let mut sh = srv.take_channel_requests().remove(0).handler;
    sh.open(2);
    let _ = sh.message(2, &hex("02000000 00000000 01000000 00000000"));
    let mut x = 0xdead_beef_u32;
    for round in 0..5000u32 {
        let len = (round % 50) as usize;
        let mut m: Vec<u8> = (0..len)
            .map(|_| {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (x >> 24) as u8
            })
            .collect();
        if m.len() >= 8 {
            m[3] = [0x00, 0x40, 0x80, 0xc0][(round % 4) as usize];
            m[4..8].copy_from_slice(&(round % 3).to_le_bytes());
        }
        let _ = h.message(1, &m);
        let _ = sh.message(2, &m);
        let _ = h.outgoing(1);
        let _ = sh.outgoing(2);
        let _ = srv.set_topology(P1);
        let _ = srv.take_events();
    }
}

#[test]
fn samples_are_never_in_debug_or_events() {
    let mut r = Rig::new();
    r.ready(P1, false);
    let mut s = sample(4);
    s.data = vec![0x51, 0x52, 0x53, 0x54];
    r.srv.on_sample(P1, 2, s).unwrap();
    r.go();
    let shown = format!("{:?}{:?}", r.srv.take_events(), r.srv);
    assert!(!shown.contains("81, 82") && !shown.contains("0x51"));
}

#[test]
#[ignore = "not implemented: needs a capture of a real Windows client answering this server's messages"]
fn live_client_exchange() {}
