//! Rows `rdp.camera.server.*`: the video capture server (`src/camera_server.rs`, MS-RDPECAM 3.3) against this
//! crate's own client driver, through the real `DvcServerManager` and `DvcManager` pair. The octets of single
//! requests are typed by hand from the field tables of MS-RDPECAM 2.2 and the dumps of section 4 (the header-only
//! and one-octet requests have no dump read: they are DERIVED); the rules the text states as MUST are 3.3.5.5 to
//! 3.3.5.21, the rest is a CHOSEN reading marked in `docs/notes/camera-server.md`.

#![allow(
    clippy::assert_is_empty,
    clippy::too_many_lines,
    clippy::type_complexity
)]

use std::cell::RefCell;
use std::rc::Rc;

use rdpkit::camera::{
    CameraBackend, CameraClient, CameraDevice, DeviceState, ENUMERATOR_CHANNEL_NAME, ErrorCode,
    Format, MEDIA_FLAG_DECODING_REQUIRED, MediaType, PROPERTY_CAP_AUTO, PROPERTY_CAP_MANUAL,
    PROPERTY_MODE_MANUAL, PropertyDescription, PropertyValue, SampleOutcome, StartStreamInfo,
    StreamDescription, StreamInfo,
};
use rdpkit::camera_server::{
    CameraConsumer, CameraServer, CameraServerLimits, Event, Request as Req,
};
use rdpkit::dvc::{DvcPdu, Sender};
use rdpkit::dvc_manager::{DvcLimits, DvcManager};
use rdpkit::dvc_server::{DvcServerLimits, DvcServerManager};

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

fn mt(w: u32, h: u32) -> MediaType {
    MediaType {
        format: Format::H264,
        width: w,
        height: h,
        frame_rate_numerator: 30,
        frame_rate_denominator: 1,
        pixel_aspect_ratio_numerator: 1,
        pixel_aspect_ratio_denominator: 1,
        flags: MEDIA_FLAG_DECODING_REQUIRED,
    }
}

/// `MEDIA_TYPE_DESCRIPTION` of 1920x1080 H.264 at 30 frames, as in the 4.5.1 dump.
const MT_1080: &str = "01 80070000 38040000 1e000000 01000000 01000000 01000000 01";
const CH: &str = "RDCamera_Device_0";

#[derive(Default)]
struct Log {
    calls: Vec<String>,
    samples: Vec<SampleOutcome>,
    fail_activate: Option<ErrorCode>,
    fail_start: Option<ErrorCode>,
    prop: i32,
}

struct Mock(Rc<RefCell<Log>>);

impl CameraBackend for Mock {
    fn activate(&mut self) -> Result<(), ErrorCode> {
        let mut l = self.0.borrow_mut();
        l.calls.push("activate".into());
        l.fail_activate.map_or(Ok(()), Err)
    }
    fn deactivate(&mut self) {
        self.0.borrow_mut().calls.push("deactivate".into());
    }
    fn start(&mut self, streams: &[StartStreamInfo]) -> Result<(), ErrorCode> {
        let mut l = self.0.borrow_mut();
        l.calls.push(format!("start {}", streams.len()));
        l.fail_start.map_or(Ok(()), Err)
    }
    fn stop(&mut self) -> Result<(), ErrorCode> {
        self.0.borrow_mut().calls.push("stop".into());
        Ok(())
    }
    fn sample(&mut self, stream_index: u8) -> SampleOutcome {
        let mut l = self.0.borrow_mut();
        l.calls.push(format!("sample {stream_index}"));
        if l.samples.is_empty() {
            SampleOutcome::Pending
        } else {
            l.samples.remove(0)
        }
    }
    fn property(&mut self, _set: u8, _id: u8) -> Result<PropertyValue, ErrorCode> {
        Ok(PropertyValue {
            mode: PROPERTY_MODE_MANUAL,
            value: self.0.borrow().prop,
        })
    }
    fn set_property(&mut self, _set: u8, _id: u8, value: PropertyValue) -> Result<(), ErrorCode> {
        let mut l = self.0.borrow_mut();
        l.calls.push(format!("set {} {}", value.mode, value.value));
        l.prop = value.value;
        Ok(())
    }
}

fn device(channel: &str) -> CameraDevice {
    let stream = |sel| StreamInfo {
        description: StreamDescription {
            frame_source_types: 1,
            stream_category: 1,
            selected: sel,
            can_be_shared: true,
        },
        media_types: vec![mt(640, 480), mt(1920, 1080)],
        current: 0,
    };
    CameraDevice {
        name: "Mock Camera 1".into(),
        channel_name: channel.into(),
        streams: vec![stream(true), stream(false)],
        properties: vec![PropertyDescription {
            property_set: 2,
            property_id: 2,
            capabilities: PROPERTY_CAP_MANUAL | PROPERTY_CAP_AUTO,
            min_value: 0,
            max_value: 255,
            step: 1,
            default_value: 128,
        }],
    }
}

type Samples = Rc<RefCell<Vec<(String, u8, Vec<u8>)>>>;

struct Collect(Samples);

impl CameraConsumer for Collect {
    fn sample(&mut self, channel_name: &str, stream_index: u8, sample: &[u8]) {
        self.0
            .borrow_mut()
            .push((channel_name.into(), stream_index, sample.to_vec()));
    }
}

fn data_of(pdu: &[u8]) -> Option<Vec<u8>> {
    match DvcPdu::decode(pdu, Sender::Server).unwrap() {
        DvcPdu::Data { data, .. } => Some(data),
        _ => None,
    }
}

/// The server manager and driver with the client manager and driver, and the glue that moves messages.
struct Rig {
    server: DvcServerManager,
    client: DvcManager,
    cam: CameraClient,
    srv: CameraServer,
    log: Rc<RefCell<Log>>,
    samples: Samples,
}

impl Rig {
    fn new(server_max: u8, client_max: u8) -> Self {
        Self::with_limits(server_max, client_max, CameraServerLimits::default())
    }

    fn with_limits(server_max: u8, client_max: u8, limits: CameraServerLimits) -> Self {
        let cam = CameraClient::new(client_max).unwrap();
        let mut client = DvcManager::new(DvcLimits::default());
        client
            .register(ENUMERATOR_CHANNEL_NAME, cam.enumerator_handler())
            .unwrap();
        let log = Rc::new(RefCell::new(Log::default()));
        client
            .register(
                CH.as_bytes(),
                cam.add_device(device(CH), Box::new(Mock(log.clone())))
                    .unwrap(),
            )
            .unwrap();
        let samples = Samples::default();
        let srv = CameraServer::with_limits(server_max, Box::new(Collect(samples.clone())), limits)
            .unwrap();
        let mut server = DvcServerManager::new(DvcServerLimits::default());
        let caps = server.start().unwrap();
        let mut rig = Self {
            server,
            client,
            cam,
            srv,
            log,
            samples,
        };
        // The server's first act: capabilities, then the enumerator channel.
        let (_, out) = rig
            .server
            .create_channel(ENUMERATOR_CHANNEL_NAME, 0, rig.srv.enumerator_handler())
            .unwrap();
        assert!(out.is_empty());
        rig.settle(vec![caps]);
        rig
    }

    /// Moves messages until both ends are quiet.
    fn settle(&mut self, mut to_client: Vec<Vec<u8>>) {
        for _ in 0..200 {
            for r in self.srv.take_device_channel_requests() {
                let (_, out) = self
                    .server
                    .create_channel(r.channel_name.as_bytes(), 0, r.handler)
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
            if let Some(id) = self.cam.enumerator_channel_id() {
                for d in self.cam.take_enumerator_outgoing() {
                    to_server.extend(self.client.send(id, &d).unwrap());
                }
            }
            if let Some(id) = self.cam.device_channel_id(CH) {
                for d in self.cam.take_outgoing(CH) {
                    to_server.extend(self.client.send(id, &d).unwrap());
                }
            }
            if to_server.is_empty() {
                let more = self.srv.take_device_channel_requests();
                let polled = self.server.poll().unwrap();
                if more.is_empty() && polled.is_empty() {
                    return;
                }
                for r in more {
                    let (_, out) = self
                        .server
                        .create_channel(r.channel_name.as_bytes(), 0, r.handler)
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

    /// The device channel messages the server has queued, as the octets it sends.
    fn queued(&mut self) -> Vec<Vec<u8>> {
        self.server
            .poll()
            .unwrap()
            .iter()
            .map(|o| data_of(&o.pdu).unwrap())
            .collect()
    }

    fn state(&self) -> Option<DeviceState> {
        self.cam.device_state(CH)
    }

    fn activated(max: u8, client_max: u8) -> Self {
        let mut r = Self::new(max, client_max);
        r.go();
        r.srv.activate(CH).unwrap();
        r.go();
        assert!(r.srv.is_active(CH));
        r
    }
}

fn start_1080(stream: u8) -> Vec<StartStreamInfo> {
    vec![StartStreamInfo {
        stream_index: stream,
        media_type: mt(1920, 1080),
    }]
}

// ---------------------------------------------------------------------------------------------
// The enumeration channel (3.3.5.1 to 3.3.5.4)
// ---------------------------------------------------------------------------------------------

#[test]
fn version_negotiation_picks_the_smaller_version_end_to_end() {
    // 3.3.5.1, 3.3.5.2: the smaller of the client's highest and the server's maximum.
    for (server_max, client_max, want) in [(2u8, 2u8, 2u8), (2, 1, 1), (1, 2, 1), (1, 1, 1)] {
        let mut r = Rig::new(server_max, client_max);
        r.go();
        assert_eq!(r.srv.version(), Some(want), "{server_max}/{client_max}");
        assert_eq!(r.cam.version(), Some(want));
        assert!(r.srv.take_events().contains(&Event::VersionSelected(want)));
    }
    // The octets: the Select Version Request carries the client's highest version, the response the selected
    // one (4.1.1 and 4.1.2 show the pair for version 2).
    for (request, response) in [("0203", "0204"), ("0103", "0104")] {
        let srv = CameraServer::new(2, Box::new(Collect(Samples::default()))).unwrap();
        let mut h = srv.enumerator_handler();
        assert_eq!(h.message(1, &hex(request)), vec![hex(response)]);
    }
    let srv = CameraServer::new(1, Box::new(Collect(Samples::default()))).unwrap();
    let mut h = srv.enumerator_handler();
    assert_eq!(h.message(1, &hex("0203")), vec![hex("0104")]);
    assert!(CameraServer::new(0, Box::new(Collect(Samples::default()))).is_err());
    assert!(CameraServer::new(3, Box::new(Collect(Samples::default()))).is_err());
}

#[test]
fn devices_added_and_removed_are_tracked_and_the_removed_channel_is_closed() {
    let mut r = Rig::new(2, 2);
    r.go();
    // The client announced the device right after the negotiation; the server made the channel.
    assert_eq!(r.srv.device_names(), vec![CH.to_string()]);
    assert_eq!(
        r.srv.device_display_name(CH).as_deref(),
        Some("Mock Camera 1")
    );
    assert!(r.srv.device_channel_id(CH).is_some());
    let events = r.srv.take_events();
    assert!(events.contains(&Event::DeviceAdded {
        device_name: "Mock Camera 1".into(),
        channel_name: CH.into()
    }));
    assert!(events.contains(&Event::DeviceChannelOpened(CH.into())));
    // A removal: the server notes it, stops using the channel (requests are refused) and has the manager
    // close it, so the client's device goes back to Deactivated.
    r.srv.activate(CH).unwrap();
    r.go();
    assert_eq!(r.state(), Some(DeviceState::Activated));
    let id = r.srv.device_channel_id(CH).unwrap();
    r.cam.remove_device(CH).unwrap();
    r.go();
    let events = r.srv.take_events();
    assert!(events.contains(&Event::DeviceRemoved(CH.into())));
    assert!(events.contains(&Event::DeviceChannelClosed(CH.into())));
    assert!(!r.server.is_open(id));
    assert!(r.srv.device_names().is_empty());
    assert!(r.srv.activate(CH).is_err());
    // Later devices are announced when found.
    let log = Rc::new(RefCell::new(Log::default()));
    let other = "RDCamera_Device_1";
    r.client
        .register(
            other.as_bytes(),
            r.cam
                .add_device(device(other), Box::new(Mock(log)))
                .unwrap(),
        )
        .unwrap();
    r.go();
    assert_eq!(r.srv.device_names(), vec![other.to_string()]);
}

/// A Device Added Notification: the display name `A` in UTF-16LE and the ANSI channel name.
fn announce(version: u8, channel: &str) -> Vec<u8> {
    let mut m = vec![version, 0x05, 0x41, 0, 0, 0];
    m.extend_from_slice(channel.as_bytes());
    m.push(0);
    m
}

#[test]
fn enumerator_messages_out_of_sequence_or_malformed_are_discarded() {
    let srv = CameraServer::new(2, Box::new(Collect(Samples::default()))).unwrap();
    let mut h = srv.enumerator_handler();
    // Before the negotiation a Device Added is out of sequence (3.1.5: discarded, no answer).
    assert!(h.message(1, &announce(2, "CH")).is_empty());
    assert!(h.message(1, &hex("")).is_empty());
    assert!(h.message(1, &hex("0203ff")).is_empty());
    assert!(h.message(1, &hex("0903")).is_empty());
    assert_eq!(srv.version(), None);
    assert!(srv.take_device_channel_requests().is_empty());
    // A second Select Version Request, and a header version other than the negotiated one, are discarded.
    assert_eq!(h.message(1, &hex("0203")), vec![hex("0204")]);
    assert!(h.message(1, &hex("0203")).is_empty());
    assert!(h.message(1, &announce(1, "CH")).is_empty());
    // A removal of a device never announced is discarded; a good announcement is taken once.
    assert!(
        h.message(
            1,
            &hex("0206")
                .iter()
                .chain(b"CH ")
                .copied()
                .collect::<Vec<u8>>()
        )
        .is_empty()
    );
    assert!(h.message(1, &announce(2, "CH")).is_empty());
    assert!(h.message(1, &announce(2, "CH")).is_empty());
    assert_eq!(srv.device_names(), vec!["CH".to_string()]);
    let events = srv.take_events();
    let discarded = events
        .iter()
        .filter(|e| matches!(e, Event::Discarded { .. }))
        .count();
    assert_eq!(discarded, 8, "{events:?}");
    assert_eq!(srv.take_device_channel_requests().len(), 1);
    assert!(
        srv.take_device_channel_requests().is_empty(),
        "handed out once"
    );
}

// ---------------------------------------------------------------------------------------------
// Device initialization and video capture (3.3.5.5 to 3.3.5.15, 3.3.5.21)
// ---------------------------------------------------------------------------------------------

#[test]
fn device_initialization_sequence_end_to_end() {
    let mut r = Rig::new(2, 2);
    r.go();
    let _ = r.srv.take_events();
    // 1.3.4: Activate, Stream List, a Media Type List and a Current Media Type per stream, Deactivate.
    r.srv.activate(CH).unwrap();
    r.go();
    assert_eq!(r.state(), Some(DeviceState::Activated));
    r.srv.request_stream_list(CH).unwrap();
    r.srv.request_media_types(CH, 0).unwrap();
    r.srv.request_media_types(CH, 1).unwrap();
    r.srv.request_current_media_type(CH, 0).unwrap();
    r.go();
    let events = r.srv.take_events();
    let streams = events.iter().find_map(|e| match e {
        Event::StreamList(c, l) if c == CH => Some(l.clone()),
        _ => None,
    });
    assert_eq!(
        streams.unwrap(),
        vec![
            StreamDescription {
                frame_source_types: 1,
                stream_category: 1,
                selected: true,
                can_be_shared: true
            },
            StreamDescription {
                frame_source_types: 1,
                stream_category: 1,
                selected: false,
                can_be_shared: true
            },
        ]
    );
    for s in 0..2u8 {
        assert!(events.contains(&Event::MediaTypes(
            CH.into(),
            s,
            vec![mt(640, 480), mt(1920, 1080)]
        )));
    }
    assert!(events.contains(&Event::CurrentMediaType(CH.into(), 0, mt(640, 480))));
    assert!(events.contains(&Event::Succeeded(CH.into(), Req::Activate)));
    // A stream that does not exist is an Error Response, reported with the code and the request.
    r.srv.request_media_types(CH, 9).unwrap();
    r.go();
    assert_eq!(
        r.srv.take_events(),
        vec![Event::Failed(
            CH.into(),
            Req::MediaTypeList(9),
            ErrorCode::INVALID_STREAM_NUMBER
        )]
    );
    r.srv.deactivate(CH).unwrap();
    r.go();
    assert_eq!(r.state(), Some(DeviceState::Deactivated));
    assert!(!r.srv.is_active(CH));
    assert_eq!(
        r.log.borrow().calls,
        vec!["activate".to_string(), "deactivate".to_string()]
    );
}

#[test]
fn capture_sequence_delivers_samples_to_the_consumer() {
    let mut r = Rig::activated(2, 2);
    let _ = r.srv.take_events();
    r.srv.start_streams(CH, start_1080(0)).unwrap();
    r.go();
    assert!(r.srv.is_streaming(CH));
    assert_eq!(r.state(), Some(DeviceState::Streaming));
    // A sample the backend has ready answers at once.
    r.log
        .borrow_mut()
        .samples
        .push(SampleOutcome::Ready(vec![0, 0, 0, 1, 9, 0x30, 0]));
    r.srv.request_sample(CH, 0).unwrap();
    r.go();
    assert_eq!(
        *r.samples.borrow(),
        vec![(CH.to_string(), 0, vec![0, 0, 0, 1, 9, 0x30, 0])]
    );
    // One the backend holds is delivered when the caller pushes it; two requests are answered in order.
    r.srv.request_sample(CH, 0).unwrap();
    r.srv.request_sample(CH, 0).unwrap();
    r.go();
    assert_eq!(r.samples.borrow().len(), 1);
    assert!(r.cam.push_sample(CH, 0, vec![1, 2, 3]).unwrap());
    assert!(r.cam.push_sample(CH, 0, vec![4, 5]).unwrap());
    r.go();
    let got: Vec<Vec<u8>> = r.samples.borrow().iter().map(|s| s.2.clone()).collect();
    assert_eq!(got[1..], [vec![1, 2, 3], vec![4, 5]]);
    // A stream the client does not start produces no Sample Request from the server.
    assert!(r.srv.request_sample(CH, 1).is_err());
    r.srv.stop_streams(CH).unwrap();
    r.go();
    assert!(!r.srv.is_streaming(CH));
    assert_eq!(r.state(), Some(DeviceState::Activated));
    assert!(r.srv.request_sample(CH, 0).is_err(), "after a stop");
    let events = r.srv.take_events();
    assert!(events.contains(&Event::Succeeded(CH.into(), Req::StartStreams)));
    assert!(events.contains(&Event::Succeeded(CH.into(), Req::StopStreams)));
    // The sample never appears in an event or in Debug output.
    assert!(!format!("{events:?}{:?}", r.srv).contains("[1, 2, 3]"));
}

#[test]
fn requests_have_the_octets_of_the_field_tables() {
    let mut r = Rig::new(2, 2);
    r.go();
    r.srv.activate(CH).unwrap();
    assert_eq!(r.queued(), vec![hex("0207")]);
    // Answer it so the rest is allowed (the queue was drained above, so answer by hand).
    let mut c = Rig::activated(2, 2);
    c.srv.request_stream_list(CH).unwrap();
    c.srv.request_media_types(CH, 1).unwrap();
    c.srv.request_current_media_type(CH, 1).unwrap();
    c.srv.request_property_list(CH).unwrap();
    c.srv.request_property_value(CH, 2, 2).unwrap();
    c.srv
        .set_property_value(
            CH,
            2,
            2,
            PropertyValue {
                mode: PROPERTY_MODE_MANUAL,
                value: 128,
            },
        )
        .unwrap();
    c.srv.start_streams(CH, start_1080(0)).unwrap();
    c.srv.stop_streams(CH).unwrap();
    c.srv.deactivate(CH).unwrap();
    assert_eq!(
        c.queued(),
        vec![
            hex("0209"),
            hex("020b 01"),
            hex("020d 01"),
            hex("0214"),
            hex("0216 02 02"),
            hex("0218 02 02 01 80000000"),
            hex(&format!("020f 00 {MT_1080}")),
            hex("0210"),
            hex("0208"),
        ]
    );
    // A Sample Request after a start: its octets.
    let mut s = Rig::activated(2, 2);
    s.srv.start_streams(CH, start_1080(0)).unwrap();
    s.go();
    s.srv.request_sample(CH, 0).unwrap();
    assert_eq!(s.queued(), vec![hex("0211 00")]);
}

// ---------------------------------------------------------------------------------------------
// Sequencing, errors, properties
// ---------------------------------------------------------------------------------------------

#[test]
fn requests_outside_their_sequence_are_refused_and_send_nothing() {
    // Before the enumerator negotiation and the channel there is nothing to talk to.
    let lone = CameraServer::new(2, Box::new(Collect(Samples::default()))).unwrap();
    assert!(lone.activate(CH).is_err());
    let mut r = Rig::new(2, 2);
    r.go();
    // Before a successful Activate Device Request: everything but Activate is refused (3.3.5.6 and the
    // others say "MUST send this message only after a successful Activate Device Request").
    assert!(r.srv.request_stream_list(CH).is_err());
    assert!(r.srv.request_media_types(CH, 0).is_err());
    assert!(r.srv.request_current_media_type(CH, 0).is_err());
    assert!(r.srv.start_streams(CH, start_1080(0)).is_err());
    assert!(r.srv.stop_streams(CH).is_err());
    assert!(r.srv.request_property_list(CH).is_err());
    assert!(r.srv.deactivate(CH).is_err(), "nothing to undo");
    assert!(r.srv.request_sample(CH, 0).is_err());
    assert!(r.srv.activate("no such device").is_err());
    assert!(r.queued().is_empty(), "a refusal sends nothing");
    // Activate sent but not yet answered: still not active.
    r.srv.activate(CH).unwrap();
    assert!(r.srv.request_stream_list(CH).is_err());
    r.go();
    // After it: a sample needs a successful start; a second start while streaming is refused; so is an
    // empty list.
    assert!(r.srv.request_sample(CH, 0).is_err());
    assert!(r.srv.start_streams(CH, Vec::new()).is_err());
    r.srv.start_streams(CH, start_1080(0)).unwrap();
    assert!(r.srv.start_streams(CH, start_1080(0)).is_err(), "in flight");
    assert!(r.srv.request_sample(CH, 0).is_err(), "not yet successful");
    r.go();
    assert!(r.srv.start_streams(CH, start_1080(0)).is_err(), "streaming");
    r.srv.request_sample(CH, 0).unwrap();
    // After a Stop Streams Request is sent, sample requests are refused, though its answer is still awaited.
    r.srv.stop_streams(CH).unwrap();
    assert!(r.srv.request_sample(CH, 0).is_err());
    r.go();
    // The last Deactivate ends streaming and further requests.
    r.srv.deactivate(CH).unwrap();
    assert!(r.srv.request_stream_list(CH).is_err());
    assert!(r.srv.deactivate(CH).is_err());
    r.go();
}

#[test]
fn deactivate_is_counted_per_activation() {
    let mut r = Rig::activated(2, 2);
    r.srv.activate(CH).unwrap();
    r.go();
    r.srv.deactivate(CH).unwrap();
    r.go();
    // One activation is left: the device is still usable.
    assert!(r.srv.is_active(CH));
    assert_eq!(r.state(), Some(DeviceState::Activated));
    r.srv.request_stream_list(CH).unwrap();
    r.srv.deactivate(CH).unwrap();
    r.go();
    assert!(!r.srv.is_active(CH));
    assert_eq!(r.state(), Some(DeviceState::Deactivated));
    assert!(r.srv.deactivate(CH).is_err());
    // A failed activation is no activation.
    r.log.borrow_mut().fail_activate = Some(ErrorCode::UNEXPECTED_ERROR);
    let _ = r.srv.take_events();
    r.srv.activate(CH).unwrap();
    r.go();
    assert!(!r.srv.is_active(CH));
    assert_eq!(
        r.srv.take_events(),
        vec![Event::Failed(
            CH.into(),
            Req::Activate,
            ErrorCode::UNEXPECTED_ERROR
        )]
    );
    assert!(r.srv.request_stream_list(CH).is_err());
}

#[test]
fn error_responses_and_sample_errors_are_reported() {
    let mut r = Rig::activated(2, 2);
    let _ = r.srv.take_events();
    // A format that is not in the stream's list: the client answers InvalidMediaType, and the server stays
    // out of the streaming state.
    let bad = vec![StartStreamInfo {
        stream_index: 0,
        media_type: mt(1280, 720),
    }];
    r.srv.start_streams(CH, bad).unwrap();
    r.go();
    assert_eq!(
        r.srv.take_events(),
        vec![Event::Failed(
            CH.into(),
            Req::StartStreams,
            ErrorCode::INVALID_MEDIA_TYPE
        )]
    );
    assert!(!r.srv.is_streaming(CH));
    // The failed start left no pending state: a good start is accepted.
    r.log.borrow_mut().fail_start = Some(ErrorCode::OUT_OF_MEMORY);
    r.srv.start_streams(CH, start_1080(0)).unwrap();
    r.go();
    assert_eq!(
        r.srv.take_events(),
        vec![Event::Failed(
            CH.into(),
            Req::StartStreams,
            ErrorCode::OUT_OF_MEMORY
        )]
    );
    r.log.borrow_mut().fail_start = None;
    r.srv.start_streams(CH, start_1080(0)).unwrap();
    r.go();
    assert!(r.srv.is_streaming(CH));
    // A failed sample is a Sample Error Response (3.3.5.24), reported with its stream and code.
    let _ = r.srv.take_events();
    r.log
        .borrow_mut()
        .samples
        .push(SampleOutcome::Failed(ErrorCode::UNEXPECTED_ERROR));
    r.srv.request_sample(CH, 0).unwrap();
    r.go();
    assert_eq!(
        r.srv.take_events(),
        vec![Event::SampleError(
            CH.into(),
            0,
            ErrorCode::UNEXPECTED_ERROR
        )]
    );
    assert!(r.samples.borrow().is_empty());
    // The request is no longer outstanding: another may be sent, and the held one is answered by the push.
    r.srv.request_sample(CH, 0).unwrap();
    r.go();
    assert!(r.cam.fail_sample(CH, 0, ErrorCode::OUT_OF_MEMORY).unwrap());
    r.go();
    assert_eq!(
        r.srv.take_events(),
        vec![Event::SampleError(CH.into(), 0, ErrorCode::OUT_OF_MEMORY)]
    );
}

#[test]
fn properties_are_version_2_end_to_end() {
    let mut r = Rig::activated(2, 2);
    let _ = r.srv.take_events();
    r.srv.request_property_list(CH).unwrap();
    r.srv.request_property_value(CH, 2, 2).unwrap();
    r.srv
        .set_property_value(
            CH,
            2,
            2,
            PropertyValue {
                mode: PROPERTY_MODE_MANUAL,
                value: 77,
            },
        )
        .unwrap();
    r.srv.request_property_value(CH, 2, 2).unwrap();
    // A property the device does not list: ItemNotFound from the client.
    r.srv.request_property_value(CH, 2, 5).unwrap();
    r.go();
    let events = r.srv.take_events();
    assert!(events.contains(&Event::PropertyList(CH.into(), device(CH).properties)));
    assert!(events.contains(&Event::PropertyValue(
        CH.into(),
        2,
        2,
        PropertyValue {
            mode: PROPERTY_MODE_MANUAL,
            value: 0
        }
    )));
    assert!(events.contains(&Event::PropertyValue(
        CH.into(),
        2,
        2,
        PropertyValue {
            mode: PROPERTY_MODE_MANUAL,
            value: 77
        }
    )));
    assert!(events.contains(&Event::Succeeded(
        CH.into(),
        Req::SetPropertyValue {
            property_set: 2,
            property_id: 2
        }
    )));
    assert!(events.contains(&Event::Failed(
        CH.into(),
        Req::PropertyValue {
            property_set: 2,
            property_id: 5
        },
        ErrorCode::ITEM_NOT_FOUND
    )));
    // Under version 1 the three property requests do not exist.
    let r1 = Rig::activated(2, 1);
    assert_eq!(r1.srv.version(), Some(1));
    assert!(r1.srv.request_property_list(CH).is_err());
    assert!(r1.srv.request_property_value(CH, 2, 2).is_err());
    assert!(
        r1.srv
            .set_property_value(CH, 2, 2, PropertyValue { mode: 1, value: 1 })
            .is_err()
    );
    let r2 = Rig::activated(1, 2);
    assert!(
        r2.srv.request_property_list(CH).is_err(),
        "server maximum 1"
    );
}

// ---------------------------------------------------------------------------------------------
// Malformed input and bounds
// ---------------------------------------------------------------------------------------------

#[test]
fn unsolicited_and_malformed_device_messages_are_discarded() {
    let srv = CameraServer::new(2, Box::new(Collect(Samples::default()))).unwrap();
    let mut en = srv.enumerator_handler();
    assert_eq!(en.message(1, &hex("0203")), vec![hex("0204")]);
    assert!(en.message(1, &announce(2, "CH")).is_empty());
    let mut dev = srv.take_device_channel_requests().remove(0).handler;
    dev.open(5);
    let _ = srv.take_events();
    for raw in [
        "",                   // empty
        "02",                 // header only
        "0201",               // Success with nothing outstanding
        "0202 02000000",      // Error Response with nothing outstanding
        "0212 00 aa",         // a sample nobody asked for
        "0213 00 01000000",   // a sample error nobody asked for
        "020a 0100 01 01 01", // a stream list nobody asked for
        "0207",               // a request the server never receives
        "0101",               // a version other than the negotiated one
        "0312",               // version 3
        "02ff",               // unknown id
    ] {
        assert!(dev.message(5, &hex(raw)).is_empty(), "{raw}");
    }
    let events = srv.take_events();
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, Event::Discarded { .. }))
            .count(),
        11,
        "{events:?}"
    );
}

#[test]
fn bounds_hold() {
    let limits = CameraServerLimits {
        max_devices: 1,
        max_pending_samples: 2,
        max_sample: 4,
        max_events: 3,
        max_outgoing: 3,
    };
    let mut r = Rig::with_limits(2, 2, limits);
    r.go();
    // The event queue keeps the newest three.
    assert!(r.srv.take_events().len() <= 3);
    r.srv.activate(CH).unwrap();
    r.go();
    // The outgoing queue refuses the fourth request.
    r.srv.request_stream_list(CH).unwrap();
    r.srv.request_stream_list(CH).unwrap();
    r.srv.request_stream_list(CH).unwrap();
    assert!(r.srv.request_stream_list(CH).is_err());
    r.go();
    r.srv.start_streams(CH, start_1080(0)).unwrap();
    r.go();
    // At most two Sample Requests are outstanding.
    r.srv.request_sample(CH, 0).unwrap();
    r.srv.request_sample(CH, 0).unwrap();
    assert!(r.srv.request_sample(CH, 0).is_err());
    r.go();
    // A sample over the bound is discarded and the request stays outstanding; one within the bound is taken.
    assert!(r.cam.push_sample(CH, 0, vec![0; 5]).unwrap());
    assert!(r.cam.push_sample(CH, 0, vec![1; 4]).unwrap());
    r.go();
    let got: Vec<Vec<u8>> = r.samples.borrow().iter().map(|s| s.2.clone()).collect();
    assert_eq!(got, vec![vec![1; 4]]);
    assert!(
        r.srv
            .take_events()
            .iter()
            .any(|e| matches!(e, Event::Discarded { why, .. } if why.contains("too large")))
    );
    // The device limit: a second device is discarded.
    let srv = CameraServer::with_limits(
        2,
        Box::new(Collect(Samples::default())),
        CameraServerLimits {
            max_devices: 1,
            ..CameraServerLimits::default()
        },
    )
    .unwrap();
    let mut en = srv.enumerator_handler();
    en.message(1, &hex("0203"));
    for n in ["A", "B"] {
        let mut m = hex("0205 4100 0000");
        m.extend_from_slice(n.as_bytes());
        m.push(0);
        en.message(1, &m);
    }
    assert_eq!(srv.device_names(), vec!["A".to_string()]);
}

#[test]
fn random_input_never_panics() {
    let srv = CameraServer::new(2, Box::new(Collect(Samples::default()))).unwrap();
    let mut en = srv.enumerator_handler();
    en.message(1, &hex("0203"));
    let mut announce = hex("0205 4100 0000");
    announce.extend_from_slice(b"CH\0");
    en.message(1, &announce);
    let mut dev = srv.take_device_channel_requests().remove(0).handler;
    dev.open(2);
    srv.activate("CH").unwrap();
    let mut x = 0x1234_5678_u32;
    for round in 0..4000 {
        let len = usize::try_from(round % 40).unwrap();
        let mut m: Vec<u8> = (0..len)
            .map(|_| {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (x >> 24) as u8
            })
            .collect();
        if round % 2 == 0 && m.len() >= 2 {
            m[0] = 2;
            m[1] = u8::try_from(round % 26).unwrap();
        }
        let _ = en.message(1, &m);
        let _ = dev.message(2, &m);
        let _ = dev.outgoing(2);
    }
    let _ = srv.take_events();
}

#[test]
fn a_closed_device_channel_resets_the_device_and_may_be_made_again() {
    let mut r = Rig::activated(2, 2);
    r.srv.start_streams(CH, start_1080(0)).unwrap();
    r.go();
    assert!(r.srv.is_streaming(CH));
    let id = r.srv.device_channel_id(CH).unwrap();
    let _ = r.srv.take_events();
    // The client closes the device channel (an unsolicited Close is not answered, MS-RDPEDYC 3.3.5.2).
    let close = r.client.close(id).unwrap();
    assert!(r.server.handle(&close).unwrap().is_empty());
    assert_eq!(r.srv.device_channel_id(CH), None);
    assert!(!r.srv.is_active(CH) && !r.srv.is_streaming(CH));
    assert_eq!(
        r.srv.take_events(),
        vec![Event::DeviceChannelClosed(CH.into())]
    );
    assert!(r.srv.activate(CH).is_err(), "no channel");
    // The device is still announced: a new channel can be made for it.
    let handler = r.srv.device_handler(CH).unwrap();
    assert!(r.srv.device_handler(CH).is_err(), "one handler at a time");
    let (_, out) = r.server.create_channel(CH.as_bytes(), 0, handler).unwrap();
    r.settle(out);
    r.srv.activate(CH).unwrap();
    r.go();
    assert!(r.srv.is_active(CH));
}

#[test]
fn the_enumerator_closing_removes_every_device_and_a_reopen_renegotiates() {
    let mut r = Rig::activated(2, 2);
    let en = r.srv.enumerator_channel_id().unwrap();
    let dev = r.srv.device_channel_id(CH).unwrap();
    let _ = r.srv.take_events();
    let close = r.server.close(en).unwrap();
    r.settle(vec![close]);
    let events = r.srv.take_events();
    assert!(events.contains(&Event::EnumeratorClosed));
    assert!(events.contains(&Event::DeviceRemoved(CH.into())));
    assert_eq!(r.srv.version(), None);
    assert!(r.srv.device_names().is_empty());
    assert!(!r.server.is_open(dev), "the device channel is closed too");
    // Opening the enumerator again negotiates again and announces the device again.
    let (_, out) = r
        .server
        .create_channel(ENUMERATOR_CHANNEL_NAME, 0, r.srv.enumerator_handler())
        .unwrap();
    r.settle(out);
    assert_eq!(r.srv.version(), Some(2));
    assert_eq!(r.srv.device_names(), vec![CH.to_string()]);
    r.srv.activate(CH).unwrap();
    r.go();
    assert!(r.srv.is_active(CH));
}

#[test]
#[ignore = "not implemented: needs a capture of a real Windows client taking this server's requests"]
fn live_client_exchange() {}
