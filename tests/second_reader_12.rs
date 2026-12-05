//! Second independent reading, part 12 (see `docs/notes/second-reader.md`): the PDUs the server counterparts of
//! five channel extensions SEND, `camera_server` (MS-RDPECAM 2.2), `rdpeai_server` (MS-RDPEAI 2.2),
//! `rdpegt_server` (MS-RDPEGT 2.2.1.1, 4.1, 4.2), `rdpev_server` (MS-RDPEV 2.2) and `rdpevor_server`
//! (MS-RDPEVOR 2.2.1, 4.3, 4.4).
//!
//! Written on 2026-12-04 from the specification text read in the same session (`openspecs_read`), not from
//! the code or the module tests. Every expectation is a hand-typed octet string or constant; the values differ
//! from the specification dumps and from `tests/camera_server.rs`, `tests/rdpeai_server.rs`,
//! `tests/rdpegt_server.rs`, `tests/rdpev_server.rs` and `tests/rdpevor_server.rs`. The server drivers are
//! driven through their `DvcServerHandler`s directly (`open`, `message`, `outgoing`) and what they send is
//! compared with the hand-typed octets; the client replies are typed by hand and fed to the server, whose
//! events are asserted.

#![allow(
    clippy::assert_is_empty,
    clippy::doc_markdown,
    clippy::many_single_char_names,
    clippy::too_many_lines,
    clippy::type_complexity
)]

use std::cell::RefCell;
use std::rc::Rc;

use rdpkit::camera::{
    ErrorCode, Format, MediaType as CamMediaType, PropertyValue, StartStreamInfo,
};
use rdpkit::camera_server::{CameraConsumer, CameraServer, Event as CamEvent, Request as CamReq};
use rdpkit::dvc_server::DvcServerHandler;
use rdpkit::rdpeai_server::{AudioInputConsumer, AudioInputServer, Event as AiEvent};
use rdpkit::rdpegt::Rect as GtRect;
use rdpkit::rdpegt_server::GeometryServer;
use rdpkit::rdpev::{DataSample, GeometryInfo, MediaType as EvMediaType, Rect as EvRect};
use rdpkit::rdpev_server::{Event as EvEvent, VideoServer as EvServer};
use rdpkit::rdpevor_server::{Event as OrEvent, Sent, StartParams, VideoServer as OrServer};
use rdpkit::rdpsnd::AudioFormat;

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
// MS-RDPECAM
// ---------------------------------------------------------------------------------------------------------

type Samples = Rc<RefCell<Vec<(String, u8, Vec<u8>)>>>;

struct Collect(Samples);

impl CameraConsumer for Collect {
    fn sample(&mut self, channel_name: &str, stream_index: u8, sample: &[u8]) {
        self.0
            .borrow_mut()
            .push((channel_name.into(), stream_index, sample.to_vec()));
    }
}

const CAM_CH: &str = "RDCamera_Device_9";

/// 2.2.2.3: header, the display name as null-terminated UTF-16LE, the channel name as null-terminated ANSI.
fn device_added(version: u8, name: &str) -> Vec<u8> {
    let mut v = vec![version, 0x05];
    for u in name.encode_utf16() {
        v.extend_from_slice(&u.to_le_bytes());
    }
    v.extend_from_slice(&[0, 0]);
    v.extend_from_slice(CAM_CH.as_bytes());
    v.push(0);
    v
}

/// The enumerator exchange of 2.2.2.1 to 2.2.2.3, then the device channel opened as channel 9.
fn camera_up(
    max: u8,
    client: u8,
) -> (
    CameraServer,
    Box<dyn DvcServerHandler>,
    Box<dyn DvcServerHandler>,
    Samples,
    u8,
) {
    let samples: Samples = Rc::default();
    let srv = CameraServer::new(max, Box::new(Collect(Rc::clone(&samples)))).unwrap();
    let mut en = srv.enumerator_handler();
    assert!(en.open(3).is_empty());
    // 2.2.2.1: the client's Select Version Request is a bare header, MessageId 3.
    let reply = en.message(3, &[client, 0x03]);
    // 2.2.2.2: the larger version both support, MessageId 4.
    let agreed = max.min(client);
    assert_eq!(reply, vec![vec![agreed, 0x04]]);
    assert!(
        en.message(3, &device_added(agreed, "Cam\u{00e9}"))
            .is_empty()
    );
    let mut reqs = srv.take_device_channel_requests();
    assert_eq!(reqs.len(), 1);
    let req = reqs.remove(0);
    assert_eq!(req.channel_name, CAM_CH);
    let mut dev = req.handler;
    assert!(dev.open(9).is_empty());
    (srv, en, dev, samples, agreed)
}

#[test]
fn camera_select_version_response_is_the_smaller_version_with_message_id_4() {
    for (max, client, want) in [(2u8, 2u8, 2u8), (2, 1, 1), (1, 2, 1), (1, 1, 1)] {
        let srv = CameraServer::new(max, Box::new(Collect(Rc::default()))).unwrap();
        let mut en = srv.enumerator_handler();
        en.open(3);
        assert_eq!(en.message(3, &[client, 0x03]), vec![vec![want, 0x04]]);
        assert_eq!(srv.version(), Some(want));
    }
}

#[test]
fn camera_requests_are_header_then_fields_in_the_table_order() {
    let (srv, _en, mut dev, samples, v) = camera_up(2, 2);
    assert_eq!(v, 2);
    assert_eq!(
        srv.device_display_name(CAM_CH).as_deref(),
        Some("Cam\u{00e9}")
    );
    let sent = |dev: &mut Box<dyn DvcServerHandler>| dev.outgoing(9);

    // 2.2.3.3, message id 7.
    srv.activate(CAM_CH).unwrap();
    assert_eq!(sent(&mut dev), vec![vec![0x02, 0x07]]);
    dev.message(9, &[0x02, 0x01]); // Success Response, 2.2.3.1, message id 1
    assert!(srv.is_active(CAM_CH));

    // 2.2.3.5, message id 9; the answer is a Stream List Response (id 10) with one 5-octet description
    // (FrameSourceTypes 2 octets, StreamCategory, Selected, CanBeShared).
    srv.request_stream_list(CAM_CH).unwrap();
    assert_eq!(sent(&mut dev), vec![vec![0x02, 0x09]]);
    dev.message(9, &hex("02 0A 02 00 01 00 01"));

    // 2.2.3.7, message id 11, then the StreamIndex octet.
    srv.request_media_types(CAM_CH, 3).unwrap();
    assert_eq!(sent(&mut dev), vec![vec![0x02, 0x0B, 0x03]]);
    // The answer: message id 12 and one MEDIA_TYPE_DESCRIPTION (26 octets), NV12 800x600 at 25/1, aspect 4/3,
    // flags DecodingRequired | BottomUpImage.
    let nv12 = "04 20030000 58020000 19000000 01000000 04000000 03000000 03";
    let mut m = hex("02 0C");
    m.extend(hex(nv12));
    assert_eq!(m.len(), 28);
    dev.message(9, &m);

    // 2.2.3.9, message id 13.
    srv.request_current_media_type(CAM_CH, 4).unwrap();
    assert_eq!(sent(&mut dev), vec![vec![0x02, 0x0D, 0x04]]);
    let mut m = hex("02 0E");
    m.extend(hex(nv12));
    dev.message(9, &m);

    // 2.2.3.11, message id 15: the header, then 1 to 255 START_STREAM_INFO of one StreamIndex octet and the 26
    // octets of the description.
    let mt_a = CamMediaType {
        format: Format(4),
        width: 800,
        height: 600,
        frame_rate_numerator: 25,
        frame_rate_denominator: 1,
        pixel_aspect_ratio_numerator: 4,
        pixel_aspect_ratio_denominator: 3,
        flags: 3,
    };
    let mt_b = CamMediaType {
        format: Format(2),
        width: 0x0102_0304,
        height: 0x0A0B_0C0D,
        frame_rate_numerator: 30_000,
        frame_rate_denominator: 1001,
        pixel_aspect_ratio_numerator: 1,
        pixel_aspect_ratio_denominator: 1,
        flags: 0,
    };
    srv.start_streams(
        CAM_CH,
        vec![
            StartStreamInfo {
                stream_index: 3,
                media_type: mt_a,
            },
            StartStreamInfo {
                stream_index: 5,
                media_type: mt_b,
            },
        ],
    )
    .unwrap();
    let mut want = hex("02 0F");
    want.push(3);
    want.extend(hex(nv12));
    want.push(5);
    // MJPG, width 0x01020304, height 0x0A0B0C0D, 30000/1001 (0x7530, 0x03E9), aspect 1/1, no flags.
    want.extend(hex(
        "02 04030201 0D0C0B0A 30750000 E9030000 01000000 01000000 00",
    ));
    let got = sent(&mut dev);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].len(), 2 + 27 + 27);
    assert_eq!(got[0], want);
    dev.message(9, &[0x02, 0x01]);
    assert!(srv.is_streaming(CAM_CH));

    // 2.2.3.13, message id 17, then the StreamIndex; the Sample Response (id 18) carries the octets after the
    // StreamIndex; the Sample Error Response (id 19) a StreamIndex and a four-octet code.
    srv.request_sample(CAM_CH, 3).unwrap();
    srv.request_sample(CAM_CH, 5).unwrap();
    assert_eq!(
        sent(&mut dev),
        vec![vec![0x02, 0x11, 0x03], vec![0x02, 0x11, 0x05]]
    );
    dev.message(9, &hex("02 12 03 DE AD BE EF 00"));
    dev.message(9, &hex("02 13 05 0A 00 00 00"));
    assert_eq!(
        samples.borrow().as_slice(),
        &[(CAM_CH.to_string(), 3, hex("DE AD BE EF 00"))]
    );

    // 2.2.3.16 (id 20), 2.2.3.18 (id 22: PropertySet, PropertyId), 2.2.3.20 (id 24: PropertySet, PropertyId, then
    // a PROPERTY_VALUE of Mode and a signed 32-bit Value).
    srv.request_property_list(CAM_CH).unwrap();
    assert_eq!(sent(&mut dev), vec![vec![0x02, 0x14]]);
    // ErrorCode ItemNotFound is 8 (2.2.3.2).
    dev.message(9, &hex("02 02 08 00 00 00"));
    srv.request_property_value(CAM_CH, 1, 9).unwrap();
    assert_eq!(sent(&mut dev), vec![vec![0x02, 0x16, 0x01, 0x09]]);
    // Property Value Response (id 23): Mode Auto (2), Value -5.
    dev.message(9, &hex("02 17 02 FB FF FF FF"));
    srv.set_property_value(
        CAM_CH,
        2,
        7,
        PropertyValue {
            mode: 1,
            value: -300,
        },
    )
    .unwrap();
    assert_eq!(sent(&mut dev), vec![hex("02 18 02 07 01 D4FEFFFF")]);
    dev.message(9, &[0x02, 0x01]);

    // 2.2.3.12 (id 16), 2.2.3.4 (id 8).
    srv.stop_streams(CAM_CH).unwrap();
    assert_eq!(sent(&mut dev), vec![vec![0x02, 0x10]]);
    dev.message(9, &[0x02, 0x01]);
    srv.deactivate(CAM_CH).unwrap();
    assert_eq!(sent(&mut dev), vec![vec![0x02, 0x08]]);
    dev.message(9, &[0x02, 0x01]);
    assert!(!srv.is_active(CAM_CH));

    let ev = srv.take_events();
    assert!(ev.contains(&CamEvent::Succeeded(CAM_CH.into(), CamReq::Activate)));
    assert!(ev.contains(&CamEvent::Succeeded(CAM_CH.into(), CamReq::StartStreams)));
    assert!(ev.contains(&CamEvent::Succeeded(
        CAM_CH.into(),
        CamReq::SetPropertyValue {
            property_set: 2,
            property_id: 7
        }
    )));
    assert!(ev.contains(&CamEvent::Failed(
        CAM_CH.into(),
        CamReq::PropertyList,
        ErrorCode(8)
    )));
    assert!(ev.contains(&CamEvent::SampleError(CAM_CH.into(), 5, ErrorCode(10))));
    assert!(ev.contains(&CamEvent::PropertyValue(
        CAM_CH.into(),
        1,
        9,
        PropertyValue { mode: 2, value: -5 }
    )));
    assert!(ev.contains(&CamEvent::CurrentMediaType(CAM_CH.into(), 4, mt_a)));
    assert!(ev.contains(&CamEvent::MediaTypes(CAM_CH.into(), 3, vec![mt_a])));
    assert!(!ev.iter().any(|e| matches!(e, CamEvent::Discarded { .. })));
}

#[test]
fn camera_version_one_server_writes_version_one_and_refuses_the_version_two_requests() {
    let (srv, _en, mut dev, _s, v) = camera_up(2, 1);
    assert_eq!(v, 1);
    srv.activate(CAM_CH).unwrap();
    assert_eq!(dev.outgoing(9), vec![vec![0x01, 0x07]]);
    dev.message(9, &[0x01, 0x01]);
    srv.request_stream_list(CAM_CH).unwrap();
    assert_eq!(dev.outgoing(9), vec![vec![0x01, 0x09]]);
    // 2.2.1: the property messages (0x14 to 0x18) exist only in version 2.
    assert!(srv.request_property_list(CAM_CH).is_err());
    assert!(srv.request_property_value(CAM_CH, 1, 1).is_err());
    assert!(
        srv.set_property_value(CAM_CH, 1, 1, PropertyValue { mode: 1, value: 0 })
            .is_err()
    );
    assert!(dev.outgoing(9).is_empty());
}

#[test]
fn camera_device_removed_names_the_channel_and_a_reply_of_the_wrong_version_is_dropped() {
    let (srv, mut en, mut dev, _s, _v) = camera_up(2, 2);
    srv.activate(CAM_CH).unwrap();
    assert_eq!(dev.outgoing(9), vec![vec![0x02, 0x07]]);
    // A Success Response whose Version is not the negotiated one is not an answer.
    dev.message(9, &[0x01, 0x01]);
    assert!(!srv.is_active(CAM_CH));
    assert!(
        srv.take_events()
            .iter()
            .any(|e| matches!(e, CamEvent::Discarded { .. }))
    );
    // 2.2.2.4: header (message id 6) then the channel name, null-terminated ANSI.
    let mut m = vec![0x02, 0x06];
    m.extend_from_slice(CAM_CH.as_bytes());
    m.push(0);
    en.message(3, &m);
    assert!(
        srv.take_events()
            .contains(&CamEvent::DeviceRemoved(CAM_CH.into()))
    );
}

// ---------------------------------------------------------------------------------------------------------
// MS-RDPEAI
// ---------------------------------------------------------------------------------------------------------

type Audio = Rc<RefCell<Vec<(u32, u16, Vec<u8>)>>>;

struct Sink(Audio);

impl AudioInputConsumer for Sink {
    fn audio(&mut self, format_index: u32, format: &AudioFormat, data: &[u8]) {
        self.0
            .borrow_mut()
            .push((format_index, format.format_tag, data.to_vec()));
    }
}

fn pcm() -> AudioFormat {
    AudioFormat {
        format_tag: 1,
        channels: 2,
        samples_per_sec: 22_050,
        avg_bytes_per_sec: 88_200,
        block_align: 4,
        bits_per_sample: 16,
        extra: vec![],
    }
}

fn adpcm() -> AudioFormat {
    AudioFormat {
        format_tag: 2,
        channels: 1,
        samples_per_sec: 11_025,
        avg_bytes_per_sec: 5_612,
        block_align: 256,
        bits_per_sample: 4,
        extra: vec![0xAB, 0xCD],
    }
}

/// The 18 octets of an AUDIO_FORMAT without extra data (2.2.2.2 refers to MS-RDPEA 2.2.2.1.1; the same
/// field order is in the Open PDU table of 2.2.2.3).
const PCM_WIRE: &str = "0100 0200 22560000 88580100 0400 1000 0000";
/// ADPCM: tag 2, one channel, 11025 Hz, 5612 B/s, block 256, 4 bits, cbSize 2, then the two extra octets.
const ADPCM_WIRE: &str = "0200 0100 112B0000 EC150000 0001 0400 0200 ABCD";

#[test]
fn rdpeai_initialization_and_open_pdus_are_byte_for_byte() {
    let audio: Audio = Rc::default();
    let srv =
        AudioInputServer::new(2, vec![pcm(), adpcm()], Box::new(Sink(Rc::clone(&audio)))).unwrap();
    let mut h = srv.handler();
    // 2.2.2.1: MSG_SNDIN_VERSION 0x01, then the 32-bit version. The server sends it first.
    assert_eq!(h.open(4), vec![hex("01 02000000")]);
    // The client's Version PDU; the answer is the Sound Formats PDU (0x02): NumFormats, cbSizeFormatsPacket
    // (arbitrary from the server, 2.2.2.2), the formats.
    let out = h.message(4, &hex("01 02000000"));
    assert_eq!(out.len(), 1);
    let f = &out[0];
    assert_eq!(f[0], 0x02);
    assert_eq!(f[1..5], hex("02000000")[..]);
    assert_eq!(f[9..], [hex(PCM_WIRE), hex(ADPCM_WIRE)].concat()[..]);
    assert_eq!(f.len(), 9 + 18 + 20);
    // The client's Incoming Data PDU (0x05, header only) announces its Sound Formats PDU; its
    // cbSizeFormatsPacket is the PDU size minus the ExtraData: 9 + 18 + 20 = 47 = 0x2F. Two extra octets follow.
    assert!(h.message(4, &[0x05]).is_empty());
    let mut client = hex("02 02000000 2F000000");
    client.extend(hex(PCM_WIRE));
    client.extend(hex(ADPCM_WIRE));
    client.extend(hex("EE EE"));
    assert!(h.message(4, &client).is_empty());
    assert_eq!(srv.client_version(), Some(2));
    assert_eq!(srv.agreed_formats(), vec![pcm(), adpcm()]);
    assert!(srv.is_ready());

    // 2.2.2.3: 0x03, FramesPerPacket, initialFormat, then the capture format fields; an ExtraFormatData of
    // cbSize octets follows.
    srv.open_capture(480, 1, adpcm()).unwrap();
    assert_eq!(
        h.outgoing(4),
        vec![[hex("03 E0010000 01000000"), hex(ADPCM_WIRE)].concat()]
    );
    // Format Change confirmation (0x07, NewFormat) then the Open Reply (0x04, HRESULT 0).
    assert!(h.message(4, &hex("07 01000000")).is_empty());
    assert!(h.message(4, &hex("04 00000000")).is_empty());
    assert!(srv.is_open());
    assert_eq!(srv.current_format(), Some(1));
    // Incoming Data PDU, then a Data PDU (0x06, the rest is audio).
    h.message(4, &[0x05]);
    h.message(4, &hex("06 11 22 33 44 55"));
    assert_eq!(audio.borrow().as_slice(), &[(1, 2, hex("11 22 33 44 55"))]);

    // 2.2.4.1: the server's Format Change PDU is 0x07 and the new index.
    srv.change_format(0).unwrap();
    assert_eq!(h.outgoing(4), vec![hex("07 00000000")]);
    h.message(4, &hex("07 00000000"));
    assert_eq!(srv.current_format(), Some(0));
    let ev = srv.take_events();
    assert!(ev.contains(&AiEvent::ClientVersion(2)));
    assert!(ev.contains(&AiEvent::FormatsAgreed(2)));
    assert!(ev.contains(&AiEvent::Opened(1)));
    assert!(ev.contains(&AiEvent::FormatChanged(0)));
}

#[test]
fn rdpeai_open_pdu_with_pcm_has_no_extra_octets_and_a_failed_hresult_is_an_open_failure() {
    let srv = AudioInputServer::new(1, vec![pcm()], Box::new(Sink(Rc::default()))).unwrap();
    let mut h = srv.handler();
    assert_eq!(h.open(4), vec![hex("01 01000000")]);
    h.message(4, &hex("01 01000000"));
    let mut client = hex("02 01000000 1B000000");
    client.extend(hex(PCM_WIRE));
    h.message(4, &client);
    srv.open_capture(0x0001_0000, 0, pcm()).unwrap();
    // "If cbSize is 0, this field MUST NOT exist": 1 + 4 + 4 + 18 octets.
    let o = h.outgoing(4);
    assert_eq!(
        o,
        vec![[hex("03 00000100 00000000"), hex(PCM_WIRE)].concat()]
    );
    assert_eq!(o[0].len(), 27);
    // E_FAIL-like HRESULT 0x80004005: the severity bit is set, there is no audio.
    h.message(4, &hex("04 05400080"));
    assert!(!srv.is_open());
    assert!(
        srv.take_events()
            .contains(&AiEvent::OpenFailed(0x8000_4005))
    );
}

// ---------------------------------------------------------------------------------------------------------
// MS-RDPEGT
// ---------------------------------------------------------------------------------------------------------

fn gt_rect(left: i32, top: i32, right: i32, bottom: i32) -> GtRect {
    GtRect {
        left,
        top,
        right,
        bottom,
    }
}

#[test]
fn rdpegt_update_clear_and_region_octets() {
    let srv = GeometryServer::new();
    let mut h = srv.handler();
    assert!(h.open(4).is_empty());

    // Window tracking: cbGeometryData 72 + 32 + 2 x 16 = 136 (0x88), version 1, MappingId, UpdateType 1, Flags 0,
    // TopLevelId, the tracked rectangle (Left, Top, Right, Bottom: 5, 7, 105, 207), the top-level rectangle (-10,
    // -20, 1900, 1000), GeometryType 2, cbGeometryBuffer 64, the RGNDATA (dwSize 32, iType 1, nCount 2, nRgnSize
    // 0, rcBound = the tracked extent 0, 0, 100, 200, the two rectangles) and the Reserved octet.
    srv.update_window(
        0x1122_3344_5566_7788,
        0x0A0B_0C0D,
        gt_rect(5, 7, 105, 207),
        gt_rect(-10, -20, 1900, 1000),
        vec![gt_rect(0, 0, 50, 60), gt_rect(60, 70, 100, 200)],
    )
    .unwrap();
    let want = hex(
        "88000000 01000000 8877665544332211 01000000 00000000 0D0C0B0A00000000 \
         05000000 07000000 69000000 CF000000 \
         F6FFFFFF ECFFFFFF 6C070000 E8030000 \
         02000000 40000000 \
         20000000 01000000 02000000 00000000 00000000 00000000 64000000 C8000000 \
         00000000 00000000 32000000 3C000000 \
         3C000000 46000000 64000000 C8000000 \
         00",
    );
    assert_eq!(want.len(), 137);
    assert_eq!(h.outgoing(4), vec![want]);

    // Arbitrary region: TopLevelId 0, the tracked rectangle 0, 0, width, height.
    srv.update_region(
        3,
        300,
        150,
        gt_rect(0, 0, 1024, 768),
        vec![gt_rect(10, 10, 290, 140)],
    )
    .unwrap();
    let want = hex(
        "78000000 01000000 0300000000000000 01000000 00000000 0000000000000000 \
         00000000 00000000 2C010000 96000000 \
         00000000 00000000 00040000 00030000 \
         02000000 30000000 \
         20000000 01000000 01000000 00000000 00000000 00000000 2C010000 96000000 \
         0A000000 0A000000 22010000 8C000000 \
         00",
    );
    assert_eq!(want.len(), 121);
    assert_eq!(h.outgoing(4), vec![want]);

    // Clear: cbGeometryData 72 (the Reserved octet is not counted, as in the 4.2 dump), UpdateType 2, the rest
    // zero.
    srv.clear(3).unwrap();
    let mut want = hex("48000000 01000000 0300000000000000 02000000");
    want.resize(73, 0);
    assert_eq!(h.outgoing(4), vec![want]);
    assert_eq!(srv.mapping_ids(), vec![0x1122_3344_5566_7788]);
}

// ---------------------------------------------------------------------------------------------------------
// MS-RDPEV
// ---------------------------------------------------------------------------------------------------------

const P: &str = "B0B1B2B3 B4B5B6B7 B8B9BABB BCBDBEBF";

/// A TS_AM_MEDIA_TYPE of 64 octets and a 3-octet format block.
fn ev_media() -> (EvMediaType, Vec<u8>) {
    let mt = EvMediaType {
        major_type: [0x10; 16],
        sub_type: [0x20; 16],
        fixed_size_samples: 1,
        temporal_compression: 0,
        sample_size: 0x0000_0400,
        format_type: [0x30; 16],
        format: vec![1, 2, 3],
    };
    let mut w = Vec::new();
    w.extend_from_slice(&[0x10; 16]);
    w.extend_from_slice(&[0x20; 16]);
    w.extend(hex("01000000 00000000 00040000"));
    w.extend_from_slice(&[0x30; 16]);
    w.extend(hex("03000000 010203"));
    (mt, w)
}

fn guid() -> [u8; 16] {
    hex(P).try_into().unwrap()
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// A server message header: InterfaceId 0 with the PROXY mask 0x40000000, MessageId, FunctionId.
fn proxy(mid: u32, func: u32) -> Vec<u8> {
    let mut v = 0x4000_0000u32.to_le_bytes().to_vec();
    v.extend_from_slice(&mid.to_le_bytes());
    v.extend_from_slice(&func.to_le_bytes());
    v
}

/// The id the server chose for a request: read from the octets sent (the specification asks only for a
/// pair-unique value), asserting what the specification fixes.
fn mid_of(msg: &[u8], iface: u32, func: u32) -> u32 {
    assert_eq!(msg[0..4], iface.to_le_bytes());
    assert_eq!(msg[8..12], func.to_le_bytes());
    u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]])
}

#[test]
fn rdpev_channel_setup_presentation_playback_data_geometry_and_volume() {
    let srv = EvServer::new();
    let mut ctl = srv.control_handler(guid()).unwrap();

    // 2.2.3.1: InterfaceId 2, Mask NONE, FunctionId 0x100, CapabilityValue RIM_CAPABILITY_VERSION_01.
    let o = ctl.open(5);
    assert_eq!(o.len(), 1);
    assert_eq!(o[0][..4], hex("02000000")[..]);
    assert_eq!(o[0][8..], hex("00010000 01000000")[..]);
    let rim_mid = mid_of(&o[0], 2, 0x100);
    // 2.2.3.2: the response repeats InterfaceId and MessageId (Mask NONE), no FunctionId, then CapabilityValue
    // and Result.
    let mut rsp = hex("02000000");
    rsp.extend_from_slice(&rim_mid.to_le_bytes());
    rsp.extend(hex("01000000 00000000"));
    let o = ctl.message(5, &rsp);
    assert_eq!(o.len(), 2);
    // 2.2.5.1.1: SET_CHANNEL_PARAMS 0x101, PresentationId, StreamId 0 for the control channel.
    assert_eq!(o[0][0..4], proxy(0, 0x101)[0..4]);
    assert_eq!(
        o[0][8..],
        cat(&[&hex("01010000"), &guid(), &hex("00000000")])[..]
    );
    // 2.2.5.1.2: EXCHANGE_CAPABILITIES_REQ 0x100, numHostCapabilities, then TSMM_CAPABILITIES (type, length,
    // data): version (type 1) 2, platform (type 2) MF = 1.
    let ecr_mid = mid_of(&o[1], 0x4000_0000, 0x100);
    assert_eq!(
        o[1][12..],
        hex("02000000 01000000 04000000 02000000 02000000 04000000 01000000")[..]
    );
    // 2.2.5.1.3: the response, Mask STUB 0x80000000, the same ids, numClientCapabilities, the array, Result.
    let mut rsp = hex("00000080");
    rsp.extend_from_slice(&ecr_mid.to_le_bytes());
    rsp.extend(hex("01000000 01000000 04000000 03000000 00000000"));
    ctl.message(5, &rsp);
    // The client advertises version 3: 3.2.5.2.2.10 asks for the Set Source Video Rectangle message only
    // from a higher capability (the text says "CapabilityType ... 0x00000003 or a higher number", which
    // reads as the version).
    assert_eq!(srv.client_version(), Some(3));

    // 2.2.5.2.1: ON_NEW_PRESENTATION 0x105, PresentationId, PlatformCookie (DShow = 2).
    srv.new_presentation(guid(), 2, true).unwrap();
    assert_eq!(
        ctl.outgoing(5),
        vec![cat(&[&proxy(0, 0x105), &guid(), &hex("02000000")])]
    );

    // 2.2.5.2.2: CHECK_FORMAT_SUPPORT_REQ 0x108, PlatformCookie, NoRolloverFlags, numMediaType (a byte count),
    // the TS_AM_MEDIA_TYPE.
    let (mt, mt_wire) = ev_media();
    assert_eq!(mt_wire.len(), 67);
    srv.check_format(1, 1, mt.clone()).unwrap();
    let o = ctl.outgoing(5);
    assert_eq!(o.len(), 1);
    let cf_mid = mid_of(&o[0], 0x4000_0000, 0x108);
    assert_eq!(
        o[0][12..],
        cat(&[&hex("01000000 01000000 43000000"), &mt_wire])[..]
    );
    // 2.2.5.2.3: FormatSupported 1, PlatformCookie 2, Result 0.
    let mut rsp = hex("00000080");
    rsp.extend_from_slice(&cf_mid.to_le_bytes());
    rsp.extend(hex("01000000 02000000 00000000"));
    ctl.message(5, &rsp);
    assert!(srv.take_events().contains(&EvEvent::FormatSupport {
        supported: true,
        platform_cookie: 2,
        result: 0
    }));

    // 2.2.5.2.4: ADD_STREAM 0x102, PresentationId, StreamId, numMediaType, the media type.
    srv.add_stream(guid(), 7, mt).unwrap();
    assert_eq!(
        ctl.outgoing(5),
        vec![cat(&[
            &proxy(0, 0x102),
            &guid(),
            &hex("07000000 43000000"),
            &mt_wire
        ])]
    );
    // The stream channel: the same capability exchange, with StreamId 7 in Set Channel Parameters.
    let mut reqs = srv.take_channel_requests();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].stream_id, 7);
    let mut st = reqs.remove(0).handler;
    let o = st.open(6);
    assert_eq!(o.len(), 1);
    let mid = mid_of(&o[0], 2, 0x100);
    let mut rsp = hex("02000000");
    rsp.extend_from_slice(&mid.to_le_bytes());
    rsp.extend(hex("01000000 00000000"));
    let o = st.message(6, &rsp);
    assert_eq!(
        o[0][8..],
        cat(&[&hex("01010000"), &guid(), &hex("07000000")])[..]
    );

    // 2.2.5.2.5: SET_TOPOLOGY_REQ 0x107, PresentationId; 2.2.5.2.6: TopologyReady 1, Result 0.
    srv.set_topology(guid()).unwrap();
    let o = ctl.outgoing(5);
    assert_eq!(o.len(), 1);
    let tp_mid = mid_of(&o[0], 0x4000_0000, 0x107);
    assert_eq!(o[0][12..], guid()[..]);
    assert_eq!(o[0].len(), 28);
    let mut rsp = hex("00000080");
    rsp.extend_from_slice(&tp_mid.to_le_bytes());
    rsp.extend(hex("01000000 00000000"));
    ctl.message(5, &rsp);
    assert!(srv.take_events().contains(&EvEvent::TopologyReady(guid())));

    // 2.2.5.2.10: SET_SOURCE_VIDEO_RECT 0x116, Left, Top, Right, Bottom as IEEE 754 single (0.25, 0.125, 0.75,
    // 1.0).
    srv.set_source_video_rect(guid(), 0.25, 0.125, 0.75, 1.0)
        .unwrap();
    assert_eq!(
        ctl.outgoing(5),
        vec![cat(&[
            &proxy(0, 0x116),
            &guid(),
            &hex("0000803E 0000003E 0000403F 0000803F")
        ])]
    );

    // 2.2.5.5.1: SET_VIDEO_WINDOW 0x104, VideoWindowId, HwndParent (64-bit).
    srv.set_video_window(guid(), 0x0102_0304_0506_0708, 0x1112_1314_1516_1718)
        .unwrap();
    assert_eq!(
        ctl.outgoing(5),
        vec![cat(&[
            &proxy(0, 0x104),
            &guid(),
            &hex("0807060504030201 1817161514131211")
        ])]
    );

    // 2.2.5.3.1: ON_PLAYBACK_STARTED 0x109, PlaybackStartOffset (64-bit), IsSeek.
    srv.playback_started(guid(), 0x0000_0001_0000_0002, true)
        .unwrap();
    assert_eq!(
        ctl.outgoing(5),
        vec![cat(&[
            &proxy(0, 0x109),
            &guid(),
            &hex("0200000001000000 01000000")
        ])]
    );

    // 2.2.5.5.2 with 2.2.11 and 2.2.13: UPDATE_GEOMETRY_INFO 0x114, numGeometryInfo (44 without the padding),
    // the GEOMETRY_INFO, cbVisibleRect, TS_RECTs in the order Top, Left, Bottom, Right.
    srv.update_geometry(
        guid(),
        GeometryInfo {
            video_window_id: 0x0102_0304_0506_0708,
            video_window_state: 0x0000_1001,
            width: 640,
            height: 480,
            left: 10,
            top: 20,
            reserved: 0,
            client_left: 3,
            client_top: 4,
            padding: None,
        },
        vec![EvRect {
            top: 1,
            left: 2,
            bottom: 3,
            right: 4,
        }],
    )
    .unwrap();
    assert_eq!(
        ctl.outgoing(5),
        vec![cat(&[
            &proxy(0, 0x114),
            &guid(),
            &hex("2C000000"),
            &hex(
                "0807060504030201 01100000 80020000 E0010000 0A000000 14000000 0000000000000000 03000000 04000000"
            ),
            &hex("10000000 01000000 02000000 03000000 04000000"),
        ])]
    );

    // 2.2.5.6.1: ON_STREAM_VOLUME 0x10F, NewVolume, bMuted. 2.2.5.6.2: ON_CHANNEL_VOLUME 0x110, ChannelVolume,
    // ChangedChannel.
    srv.stream_volume(guid(), 77, true).unwrap();
    srv.channel_volume(guid(), 55, 2).unwrap();
    assert_eq!(
        ctl.outgoing(5),
        vec![
            cat(&[&proxy(0, 0x10F), &guid(), &hex("4D000000 01000000")]),
            cat(&[&proxy(0, 0x110), &guid(), &hex("37000000 02000000")]),
        ]
    );

    // 2.2.5.3.2 (0x10A), 2.2.5.3.3 (0x10C), 2.2.5.3.5 (0x10D, NewRate single 1.5), 2.2.5.3.4 (0x10B).
    srv.playback_paused(guid()).unwrap();
    srv.playback_restarted(guid()).unwrap();
    srv.playback_rate_changed(guid(), 1.5).unwrap();
    srv.playback_stopped(guid()).unwrap();
    assert_eq!(
        ctl.outgoing(5),
        vec![
            cat(&[&proxy(0, 0x10A), &guid()]),
            cat(&[&proxy(0, 0x10C), &guid()]),
            cat(&[&proxy(0, 0x10D), &guid(), &hex("0000C03F")]),
            cat(&[&proxy(0, 0x10B), &guid()]),
        ]
    );

    // Data streaming on the stream channel: 2.2.5.4.1 SET_ALLOCATOR 0x112 (cBuffers, cbBuffer, cbAlign,
    // cbPrefix), 2.2.5.4.2 NOTIFY_PREROLL 0x113, 2.2.5.4.3 ON_SAMPLE 0x103 (numSample, TS_MM_DATA_SAMPLE),
    // 2.2.5.4.4 ON_FLUSH 0x10E, 2.2.5.4.5 ON_END_OF_STREAM 0x111.
    srv.playback_started(guid(), 0, false).unwrap();
    ctl.outgoing(5);
    srv.set_allocator(guid(), 7, 4, 0x1000, 8, 2).unwrap();
    srv.notify_preroll(guid(), 7).unwrap();
    srv.on_sample(
        guid(),
        7,
        DataSample {
            start_time: 0x1122,
            end_time: -2,
            throttle_duration: 0x3366,
            sample_flags: 0,
            sample_extensions: 0x0000_0101,
            data: vec![9, 8, 7, 6, 5],
        },
    )
    .unwrap();
    srv.flush(guid(), 7).unwrap();
    srv.end_of_stream(guid(), 7).unwrap();
    let mut got = ctl.outgoing(5);
    got.extend(st.outgoing(6));
    let want = [
        cat(&[
            &proxy(0, 0x112),
            &guid(),
            &hex("07000000 04000000 00100000 08000000 02000000"),
        ]),
        cat(&[&proxy(0, 0x113), &guid(), &hex("07000000")]),
        cat(&[
            &proxy(0, 0x103),
            &guid(),
            &hex("07000000 29000000"),
            &hex(
                "2211000000000000 FEFFFFFFFFFFFFFF 6633000000000000 00000000 01010000 05000000 0908070605",
            ),
        ]),
        cat(&[&proxy(0, 0x10E), &guid(), &hex("07000000")]),
        cat(&[&proxy(0, 0x111), &guid(), &hex("07000000")]),
    ];
    for w in &want {
        assert!(got.contains(w), "missing {w:02X?}");
    }
    assert_eq!(got.len(), want.len());

    // 2.2.4.1: PLAYBACK_ACK on the Client Notifications interface: InterfaceId 1 with the PROXY mask, FunctionId
    // 0x100, StreamId, DataDuration, cbData (64-bit).
    st.message(
        6,
        &hex("01000040 00000000 00010000 07000000 6633000000000000 0500000000000000"),
    );
    assert!(srv.take_events().iter().any(|e| matches!(
        e,
        EvEvent::PlaybackAck {
            stream_id: 7,
            data_duration: 0x3366,
            cb_data: 5,
            ..
        }
    )));
    // 2.2.4.2: CLIENT_EVENT_NOTIFICATION 0x101, StreamId, EventId (TSMM_CLIENT_EVENT_ENDOFSTREAM 0x64), cbData,
    // the blob.
    st.message(
        6,
        &hex("01000040 00000000 01010000 07000000 64000000 02000000 AABB"),
    );
    assert!(srv.take_events().iter().any(|e| matches!(
        e,
        EvEvent::ClientEvent {
            stream_id: 7,
            event_id: 0x64,
            ..
        }
    )));

    // 2.2.5.2.8: SHUTDOWN_PRESENTATION_REQ 0x106; 2.2.5.2.9: the response carries a Result only.
    srv.shutdown_presentation(guid()).unwrap();
    let o = ctl.outgoing(5);
    assert_eq!(o.len(), 1);
    let sd_mid = mid_of(&o[0], 0x4000_0000, 0x106);
    assert_eq!(o[0][12..], guid()[..]);
    let mut rsp = hex("00000080");
    rsp.extend_from_slice(&sd_mid.to_le_bytes());
    rsp.extend(hex("00000000"));
    ctl.message(5, &rsp);
    assert!(
        srv.take_events()
            .contains(&EvEvent::PresentationShutDown(guid(), 0))
    );
}

#[test]
fn rdpev_remove_stream_is_function_0x115_with_presentation_and_stream_ids() {
    let srv = EvServer::new();
    let mut ctl = srv.control_handler(guid()).unwrap();
    let o = ctl.open(5);
    let rim_mid = mid_of(&o[0], 2, 0x100);
    let mut rsp = hex("02000000");
    rsp.extend_from_slice(&rim_mid.to_le_bytes());
    rsp.extend(hex("01000000 00000000"));
    ctl.message(5, &rsp);
    srv.new_presentation(guid(), 1, false).unwrap();
    let (mt, _w) = ev_media();
    srv.add_stream(guid(), 9, mt).unwrap();
    ctl.outgoing(5);
    // Whether the driver allows the removal before the topology is its own rule; if it does, the layout is
    // 2.2.5.2.7: REMOVE_STREAM 0x115, PresentationId, StreamId.
    if srv.remove_stream(guid(), 9).is_ok() {
        assert_eq!(
            ctl.outgoing(5),
            vec![cat(&[&proxy(0, 0x115), &guid(), &hex("09000000")])]
        );
    }
}

// ---------------------------------------------------------------------------------------------------------
// MS-RDPEVOR
// ---------------------------------------------------------------------------------------------------------

/// `MFVideoFormat_H264` {34363248-0000-0010-8000-00AA00389B71} in wire order (2.2.1.2).
const H264: &str = "48323634 0000 1000 8000 00AA00389B71";

fn or_up() -> (
    OrServer,
    Box<dyn DvcServerHandler>,
    Box<dyn DvcServerHandler>,
) {
    let srv = OrServer::new();
    let mut c = srv.control_handler().unwrap();
    let mut d = srv.data_handler().unwrap();
    c.open(1);
    d.open(2);
    (srv, c, d)
}

#[test]
fn rdpevor_start_stop_and_data_packets() {
    let (srv, mut c, mut d) = or_up();
    // 2.2.1.2: cbSize (68 + cbExtra), PacketType 1, PresentationId, Version 1, Command 1, FrameRate, bitrate,
    // Reserved, SourceWidth, SourceHeight, ScaledWidth, ScaledHeight, hnsTimestampOffset, GeometryMappingId,
    // VideoSubtypeId, cbExtra, pExtraData.
    let mut p = StartParams::h264(1280, 720);
    p.scaled_width = 640;
    p.scaled_height = 360;
    p.hns_timestamp_offset = 0x0000_0000_1234_5678;
    p.geometry_mapping_id = 0x0000_0102_0304_0506;
    p.extra_data = vec![0x67, 0x42, 0x00];
    let id = srv.start_presentation(p).unwrap();
    let out = c.outgoing(1);
    assert_eq!(out.len(), 1);
    let want = hex(&format!(
        "47000000 01000000 {id:02X} 01 01 00 0000 0000 \
         00050000 D0020000 80020000 68010000 \
         78563412 00000000 0605040302010000 {H264} 03000000 674200"
    ));
    assert_eq!(want.len(), 71);
    assert_eq!(out[0], want);

    // No data before the response (3.3.3).
    assert!(srv.send_sample(&[1], Some(0), 0, true).is_err());
    // 2.2.1.3: cbSize 12, PacketType 2, PresentationId, ResponseFlags 0, ResultFlags 0.
    c.message(1, &hex(&format!("0C000000 02000000 {id:02X} 00 0000")));
    assert!(srv.take_events().contains(&OrEvent::Started(id)));

    // 2.2.1.6: cbSize 40 + cbSample, PacketType 4, PresentationId, Version 1, Flags (HAS_TIMESTAMPS 1 | KEYFRAME
    // 2), Reserved, hnsTimestamp, hnsDuration, CurrentPacketIndex (from 1), PacketsInSample, SampleNumber (from
    // 1), cbSample, pSample.
    let r = srv.send_sample(
        &[0xA1, 0xA2, 0xA3],
        Some(0x0000_0000_0006_C6C7),
        0x1000,
        true,
    );
    assert_eq!(r.unwrap(), Sent::Sent(1));
    let o = d.outgoing(2);
    assert_eq!(o.len(), 1);
    assert_eq!(
        o[0],
        hex(&format!(
            "2B000000 04000000 {id:02X} 01 03 00 C7C6060000000000 0010000000000000 0100 0100 01000000 03000000 A1A2A3"
        ))
    );

    // A client Network Error (2.2.1.4: cbSize 16, type 3, A, B = 1, Reserved, cbData 0) asks for a keyframe,
    // a frame rate override (type 2, a 16-octet TSMM_CLIENT_NOTIFICATION_FRAMERATE_OVERRIDE, Flags 2 and
    // DesiredFrameRate 15) makes the next sample carry NEW_FRAMERATE (4) and, with timestamps, caps the rate.
    c.message(
        1,
        &hex(&format!("10000000 03000000 {id:02X} 01 0000 00000000")),
    );
    c.message(
        1,
        &hex(&format!(
            "20000000 03000000 {id:02X} 02 0000 10000000 02000000 0F000000 00000000 00000000"
        )),
    );
    let ev = srv.take_events();
    assert!(ev.contains(&OrEvent::NetworkError(id)));
    assert!(ev.contains(&OrEvent::FrameRate(Some(15))));
    // 1/15 s = 666,666 hns; 0x0006_C6C7 plus 0x0A2C2A is more than that.
    let r = srv.send_sample(&[0xB1], Some(0x0000_0000_0006_C6C7 + 700_000), 0x20, false);
    assert_eq!(r.unwrap(), Sent::Sent(2));
    let o = d.outgoing(2);
    assert_eq!(o.len(), 1);
    assert_eq!(o[0][8..12], hex(&format!("{id:02X} 01 05 00"))[..]);

    // 2.2.1.2 with the 4.4 dump: Stop is 68 octets, Command 2, the other fields zero.
    srv.stop_presentation().unwrap();
    let mut want = hex(&format!("44000000 01000000 {id:02X} 01 02"));
    want.resize(68, 0);
    assert_eq!(c.outgoing(1), vec![want]);
}

#[test]
fn rdpevor_large_samples_split_into_numbered_packets_of_one_sample_number() {
    let (srv, mut c, mut d) = or_up();
    let id = srv.start_presentation(StartParams::h264(320, 200)).unwrap();
    // A 68-octet request with no extra data, scaled = source.
    let o = c.outgoing(1);
    assert_eq!(o[0].len(), 68);
    assert_eq!(o[0][..8], hex("44000000 01000000")[..]);
    assert_eq!(o[0][12..16], hex("00000000")[..]);
    assert_eq!(o[0][16..32], hex("40010000 C8000000 40010000 C8000000")[..]);
    c.message(1, &hex(&format!("0C000000 02000000 {id:02X} 00 0000")));
    let sample = vec![0x5Au8; 20_000];
    let r = srv.send_sample(&sample, None, 0, false).unwrap();
    assert_eq!(r, Sent::Sent(1));
    let pk = d.outgoing(2);
    assert!(pk.len() >= 2, "a 20,000-octet sample needs several packets");
    let mut total = 0usize;
    for (i, m) in pk.iter().enumerate() {
        let cb = u32::from_le_bytes([m[0], m[1], m[2], m[3]]) as usize;
        assert_eq!(cb, m.len());
        assert_eq!(m[4..8], hex("04000000")[..]);
        // Without a timestamp the HAS_TIMESTAMPS bit is clear.
        assert_eq!(m[10] & 0x01, 0);
        let idx = u16::from_le_bytes([m[28], m[29]]) as usize;
        let of = u16::from_le_bytes([m[30], m[31]]) as usize;
        assert_eq!(idx, i + 1, "CurrentPacketIndex counts from 1");
        assert_eq!(of, pk.len());
        assert_eq!(m[32..36], hex("01000000")[..], "SampleNumber 1 for all");
        let cs = u32::from_le_bytes([m[36], m[37], m[38], m[39]]) as usize;
        assert_eq!(cs + 40, m.len());
        total += cs;
    }
    assert_eq!(total, 20_000);
}
