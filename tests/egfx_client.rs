//! Row `rdp.egfx.client`. The driver is exercised through a real `DvcManager`, with the server's
//! messages built from `egfx::Pdu::encode` (whose layouts `tests/egfx.rs` and `tests/second_reader.rs`
//! pin). MS-RDPEGFX has no annotated dump of a command PDU, so the acknowledgement and advertisement
//! octets asserted here are DERIVED by hand from the field tables of 2.2.1.5, 2.2.2.13, 2.2.2.18 and
//! 2.2.3 (marked so). The one verbatim vector is the `ClearCodec` 4.1.1.2 bitmap stream.

use rdpkit::dvc::{CapsRequest, DvcPdu, Sender, fragment};
use rdpkit::dvc_manager;
use rdpkit::dvc_manager::{DvcLimits, DvcManager};
use rdpkit::egfx::{
    self, CAPS_FLAG_AVC_DISABLED, CAPS_FLAG_AVC420_ENABLED, CAPS_FLAG_SMALL_CACHE, CapSet, CodecId,
    Color32, Pdu, PixelFormat, Point16, Rect16, Segment, SegmentedData, WireToSurface1,
};
use rdpkit::egfx_client::{
    EgfxClient, EgfxConfig, EgfxLimits, Event, OutputRect, PersistentEntry, QueueDepthPolicy,
    WindowMapping,
};

const CHANNEL: u32 = 5;

fn rect(left: u16, top: u16, right: u16, bottom: u16) -> Rect16 {
    Rect16 {
        left,
        top,
        right,
        bottom,
    }
}

fn config() -> EgfxConfig {
    EgfxConfig::new(vec![CapSet::V81(CAPS_FLAG_SMALL_CACHE), CapSet::V10(0)]).unwrap()
}

/// The server wrapper of 2.1: one uncompressed single segment holding the PDUs.
fn wrap(pdus: &[Pdu]) -> Vec<u8> {
    let mut payload = Vec::new();
    for p in pdus {
        payload.extend_from_slice(&p.encode().unwrap());
    }
    SegmentedData::Single(Segment {
        compressed: false,
        data: payload,
    })
    .encode()
    .unwrap()
}

struct Rig {
    manager: DvcManager,
    client: EgfxClient,
}

/// A negotiated manager with the graphics channel open and the advertisement sent; returns the
/// advertisement octets the client produced.
fn rig(cfg: EgfxConfig) -> (Rig, Vec<u8>) {
    let client = EgfxClient::new(cfg);
    let mut manager = DvcManager::new(DvcLimits::default());
    manager
        .register(egfx::CHANNEL_NAME, client.handler())
        .unwrap();
    let caps = DvcPdu::CapsRequest(CapsRequest::V1).encode().unwrap();
    manager.handle(&caps).unwrap();
    let create = DvcPdu::CreateRequest {
        channel_id: CHANNEL,
        priority: 0,
        name: egfx::CHANNEL_NAME.to_vec(),
    }
    .encode()
    .unwrap();
    let rsp = manager.handle(&create).unwrap();
    assert_eq!(
        DvcPdu::decode(&rsp[0], Sender::Client).unwrap(),
        DvcPdu::CreateResponse {
            channel_id: CHANNEL,
            status: 0
        }
    );
    let out = client.take_outgoing();
    assert_eq!(out.len(), 1, "one advertisement");
    let sent = manager.send(CHANNEL, &out[0]).unwrap();
    let DvcPdu::Data { data, .. } = DvcPdu::decode(&sent[0], Sender::Client).unwrap() else {
        panic!("data PDU")
    };
    (Rig { manager, client }, data)
}

impl Rig {
    /// Deliver one channel message from the server; returns the graphics PDUs the client sent back.
    fn serve(&mut self, message: &[u8]) -> Vec<Vec<u8>> {
        let mut replies = Vec::new();
        for pdu in fragment(CHANNEL, message, 1600).unwrap() {
            for r in self.manager.handle(&pdu.encode().unwrap()).unwrap() {
                let DvcPdu::Data { data, .. } = DvcPdu::decode(&r, Sender::Client).unwrap() else {
                    panic!("reply is not a data PDU")
                };
                replies.push(data);
            }
        }
        replies
    }

    fn serve_pdus(&mut self, pdus: &[Pdu]) -> Vec<Vec<u8>> {
        self.serve(&wrap(pdus))
    }

    fn confirm(&mut self, set: CapSet) {
        let r = self.serve_pdus(&[Pdu::CapsConfirm { caps_set: set }]);
        assert_eq!(r.len(), 0);
    }
}

/// A rig with the confirmation accepted and a 64 x 64 output.
fn ready(cfg: EgfxConfig) -> Rig {
    let (mut r, _) = rig(cfg);
    r.confirm(CapSet::V10(CAPS_FLAG_AVC_DISABLED));
    assert!(!r.client.is_failed());
    r.serve_pdus(&[Pdu::ResetGraphics {
        width: 64,
        height: 64,
        monitors: vec![],
    }]);
    let _ = r.client.take_events();
    r
}

fn create(id: u16, w: u16, h: u16) -> Pdu {
    Pdu::CreateSurface {
        surface_id: id,
        width: w,
        height: h,
        pixel_format: PixelFormat::Xrgb8888,
    }
}

/// DERIVED from 2.2.2.13: header (cmd 0x000D, flags 0, length 20), `queueDepth`, `frameId`,
/// `totalFramesDecoded`, all little-endian (2.2).
fn ack_bytes(queue_depth: u32, frame_id: u32, total: u32) -> Vec<u8> {
    let mut v = vec![0x0D, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00];
    v.extend_from_slice(&queue_depth.to_le_bytes());
    v.extend_from_slice(&frame_id.to_le_bytes());
    v.extend_from_slice(&total.to_le_bytes());
    v
}

fn pixel(r: &Rig, id: u16, x: usize, y: usize) -> [u8; 4] {
    r.client
        .with_surface(id, |s| {
            let i = (y * usize::from(s.width) + x) * 4;
            s.bgra[i..i + 4].try_into().unwrap()
        })
        .unwrap()
}

fn out_pixel(r: &Rig, x: usize, y: usize) -> [u8; 4] {
    r.client
        .with_output(|o| {
            let i = (y * o.width as usize + x) * 4;
            o.bgra[i..i + 4].try_into().unwrap()
        })
        .unwrap()
}

// ---- negotiation ----

#[test]
fn negotiates_capabilities_through_a_dvc_manager_end_to_end() {
    let (mut r, advertised) = rig(config());
    // DERIVED from 2.2.2.18, 2.2.1.6, 2.2.3.2 and 2.2.3.3: header (0x0012, 0, length 34), capsSetCount 2,
    // then version, capsDataLength 4 and flags of each set. Version 10 gains AVC_DISABLED (0x20).
    let expected: Vec<u8> = vec![
        0x12, 0x00, 0x00, 0x00, 0x22, 0x00, 0x00, 0x00, // header
        0x02, 0x00, // capsSetCount
        0x05, 0x01, 0x08, 0x00, 0x04, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00,
        0x00, // 8.1, SMALL_CACHE
        0x02, 0x00, 0x0A, 0x00, 0x04, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00,
        0x00, // 10, AVC_DISABLED
    ];
    assert_eq!(advertised, expected);
    assert!(r.manager.is_open(CHANNEL));
    assert_eq!(r.client.confirmed(), None);

    r.confirm(CapSet::V10(CAPS_FLAG_AVC_DISABLED));
    assert_eq!(
        r.client.confirmed(),
        Some(CapSet::V10(CAPS_FLAG_AVC_DISABLED))
    );
    assert_eq!(
        r.client.take_events(),
        vec![Event::CapsConfirmed(CapSet::V10(CAPS_FLAG_AVC_DISABLED))]
    );
    assert!(!r.client.is_failed());
}

#[test]
fn caps_the_caller_chooses_never_claim_avc() {
    // Version 10 and later get AVC_DISABLED, 10.7 also SCALEDMAP_DISABLE; an AVC request is refused.
    let c = EgfxConfig::new(vec![CapSet::V102(0), CapSet::V107(CAPS_FLAG_SMALL_CACHE)]).unwrap();
    assert_eq!(
        c.caps(),
        &[
            CapSet::V102(CAPS_FLAG_AVC_DISABLED),
            CapSet::V107(CAPS_FLAG_SMALL_CACHE | CAPS_FLAG_AVC_DISABLED | 0x80),
        ]
    );
    assert!(EgfxConfig::new(vec![]).is_err());
    assert!(EgfxConfig::new(vec![CapSet::V81(CAPS_FLAG_AVC420_ENABLED)]).is_err());
    assert!(EgfxConfig::new(vec![CapSet::V104(0x40)]).is_err());
    assert!(
        EgfxConfig::new(vec![CapSet::V101]).is_err(),
        "no flag disables AVC"
    );
    assert!(
        EgfxConfig::new(vec![CapSet::V8(0), CapSet::V8(2)]).is_err(),
        "a type MUST NOT appear twice (3.3.5.18)"
    );
    let unknown = CapSet::Unknown {
        version: 0x1234_5678,
        data: vec![],
    };
    assert!(EgfxConfig::new(vec![unknown]).is_err());
}

#[test]
fn a_confirmation_that_does_not_match_the_advertisement_ends_the_driver() {
    let cases: [(CapSet, &str); 4] = [
        (
            CapSet::V103(CAPS_FLAG_AVC_DISABLED),
            "confirmed version was not advertised",
        ),
        (CapSet::V10(0), "confirmation enables AVC"),
        (
            CapSet::V10(CAPS_FLAG_AVC_DISABLED | CAPS_FLAG_SMALL_CACHE),
            "confirmed flags were not advertised",
        ),
        (
            CapSet::Unknown {
                version: 7,
                data: vec![1],
            },
            "confirmed capability set is not listed",
        ),
    ];
    for (set, why) in cases {
        let (mut r, _) = rig(config());
        r.confirm(set);
        assert!(r.client.is_failed(), "{why}");
        assert_eq!(r.client.take_events(), vec![Event::CapsMismatch(why)]);
        assert_eq!(r.client.confirmed(), None);
        // A failed driver answers nothing.
        let end = r.serve_pdus(&[
            Pdu::StartFrame {
                timestamp: 0,
                frame_id: 1,
            },
            Pdu::EndFrame { frame_id: 1 },
        ]);
        assert_eq!(end.len(), 0);
    }
}

#[test]
fn commands_before_the_confirmation_are_ignored_with_an_event() {
    let (mut r, _) = rig(config());
    let a = r.serve_pdus(&[create(1, 8, 8), Pdu::EndFrame { frame_id: 1 }]);
    assert_eq!(a.len(), 0);
    assert_eq!(r.client.surface_ids().len(), 0);
    let ev = r.client.take_events();
    assert_eq!(ev.len(), 2);
    assert!(ev.iter().all(|e| matches!(e, Event::Protocol(_))));
    // A second confirmation after the first is a protocol event, not a change.
    r.confirm(CapSet::V10(CAPS_FLAG_AVC_DISABLED));
    r.confirm(CapSet::V81(CAPS_FLAG_SMALL_CACHE));
    assert_eq!(
        r.client.confirmed(),
        Some(CapSet::V10(CAPS_FLAG_AVC_DISABLED))
    );
}

// ---- a frame ----

#[test]
fn a_frame_with_fill_and_surface_copy_is_painted_and_acknowledged() {
    let mut r = ready(config());
    let fill = Color32 {
        b: 1,
        g: 2,
        r: 3,
        xa: 0,
    };
    let replies = r.serve_pdus(&[
        create(1, 32, 32),
        create(2, 32, 32),
        Pdu::MapSurfaceToOutput {
            surface_id: 1,
            output_origin_x: 0,
            output_origin_y: 0,
        },
        Pdu::MapSurfaceToOutput {
            surface_id: 2,
            output_origin_x: 32,
            output_origin_y: 32,
        },
        Pdu::StartFrame {
            timestamp: 0,
            frame_id: 7,
        },
        Pdu::SolidFill {
            surface_id: 1,
            fill_pixel: fill,
            rects: vec![rect(0, 0, 16, 16)],
        },
        Pdu::SurfaceToSurface {
            surface_id_src: 1,
            surface_id_dest: 2,
            rect_src: rect(0, 0, 16, 16),
            dest_pts: vec![Point16 { x: 4, y: 4 }, Point16 { x: 20, y: 20 }],
        },
        Pdu::EndFrame { frame_id: 7 },
    ]);
    // The only reply is the acknowledgement of frame 7: queueDepth 0, one frame decoded.
    assert_eq!(replies, vec![ack_bytes(0, 7, 1)]);
    assert_eq!(r.client.frames_decoded(), 1);

    assert_eq!(
        pixel(&r, 1, 0, 0),
        [1, 2, 3, 0xFF],
        "XRGB keeps alpha opaque"
    );
    assert_eq!(pixel(&r, 1, 16, 16), [0, 0, 0, 0xFF]);
    assert_eq!(pixel(&r, 2, 4, 4), [1, 2, 3, 0xFF]);
    assert_eq!(pixel(&r, 2, 19, 19), [1, 2, 3, 0xFF]);
    assert_eq!(pixel(&r, 2, 3, 3), [0, 0, 0, 0xFF]);
    assert_eq!(pixel(&r, 2, 20, 20), [1, 2, 3, 0xFF]);

    // 3.3.5.12: the mapped surfaces were copied to the output before the acknowledgement.
    assert_eq!(out_pixel(&r, 0, 0), [1, 2, 3, 0xFF]);
    assert_eq!(out_pixel(&r, 15, 15), [1, 2, 3, 0xFF]);
    assert_eq!(out_pixel(&r, 16, 16), [0, 0, 0, 0xFF]);
    assert_eq!(out_pixel(&r, 36, 36), [1, 2, 3, 0xFF]);
    assert_eq!(out_pixel(&r, 35, 35), [0, 0, 0, 0xFF]);
    let damage = r.client.take_damage();
    assert!(damage.contains(&OutputRect {
        left: 0,
        top: 0,
        right: 32,
        bottom: 32
    }));
    assert_eq!(r.client.take_damage().len(), 0);

    assert!(r.client.take_events().contains(&Event::FrameAcknowledged {
        frame_id: 7,
        queue_depth: 0,
        total_frames_decoded: 1,
        complete: true,
    }));
}

#[test]
fn surface_copy_within_one_surface_reads_before_it_writes() {
    let mut r = ready(config());
    let replies = r.serve_pdus(&[
        create(1, 8, 8),
        Pdu::SolidFill {
            surface_id: 1,
            fill_pixel: Color32 {
                b: 9,
                g: 8,
                r: 7,
                xa: 0,
            },
            rects: vec![rect(0, 0, 4, 8)],
        },
        Pdu::SurfaceToSurface {
            surface_id_src: 1,
            surface_id_dest: 1,
            rect_src: rect(0, 0, 4, 8),
            dest_pts: vec![Point16 { x: 2, y: 0 }],
        },
    ]);
    assert!(replies.is_empty(), "no end-frame, no acknowledgement");
    assert_eq!(pixel(&r, 1, 5, 7), [9, 8, 7, 0xFF]);
    assert_eq!(pixel(&r, 1, 6, 7), [0, 0, 0, 0xFF]);
}

#[test]
fn the_bitmap_cache_round_trips_and_evicts() {
    let mut r = ready(config());
    r.serve_pdus(&[
        create(1, 8, 8),
        Pdu::SolidFill {
            surface_id: 1,
            fill_pixel: Color32 {
                b: 5,
                g: 6,
                r: 7,
                xa: 0,
            },
            rects: vec![rect(0, 0, 2, 2)],
        },
        Pdu::SurfaceToCache {
            surface_id: 1,
            cache_key: 0x1122_3344_5566_7788,
            cache_slot: 1,
            rect_src: rect(0, 0, 2, 2),
        },
        Pdu::CacheToSurface {
            cache_slot: 1,
            surface_id: 1,
            dest_pts: vec![Point16 { x: 6, y: 6 }],
        },
    ]);
    assert_eq!(pixel(&r, 1, 6, 6), [5, 6, 7, 0xFF]);
    assert_eq!(pixel(&r, 1, 7, 7), [5, 6, 7, 0xFF]);
    let _ = r.client.take_events();
    r.serve_pdus(&[
        Pdu::EvictCacheEntry { cache_slot: 1 },
        Pdu::CacheToSurface {
            cache_slot: 1,
            surface_id: 1,
            dest_pts: vec![Point16 { x: 0, y: 4 }],
        },
    ]);
    assert_eq!(
        pixel(&r, 1, 0, 4),
        [0, 0, 0, 0xFF],
        "evicted slot paints nothing"
    );
    assert!(
        r.client
            .take_events()
            .contains(&Event::Dropped("cache slot is empty"))
    );
    // Slot 0 does not exist (the cache is one-based, 3.3.1.4).
    r.serve_pdus(&[Pdu::SurfaceToCache {
        surface_id: 1,
        cache_key: 0,
        cache_slot: 0,
        rect_src: rect(0, 0, 1, 1),
    }]);
    assert!(
        r.client
            .take_events()
            .contains(&Event::Dropped("cache slot out of range"))
    );
}

#[test]
fn delete_surface_and_reset_graphics() {
    let mut r = ready(config());
    r.serve_pdus(&[
        create(1, 16, 16),
        Pdu::MapSurfaceToOutput {
            surface_id: 1,
            output_origin_x: 0,
            output_origin_y: 0,
        },
        Pdu::SolidFill {
            surface_id: 1,
            fill_pixel: Color32 {
                b: 1,
                g: 1,
                r: 1,
                xa: 0,
            },
            rects: vec![rect(0, 0, 16, 16)],
        },
        Pdu::StartFrame {
            timestamp: 0,
            frame_id: 1,
        },
        Pdu::EndFrame { frame_id: 1 },
    ]);
    assert_eq!(out_pixel(&r, 3, 3), [1, 1, 1, 0xFF]);
    // The reset resizes the buffer and the next frame copies the surfaces again (3.3.5.14, 3.3.5.12).
    r.serve_pdus(&[Pdu::ResetGraphics {
        width: 100,
        height: 50,
        monitors: vec![],
    }]);
    assert_eq!(
        r.client.with_output(|o| (o.width, o.height)),
        Some((100, 50))
    );
    assert_eq!(
        out_pixel(&r, 3, 3),
        [0, 0, 0, 0xFF],
        "cleared by the resize"
    );
    r.serve_pdus(&[
        Pdu::StartFrame {
            timestamp: 0,
            frame_id: 2,
        },
        Pdu::EndFrame { frame_id: 2 },
    ]);
    assert_eq!(out_pixel(&r, 3, 3), [1, 1, 1, 0xFF]);
    r.serve_pdus(&[Pdu::DeleteSurface { surface_id: 1 }]);
    assert_eq!(r.client.surface_ids().len(), 0);
    assert_eq!(r.client.with_surface(1, |_| ()), None);
}

// ---- pixels from codecs ----

#[test]
fn uncompressed_bitmaps_paint_rgb_and_keep_alpha_rules() {
    let mut r = ready(config());
    let mut data = Vec::new();
    for i in 0..6u8 {
        data.extend_from_slice(&[i, i + 1, i + 2, 0x00]);
    }
    r.serve_pdus(&[
        create(1, 8, 8),
        Pdu::WireToSurface1(WireToSurface1 {
            surface_id: 1,
            codec: CodecId::Uncompressed,
            pixel_format: PixelFormat::Argb8888,
            dest_rect: rect(1, 1, 4, 3),
            bitmap_data: data,
        }),
    ]);
    assert_eq!(pixel(&r, 1, 1, 1), [0, 1, 2, 0xFF]);
    assert_eq!(pixel(&r, 1, 3, 2), [5, 6, 7, 0xFF]);
    assert_eq!(pixel(&r, 1, 4, 2), [0, 0, 0, 0xFF]);
    // A wrong length is skipped as malformed and the frame is then not complete.
    let _ = r.client.take_events();
    r.serve_pdus(&[Pdu::WireToSurface1(WireToSurface1 {
        surface_id: 1,
        codec: CodecId::Uncompressed,
        pixel_format: PixelFormat::Xrgb8888,
        dest_rect: rect(0, 0, 4, 4),
        bitmap_data: vec![1, 2, 3],
    })]);
    assert!(
        r.client
            .take_events()
            .contains(&Event::Malformed("uncompressed bitmap"))
    );
}

/// MS-RDPEGFX 4.1.1.2, verbatim (also `tests/clearcodec.rs`): a 78 x 17 stream.
const CLEARCODEC_EXAMPLE_2: [u8; 144] = [
    0x00, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x82, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x4e, 0x00, 0x11, 0x00, 0x75, 0x00, 0x00, 0x00, 0x02, 0x0e, 0xff, 0xff, 0xff, 0x00,
    0x00, 0x00, 0xdb, 0xff, 0xff, 0x00, 0x3a, 0x90, 0xff, 0xb6, 0x66, 0x66, 0xb6, 0xff, 0xb6, 0x66,
    0x00, 0x90, 0xdb, 0xff, 0x00, 0x00, 0x3a, 0xdb, 0x90, 0x3a, 0x3a, 0x90, 0xdb, 0x66, 0x00, 0x00,
    0xff, 0xff, 0xb6, 0x64, 0x64, 0x64, 0x11, 0x04, 0x11, 0x4c, 0x11, 0x4c, 0x11, 0x4c, 0x11, 0x4c,
    0x11, 0x4c, 0x00, 0x47, 0x13, 0x00, 0x01, 0x01, 0x04, 0x00, 0x01, 0x00, 0x00, 0x47, 0x16, 0x00,
    0x11, 0x02, 0x00, 0x47, 0x29, 0x00, 0x11, 0x01, 0x00, 0x49, 0x0a, 0x00, 0x01, 0x00, 0x04, 0x00,
    0x01, 0x00, 0x00, 0x4a, 0x0a, 0x00, 0x09, 0x00, 0x01, 0x00, 0x00, 0x47, 0x05, 0x00, 0x01, 0x01,
    0x1c, 0x00, 0x01, 0x00, 0x11, 0x4c, 0x11, 0x4c, 0x11, 0x4c, 0x00, 0x47, 0x0d, 0x4d, 0x00, 0x4d,
];

#[test]
fn clearcodec_paints_the_specification_example_and_a_frame_is_complete() {
    let mut r = ready(config());
    let replies = r.serve_pdus(&[
        create(1, 100, 20),
        Pdu::StartFrame {
            timestamp: 0,
            frame_id: 3,
        },
        Pdu::WireToSurface1(WireToSurface1 {
            surface_id: 1,
            codec: CodecId::ClearCodec,
            pixel_format: PixelFormat::Xrgb8888,
            dest_rect: rect(10, 2, 88, 19),
            bitmap_data: CLEARCODEC_EXAMPLE_2.to_vec(),
        }),
        Pdu::EndFrame { frame_id: 3 },
    ]);
    // Same pixels as `clearcodec::example_2_rlex_subcodec_fills_the_bitmap`, offset by (10, 2).
    for x in 0..5 {
        assert_eq!(pixel(&r, 1, 10 + x, 2), [0xFF, 0xFF, 0xFF, 0xFF]);
    }
    assert_eq!(pixel(&r, 1, 15, 2), [0, 0, 0, 0xFF]);
    assert_eq!(pixel(&r, 1, 9, 2), [0, 0, 0, 0xFF], "outside the rectangle");
    assert_eq!(replies, vec![ack_bytes(0, 3, 1)]);
}

// ---- what is not decoded is said, not painted ----

#[test]
fn undecoded_codecs_are_events_and_the_frame_says_so() {
    let mut r = ready(config());
    let replies = r.serve_pdus(&[
        create(1, 16, 16),
        Pdu::StartFrame {
            timestamp: 0,
            frame_id: 9,
        },
        Pdu::WireToSurface1(WireToSurface1 {
            surface_id: 1,
            codec: CodecId::Avc420,
            pixel_format: PixelFormat::Xrgb8888,
            dest_rect: rect(0, 0, 16, 16),
            bitmap_data: vec![1, 2, 3],
        }),
        Pdu::WireToSurface1(WireToSurface1 {
            surface_id: 1,
            codec: CodecId::Alpha,
            pixel_format: PixelFormat::Xrgb8888,
            dest_rect: rect(0, 0, 16, 16),
            bitmap_data: vec![1, 2, 3],
        }),
        Pdu::EndFrame { frame_id: 9 },
    ]);
    // Acknowledged (the server would stall otherwise) but not counted as decoded.
    assert_eq!(replies, vec![ack_bytes(0, 9, 0)]);
    assert_eq!(r.client.frames_decoded(), 0);
    assert_eq!(pixel(&r, 1, 0, 0), [0, 0, 0, 0xFF]);
    let ev = r.client.take_events();
    assert!(ev.contains(&Event::Unsupported {
        surface_id: Some(1),
        codec: Some(CodecId::Avc420),
        what: "AVC codec"
    }));
    assert!(ev.contains(&Event::Unsupported {
        surface_id: Some(1),
        codec: Some(CodecId::Alpha),
        what: "alpha codec"
    }));
    assert!(ev.contains(&Event::FrameAcknowledged {
        frame_id: 9,
        queue_depth: 0,
        total_frames_decoded: 0,
        complete: false
    }));
}

#[test]
fn a_caller_can_refuse_to_acknowledge_undecoded_frames() {
    let mut r = ready(config().with_ack_undecoded(false));
    let replies = r.serve_pdus(&[
        create(1, 16, 16),
        Pdu::StartFrame {
            timestamp: 0,
            frame_id: 1,
        },
        Pdu::WireToSurface1(WireToSurface1 {
            surface_id: 1,
            codec: CodecId::Alpha,
            pixel_format: PixelFormat::Xrgb8888,
            dest_rect: rect(0, 0, 4, 4),
            bitmap_data: vec![],
        }),
        Pdu::EndFrame { frame_id: 1 },
        // The next frame is complete and is acknowledged.
        Pdu::StartFrame {
            timestamp: 0,
            frame_id: 2,
        },
        Pdu::EndFrame { frame_id: 2 },
    ]);
    assert_eq!(replies, vec![ack_bytes(0, 2, 1)]);
    assert!(
        r.client
            .take_events()
            .contains(&Event::FrameNotAcknowledged {
                frame_id: 1,
                reason: "frame holds an undecoded command"
            })
    );
}

#[test]
fn unknown_commands_and_codecs_are_skipped_without_losing_the_rest() {
    let mut r = ready(config());
    // cmdId 0x0014 is unassigned (2.2.1.5); codec id 0x0042 is not listed. Each is a whole PDU.
    let mut payload = vec![0x14, 0x00, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x00, 0xAA, 0xBB];
    let mut wtos = Pdu::WireToSurface1(WireToSurface1 {
        surface_id: 1,
        codec: CodecId::Uncompressed,
        pixel_format: PixelFormat::Xrgb8888,
        dest_rect: rect(0, 0, 1, 1),
        bitmap_data: vec![0; 4],
    })
    .encode()
    .unwrap();
    wtos[10] = 0x42; // codecId low octet: header 8, surfaceId 2, codecId at 10
    payload.extend_from_slice(&wtos);
    payload.extend_from_slice(
        &Pdu::StartFrame {
            timestamp: 0,
            frame_id: 1,
        }
        .encode()
        .unwrap(),
    );
    payload.extend_from_slice(&Pdu::EndFrame { frame_id: 1 }.encode().unwrap());
    let msg = SegmentedData::Single(Segment {
        compressed: false,
        data: payload,
    })
    .encode()
    .unwrap();
    let replies = r.serve(&msg);
    assert_eq!(replies, vec![ack_bytes(0, 1, 1)]);
    assert!(!r.client.is_failed());
    let ev = r.client.take_events();
    assert!(ev.iter().any(|e| matches!(
        e,
        Event::Unsupported {
            what: "graphics command id",
            ..
        }
    )));
    assert!(ev.iter().any(|e| matches!(
        e,
        Event::Unsupported {
            what: "codec id",
            ..
        }
    )));
}

// ---- queueDepth policy ----

#[test]
fn queue_depth_policies() {
    let frame = |id: u32| {
        [
            Pdu::StartFrame {
                timestamp: 0,
                frame_id: id,
            },
            Pdu::EndFrame { frame_id: id },
        ]
    };
    // Fixed: sent verbatim, but 0xFFFFFFFF would suspend, so it is clamped.
    let mut r = ready(config().with_queue_depth(QueueDepthPolicy::Fixed(1234)));
    assert_eq!(r.serve_pdus(&frame(1)), vec![ack_bytes(1234, 1, 1)]);
    r.client
        .set_queue_depth_policy(QueueDepthPolicy::Fixed(u32::MAX));
    assert_eq!(r.serve_pdus(&frame(2)), vec![ack_bytes(0xFFFF_FFFE, 2, 2)]);

    // Pending: the octets of the message after the end-frame (here the whole second frame: start-frame
    // is 8 + 8 octets, end-frame 8 + 4, 28 in all).
    let mut r = ready(config().with_queue_depth(QueueDepthPolicy::PendingBytes));
    let [s1, e1] = frame(1);
    let [s2, e2] = frame(2);
    let replies = r.serve_pdus(&[s1, e1, s2, e2]);
    assert_eq!(replies, vec![ack_bytes(28, 1, 1), ack_bytes(0, 2, 2)]);

    // Suspend: one acknowledgement with 0xFFFFFFFF, then none until the policy changes
    // (2.2.2.13 lets the client opt back in with an acknowledgement of an end-frame).
    let mut r = ready(config().with_queue_depth(QueueDepthPolicy::Suspend));
    assert_eq!(r.serve_pdus(&frame(1)), vec![ack_bytes(u32::MAX, 1, 1)]);
    assert_eq!(r.serve_pdus(&frame(2)).len(), 0);
    assert_eq!(r.serve_pdus(&frame(3)).len(), 0);
    r.client
        .set_queue_depth_policy(QueueDepthPolicy::Unavailable);
    assert_eq!(r.serve_pdus(&frame(4)), vec![ack_bytes(0, 4, 4)]);
    assert_eq!(r.client.frames_decoded(), 4);
}

#[test]
fn a_frame_outside_its_brackets_is_tolerated_and_acknowledged_by_its_end_frame_id() {
    let mut r = ready(config());
    let replies = r.serve_pdus(&[
        Pdu::StartFrame {
            timestamp: 0,
            frame_id: 1,
        },
        Pdu::EndFrame { frame_id: 2 },
        Pdu::EndFrame { frame_id: 3 },
    ]);
    assert_eq!(replies, vec![ack_bytes(0, 2, 1), ack_bytes(0, 3, 2)]);
    let protocol = r
        .client
        .take_events()
        .iter()
        .filter(|e| matches!(e, Event::Protocol(_)))
        .count();
    assert_eq!(protocol, 2);
}

// ---- bounds ----

#[test]
fn caps_on_surfaces_cache_events_and_messages_hold() {
    let limits = EgfxLimits {
        max_surfaces: 2,
        max_surface_bytes: 8 * 8 * 4 * 2,
        max_cache_bytes: 16 * 4,
        max_events: 3,
        max_message_bytes: 4096,
        max_work_pixels: 100,
        ..EgfxLimits::default()
    };
    let mut r = ready(config().with_limits(limits));
    r.serve_pdus(&[create(1, 8, 8), create(2, 8, 8), create(3, 8, 8)]);
    assert_eq!(
        r.client.surface_ids(),
        vec![1, 2],
        "the third is above the count cap"
    );
    r.serve_pdus(&[Pdu::DeleteSurface { surface_id: 2 }, create(4, 9, 8)]);
    assert_eq!(
        r.client.surface_ids(),
        vec![1],
        "9 x 8 is above the byte cap with surface 1 held"
    );
    // A cache entry above the cache size is refused.
    let _ = r.client.take_events();
    r.serve_pdus(&[Pdu::SurfaceToCache {
        surface_id: 1,
        cache_key: 0,
        cache_slot: 1,
        rect_src: rect(0, 0, 8, 8),
    }]);
    assert!(
        r.client
            .take_events()
            .contains(&Event::Dropped("bitmap cache above its size"))
    );
    // The work budget refuses a fill larger than it.
    r.serve_pdus(&[Pdu::SolidFill {
        surface_id: 1,
        fill_pixel: Color32 {
            b: 1,
            g: 1,
            r: 1,
            xa: 0,
        },
        rects: vec![rect(0, 0, 8, 8), rect(0, 0, 8, 8)],
    }]);
    assert_eq!(pixel(&r, 1, 0, 0), [0, 0, 0, 0xFF]);
    // The event queue keeps the newest three.
    for _ in 0..10 {
        r.serve_pdus(&[Pdu::DeleteSurface { surface_id: 77 }]);
    }
    assert_eq!(r.client.take_events().len(), 3);
    // A message whose declared size is above the bound ends the driver.
    let big = SegmentedData::Multipart {
        uncompressed_size: 1 << 30,
        segments: vec![Segment {
            compressed: false,
            data: vec![0; 8],
        }],
    }
    .encode()
    .unwrap();
    r.serve(&big);
    assert!(r.client.is_failed());
}

#[test]
fn a_reset_above_the_output_cap_is_refused_and_the_old_output_stays() {
    let mut r = ready(config().with_limits(EgfxLimits {
        max_output_bytes: 64 * 64 * 4,
        ..EgfxLimits::default()
    }));
    r.serve_pdus(&[Pdu::ResetGraphics {
        width: 65,
        height: 64,
        monitors: vec![],
    }]);
    assert_eq!(
        r.client.with_output(|o| (o.width, o.height)),
        Some((64, 64))
    );
    assert!(
        r.client
            .take_events()
            .contains(&Event::Dropped("graphics reset size"))
    );
}

// ---- channel lifecycle ----

#[test]
fn closing_the_channel_drops_state_and_a_second_channel_is_refused() {
    let mut r = ready(config());
    r.serve_pdus(&[create(1, 4, 4)]);
    assert_eq!(r.client.surface_ids().len(), 1);
    // A second create for the same name while the first is open: the driver refuses.
    let again = DvcPdu::CreateRequest {
        channel_id: 6,
        priority: 0,
        name: egfx::CHANNEL_NAME.to_vec(),
    }
    .encode()
    .unwrap();
    let rsp = r.manager.handle(&again).unwrap();
    assert_eq!(
        DvcPdu::decode(&rsp[0], Sender::Client).unwrap(),
        DvcPdu::CreateResponse {
            channel_id: 6,
            status: dvc_manager::CREATE_STATUS_FAILED
        }
    );
    r.manager.close(CHANNEL).unwrap();
    assert_eq!(r.client.surface_ids().len(), 0);
    assert_eq!(r.client.confirmed(), None);
    // The channel can be opened again and advertises again.
    let create = DvcPdu::CreateRequest {
        channel_id: 8,
        priority: 0,
        name: egfx::CHANNEL_NAME.to_vec(),
    }
    .encode()
    .unwrap();
    r.manager.handle(&create).unwrap();
    assert_eq!(r.client.take_outgoing().len(), 1);
}

// ---- malformed input ----

fn xorshift(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

#[test]
fn malformed_input_never_panics() {
    let valid = wrap(&[
        create(1, 8, 8),
        Pdu::MapSurfaceToOutput {
            surface_id: 1,
            output_origin_x: 2,
            output_origin_y: 2,
        },
        Pdu::StartFrame {
            timestamp: 1,
            frame_id: 1,
        },
        Pdu::SolidFill {
            surface_id: 1,
            fill_pixel: Color32 {
                b: 1,
                g: 2,
                r: 3,
                xa: 4,
            },
            rects: vec![rect(0, 0, 4, 4)],
        },
        Pdu::SurfaceToSurface {
            surface_id_src: 1,
            surface_id_dest: 1,
            rect_src: rect(0, 0, 4, 4),
            dest_pts: vec![Point16 { x: 4, y: 4 }],
        },
        Pdu::SurfaceToCache {
            surface_id: 1,
            cache_key: 1,
            cache_slot: 1,
            rect_src: rect(0, 0, 2, 2),
        },
        Pdu::CacheToSurface {
            cache_slot: 1,
            surface_id: 1,
            dest_pts: vec![Point16 { x: 0, y: 6 }],
        },
        Pdu::WireToSurface2 {
            surface_id: 1,
            codec_context_id: 1,
            pixel_format: PixelFormat::Xrgb8888,
            bitmap_data: vec![0xC0, 0xCC, 6, 0, 0, 0],
        },
        Pdu::EndFrame { frame_id: 1 },
    ]);
    let run = |msg: &[u8]| {
        let mut r = ready(config());
        let _ = r.client.take_events();
        // Straight into the driver's handler through the manager would reject bad DVC framing;
        // here the DVC framing is valid and the graphics payload is what varies.
        for pdu in fragment(CHANNEL, msg, 1600).unwrap() {
            let _ = r.manager.handle(&pdu.encode().unwrap());
        }
        let _ = r.client.take_events();
        let _ = r.client.take_damage();
    };
    run(&valid);
    for cut in 0..valid.len() {
        run(&valid[..cut]);
    }
    for i in 0..valid.len() {
        for flip in [0x01u8, 0x80, 0xFF] {
            let mut m = valid.clone();
            m[i] ^= flip;
            run(&m);
        }
    }
    let mut s = 0x9E37_79B9_7F4A_7C15u64;
    for _ in 0..300 {
        let n = (xorshift(&mut s) % 200) as usize;
        let mut m: Vec<u8> = (0..n).map(|_| xorshift(&mut s).to_le_bytes()[0]).collect();
        if !m.is_empty() && xorshift(&mut s) % 2 == 0 {
            m[0] = 0xE0;
        }
        if m.len() > 1 && m[0] == 0xE0 {
            m[1] = 0x04;
        }
        run(&m);
    }
}

#[test]
fn a_framing_error_in_the_graphics_stream_ends_the_driver() {
    let mut r = ready(config());
    // A header claiming more octets than the message holds.
    let msg = SegmentedData::Single(Segment {
        compressed: false,
        data: vec![0x01, 0x00, 0x00, 0x00, 0xFF, 0x00, 0x00, 0x00, 0x00],
    })
    .encode()
    .unwrap();
    r.serve(&msg);
    assert!(r.client.is_failed());
    assert!(
        r.client
            .take_events()
            .contains(&Event::Failed("graphics PDU framing"))
    );
}

#[test]
fn debug_output_shows_no_pixels() {
    let mut r = ready(config());
    r.serve_pdus(&[create(1, 4, 4)]);
    let text = format!("{:?}", r.client);
    assert!(text.contains("EgfxDriver"));
    assert!(text.len() < 400);
}

// ---- stubs for what stays open ----

/// A planar rectangle through `WIRE_TO_SURFACE_PDU_1`. The stream is the uncompressed form of
/// MS-RDPEGDI 2.2.2.5.1 built by hand (header octet 0x20: no alpha plane, no RLE, no color loss; then
/// the red, green and blue planes; then one pad octet), 2 by 2. Stream row 0 is the TOP row on this path: a
/// Windows Server 2025 sent graphics pipeline planar rectangles top-down (captured 2026-12-05, the picture was
/// upside down when flipped and exact when not, `docs/notes/live-pixels.md`), unlike the Bitmap Update path.
#[test]
fn planar_wire_to_surface_paints_the_surface() {
    let mut r = ready(config());
    let stream = vec![
        0x20, // FormatHeader: NA
        10, 20, 30, 40, // red, rows in stream order
        1, 2, 3, 4, // green
        5, 6, 7, 8,    // blue
        0x00, // pad
    ];
    let replies = r.serve_pdus(&[
        create(1, 8, 8),
        Pdu::StartFrame {
            timestamp: 0,
            frame_id: 4,
        },
        Pdu::WireToSurface1(WireToSurface1 {
            surface_id: 1,
            codec: CodecId::Planar,
            pixel_format: PixelFormat::Argb8888,
            dest_rect: rect(1, 1, 3, 3),
            bitmap_data: stream.clone(),
        }),
        Pdu::EndFrame { frame_id: 4 },
    ]);
    // Surface pixels are B, G, R, A. The top row is the stream's first row.
    assert_eq!(pixel(&r, 1, 1, 1), [5, 1, 10, 0xFF]);
    assert_eq!(pixel(&r, 1, 2, 1), [6, 2, 20, 0xFF]);
    assert_eq!(pixel(&r, 1, 1, 2), [7, 3, 30, 0xFF]);
    assert_eq!(pixel(&r, 1, 2, 2), [8, 4, 40, 0xFF]);
    assert_eq!(pixel(&r, 1, 0, 0), [0, 0, 0, 0xFF], "outside the rectangle");
    // Every command applied: the frame is complete.
    assert_eq!(replies, vec![ack_bytes(0, 4, 1)]);
    // A stream with an octet too many is dropped, the surface stays and the frame is not complete.
    let _ = r.client.take_events();
    let mut bad = stream;
    bad.push(0);
    r.serve_pdus(&[Pdu::WireToSurface1(WireToSurface1 {
        surface_id: 1,
        codec: CodecId::Planar,
        pixel_format: PixelFormat::Argb8888,
        dest_rect: rect(4, 4, 6, 6),
        bitmap_data: bad,
    })]);
    assert!(
        r.client
            .take_events()
            .contains(&Event::Dropped("planar stream"))
    );
    assert_eq!(pixel(&r, 1, 4, 4), [0, 0, 0, 0xFF]);
}

// ---- RemoteFX Progressive through the pipeline ----
//
// The streams are built by hand from the field tables of MS-RDPEGFX 2.2.4.2.1 (DERIVED; the
// specification has no wire dump of a progressive stream). The zero-coefficient tile is the neutral
// grey, the one pixel value `tests/progressive.rs` pins; the tests below check where the driver puts
// it and what it keeps per context, not what a peer's pixels would be (that stays a live-peer question,
// `docs/notes/progressive.md`).

fn pblock(ty: u16, body: &[u8]) -> Vec<u8> {
    let mut v = ty.to_le_bytes().to_vec();
    v.extend_from_slice(&u32::try_from(body.len() + 6).unwrap().to_le_bytes());
    v.extend_from_slice(body);
    v
}

fn pframe_begin() -> Vec<u8> {
    let mut b = 0u32.to_le_bytes().to_vec();
    b.extend_from_slice(&1u16.to_le_bytes());
    pblock(0xCCC1, &b)
}

fn pframe_end() -> Vec<u8> {
    pblock(0xCCC2, &[])
}

fn plen(d: &[u8]) -> [u8; 2] {
    u16::try_from(d.len()).unwrap().to_le_bytes()
}

fn ptile_head(x: u16, y: u16) -> Vec<u8> {
    let mut v = vec![0, 0, 0];
    v.extend_from_slice(&x.to_le_bytes());
    v.extend_from_slice(&y.to_le_bytes());
    v
}

/// A first-pass tile of zero coefficients at progressive quality index `quality`.
fn ptile_first(x: u16, y: u16, quality: u8) -> Vec<u8> {
    let d = [0u8; 64];
    let mut b = ptile_head(x, y);
    b.push(0);
    b.push(quality);
    for _ in 0..3 {
        b.extend_from_slice(&plen(&d));
    }
    b.extend_from_slice(&[0, 0]);
    for _ in 0..3 {
        b.extend_from_slice(&d);
    }
    pblock(0xCCC6, &b)
}

/// An upgrade tile: zero SRL data and 24 octets of raw bits (3 bits for each of 64 LL elements) per component.
fn ptile_upgrade(x: u16, y: u16, quality: u8) -> Vec<u8> {
    let srl = [0u8; 64];
    let raw = [0xB6u8, 0xDB, 0x6D].repeat(8);
    let mut b = ptile_head(x, y);
    b.push(quality);
    for _ in 0..3 {
        b.extend_from_slice(&plen(&srl));
        b.extend_from_slice(&plen(&raw));
    }
    for _ in 0..3 {
        b.extend_from_slice(&srl);
        b.extend_from_slice(&raw);
    }
    pblock(0xCCC7, &b)
}

/// A region with one quantisation table, progressive tables for bit position 3 and 0, and `tiles`.
fn pregion(rects: &[[u16; 4]], tiles: &[Vec<u8>]) -> Vec<u8> {
    let mut b = vec![0x40];
    b.extend_from_slice(&u16::try_from(rects.len()).unwrap().to_le_bytes());
    b.extend_from_slice(&[1, 2, 0]);
    b.extend_from_slice(&u16::try_from(tiles.len()).unwrap().to_le_bytes());
    let tb: Vec<u8> = tiles.concat();
    b.extend_from_slice(&u32::try_from(tb.len()).unwrap().to_le_bytes());
    for r in rects {
        for v in r {
            b.extend_from_slice(&v.to_le_bytes());
        }
    }
    b.extend_from_slice(&[0x66; 5]);
    for (q, n) in [(10u8, 3u8), (100, 0)] {
        b.push(q);
        b.extend_from_slice(&[n | (n << 4); 15]);
    }
    b.extend_from_slice(&tb);
    pblock(0xCCC4, &b)
}

/// A stream with one frame holding `regions`.
fn pstream(regions: &[Vec<u8>]) -> Vec<u8> {
    let mut s = pframe_begin();
    for r in regions {
        s.extend_from_slice(r);
    }
    s.extend(pframe_end());
    s
}

fn wire2(surface: u16, ctx: u32, stream: Vec<u8>) -> Pdu {
    Pdu::WireToSurface2 {
        surface_id: surface,
        codec_context_id: ctx,
        pixel_format: PixelFormat::Xrgb8888,
        bitmap_data: stream,
    }
}

fn blue_fill(surface: u16, w: u16, h: u16) -> Pdu {
    Pdu::SolidFill {
        surface_id: surface,
        fill_pixel: Color32 {
            b: 0xFF,
            g: 0,
            r: 0,
            xa: 0xFF,
        },
        rects: vec![rect(0, 0, w, h)],
    }
}

const GREY: [u8; 4] = [0x80, 0x80, 0x80, 0xFF];
const BLUE: [u8; 4] = [0xFF, 0, 0, 0xFF];

#[test]
fn progressive_tiles_are_painted_only_inside_the_region_rectangles() {
    let mut r = ready(config());
    r.serve_pdus(&[create(1, 128, 64), blue_fill(1, 128, 64)]);
    let _ = r.client.take_events();
    // Tile (0, 0) is coded for 64 x 64 pixels but the region is the rectangle x 10..30, y 5..20: the
    // tile "carries compressed information for pixels outside of the region" (2.2.4.2.1.5) and those
    // must not reach the surface. Tile (1, 0) lies wholly outside every rectangle.
    let stream = pstream(&[pregion(
        &[[10, 5, 20, 15]],
        &[ptile_first(0, 0, 255), ptile_first(1, 0, 255)],
    )]);
    r.serve_pdus(&[wire2(1, 1, stream)]);
    for (x, y, want) in [
        (10, 5, GREY),
        (29, 19, GREY),
        (20, 10, GREY),
        (9, 5, BLUE),
        (10, 4, BLUE),
        (30, 10, BLUE),
        (29, 20, BLUE),
        (0, 0, BLUE),
        (63, 63, BLUE),
        (64, 5, BLUE),
        (70, 10, BLUE),
    ] {
        assert_eq!(pixel(&r, 1, x, y), want, "({x}, {y})");
    }
    assert!(
        !r.client
            .take_events()
            .iter()
            .any(|e| matches!(e, Event::Dropped(_) | Event::Unsupported { .. }))
    );
}

#[test]
fn a_tile_listed_once_serves_the_rectangles_of_every_region_of_the_frame() {
    let mut r = ready(config());
    r.serve_pdus(&[create(1, 128, 64), blue_fill(1, 128, 64)]);
    // Regions of one frame share tiles that are not repeated (2.2.4.2.1.5): region B has no tile of
    // its own and its rectangle is drawn from the tile region A carries.
    let stream = pstream(&[
        pregion(&[[0, 0, 4, 4]], &[ptile_first(0, 0, 255)]),
        pregion(&[[40, 40, 4, 4]], &[]),
    ]);
    r.serve_pdus(&[wire2(1, 1, stream)]);
    assert_eq!(pixel(&r, 1, 1, 1), GREY);
    assert_eq!(pixel(&r, 1, 41, 41), GREY, "region B");
    assert_eq!(pixel(&r, 1, 20, 20), BLUE, "between the rectangles");
}

#[test]
fn progressive_painting_reaches_the_output_through_the_damage_list() {
    let mut r = ready(config());
    r.serve_pdus(&[
        create(1, 64, 64),
        Pdu::MapSurfaceToOutput {
            surface_id: 1,
            output_origin_x: 0,
            output_origin_y: 0,
        },
        blue_fill(1, 64, 64),
        Pdu::StartFrame {
            timestamp: 0,
            frame_id: 1,
        },
        Pdu::EndFrame { frame_id: 1 },
    ]);
    let _ = r.client.take_damage();
    r.serve_pdus(&[
        Pdu::StartFrame {
            timestamp: 0,
            frame_id: 2,
        },
        wire2(
            1,
            1,
            pstream(&[pregion(&[[8, 8, 16, 16]], &[ptile_first(0, 0, 255)])]),
        ),
        Pdu::EndFrame { frame_id: 2 },
    ]);
    assert_eq!(out_pixel(&r, 8, 8), GREY);
    assert_eq!(out_pixel(&r, 7, 8), BLUE);
    let damage = r.client.take_damage();
    assert_eq!(
        damage,
        vec![OutputRect {
            left: 8,
            top: 8,
            right: 24,
            bottom: 24
        }]
    );
}

/// Planar rows in a graphics pipeline rectangle are top-down, the opposite of a Bitmap Update (captured from Windows
/// Server 2025, 2026-12-05): a 1 by 3 rectangle whose red plane runs 1, 2, 3 in stream order has 1 at the top. The
/// same stream through `display::Framebuffer` (the Bitmap Update path) has 3 at the top.
#[test]
fn planar_rows_in_a_pipeline_rectangle_run_top_down() {
    let stream = vec![
        0x20, // FormatHeader: NA
        1, 2, 3, // red
        0, 0, 0, // green
        0, 0, 0,    // blue
        0x00, // pad
    ];
    let mut r = ready(config());
    r.serve_pdus(&[
        create(1, 4, 4),
        Pdu::StartFrame {
            timestamp: 0,
            frame_id: 1,
        },
        Pdu::WireToSurface1(WireToSurface1 {
            surface_id: 1,
            codec: CodecId::Planar,
            pixel_format: PixelFormat::Argb8888,
            dest_rect: rect(0, 0, 1, 3),
            bitmap_data: stream.clone(),
        }),
        Pdu::EndFrame { frame_id: 1 },
    ]);
    // Surface pixels are B, G, R, A.
    assert_eq!(pixel(&r, 1, 0, 0), [0, 0, 1, 0xFF]);
    assert_eq!(pixel(&r, 1, 0, 1), [0, 0, 2, 0xFF]);
    assert_eq!(pixel(&r, 1, 0, 2), [0, 0, 3, 0xFF]);
    // The Bitmap Update path reads the same stream bottom-up.
    let decoded = rdpkit::planar::decode(&stream, 1, 3).unwrap();
    assert_eq!(
        decoded.chunks_exact(4).map(|p| p[2]).collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
}

/// The progressive tile state exists per (surface, codec context). An upgrade needs the tile's first pass
/// (3.3.8.2.1 of the decoder), so a refused upgrade is the observable form of "no state". A context that is
/// deleted leaves its state to the next context its surface makes (see
/// `a_new_codec_context_starts_from_the_one_the_surface_deleted`), and a deleted or replaced surface leaves none.
#[test]
fn tile_state_lives_per_surface_and_context_and_goes_with_them() {
    let first = pstream(&[pregion(&[[0, 0, 64, 64]], &[ptile_first(0, 0, 0)])]);
    let upgrade = pstream(&[pregion(&[[0, 0, 64, 64]], &[ptile_upgrade(0, 0, 1)])]);
    let refused = |r: &mut Rig| {
        r.client
            .take_events()
            .contains(&Event::Dropped("progressive stream"))
    };
    let mut r = ready(config());
    r.serve_pdus(&[create(1, 64, 64), create(2, 64, 64)]);
    let _ = r.client.take_events();

    r.serve_pdus(&[wire2(1, 1, first.clone()), wire2(1, 1, upgrade.clone())]);
    assert!(
        !refused(&mut r),
        "an upgrade after its first pass is applied"
    );

    // Another context of the same surface and the same context of another surface start empty.
    r.serve_pdus(&[wire2(1, 2, upgrade.clone())]);
    assert!(refused(&mut r), "context 2 of surface 1 has no tile");
    r.serve_pdus(&[wire2(2, 1, upgrade.clone())]);
    assert!(refused(&mut r), "context 1 of surface 2 has no tile");

    // DeleteEncodingContext drops that context only.
    r.serve_pdus(&[wire2(2, 1, first.clone()), wire2(1, 1, first.clone())]);
    r.serve_pdus(&[Pdu::DeleteEncodingContext {
        surface_id: 1,
        codec_context_id: 1,
    }]);
    r.serve_pdus(&[wire2(2, 1, upgrade.clone())]);
    assert!(!refused(&mut r), "the other surface's context is untouched");

    // Deleting the surface drops its contexts, and a new surface of that id does not inherit them.
    r.serve_pdus(&[wire2(1, 1, first.clone())]);
    r.serve_pdus(&[Pdu::DeleteSurface { surface_id: 1 }, create(1, 64, 64)]);
    let _ = r.client.take_events();
    r.serve_pdus(&[wire2(1, 1, upgrade.clone())]);
    assert!(refused(&mut r), "a re-created surface has no tile state");

    // Re-creating a surface without deleting it also starts clean.
    r.serve_pdus(&[wire2(1, 1, first.clone()), create(1, 64, 64)]);
    let _ = r.client.take_events();
    r.serve_pdus(&[wire2(1, 1, upgrade)]);
    assert!(refused(&mut r), "a replaced surface has no tile state");
}

/// A Windows Server 2025 makes a new codec context for almost every update, deletes it afterwards, and sends tiles
/// flagged `RFX_TILE_DIFFERENCE` in the new one: differences from the tile as the surface last had it. A context
/// that starts empty draws them as the difference alone (captured 2026-12-05: grey blocks and a dark band, 2 of 6
/// live runs, none of 12 once the new context started from the deleted one's state;
/// `docs/notes/live-pixels.md`). The observable form here: an upgrade, which needs a first pass, is applied in the
/// new context after the old one was deleted. Another surface does not inherit, and neither does a re-created one.
#[test]
fn a_new_codec_context_starts_from_the_one_the_surface_deleted() {
    let first = pstream(&[pregion(&[[0, 0, 64, 64]], &[ptile_first(0, 0, 0)])]);
    let upgrade = pstream(&[pregion(&[[0, 0, 64, 64]], &[ptile_upgrade(0, 0, 1)])]);
    let refused = |r: &mut Rig| {
        r.client
            .take_events()
            .contains(&Event::Dropped("progressive stream"))
    };
    let mut r = ready(config());
    r.serve_pdus(&[create(1, 64, 64), create(2, 64, 64)]);
    r.serve_pdus(&[wire2(1, 1, first.clone())]);
    r.serve_pdus(&[Pdu::DeleteEncodingContext {
        surface_id: 1,
        codec_context_id: 1,
    }]);
    let _ = r.client.take_events();
    // A context with another id on the same surface starts from the deleted one.
    r.serve_pdus(&[wire2(1, 2, upgrade.clone())]);
    assert!(!refused(&mut r), "the new context has the tile");
    // Another surface has nothing to inherit.
    r.serve_pdus(&[wire2(2, 2, upgrade.clone())]);
    assert!(refused(&mut r), "surface 2 has no tile");
    // A re-created surface has nothing either.
    r.serve_pdus(&[Pdu::DeleteSurface { surface_id: 1 }, create(1, 64, 64)]);
    let _ = r.client.take_events();
    r.serve_pdus(&[wire2(1, 3, upgrade)]);
    assert!(refused(&mut r), "a re-created surface has no tile");
}

#[test]
fn progressive_work_and_contexts_are_bounded() {
    // Two full tiles cost more than the budget of one message: the first is painted, the second refused,
    // and the frame is reported as incomplete.
    let limits = EgfxLimits {
        max_work_pixels: 5000,
        max_codec_contexts: 1,
        ..EgfxLimits::default()
    };
    let mut r = ready(config().with_limits(limits));
    r.serve_pdus(&[create(1, 128, 64)]);
    let _ = r.client.take_events();
    let stream = pstream(&[pregion(
        &[[0, 0, 128, 64]],
        &[ptile_first(0, 0, 255), ptile_first(1, 0, 255)],
    )]);
    r.serve_pdus(&[wire2(1, 1, stream.clone())]);
    assert_eq!(pixel(&r, 1, 10, 10), GREY);
    assert_eq!(pixel(&r, 1, 70, 10), [0, 0, 0, 0xFF]);
    assert!(
        r.client
            .take_events()
            .contains(&Event::Dropped("work budget"))
    );

    // A second context is above the cap of one.
    r.serve_pdus(&[wire2(1, 2, stream)]);
    assert!(
        r.client
            .take_events()
            .contains(&Event::Dropped("too many codec contexts"))
    );
}

#[test]
#[ignore = "not implemented: progressive tile pixel values through the driver compared with a stream a live peer produced; the tile-to-pixel path is unverified (docs/notes/progressive.md)"]
fn progressive_wire_to_surface_2_paints_the_surface() {
    unimplemented!(
        "feed a peer-produced progressive stream through WIRE_TO_SURFACE_PDU_2 and compare the pixels"
    );
}

fn persistent_entry() -> PersistentEntry {
    PersistentEntry {
        key: 0x1122_3344_5566_7788,
        width: 2,
        height: 1,
        bgra: vec![1, 2, 3, 0xFF, 4, 5, 6, 0xFF],
    }
}

/// The offer follows the confirmation (a choice: the text is silent on when), lists the cache by key
/// and byte length (2.2.2.16, 2.2.2.16.1), and the reply (2.2.2.17, 3.3.5.17) puts the first N entries
/// into the slots it names, where a cache-to-surface copy finds them. The offer octets are DERIVED:
/// header (0x0010, 0, length 8 + 2 + 12), count 1, key, bitmapLength 8.
#[test]
fn cache_import_and_readvertise() {
    let cfg = config()
        .with_persistent_cache(vec![persistent_entry()])
        .unwrap();
    let (mut r, _) = rig(cfg);
    let replies = r.serve_pdus(&[Pdu::CapsConfirm {
        caps_set: CapSet::V10(CAPS_FLAG_AVC_DISABLED),
    }]);
    let mut offer = vec![0x10, 0x00, 0x00, 0x00, 0x16, 0x00, 0x00, 0x00, 0x01, 0x00];
    offer.extend_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
    offer.extend_from_slice(&8u32.to_le_bytes());
    assert_eq!(replies, vec![offer]);
    let _ = r.client.take_events();
    r.serve_pdus(&[Pdu::ResetGraphics {
        width: 16,
        height: 16,
        monitors: vec![],
    }]);
    // A reply naming more entries than were offered is refused.
    r.serve_pdus(&[Pdu::CacheImportReply {
        cache_slots: vec![1, 2],
    }]);
    assert!(r.client.take_events().contains(&Event::Protocol(
        "cache import reply names too many entries"
    )));
    r.serve_pdus(&[Pdu::CacheImportReply {
        cache_slots: vec![7],
    }]);
    assert!(
        r.client
            .take_events()
            .contains(&Event::CacheImported { entries: 1 })
    );
    r.serve_pdus(&[
        create(1, 4, 4),
        Pdu::CacheToSurface {
            cache_slot: 7,
            surface_id: 1,
            dest_pts: vec![Point16 { x: 1, y: 2 }],
        },
    ]);
    assert_eq!(pixel(&r, 1, 1, 2), [1, 2, 3, 0xFF]);
    assert_eq!(pixel(&r, 1, 2, 2), [4, 5, 6, 0xFF]);
    // A second reply has no offer behind it.
    r.serve_pdus(&[Pdu::CacheImportReply {
        cache_slots: vec![7],
    }]);
    assert!(
        r.client
            .take_events()
            .contains(&Event::Protocol("cache import reply without an offer"))
    );
    // Bad entries are refused when the configuration is built.
    let mut bad = persistent_entry();
    bad.bgra.pop();
    assert!(config().with_persistent_cache(vec![bad]).is_err());

    // Re-advertising (3.3.5.19) needs a 10.3 or later confirmation: 10 is not enough.
    assert!(r.client.readvertise().is_err());

    let cfg = EgfxConfig::new(vec![CapSet::V103(0)])
        .unwrap()
        .with_persistent_cache(vec![persistent_entry()])
        .unwrap();
    let (mut r, first_advert) = rig(cfg.clone());
    assert!(r.client.readvertise().is_err(), "nothing confirmed yet");
    r.serve_pdus(&[Pdu::CapsConfirm {
        caps_set: CapSet::V103(CAPS_FLAG_AVC_DISABLED),
    }]);
    r.serve_pdus(&[
        Pdu::ResetGraphics {
            width: 8,
            height: 8,
            monitors: vec![],
        },
        create(1, 4, 4),
    ]);
    assert_eq!(r.client.surface_ids(), vec![1]);
    let _ = r.client.take_events();
    r.client.readvertise().unwrap();
    let out = r.client.take_outgoing();
    assert_eq!(out, vec![first_advert], "the same advertisement again");
    assert_eq!(r.client.confirmed(), None);
    assert_eq!(r.client.surface_ids(), Vec::<u16>::new());
    assert!(r.client.with_output(|_| ()).is_none());
    assert!(r.client.take_events().contains(&Event::Readvertised));
    // Until the next confirmation every server message is ignored.
    r.serve_pdus(&[create(2, 4, 4)]);
    assert_eq!(r.client.surface_ids(), Vec::<u16>::new());
    assert!(r.client.take_events().contains(&Event::Protocol(
        "command before the capabilities confirmation"
    )));
    let replies = r.serve_pdus(&[Pdu::CapsConfirm {
        caps_set: CapSet::V103(CAPS_FLAG_AVC_DISABLED),
    }]);
    assert_eq!(replies.len(), 1, "the cache is offered again");
    r.serve_pdus(&[create(2, 4, 4)]);
    assert_eq!(r.client.surface_ids(), vec![2]);
}

fn start(frame_id: u32) -> Pdu {
    Pdu::StartFrame {
        timestamp: 0,
        frame_id,
    }
}

/// DERIVED from 2.2.2.21: header (0x0016, 0, length 20), `frameId`, `timestamp`, `timeDiffSE`,
/// `timeDiffEDR`. It follows the frame acknowledgement (3.3.5.21) and is sent only with a
/// version 10 or later confirmation.
#[test]
#[allow(clippy::too_many_lines)]
fn qoe_and_window_mappings() {
    let mut r = ready(config().with_qoe(true));
    r.client.set_time_ms(1000);
    r.serve_pdus(&[start(5)]);
    r.client.set_time_ms(1042);
    let replies = r.serve_pdus(&[Pdu::EndFrame { frame_id: 5 }]);
    let mut qoe = vec![0x16, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00];
    qoe.extend_from_slice(&5u32.to_le_bytes());
    qoe.extend_from_slice(&1000u32.to_le_bytes());
    qoe.extend_from_slice(&42u16.to_le_bytes());
    qoe.extend_from_slice(&0u16.to_le_bytes());
    assert_eq!(replies, vec![ack_bytes(0, 5, 1), qoe]);
    // Above 65 seconds the elapsed time is sent as zero.
    r.client.set_time_ms(0);
    r.serve_pdus(&[start(6)]);
    r.client.set_time_ms(70_000);
    let replies = r.serve_pdus(&[Pdu::EndFrame { frame_id: 6 }]);
    assert_eq!(&replies[1][16..18], &[0, 0]);
    // Off by default, and never with a version 8.1 confirmation.
    let mut off = ready(config());
    off.serve_pdus(&[start(1)]);
    assert_eq!(off.serve_pdus(&[Pdu::EndFrame { frame_id: 1 }]).len(), 1);
    let (mut old, _) = rig(config().with_qoe(true));
    old.confirm(CapSet::V81(CAPS_FLAG_SMALL_CACHE));
    old.serve_pdus(&[start(1)]);
    assert_eq!(old.serve_pdus(&[Pdu::EndFrame { frame_id: 1 }]).len(), 1);

    // Window mappings are recorded; a scaled one keeps its target; a delete drops them.
    let mut r = ready(config());
    r.serve_pdus(&[
        create(1, 2, 2),
        Pdu::MapSurfaceToWindow {
            surface_id: 1,
            window_id: 0x1_0000_0001,
            mapped_width: 2,
            mapped_height: 2,
        },
        Pdu::MapSurfaceToScaledWindow {
            surface_id: 1,
            window_id: 9,
            mapped_width: 1,
            mapped_height: 1,
            target_width: 20,
            target_height: 30,
        },
        Pdu::MapSurfaceToWindow {
            surface_id: 77,
            window_id: 10,
            mapped_width: 1,
            mapped_height: 1,
        },
        Pdu::MapSurfaceToScaledWindow {
            surface_id: 1,
            window_id: 11,
            mapped_width: 1,
            mapped_height: 1,
            target_width: 0,
            target_height: 30,
        },
    ]);
    assert_eq!(
        r.client.window_mappings(),
        vec![
            WindowMapping {
                surface_id: 1,
                window_id: 9,
                mapped_width: 1,
                mapped_height: 1,
                target: Some((20, 30)),
            },
            WindowMapping {
                surface_id: 1,
                window_id: 0x1_0000_0001,
                mapped_width: 2,
                mapped_height: 2,
                target: None,
            },
        ]
    );
    let ev = r.client.take_events();
    assert!(ev.contains(&Event::Dropped("window map of an unknown surface")));
    assert!(ev.contains(&Event::Dropped("scaled mapping target size")));
    assert!(!ev.iter().any(|e| matches!(e, Event::Unsupported { .. })));
    r.serve_pdus(&[Pdu::DeleteSurface { surface_id: 1 }]);
    assert_eq!(r.client.window_mappings(), vec![]);

    // A scaled output mapping (3.3.5.22) copies the surface to the output scaled to the target,
    // here 2 by 2 to 4 by 4 at (10, 10), nearest neighbour (the filter is this crate's choice).
    let mut data = Vec::new();
    for c in [[1u8, 1, 1], [2, 2, 2], [3, 3, 3], [4, 4, 4]] {
        data.extend_from_slice(&[c[0], c[1], c[2], 0xFF]);
    }
    let _ = r.client.take_damage();
    let replies = r.serve_pdus(&[
        create(2, 2, 2),
        Pdu::WireToSurface1(WireToSurface1 {
            surface_id: 2,
            codec: CodecId::Uncompressed,
            pixel_format: PixelFormat::Xrgb8888,
            dest_rect: rect(0, 0, 2, 2),
            bitmap_data: data,
        }),
        Pdu::MapSurfaceToScaledOutput {
            surface_id: 2,
            output_origin_x: 10,
            output_origin_y: 10,
            target_width: 4,
            target_height: 4,
        },
        start(8),
        Pdu::EndFrame { frame_id: 8 },
    ]);
    assert_eq!(replies, vec![ack_bytes(0, 8, 1)]);
    let expect = [[1, 1, 2, 2], [1, 1, 2, 2], [3, 3, 4, 4], [3, 3, 4, 4]];
    for (dy, row) in expect.iter().enumerate() {
        for (dx, v) in row.iter().enumerate() {
            assert_eq!(out_pixel(&r, 10 + dx, 10 + dy), [*v, *v, *v, 0xFF]);
        }
    }
    assert_eq!(out_pixel(&r, 14, 10), [0, 0, 0, 0xFF]);
    assert_eq!(
        r.client.take_damage(),
        vec![OutputRect {
            left: 10,
            top: 10,
            right: 14,
            bottom: 14
        }]
    );
    // A zero target is refused.
    r.serve_pdus(&[Pdu::MapSurfaceToScaledOutput {
        surface_id: 2,
        output_origin_x: 0,
        output_origin_y: 0,
        target_width: 0,
        target_height: 4,
    }]);
    assert!(
        r.client
            .take_events()
            .contains(&Event::Dropped("scaled mapping target size"))
    );
}

/// `handler_with_initial_messages` makes the manager send the advertisement after the create
/// response, and close the channel when the driver ends (the `DvcHandler` follow-ups).
#[test]
fn the_initial_handler_advertises_and_asks_for_the_close() {
    let client = EgfxClient::new(config());
    let mut manager = DvcManager::new(DvcLimits::default());
    manager
        .register(egfx::CHANNEL_NAME, client.handler_with_initial_messages())
        .unwrap();
    manager
        .handle(&DvcPdu::CapsRequest(CapsRequest::V1).encode().unwrap())
        .unwrap();
    let create = DvcPdu::CreateRequest {
        channel_id: CHANNEL,
        priority: 0,
        name: egfx::CHANNEL_NAME.to_vec(),
    }
    .encode()
    .unwrap();
    let rsp = manager.handle(&create).unwrap();
    assert_eq!(rsp.len(), 2, "create response, then the advertisement");
    assert!(matches!(
        DvcPdu::decode(&rsp[0], Sender::Client).unwrap(),
        DvcPdu::CreateResponse { status: 0, .. }
    ));
    let DvcPdu::Data { data, .. } = DvcPdu::decode(&rsp[1], Sender::Client).unwrap() else {
        panic!("advertisement")
    };
    assert_eq!(
        data,
        Pdu::CapsAdvertise {
            caps_sets: config().caps().to_vec()
        }
        .encode()
        .unwrap()
    );
    assert_eq!(client.take_outgoing(), Vec::<Vec<u8>>::new());
    // A confirmation that was not advertised ends the driver; the manager then closes the channel.
    let bad = wrap(&[Pdu::CapsConfirm {
        caps_set: CapSet::V102(CAPS_FLAG_AVC_DISABLED),
    }]);
    let mut replies = Vec::new();
    for pdu in fragment(CHANNEL, &bad, 1600).unwrap() {
        replies.extend(manager.handle(&pdu.encode().unwrap()).unwrap());
    }
    // The close resets the driver, so the evidence is the event, not `is_failed`.
    assert!(
        client
            .take_events()
            .contains(&Event::CapsMismatch("confirmed version was not advertised"))
    );
    assert_eq!(replies.len(), 1);
    assert_eq!(
        DvcPdu::decode(&replies[0], Sender::Client).unwrap(),
        DvcPdu::Close {
            channel_id: CHANNEL
        }
    );
    assert!(!manager.is_open(CHANNEL));
}

#[test]
fn deleting_a_surface_keeps_the_codec_contexts_of_the_others() {
    // Mutation audit (egfx_client.rs 1009): with one context allowed, the one on surface 1 still counts after
    // surface 2 is deleted, so a context on surface 3 is refused.
    let limits = EgfxLimits {
        max_codec_contexts: 1,
        ..EgfxLimits::default()
    };
    let mut r = ready(config().with_limits(limits));
    r.serve_pdus(&[create(1, 128, 64), create(2, 128, 64), create(3, 128, 64)]);
    let stream = pstream(&[pregion(&[[0, 0, 128, 64]], &[ptile_first(0, 0, 255)])]);
    r.serve_pdus(&[wire2(1, 1, stream.clone())]);
    let _ = r.client.take_events();
    r.serve_pdus(&[Pdu::DeleteSurface { surface_id: 2 }]);
    r.serve_pdus(&[wire2(3, 1, stream)]);
    assert!(
        r.client
            .take_events()
            .contains(&Event::Dropped("too many codec contexts"))
    );
}

#[test]
fn a_map_of_an_unknown_surface_is_dropped_and_a_persistent_entry_needs_pixels() {
    // Mutation audit (egfx_client.rs 1233 and 245).
    let mut r = ready(config());
    r.serve_pdus(&[Pdu::MapSurfaceToScaledOutput {
        surface_id: 99,
        output_origin_x: 0,
        output_origin_y: 0,
        target_width: 4,
        target_height: 4,
    }]);
    assert!(
        r.client
            .take_events()
            .contains(&Event::Dropped("map of an unknown surface"))
    );
    let empty = PersistentEntry {
        key: 1,
        width: 0,
        height: 5,
        bgra: Vec::new(),
    };
    assert!(config().with_persistent_cache(vec![empty]).is_err());
}

/// `EgfxClient::command_counts` names each command the server sent, and a bitmap command by its codec, whether or not
/// the codec is decoded: the diagnostic that shows which codecs a real peer uses (Windows Server 2025, 2026-12-05,
/// sent `ClearCodec` and progressive commands and no AVC).
#[test]
fn commands_are_counted_by_kind_and_codec() {
    let mut r = ready(config());
    assert!(r.client.command_counts().contains_key("CapsConfirm"));
    r.serve_pdus(&[
        create(1, 16, 16),
        Pdu::StartFrame {
            timestamp: 0,
            frame_id: 1,
        },
        Pdu::WireToSurface1(WireToSurface1 {
            surface_id: 1,
            codec: CodecId::Avc420,
            pixel_format: PixelFormat::Xrgb8888,
            dest_rect: rect(0, 0, 16, 16),
            bitmap_data: vec![1],
        }),
        Pdu::WireToSurface1(WireToSurface1 {
            surface_id: 1,
            codec: CodecId::Avc420,
            pixel_format: PixelFormat::Xrgb8888,
            dest_rect: rect(0, 0, 16, 16),
            bitmap_data: vec![1],
        }),
        Pdu::WireToSurface1(WireToSurface1 {
            surface_id: 1,
            codec: CodecId::ClearCodec,
            pixel_format: PixelFormat::Xrgb8888,
            dest_rect: rect(0, 0, 16, 16),
            bitmap_data: vec![1],
        }),
        Pdu::EndFrame { frame_id: 1 },
    ]);
    let c = r.client.command_counts();
    assert_eq!(c["WireToSurface1/Avc420"], 2);
    assert_eq!(c["WireToSurface1/ClearCodec"], 1);
    assert_eq!(c["CreateSurface"], 1);
    assert_eq!(c["StartFrame"], 1);
    assert_eq!(c["EndFrame"], 1);
    assert!(!c.contains_key("WireToSurface1/Planar"));
}

#[test]
#[ignore = "not implemented: the painted output of a live Windows Server 2025 session compared with the guest's RDP-session screen pixel for pixel; the Hyper-V thumbnail shows the console session, so the comparison so far is visual and against the Bitmap Update path (docs/notes/live-dvc.md)"]
fn live_server_output_matches_the_guest_screen_pixel_for_pixel() {
    unimplemented!("needs a screen read-back of the RDP session of the guest");
}
