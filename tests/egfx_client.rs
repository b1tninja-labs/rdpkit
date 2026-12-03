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
    EgfxClient, EgfxConfig, EgfxLimits, Event, OutputRect, QueueDepthPolicy,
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
            codec: CodecId::Planar,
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
        codec: Some(CodecId::Planar),
        what: "planar codec"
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

#[test]
#[ignore = "not implemented: planar codec in WIRE_TO_SURFACE_PDU_1; the decoder is private to display.rs (docs/notes/egfx-client.md)"]
fn planar_wire_to_surface_paints_the_surface() {
    unimplemented!("expose the planar decoder, then paint and assert pixels");
}

#[test]
#[ignore = "not implemented: RemoteFX Progressive tiles painted through the driver and checked against pixels; the tile-to-pixel path is unverified (docs/notes/progressive.md)"]
fn progressive_wire_to_surface_2_paints_the_surface() {
    unimplemented!(
        "feed the 4.1.2 frames through WIRE_TO_SURFACE_PDU_2 once tile pixels are verified"
    );
}

#[test]
#[ignore = "not implemented: persistent cache import offer and reply (3.3.5.16, 3.3.5.17) and re-advertising after a version 10.3+ confirmation (3.3.5.19)"]
fn cache_import_and_readvertise() {
    unimplemented!(
        "offer cache keys, adopt the reply, and reset the channel on a second advertise"
    );
}

#[test]
#[ignore = "not implemented: QoE frame acknowledgements (3.3.5.21), window and scaled-output mappings (3.3.5.20, 3.3.5.22, 3.3.5.23)"]
fn qoe_and_window_mappings() {
    unimplemented!("answer with RDPGFX_QOE_FRAME_ACKNOWLEDGE_PDU and map surfaces to windows");
}
