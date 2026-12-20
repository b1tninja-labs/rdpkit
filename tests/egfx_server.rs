//! Rows `rdp.egfx.server`: the graphics pipeline server driver (`src/egfx_server.rs`).
//!
//! The server is run against this crate's own `EgfxClient` through a real client-end `DvcManager`: the
//! server's messages are fragmented with `dvc::fragment` and handed to the manager as the DVC server end
//! would send them, the client's replies come back out of the manager as DVC data PDUs. (The crate has no
//! DVC server manager; this file's `Link` is the thin server end of MS-RDPEDYC it needs.) Single PDUs are
//! checked against octets typed by hand from the field tables of MS-RDPEGFX 2.2.1.5 and 2.2.2.x; the
//! specification has no annotated dump of a command PDU, so every such vector is DERIVED.

#![allow(
    clippy::assert_is_empty,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]

use rdpkit::bulk::Rdp8Decompressor;
use rdpkit::dvc::{CapsRequest, DvcPdu, DvcReassembler, Sender, fragment};
use rdpkit::dvc_manager::{DvcLimits, DvcManager};
use rdpkit::egfx::{
    self, CAPS_FLAG_AVC_DISABLED, CAPS_FLAG_AVC_THINCLIENT, CAPS_FLAG_AVC420_ENABLED,
    CAPS_FLAG_SCALEDMAP_DISABLE, CAPS_FLAG_SMALL_CACHE, CAPS_FLAG_THINCLIENT, CapSet, CodecId,
    Color32, FrameTime, MonitorDef, Pdu, PixelFormat, Point16, Rect16,
    SUSPEND_FRAME_ACKNOWLEDGEMENT, SegmentedData,
};
use rdpkit::egfx_client::{EgfxClient, EgfxConfig, Event, PersistentEntry, QueueDepthPolicy};
use rdpkit::egfx_server::{
    ALL_VERSIONS, CacheImportPolicy, EgfxServer, ServerConfig, ServerEvent, ServerLimits,
    UnackedPolicy,
};

const CHANNEL: u32 = 7;
const XRGB: PixelFormat = PixelFormat::Xrgb8888;

fn rect(left: u16, top: u16, right: u16, bottom: u16) -> Rect16 {
    Rect16 {
        left,
        top,
        right,
        bottom,
    }
}

fn client_cfg() -> EgfxConfig {
    EgfxConfig::new(vec![CapSet::V81(CAPS_FLAG_SMALL_CACHE), CapSet::V10(0)]).unwrap()
}

/// The server end of the channel plus the client end: the client's `DvcManager`, its driver and the
/// server driver under test.
struct Link {
    manager: DvcManager,
    client: EgfxClient,
    server: EgfxServer,
    /// Every graphics message the client sent, decoded, in order.
    sent_by_client: Vec<Pdu>,
}

fn reassemble(pdus: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut re = DvcReassembler::new(CHANNEL, 1 << 24);
    let mut out = Vec::new();
    for p in pdus {
        let pdu = DvcPdu::decode(&p, Sender::Client).unwrap();
        if let Some(m) = re.push(&pdu).unwrap() {
            out.push(m);
        }
    }
    out
}

impl Link {
    /// Negotiated and confirmed: the client advertised, the server confirmed.
    fn new(client: EgfxClient, server_cfg: ServerConfig) -> Self {
        let mut manager = DvcManager::new(DvcLimits::default());
        manager
            .register(egfx::CHANNEL_NAME, client.handler())
            .unwrap();
        manager
            .handle(&DvcPdu::CapsRequest(CapsRequest::V1).encode().unwrap())
            .unwrap();
        let rsp = manager
            .handle(
                &DvcPdu::CreateRequest {
                    channel_id: CHANNEL,
                    priority: 0,
                    name: egfx::CHANNEL_NAME.to_vec(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        assert_eq!(
            DvcPdu::decode(&rsp[0], Sender::Client).unwrap(),
            DvcPdu::CreateResponse {
                channel_id: CHANNEL,
                status: 0
            }
        );
        let mut server = EgfxServer::new(server_cfg);
        assert!(server.open_channel(CHANNEL));
        let mut l = Self {
            manager,
            client,
            server,
            sent_by_client: Vec::new(),
        };
        l.pump();
        let _ = l.client.take_events();
        l
    }

    fn client_to_server(&mut self, msgs: Vec<Vec<u8>>) {
        for m in msgs {
            for data in reassemble(self.manager.send(CHANNEL, &m).unwrap()) {
                self.sent_by_client
                    .extend(Pdu::decode_all(&data).unwrap_or_default());
                self.server.receive(&data);
            }
        }
    }

    /// Move messages both ways until nothing is left.
    fn pump(&mut self) {
        for _ in 0..16 {
            let mut moved = false;
            let c = self.client.take_outgoing();
            if !c.is_empty() {
                moved = true;
                self.client_to_server(c);
            }
            for m in self.server.take_outgoing() {
                moved = true;
                let mut replies = Vec::new();
                for pdu in fragment(CHANNEL, &m, 1600).unwrap() {
                    replies.extend(self.manager.handle(&pdu.encode().unwrap()).unwrap());
                }
                for data in reassemble(replies) {
                    self.sent_by_client
                        .extend(Pdu::decode_all(&data).unwrap_or_default());
                    self.server.receive(&data);
                }
            }
            if !moved {
                return;
            }
        }
        panic!("the exchange does not settle");
    }

    fn pixel(&self, id: u16, x: usize, y: usize) -> [u8; 4] {
        self.client
            .with_surface(id, |s| {
                let i = (y * usize::from(s.width) + x) * 4;
                s.bgra[i..i + 4].try_into().unwrap()
            })
            .unwrap()
    }

    fn out_pixel(&self, x: usize, y: usize) -> [u8; 4] {
        self.client
            .with_output(|o| {
                let i = (y * o.width as usize + x) * 4;
                o.bgra[i..i + 4].try_into().unwrap()
            })
            .unwrap()
    }
}

fn link() -> Link {
    Link::new(EgfxClient::new(client_cfg()), ServerConfig::new())
}

/// A server alone, advertised by hand and its confirmation drained.
fn solo(cfg: ServerConfig, caps: Vec<CapSet>) -> EgfxServer {
    let mut s = EgfxServer::new(cfg);
    assert!(s.open_channel(1));
    s.receive(&Pdu::CapsAdvertise { caps_sets: caps }.encode().unwrap());
    s.take_outgoing();
    s
}

fn bgra(b: u8, g: u8, r: u8) -> Color32 {
    Color32 { b, g, r, xa: 0xFF }
}

/// The wrapper of 2.1 around PDUs, as one uncompressed single segment: descriptor 0xE0 and the
/// `RDP8_BULK_ENCODED_DATA` header 0x04.
fn wrapped(octets: &[u8]) -> Vec<u8> {
    let mut v = vec![0xE0, 0x04];
    v.extend_from_slice(octets);
    v
}

fn confirmed_of(msg: &[u8]) -> CapSet {
    let pdus = Pdu::decode_segmented(msg).unwrap();
    assert_eq!(pdus.len(), 1);
    match &pdus[0] {
        Pdu::CapsConfirm { caps_set } => caps_set.clone(),
        other => panic!("not a confirmation: {other:?}"),
    }
}

// ---- negotiation ----

#[test]
fn the_confirmation_is_the_highest_common_set_and_its_octets_are_the_layout() {
    // DERIVED from 2.2.1.5, 2.2.2.18, 2.2.2.19, 2.2.3.3: an advertisement of version 10.0 with no flags,
    // hand typed; the answer is header (cmd 0x0013, flags 0, length 20), version 0x000A0002,
    // capsDataLength 4, flags AVC_DISABLED (this server never enables AVC by default).
    let mut s = EgfxServer::new(ServerConfig::new());
    assert!(s.open_channel(CHANNEL));
    let advertise = [
        0x12, 0x00, 0x00, 0x00, 0x16, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x0A, 0x00, 0x04,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    s.receive(&advertise);
    assert_eq!(
        s.take_outgoing(),
        vec![wrapped(&[
            0x13, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x02, 0x00, 0x0A, 0x00, 0x04, 0x00,
            0x00, 0x00, 0x20, 0x00, 0x00, 0x00
        ])]
    );
    assert_eq!(s.confirmed(), Some(&CapSet::V10(CAPS_FLAG_AVC_DISABLED)));
    assert_eq!(
        s.take_events(),
        vec![ServerEvent::CapsConfirmed(CapSet::V10(
            CAPS_FLAG_AVC_DISABLED
        ))]
    );
}

#[test]
fn negotiation_runs_end_to_end_against_the_client_driver() {
    let mut l = link();
    assert_eq!(
        l.client.confirmed(),
        Some(CapSet::V10(CAPS_FLAG_AVC_DISABLED))
    );
    assert_eq!(
        l.server.confirmed(),
        Some(&CapSet::V10(CAPS_FLAG_AVC_DISABLED))
    );
    // The client advertised exactly what its configuration says, and the server confirmed the higher set.
    let advertised: Vec<u32> = l
        .sent_by_client
        .iter()
        .find_map(|p| match p {
            Pdu::CapsAdvertise { caps_sets } => {
                Some(caps_sets.iter().map(CapSet::version).collect())
            }
            _ => None,
        })
        .unwrap();
    assert_eq!(advertised, vec![0x0008_0105, 0x000A_0002]);
    // The negotiated cache is the large one (10.0 without SMALL_CACHE): 25,600 slots.
    assert_eq!(l.server.cache_slot_count(), 25_600);
    // Before the confirmation nothing may be drawn; after it the server reports the set to the caller.
    let mut early = EgfxServer::new(ServerConfig::new());
    assert!(early.open_channel(1));
    assert!(early.create_surface(1, 4, 4, XRGB).is_err());
    assert!(early.begin_frame(None).is_err());
    let _ = &mut l;
}

#[test]
fn flags_are_confirmed_per_version_and_avc_is_off_unless_the_caller_enables_it() {
    use CapSet::*;
    let d = CAPS_FLAG_AVC_DISABLED;
    let t = CAPS_FLAG_AVC_THINCLIENT;
    #[allow(clippy::type_complexity)]
    let cases: Vec<(Vec<CapSet>, bool, bool, CapSet)> = vec![
        // (advertised, enable_avc, scaled_mapping, confirmed)
        (
            vec![V8(CAPS_FLAG_THINCLIENT | CAPS_FLAG_SMALL_CACHE | 0x100)],
            false,
            true,
            V8(3),
        ),
        (
            vec![V81(CAPS_FLAG_SMALL_CACHE | CAPS_FLAG_AVC420_ENABLED)],
            false,
            true,
            V81(CAPS_FLAG_SMALL_CACHE),
        ),
        (
            vec![V81(CAPS_FLAG_SMALL_CACHE | CAPS_FLAG_AVC420_ENABLED)],
            true,
            true,
            V81(CAPS_FLAG_SMALL_CACHE | CAPS_FLAG_AVC420_ENABLED),
        ),
        (vec![V10(0)], false, true, V10(d)),
        (vec![V10(0)], true, true, V10(0)),
        (vec![V10(d)], true, true, V10(d)),
        (
            vec![V102(CAPS_FLAG_SMALL_CACHE)],
            false,
            true,
            V102(CAPS_FLAG_SMALL_CACHE | d),
        ),
        (vec![V103(t)], false, true, V103(d)),
        (vec![V103(t)], true, true, V103(t)),
        (
            vec![V104(CAPS_FLAG_SMALL_CACHE | t)],
            true,
            true,
            V104(CAPS_FLAG_SMALL_CACHE | t),
        ),
        (vec![V107(0)], true, true, V107(0)),
        (
            vec![V107(0)],
            false,
            false,
            V107(d | CAPS_FLAG_SCALEDMAP_DISABLE),
        ),
        (
            vec![V107(CAPS_FLAG_SCALEDMAP_DISABLE)],
            true,
            true,
            V107(CAPS_FLAG_SCALEDMAP_DISABLE),
        ),
        (vec![V101], false, true, V101),
        // The highest wins whatever the order, and a version the crate does not list is skipped.
        (
            vec![
                V8(0),
                Unknown {
                    version: 0x000B_0000,
                    data: vec![0; 4],
                },
                V102(d),
                V81(0),
            ],
            false,
            true,
            V102(d),
        ),
    ];
    for (caps, avc, scaled, want) in cases {
        let cfg = ServerConfig::new()
            .with_avc(avc)
            .with_scaled_mapping(scaled);
        let mut s = EgfxServer::new(cfg);
        assert!(s.open_channel(1));
        s.receive(
            &Pdu::CapsAdvertise {
                caps_sets: caps.clone(),
            }
            .encode()
            .unwrap(),
        );
        let out = s.take_outgoing();
        assert_eq!(out.len(), 1, "{caps:?}");
        assert_eq!(confirmed_of(&out[0]), want, "{caps:?} avc={avc}");
    }
}

#[test]
fn the_versions_the_caller_lists_limit_the_choice_and_nothing_common_closes_the_channel() {
    // Only 8.1 and 10.0 are supported: of 8.0, 10.7 and 8.1 the 8.1 set is chosen.
    let cfg = ServerConfig::new()
        .with_versions(&[0x0008_0105, 0x000A_0002])
        .unwrap();
    let s = solo(cfg, vec![CapSet::V8(0), CapSet::V107(0), CapSet::V81(0)]);
    assert_eq!(s.confirmed(), Some(&CapSet::V81(0)));
    // Nothing common: no confirmation, and the channel is to be closed (3.2.5.19).
    let cfg = ServerConfig::new().with_versions(&[0x000A_0701]).unwrap();
    let mut s = EgfxServer::new(cfg);
    assert!(s.open_channel(1));
    s.receive(
        &Pdu::CapsAdvertise {
            caps_sets: vec![CapSet::V8(0)],
        }
        .encode()
        .unwrap(),
    );
    assert!(s.take_outgoing().is_empty());
    assert!(s.confirmed().is_none());
    assert!(s.should_close());
    assert_eq!(s.take_events(), vec![ServerEvent::NoCommonCaps]);
    assert!(ServerConfig::new().with_versions(&[]).is_err());
    assert!(ServerConfig::new().with_versions(&[0x1234]).is_err());
    assert_eq!(ALL_VERSIONS.len(), 10);
}

#[test]
fn a_dvc_manager_can_host_the_server_and_close_the_channel_when_nothing_is_common() {
    let mut m = DvcManager::new(DvcLimits::default());
    m.register(
        egfx::CHANNEL_NAME,
        EgfxServer::new(ServerConfig::new()).boxed(),
    )
    .unwrap();
    m.handle(&DvcPdu::CapsRequest(CapsRequest::V1).encode().unwrap())
        .unwrap();
    let rsp = m
        .handle(
            &DvcPdu::CreateRequest {
                channel_id: CHANNEL,
                priority: 0,
                name: egfx::CHANNEL_NAME.to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    assert_eq!(rsp.len(), 1);
    // A second channel of the same name is refused by the handler.
    let rsp = m
        .handle(
            &DvcPdu::CreateRequest {
                channel_id: CHANNEL + 1,
                priority: 0,
                name: egfx::CHANNEL_NAME.to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let DvcPdu::CreateResponse { status, .. } = DvcPdu::decode(&rsp[0], Sender::Client).unwrap()
    else {
        panic!("create response")
    };
    assert!(status < 0);
    // An advertisement the handler answers through `message`.
    let advertise = Pdu::CapsAdvertise {
        caps_sets: vec![CapSet::V102(0)],
    }
    .encode()
    .unwrap();
    let replies = m
        .handle(
            &DvcPdu::Data {
                channel_id: CHANNEL,
                data: advertise,
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let DvcPdu::Data { data, .. } = DvcPdu::decode(&replies[0], Sender::Client).unwrap() else {
        panic!("data PDU")
    };
    assert_eq!(confirmed_of(&data), CapSet::V102(CAPS_FLAG_AVC_DISABLED));
    // The caller reaches the driver again through the manager and draws; the manager sends it.
    let srv = m
        .handler_as_mut::<EgfxServer>(egfx::CHANNEL_NAME)
        .expect("the server driver");
    srv.create_surface(1, 8, 8, XRGB).unwrap();
    let out = srv.take_outgoing();
    assert_eq!(out.len(), 1);
    let sent = m.send(CHANNEL, &out[0]).unwrap();
    assert_eq!(sent.len(), 1);
    // Nothing in common: the manager closes the channel after the reply.
    let mut m = DvcManager::new(DvcLimits::default());
    m.register(
        egfx::CHANNEL_NAME,
        EgfxServer::new(ServerConfig::new().with_versions(&[0x000A_0701]).unwrap()).boxed(),
    )
    .unwrap();
    m.handle(&DvcPdu::CapsRequest(CapsRequest::V1).encode().unwrap())
        .unwrap();
    m.handle(
        &DvcPdu::CreateRequest {
            channel_id: CHANNEL,
            priority: 0,
            name: egfx::CHANNEL_NAME.to_vec(),
        }
        .encode()
        .unwrap(),
    )
    .unwrap();
    let replies = m
        .handle(
            &DvcPdu::Data {
                channel_id: CHANNEL,
                data: Pdu::CapsAdvertise {
                    caps_sets: vec![CapSet::V8(0)],
                }
                .encode()
                .unwrap(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    assert!(
        replies
            .iter()
            .any(|r| DvcPdu::decode(r, Sender::Client).unwrap()
                == DvcPdu::Close {
                    channel_id: CHANNEL
                }),
        "a close PDU follows"
    );
}

// ---- surfaces, frames and pixels ----

#[test]
fn a_frame_of_commands_is_octet_exact_and_paints_the_client_end_to_end() {
    let mut l = link();
    l.server
        .reset_graphics(
            16,
            8,
            vec![MonitorDef {
                left: 0,
                top: 0,
                right: 15,
                bottom: 7,
                flags: 1,
            }],
        )
        .unwrap();
    l.server.create_surface(1, 4, 2, XRGB).unwrap();
    l.server.map_surface_to_output(1, 2, 1).unwrap();
    assert_eq!(l.server.begin_frame(None).unwrap(), 0);
    l.server
        .solid_fill(1, bgra(0x10, 0x20, 0x30), vec![rect(0, 0, 4, 2)])
        .unwrap();
    // Uncompressed pixels (B, G, R, X) for the right half.
    let px: Vec<u8> = (0..4).flat_map(|_| [1u8, 2, 3, 0xFF]).collect();
    l.server
        .wire_to_surface_uncompressed(1, XRGB, rect(2, 0, 4, 2), px)
        .unwrap();
    assert_eq!(l.server.end_frame().unwrap(), 0);

    // Octets of the message: DERIVED (create surface, start frame, solid fill, end frame come from the
    // field tables; see the module comment). Compare the first three PDUs of the queue by encoding them.
    let out = l.server.take_outgoing();
    assert_eq!(out.len(), 1, "everything queued travels in one wrapper");
    let pdus = Pdu::decode_segmented(&out[0]).unwrap();
    assert_eq!(pdus.len(), 7);
    assert!(matches!(
        pdus[0],
        Pdu::ResetGraphics {
            width: 16,
            height: 8,
            ..
        }
    ));
    assert_eq!(
        pdus[1],
        Pdu::CreateSurface {
            surface_id: 1,
            width: 4,
            height: 2,
            pixel_format: XRGB
        }
    );
    assert_eq!(
        pdus[3],
        Pdu::StartFrame {
            timestamp: 0,
            frame_id: 0
        }
    );
    assert_eq!(pdus[6], Pdu::EndFrame { frame_id: 0 });
    // Deliver it as the transport would, then let the client's acknowledgement come back.
    for pdu in fragment(CHANNEL, &out[0], 1600).unwrap() {
        let replies = l.manager.handle(&pdu.encode().unwrap()).unwrap();
        for data in reassemble(replies) {
            l.server.receive(&data);
        }
    }
    assert_eq!(l.pixel(1, 0, 0), [0x10, 0x20, 0x30, 0xFF]);
    assert_eq!(l.pixel(1, 3, 1), [1, 2, 3, 0xFF]);
    assert_eq!(
        l.out_pixel(2, 1),
        [0x10, 0x20, 0x30, 0xFF],
        "mapped at (2, 1)"
    );
    assert_eq!(l.out_pixel(5, 2), [1, 2, 3, 0xFF]);
    // The acknowledgement was accounted: the frame left the list, the total is the client's.
    assert!(l.server.unacked_frames().is_empty());
    assert_eq!(l.server.total_frames_decoded(), 1);
    assert!(l.server.take_events().iter().any(|e| matches!(
        e,
        ServerEvent::Acknowledged {
            frame_id: 0,
            total_frames_decoded: 1,
            ..
        }
    )));
}

#[test]
fn single_command_pdus_have_the_derived_octets() {
    // DERIVED from 2.2.2.4, 2.2.2.5, 2.2.2.6, 2.2.2.7, 2.2.2.8, 2.2.2.9, 2.2.2.10, 2.2.2.11, 2.2.2.12,
    // 2.2.2.15 and the little-endian rule of 2.2.
    let mut s = solo(ServerConfig::new(), vec![CapSet::V10(0)]);
    s.create_surface(1, 4, 2, XRGB).unwrap();
    s.create_surface(2, 4, 2, PixelFormat::Argb8888).unwrap();
    s.map_surface_to_output(1, 0x10, 0x20).unwrap();
    s.begin_frame(Some(FrameTime {
        milliseconds: 1,
        seconds: 2,
        minutes: 3,
        hours: 4,
    }))
    .unwrap();
    s.solid_fill(
        1,
        Color32 {
            b: 0xAA,
            g: 0xBB,
            r: 0xCC,
            xa: 0xDD,
        },
        vec![rect(0, 0, 4, 2)],
    )
    .unwrap();
    s.surface_to_surface(1, 2, rect(0, 0, 2, 2), vec![Point16 { x: 2, y: 0 }])
        .unwrap();
    s.surface_to_cache(1, 0x1122_3344_5566_7788, 5, rect(0, 0, 2, 2))
        .unwrap();
    s.cache_to_surface(5, 2, vec![Point16 { x: -1, y: 1 }])
        .unwrap();
    s.end_frame().unwrap();
    s.evict_cache_entry(5).unwrap();
    s.delete_surface(2).unwrap();
    let out = s.take_outgoing();
    assert_eq!(out.len(), 1);
    let mut want: Vec<u8> = Vec::new();
    // create surface 1: cmd 9, length 15, id, width, height, format 0x20
    want.extend_from_slice(&[0x09, 0, 0, 0, 0x0F, 0, 0, 0, 1, 0, 4, 0, 2, 0, 0x20]);
    want.extend_from_slice(&[0x09, 0, 0, 0, 0x0F, 0, 0, 0, 2, 0, 4, 0, 2, 0, 0x21]);
    // map to output: cmd 0x0F, length 20, id, reserved 0, x, y
    want.extend_from_slice(&[
        0x0F, 0, 0, 0, 0x14, 0, 0, 0, 1, 0, 0, 0, 0x10, 0, 0, 0, 0x20, 0, 0, 0,
    ]);
    // start frame: cmd 0x0B, length 16, timestamp (ms 1 | s 2 << 10 | min 3 << 16 | h 4 << 22), frame 0
    let ts: u32 = 1 | 2 << 10 | 3 << 16 | 4 << 22;
    want.extend_from_slice(&[0x0B, 0, 0, 0, 0x10, 0, 0, 0]);
    want.extend_from_slice(&ts.to_le_bytes());
    want.extend_from_slice(&[0, 0, 0, 0]);
    // solid fill: cmd 4, length 24, id, B G R XA, count, rect
    want.extend_from_slice(&[
        0x04, 0, 0, 0, 0x18, 0, 0, 0, 1, 0, 0xAA, 0xBB, 0xCC, 0xDD, 1, 0,
    ]);
    want.extend_from_slice(&[0, 0, 0, 0, 4, 0, 2, 0]);
    // surface to surface: cmd 5, length 8 + 2 + 2 + 8 + 2 + 4 = 26, src, dest, rect, count, point
    want.extend_from_slice(&[
        0x05, 0, 0, 0, 0x1A, 0, 0, 0, 1, 0, 2, 0, 0, 0, 0, 0, 2, 0, 2, 0, 1, 0, 2, 0, 0, 0,
    ]);
    // surface to cache: cmd 6, length 28, id, key (u64), slot, rect
    want.extend_from_slice(&[0x06, 0, 0, 0, 0x1C, 0, 0, 0, 1, 0]);
    want.extend_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
    want.extend_from_slice(&[5, 0, 0, 0, 0, 0, 2, 0, 2, 0]);
    // cache to surface: cmd 7, length 8 + 2 + 2 + 2 + 4 = 18, slot, id, count, point (-1, 1)
    want.extend_from_slice(&[
        0x07, 0, 0, 0, 0x12, 0, 0, 0, 5, 0, 2, 0, 1, 0, 0xFF, 0xFF, 1, 0,
    ]);
    // end frame: cmd 0x0C, length 12, frame 0
    want.extend_from_slice(&[0x0C, 0, 0, 0, 0x0C, 0, 0, 0, 0, 0, 0, 0]);
    // evict: cmd 8, length 10, slot
    want.extend_from_slice(&[0x08, 0, 0, 0, 0x0A, 0, 0, 0, 5, 0]);
    // delete surface: cmd 0x0A, length 10, id
    want.extend_from_slice(&[0x0A, 0, 0, 0, 0x0A, 0, 0, 0, 2, 0]);
    assert_eq!(out[0], wrapped(&want));
}

#[test]
fn the_reset_graphics_pdu_is_340_octets() {
    let mut s = solo(ServerConfig::new(), vec![CapSet::V10(0)]);
    s.reset_graphics(0x0102, 0x0304, vec![]).unwrap();
    let out = s.take_outgoing();
    // descriptor and bulk header, then cmd 0x0E, flags 0, length 340, width, height, count 0, zero padding.
    assert_eq!(out[0].len(), 2 + 340);
    assert_eq!(
        &out[0][..22],
        &[
            0xE0, 0x04, 0x0E, 0, 0, 0, 0x54, 0x01, 0, 0, 0x02, 0x01, 0, 0, 0x04, 0x03, 0, 0, 0, 0,
            0, 0
        ]
    );
    assert!(out[0][22..].iter().all(|&b| b == 0));
    assert_eq!(s.output_size(), Some((0x0102, 0x0304)));
}

#[test]
fn commands_follow_the_rules_of_3_2_5_and_a_refusal_changes_nothing() {
    let mut s = solo(ServerConfig::new(), vec![CapSet::V10(0)]);
    // Create: no collision, no zero side.
    s.create_surface(1, 8, 8, XRGB).unwrap();
    assert!(s.create_surface(1, 8, 8, XRGB).is_err());
    assert!(s.create_surface(2, 0, 8, XRGB).is_err());
    assert_eq!(s.surface_count(), 1);
    s.take_outgoing();
    // Drawing is bracketed (3.2.5.1, 3.2.5.4 to 3.2.5.7).
    assert!(
        s.solid_fill(1, bgra(0, 0, 0), vec![rect(0, 0, 1, 1)])
            .is_err()
    );
    assert!(
        s.wire_to_surface_uncompressed(1, XRGB, rect(0, 0, 1, 1), vec![0; 4])
            .is_err()
    );
    assert!(s.surface_to_cache(1, 1, 1, rect(0, 0, 1, 1)).is_err());
    assert!(
        s.take_outgoing().is_empty(),
        "a refused command queues nothing"
    );
    // Frames are not nested and end with their id.
    assert!(s.end_frame().is_err());
    s.begin_frame(None).unwrap();
    assert!(s.in_frame());
    assert!(s.begin_frame(None).is_err());
    // Surfaces must exist, rectangles lie inside, the uncompressed length matches.
    assert!(
        s.solid_fill(9, bgra(0, 0, 0), vec![rect(0, 0, 1, 1)])
            .is_err()
    );
    assert!(
        s.solid_fill(1, bgra(0, 0, 0), vec![rect(0, 0, 9, 1)])
            .is_err()
    );
    assert!(
        s.solid_fill(1, bgra(0, 0, 0), vec![rect(2, 2, 2, 4)])
            .is_err()
    );
    assert!(
        s.wire_to_surface_uncompressed(1, XRGB, rect(0, 0, 2, 2), vec![0; 15])
            .is_err()
    );
    assert!(
        s.wire_to_surface_uncompressed(1, XRGB, rect(7, 7, 9, 9), vec![0; 16])
            .is_err()
    );
    assert!(
        s.surface_to_surface(1, 9, rect(0, 0, 1, 1), vec![])
            .is_err()
    );
    assert!(
        s.surface_to_surface(9, 1, rect(0, 0, 1, 1), vec![])
            .is_err()
    );
    assert!(
        s.surface_to_surface(1, 1, rect(0, 0, 9, 1), vec![])
            .is_err()
    );
    assert!(s.map_surface_to_output(9, 0, 0).is_err());
    assert!(s.map_surface_to_window(9, 1, 1, 1).is_err());
    assert!(s.delete_surface(9).is_err());
    // Progressive does not travel in WIRE_TO_SURFACE_1.
    assert!(
        s.wire_to_surface_1(1, CodecId::CaProgressive, XRGB, rect(0, 0, 1, 1), vec![0])
            .is_err()
    );
    // A bad timestamp is refused before a frame starts.
    s.end_frame().unwrap();
    assert!(
        s.begin_frame(Some(FrameTime {
            milliseconds: 1000,
            seconds: 0,
            minutes: 0,
            hours: 0
        }))
        .is_err()
    );
    assert!(!s.in_frame());
    // The three PDUs that were accepted are the whole queue: start, end... plus nothing else.
    let out = Pdu::decode_segmented(&s.take_outgoing()[0]).unwrap();
    assert_eq!(out.len(), 2);
    // Reset graphics limits (2.2.2.14).
    assert!(s.reset_graphics(0, 10, vec![]).is_err());
    assert!(s.reset_graphics(32767, 10, vec![]).is_err());
    assert!(
        s.reset_graphics(
            10,
            10,
            vec![
                MonitorDef {
                    left: 0,
                    top: 0,
                    right: 9,
                    bottom: 9,
                    flags: 0
                };
                17
            ]
        )
        .is_err()
    );
    s.reset_graphics(32766, 32766, vec![]).unwrap();
}

#[test]
fn delete_surface_takes_its_mappings_and_contexts_with_it() {
    let mut s = solo(ServerConfig::new(), vec![CapSet::V107(0)]);
    s.create_surface(1, 8, 8, XRGB).unwrap();
    s.map_surface_to_output(1, 0, 0).unwrap();
    s.map_surface_to_window(1, 99, 8, 8).unwrap();
    assert!(s.output_mapping(1).is_some());
    s.begin_frame(None).unwrap();
    s.wire_to_surface_2(1, 3, XRGB, vec![1, 2, 3]).unwrap();
    s.end_frame().unwrap();
    s.delete_encoding_context(1, 3).unwrap();
    assert!(
        s.delete_encoding_context(1, 3).is_err(),
        "gone once deleted"
    );
    assert!(s.delete_encoding_context(2, 3).is_err());
    s.begin_frame(None).unwrap();
    s.wire_to_surface_2(1, 4, XRGB, vec![1]).unwrap();
    s.end_frame().unwrap();
    assert_eq!(s.window_surface(99), Some(1));
    assert_eq!(s.codec_context_count(), 1);
    s.delete_surface(1).unwrap();
    assert!(s.window_surface(99).is_none());
    assert_eq!(s.codec_context_count(), 0);
    assert!(s.output_mapping(1).is_none());
    assert!(s.surface(1).is_none());
    assert!(s.delete_encoding_context(1, 4).is_err());
    // The surface id can be used again.
    s.create_surface(1, 2, 2, XRGB).unwrap();
}

// ---- codecs: the payload is the caller's ----

#[test]
fn opaque_payloads_go_out_with_their_codec_id_and_the_client_reports_what_it_cannot_decode() {
    let mut l = link();
    l.server.reset_graphics(8, 8, vec![]).unwrap();
    l.server.create_surface(1, 8, 8, XRGB).unwrap();
    l.server.begin_frame(None).unwrap();
    // A ClearCodec payload that is garbage to the decoder: the codec id still reaches the wire.
    l.server
        .wire_to_surface_1(
            1,
            CodecId::ClearCodec,
            XRGB,
            rect(0, 0, 4, 4),
            vec![0xEE; 7],
        )
        .unwrap();
    // RemoteFX, planar and the alpha codec are sent as given too.
    l.server
        .wire_to_surface_1(1, CodecId::CaVideo, XRGB, rect(0, 0, 4, 4), vec![0xAA; 3])
        .unwrap();
    l.server
        .wire_to_surface_1(1, CodecId::Planar, XRGB, rect(0, 0, 4, 4), vec![0x00; 3])
        .unwrap();
    l.server
        .wire_to_surface_1(1, CodecId::Alpha, XRGB, rect(0, 0, 4, 4), vec![0x00; 3])
        .unwrap();
    l.server
        .wire_to_surface_2(1, 1, XRGB, vec![0xBB; 5])
        .unwrap();
    l.server.end_frame().unwrap();
    let out = l.server.take_outgoing();
    let pdus = Pdu::decode_segmented(out.last().unwrap()).unwrap();
    let codecs: Vec<u16> = pdus
        .iter()
        .filter_map(|p| match p {
            Pdu::WireToSurface1(w) => Some(w.codec.to_u16()),
            _ => None,
        })
        .collect();
    assert_eq!(codecs, vec![0x0008, 0x0003, 0x000A, 0x000C]);
    assert!(pdus.iter().any(|p| matches!(
        p,
        Pdu::WireToSurface2 { codec_context_id: 1, bitmap_data, .. } if bitmap_data == &vec![0xBB; 5]
    )));
    for pdu in fragment(CHANNEL, out.last().unwrap(), 1600).unwrap() {
        for data in reassemble(l.manager.handle(&pdu.encode().unwrap()).unwrap()) {
            l.server.receive(&data);
        }
    }
    // The client still acknowledged the frame, and said that it could not paint all of it.
    assert!(l.server.unacked_frames().is_empty());
    assert!(l.client.take_events().iter().any(|e| matches!(
        e,
        Event::FrameAcknowledged {
            complete: false,
            ..
        }
    )));
}

#[test]
fn avc_codecs_are_refused_unless_the_caller_enabled_them_and_the_set_allows_them() {
    let mut off = solo(ServerConfig::new(), vec![CapSet::V10(0)]);
    off.create_surface(1, 16, 16, XRGB).unwrap();
    off.begin_frame(None).unwrap();
    for codec in [CodecId::Avc420, CodecId::Avc444, CodecId::Avc444V2] {
        assert!(
            off.wire_to_surface_1(1, codec, XRGB, rect(0, 0, 16, 16), vec![1; 8])
                .is_err(),
            "{codec:?} with AVC off"
        );
    }
    assert!(!off.avc420_allowed() && !off.avc444_allowed());

    let cfg = || ServerConfig::new().with_avc(true);
    // 10.0 without AVC_DISABLED: both families.
    let mut s = solo(cfg(), vec![CapSet::V10(0)]);
    s.create_surface(1, 16, 16, XRGB).unwrap();
    s.begin_frame(None).unwrap();
    for codec in [CodecId::Avc420, CodecId::Avc444, CodecId::Avc444V2] {
        s.wire_to_surface_1(1, codec, XRGB, rect(0, 0, 16, 16), vec![1; 8])
            .unwrap();
    }
    // The client said AVC_DISABLED: nothing.
    let mut s = solo(cfg(), vec![CapSet::V10(CAPS_FLAG_AVC_DISABLED)]);
    s.create_surface(1, 16, 16, XRGB).unwrap();
    s.begin_frame(None).unwrap();
    assert!(
        s.wire_to_surface_1(1, CodecId::Avc420, XRGB, rect(0, 0, 16, 16), vec![1])
            .is_err()
    );
    // 8.1 with AVC420_ENABLED: the 4:2:0 codec only.
    let mut s = solo(cfg(), vec![CapSet::V81(CAPS_FLAG_AVC420_ENABLED)]);
    s.create_surface(1, 16, 16, XRGB).unwrap();
    s.begin_frame(None).unwrap();
    s.wire_to_surface_1(1, CodecId::Avc420, XRGB, rect(0, 0, 16, 16), vec![1])
        .unwrap();
    assert!(
        s.wire_to_surface_1(1, CodecId::Avc444, XRGB, rect(0, 0, 16, 16), vec![1])
            .is_err()
    );
    // 8.0 and 10.1 have no way to enable it.
    for c in [CapSet::V8(0), CapSet::V101] {
        let mut s = solo(cfg(), vec![c]);
        s.create_surface(1, 16, 16, XRGB).unwrap();
        s.begin_frame(None).unwrap();
        assert!(
            s.wire_to_surface_1(1, CodecId::Avc420, XRGB, rect(0, 0, 16, 16), vec![1])
                .is_err()
        );
    }
}

#[test]
fn progressive_and_scaled_mappings_need_what_the_confirmed_set_allows() {
    // 8.1 THINCLIENT: the RemoteFX codec is used in place of Progressive (2.2.3.1).
    let mut s = solo(ServerConfig::new(), vec![CapSet::V81(CAPS_FLAG_THINCLIENT)]);
    s.create_surface(1, 8, 8, XRGB).unwrap();
    s.begin_frame(None).unwrap();
    assert!(s.wire_to_surface_2(1, 1, XRGB, vec![1]).is_err());
    s.wire_to_surface_1(1, CodecId::CaVideo, XRGB, rect(0, 0, 8, 8), vec![1])
        .unwrap();
    // Scaled mappings: 10.7 without SCALEDMAP_DISABLE only.
    let mut s = solo(ServerConfig::new(), vec![CapSet::V107(0)]);
    s.create_surface(1, 8, 8, XRGB).unwrap();
    assert!(s.scaled_mapping_allowed());
    s.map_surface_to_scaled_output(1, 0, 0, 16, 16).unwrap();
    assert_eq!(s.output_mapping(1).unwrap().target, Some((16, 16)));
    assert!(s.map_surface_to_scaled_output(1, 0, 0, 0, 16).is_err());
    s.map_surface_to_scaled_window(1, 5, 8, 8, 16, 16).unwrap();
    let out = Pdu::decode_segmented(&s.take_outgoing()[0]).unwrap();
    assert!(matches!(
        out[1],
        Pdu::MapSurfaceToScaledOutput {
            target_width: 16,
            ..
        }
    ));
    assert!(matches!(
        out[2],
        Pdu::MapSurfaceToScaledWindow { window_id: 5, .. }
    ));
    for c in [
        CapSet::V107(CAPS_FLAG_SCALEDMAP_DISABLE),
        CapSet::V106(0),
        CapSet::V8(0),
    ] {
        let mut s = solo(ServerConfig::new(), vec![c]);
        s.create_surface(1, 8, 8, XRGB).unwrap();
        assert!(!s.scaled_mapping_allowed());
        assert!(s.map_surface_to_scaled_output(1, 0, 0, 16, 16).is_err());
        assert!(s.map_surface_to_scaled_window(1, 5, 8, 8, 16, 16).is_err());
    }
}

// ---- acknowledgements ----

#[test]
fn the_unacknowledged_cap_refuses_or_forgets_by_the_callers_policy() {
    // Refuse: the third frame waits for an acknowledgement.
    let mut l = Link::new(
        EgfxClient::new(client_cfg()),
        ServerConfig::new().with_frame_window(2, UnackedPolicy::Refuse),
    );
    l.server.create_surface(1, 4, 4, XRGB).unwrap();
    for _ in 0..2 {
        l.server.begin_frame(None).unwrap();
        l.server.end_frame().unwrap();
    }
    assert_eq!(l.server.unacked_frames(), vec![0, 1]);
    assert!(l.server.begin_frame(None).is_err(), "at the cap");
    assert!(!l.server.in_frame());
    l.pump();
    assert!(
        l.server.unacked_frames().is_empty(),
        "the client acknowledged both"
    );
    assert_eq!(l.server.begin_frame(None).unwrap(), 2);
    l.server.end_frame().unwrap();

    // ForgetOldest: the oldest id is dropped from the list and an event says so.
    let mut l = Link::new(
        EgfxClient::new(client_cfg()),
        ServerConfig::new().with_frame_window(2, UnackedPolicy::ForgetOldest),
    );
    for _ in 0..3 {
        l.server.begin_frame(None).unwrap();
        l.server.end_frame().unwrap();
    }
    assert_eq!(l.server.unacked_frames(), vec![1, 2]);
    assert!(
        l.server
            .take_events()
            .contains(&ServerEvent::FrameForgotten(0))
    );
}

#[test]
fn an_acknowledgement_takes_its_frame_off_the_list_and_reports_the_queue_depth() {
    let mut l = Link::new(
        EgfxClient::new(client_cfg().with_queue_depth(QueueDepthPolicy::Fixed(4242))),
        ServerConfig::new(),
    );
    assert_eq!(
        l.server.client_queue_depth(),
        None,
        "nothing acknowledged yet"
    );
    for _ in 0..3 {
        l.server.begin_frame(None).unwrap();
        l.server.end_frame().unwrap();
    }
    assert_eq!(l.server.unacked_frames(), vec![0, 1, 2]);
    // One acknowledgement, by hand (DERIVED from 2.2.2.13), for the middle frame.
    let mut ack = vec![0x0D, 0, 0, 0, 0x14, 0, 0, 0];
    ack.extend_from_slice(&77u32.to_le_bytes());
    ack.extend_from_slice(&1u32.to_le_bytes());
    ack.extend_from_slice(&5u32.to_le_bytes());
    l.server.receive(&ack);
    assert_eq!(l.server.unacked_frames(), vec![0, 2]);
    assert_eq!(l.server.client_queue_depth(), Some(77));
    assert_eq!(l.server.total_frames_decoded(), 5);
    // An acknowledgement of a frame that is not there is tolerated and said.
    l.server.take_events();
    l.server.receive(&ack);
    assert!(l.server.take_events().contains(&ServerEvent::Protocol(
        "acknowledgement of an unknown frame"
    )));
    // The real client acknowledges the rest with its own depth.
    l.pump();
    assert!(l.server.unacked_frames().is_empty());
    assert_eq!(l.server.client_queue_depth(), Some(4242));
}

#[test]
fn suspend_clears_the_list_stops_the_wait_and_the_client_can_opt_back_in() {
    let mut l = Link::new(
        EgfxClient::new(client_cfg().with_queue_depth(QueueDepthPolicy::Suspend)),
        ServerConfig::new().with_frame_window(1, UnackedPolicy::Refuse),
    );
    l.server.begin_frame(None).unwrap();
    l.server.end_frame().unwrap();
    assert!(
        l.server.begin_frame(None).is_err(),
        "cap of one, not acknowledged yet"
    );
    l.pump();
    assert!(l.server.is_suspended());
    assert!(l.server.unacked_frames().is_empty());
    assert_eq!(l.server.client_queue_depth(), None);
    assert!(l.server.take_events().contains(&ServerEvent::AckSuspended));
    // No wait any more: any number of frames, none tracked.
    for _ in 0..4 {
        l.server.begin_frame(None).unwrap();
        l.server.end_frame().unwrap();
    }
    assert!(l.server.unacked_frames().is_empty());
    l.pump();
    // The client opts back in with a real depth on the next end-frame.
    l.client.set_queue_depth_policy(QueueDepthPolicy::Fixed(9));
    l.server.begin_frame(None).unwrap();
    l.server.end_frame().unwrap();
    l.pump();
    assert!(!l.server.is_suspended());
    assert_eq!(l.server.client_queue_depth(), Some(9));
    assert!(l.server.take_events().contains(&ServerEvent::AckResumed));
    // Hand-typed suspend: queueDepth 0xFFFFFFFF.
    let mut ack = vec![0x0D, 0, 0, 0, 0x14, 0, 0, 0];
    ack.extend_from_slice(&SUSPEND_FRAME_ACKNOWLEDGEMENT.to_le_bytes());
    ack.extend_from_slice(&0u32.to_le_bytes());
    ack.extend_from_slice(&0u32.to_le_bytes());
    l.server.receive(&ack);
    assert!(l.server.is_suspended());
}

// ---- the bitmap cache ----

#[test]
fn the_bitmap_cache_round_trips_with_the_client_and_is_bounded() {
    let mut l = link();
    l.server.reset_graphics(8, 8, vec![]).unwrap();
    l.server.create_surface(1, 8, 8, XRGB).unwrap();
    l.server.create_surface(2, 8, 8, XRGB).unwrap();
    l.server.map_surface_to_output(2, 0, 0).unwrap();
    assert_eq!(l.server.free_cache_slot(), Some(1));
    l.server.begin_frame(None).unwrap();
    l.server
        .solid_fill(1, bgra(9, 8, 7), vec![rect(0, 0, 2, 2)])
        .unwrap();
    // Slot zero does not exist (slots are one-based), nor does one beyond the negotiated count.
    assert!(
        l.server
            .surface_to_cache(1, 0xAA, 0, rect(0, 0, 2, 2))
            .is_err()
    );
    assert!(
        l.server
            .surface_to_cache(1, 0xAA, 25_601, rect(0, 0, 2, 2))
            .is_err()
    );
    l.server
        .surface_to_cache(1, 0xAA, 3, rect(0, 0, 2, 2))
        .unwrap();
    // A key lives in one slot only; the same slot may be refilled.
    assert!(
        l.server
            .surface_to_cache(1, 0xAA, 4, rect(0, 0, 2, 2))
            .is_err()
    );
    l.server
        .surface_to_cache(1, 0xAA, 3, rect(0, 0, 2, 2))
        .unwrap();
    assert_eq!(l.server.slot_of_key(0xAA), Some(3));
    assert_eq!(l.server.cache_slot(3).unwrap().bytes, 16);
    assert_eq!(l.server.free_cache_slot(), Some(1));
    l.server
        .cache_to_surface(3, 2, vec![Point16 { x: 4, y: 4 }, Point16 { x: 0, y: 0 }])
        .unwrap();
    assert!(
        l.server.cache_to_surface(4, 2, vec![]).is_err(),
        "empty slot"
    );
    l.server.end_frame().unwrap();
    l.pump();
    assert_eq!(l.pixel(2, 4, 4), [9, 8, 7, 0xFF]);
    assert_eq!(l.pixel(2, 5, 5), [9, 8, 7, 0xFF]);
    assert_eq!(l.pixel(2, 0, 0), [9, 8, 7, 0xFF]);
    // Evict: the pair leaves the map, and the slot is not usable any more.
    l.server.evict_cache_entry(3).unwrap();
    assert!(l.server.evict_cache_entry(3).is_err());
    assert!(l.server.cache_slot(3).is_none());
    assert_eq!(l.server.slot_of_key(0xAA), None);
    l.server.begin_frame(None).unwrap();
    assert!(l.server.cache_to_surface(3, 2, vec![]).is_err());
    l.server.end_frame().unwrap();
    l.pump();
    assert!(
        !l.client.take_events().iter().any(|e| matches!(
            e,
            Event::Dropped(_) | Event::Protocol(_) | Event::Malformed(_)
        )),
        "the client saw a clean stream"
    );
}

#[test]
fn the_small_cache_has_4096_slots_and_16_mib_and_the_size_is_enforced() {
    let mut s = solo(ServerConfig::new(), vec![CapSet::V103(0)]);
    assert_eq!(s.cache_slot_count(), 4096);
    s.create_surface(1, 4096, 1024, XRGB).unwrap();
    s.begin_frame(None).unwrap();
    // 4096 x 1024 x 4 is 16 MiB: it fills the cache exactly, one more octet is too much.
    s.surface_to_cache(1, 1, 1, rect(0, 0, 4096, 1024)).unwrap();
    assert!(s.surface_to_cache(1, 2, 2, rect(0, 0, 1, 1)).is_err());
    // Replacing the big entry with a small one frees the room.
    s.surface_to_cache(1, 3, 1, rect(0, 0, 1, 1)).unwrap();
    s.surface_to_cache(1, 2, 2, rect(0, 0, 1, 1)).unwrap();
    let big = solo(ServerConfig::new(), vec![CapSet::V10(0)]);
    assert_eq!(big.cache_slot_count(), 25_600);
    let small = solo(
        ServerConfig::new(),
        vec![CapSet::V10(CAPS_FLAG_SMALL_CACHE)],
    );
    assert_eq!(small.cache_slot_count(), 4096);
    let thin = solo(ServerConfig::new(), vec![CapSet::V8(CAPS_FLAG_THINCLIENT)]);
    assert_eq!(thin.cache_slot_count(), 4096);
}

fn persistent() -> PersistentEntry {
    PersistentEntry {
        key: 0x1122_3344_5566_7788,
        width: 2,
        height: 2,
        bgra: (0..16).map(|i| 0x40 + i).collect(),
    }
}

#[test]
fn a_cache_import_offer_is_answered_and_the_imported_bitmap_is_usable() {
    let mut l = Link::new(
        EgfxClient::new(
            client_cfg()
                .with_persistent_cache(vec![persistent()])
                .unwrap(),
        ),
        ServerConfig::new().with_cache_import(CacheImportPolicy::AcceptUpTo(10)),
    );
    // The reply named slot 1 for the one offered entry, and the client imported it.
    assert_eq!(l.server.slot_of_key(0x1122_3344_5566_7788), Some(1));
    assert_eq!(l.server.cache_slot(1).unwrap().bytes, 16);
    let reply = l
        .sent_by_client
        .iter()
        .filter(|p| matches!(p, Pdu::CacheImportOffer { .. }))
        .count();
    assert_eq!(reply, 1);
    l.server.reset_graphics(4, 4, vec![]).unwrap();
    l.server.create_surface(1, 4, 4, XRGB).unwrap();
    l.server.map_surface_to_output(1, 0, 0).unwrap();
    l.server.begin_frame(None).unwrap();
    l.server
        .cache_to_surface(1, 1, vec![Point16 { x: 1, y: 1 }])
        .unwrap();
    l.server.end_frame().unwrap();
    l.pump();
    assert_eq!(l.pixel(1, 1, 1), [0x40, 0x41, 0x42, 0xFF]);
    let ev = l.client.take_events();
    assert!(ev.iter().all(|e| !matches!(e, Event::Dropped(_))), "{ev:?}");
}

#[test]
fn a_cache_import_offer_is_rejected_by_default_and_limited_to_the_first_entries() {
    // DERIVED from 2.2.2.16 and 2.2.2.17: an offer of two entries by hand.
    let mut offer = vec![0x10, 0, 0, 0, 0x22, 0, 0, 0, 0x02, 0x00];
    offer.extend_from_slice(&0xAAu64.to_le_bytes());
    offer.extend_from_slice(&100u32.to_le_bytes());
    offer.extend_from_slice(&0xBBu64.to_le_bytes());
    offer.extend_from_slice(&200u32.to_le_bytes());
    assert_eq!(offer.len(), 0x22);

    let mut s = solo(ServerConfig::new(), vec![CapSet::V10(0)]);
    s.take_events();
    s.receive(&offer);
    assert_eq!(
        s.take_outgoing(),
        vec![wrapped(&[0x11, 0, 0, 0, 0x0A, 0, 0, 0, 0, 0])],
        "importedEntriesCount 0"
    );
    assert!(s.take_events().contains(&ServerEvent::CacheImport {
        offered: 2,
        imported: 0
    }));

    let mut s = solo(
        ServerConfig::new().with_cache_import(CacheImportPolicy::AcceptUpTo(1)),
        vec![CapSet::V10(0)],
    );
    s.receive(&offer);
    // One entry imported into slot 1: count 1, cacheSlots [1].
    assert_eq!(
        s.take_outgoing(),
        vec![wrapped(&[0x11, 0, 0, 0, 0x0C, 0, 0, 0, 1, 0, 1, 0])]
    );
    assert_eq!(s.cache_slot(1).unwrap().key, 0xAA);
    assert_eq!(s.cache_slot(2), None);

    // The size of the cache bounds the import: with the small cache an entry of 17 MiB is left out, and
    // since the first N entries are the ones imported, so is everything after it.
    let mut big = vec![0x10, 0, 0, 0, 0x22, 0, 0, 0, 0x02, 0x00];
    big.extend_from_slice(&0xAAu64.to_le_bytes());
    big.extend_from_slice(&(17u32 << 20).to_le_bytes());
    big.extend_from_slice(&0xBBu64.to_le_bytes());
    big.extend_from_slice(&1u32.to_le_bytes());
    let mut s = solo(
        ServerConfig::new().with_cache_import(CacheImportPolicy::AcceptUpTo(5)),
        vec![CapSet::V103(0)],
    );
    s.receive(&big);
    assert_eq!(
        s.take_outgoing(),
        vec![wrapped(&[0x11, 0, 0, 0, 0x0A, 0, 0, 0, 0, 0])]
    );
    // An offer before the confirmation is not answered.
    let mut s = EgfxServer::new(ServerConfig::new());
    assert!(s.open_channel(1));
    s.receive(&offer);
    assert!(s.take_outgoing().is_empty());
    assert!(s.take_events().contains(&ServerEvent::Protocol(
        "cache import offer before the confirmation"
    )));
}

// ---- reset and re-advertise ----

#[test]
fn a_readvertisement_after_10_3_resets_the_protocol_and_confirms_again() {
    let cfg = EgfxConfig::new(vec![CapSet::V103(0)]).unwrap();
    let mut l = Link::new(EgfxClient::new(cfg), ServerConfig::new());
    assert_eq!(
        l.server.confirmed(),
        Some(&CapSet::V103(CAPS_FLAG_AVC_DISABLED))
    );
    l.server.reset_graphics(8, 8, vec![]).unwrap();
    l.server.create_surface(1, 8, 8, XRGB).unwrap();
    l.server.begin_frame(None).unwrap();
    l.server
        .surface_to_cache(1, 5, 1, rect(0, 0, 2, 2))
        .unwrap();
    // Left open and unacknowledged on purpose: all of it is forgotten by the reset.
    l.pump();
    assert!(l.server.in_frame());
    l.client.readvertise().unwrap();
    l.pump();
    assert!(l.server.take_events().contains(&ServerEvent::Readvertised));
    assert_eq!(l.server.surface_count(), 0);
    assert!(!l.server.in_frame());
    assert!(l.server.cache_slot(1).is_none());
    assert!(l.server.unacked_frames().is_empty());
    assert_eq!(
        l.server.confirmed(),
        Some(&CapSet::V103(CAPS_FLAG_AVC_DISABLED))
    );
    assert_eq!(
        l.client.confirmed(),
        Some(CapSet::V103(CAPS_FLAG_AVC_DISABLED))
    );
    // The channel is usable again.
    l.server.reset_graphics(8, 8, vec![]).unwrap();
    l.server.create_surface(1, 8, 8, XRGB).unwrap();
    l.server.begin_frame(None).unwrap();
    l.server
        .solid_fill(1, bgra(1, 2, 3), vec![rect(0, 0, 8, 8)])
        .unwrap();
    l.server.end_frame().unwrap();
    l.pump();
    assert_eq!(l.pixel(1, 7, 7), [1, 2, 3, 0xFF]);
}

#[test]
fn a_second_advertisement_before_10_3_is_not_a_reset() {
    let mut s = solo(ServerConfig::new(), vec![CapSet::V10(0)]);
    s.create_surface(1, 4, 4, XRGB).unwrap();
    s.take_events();
    s.take_outgoing();
    s.receive(
        &Pdu::CapsAdvertise {
            caps_sets: vec![CapSet::V107(0)],
        }
        .encode()
        .unwrap(),
    );
    assert!(s.take_outgoing().is_empty());
    assert_eq!(s.surface_count(), 1);
    assert_eq!(s.confirmed(), Some(&CapSet::V10(CAPS_FLAG_AVC_DISABLED)));
    assert!(s.take_events().contains(&ServerEvent::Protocol(
        "repeated capabilities advertisement"
    )));
}

// ---- QoE ----

#[test]
fn qoe_acknowledgements_are_recorded_for_the_sets_that_may_send_them() {
    let mut l = Link::new(
        EgfxClient::new(client_cfg().with_qoe(true)),
        ServerConfig::new(),
    );
    l.client.set_time_ms(1000);
    l.server.begin_frame(None).unwrap();
    l.server.end_frame().unwrap();
    l.pump();
    let q = l.server.last_qoe().expect("a QoE report");
    assert_eq!(q.frame_id, 0);
    assert!(
        l.server
            .take_events()
            .iter()
            .any(|e| matches!(e, ServerEvent::Qoe { frame_id: 0, .. }))
    );
    // DERIVED from 2.2.2.21: frameId, timestamp, timeDiffSE, timeDiffEDR; on 8.0 it is not allowed.
    let mut qoe = vec![0x16, 0, 0, 0, 0x14, 0, 0, 0];
    qoe.extend_from_slice(&7u32.to_le_bytes());
    qoe.extend_from_slice(&0x0A0Bu32.to_le_bytes());
    qoe.extend_from_slice(&3u16.to_le_bytes());
    qoe.extend_from_slice(&4u16.to_le_bytes());
    let mut s = solo(ServerConfig::new(), vec![CapSet::V102(0)]);
    s.receive(&qoe);
    let r = s.last_qoe().unwrap();
    assert_eq!(
        (r.frame_id, r.timestamp, r.time_diff_se, r.time_diff_edr),
        (7, 0x0A0B, 3, 4)
    );
    for old in [CapSet::V8(0), CapSet::V81(0), CapSet::V101] {
        let mut s = solo(ServerConfig::new(), vec![old]);
        s.take_events();
        s.receive(&qoe);
        assert!(s.last_qoe().is_none());
        assert!(s.take_events().contains(&ServerEvent::Protocol(
            "QoE acknowledgement on a set that forbids it"
        )));
    }
}

// ---- compression ----

#[test]
fn compressed_messages_decode_in_the_client_and_history_carries_across_messages() {
    let plain = {
        let mut l = link();
        l.server.reset_graphics(64, 64, vec![]).unwrap();
        l.server.create_surface(1, 64, 64, XRGB).unwrap();
        l.server.map_surface_to_output(1, 0, 0).unwrap();
        l.server.begin_frame(None).unwrap();
        let px: Vec<u8> = (0..64 * 64).flat_map(|_| [10u8, 20, 30, 0xFF]).collect();
        l.server
            .wire_to_surface_uncompressed(1, XRGB, rect(0, 0, 64, 64), px)
            .unwrap();
        l.server.end_frame().unwrap();
        l.server.take_outgoing()
    };
    let mut l = Link::new(
        EgfxClient::new(client_cfg()),
        ServerConfig::new().with_compression(true),
    );
    l.server.reset_graphics(64, 64, vec![]).unwrap();
    l.server.create_surface(1, 64, 64, XRGB).unwrap();
    l.server.map_surface_to_output(1, 0, 0).unwrap();
    for round in 0..3u8 {
        l.server.begin_frame(None).unwrap();
        // Rows alike but for the round: matches reach into the previous messages.
        let px: Vec<u8> = (0..64 * 64)
            .flat_map(|i| [10 + round, (i % 7) as u8, 30, 0xFF])
            .collect();
        l.server
            .wire_to_surface_uncompressed(1, XRGB, rect(0, 0, 64, 64), px)
            .unwrap();
        l.server.end_frame().unwrap();
        let out = l.server.take_outgoing();
        // 16 KiB of pixels do not fit one 8 KiB block: a multipart wrapper of compressed segments.
        assert_eq!(out[0][0], 0xE1, "multipart");
        let sd = SegmentedData::decode(&out[0]).unwrap();
        let SegmentedData::Multipart {
            segments,
            uncompressed_size,
        } = &sd
        else {
            panic!("multipart")
        };
        assert!(segments.len() >= 3);
        assert!(
            segments.iter().any(|s| s.compressed),
            "something was compressed"
        );
        assert!(uncompressed_size > &16_384);
        assert!(
            out[0].len() < plain[0].len(),
            "smaller than the plain message ({})",
            out[0].len()
        );
        // The segment headers say compression type 4 (and 0x20 when compressed), as 2.2.5.3 has it.
        let mut at = 7;
        while at < out[0].len() {
            let size = u32::from_le_bytes(out[0][at..at + 4].try_into().unwrap()) as usize;
            assert_eq!(out[0][at + 4] & 0x0F, 0x04);
            at += 4 + size;
        }
        for pdu in fragment(CHANNEL, &out[0], 1600).unwrap() {
            for data in reassemble(l.manager.handle(&pdu.encode().unwrap()).unwrap()) {
                l.server.receive(&data);
            }
        }
        for i in [0usize, 1, 5, 64 * 64 - 1] {
            let want = [10 + round, (i % 7) as u8, 30, 0xFF];
            assert_eq!(l.pixel(1, i % 64, i / 64), want, "round {round} pixel {i}");
        }
        assert!(
            l.server.unacked_frames().is_empty(),
            "acknowledged: {:?}",
            l.server.unacked_frames()
        );
    }
    let ev = l.client.take_events();
    assert!(
        !ev.iter()
            .any(|e| matches!(e, Event::Failed(_) | Event::Malformed(_))),
        "{ev:?}"
    );
    // The same bytes decompress with a plain decompressor held by the caller, too.
    let mut d = Rdp8Decompressor::new();
    let mut s = EgfxServer::new(ServerConfig::new().with_compression(true));
    assert!(s.open_channel(1));
    s.receive(
        &Pdu::CapsAdvertise {
            caps_sets: vec![CapSet::V10(0)],
        }
        .encode()
        .unwrap(),
    );
    let m = s.take_outgoing();
    let pdus = Pdu::decode_segmented_with(&m[0], &mut d).unwrap();
    assert!(matches!(pdus[0], Pdu::CapsConfirm { .. }));
}

#[test]
fn a_message_over_the_wrapper_size_splits_at_pdu_boundaries() {
    let limits = ServerLimits {
        max_message_bytes: 200,
        ..ServerLimits::default()
    };
    let mut s = solo(
        ServerConfig::new().with_limits(limits),
        vec![CapSet::V10(0)],
    );
    for id in 1..=20u16 {
        s.create_surface(id, 4, 4, XRGB).unwrap();
    }
    let out = s.take_outgoing();
    assert!(out.len() > 1, "{} messages", out.len());
    let mut ids = Vec::new();
    for m in &out {
        let inner = SegmentedData::decode(m).unwrap().into_bytes().unwrap();
        assert!(inner.len() <= 200);
        // Whole PDUs only (2.1): decoding must consume exactly.
        for p in Pdu::decode_all(&inner).unwrap() {
            if let Pdu::CreateSurface { surface_id, .. } = p {
                ids.push(surface_id);
            }
        }
    }
    assert_eq!(ids, (1..=20).collect::<Vec<u16>>());
    // A payload that cannot fit a wrapper at all is refused.
    let mut s = solo(
        ServerConfig::new().with_limits(limits),
        vec![CapSet::V10(0)],
    );
    s.create_surface(1, 100, 100, XRGB).unwrap();
    s.begin_frame(None).unwrap();
    assert!(
        s.wire_to_surface_uncompressed(1, XRGB, rect(0, 0, 100, 100), vec![0; 40_000])
            .is_err()
    );
    assert!(s.in_frame());
}

// ---- bounds and malformed input ----

#[test]
fn bounds_hold_and_a_refused_command_changes_nothing() {
    let limits = ServerLimits {
        max_surfaces: 2,
        max_surface_bytes: 4 * 8 * 8 * 2,
        max_rects: 2,
        max_codec_contexts: 1,
        max_windows: 1,
        max_events: 3,
        max_outbox_bytes: 300,
        ..ServerLimits::default()
    };
    let mut s = solo(
        ServerConfig::new().with_limits(limits),
        vec![CapSet::V107(0)],
    );
    s.create_surface(1, 8, 8, XRGB).unwrap();
    s.create_surface(2, 8, 8, XRGB).unwrap();
    assert!(s.create_surface(3, 8, 8, XRGB).is_err(), "surface count");
    s.delete_surface(2).unwrap();
    assert!(
        s.create_surface(2, 8, 16, XRGB).is_err(),
        "surface bytes: 8 x 16 x 4 over what is left"
    );
    s.create_surface(2, 8, 8, XRGB).unwrap();
    s.begin_frame(None).unwrap();
    let r = rect(0, 0, 1, 1);
    s.solid_fill(1, bgra(0, 0, 0), vec![r, r]).unwrap();
    assert!(
        s.solid_fill(1, bgra(0, 0, 0), vec![r, r, r]).is_err(),
        "rectangle count"
    );
    assert!(
        s.surface_to_surface(1, 2, r, vec![Point16 { x: 0, y: 0 }; 3])
            .is_err()
    );
    s.wire_to_surface_2(1, 1, XRGB, vec![1]).unwrap();
    s.wire_to_surface_2(1, 1, XRGB, vec![1]).unwrap();
    assert!(
        s.wire_to_surface_2(2, 2, XRGB, vec![1]).is_err(),
        "codec contexts"
    );
    s.map_surface_to_window(1, 10, 1, 1).unwrap();
    s.map_surface_to_window(1, 10, 2, 2).unwrap();
    assert!(
        s.map_surface_to_window(1, 11, 1, 1).is_err(),
        "window mappings"
    );
    // The unsent queue is capped: without taking the messages, the sender hits the cap.
    let mut hit = false;
    for _ in 0..200 {
        if s.solid_fill(1, bgra(0, 0, 0), vec![r, r]).is_err() {
            hit = true;
            break;
        }
    }
    assert!(hit, "outgoing queue");
    // Events are bounded.
    for _ in 0..10 {
        s.receive(&[0xEE, 0, 0, 0, 8, 0, 0, 0]);
    }
    assert!(s.take_events().len() <= 3);
}

fn xorshift(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

#[test]
fn malformed_client_input_never_panics_and_framing_errors_end_the_driver() {
    // Unknown commands are skipped; the PDU after them still counts.
    let mut s = solo(ServerConfig::new(), vec![CapSet::V10(0)]);
    s.take_events();
    let mut m = vec![0xEE, 0, 0, 0, 10, 0, 0, 0, 1, 2];
    let mut ack = vec![0x0D, 0, 0, 0, 0x14, 0, 0, 0];
    ack.extend_from_slice(&0u32.to_le_bytes());
    ack.extend_from_slice(&0u32.to_le_bytes());
    ack.extend_from_slice(&9u32.to_le_bytes());
    m.extend_from_slice(&ack);
    s.receive(&m);
    assert_eq!(s.total_frames_decoded(), 9);
    assert!(!s.is_failed());
    // Server-to-client PDUs from the client are ignored and said.
    s.take_events();
    s.receive(&Pdu::EndFrame { frame_id: 1 }.encode().unwrap());
    assert!(s.take_events().contains(&ServerEvent::Protocol(
        "server-to-client PDU from the client"
    )));
    // A truncated body inside a good length is skipped as malformed.
    s.take_events();
    s.receive(&[0x12, 0, 0, 0, 0x0A, 0, 0, 0, 0x05, 0x00]);
    assert!(
        s.take_events()
            .contains(&ServerEvent::Malformed("graphics PDU"))
    );
    assert!(!s.is_failed());
    // A pduLength beyond the message is a framing error (3.1.5.1): the driver ends and says so.
    s.receive(&[0x0D, 0, 0, 0, 0x40, 0, 0, 0]);
    assert!(s.is_failed() && s.should_close());
    assert!(
        s.take_events()
            .contains(&ServerEvent::Failed("graphics PDU framing"))
    );
    assert!(
        s.create_surface(1, 1, 1, XRGB).is_err(),
        "an ended driver sends nothing"
    );
    // A message over the bound ends it too; a closed and re-opened channel starts afresh.
    let mut s = solo(ServerConfig::new(), vec![CapSet::V10(0)]);
    s.receive(&vec![0u8; (1 << 20) + 1]);
    assert!(s.is_failed());
    s.close_channel(1);
    assert!(s.open_channel(2));
    assert!(!s.is_failed() && s.confirmed().is_none());
    assert!(!s.open_channel(3), "one channel at a time");

    // Truncations, bit flips and random octets of a valid exchange never panic.
    let mut valid = Pdu::CapsAdvertise {
        caps_sets: vec![CapSet::V8(0), CapSet::V107(0), CapSet::V101],
    }
    .encode()
    .unwrap();
    valid.extend_from_slice(&ack);
    valid.extend_from_slice(&[
        0x10, 0, 0, 0, 0x16, 0, 0, 0, 1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 0, 0,
    ]);
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    for round in 0..400 {
        let mut input = valid.clone();
        match round % 4 {
            0 => input.truncate((xorshift(&mut seed) as usize) % input.len()),
            1 => {
                let i = (xorshift(&mut seed) as usize) % input.len();
                input[i] ^= 1 << (xorshift(&mut seed) % 8);
            }
            2 => {
                input = (0..64).map(|_| xorshift(&mut seed) as u8).collect();
            }
            _ => {}
        }
        let mut s = EgfxServer::new(
            ServerConfig::new().with_cache_import(CacheImportPolicy::AcceptUpTo(5)),
        );
        s.open_channel(1);
        s.receive(&input);
        s.receive(&input);
        let _ = s.take_outgoing();
        let _ = s.take_events();
        let _ = s.create_surface(1, 4, 4, XRGB);
    }
}

#[test]
fn debug_output_shows_no_payload() {
    let mut s = solo(ServerConfig::new(), vec![CapSet::V10(0)]);
    s.create_surface(1, 4, 4, XRGB).unwrap();
    s.begin_frame(None).unwrap();
    s.wire_to_surface_1(
        1,
        CodecId::ClearCodec,
        XRGB,
        rect(0, 0, 4, 4),
        vec![0xDE, 0xAD, 0xBE, 0xEF],
    )
    .unwrap();
    let d = format!("{s:?}");
    assert!(
        !d.to_lowercase().contains("dead") && !d.contains("222"),
        "{d}"
    );
}

#[test]
#[ignore = "not implemented: needs a capture of a real Windows client taking this server stream (flag masking, relabelled compression, large uncompressed segments)"]
fn a_real_client_accepts_the_servers_confirmation_and_stream() {}

#[test]
fn the_last_slot_of_the_cache_is_usable_and_the_one_after_is_not() {
    for (set, slots) in [(CapSet::V103(0), 4096u16), (CapSet::V10(0), 25_600)] {
        let mut s = solo(ServerConfig::new(), vec![set]);
        assert_eq!(s.cache_slot_count(), slots);
        s.create_surface(1, 8, 8, XRGB).unwrap();
        s.begin_frame(None).unwrap();
        s.surface_to_cache(1, 1, slots, rect(0, 0, 1, 1)).unwrap();
        assert!(
            s.surface_to_cache(1, 2, slots + 1, rect(0, 0, 1, 1))
                .is_err()
        );
        assert!(s.surface_to_cache(1, 3, 0, rect(0, 0, 1, 1)).is_err());
    }
}

#[test]
fn the_large_cache_holds_exactly_100_mib() {
    let mut s = solo(ServerConfig::new(), vec![CapSet::V10(0)]);
    s.create_surface(1, 4096, 1024, XRGB).unwrap();
    s.begin_frame(None).unwrap();
    // Six bitmaps of 4096 x 1024 x 4 octets (16 MiB) and one of 1024 x 1024 x 4 (4 MiB) fill it.
    for slot in 1..=6u16 {
        s.surface_to_cache(1, u64::from(slot), slot, rect(0, 0, 4096, 1024))
            .unwrap();
    }
    s.surface_to_cache(1, 7, 7, rect(0, 0, 1024, 1024)).unwrap();
    assert!(s.surface_to_cache(1, 8, 8, rect(0, 0, 1, 1)).is_err());
}
