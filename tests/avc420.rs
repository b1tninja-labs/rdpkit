//! AVC420 (`src/avc420.rs`, the decoder path of `src/egfx_client.rs`). No H.264 is decoded here: the decoder is a
//! fake that returns planes the test made. The server end is the crate's own `EgfxServer`, so nothing below says
//! what a real server does. The metablock octets are DERIVED by hand from the field tables of MS-RDPEGFX 2.2.4.4,
//! 2.2.4.4.1, 2.2.4.4.2 and 2.2.1.2; the converted colours are worked by hand from the matrices of 3.3.8.3.1.

use std::sync::{Arc, Mutex, MutexGuard};

use rdpkit::avc420::{
    Avc420Decoder, Avc420Error, Avc420Stream, Avc420Unit, QuantQuality, Region, Yuv420Frame,
    rgb_from_yuv, yuv_from_rgb,
};
use rdpkit::dvc::{CapsRequest, DvcPdu, DvcReassembler, Sender, fragment};
use rdpkit::dvc_manager::{DvcLimits, DvcManager};
use rdpkit::egfx::{
    self, CAPS_FLAG_AVC_DISABLED, CAPS_FLAG_AVC420_ENABLED, CAPS_FLAG_SMALL_CACHE,
    CAPS_FLAG_THINCLIENT, CapSet, CodecId, Pdu, PixelFormat, Rect16,
};
use rdpkit::egfx_client::{EgfxClient, EgfxConfig, EgfxDriver, EgfxLimits, Event};
use rdpkit::egfx_server::{EgfxServer, ServerConfig};
use rdpkit::screen::{Screen, Unsupported};

const CHANNEL: u32 = 5;
const XRGB: PixelFormat = PixelFormat::Xrgb8888;
const OFFER: u32 = CAPS_FLAG_SMALL_CACHE | CAPS_FLAG_AVC420_ENABLED;

fn rect(left: u16, top: u16, right: u16, bottom: u16) -> Rect16 {
    Rect16 {
        left,
        top,
        right,
        bottom,
    }
}

fn region(r: Rect16) -> Region {
    Region {
        rect: r,
        quant: QuantQuality {
            qp_val: 22,
            quality_val: 100,
        },
    }
}

fn payload(rects: &[Rect16], bitstream: &[u8]) -> Vec<u8> {
    Avc420Stream {
        regions: rects.iter().map(|&r| region(r)).collect(),
        bitstream,
    }
    .encode()
    .unwrap()
}

// ---- the fake decoder ----

/// What the fake decoder does on the next call.
#[derive(Clone, Copy, Default, PartialEq)]
enum Answer {
    /// A 32 by 32 picture: Y 100, U 90, V 200 except where noted.
    #[default]
    Picture,
    Fail,
    ShortLuma,
    ShortChroma,
    SmallStride,
    Empty,
    Huge,
}

#[derive(Default)]
struct Log {
    answer: Answer,
    decoded: Vec<(u16, Vec<Rect16>, Vec<u8>)>,
    rejected: Vec<(u16, usize)>,
    forgotten: Vec<u16>,
    resets: u32,
}

const SIDE: usize = 32;
/// Strides wider than the rows, so that a converter ignoring them paints the wrong pixels.
const Y_STRIDE: usize = 40;
const C_STRIDE: usize = 24;

/// The log the test and the decoder (which must be `Send + Sync`) both hold.
#[derive(Clone, Default)]
struct Shared(Arc<Mutex<Log>>);

impl Shared {
    fn borrow(&self) -> MutexGuard<'_, Log> {
        self.0.lock().unwrap()
    }

    fn borrow_mut(&self) -> MutexGuard<'_, Log> {
        self.borrow()
    }
}

struct Fake {
    log: Shared,
    y: Vec<u8>,
    u: Vec<u8>,
    v: Vec<u8>,
}

impl Fake {
    fn boxed() -> (Box<Self>, Shared) {
        let log = Shared::default();
        let mut y = vec![0xEE; Y_STRIDE * SIDE];
        for row in 0..SIDE {
            y[row * Y_STRIDE..row * Y_STRIDE + SIDE].fill(100);
        }
        // Luma (3, 2) differs from its neighbours; chroma sample (1, 1), which covers pixels 2..4 by 2..4, is grey.
        y[2 * Y_STRIDE + 3] = 200;
        let mut u = vec![0xEE; C_STRIDE * SIDE / 2];
        let mut v = u.clone();
        for row in 0..SIDE / 2 {
            u[row * C_STRIDE..row * C_STRIDE + SIDE / 2].fill(90);
            v[row * C_STRIDE..row * C_STRIDE + SIDE / 2].fill(200);
        }
        u[C_STRIDE + 1] = 128;
        v[C_STRIDE + 1] = 128;
        let fake = Box::new(Self {
            log: log.clone(),
            y,
            u,
            v,
        });
        (fake, log)
    }
}

impl Avc420Decoder for Fake {
    fn decode(&mut self, unit: &Avc420Unit<'_>) -> Result<Yuv420Frame<'_>, Avc420Error> {
        let mut log = self.log.borrow_mut();
        log.decoded.push((
            unit.surface_id,
            unit.regions.iter().map(|r| r.rect).collect(),
            unit.bitstream.to_vec(),
        ));
        let mut f = Yuv420Frame {
            width: SIDE,
            height: SIDE,
            y: &self.y,
            y_stride: Y_STRIDE,
            u: &self.u,
            u_stride: C_STRIDE,
            v: &self.v,
            v_stride: C_STRIDE,
        };
        match log.answer {
            Answer::Picture => {}
            Answer::Fail => return Err(Avc420Error("no reference picture")),
            Answer::ShortLuma => f.y = &self.y[..Y_STRIDE * (SIDE - 1) + SIDE - 1],
            Answer::ShortChroma => f.v = &self.v[..C_STRIDE * (SIDE / 2 - 1) + SIDE / 2 - 1],
            Answer::SmallStride => f.u_stride = SIDE / 2 - 1,
            Answer::Empty => f.width = 0,
            Answer::Huge => {
                f.height = usize::MAX;
                f.y_stride = usize::MAX;
            }
        }
        Ok(f)
    }

    fn rejected(&mut self, surface_id: u16, bitmap_data: &[u8]) {
        self.log
            .borrow_mut()
            .rejected
            .push((surface_id, bitmap_data.len()));
    }

    fn forget(&mut self, surface_id: u16) {
        self.log.borrow_mut().forgotten.push(surface_id);
    }

    fn reset(&mut self) {
        self.log.borrow_mut().resets += 1;
    }
}

/// The colour of the fake picture almost everywhere, as B, G, R, 0xFF. By hand: D = -38, E = 72;
/// R = (25600 + 403 * 72) >> 8 = 213, G = (25600 + 1824 - 8640) >> 8 = 73, B = (25600 - 18050) >> 8 = 29.
const PLAIN: [u8; 4] = [29, 73, 213, 0xFF];
/// Under the grey chroma sample: R = G = B = Y.
const GREY: [u8; 4] = [100, 100, 100, 0xFF];
const BRIGHT: [u8; 4] = [200, 200, 200, 0xFF];
const BLACK: [u8; 4] = [0, 0, 0, 0xFF];

// ---- the two ends ----

struct Link {
    manager: DvcManager,
    client: EgfxClient,
    server: EgfxServer,
    /// Every graphics message the client sent, decoded.
    sent_by_client: Vec<Pdu>,
    events: Vec<Event>,
}

fn reassemble(pdus: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut re = DvcReassembler::new(CHANNEL, 1 << 24);
    pdus.iter()
        .filter_map(|p| {
            re.push(&DvcPdu::decode(p, Sender::Client).unwrap())
                .unwrap()
        })
        .collect()
}

impl Link {
    fn new(client: EgfxClient, server_cfg: ServerConfig) -> Self {
        let mut manager = DvcManager::new(DvcLimits::default());
        manager
            .register(egfx::CHANNEL_NAME, client.handler())
            .unwrap();
        manager
            .handle(&DvcPdu::CapsRequest(CapsRequest::V1).encode().unwrap())
            .unwrap();
        manager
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
        let mut server = EgfxServer::new(server_cfg);
        assert!(server.open_channel(CHANNEL));
        let mut l = Self {
            manager,
            client,
            server,
            sent_by_client: Vec::new(),
            events: Vec::new(),
        };
        l.pump();
        l
    }

    /// With a decoder, AVC on at the server, a 32 by 32 XRGB surface 1 mapped at the origin of the output.
    fn with_surface() -> (Self, Shared) {
        let (fake, log) = Fake::boxed();
        let client = EgfxClient::with_avc420_decoder(config(), fake);
        let mut l = Self::new(client, ServerConfig::new().with_avc(true));
        l.server.reset_graphics(32, 32, vec![]).unwrap();
        l.server.create_surface(1, 32, 32, XRGB).unwrap();
        l.server.map_surface_to_output(1, 0, 0).unwrap();
        l.pump();
        l.events.clear();
        (l, log)
    }

    fn pump(&mut self) {
        for _ in 0..16 {
            let mut replies = Vec::new();
            for m in self.client.take_outgoing() {
                replies.extend(self.manager.send(CHANNEL, &m).unwrap());
            }
            for m in self.server.take_outgoing() {
                for pdu in fragment(CHANNEL, &m, 1600).unwrap() {
                    replies.extend(self.manager.handle(&pdu.encode().unwrap()).unwrap());
                }
            }
            self.events.extend(self.client.take_events());
            if replies.is_empty() {
                return;
            }
            for data in reassemble(&replies) {
                self.sent_by_client
                    .extend(Pdu::decode_all(&data).unwrap_or_default());
                self.server.receive(&data);
            }
        }
        panic!("the exchange does not settle");
    }

    /// One frame holding one AVC420 command on surface 1.
    fn frame(&mut self, dest: Rect16, data: Vec<u8>) {
        self.server.begin_frame(None).unwrap();
        self.server
            .wire_to_surface_1(1, CodecId::Avc420, XRGB, dest, data)
            .unwrap();
        self.server.end_frame().unwrap();
        self.pump();
    }

    fn pixel(&self, x: usize, y: usize) -> [u8; 4] {
        self.client
            .with_surface(1, |s| {
                let i = (y * usize::from(s.width) + x) * 4;
                s.bgra[i..i + 4].try_into().unwrap()
            })
            .unwrap()
    }

    fn failures(&self) -> Vec<&'static str> {
        self.events
            .iter()
            .filter_map(|e| match e {
                Event::Avc420Failed {
                    surface_id: 1,
                    reason,
                } => Some(*reason),
                _ => None,
            })
            .collect()
    }

    fn untouched(&self) -> bool {
        self.client
            .with_surface(1, |s| s.bgra.chunks_exact(4).all(|p| p == BLACK))
            .unwrap()
    }
}

fn config() -> EgfxConfig {
    EgfxConfig::new(vec![
        CapSet::V10(0),
        CapSet::V81(CAPS_FLAG_SMALL_CACHE),
        CapSet::V8(0),
    ])
    .unwrap()
}

// ---- layout ----

#[test]
fn the_metablock_lists_all_rectangles_then_all_quality_pairs() {
    let octets = [
        2, 0, 0, 0, // numRegionRects
        1, 0, 2, 0, 3, 0, 4, 0, // left 1, top 2, right 3, bottom 4
        0x10, 0x01, 0, 0, 0x20, 0x01, 8, 0, // 272, 0, 288, 8
        0x96, 100, 0x3F, 7, // qp 22 progressive, quality 100; qp 63, quality 7
        0, 0, 0, 1, 0x65, // bitstream
    ];
    let s = Avc420Stream::decode(&octets).unwrap();
    assert_eq!(
        s.regions.iter().map(|r| r.rect).collect::<Vec<_>>(),
        vec![rect(1, 2, 3, 4), rect(272, 0, 288, 8)]
    );
    let q = s.regions[0].quant;
    assert_eq!((q.qp(), q.progressive(), q.quality_val), (22, true, 100));
    let q = s.regions[1].quant;
    assert_eq!((q.qp(), q.progressive(), q.quality_val), (63, false, 7));
    assert_eq!(s.bitstream, [0, 0, 0, 1, 0x65]);
    assert_eq!(s.encode().unwrap(), octets);
    // Any cut inside the metablock is refused; no count is taken on trust.
    for n in 0..4 + 2 * 10 {
        assert!(Avc420Stream::decode(&octets[..n]).is_err(), "{n}");
    }
    assert!(Avc420Stream::decode(&[0xFF; 64]).is_err());
    assert_eq!(Avc420Stream::decode(&[0, 0, 0, 0]).unwrap().bitstream, b"");
    assert!(!format!("{s:?}").contains("101"), "no bitstream in Debug");
}

#[test]
fn the_conversion_is_the_full_range_bt709_matrix_with_a_plain_shift() {
    assert_eq!(rgb_from_yuv(100, 90, 200), [213, 73, 29]);
    assert_eq!(rgb_from_yuv(0, 128, 128), [0, 0, 0]);
    assert_eq!(rgb_from_yuv(255, 128, 128), [255, 255, 255]);
    // Clamped at both ends.
    assert_eq!(rgb_from_yuv(255, 255, 255), [255, 171, 255]);
    assert_eq!(rgb_from_yuv(0, 0, 0), [0, 84, 0]);
    // A negative sum is shifted arithmetically: (256 - 475) >> 8 is -1, clamped; (256 * 10 - 48) >> 8 = 9.
    assert_eq!(rgb_from_yuv(10, 129, 128), [10, 9, 11]);
    // Forward: white, and pure red (54 * 255 >> 8 = 53; (-29 * 255 >> 8) + 128 = 99; V clamps at 255).
    assert_eq!(yuv_from_rgb(255, 255, 255), [254, 128, 128]);
    assert_eq!(yuv_from_rgb(255, 0, 0), [53, 99, 255]);
}

// ---- negotiation ----

#[test]
fn a_decoder_changes_the_advertisement_and_none_leaves_it_as_it_was() {
    let mut plain = EgfxDriver::new(config());
    assert!(plain.open(1));
    assert_eq!(plain.advertised(), config().caps());
    let want = Pdu::CapsAdvertise {
        caps_sets: vec![
            CapSet::V10(CAPS_FLAG_AVC_DISABLED),
            CapSet::V81(CAPS_FLAG_SMALL_CACHE),
            CapSet::V8(0),
        ],
    };
    assert_eq!(plain.take_outgoing(), vec![want.encode().unwrap()]);
    assert_eq!(plain.take_events(), []);

    let mut d = EgfxDriver::with_avc420_decoder(config(), Fake::boxed().0);
    assert!(d.open(1));
    let want = [CapSet::V81(OFFER), CapSet::V8(0)];
    assert_eq!(d.advertised(), want);
    assert_eq!(
        d.take_outgoing(),
        vec![
            Pdu::CapsAdvertise {
                caps_sets: want.to_vec()
            }
            .encode()
            .unwrap()
        ]
    );
    assert_eq!(d.take_events(), []);
    // A list with no 8.1 set gains one; THINCLIENT stays on a listed 8.1 set.
    let only10 = EgfxConfig::new(vec![CapSet::V103(0)]).unwrap();
    let d = EgfxDriver::with_avc420_decoder(only10, Fake::boxed().0);
    assert_eq!(d.advertised(), [CapSet::V81(OFFER)]);
    let thin = EgfxConfig::new(vec![CapSet::V81(CAPS_FLAG_THINCLIENT)]).unwrap();
    let d = EgfxDriver::with_avc420_decoder(thin, Fake::boxed().0);
    assert_eq!(d.advertised(), [CapSet::V81(OFFER | CAPS_FLAG_THINCLIENT)]);
    // An 8.1 set that is added takes the thin-client choice of version 8 with it.
    let thin = EgfxConfig::new(vec![CapSet::V8(CAPS_FLAG_THINCLIENT)]).unwrap();
    let d = EgfxDriver::with_avc420_decoder(thin, Fake::boxed().0);
    assert_eq!(
        d.advertised(),
        [
            CapSet::V8(CAPS_FLAG_THINCLIENT),
            CapSet::V81(OFFER | CAPS_FLAG_THINCLIENT)
        ]
    );
}

#[test]
fn the_driver_stays_send_and_sync() {
    fn both<T: Send + Sync>() {}
    both::<EgfxDriver>();
}

#[test]
fn the_decoder_is_reset_when_the_channel_opens_and_closes() {
    let (fake, log) = Fake::boxed();
    let mut d = EgfxDriver::with_avc420_decoder(config(), fake);
    assert_eq!(log.borrow().resets, 0);
    assert!(d.open(1));
    assert_eq!(log.borrow().resets, 1);
    d.closed(2);
    assert_eq!(log.borrow().resets, 1, "another channel");
    d.closed(1);
    assert_eq!(log.borrow().resets, 2);
    assert!(d.open(1));
    assert_eq!(log.borrow().resets, 3);
}

#[test]
fn readvertising_warns_again() {
    let cfg = EgfxConfig::advertise_exactly(vec![CapSet::V103(0)]).unwrap();
    let l = Link::new(EgfxClient::new(cfg), ServerConfig::new().with_avc(true));
    assert_eq!(l.client.confirmed(), Some(CapSet::V103(0)));
    let first: Vec<Event> = l
        .events
        .iter()
        .filter(|e| matches!(e, Event::CapsWarning(_)))
        .cloned()
        .collect();
    assert_ne!(first, [] as [Event; 0]);
    let _ = l.client.take_events();
    l.client.readvertise().unwrap();
    let mut want = vec![Event::Readvertised];
    want.extend(first);
    assert_eq!(l.client.take_events(), want);
}

#[test]
fn the_crate_server_confirms_avc420_only_when_both_ends_have_it() {
    let (l, _) = Link::with_surface();
    assert_eq!(l.client.confirmed(), Some(CapSet::V81(OFFER)));
    assert!(l.server.avc420_allowed() && !l.server.avc444_allowed());
    assert_eq!(l.server.cache_slot_count(), 4_096);

    let client = EgfxClient::with_avc420_decoder(config(), Fake::boxed().0);
    let l = Link::new(client, ServerConfig::new());
    assert_eq!(
        l.client.confirmed(),
        Some(CapSet::V81(CAPS_FLAG_SMALL_CACHE))
    );
    assert!(!l.server.avc420_allowed());

    let l = Link::new(
        EgfxClient::new(config()),
        ServerConfig::new().with_avc(true),
    );
    assert_eq!(
        l.client.confirmed(),
        Some(CapSet::V10(CAPS_FLAG_AVC_DISABLED))
    );
    assert!(!l.server.avc420_allowed());
}

#[test]
fn a_caller_may_advertise_anything_and_is_warned() {
    let odd = vec![
        CapSet::V101,
        CapSet::V81(CAPS_FLAG_AVC420_ENABLED),
        CapSet::V10(CAPS_FLAG_AVC_DISABLED),
    ];
    let cfg = EgfxConfig::advertise_exactly(odd.clone()).unwrap();
    let mut d = EgfxDriver::with_avc420_decoder(cfg.clone(), Fake::boxed().0);
    assert!(d.open(1));
    assert_eq!(d.advertised(), odd);
    let warnings = |d: &mut EgfxDriver| {
        d.take_events()
            .into_iter()
            .map(|e| match e {
                Event::CapsWarning(w) => w,
                other => panic!("{other:?}"),
            })
            .collect::<Vec<_>>()
    };
    let w = warnings(&mut d);
    assert_eq!(w.len(), 3, "{w:?}");
    assert!(w[0].contains("AVC444") && w[1].contains("outranks") && w[2].contains("SMALL_CACHE"));
    // Without a decoder the promise of AVC itself is the warning.
    let mut d = EgfxDriver::new(cfg);
    assert!(d.open(1));
    assert!(warnings(&mut d).iter().any(|w| w.contains("no decoder")));
    // A decoder and no set that offers AVC420.
    let cfg = EgfxConfig::advertise_exactly(vec![CapSet::V8(0)]).unwrap();
    let mut d = EgfxDriver::with_avc420_decoder(cfg, Fake::boxed().0);
    assert!(d.open(1));
    assert_eq!(
        warnings(&mut d),
        ["there is a decoder and no set offers AVC420"]
    );
    // Only what cannot go on the wire is refused (3.3.5.18).
    assert!(EgfxConfig::advertise_exactly(vec![]).is_err());
    assert!(EgfxConfig::advertise_exactly(vec![CapSet::V8(0), CapSet::V8(1)]).is_err());

    // What was advertised may be confirmed, 10.1 included.
    for set in [CapSet::V101, CapSet::V102(0)] {
        let cfg = EgfxConfig::advertise_exactly(vec![set.clone()]).unwrap();
        let client = EgfxClient::with_avc420_decoder(cfg, Fake::boxed().0);
        let l = Link::new(client, ServerConfig::new().with_avc(true));
        assert_eq!(l.client.confirmed(), Some(set));
        assert!(!l.client.is_failed());
    }
}

// ---- painting ----

#[test]
fn a_frame_is_decoded_converted_and_written_only_inside_the_regions() {
    let (mut l, log) = Link::with_surface();
    let rects = [rect(1, 1, 6, 5), rect(20, 30, 40, 40)];
    // The bounding rectangle places nothing: its corner is not the corner of the picture.
    l.frame(rect(1, 1, 32, 32), payload(&rects, &[0, 0, 1, 9]));
    assert_eq!(
        log.borrow().decoded,
        vec![(1, rects.to_vec(), vec![0, 0, 1, 9])]
    );
    assert!(l.failures().is_empty(), "{:?}", l.events);
    for y in 0..32 {
        for x in 0..32 {
            let inside =
                ((1..6).contains(&x) && (1..5).contains(&y)) || ((20..32).contains(&x) && y >= 30);
            let want = match (x, y) {
                _ if !inside => BLACK,
                (3, 2) => BRIGHT,
                (2 | 3, 2 | 3) => GREY,
                _ => PLAIN,
            };
            assert_eq!(l.pixel(x, y), want, "{x},{y}");
        }
    }
    let output = |x: usize, y: usize| {
        l.client
            .with_output(|o| {
                let i = (y * 32 + x) * 4;
                <[u8; 4]>::try_from(&o.bgra[i..i + 4]).unwrap()
            })
            .unwrap()
    };
    assert_eq!((output(1, 1), output(31, 31)), (PLAIN, PLAIN));
    assert_eq!(l.client.frames_decoded(), 1);
    assert_eq!(l.server.unacked_frames().len(), 0);
}

#[test]
fn painting_leaves_the_alpha_of_an_argb_surface_alone() {
    let (mut l, _) = Link::with_surface();
    l.server.delete_surface(1).unwrap();
    l.server
        .create_surface(1, 32, 32, PixelFormat::Argb8888)
        .unwrap();
    l.pump();
    let before = l.pixel(0, 0)[3];
    assert_ne!(before, 0xFF, "or the test cannot tell");
    l.frame(rect(0, 0, 8, 8), payload(&[rect(0, 0, 8, 8)], &[1]));
    assert!(l.failures().is_empty(), "{:?}", l.events);
    assert_eq!(l.pixel(0, 0), [PLAIN[0], PLAIN[1], PLAIN[2], before]);
}

#[test]
fn a_decode_error_or_a_bad_picture_leaves_the_surface_as_it_was() {
    for (answer, want) in [
        (Answer::Fail, "no reference picture"),
        (Answer::ShortLuma, "decoder planes"),
        (Answer::ShortChroma, "decoder planes"),
        (Answer::SmallStride, "decoder planes"),
        (Answer::Empty, "decoder planes"),
        (Answer::Huge, "decoder planes"),
    ] {
        let (mut l, log) = Link::with_surface();
        log.borrow_mut().answer = answer;
        l.frame(rect(0, 0, 16, 16), payload(&[rect(0, 0, 16, 16)], &[1]));
        assert_eq!(l.failures(), [want]);
        assert!(l.untouched(), "{want}");
        assert_eq!(l.client.frames_decoded(), 0);
        // Acknowledged all the same, so that the server goes on.
        assert_eq!(l.server.unacked_frames().len(), 0);
        // The next frame is decoded as usual.
        log.borrow_mut().answer = Answer::Picture;
        l.frame(rect(0, 0, 16, 16), payload(&[rect(0, 0, 16, 16)], &[2]));
        assert_eq!(l.pixel(0, 0), PLAIN);
        assert_eq!(l.client.frames_decoded(), 1);
    }
}

#[test]
fn every_rectangle_is_checked_before_any_pixel_is_written() {
    let good = rect(0, 0, 8, 8);
    for (bad, want) in [
        (rect(8, 8, 8, 16), "empty or inverted region rectangle"),
        (rect(9, 8, 8, 16), "empty or inverted region rectangle"),
        (rect(8, 9, 16, 8), "empty or inverted region rectangle"),
    ] {
        let (mut l, log) = Link::with_surface();
        l.frame(rect(0, 0, 32, 32), payload(&[good, bad], &[1]));
        assert_eq!(l.failures(), [want], "{bad:?}");
        assert!(l.untouched(), "{bad:?}");
        assert_eq!(log.borrow().decoded.len(), 1, "the stream is kept up");
    }
    // A surface wider than the picture: a rectangle past the picture is refused, one past the surface only is
    // clipped to it.
    let (mut l, _) = Link::with_surface();
    l.server.create_surface(1, 48, 48, XRGB).unwrap_err();
    l.server.delete_surface(1).unwrap();
    l.server.create_surface(1, 48, 48, XRGB).unwrap();
    l.frame(
        rect(0, 0, 48, 48),
        payload(&[good, rect(30, 0, 33, 4)], &[1]),
    );
    assert_eq!(l.failures(), ["region rectangle outside the picture"]);
    assert!(l.untouched());
    // A rectangle wholly outside the surface writes nothing and is no error.
    l.events.clear();
    l.frame(
        rect(0, 0, 48, 48),
        payload(&[rect(100, 100, 108, 108)], &[1]),
    );
    assert!(l.failures().is_empty() && l.untouched());
}

#[test]
fn bounds_metablocks_and_the_work_budget_are_enforced() {
    let limits = EgfxLimits {
        max_rects: 2,
        max_work_pixels: 1500,
        ..EgfxLimits::default()
    };
    let (fake, log) = Fake::boxed();
    let client = EgfxClient::with_avc420_decoder(config().with_limits(limits), fake);
    let mut l = Link::new(client, ServerConfig::new().with_avc(true));
    l.server.create_surface(1, 32, 32, XRGB).unwrap();
    l.pump();
    let one = rect(0, 0, 1, 1);
    l.frame(rect(0, 0, 32, 32), payload(&[one, one, one], &[1]));
    assert_eq!(l.failures(), ["too many region rectangles"]);
    // Two overlapping 32 by 32 rectangles cost 2048 of the 1500.
    let all = rect(0, 0, 32, 32);
    l.events.clear();
    l.frame(all, payload(&[all, all], &[1]));
    assert_eq!(l.failures(), ["work budget"]);
    assert!(l.untouched());
    l.events.clear();
    l.frame(all, vec![9, 0, 0, 0, 1]);
    assert_eq!(l.failures(), ["metablock"]);
    assert_eq!(log.borrow().rejected, [(1, 5)]);
    assert_eq!(log.borrow().decoded.len(), 2);
}

#[test]
fn the_decoder_hears_of_surfaces_that_go_and_of_resets() {
    let (mut l, log) = Link::with_surface();
    // One guard at a time: a second lock in the same statement would never return.
    let resets = log.borrow().resets;
    let before = log.borrow().forgotten.clone();
    assert_eq!(before, [1], "the creation");
    l.server.delete_surface(1).unwrap();
    l.pump();
    assert_eq!(log.borrow().forgotten, [1, 1]);
    assert_eq!(log.borrow().resets, resets);
}

#[test]
fn a_screen_counts_an_avc420_frame_that_was_not_painted() {
    let (mut l, log) = Link::with_surface();
    log.borrow_mut().answer = Answer::Fail;
    l.frame(rect(0, 0, 16, 16), payload(&[rect(0, 0, 16, 16)], &[1]));
    let mut screen = Screen::new();
    screen.count_egfx_events(&l.events);
    assert_eq!(screen.unsupported(), [(Unsupported::EgfxAvc, 1)]);
}

#[test]
fn random_payloads_and_decoder_answers_never_panic() {
    let (mut l, log) = Link::with_surface();
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let answers = [
        Answer::Picture,
        Answer::Fail,
        Answer::ShortLuma,
        Answer::Huge,
    ];
    for _ in 0..600 {
        log.borrow_mut().answer = answers[(next() % 4) as usize];
        let mut data = if next() % 2 == 0 {
            let r: Vec<Rect16> = (0..next() % 4)
                .map(|_| {
                    let mut edge = || match next() % 8 {
                        0 => u16::MAX,
                        _ => (next() % 40) as u16,
                    };
                    rect(edge(), edge(), edge(), edge())
                })
                .collect();
            payload(&r, &[1, 2, 3])
        } else {
            (0..next() % 40).map(|_| next().to_le_bytes()[0]).collect()
        };
        if next() % 3 == 0 {
            data.truncate(data.len() / 2);
        }
        l.frame(rect(0, 0, 32, 32), data);
        assert!(!l.client.is_failed());
        l.events.clear();
    }
}

#[test]
#[ignore = "not implemented: needs an H.264 decoder outside this crate and a capture from a real server"]
fn a_real_servers_avc420_frames_paint_as_its_screen() {}
