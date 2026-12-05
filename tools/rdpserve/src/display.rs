//! Putting the pattern on the client's screen, two ways.
//!
//! [`Painter`] owns the picture: it renders frame `n` of [`crate::pattern`], keeps the last frame sent and hands out the
//! tiles that changed. Two encoders turn tiles into wire octets:
//!
//! * [`bitmap_bodies`]: Bitmap Update bodies (`rdpkit::update_server`: `bitmap_rect` with the Interleaved RLE
//!   compressor where it is smaller, `pack_bitmap_updates`), to go in fast-path or slow-path updates;
//! * [`EgfxChannel`]: the graphics pipeline (`rdpkit::egfx_server`), one surface mapped to the output, one frame per
//!   tick with uncompressed or `ClearCodec` wire-to-surface payloads, acknowledgements accounted by the library driver.
//!   It is a `DvcServerHandler`, so `rdpkit::dvc_server::DvcServerManager` hosts it on the `drdynvc` channel and the
//!   caller reaches it again with `handler_as_mut`.
//!
//! Neither encoder touches a socket. Everything here has only been read back by `rdpkit`'s own client decoders.

use std::any::Any;

use rdpkit::Error;
use rdpkit::clearcodec::{ClearEncoder, Composite, EncodeOptions};
use rdpkit::dvc_server::DvcServerHandler;
use rdpkit::egfx::{CodecId, MonitorDef, PixelFormat, Rect16};
use rdpkit::egfx_server::{EgfxServer, ServerConfig as GfxConfig, ServerEvent, UnackedPolicy};
use rdpkit::update_server::{BitmapCoding, bitmap_rect, pack_bitmap_updates};

use crate::pattern::{self, Rect};

/// The side of the tiles a frame is cut into.
pub const TILE: u16 = 64;
/// The most Bitmap Update body octets in one update: well inside one Share Data PDU (16383) and one fast-path PDU.
pub const MAX_BODY: usize = 8_000;
/// The most frames the graphics driver lets go unacknowledged before this server stops sending.
pub const EGFX_MAX_UNACKED: usize = 8;
/// The surface id of the one surface.
pub const SURFACE_ID: u16 = 1;

/// A rectangle of changed pixels with its octets (four per pixel, B, G, R, 0xFF).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tile {
    /// Where it goes.
    pub rect: Rect,
    /// Its pixels.
    pub bgrx: Vec<u8>,
}

/// A frame ready to send; [`Painter::commit`] makes it the one the client is believed to show.
pub struct Prepared {
    /// The frame number.
    pub number: u32,
    /// The tiles to send.
    pub tiles: Vec<Tile>,
    full: Vec<u8>,
}

/// The picture and what has been sent of it.
pub struct Painter {
    w: u16,
    h: u16,
    next: u32,
    last: Option<Vec<u8>>,
    freeze_at: Option<u32>,
}

impl Painter {
    /// A painter for a `w` by `h` desktop.
    ///
    /// # Errors
    /// A description when the size is below [`pattern::MIN_SIDE`] or above 4096 (an EGFX surface and a Bitmap Update
    /// are comfortable there; the pattern is a lab picture, not a desktop).
    pub fn new(w: u16, h: u16) -> Result<Self, String> {
        if !(pattern::MIN_SIDE..=4096).contains(&w) || !(pattern::MIN_SIDE..=4096).contains(&h) {
            return Err(format!(
                "the desktop must be {0}x{0} to 4096x4096",
                pattern::MIN_SIDE
            ));
        }
        Ok(Self {
            w,
            h,
            next: 0,
            last: None,
            freeze_at: None,
        })
    }

    /// The picture stops at frame `n`: later frames are `n` again and cut no tiles. A lab aid, so that what a client drew can
    /// be compared with [`Painter::current`].
    pub fn freeze_at(&mut self, n: u32) {
        self.freeze_at = Some(n);
    }

    /// The frame is the frozen one and the client already has it.
    #[must_use]
    pub fn is_frozen(&self) -> bool {
        self.last.is_some() && self.freeze_at.is_some_and(|f| self.next > f)
    }

    /// Desktop width.
    #[must_use]
    pub fn width(&self) -> u16 {
        self.w
    }

    /// Desktop height.
    #[must_use]
    pub fn height(&self) -> u16 {
        self.h
    }

    /// How many frames were committed.
    #[must_use]
    pub fn frames_committed(&self) -> u32 {
        self.next
    }

    /// The last committed frame, if any.
    #[must_use]
    pub fn current(&self) -> Option<&[u8]> {
        self.last.as_deref()
    }

    /// Forget what the client shows: the next frame carries every tile (a new surface, a re-enabled output).
    pub fn forget(&mut self) {
        self.last = None;
    }

    /// Renders the next frame and cuts out what changed since the last committed one (everything when none was, or
    /// when `force_full`). Nothing changes until [`Painter::commit`].
    #[must_use]
    pub fn prepare(&self, force_full: bool) -> Prepared {
        let number = self.freeze_at.map_or(self.next, |f| self.next.min(f));
        let full = pattern::render(self.w, self.h, number);
        let rects = match (&self.last, force_full) {
            (Some(prev), false) => pattern::changed_tiles(prev, &full, self.w, self.h, TILE),
            _ => all_tiles(self.w, self.h),
        };
        let tiles = rects
            .into_iter()
            .map(|rect| Tile {
                bgrx: pattern::crop(&full, self.w, rect),
                rect,
            })
            .collect();
        Prepared {
            number,
            tiles,
            full,
        }
    }

    /// Records `p` as sent.
    pub fn commit(&mut self, p: Prepared) {
        self.last = Some(p.full);
        self.next = p.number + 1;
    }

    /// The tiles of the committed frame that touch any of `areas` (inclusive corners, as a Refresh Rect PDU gives them,
    /// clipped to the desktop). Empty before the first frame.
    #[must_use]
    pub fn repaint(&self, areas: &[(u16, u16, u16, u16)]) -> Vec<Tile> {
        let Some(frame) = &self.last else {
            return Vec::new();
        };
        all_tiles(self.w, self.h)
            .into_iter()
            .filter(|t| {
                areas
                    .iter()
                    .any(|&(l, tp, r, b)| l < t.x + t.w && r >= t.x && tp < t.y + t.h && b >= t.y)
            })
            .map(|rect| Tile {
                bgrx: pattern::crop(frame, self.w, rect),
                rect,
            })
            .collect()
    }
}

fn all_tiles(w: u16, h: u16) -> Vec<Rect> {
    let mut out = Vec::new();
    let mut y = 0u16;
    while y < h {
        let th = TILE.min(h - y);
        let mut x = 0u16;
        while x < w {
            let tw = TILE.min(w - x);
            out.push(Rect { x, y, w: tw, h: th });
            x += tw;
        }
        y += th;
    }
    out
}

/// Bitmap Update bodies for `tiles` at `bits_per_pixel` (16 or 24), RLE where it is smaller. `compression_header` is the
/// `TS_CD_HEADER` before each compressed stream: `false` sets `NO_BITMAP_COMPRESSION_HDR` on the rectangle, which a client
/// that set the same bit in its General capability set allows (and which the Windows client needs: see
/// [`crate::conn`], `ClientCapabilities`).
///
/// # Errors
/// The library's error when a rectangle cannot be coded or does not fit a body.
pub fn bitmap_bodies(
    tiles: &[Tile],
    bits_per_pixel: u16,
    compression_header: bool,
) -> Result<Vec<Vec<u8>>, Error> {
    let mut rects = Vec::with_capacity(tiles.len());
    for t in tiles {
        rects.push(bitmap_rect(
            &pattern::to_depth(&t.bgrx, bits_per_pixel),
            t.rect.w,
            t.rect.h,
            bits_per_pixel,
            t.rect.x,
            t.rect.y,
            BitmapCoding::Auto { compression_header },
        )?);
    }
    // One rectangle to a Bitmap Update. A Windows client (mstscax from Windows Server 2025, 2026-12-05, 24 bit session)
    // drew only the first rectangle of an update that carried two or more, whatever their size, coding, order, distance
    // or padding, over fast path and slow path alike, and without any log event; a rectangle to an update drew the
    // whole picture pixel for pixel. Why is not known (the octets parse as the specification says, by this crate's
    // decoder and by an independent one), so the rule stays as a measured workaround.
    let mut bodies = Vec::with_capacity(rects.len());
    for r in &rects {
        bodies.extend(pack_bitmap_updates(std::slice::from_ref(r), MAX_BODY)?);
    }
    Ok(bodies)
}

/// The wire-to-surface coding of an EGFX frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EgfxCodec {
    /// `RDPGFX_CODECID_UNCOMPRESSED`.
    Uncompressed,
    /// `ClearCodec`, residual layer only.
    Clear,
}

/// The graphics pipeline channel: the library's server driver plus what this tool does with it.
pub struct EgfxChannel {
    /// The library driver.
    pub egfx: EgfxServer,
    clear: ClearEncoder,
    codec: EgfxCodec,
    w: u16,
    h: u16,
    ready: bool,
    frames_sent: u32,
    acked: u32,
    channel_open: bool,
}

impl EgfxChannel {
    /// A channel for a `w` by `h` surface.
    #[must_use]
    pub fn new(w: u16, h: u16, codec: EgfxCodec, version: Option<u32>) -> Self {
        let mut config =
            GfxConfig::new().with_frame_window(EGFX_MAX_UNACKED, UnackedPolicy::Refuse);
        if let Some(v) = version {
            // An unknown value is refused at the command line; the default list stands if it ever got here.
            config = config.clone().with_versions(&[v]).unwrap_or(config);
        }
        Self {
            egfx: EgfxServer::new(config),
            clear: ClearEncoder::new(),
            codec,
            w,
            h,
            ready: false,
            frames_sent: 0,
            acked: 0,
            channel_open: false,
        }
    }

    /// Whether the client opened the channel and its capabilities were confirmed.
    #[must_use]
    pub fn is_confirmed(&self) -> bool {
        self.channel_open && self.egfx.confirmed().is_some() && !self.egfx.is_failed()
    }

    /// Whether the surface exists and is mapped to the output.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.ready
    }

    /// Frames sent and frames the client acknowledged.
    #[must_use]
    pub fn counts(&self) -> (u32, u32) {
        (self.frames_sent, self.acked)
    }

    /// Creates the surface and maps it to the output.
    ///
    /// # Errors
    /// The library's error when a command is refused.
    pub fn setup(&mut self) -> Result<(), Error> {
        let (w, h) = (u32::from(self.w), u32::from(self.h));
        self.egfx.reset_graphics(
            w,
            h,
            vec![MonitorDef {
                left: 0,
                top: 0,
                right: i32::try_from(w - 1).unwrap_or(0),
                bottom: i32::try_from(h - 1).unwrap_or(0),
                flags: 1,
            }],
        )?;
        self.egfx
            .create_surface(SURFACE_ID, self.w, self.h, PixelFormat::Xrgb8888)?;
        self.egfx.map_surface_to_output(SURFACE_ID, 0, 0)?;
        self.ready = true;
        Ok(())
    }

    /// Whether another frame may be started: the unacknowledged frames are below the cap.
    #[must_use]
    pub fn can_send_frame(&self) -> bool {
        self.ready && self.egfx.unacked_frames().len() < EGFX_MAX_UNACKED && !self.egfx.is_failed()
    }

    /// One frame: the tiles, each as a wire-to-surface command, between a start-frame and an end-frame.
    ///
    /// # Errors
    /// The library's error. A failure after the frame was started leaves the channel unusable (the caller closes it):
    /// the `ClearCodec` encoder's storages may already have moved.
    pub fn send_frame(&mut self, tiles: &[Tile]) -> Result<u32, Error> {
        self.egfx.begin_frame(None)?;
        for t in tiles {
            let rect = Rect16 {
                left: t.rect.x,
                top: t.rect.y,
                right: t.rect.x + t.rect.w,
                bottom: t.rect.y + t.rect.h,
            };
            match self.codec {
                EgfxCodec::Uncompressed => self.egfx.wire_to_surface_uncompressed(
                    SURFACE_ID,
                    PixelFormat::Xrgb8888,
                    rect,
                    t.bgrx.clone(),
                )?,
                EgfxCodec::Clear => {
                    let stream = self.clear.encode(
                        &t.bgrx,
                        t.rect.w,
                        t.rect.h,
                        &Composite::residual_only(),
                        &EncodeOptions::default(),
                    )?;
                    self.egfx.wire_to_surface_1(
                        SURFACE_ID,
                        CodecId::ClearCodec,
                        PixelFormat::Xrgb8888,
                        rect,
                        stream,
                    )?;
                }
            }
        }
        let id = self.egfx.end_frame()?;
        self.frames_sent += 1;
        Ok(id)
    }

    /// Reads the driver's events: counts acknowledgements, returns the lines worth logging (no payload in them).
    pub fn drain_events(&mut self) -> Vec<String> {
        let mut log = Vec::new();
        for e in self.egfx.take_events() {
            match e {
                ServerEvent::Acknowledged { .. } => self.acked += 1,
                ServerEvent::CapsConfirmed(_) => {
                    log.push("graphics pipeline capabilities confirmed".into());
                }
                ServerEvent::NoCommonCaps => {
                    log.push("graphics pipeline: no common capability set".into());
                }
                ServerEvent::Failed(why) => log.push(format!("graphics pipeline failed: {why}")),
                ServerEvent::Malformed(why)
                | ServerEvent::Dropped(why)
                | ServerEvent::Protocol(why) => {
                    log.push(format!("graphics pipeline: {why}"));
                }
                _ => {}
            }
        }
        log
    }
}

impl DvcServerHandler for EgfxChannel {
    fn open(&mut self, channel_id: u32) -> Vec<Vec<u8>> {
        self.channel_open = self.egfx.open_channel(channel_id);
        self.egfx.take_outgoing()
    }

    fn rejected(&mut self, _channel_id: u32, _status: Option<i32>) {
        self.channel_open = false;
    }

    fn message(&mut self, _channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        self.egfx.receive(data);
        self.egfx.take_outgoing()
    }

    fn close(&mut self, channel_id: u32) {
        self.egfx.close_channel(channel_id);
        self.channel_open = false;
        self.ready = false;
    }

    fn outgoing(&mut self, _channel_id: u32) -> Vec<Vec<u8>> {
        self.egfx.take_outgoing()
    }

    fn close_requested(&mut self, _channel_id: u32) -> bool {
        self.egfx.should_close()
    }

    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn Any> {
        Some(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_frame_is_every_tile_and_the_next_only_what_changed() {
        let mut p = Painter::new(200, 100).unwrap();
        let first = p.prepare(false);
        assert_eq!(first.number, 0);
        assert_eq!(first.tiles.len(), 4 * 2, "ceil(200/64) by ceil(100/64)");
        p.commit(first);
        let second = p.prepare(false);
        assert_eq!(second.number, 1);
        assert!(!second.tiles.is_empty() && second.tiles.len() < 8);
        // A prepared frame that is not committed leaves the painter where it was.
        assert_eq!(p.prepare(false).number, 1);
        // `forget` makes the next frame full again.
        p.commit(second);
        p.forget();
        assert_eq!(p.prepare(false).tiles.len(), 8);
        assert_eq!(p.prepare(true).tiles.len(), 8);
    }

    #[test]
    fn repaint_covers_the_areas_and_is_empty_before_a_frame() {
        let mut p = Painter::new(200, 100).unwrap();
        assert!(p.repaint(&[(0, 0, 199, 99)]).is_empty());
        let f = p.prepare(false);
        p.commit(f);
        let all = p.repaint(&[(0, 0, 199, 99)]);
        assert_eq!(all.len(), 8);
        let one = p.repaint(&[(70, 5, 71, 6)]);
        assert_eq!(one.len(), 1);
        assert_eq!(
            one[0].rect,
            Rect {
                x: 64,
                y: 0,
                w: 64,
                h: 64
            }
        );
        // An area exactly on a tile edge belongs to the tile that contains it, not its neighbour.
        assert_eq!(p.repaint(&[(63, 0, 63, 0)]).len(), 1);
        assert_eq!(p.repaint(&[(64, 0, 64, 0)])[0].rect.x, 64);
    }

    #[test]
    fn sizes_outside_the_range_are_refused() {
        assert!(Painter::new(63, 100).is_err());
        assert!(Painter::new(100, 4097).is_err());
        assert!(Painter::new(64, 64).is_ok());
    }

    #[test]
    fn bitmap_bodies_decode_back_to_the_frame() {
        use rdpkit::display::Framebuffer;
        for (depth, header) in [
            (24u16, true),
            (16, true),
            (24, false),
            (16, false),
            (32, true),
            (32, false),
        ] {
            let mut p = Painter::new(130, 70).unwrap();
            let f = p.prepare(false);
            let tiles = f.tiles.clone();
            p.commit(f);
            let bodies = bitmap_bodies(&tiles, depth, header).unwrap();
            assert!(bodies.iter().all(|b| b.len() <= MAX_BODY));
            assert_eq!(bodies.len(), tiles.len());
            for b in &bodies {
                assert_eq!(
                    rdpkit::display::parse_bitmap_update(b).unwrap().len(),
                    1,
                    "one rectangle to an update"
                );
            }
            let mut fb = Framebuffer::new(130, 70, depth).unwrap();
            for b in &bodies {
                fb.apply_bitmap_update(b).unwrap();
            }
            let want = pattern::to_depth(p.current().unwrap(), depth);
            assert_eq!(fb.as_bytes(), &want[..], "depth {depth} header {header}");
        }
    }

    #[test]
    fn a_frozen_painter_repeats_its_frame_and_cuts_nothing() {
        let mut p = Painter::new(130, 70).unwrap();
        p.freeze_at(2);
        for want in [0u32, 1, 2] {
            let f = p.prepare(false);
            assert_eq!(f.number, want);
            assert!(!f.tiles.is_empty(), "frame {want} differs from the last");
            p.commit(f);
        }
        let frozen = p.current().unwrap().to_vec();
        assert_eq!(frozen, pattern::render(130, 70, 2));
        assert!(p.is_frozen());
        for _ in 0..3 {
            let f = p.prepare(false);
            assert_eq!(f.number, 2);
            assert!(f.tiles.is_empty());
            p.commit(f);
        }
        assert_eq!(p.current().unwrap(), &frozen[..]);
        // A forgotten picture is sent in full again, still frame 2.
        p.forget();
        assert!(!p.is_frozen());
        let f = p.prepare(false);
        assert_eq!(f.number, 2);
        assert!(!f.tiles.is_empty());
    }
}
