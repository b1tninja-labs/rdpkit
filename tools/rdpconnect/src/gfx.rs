//! What the client says it can decode, and what the server then sends: the classic (non-EGFX) output path as a
//! measurement.
//!
//! [`GfxOptions`] chooses the capability sets the Confirm Active carries (bitmap codecs, surface commands, drawing
//! orders, the colour depth), the bulk compression level of the Client Info and the bit order of RDP 6.0 compression.
//! With none of its flags the tool behaves as before. [`UpdateStats`] counts what arrives, by kind: update type, codec
//! identifier, bits per pixel, compression flag, rectangle and order counts, `RemoteFX` message structure. It holds
//! counts and sizes only, never a pixel, a colour or any payload octet, so `update-stats.txt` is safe to keep.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use rdpkit::bulk::Rdp6BitOrder;
use rdpkit::caps::{
    BitmapCodec, BitmapCodecs, CODEC_ID_REMOTEFX, CapabilitySet, CodecGuid, NsCodecProperties,
    Order, RFX_CODEC_MODE, RfxCapsContainer,
};
use rdpkit::display::parse_bitmap_update;
use rdpkit::info::{INFO_COMPRESSION, INFO_COMPRESSION_TYPE_SHIFT, InfoPacket};
use rdpkit::orders::{self, neg_index};
use rdpkit::rfx;
use rdpkit::session::{BulkStats, CapabilityProfile, Event, LargePointerSize};
use rdpkit::update::SurfaceCommand;

/// Which bitmap codecs the Bitmap Codecs capability set names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Codecs {
    /// No Bitmap Codecs set.
    #[default]
    None,
    /// `RemoteFX` only (`CODEC_GUID_REMOTEFX`, video mode).
    Rfx,
    /// `RemoteFX` in image mode only (`CODEC_GUID_IMAGE_REMOTEFX`, `TS_RFX_ICAP` flags `CODEC_MODE`), under the
    /// `codecID` the screen expects for `RemoteFX`.
    RfxImage,
    /// `NSCodec` only.
    Nsc,
    /// `NSCodec` and `RemoteFX` (video mode).
    Both,
}

/// The measurement switches. [`GfxOptions::default`] changes nothing.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[allow(clippy::struct_excessive_bools)] // independent switches
pub struct GfxOptions {
    /// The Bitmap Codecs set (`--codecs`).
    pub codecs: Codecs,
    /// Surface Commands without a codec (`--surface-commands`); implied by any codec.
    pub surface_commands: bool,
    /// Drawing orders, every primary order advertised (`--orders`).
    pub orders: bool,
    /// The colour depth: 16, 24 or 32 (`--bpp`). `None` keeps the tool's 24 with 16 and 15 supported.
    pub bpp: Option<u16>,
    /// The highest bulk compression type of the Client Info, 0 to 3 (`--compression`).
    pub compression: Option<u8>,
    /// The RDP 6.0 bit order (`--rdp6-order`).
    pub rdp6_order: Option<Rdp6BitOrder>,
    /// Clear `FASTPATH_OUTPUT_SUPPORTED` (`--no-fast-path-output`).
    pub no_fast_path_output: bool,
    /// Multifragment Update and Large Pointer sets, the 384 pixel size (`--large-pointer`); a Multifragment Update set
    /// lets the server send an update larger than one fast-path fragment.
    pub large_pointer: bool,
    /// Draw `MemBlt` from cached bitmaps onto the screen (`--render-orders`, implies `--orders`; see `orderdraw.rs`).
    pub render_orders: bool,
    /// The `connectionType` hint, 1 to 7 (`--connection-type`); sets `RNS_UD_CS_VALID_CONNECTION_TYPE`.
    pub connection_type: Option<u8>,
    /// Collect [`UpdateStats`] and write `update-stats.txt` (`--update-stats`).
    pub stats: bool,
}

impl GfxOptions {
    /// Whether any switch changes the capability exchange or the Client Info.
    #[must_use]
    pub fn changes_session(&self) -> bool {
        *self
            != Self {
                stats: self.stats,
                ..Self::default()
            }
    }

    /// The capability profile for these switches (the Bitmap Codecs set is added by [`Self::capabilities`]).
    #[must_use]
    pub fn profile(&self) -> CapabilityProfile {
        let mut p = CapabilityProfile::bitmap_only();
        if self.no_fast_path_output {
            p = p.with_fast_path_output(false);
        }
        if self.surface_commands || self.codecs != Codecs::None {
            p = p.with_surface_commands();
        }
        if self.orders || self.render_orders {
            p = p.with_orders(all_orders());
        }
        if self.large_pointer {
            p = p.with_large_pointer(LargePointerSize::Up384);
        }
        p
    }

    /// The capability list: the profile's sets, the Bitmap Codecs set for `--codecs`, and `preferredBitsPerPixel`
    /// when `--bpp` is given.
    ///
    /// # Errors
    /// The library's refusal of a profile or of a codec entry.
    pub fn capabilities(
        &self,
        width: u16,
        height: u16,
    ) -> Result<Vec<CapabilitySet>, rdpkit::Error> {
        let mut sets = self.profile().build(width, height)?;
        if let Some(bpp) = self.bpp {
            for s in &mut sets {
                if let CapabilitySet::Bitmap(b) = s {
                    b.preferred_bits_per_pixel = bpp;
                }
            }
        }
        let mut codecs = Vec::new();
        if matches!(self.codecs, Codecs::Nsc | Codecs::Both) {
            codecs.push(BitmapCodec::nscodec(&NsCodecProperties::LOSSLESS)?);
        }
        if matches!(self.codecs, Codecs::Rfx | Codecs::Both) {
            codecs.push(BitmapCodec::remotefx(
                CODEC_ID_REMOTEFX,
                &RfxCapsContainer::rlgr1_and_rlgr3(),
            )?);
        }
        if self.codecs == Codecs::RfxImage {
            let mut caps = RfxCapsContainer::rlgr1_and_rlgr3();
            for i in &mut caps.icaps {
                i.flags |= RFX_CODEC_MODE;
            }
            codecs.push(BitmapCodec {
                guid: CodecGuid::IMAGE_REMOTEFX,
                codec_id: CODEC_ID_REMOTEFX,
                properties: caps.encode()?,
            });
        }
        if !codecs.is_empty() {
            sets.push(CapabilitySet::BitmapCodecs(BitmapCodecs { codecs }));
        }
        Ok(sets)
    }

    /// Put the compression level into the Client Info.
    pub fn apply_info(&self, info: &mut InfoPacket) {
        if let Some(t) = self.compression {
            info.flags |= INFO_COMPRESSION | (u32::from(t & 0x0F) << INFO_COMPRESSION_TYPE_SHIFT);
        }
    }
}

/// The Order set with every primary order the decoder handles advertised.
fn all_orders() -> Order {
    let all = [
        neg_index::DSTBLT,
        neg_index::PATBLT,
        neg_index::SCRBLT,
        neg_index::MEMBLT,
        neg_index::MEM3BLT,
        neg_index::DRAWNINEGRID,
        neg_index::LINETO,
        neg_index::MULTI_DRAWNINEGRID,
        neg_index::SAVEBITMAP,
        neg_index::MULTIDSTBLT,
        neg_index::MULTIPATBLT,
        neg_index::MULTISCRBLT,
        neg_index::MULTIOPAQUERECT,
        neg_index::FAST_INDEX,
        neg_index::POLYGON_SC,
        neg_index::POLYGON_CB,
        neg_index::POLYLINE,
        neg_index::FAST_GLYPH,
        neg_index::ELLIPSE_SC,
        neg_index::ELLIPSE_CB,
        neg_index::INDEX,
    ];
    Order::supporting(&all)
}

/// A count, the pixels or octets it covered.
#[derive(Debug, Clone, Copy, Default)]
struct Tally {
    count: u64,
    pixels: u64,
    octets: u64,
}

/// What arrived, by kind. Keys are static words and numbers; no payload.
#[derive(Debug, Clone, Default)]
pub struct UpdateStats {
    kinds: BTreeMap<String, Tally>,
    client_sets: Vec<String>,
    bulk: Option<BulkStats>,
    draw: Option<crate::orderdraw::DrawReport>,
}

impl UpdateStats {
    fn add(&mut self, key: String, pixels: u64, octets: u64) {
        let t = self.kinds.entry(key).or_default();
        t.count += 1;
        t.pixels += pixels;
        t.octets += octets;
    }

    /// Record the capability sets the client sent (names only).
    pub fn set_client_sets(&mut self, sets: &[CapabilitySet]) {
        self.client_sets = sets.iter().map(|s| format!("{s:?}")).collect();
        for s in &mut self.client_sets {
            if let Some(i) = s.find(['(', ' ', '{']) {
                s.truncate(i);
            }
        }
    }

    /// Record what the order renderer did.
    pub fn set_draw(&mut self, d: crate::orderdraw::DrawReport) {
        self.draw = Some(d);
    }

    /// Record the bulk decompressor's counters at the end of the run.
    pub fn set_bulk(&mut self, b: BulkStats) {
        self.bulk = Some(b);
    }

    /// Count one session event.
    pub fn on_event(&mut self, ev: &Event) {
        match ev {
            Event::Bitmap(buf) => self.on_bitmap(buf),
            Event::SurfaceCommands(cmds) => {
                for c in cmds {
                    self.on_surface(c);
                }
            }
            Event::Orders(list) => {
                self.add("orders_update".into(), 0, 0);
                for o in list {
                    self.on_order(o);
                }
            }
            Event::Palette(b) => self.add("palette".into(), 0, b.len() as u64),
            Event::Pointer(p) => {
                let mut name = format!("{p:?}");
                if let Some(i) = name.find(['(', ' ', '{']) {
                    name.truncate(i);
                }
                self.add(format!("pointer {name}"), 0, 0);
            }
            Event::DvcMessage { .. } => self.add("dvc_message".into(), 0, 0),
            _ => {}
        }
    }

    fn on_bitmap(&mut self, buf: &[u8]) {
        match parse_bitmap_update(buf) {
            Ok(rects) => {
                self.add(
                    format!("bitmap_update rects={}", rects.len().min(64)),
                    0,
                    buf.len() as u64,
                );
                for r in &rects {
                    // BITMAP_COMPRESSION 0x0001, NO_BITMAP_COMPRESSION_HDR 0x0400.
                    let px = u64::from(r.width) * u64::from(r.height);
                    self.add(
                        format!(
                            "bitmap_rect bpp={} compressed={} no_hdr={}",
                            r.bits_per_pixel,
                            u8::from(r.flags & 0x0001 != 0),
                            u8::from(r.flags & 0x0400 != 0)
                        ),
                        px,
                        r.data.len() as u64,
                    );
                }
            }
            Err(_) => self.add("bitmap_update unparsed".into(), 0, buf.len() as u64),
        }
    }

    fn on_surface(&mut self, c: &SurfaceCommand) {
        match c {
            SurfaceCommand::SetBits(b) | SurfaceCommand::StreamBits(b) => {
                let bm = &b.bitmap;
                let name = if matches!(c, SurfaceCommand::SetBits(_)) {
                    "set_surface_bits"
                } else {
                    "stream_surface_bits"
                };
                self.add(
                    format!("{name} codec_id={} bpp={}", bm.codec_id, bm.bpp),
                    u64::from(bm.width) * u64::from(bm.height),
                    bm.data.len() as u64,
                );
                if bm.codec_id == 3 {
                    self.on_rfx(&bm.data);
                }
            }
            SurfaceCommand::FrameMarker { .. } => self.add("frame_marker".into(), 0, 0),
        }
    }

    fn on_rfx(&mut self, data: &[u8]) {
        match rfx::parse_messages(data) {
            Ok(msgs) => {
                for m in &msgs {
                    match m {
                        rfx::Message::Context(c) => self.add(
                            format!(
                                "rfx context flags={} cct={} xft={} et={} qt={}",
                                c.flags, c.cct, c.xft, c.et, c.qt
                            ),
                            0,
                            0,
                        ),
                        rfx::Message::TileSet(ts) => {
                            let uniq: std::collections::BTreeSet<_> = ts
                                .quants
                                .iter()
                                .map(|q| {
                                    format!(
                                        "{}",
                                        q.factor(rfx::Band::Ll3) // the first factor identifies the table class
                                    )
                                })
                                .collect();
                            self.add(
                                format!(
                                    "rfx tileset entropy={:?} quants={} ll3_factors={}",
                                    ts.entropy,
                                    ts.quants.len(),
                                    uniq.into_iter().collect::<Vec<_>>().join("/")
                                ),
                                ts.tiles.len() as u64 * 4096,
                                ts.tiles_data_size.into(),
                            );
                        }
                        rfx::Message::Region(r) => {
                            self.add(format!("rfx region rects={}", r.rects.len().min(64)), 0, 0);
                        }
                        rfx::Message::FrameBegin { .. } => self.add("rfx frame_begin".into(), 0, 0),
                        _ => {}
                    }
                }
            }
            Err(_) => self.add("rfx unparsed".into(), 0, data.len() as u64),
        }
    }

    fn on_order(&mut self, o: &orders::Order) {
        let mut k = match o {
            orders::Order::Primary { order, .. } => format!("{order:?}"),
            other => format!("{other:?}"),
        };
        if let Some(i) = k.find(['(', ' ', '{']) {
            k.truncate(i);
        }
        let class = match o {
            orders::Order::Primary { .. } => "primary",
            orders::Order::FrameMarker { .. }
            | orders::Order::CompDesk(_)
            | orders::Order::Window(_)
            | orders::Order::SwitchSurface { .. }
            | orders::Order::CreateOffscreenBitmap(_)
            | orders::Order::StreamBitmapFirst(_)
            | orders::Order::StreamBitmapNext(_)
            | orders::Order::CreateNineGridBitmap(_)
            | orders::Order::GdiPlusDraw(_)
            | orders::Order::GdiPlusCache(_) => "altsec",
            _ => "secondary",
        };
        self.add(format!("order {class} {k}"), 0, 0);
    }

    /// The `update-stats.txt` text.
    #[must_use]
    pub fn render(&self) -> String {
        let mut s = String::from("update-stats 1\n");
        if !self.client_sets.is_empty() {
            let _ = writeln!(s, "client_capability_sets: {}", self.client_sets.join(","));
        }
        for (k, t) in &self.kinds {
            let _ = writeln!(
                s,
                "{k}: count={} pixels={} octets={}",
                t.count, t.pixels, t.octets
            );
        }
        if let Some(d) = &self.draw {
            let _ = writeln!(
                s,
                "order_draw: cached={} cache_failures={} memblt_drawn={} memblt_skipped={}",
                d.cached, d.cache_failures, d.drawn, d.skipped
            );
        }
        if let Some(b) = &self.bulk {
            for t in 0..4 {
                if b.units[t] > 0 {
                    let _ = writeln!(
                        s,
                        "bulk type={t}: units={} compressed={} octets_in={} octets_out={}",
                        b.units[t], b.compressed_units[t], b.octets_in[t], b.octets_out[t]
                    );
                }
            }
            let _ = writeln!(
                s,
                "bulk sources: fast_path={} share_data={} channel={}",
                b.fast_path_units, b.share_data_units, b.channel_units
            );
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_changes_nothing() {
        let g = GfxOptions::default();
        assert!(!g.changes_session());
        let stats_only = GfxOptions {
            stats: true,
            ..GfxOptions::default()
        };
        assert!(!stats_only.changes_session());
        let sets = g.capabilities(1024, 768).unwrap();
        assert_eq!(sets, rdpkit::session::default_capabilities(1024, 768));
        let mut info = rdpkit::session::client_info("", "u", rdpkit::info::Password::new("p"));
        let before = info.flags;
        g.apply_info(&mut info);
        assert_eq!(info.flags, before);
    }

    #[test]
    fn each_switch_puts_its_set_into_the_list() {
        let has = |g: &GfxOptions, f: fn(&CapabilitySet) -> bool| {
            g.capabilities(1024, 768).unwrap().iter().any(f)
        };
        let g = GfxOptions {
            codecs: Codecs::Both,
            ..GfxOptions::default()
        };
        assert!(has(&g, |s| matches!(s, CapabilitySet::BitmapCodecs(_))));
        assert!(has(&g, |s| matches!(s, CapabilitySet::SurfaceCommands(_))));
        let g = GfxOptions {
            orders: true,
            ..GfxOptions::default()
        };
        assert!(has(&g, |s| matches!(s, CapabilitySet::BitmapCacheRev2(_))));
        let g = GfxOptions {
            bpp: Some(32),
            ..GfxOptions::default()
        };
        assert!(has(
            &g,
            |s| matches!(s, CapabilitySet::Bitmap(b) if b.preferred_bits_per_pixel == 32)
        ));
    }

    #[test]
    fn compression_sets_the_info_flags() {
        let g = GfxOptions {
            compression: Some(2),
            ..GfxOptions::default()
        };
        let mut info = rdpkit::session::client_info("", "u", rdpkit::info::Password::new("p"));
        g.apply_info(&mut info);
        assert_eq!(info.compression_type(), Some(2));
    }

    #[test]
    fn a_bitmap_update_is_counted_by_depth_and_flag_without_content() {
        // updateType 1, one rectangle, 2x1 pixels at 16 bpp, uncompressed (flags 0), 4 octets.
        let mut u = vec![0x01, 0x00, 0x01, 0x00];
        for v in [0u16, 0, 1, 0, 2, 1, 16, 0, 4] {
            u.extend_from_slice(&v.to_le_bytes());
        }
        u.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        let mut s = UpdateStats::default();
        s.on_event(&Event::Bitmap(u));
        let text = s.render();
        assert!(
            text.contains("bitmap_rect bpp=16 compressed=0 no_hdr=0: count=1 pixels=2 octets=4"),
            "{text}"
        );
    }
}
