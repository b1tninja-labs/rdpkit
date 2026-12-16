//! `Screen` painting of the glyph orders: the glyph and fragment caches, the walk over the
//! `VariableBytes` of a `GlyphIndex` or `FastIndex`, and the pixels.
//!
//! The field layouts are MS-RDPEGDI 2.2.2.2.1.1.2.13 to 2.2.2.2.1.1.2.15, 2.2.2.2.1.2.5.1 and
//! 2.2.2.2.1.2.6.1. Where the text does not say how a glyph is placed or which pixels it
//! covers, the reading chosen is named in a comment marked CHOSEN and recorded in
//! `docs/notes/screen.md`.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use super::{Area, ENTRY_OVERHEAD, Screen, Surface, Target};
use crate::orders::{
    CacheGlyphV1, CacheGlyphV2, Color, FastGlyphData, FastText, GlyphIndex, GlyphRev1, GlyphRev2,
};

/// Glyph caches 0 to 9 (MS-RDPEGDI 3.1.1.1.2).
const GLYPH_CACHES: u8 = 10;
/// `USE` and `ADD` operation bytes (MS-RDPEGDI 2.2.2.2.1.1.2.13).
const USE: u8 = 0xFE;
const ADD: u8 = 0xFF;
const SO_VERTICAL: u8 = 0x04;
const SO_REVERSED: u8 = 0x08;
const SO_CHAR_INC_EQUAL_BM_BASE: u8 = 0x20;
/// Fragments that may use fragments. The text does not bound it; this does.
const MAX_NESTING: u8 = 4;

/// One cached glyph: a 1 bpp bitmap and the origin of the character inside it.
pub(super) struct Glyph {
    x: i16,
    y: i16,
    cx: u16,
    cy: u16,
    aj: Vec<u8>,
}

/// The ten glyph caches (one map keyed by cache id and index) and the one fragment cache.
#[derive(Default)]
pub(super) struct GlyphCache {
    glyphs: BTreeMap<(u8, u16), Glyph>,
    fragments: BTreeMap<u8, Vec<u8>>,
    bytes: usize,
}

impl GlyphCache {
    pub(super) fn bytes(&self) -> usize {
        self.bytes
    }

    fn forget(&mut self, key: (u8, u16)) {
        if let Some(g) = self.glyphs.remove(&key) {
            self.bytes -= g.aj.len() + ENTRY_OVERHEAD;
        }
    }

    /// Replace the entry `key`; `false` (and the entry stays empty) if it does not fit in `room`
    /// octets or the cache id is not 0 to 9.
    fn store(&mut self, key: (u8, u16), glyph: Glyph, room: usize) -> bool {
        self.forget(key);
        let cost = glyph.aj.len() + ENTRY_OVERHEAD;
        if key.0 >= GLYPH_CACHES || cost > room.saturating_sub(self.bytes) {
            return false;
        }
        self.bytes += cost;
        self.glyphs.insert(key, glyph);
        true
    }
}

/// A glyph the walk placed: the cache entry and where its origin goes.
struct Placed {
    key: (u8, u16),
    x: i64,
    y: i64,
}

/// How the position moves from one glyph to the next.
#[derive(Clone, Copy)]
enum Advance {
    /// A delta byte follows every index (`ulCharInc` 0 and no `SO_CHAR_INC_EQUAL_BM_BASE`).
    Deltas,
    /// A fixed pitch: `ulCharInc` pixels.
    Fixed(i64),
    /// `ulCharInc` 0 with `SO_CHAR_INC_EQUAL_BM_BASE`: no delta bytes and no stated advance.
    Unstated,
}

struct Walk {
    id: u8,
    advance: Advance,
    vertical: bool,
    reversed: bool,
    pos: (i64, i64),
    first: bool,
    placed: Vec<Placed>,
}

enum End {
    Done,
    /// An `ADD` byte at this offset.
    Add(usize),
    Bad,
}

impl Walk {
    /// Move the position `d` pixels along the writing direction. CHOSEN: `SO_VERTICAL` means
    /// the y axis, anything else the x axis; `SO_REVERSED` negates the distance.
    fn step(&mut self, d: i64) {
        let d = if self.reversed { -d } else { d };
        if self.vertical {
            self.pos.1 += d;
        } else {
            self.pos.0 += d;
        }
    }

    /// Read the delta of an item (when there are deltas) and move to the item.
    ///
    /// CHOSEN: the delta moves the position before the glyph is placed. The text says it is the
    /// distance between consecutive glyphs and the examples 4.1.13.1, 4.1.13.2 and 4.1.14.1
    /// start with a delta of 0, which fits only a delta that precedes its glyph. A fixed pitch
    /// moves before every item but the first.
    fn arrive(&mut self, bytes: &[u8], i: &mut usize) -> Option<()> {
        match self.advance {
            Advance::Deltas => {
                let b = *bytes.get(*i)?;
                *i += 1;
                let d = match b {
                    0..=0x7F => i64::from(b),
                    0x80 => {
                        let v = bytes.get(*i..*i + 2)?;
                        *i += 2;
                        i64::from(u16::from_le_bytes([v[0], v[1]]))
                    }
                    _ => return None,
                };
                self.step(d);
            }
            Advance::Fixed(inc) if !self.first => self.step(inc),
            Advance::Unstated if !self.first => return None,
            Advance::Fixed(_) | Advance::Unstated => {}
        }
        self.first = false;
        Some(())
    }

    fn run(&mut self, cache: &GlyphCache, bytes: &[u8], depth: u8) -> End {
        let mut i = 0;
        while let Some(&b) = bytes.get(i) {
            i += 1;
            match b {
                ADD => return End::Add(i - 1),
                USE => {
                    let Some(&index) = bytes.get(i) else {
                        return End::Bad;
                    };
                    i += 1;
                    let Some(fragment) = cache.fragments.get(&index) else {
                        return End::Bad;
                    };
                    if depth >= MAX_NESTING || self.arrive(bytes, &mut i).is_none() {
                        return End::Bad;
                    }
                    // CHOSEN: a fragment is replayed by walking its stored bytes from the
                    // position the `USE` reached; a fixed pitch does not move again before its
                    // first glyph, and the position stays on the last glyph of the fragment.
                    self.first = true;
                    if !matches!(self.run(cache, fragment, depth + 1), End::Done) {
                        return End::Bad;
                    }
                }
                glyph => {
                    if self.arrive(bytes, &mut i).is_none() {
                        return End::Bad;
                    }
                    self.placed.push(Placed {
                        key: (self.id, u16::from(glyph)),
                        x: self.pos.0,
                        y: self.pos.1,
                    });
                }
            }
        }
        End::Done
    }
}

/// What a text order carries, from either layout.
struct Text<'a> {
    cache_id: u8,
    accel: u8,
    inc: u8,
    /// `BackColor`: the colour of the glyph pixels (MS-RDPEGDI 2.2.2.2.1.1.2.13).
    ink: Color,
    /// `ForeColor`: the colour of the opaque rectangle.
    opaque: Color,
    /// The opaque rectangle (left, top, right, bottom), `None` when it is redundant.
    op_rect: Option<(i16, i16, i16, i16)>,
    /// `false` when the order leaves the opaque rectangle undetermined.
    determined: bool,
    origin: (i16, i16),
    bytes: &'a [u8],
}

fn glyph1(g: &GlyphRev1) -> Glyph {
    Glyph {
        x: g.x,
        y: g.y,
        cx: g.cx,
        cy: g.cy,
        aj: g.aj.clone(),
    }
}

fn glyph2(g: &GlyphRev2) -> Glyph {
    Glyph {
        x: g.x,
        y: g.y,
        cx: g.cx,
        cy: g.cy,
        aj: g.aj.clone(),
    }
}

fn bgr(c: u32) -> [u8; 3] {
    let [b, g, r, _] = c.to_le_bytes();
    [b, g, r]
}

impl Screen {
    fn glyph_room(&self) -> usize {
        let d = &self.draw;
        d.limits.bitmap_cache_bytes.saturating_sub(d.bitmap_bytes)
    }

    fn keep_glyph(&mut self, key: (u8, u16), glyph: Glyph) -> bool {
        // The room is what the bitmaps leave; the glyph cache counts its own octets.
        let room = self.glyph_room();
        self.draw.glyphs.store(key, glyph, room)
    }

    /// Store the glyphs of a Cache Glyph (Revision 1) order. `true` when every one was stored.
    pub(super) fn cache_glyph_v1(&mut self, c: &CacheGlyphV1) -> bool {
        let mut ok = true;
        for g in &c.glyphs {
            ok &= self.keep_glyph((c.cache_id, g.cache_index), glyph1(g));
        }
        ok
    }

    /// Store the glyphs of a Cache Glyph (Revision 2) order.
    pub(super) fn cache_glyph_v2(&mut self, c: &CacheGlyphV2) -> bool {
        let mut ok = true;
        for g in &c.glyphs {
            ok &= self.keep_glyph((c.cache_id, u16::from(g.cache_index)), glyph2(g));
        }
        ok
    }

    pub(super) fn glyph_index(&mut self, o: &GlyphIndex, bounds: Option<Area>) -> bool {
        // The brush fields are ignored: the order MUST use a solid brush for the rectangle.
        let redundant = o.op_redundant != 0;
        self.text(
            &Text {
                cache_id: o.cache_id,
                accel: o.fl_accel,
                inc: o.char_inc,
                ink: o.back,
                opaque: o.fore,
                op_rect: (!redundant).then_some((o.op_left, o.op_top, o.op_right, o.op_bottom)),
                determined: true,
                origin: (o.x, o.y),
                bytes: &o.variable_bytes,
            },
            bounds,
        )
    }

    pub(super) fn fast_index(&mut self, o: &FastText, bounds: Option<Area>) -> bool {
        let rect = o.opaque_rect_checked();
        self.text(
            &Text {
                cache_id: o.cache_id,
                accel: o.f_drawing.to_be_bytes()[0],
                inc: o.f_drawing.to_be_bytes()[1],
                ink: o.back,
                opaque: o.fore,
                op_rect: rect,
                determined: rect.is_some(),
                origin: o.origin(),
                bytes: &o.variable_bytes,
            },
            bounds,
        )
    }

    pub(super) fn fast_glyph(&mut self, o: &FastText, bounds: Option<Area>) -> bool {
        let Ok(data) = o.fast_glyph_data() else {
            return false;
        };
        let (index, stored) = match data {
            FastGlyphData::CacheIndex(i) => (i, true),
            FastGlyphData::Glyph { glyph, .. } => {
                let key = (o.cache_id, u16::from(glyph.cache_index));
                (glyph.cache_index, self.keep_glyph(key, glyph2(&glyph)))
            }
        };
        let rect = o.opaque_rect_checked();
        let mut ok = stored && rect.is_some();
        if let Some(r) = rect {
            ok &= self.fill_opaque(o.fore, r, bounds);
        }
        let (x, y) = o.origin();
        let colour = self.colour(o.back);
        let key = (o.cache_id, u16::from(index));
        self.draw_glyph(key, i64::from(x), i64::from(y), colour, bounds) && ok
    }

    fn fill_opaque(
        &mut self,
        colour: Color,
        (left, top, right, bottom): (i16, i16, i16, i16),
        bounds: Option<Area>,
    ) -> bool {
        // CHOSEN: the right and bottom edges are exclusive, as in a GDI RECTL. The text names
        // the four coordinates and does not say.
        let area = Area {
            x0: i64::from(left),
            y0: i64::from(top),
            x1: i64::from(right),
            y1: i64::from(bottom),
        };
        let blt = self.fill_blt(colour, bounds);
        self.blt(&blt, area, super::Src::Nothing)
    }

    fn text(&mut self, t: &Text<'_>, bounds: Option<Area>) -> bool {
        let mut ok = t.determined && t.cache_id < GLYPH_CACHES;
        if let Some(r) = t.op_rect {
            ok &= self.fill_opaque(t.opaque, r, bounds);
        }
        let advance = if t.inc != 0 {
            Advance::Fixed(i64::from(t.inc))
        } else if t.accel & SO_CHAR_INC_EQUAL_BM_BASE != 0 {
            Advance::Unstated
        } else {
            Advance::Deltas
        };
        let mut walk = Walk {
            id: t.cache_id,
            advance,
            vertical: t.accel & SO_VERTICAL != 0,
            reversed: t.accel & SO_REVERSED != 0,
            pos: (i64::from(t.origin.0), i64::from(t.origin.1)),
            first: true,
            placed: Vec::new(),
        };
        let end = walk.run(&self.draw.glyphs, t.bytes, 0);
        let colour = self.colour(t.ink);
        for p in &walk.placed {
            ok &= self.draw_glyph(p.key, p.x, p.y, colour, bounds);
        }
        match end {
            End::Done => {}
            End::Bad => ok = false,
            End::Add(at) => {
                // The `ADD` byte, the fragment index and the size end the field; the size
                // counts the octets before the `ADD` byte.
                match t.bytes.get(at + 1..) {
                    Some(&[index, size]) if usize::from(size) <= at => {
                        let from = at - usize::from(size);
                        self.draw
                            .glyphs
                            .fragments
                            .insert(index, t.bytes[from..at].to_vec());
                    }
                    _ => ok = false,
                }
            }
        }
        ok
    }

    /// Paint the set bits of one cached glyph. CHOSEN: a set bit takes the text colour and a
    /// clear bit leaves the pixel alone (the text does not say what a clear bit means), the most
    /// significant bit of an octet is the left pixel (the example in 4.1.15 draws it so), and
    /// the glyph's top left corner is the origin plus the glyph's own `(x, y)` (the examples in
    /// 4.1.15 and 4.6.1 give a negative `y` of the glyph's height, which only fits this).
    fn draw_glyph(
        &mut self,
        key: (u8, u16),
        x: i64,
        y: i64,
        colour: u32,
        bounds: Option<Area>,
    ) -> bool {
        let Some(g) = self.draw.glyphs.glyphs.get(&key) else {
            return false;
        };
        let (left, top) = (x + i64::from(g.x), y + i64::from(g.y));
        let whole = Area {
            x0: left,
            y0: top,
            x1: left + i64::from(g.cx),
            y1: top + i64::from(g.cy),
        };
        let Some(dst) = self.drawing_surface() else {
            return false;
        };
        let mut part = whole.and(Area::whole(dst));
        if let Some(b) = bounds {
            part = part.and(b);
        }
        if part.is_empty() {
            return true;
        }
        if !self.draw.charge(part.pixels()) {
            return false;
        }
        let draw = &mut self.draw;
        let Some(g) = draw.glyphs.glyphs.get(&key) else {
            return false;
        };
        let target = draw.target;
        let dst = match target {
            Target::Screen => self.canvas.as_mut(),
            Target::Offscreen(id) => draw.offscreen.get_mut(&id),
            Target::Missing => None,
        };
        let Some(dst) = dst else {
            return false;
        };
        let stride = usize::from(g.cx).div_ceil(8);
        let rgb = bgr(colour);
        for yy in part.y0..part.y1 {
            let row = usize::try_from(yy - top).unwrap_or(0);
            for xx in part.x0..part.x1 {
                let col = usize::try_from(xx - left).unwrap_or(0);
                let set =
                    g.aj.get(row * stride + col / 8)
                        .is_some_and(|b| b & (0x80 >> (col % 8)) != 0);
                if set {
                    let d = dst.at(xx, yy);
                    dst.data[d..d + 4].copy_from_slice(&[rgb[0], rgb[1], rgb[2], 0xFF]);
                }
            }
        }
        if target == Target::Screen {
            self.mark(Some(Surface::rect_of(part.x0, part.y0, part.x1, part.y1)));
            if self.palettized() {
                self.drawn_palettized = true;
            }
        }
        true
    }
}
