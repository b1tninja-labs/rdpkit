//! The viewer's copy of the screen and the binary form it is sent in.
//!
//! [`Mirror`] holds the canvas as R, G, B, A and remembers, per [`TILE`]-pixel square, the sequence number at which that
//! square last changed. A page that has seen sequence `n` is sent the squares changed after `n`, so several pages, a
//! reload and a slow page all work without any per-page state.
//!
//! The frame message (all integers little-endian):
//!
//! | Octets | Field |
//! | --- | --- |
//! | 4 | `RDV1` |
//! | 4 | sequence number of the picture |
//! | 2, 2 | desktop width and height (0, 0 before there is a picture) |
//! | 1 | connection state: 0 connecting, 1 active, 2 ended |
//! | 1 | flags: bit 0 view only, bit 1 clipboard, bit 2 resize offered, bits 3 to 7 the refused-resize code (0: none) |
//! | 2 | number of rectangles |
//! | 4 | pointer sequence number |
//! | 4 | clipboard sequence number |
//!
//! then per rectangle `x`, `y`, `width`, `height` (2 octets each) and `width * height * 4` octets of R, G, B, A,
//! top-down.

use rdpkit::screen::Rect;

/// Edge of one tracked square, in pixels.
pub const TILE: usize = 64;
/// The largest desktop edge the viewer shows. A larger desktop is not mirrored (the memory would be the peer's choice).
pub const MAX_EDGE: usize = 8192;
/// Octets of the frame message header.
pub const HEADER_LEN: usize = 24;

/// The mirrored picture.
#[derive(Default)]
pub struct Mirror {
    width: usize,
    height: usize,
    rgba: Vec<u8>,
    /// One entry per tile, row by row: the sequence number of its last change.
    versions: Vec<u32>,
    seq: u32,
}

/// The values of the header that are not about the picture.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Meta {
    /// Connection state, 0 to 2.
    pub state: u8,
    /// Flag bits.
    pub flags: u8,
    /// Pointer sequence number.
    pub pointer_seq: u32,
    /// Clipboard sequence number.
    pub clip_seq: u32,
}

fn le16(v: usize) -> [u8; 2] {
    u16::try_from(v).unwrap_or(u16::MAX).to_le_bytes()
}

impl Mirror {
    /// The sequence number of the picture; 0 while there is none.
    #[must_use]
    pub fn seq(&self) -> u32 {
        self.seq
    }

    /// Width and height; (0, 0) while there is no picture.
    #[must_use]
    pub fn size(&self) -> (usize, usize) {
        (self.width, self.height)
    }

    /// Takes in a canvas of `width * height` B, G, R, A pixels. Only squares that touch `dirty` are compared, and only
    /// those that differ count as changed; a change of size sends everything again. Returns whether anything changed.
    pub fn update(
        &mut self,
        width: usize,
        height: usize,
        bgra: &[u8],
        dirty: Option<Rect>,
    ) -> bool {
        if width == 0
            || height == 0
            || width > MAX_EDGE
            || height > MAX_EDGE
            || bgra.len() < width * height * 4
        {
            return false;
        }
        let next = self.seq.wrapping_add(1);
        let resized = (width, height) != (self.width, self.height);
        let (cols, rows) = (width.div_ceil(TILE), height.div_ceil(TILE));
        let span = if resized {
            self.width = width;
            self.height = height;
            self.rgba = vec![0; width * height * 4];
            self.versions = vec![next; cols * rows];
            (0, 0, width, height)
        } else {
            let Some(d) = dirty else {
                return false;
            };
            let edge = |v: u32, max: usize| usize::try_from(v).map_or(max, |v| v.min(max));
            (
                edge(d.left, width),
                edge(d.top, height),
                edge(d.right, width),
                edge(d.bottom, height),
            )
        };
        let (left, top, right, bottom) = span;
        if left >= right || top >= bottom {
            return false;
        }
        let mut changed = resized;
        for ty in top / TILE..bottom.div_ceil(TILE) {
            for tx in left / TILE..right.div_ceil(TILE) {
                let (x0, x1) = (tx * TILE, ((tx + 1) * TILE).min(width));
                let mut differs = false;
                for y in ty * TILE..((ty + 1) * TILE).min(height) {
                    let at = (y * width + x0) * 4..(y * width + x1) * 4;
                    for (to, from) in self.rgba[at.clone()]
                        .chunks_exact_mut(4)
                        .zip(bgra[at].chunks_exact(4))
                    {
                        let px = [from[2], from[1], from[0], 0xFF];
                        if to != px {
                            to.copy_from_slice(&px);
                            differs = true;
                        }
                    }
                }
                if differs {
                    self.versions[ty * cols + tx] = next;
                    changed = true;
                }
            }
        }
        if changed {
            self.seq = next;
        }
        changed
    }

    /// The rectangles changed after `since` (everything when `since` is 0 or ahead of the picture), adjacent squares of
    /// one row merged: `(x, y, width, height)`.
    #[must_use]
    pub fn changed_since(&self, since: u32) -> Vec<(usize, usize, usize, usize)> {
        let since = if since > self.seq { 0 } else { since };
        let mut out = Vec::new();
        if self.width == 0 {
            return out;
        }
        let cols = self.width.div_ceil(TILE);
        for (ty, row) in self.versions.chunks(cols).enumerate() {
            let y = ty * TILE;
            let h = TILE.min(self.height - y);
            let mut start = None;
            for tx in 0..=row.len() {
                let fresh = row.get(tx).is_some_and(|v| *v > since);
                match (fresh, start) {
                    (true, None) => start = Some(tx),
                    (false, Some(s)) => {
                        let x = s * TILE;
                        out.push((x, y, (tx * TILE).min(self.width) - x, h));
                        start = None;
                    }
                    _ => {}
                }
            }
        }
        out
    }

    /// The frame message for a page that has seen `since`.
    #[must_use]
    pub fn encode(&self, since: u32, meta: Meta) -> Vec<u8> {
        let rects = self.changed_since(since);
        let pixels: usize = rects.iter().map(|r| r.2 * r.3 * 4 + 8).sum();
        let mut out = Vec::with_capacity(HEADER_LEN + pixels);
        out.extend_from_slice(b"RDV1");
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.extend_from_slice(&le16(self.width));
        out.extend_from_slice(&le16(self.height));
        out.push(meta.state);
        out.push(meta.flags);
        out.extend_from_slice(&le16(rects.len()));
        out.extend_from_slice(&meta.pointer_seq.to_le_bytes());
        out.extend_from_slice(&meta.clip_seq.to_le_bytes());
        for (x, y, w, h) in rects {
            for v in [x, y, w, h] {
                out.extend_from_slice(&le16(v));
            }
            for row in y..y + h {
                let a = (row * self.width + x) * 4;
                out.extend_from_slice(&self.rgba[a..a + w * 4]);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canvas(w: usize, h: usize) -> Vec<u8> {
        (0..w * h).flat_map(|_| [10, 20, 30, 0xFF]).collect()
    }

    fn set(c: &mut [u8], w: usize, x: usize, y: usize, bgr: [u8; 3]) {
        c[(y * w + x) * 4..(y * w + x) * 4 + 3].copy_from_slice(&bgr);
    }

    fn all(w: usize, h: usize) -> Option<Rect> {
        Some(Rect {
            left: 0,
            top: 0,
            right: u32::try_from(w).unwrap(),
            bottom: u32::try_from(h).unwrap(),
        })
    }

    #[test]
    fn the_first_picture_is_sent_whole_as_rgba() {
        let mut m = Mirror::default();
        assert_eq!(m.encode(0, Meta::default()).len(), HEADER_LEN);
        assert!(m.update(130, 70, &canvas(130, 70), None));
        assert_eq!(m.seq(), 1);
        assert_eq!(m.changed_since(0), [(0, 0, 130, 64), (0, 64, 130, 6)]);
        let meta = Meta {
            state: 1,
            flags: 3,
            pointer_seq: 7,
            clip_seq: 9,
        };
        let msg = m.encode(0, meta);
        assert_eq!(&msg[..4], b"RDV1");
        assert_eq!(&msg[4..8], &1u32.to_le_bytes());
        assert_eq!(&msg[8..12], &[130, 0, 70, 0]);
        assert_eq!(&msg[12..16], &[1, 3, 2, 0]);
        assert_eq!(&msg[16..24], &[7, 0, 0, 0, 9, 0, 0, 0]);
        assert_eq!(&msg[24..32], &[0, 0, 0, 0, 130, 0, 64, 0]);
        // B, G, R in, R, G, B, A out.
        assert_eq!(&msg[32..36], &[30, 20, 10, 255]);
        assert_eq!(msg.len(), HEADER_LEN + 16 + 130 * 70 * 4);
    }

    #[test]
    fn only_changed_squares_follow_and_an_unchanged_dirty_area_is_nothing() {
        let (w, h) = (200, 130);
        let mut m = Mirror::default();
        let mut c = canvas(w, h);
        assert!(m.update(w, h, &c, None));
        // Reported dirty, pixels the same: no new sequence number.
        assert!(!m.update(w, h, &c, all(w, h)));
        assert_eq!(m.seq(), 1);
        assert!(m.changed_since(1).is_empty());
        set(&mut c, w, 70, 1, [1, 2, 3]);
        set(&mut c, w, 130, 1, [1, 2, 3]);
        set(&mut c, w, 199, 129, [4, 5, 6]);
        assert!(m.update(w, h, &c, all(w, h)));
        assert_eq!(m.changed_since(1), [(64, 0, 128, 64), (192, 128, 8, 2)]);
        // A page two pictures behind gets both changes; one ahead of us (another run) gets everything.
        set(&mut c, w, 0, 0, [9, 9, 9]);
        assert!(m.update(w, h, &c, all(w, h)));
        assert_eq!(m.changed_since(2), [(0, 0, 64, 64)]);
        assert_eq!(m.changed_since(1).len(), 2);
        assert_eq!(m.changed_since(99), m.changed_since(0));
        let msg = m.encode(2, Meta::default());
        assert_eq!(msg.len(), HEADER_LEN + 8 + 64 * 64 * 4);
        assert_eq!(&msg[32..36], &[9, 9, 9, 255]);
    }

    #[test]
    fn outside_the_dirty_area_is_not_looked_at_and_a_resize_sends_everything() {
        let mut m = Mirror::default();
        let mut c = canvas(128, 64);
        assert!(m.update(128, 64, &c, None));
        set(&mut c, 128, 100, 0, [1, 1, 1]);
        let left_half = Some(Rect {
            left: 0,
            top: 0,
            right: 10,
            bottom: 10,
        });
        assert!(!m.update(128, 64, &c, left_half));
        assert!(!m.update(128, 64, &c, None));
        assert!(m.update(64, 64, &canvas(64, 64), None));
        assert_eq!(m.size(), (64, 64));
        assert_eq!(m.changed_since(1), [(0, 0, 64, 64)]);
    }

    #[test]
    fn a_desktop_past_the_limit_or_a_short_canvas_is_not_mirrored() {
        let mut m = Mirror::default();
        assert!(!m.update(MAX_EDGE + 1, 1, &vec![0; (MAX_EDGE + 1) * 4], None));
        assert!(!m.update(10, 10, &[0; 12], None));
        assert_eq!(m.size(), (0, 0));
    }
}
