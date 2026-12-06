//! The window's copy of the picture, B, G, R, A as GDI wants it, filled from the Hub's frame messages
//! (`rdpconnect::view::frame` documents the layout).

use rdpconnect::view::frame::{HEADER_LEN, MAX_EDGE};

/// The picture.
#[derive(Default)]
pub struct FrameBuf {
    /// Width in pixels; 0 while there is no picture.
    pub width: usize,
    /// Height in pixels.
    pub height: usize,
    /// `width * height * 4` octets, top row first.
    pub bgra: Vec<u8>,
}

/// What a frame message says besides pixels.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Header {
    /// Picture sequence number.
    pub frame: u32,
    /// Connection state: 0 connecting, 1 active, 2 ended.
    pub state: u8,
    /// Pointer sequence number.
    pub pointer: u32,
    /// Clipboard sequence number.
    pub clip: u32,
    /// Rectangles drawn from this message.
    pub rects: usize,
}

/// Swaps the first and third octet of every pixel (R, G, B, A and B, G, R, A are each other's swap).
pub fn swap_red_blue(from: &[u8], to: &mut [u8]) {
    for (t, f) in to.chunks_exact_mut(4).zip(from.chunks_exact(4)) {
        t.copy_from_slice(&[f[2], f[1], f[0], f[3]]);
    }
}

impl FrameBuf {
    /// Draws the rectangles of `msg`. `None` for a message that is not whole and in bounds.
    #[allow(clippy::many_single_char_names)] // x, y, w, h of a rectangle
    pub fn apply(&mut self, msg: &[u8]) -> Option<Header> {
        let head = msg.get(..HEADER_LEN)?;
        if &head[..4] != b"RDV1" {
            return None;
        }
        let two = |b: &[u8]| usize::from(u16::from_le_bytes([b[0], b[1]]));
        let four = |b: &[u8]| u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let (width, height) = (two(&head[8..]), two(&head[10..]));
        if width > MAX_EDGE || height > MAX_EDGE {
            return None;
        }
        if width > 0 && height > 0 && (width, height) != (self.width, self.height) {
            self.width = width;
            self.height = height;
            self.bgra = vec![0; width * height * 4];
        }
        let header = Header {
            frame: four(&head[4..]),
            state: head[12],
            pointer: four(&head[16..]),
            clip: four(&head[20..]),
            rects: two(&head[14..]),
        };
        let mut rest = &msg[HEADER_LEN..];
        for _ in 0..header.rects {
            let r = rest.get(..8)?;
            let (x, y, w, h) = (two(r), two(&r[2..]), two(&r[4..]), two(&r[6..]));
            if x + w > self.width || y + h > self.height {
                return None;
            }
            let pixels = rest.get(8..8 + w * h * 4)?;
            for (row, line) in pixels.chunks_exact((w * 4).max(1)).enumerate() {
                let at = ((y + row) * self.width + x) * 4;
                swap_red_blue(line, &mut self.bgra[at..at + w * 4]);
            }
            rest = &rest[8 + w * h * 4..];
        }
        Some(header)
    }
}

#[cfg(test)]
mod tests {
    use rdpconnect::view::frame::{Meta, Mirror};
    use rdpkit::screen::Rect;

    use super::*;

    fn canvas(w: usize, h: usize) -> Vec<u8> {
        (0..w * h)
            .flat_map(|i| {
                let b = u8::try_from(i % 251).unwrap();
                [b, b.wrapping_add(1), b.wrapping_add(2), 0xFF]
            })
            .collect()
    }

    #[test]
    fn red_and_blue_swap_and_swap_back() {
        let mut out = [0; 8];
        swap_red_blue(&[1, 2, 3, 4, 5, 6, 7, 8], &mut out);
        assert_eq!(out, [3, 2, 1, 4, 7, 6, 5, 8]);
        let mut back = [0; 8];
        swap_red_blue(&out, &mut back);
        assert_eq!(back, [1, 2, 3, 4, 5, 6, 7, 8]);
    }

    /// Through rdpconnect's own encoder: what the connection drew is what the window holds.
    #[test]
    fn the_hubs_picture_arrives_as_the_same_bgra() {
        let (w, h) = (130, 70);
        let mut c = canvas(w, h);
        let mut mirror = Mirror::default();
        assert!(mirror.update(w, h, &c, None));
        let mut buf = FrameBuf::default();
        let meta = Meta {
            state: 1,
            flags: 0,
            pointer_seq: 7,
            clip_seq: 9,
        };
        let head = buf.apply(&mirror.encode(0, meta)).unwrap();
        assert_eq!(
            (head.frame, head.state, head.pointer, head.clip),
            (1, 1, 7, 9)
        );
        assert_eq!((buf.width, buf.height), (w, h));
        assert!(buf.bgra == c, "pixels differ");
        // A second picture sends one square; the rest stays.
        c[(65 * w + 100) * 4] ^= 0xFF;
        assert!(mirror.update(
            w,
            h,
            &c,
            Some(Rect {
                left: 0,
                top: 0,
                right: 130,
                bottom: 70
            })
        ));
        let head = buf.apply(&mirror.encode(1, meta)).unwrap();
        assert_eq!(head.rects, 1);
        assert!(buf.bgra == c, "pixels differ after the update");
    }

    #[test]
    fn a_short_or_out_of_bounds_message_is_refused() {
        let mut mirror = Mirror::default();
        assert!(mirror.update(4, 4, &canvas(4, 4), None));
        let good = mirror.encode(0, Meta::default());
        assert!(FrameBuf::default().apply(&good[..good.len() - 1]).is_none());
        assert!(FrameBuf::default().apply(&good[..10]).is_none());
        let mut wide = good.clone();
        wide[HEADER_LEN + 4] = 5; // one pixel wider than the desktop
        assert!(FrameBuf::default().apply(&wide).is_none());
    }
}
