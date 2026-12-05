//! Deterministic generators of the mutation audit (`docs/notes/audit-codecs.md`): the structured scan-line
//! images whose compressed form the regression pins of `tests/audit_codecs.rs` fix.

/// A small linear congruential generator (not for cryptography; for reproducible corpora).
pub struct Lcg(pub u64);

impl Lcg {
    pub fn next(&mut self) -> u32 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) as u32
    }
}

/// Segment lengths on the edges of the order headers: 15 and 16 (lite form), 31 and 32 (regular form), 271 and
/// 272, 287 and 288 (the extended and the `MEGA_MEGA` forms), and the eight-pixel units of the FGBG images.
const EDGES: [usize; 22] = [
    1, 2, 3, 7, 8, 9, 14, 15, 16, 17, 30, 31, 32, 33, 40, 270, 271, 272, 273, 286, 287, 288,
];

/// `h` rows of `w` pixels (values under `m`): a random first row, then rows built from segments of the lengths
/// above, each a colour run, a copy of the row above, the row above xor a foreground colour (one, one bit, or
/// every bit set), a dithered pair, a random mix of the two last, or noise.
pub fn structured(rng: &mut Lcg, m: u32, w: usize, h: usize) -> Vec<u32> {
    let mut px: Vec<u32> = (0..w).map(|_| rng.next() & m).collect();
    for _ in 1..h {
        let above: Vec<u32> = px[px.len() - w..].to_vec();
        let fg = [1u32, m, 0x5A & m, rng.next() & m][rng.next() as usize % 4];
        let mut row: Vec<u32> = Vec::with_capacity(w);
        while row.len() < w {
            let len = EDGES[rng.next() as usize % EDGES.len()].min(w - row.len());
            let x = row.len();
            match rng.next() % 7 {
                0 => row.extend(std::iter::repeat_n(rng.next() & m, len)),
                1 => row.extend_from_slice(&above[x..x + len]),
                2 => row.extend(above[x..x + len].iter().map(|a| a ^ fg)),
                3 => {
                    let (p, q) = (rng.next() & m, rng.next() & m);
                    row.extend((0..len).map(|i| if i % 2 == 0 { p } else { q }));
                }
                4 => row.extend(
                    above[x..x + len]
                        .iter()
                        .map(|a| if rng.next() % 2 == 0 { *a } else { a ^ fg }),
                ),
                5 => row.extend((0..len).map(|_| rng.next() & m)),
                _ => row.extend(
                    above[x..x + len]
                        .iter()
                        .enumerate()
                        .map(|(i, a)| if i % 8 < 3 { a ^ fg } else { *a }),
                ),
            }
        }
        px.extend(row);
    }
    px
}

/// The image of the search corpus for `seed` (the widths mix short rows and rows past the 271 and 287 edges), `(width, height, pixels)`.
pub fn seeded(seed: u64, m: u32) -> (usize, usize, Vec<u32>) {
    let mut rng = Lcg(seed * 7919 + 1);
    let r = rng.next() as usize;
    let w = match seed % 4 {
        0 => 20 + r % 100,
        1 => 40 + r % 60,
        2 => 290 + r % 300,
        _ => 30 + r % 20,
    };
    let h = 2 + (r >> 8) % 2;
    let px = structured(&mut rng, m, w, h);
    (w, h, px)
}
