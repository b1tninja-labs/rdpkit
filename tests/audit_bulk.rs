//! RDP 6.1 level 1: the `L1_PACKET_AT_FRONT` clear follows the high-water mark
//! (`docs/notes/audit-conn.md`, the finding of `docs/notes/robustness-6.md`).
//!
//! MS-RDPEGDI 3.1.8.2.3: `L1_PACKET_AT_FRONT` means "the level-1 history buffer MUST be reinitialized
//! (by filling it with zeros)", and 3.1.8.2.1 says the whole buffer is valid afterwards, so a match
//! may name any of its 2,000,000 octets and read a zero from a place nothing was written. The
//! decompressor clears only up to its `HistoryOffset`: every write is at the offset, and the offset
//! only goes back to 0 at this clear, so the rest of the buffer is still zero. The tests prove that
//! against the behaviour before the change (a full fill), by construction and by random packets,
//! and bound the cost.

use rdpkit::Error;
use rdpkit::bulk::Rdp61Level1Decompressor;

/// The decompressor as it was before the change: every packet with `L1_PACKET_AT_FRONT` fills the
/// whole 2,000,000 octets. Same checks, same order, so any difference is the clear.
struct FullFillL1 {
    history: Vec<u8>,
    offset: usize,
}

impl FullFillL1 {
    const SIZE: usize = 2_000_000;
    const MAX_BLOCK: usize = 16_383;

    fn new() -> Self {
        Self {
            history: vec![0; Self::SIZE],
            offset: 0,
        }
    }

    fn room(offset: usize, produced: usize, add: usize) -> Result<(), Error> {
        if produced + add >= Self::MAX_BLOCK {
            return Err(Error::Invalid("level-1 block of 16383 octets or more"));
        }
        if offset + add > Self::SIZE {
            return Err(Error::Invalid("level-1 history overflow"));
        }
        Ok(())
    }

    fn literals(&mut self, raw: &[u8], out: &mut Vec<u8>, start: usize) -> Result<(), Error> {
        Self::room(self.offset, out.len() - start, raw.len())?;
        self.history[self.offset..self.offset + raw.len()].copy_from_slice(raw);
        self.offset += raw.len();
        out.extend_from_slice(raw);
        Ok(())
    }

    fn decompress(&mut self, flags: u8, data: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        if flags & 0x04 != 0 {
            self.history.fill(0);
            self.offset = 0;
        }
        let start = out.len();
        if flags & 0x02 != 0 {
            return self.literals(data, out, start);
        }
        if flags & 0x01 == 0 {
            return Err(Error::Invalid("no level-1 compression flag"));
        }
        let (count, rest) = data.split_at_checked(2).ok_or(Error::Truncated)?;
        let count = usize::from(u16::from_le_bytes([count[0], count[1]]));
        if count == 0 {
            return Err(Error::Invalid("L1_COMPRESSED without matches"));
        }
        let (table, lits) = rest.split_at_checked(count * 8).ok_or(Error::Truncated)?;
        let mut lit = 0usize;
        for m in table.chunks_exact(8) {
            let len = usize::from(u16::from_le_bytes([m[0], m[1]]));
            let out_off = usize::from(u16::from_le_bytes([m[2], m[3]]));
            let hist = u32::from_le_bytes([m[4], m[5], m[6], m[7]]) as usize;
            let produced = out.len() - start;
            let gap = out_off
                .checked_sub(produced)
                .ok_or(Error::Invalid("MatchOutputOffset behind the output"))?;
            let raw = lits
                .get(lit..lit.checked_add(gap).ok_or(Error::Truncated)?)
                .ok_or(Error::Invalid("MatchOutputOffset needs more literals"))?;
            self.literals(raw, out, start)?;
            lit += gap;
            if hist.checked_add(len).is_none_or(|end| end > Self::SIZE) {
                return Err(Error::Invalid("MatchHistoryOffset"));
            }
            Self::room(self.offset, out.len() - start, len)?;
            for i in 0..len {
                let c = self.history[hist + i];
                self.history[self.offset] = c;
                self.offset += 1;
                out.push(c);
            }
        }
        self.literals(&lits[lit..], out, start)
    }
}

/// `RDP61_COMPRESSED_DATA` level-1 body (2.2.2.4.1): the match count, the `RDP61_MATCH_DETAILS`
/// (`MatchLength`, `MatchOutputOffset`, `MatchHistoryOffset`), then the literals.
fn match_packet(matches: &[(u16, u16, u32)], literals: &[u8]) -> Vec<u8> {
    let mut v = u16::try_from(matches.len()).unwrap().to_le_bytes().to_vec();
    for &(len, out_off, hist) in matches {
        v.extend_from_slice(&len.to_le_bytes());
        v.extend_from_slice(&out_off.to_le_bytes());
        v.extend_from_slice(&hist.to_le_bytes());
    }
    v.extend_from_slice(literals);
    v
}

const L1_COMPRESSED: u8 = 0x01;
const L1_NO_COMPRESSION: u8 = 0x02;
const L1_PACKET_AT_FRONT: u8 = 0x04;

/// What the clear is for: after `L1_PACKET_AT_FRONT` the octets written before it read back as
/// zero, and so does every octet that was never written (the whole buffer is valid). A clear that
/// stops one octet short, or does not happen, shows in the first match.
#[test]
fn at_front_zeroes_what_was_written_and_the_rest_reads_as_zero() {
    let mut d = Rdp61Level1Decompressor::new();
    d.decompress(L1_NO_COMPRESSION, &[0xaa; 100], &mut Vec::new())
        .unwrap();
    assert_eq!(d.history_offset(), 100);
    // New data at the front, read back by a match; then matches over the octets the first fill
    // wrote, which are past the offset and so are not touched by the copy itself.
    d.decompress(
        L1_NO_COMPRESSION | L1_PACKET_AT_FRONT,
        b"wxyz",
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!(d.history_offset(), 4);
    let mut m = Vec::new();
    d.decompress(L1_COMPRESSED, &match_packet(&[(4, 0, 0)], b""), &mut m)
        .unwrap();
    assert_eq!(m, b"wxyz");
    assert_eq!(d.history_offset(), 8);
    // The last written octet of the first fill, the one before it, the one after, and the far end.
    for (hist, len) in [(99u32, 1u16), (98, 2), (100, 1), (1_999_990, 10)] {
        let mut m = Vec::new();
        d.decompress(L1_COMPRESSED, &match_packet(&[(len, 0, hist)], b""), &mut m)
            .unwrap();
        assert_eq!(m, vec![0u8; usize::from(len)], "hist {hist} len {len}");
    }
    // A second restart clears what the packets since the first one wrote, matches included.
    d.decompress(L1_NO_COMPRESSION | L1_PACKET_AT_FRONT, b"", &mut Vec::new())
        .unwrap();
    assert_eq!(d.history_offset(), 0);
    let mut m = Vec::new();
    d.decompress(L1_COMPRESSED, &match_packet(&[(16, 0, 0)], b""), &mut m)
        .unwrap();
    assert_eq!(m, vec![0u8; 16]);
}

/// A restart after an error: the failed packet wrote part of its output before the error (the
/// offset says how far), and the next restart clears that too.
#[test]
fn at_front_after_a_failed_packet_clears_its_partial_output() {
    let mut d = Rdp61Level1Decompressor::new();
    d.decompress(L1_NO_COMPRESSION, &[0x11; 40], &mut Vec::new())
        .unwrap();
    // The first match copies 4 octets from history offset 0 to 40..44; the second names a source
    // past the end of the history.
    let bad = match_packet(&[(4, 0, 0), (2, 4, 2_000_000)], b"");
    assert!(matches!(
        d.decompress(L1_COMPRESSED, &bad, &mut Vec::new()),
        Err(Error::Invalid(_))
    ));
    assert_eq!(d.history_offset(), 44);
    d.decompress(L1_NO_COMPRESSION | L1_PACKET_AT_FRONT, b"", &mut Vec::new())
        .unwrap();
    let mut m = Vec::new();
    d.decompress(L1_COMPRESSED, &match_packet(&[(60, 0, 0)], b""), &mut m)
        .unwrap();
    assert_eq!(m, vec![0u8; 60]);
}

/// Small deterministic generator (xorshift64*), so a failure names its seed.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next().to_le_bytes()[3]).collect()
    }
}

/// One random packet: flags and body. Matches reach into written history, into the never-written
/// rest, up to the last octet and one past it; blocks of nearly the largest size fill the buffer so
/// that the overflow error and the restart after it happen.
fn random_packet(rng: &mut Rng, peak: usize) -> (u8, Vec<u8>) {
    let front = if rng.below(14) == 0 {
        L1_PACKET_AT_FRONT
    } else {
        0
    };
    let big = rng.below(6) == 0;
    match rng.below(12) {
        0 => {
            // Neither level-1 flag: refused.
            let len = usize::try_from(rng.below(4)).unwrap();
            (front, rng.bytes(len))
        }
        1..=3 => {
            let len = if big {
                16_000 + rng.below(400)
            } else {
                rng.below(300)
            };
            (
                L1_NO_COMPRESSION | front,
                rng.bytes(usize::try_from(len).unwrap()),
            )
        }
        _ => {
            let count = 1 + rng.below(4);
            let mut ms = Vec::new();
            let mut produced = 0u64;
            let mut need = 0usize;
            for _ in 0..count {
                let len = if big && rng.below(2) == 0 {
                    8_000 + rng.below(8_383)
                } else {
                    rng.below(40)
                };
                let gap = rng.below(12);
                let hist = match rng.below(6) {
                    0 => rng.below(peak as u64 + 64),
                    1 => rng.below(2_000_000 - len),
                    2 => 2_000_000 - len,
                    3 => 2_000_000 - len + 1 + rng.below(2),
                    4 => rng.below(64),
                    _ => rng.below(peak as u64 + 1),
                };
                let out_off = produced + gap;
                ms.push((
                    u16::try_from(len).unwrap(),
                    u16::try_from(out_off.min(65_535)).unwrap(),
                    u32::try_from(hist).unwrap(),
                ));
                produced = out_off + len;
                need += usize::try_from(gap).unwrap();
            }
            // Sometimes too few literals, sometimes a tail of them.
            let lits = match rng.below(10) {
                0 => need.saturating_sub(1),
                1 => need + 7,
                _ => need,
            };
            let mut pkt = match_packet(&ms, &rng.bytes(lits));
            if rng.below(30) == 0 {
                pkt.truncate(pkt.len().saturating_sub(5)); // cut inside the table
            }
            (L1_COMPRESSED | front, pkt)
        }
    }
}

/// Differential: the same random packets, restarts and errors through the decompressor and through
/// the full-fill reference give the same result, the same output and the same `HistoryOffset`
/// after every packet.
#[test]
fn high_water_clear_equals_the_full_fill_over_random_packets() {
    let mut restarts = 0usize;
    let mut errors = 0usize;
    let mut zero_reads = 0usize;
    for seed in 1..=6u64 {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ seed.wrapping_mul(0x0100_0000_01b3));
        let mut real = Rdp61Level1Decompressor::new();
        let mut reference = FullFillL1::new();
        let mut peak = 0usize;
        for n in 0..700usize {
            let (flags, data) = random_packet(&mut rng, peak);
            let (mut a, mut b) = (Vec::new(), Vec::new());
            let ra = real.decompress(flags, &data, &mut a);
            let rb = reference.decompress(flags, &data, &mut b);
            let at = format!("seed {seed} packet {n} flags {flags:#04x}");
            assert_eq!(ra, rb, "{at}");
            assert_eq!(a, b, "{at}");
            assert_eq!(real.history_offset(), reference.offset, "{at}");
            peak = peak.max(real.history_offset());
            restarts += usize::from(flags & L1_PACKET_AT_FRONT != 0);
            errors += usize::from(ra.is_err());
            zero_reads += usize::from(ra.is_ok() && a.contains(&0));
        }
    }
    // The generator really reaches what the test is about.
    assert!(restarts > 200, "{restarts} restarts");
    assert!(errors > 200, "{errors} errors");
    assert!(zero_reads > 100, "{zero_reads} outputs that hold a zero");
}

/// Cost: a restart on a packet of a few octets costs what was written, not 2,000,000 octets. The
/// yardstick is a 2,000,000-octet `fill(0)` timed in the same process; the bound is a quarter of
/// that for a whole packet (the earlier behaviour cost at least one such fill per packet, and the
/// measured cost of the packet is a small fraction of it), so a loaded machine does not make it
/// fail and the old behaviour cannot pass.
#[test]
fn at_front_on_small_packets_costs_far_less_than_a_full_fill() {
    use std::hint::black_box;
    use std::time::{Duration, Instant};
    const ROUNDS: usize = 400;
    let mut best_fill = Duration::MAX;
    let mut best_pkts = Duration::MAX;
    for _ in 0..5 {
        let mut buf = vec![1u8; 2_000_000];
        let t = Instant::now();
        for _ in 0..ROUNDS {
            buf.fill(0);
            black_box(&mut buf);
        }
        best_fill = best_fill.min(t.elapsed());
        let mut d = Rdp61Level1Decompressor::new();
        let t = Instant::now();
        for _ in 0..ROUNDS {
            let mut out = Vec::new();
            d.decompress(
                L1_NO_COMPRESSION | L1_PACKET_AT_FRONT,
                black_box(&[7u8; 48]),
                &mut out,
            )
            .unwrap();
            black_box(&out);
        }
        best_pkts = best_pkts.min(t.elapsed());
    }
    assert!(
        best_pkts * 4 < best_fill,
        "{ROUNDS} restart packets took {best_pkts:?}, {ROUNDS} full fills {best_fill:?}"
    );
}
