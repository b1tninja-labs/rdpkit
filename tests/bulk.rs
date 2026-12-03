//! RDP 8.0 bulk decompression. Examples 1 to 4 are the verbatim dumps of MS-RDPEGFX 4.2.1.1.1 to
//! 4.2.1.1.4; example 5 (4.2.1.1.5) omits its payload, so its data bytes are DERIVED. Vectors marked
//! DERIVED are built with the small bit writer below from the token table of 3.1.9.1.2.4.

use rdpkit::Error;
use rdpkit::bulk::{HISTORY_SIZE, MAX_SEGMENT_OUTPUT, Rdp8Decompressor};

const BIG: usize = 1 << 24;

/// MSB-first bit writer for DERIVED vectors; `finish` appends the trailer octet (3.1.9.1.2.4).
#[derive(Default)]
struct W {
    bytes: Vec<u8>,
    nbits: usize,
}

impl W {
    fn bits(&mut self, value: u32, n: u32) -> &mut Self {
        for i in (0..n).rev() {
            if self.nbits % 8 == 0 {
                self.bytes.push(0);
            }
            let bit = u8::try_from((value >> i) & 1).unwrap();
            *self.bytes.last_mut().unwrap() |= bit << (7 - self.nbits % 8);
            self.nbits += 1;
        }
        self
    }

    fn finish(&self) -> Vec<u8> {
        let mut v = vec![0x24];
        v.extend_from_slice(&self.bytes);
        v.push(u8::try_from((8 - self.nbits % 8) % 8).unwrap());
        v
    }
}

fn single(segment: &[u8]) -> Vec<u8> {
    let mut v = vec![0xE0];
    v.extend_from_slice(segment);
    v
}

#[test]
fn example_1_literals_and_overlapping_match() {
    let mut d = Rdp8Decompressor::new();
    let out = d
        .decompress(&[0xE0, 0x24, 0xCE, 0x9B, 0x19, 0x62, 0x18, 0x00], BIG)
        .unwrap();
    assert_eq!(out, [0x01, 0x02, 0xFF, 0x65, 0x65, 0x65, 0x65, 0x65]);
    assert_eq!(d.history_len(), 8);
}

#[test]
fn example_2_unencoded_segment_is_copied() {
    let text = b"The quick brown fox jumps over the lazy dog";
    let mut v = vec![0xE0, 0x04];
    v.extend_from_slice(text);
    let mut d = Rdp8Decompressor::new();
    assert_eq!(d.decompress(&v, BIG).unwrap(), text);
}

#[test]
fn example_3_abc_replicated_by_overlap() {
    let mut d = Rdp8Decompressor::new();
    let out = d
        .decompress(&[0xE0, 0x24, 0x20, 0x90, 0x88, 0x71, 0x1F, 0xB2, 0x01], BIG)
        .unwrap();
    assert_eq!(out, b"ABC".repeat(20));
}

const EXAMPLE_4: [u8; 66] = [
    0xE1, 0x03, 0x00, 0x2B, 0x00, 0x00, 0x00, 0x11, 0x00, 0x00, 0x00, 0x04, 0x54, 0x68, 0x65, 0x20,
    0x71, 0x75, 0x69, 0x63, 0x6B, 0x20, 0x62, 0x72, 0x6F, 0x77, 0x6E, 0x20, 0x0E, 0x00, 0x00, 0x00,
    0x04, 0x66, 0x6F, 0x78, 0x20, 0x6A, 0x75, 0x6D, 0x70, 0x73, 0x20, 0x6F, 0x76, 0x65, 0x10, 0x00,
    0x00, 0x00, 0x24, 0x39, 0x08, 0x0E, 0x91, 0xF8, 0xD8, 0x61, 0x3D, 0x1E, 0x44, 0x06, 0x43, 0x79,
    0x9C, 0x02,
];

#[test]
fn example_4_match_reaches_into_earlier_unencoded_segments() {
    let mut d = Rdp8Decompressor::new();
    let out = d.decompress(&EXAMPLE_4, BIG).unwrap();
    assert_eq!(out, b"The quick brown fox jumps over the lazy dog");
    assert_eq!(d.history_len(), 43);
}

#[test]
fn example_4_third_segment_alone_has_no_history_to_match() {
    // Without the first two segments the distance-31 match reaches before the history: refused.
    let mut d = Rdp8Decompressor::new();
    let mut out = Vec::new();
    let seg = &EXAMPLE_4[50..];
    assert_eq!(
        d.decompress_segment(seg, &mut out),
        Err(Error::Invalid("match distance beyond history"))
    );
}

#[test]
fn example_4_size_limit_and_size_field_are_checked() {
    let mut d = Rdp8Decompressor::new();
    assert!(d.decompress(&EXAMPLE_4, 42).is_err());
    let mut bad = EXAMPLE_4;
    bad[3] = 0x2C;
    assert_eq!(
        Rdp8Decompressor::new().decompress(&bad, BIG),
        Err(Error::Invalid("uncompressedSize"))
    );
}

#[test]
fn example_5_unencoded_run_header_and_derived_payload() {
    // The 5-octet head is verbatim from 4.2.1.1.5; the 1,000 data octets are DERIVED.
    let data: Vec<u8> = (0..1000u32)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let mut v = vec![0xE0, 0x24, 0x88, 0x01, 0xF4, 0x00];
    v.extend_from_slice(&data);
    v.push(0x00);
    let out = Rdp8Decompressor::new().decompress(&v, BIG).unwrap();
    assert_eq!(out, data);
}

#[test]
fn unencoded_run_with_following_tokens_resumes_on_bit_boundary() {
    // DERIVED: 10001 00000, count 2, pad, two octets, then literal 'A' (0 01000001).
    let mut w = W::default();
    w.bits(0b10001, 5).bits(0, 5).bits(2, 15).bits(0, 7); // pad to the octet boundary (32 bits)
    w.bits(0xAB, 8).bits(0xCD, 8).bits(0, 1).bits(0x41, 8);
    let out = Rdp8Decompressor::new()
        .decompress(&single(&w.finish()), BIG)
        .unwrap();
    assert_eq!(out, [0xAB, 0xCD, 0x41]);
}

#[test]
fn short_literal_tokens() {
    // DERIVED: 11000 = 0x00, 1111111 1 is 0x66 (11111111), 11111100 = 0x0C.
    let mut w = W::default();
    w.bits(0b11000, 5).bits(0xFF, 8).bits(0xFC, 8);
    let out = Rdp8Decompressor::new()
        .decompress(&single(&w.finish()), BIG)
        .unwrap();
    assert_eq!(out, [0x00, 0x66, 0x0C]);
}

#[test]
fn rejects_malformed_streams() {
    let mut d = Rdp8Decompressor::new();
    // A match first: nothing to copy from.
    let mut w = W::default();
    w.bits(0b10001, 5).bits(1, 5).bits(0, 1);
    assert_eq!(
        d.decompress(&single(&w.finish()), BIG),
        Err(Error::Invalid("match distance beyond history"))
    );
    // Truncated inside a literal: prefix 0 and only 3 value bits.
    let mut w = W::default();
    w.bits(0, 1).bits(0b101, 3);
    assert_eq!(
        Rdp8Decompressor::new().decompress(&single(&w.finish()), BIG),
        Err(Error::Truncated)
    );
    // Unused-bit count larger than the data.
    assert_eq!(
        Rdp8Decompressor::new().decompress(&[0xE0, 0x24, 0x07], BIG),
        Err(Error::Invalid("unused bit count"))
    );
    // One decodable bit ('1') is only a token prefix.
    assert_eq!(
        Rdp8Decompressor::new().decompress(&[0xE0, 0x24, 0x80, 0x07], BIG),
        Err(Error::Truncated)
    );
    // Missing trailer, wrong compression type, unknown descriptor, empty input.
    assert!(
        Rdp8Decompressor::new()
            .decompress(&[0xE0, 0x24], BIG)
            .is_err()
    );
    assert_eq!(
        Rdp8Decompressor::new().decompress(&[0xE0, 0x03, 0], BIG),
        Err(Error::Unsupported("bulk compression type"))
    );
    assert!(Rdp8Decompressor::new().decompress(&[0xE2], BIG).is_err());
    assert_eq!(
        Rdp8Decompressor::new().decompress(&[], BIG),
        Err(Error::Truncated)
    );
    // Multipart whose second segment is cut off.
    assert_eq!(
        Rdp8Decompressor::new().decompress(&EXAMPLE_4[..40], BIG),
        Err(Error::Truncated)
    );
}

#[test]
fn unencoded_count_beyond_input_is_truncated() {
    let mut w = W::default();
    w.bits(0b10001, 5).bits(0, 5).bits(5, 15).bits(0, 7);
    w.bits(1, 8); // one octet where five are announced
    assert_eq!(
        Rdp8Decompressor::new().decompress(&single(&w.finish()), BIG),
        Err(Error::Truncated)
    );
}

#[test]
fn segment_output_is_capped_at_65535() {
    // DERIVED: literal 'x', then matches of length 32768..65535 (15 value bits, all ones = 65535).
    let mut w = W::default();
    w.bits(0, 1).bits(0x78, 8);
    // distance 1, prefix of length token: 14 ones then 0, then 15 bits.
    w.bits(0b10001, 5)
        .bits(1, 5)
        .bits(0x7FFE, 15)
        .bits(0x7FFF, 15);
    let seg = w.finish();
    // 1 + 65535 + 32768... the first match alone is 32768 + 32767 = 65535: total 65536 > cap.
    assert_eq!(
        Rdp8Decompressor::new().decompress(&single(&seg), BIG),
        Err(Error::Invalid("segment output over 65535"))
    );
    assert_eq!(MAX_SEGMENT_OUTPUT, 65_535);
}

/// DERIVED: fill the history with `n` octets of a known pattern using unencoded segments.
fn fill(d: &mut Rdp8Decompressor, n: usize) {
    let mut out = Vec::new();
    let mut done = 0usize;
    while done < n {
        let k = (n - done).min(60_000);
        let mut seg = vec![0x04];
        seg.extend((done..done + k).map(|i| u8::try_from(i % 251).unwrap()));
        d.decompress_segment(&seg, &mut out).unwrap();
        out.clear();
        done += k;
    }
}

#[test]
fn history_wraps_and_matches_reach_back_across_the_wrap() {
    let mut d = Rdp8Decompressor::new();
    let total = HISTORY_SIZE + 1234;
    fill(&mut d, total);
    assert_eq!(d.history_len(), HISTORY_SIZE);
    // Match distance 31 (10001 11111), length 3 (0): octets total-31 .. total-29.
    let mut w = W::default();
    w.bits(0b10001, 5).bits(31, 5).bits(0, 1);
    let out = d.decompress(&single(&w.finish()), BIG).unwrap();
    let want: Vec<u8> = (total - 31..total - 28)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    assert_eq!(out, want);
    // The farthest legal distance is the whole history: token 10111101, base 2414240, 21 bits.
    let mut w = W::default();
    w.bits(0b1011_1101, 8)
        .bits(u32::try_from(HISTORY_SIZE - 2_414_240).unwrap(), 21)
        .bits(0, 1);
    let out = d.decompress(&single(&w.finish()), BIG).unwrap();
    // After the first match, 3 more octets were written, so index it from the new total.
    let new_total = total + 3;
    let want: Vec<u8> = (new_total - HISTORY_SIZE..new_total - HISTORY_SIZE + 3)
        .map(|i| {
            // octets total..total+3 were the copied ones; map back to the pattern source.
            if i >= total {
                u8::try_from((total - 31 + (i - total)) % 251).unwrap()
            } else {
                u8::try_from(i % 251).unwrap()
            }
        })
        .collect();
    assert_eq!(out, want);
    // One past the history is refused.
    let mut w = W::default();
    w.bits(0b1011_1101, 8)
        .bits(u32::try_from(HISTORY_SIZE + 1 - 2_414_240).unwrap(), 21)
        .bits(0, 1);
    assert_eq!(
        d.decompress(&single(&w.finish()), BIG),
        Err(Error::Invalid("match distance beyond history"))
    );
}

#[test]
fn history_persists_between_messages() {
    let mut d = Rdp8Decompressor::new();
    let mut v = vec![0xE0, 0x04];
    v.extend_from_slice(b"abcdef");
    d.decompress(&v, BIG).unwrap();
    // DERIVED: distance 6, length 3 copies "abc".
    let mut w = W::default();
    w.bits(0b10001, 5).bits(6, 5).bits(0, 1);
    assert_eq!(d.decompress(&single(&w.finish()), BIG).unwrap(), b"abc");
    d.reset();
    assert_eq!(d.history_len(), 0);
}

impl W {
    /// Append a prefix written as a string of `0` and `1`.
    fn prefix(&mut self, s: &str) -> &mut Self {
        for ch in s.chars() {
            self.bits(u32::from(ch == '1'), 1);
        }
        self
    }
}

/// The distance tokens of the table in 3.1.9.1.2.4: prefix, value bits, first distance.
const DISTANCE_TOKENS: [(&str, u32, usize); 11] = [
    ("10001", 5, 0),
    ("10010", 7, 32),
    ("10011", 9, 160),
    ("10100", 10, 672),
    ("10101", 12, 1696),
    ("101100", 14, 5792),
    ("101101", 15, 22176),
    ("1011100", 18, 54944),
    ("1011101", 20, 317_088),
    ("10111100", 20, 1_365_664),
    ("10111101", 21, 2_414_240),
];

#[test]
fn every_distance_token_reaches_the_range_the_table_lists() {
    // Model of everything the decoder has output, to compute what each match must copy.
    let mut d = Rdp8Decompressor::new();
    let total = HISTORY_SIZE + 77;
    fill(&mut d, total);
    let mut model: Vec<u8> = (0..total).map(|i| u8::try_from(i % 251).unwrap()).collect();
    for (prefix, vbits, base) in DISTANCE_TOKENS {
        let top = (1usize << vbits) - 1;
        let first = usize::from(base == 0);
        for v in [first, top / 2, top] {
            let dist = base + v;
            if dist > HISTORY_SIZE {
                continue;
            }
            let mut w = W::default();
            w.prefix(prefix)
                .bits(u32::try_from(v).unwrap(), vbits)
                .bits(0, 1);
            let out = d.decompress(&single(&w.finish()), BIG).unwrap();
            let before = model.len();
            for _ in 0..3 {
                model.push(model[model.len() - dist]); // overlapping copies replicate
            }
            assert_eq!(out, model[before..], "token {prefix} distance {dist}");
        }
    }
}

/// The length tokens: `0` is 3, then n-1 ones and a zero with n value bits, first length `1 << n`.
#[test]
fn every_length_token_covers_the_range_the_table_lists() {
    let mut d = Rdp8Decompressor::new();
    d.decompress_segment(&[0x04, 0xA7], &mut Vec::new())
        .unwrap();
    let mut lens: Vec<(String, u32, usize)> = vec![("0".into(), 0, 3)];
    for n in 2..=15u32 {
        let prefix = format!("{}0", "1".repeat(usize::try_from(n - 1).unwrap()));
        lens.push((prefix, n, 1usize << n));
    }
    for (prefix, vbits, base) in lens {
        let top = if vbits == 0 { 0 } else { (1usize << vbits) - 1 };
        for v in [0, top] {
            let want_len = base + v;
            if want_len > MAX_SEGMENT_OUTPUT {
                continue;
            }
            let mut w = W::default();
            w.prefix("10001").bits(1, 5).prefix(&prefix);
            w.bits(u32::try_from(v).unwrap(), vbits);
            let out = d.decompress(&single(&w.finish()), BIG).unwrap();
            assert_eq!(out.len(), want_len, "length token {prefix} value {v}");
            assert!(out.iter().all(|&b| b == 0xA7));
        }
    }
}

#[test]
#[ignore = "not implemented: RDP 4.0/5.0/6.0/6.1 bulk compression (MS-RDPBCGR 3.1.8.4 holds only figures); wiring into egfx::SegmentedData"]
fn rdp4_to_rdp61_bulk_compression_and_egfx_wiring() {}
