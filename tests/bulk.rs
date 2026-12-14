//! RDP 8.0 bulk decompression. Examples 1 to 4 are the verbatim dumps of MS-RDPEGFX 4.2.1.1.1 to
//! 4.2.1.1.4; example 5 (4.2.1.1.5) omits its payload, so its data bytes are DERIVED. Vectors marked
//! DERIVED are built with the small bit writer below from the token table of 3.1.9.1.2.4.

use rdpkit::Error;
use rdpkit::bulk::{HISTORY_SIZE, MAX_SEGMENT_OUTPUT, Rdp8Decompressor, Rdp8LiteCompressor};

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
fn trailer_reserved_high_bits_are_ignored() {
    // MS-RDPEGFX 3.1.9.1.2.4: the trailer value is 0 to 7 and "the five high-order bits in the
    // last byte of the compressed segment are reserved"; the text does not say they MUST be zero.
    // The decoder reads the low three bits and ignores the reserved ones, the usual rule for a
    // reserved field. (The sample code of 4.2.1.2 subtracts the whole octet, so a sender that set
    // them would differ from this reading; no such sender is documented.) Example 1 with the
    // reserved bits set decodes as it does with a zero trailer.
    for trailer in [0x00u8, 0x08, 0x80, 0xF8] {
        let mut d = Rdp8Decompressor::new();
        let out = d
            .decompress(&[0xE0, 0x24, 0xCE, 0x9B, 0x19, 0x62, 0x18, trailer], BIG)
            .unwrap();
        assert_eq!(
            out,
            [0x01, 0x02, 0xFF, 0x65, 0x65, 0x65, 0x65, 0x65],
            "trailer {trailer:#04x}"
        );
    }
    // The low three bits still count: 7 unused bits leave too few bits for the last token.
    let mut d = Rdp8Decompressor::new();
    assert!(
        d.decompress(&[0xE0, 0x24, 0xCE, 0x9B, 0x19, 0x62, 0x18, 0x07], BIG)
            .is_err()
    );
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

// ---- RDP 6.1 level 1 (MS-RDPEGDI 4.7 and 3.1.8.2.3.1; verbatim dumps) ----

use rdpkit::bulk::Rdp61Level1Decompressor;

const L1_PACKET_A: [u8; 12] = [
    0x16, 0x80, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a,
];
const L1_PACKET_B: [u8; 26] = [
    0x11, 0x21, 0x02, 0x00, 0x09, 0x00, 0x05, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x00, 0x0e, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x75,
];

#[test]
fn rdp61_level1_spec_example_two_packets() {
    let mut d = Rdp61Level1Decompressor::new();
    let mut a = Vec::new();
    // The example data is already level-2 decoded, so the level-1 entry point is used.
    d.decompress(0x16, &L1_PACKET_A[2..], &mut a).unwrap();
    assert_eq!(a, b"abcdefghij");
    assert_eq!(d.history_offset(), 10);
    let mut b = Vec::new();
    d.decompress(0x11, &L1_PACKET_B[2..], &mut b).unwrap();
    assert_eq!(b, b"klmnodefghijklabcdu");
    assert_eq!(d.history_offset(), 29);
}

#[test]
fn rdp61_packet_flags_are_checked() {
    let mut d = Rdp61Level1Decompressor::new();
    let mut o = Vec::new();
    // Level 2 present but not compressing: the level-1 data is used as is.
    let mut p = L1_PACKET_A;
    p[1] = 0x00;
    d.decompress_packet(&p, &mut o).unwrap();
    assert_eq!(o, b"abcdefghij");
    assert_eq!(d.decompress_packet(&[0x10], &mut o), Err(Error::Truncated));
    assert!(matches!(
        d.decompress(0x00, b"x", &mut o),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn rdp61_rejects_malformed_matches() {
    // DERIVED: one match record then literals.
    let m = |len: u16, out: u16, hist: u32, lits: &[u8]| {
        let mut v = vec![1, 0];
        v.extend_from_slice(&len.to_le_bytes());
        v.extend_from_slice(&out.to_le_bytes());
        v.extend_from_slice(&hist.to_le_bytes());
        v.extend_from_slice(lits);
        v
    };
    let run = |data: Vec<u8>| {
        let mut d = Rdp61Level1Decompressor::new();
        d.decompress(0x02, b"abc", &mut Vec::new()).unwrap();
        let mut o = Vec::new();
        d.decompress(0x01, &data, &mut o).map(|()| o)
    };
    assert_eq!(run(m(2, 0, 1, b"")).unwrap(), b"bc");
    // The source is an absolute history offset: from 2 ("c") the copy writes at 3.. and re-reads
    // what it wrote, so the replicating copy yields six c.
    assert_eq!(run(m(6, 0, 2, b"")).unwrap(), b"cccccc");
    assert!(matches!(run(m(2, 3, 0, b"")), Err(Error::Invalid(_)))); // needs 3 literals
    assert!(matches!(
        run(m(2, 0, 2_000_000, b"")),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(run(m(16_383, 0, 0, b"")), Err(Error::Invalid(_))));
    assert!(matches!(run(vec![0, 0]), Err(Error::Invalid(_))));
    assert_eq!(run(vec![1]), Err(Error::Truncated));
    assert_eq!(run(vec![2, 0, 1]), Err(Error::Truncated));
}

#[test]
fn rdp61_at_front_resets_the_offset() {
    let mut d = Rdp61Level1Decompressor::new();
    let mut o = Vec::new();
    d.decompress(0x02, b"abcd", &mut o).unwrap();
    d.decompress(0x02 | 0x04, b"xy", &mut o).unwrap();
    assert_eq!(d.history_offset(), 2);
}

#[test]
#[ignore = "not implemented: needs a live RDP 6.0 peer capture to settle the stream bit order, the copy-offset base, the OffsetCache swap and slide-back (docs/notes/bulk.md); MPPC, the level-2 chain and the NCRUSH decoder and compressor are built; un-ignore when a capture closes the row"]
fn rdp4_to_rdp61_bulk_compression_and_egfx_wiring() {
    // The MPPC stream of MS-RDPBCGR 3.1.8.2.3 (the specification's tuple stream, bit-encoded with the
    // tables of 3.1.8.4.1), then the RDP 6.1 chain with a level-2 stage; the RDP 8.0 wiring into
    // `egfx` is `egfx::compressed_multipart_matches_into_earlier_segments_example_4`. The RDP 6.0 bit
    // packing is not settled by the specification pages (see `docs/notes/bulk.md`).
    mppc_for_whom_the_bell_tolls_example();
    rdp61_level2_stage_is_decoded_under_level1();
}

// ---- RDP 4.0 and 5.0 (MPPC; MS-RDPBCGR 3.1.8.2, 3.1.8.2.3, 3.1.8.4) ----
//
// The encodings quoted in 3.1.8.4.1.1, 3.1.8.4.1.2.1 and 3.1.8.4.1.2.2 and the "for whom the bell
// tolls" tuple stream of 3.1.8.2.3 are the specification's; the bit strings of whole streams are built
// by the small encoders below from the tables of 3.1.8.4 (DERIVED).

use rdpkit::bulk::{
    MppcCompressor, MppcDecompressor, MppcKind, PACKET_AT_FRONT, PACKET_COMPR_TYPE_RDP6,
    PACKET_COMPRESSED, PACKET_FLUSHED, RDP6_HISTORY_SIZE, Rdp6BitOrder, Rdp6Decompressor,
};

/// Pack a string of `0` and `1` into octets, most significant bit first, zero padded.
fn pack_msb(bits: &str) -> Vec<u8> {
    let mut v = vec![0u8; bits.len().div_ceil(8)];
    for (i, c) in bits.bytes().enumerate() {
        if c == b'1' {
            v[i / 8] |= 0x80 >> (i % 8);
        }
    }
    v
}

fn b(v: usize, n: usize) -> String {
    format!("{v:0n$b}")
}

fn m_lit(c: u8) -> String {
    if c < 0x80 {
        format!("0{}", b(usize::from(c), 7))
    } else {
        format!("10{}", b(usize::from(c & 0x7F), 7))
    }
}

fn m_offset(o: usize, wide: bool) -> String {
    match (wide, o) {
        (_, 0..=63) => format!("{}{}", if wide { "11111" } else { "1111" }, b(o, 6)),
        (_, 64..=319) => format!("{}{}", if wide { "11110" } else { "1110" }, b(o - 64, 8)),
        (false, _) => format!("110{}", b(o - 320, 13)),
        (true, 320..=2367) => format!("1110{}", b(o - 320, 11)),
        (true, _) => format!("110{}", b(o - 2368, 16)),
    }
}

fn m_len(l: usize) -> String {
    if l == 3 {
        return "0".into();
    }
    let k = (usize::BITS - l.leading_zeros()) as usize - 2;
    format!("{}0{}", "1".repeat(k), b(l - (1 << (k + 1)), k + 1))
}

fn m_copy(o: usize, l: usize, wide: bool) -> String {
    m_offset(o, wide) + &m_len(l)
}

fn m_lits(s: &[u8]) -> String {
    s.iter().map(|&c| m_lit(c)).collect()
}

const FRONT_COMPRESSED_8K: u8 = PACKET_AT_FRONT | PACKET_COMPRESSED;
const COMPRESSED_64K: u8 = PACKET_COMPRESSED | 0x01;

#[test]
fn mppc_encodings_quoted_by_the_specification() {
    // 3.1.8.4.1.1
    assert_eq!(m_lit(0x56), "01010110");
    assert_eq!(m_lit(0xE7), "101100111");
    // 3.1.8.4.1.2.1
    assert_eq!(m_offset(3, false), "1111000011");
    assert_eq!(m_offset(128, false), "111001000000");
    assert_eq!(m_offset(1024, false), "1100001011000000");
    // 3.1.8.4.1.2.2
    assert_eq!(m_len(15), "110111");
    assert_eq!(m_len(120), "111110111000");
    assert_eq!(m_len(4097), "111111111110000000000001");
}

#[test]
fn mppc_for_whom_the_bell_tolls_example() {
    // MS-RDPBCGR 3.1.8.2.3: for.whom.the.bell.tolls,<16,15>.<40,4><19,3>e!
    let mut s = m_lits(b"for.whom.the.bell.tolls,");
    s += &m_copy(16, 15, false);
    s += &m_lit(b'.');
    s += &m_copy(40, 4, false);
    s += &m_copy(19, 3, false);
    s += &m_lits(b"e!");
    let mut d = MppcDecompressor::new(MppcKind::Rdp4);
    let mut out = Vec::new();
    d.decompress(FRONT_COMPRESSED_8K, &pack_msb(&s), &mut out)
        .unwrap();
    assert_eq!(out, b"for.whom.the.bell.tolls,.the.bell.tolls.for.thee!");
    assert_eq!(d.history_offset(), 49);
}

#[test]
fn mppc_replicating_copy_example() {
    // MS-RDPBCGR 3.1.8.2: Xcd<2,4>YZ decompresses to XcdcdcdYZ.
    let s = m_lits(b"Xcd") + &m_copy(2, 4, false) + &m_lits(b"YZ");
    let mut d = MppcDecompressor::new(MppcKind::Rdp4);
    let mut out = Vec::new();
    d.decompress(FRONT_COMPRESSED_8K, &pack_msb(&s), &mut out)
        .unwrap();
    assert_eq!(out, b"XcdcdcdYZ");
}

/// DERIVED: a pseudo-random but reproducible text for the long-range tests.
fn text(n: usize) -> Vec<u8> {
    let mut x = 0x2545_F491u32;
    (0..n)
        .map(|_| {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            u8::try_from(x >> 24).unwrap()
        })
        .collect()
}

#[test]
fn mppc_every_offset_and_length_class_round_trips() {
    // DERIVED: both history sizes, the first and last value of every class of 3.1.8.4.1.2 and
    // 3.1.8.4.2.2, checked against a model of the history.
    for (kind, wide, size, flags) in [
        (MppcKind::Rdp4, false, 8192usize, FRONT_COMPRESSED_8K),
        (MppcKind::Rdp5, true, 65536usize, COMPRESSED_64K),
    ] {
        let offsets: &[usize] = if wide {
            &[1, 63, 64, 319, 320, 2367, 2368, 30_000]
        } else {
            &[1, 63, 64, 319, 320, 8000]
        };
        let max_ones = if wide { 15 } else { 12 };
        let lens: Vec<usize> = std::iter::once(3)
            .chain((1..=max_ones).flat_map(|k| [1usize << (k + 1), (2usize << (k + 1)) - 1]))
            .filter(|&l| l <= size / 4)
            .collect();
        for &o in offsets {
            for &l in &lens {
                let prime = text(o.max(8));
                if prime.len() + l > size {
                    continue;
                }
                let mut s = m_lits(&prime);
                s += &m_copy(o, l, wide);
                let mut expect = prime.clone();
                for _ in 0..l {
                    expect.push(expect[expect.len() - o]);
                }
                let mut d = MppcDecompressor::new(kind);
                let mut out = Vec::new();
                d.decompress(flags, &pack_msb(&s), &mut out).unwrap();
                assert_eq!(out, expect, "{kind:?} offset {o} length {l}");
            }
        }
    }
}

#[test]
fn mppc_history_persists_between_packets_and_flags_apply() {
    let mut d = MppcDecompressor::new(MppcKind::Rdp5);
    let mut out = Vec::new();
    d.decompress(
        COMPRESSED_64K | PACKET_AT_FRONT,
        &pack_msb(&m_lits(b"hello world")),
        &mut out,
    )
    .unwrap();
    assert_eq!(d.history_offset(), 11);
    // A match into the previous packet.
    let mut out2 = Vec::new();
    d.decompress(COMPRESSED_64K, &pack_msb(&m_copy(11, 5, true)), &mut out2)
        .unwrap();
    assert_eq!(out2, b"hello");
    assert_eq!(d.history_offset(), 16);
    // An uncompressed packet is copied and does not enter the history.
    let mut raw = Vec::new();
    d.decompress(0x01, b"xyz", &mut raw).unwrap();
    assert_eq!(raw, b"xyz");
    assert_eq!(d.history_offset(), 16);
    // PACKET_AT_FRONT restarts at 0 and keeps the data (offset 6 reaches the old "hello world").
    let mut out3 = Vec::new();
    d.decompress(
        COMPRESSED_64K | PACKET_AT_FRONT,
        &pack_msb(&m_lits(b"ab")),
        &mut out3,
    )
    .unwrap();
    assert_eq!(d.history_offset(), 2);
    // PACKET_FLUSHED resets the offset to 0 even without PACKET_AT_FRONT.
    let mut out4 = Vec::new();
    d.decompress(
        COMPRESSED_64K | PACKET_FLUSHED,
        &pack_msb(&m_lits(b"ab")),
        &mut out4,
    )
    .unwrap();
    assert_eq!(out4, b"ab");
    assert_eq!(d.history_offset(), 2);
}

#[test]
fn mppc_rejects_invalid_streams() {
    let run = |kind: MppcKind, flags: u8, s: String| {
        MppcDecompressor::new(kind).decompress(flags, &pack_msb(&s), &mut Vec::new())
    };
    let wide = MppcKind::Rdp5;
    // Copy-offset 0, and a distance above the size of the history.
    assert!(matches!(
        run(wide, COMPRESSED_64K, m_copy(0, 3, true)),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        run(
            wide,
            COMPRESSED_64K,
            m_lits(b"ab") + &m_copy(66_000, 3, true)
        ),
        Err(Error::Invalid(_))
    ));
    // A source before the start of the history wraps to its end (a Windows Server 2025 sent one after
    // `PACKET_AT_FRONT`, docs/notes/live-pixels.md): the zero-filled end, then the octets just written.
    let mut out = Vec::new();
    MppcDecompressor::new(wide)
        .decompress(
            COMPRESSED_64K,
            &pack_msb(&(m_lits(b"ab") + &m_copy(3, 3, true))),
            &mut out,
        )
        .unwrap();
    assert_eq!(out, b"ab\0ab");
    // Output past the end of the 8K history.
    let long = m_lits(&[7u8; 8190]) + &m_copy(1, 3, false);
    assert!(matches!(
        run(MppcKind::Rdp4, FRONT_COMPRESSED_8K, long),
        Err(Error::Invalid(_))
    ));
    // A length prefix longer than the table has (12 ones for 8K, 15 for 64K).
    let lits = m_lits(b"abc");
    assert!(matches!(
        run(
            MppcKind::Rdp4,
            FRONT_COMPRESSED_8K,
            lits.clone() + &m_offset(1, false) + &"1".repeat(13)
        ),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        run(
            wide,
            COMPRESSED_64K,
            lits.clone() + &m_offset(1, true) + &"1".repeat(16)
        ),
        Err(Error::Invalid(_))
    ));
    // Bits that end inside a symbol (with at least eight left, so it is not padding).
    assert_eq!(
        run(wide, COMPRESSED_64K, lits.clone() + "11111000"),
        Err(Error::Truncated)
    );
    // The wrong compression type for this decompressor.
    assert!(matches!(
        run(wide, PACKET_COMPRESSED, lits),
        Err(Error::Invalid(_))
    ));
    // Padding of fewer than eight bits is not a symbol.
    let mut out = Vec::new();
    MppcDecompressor::new(wide)
        .decompress(COMPRESSED_64K, &pack_msb(&m_lit(0xE7)), &mut out)
        .unwrap();
    assert_eq!(out, [0xE7]);
}

// ---- RDP 6.1 level 1 with the level-2 stage (RDP 5.0) under it ----

#[test]
fn rdp61_level2_stage_is_decoded_under_level1() {
    // The level-1 data of the 4.7 example packet B (verbatim), level-2 compressed here with the
    // 64K encoder above (DERIVED): literals, then one copy of the zero run.
    let l1 = &L1_PACKET_B[2..];
    let mut s = m_lits(&l1[..14]);
    s += &m_copy(1, 4, true);
    s += &m_lits(&l1[18..]);
    let mut d = Rdp61Level1Decompressor::new();
    let mut a = Vec::new();
    // Packet A: level 2 only flushes; its literals pass through.
    d.decompress_packet(&L1_PACKET_A, &mut a).unwrap();
    assert_eq!(a, b"abcdefghij");
    let mut packet = vec![0x11, 0x21];
    packet.extend(pack_msb(&s));
    let mut out = Vec::new();
    d.decompress_packet(&packet, &mut out).unwrap();
    assert_eq!(out, b"klmnodefghijklabcdu");
    assert_eq!(d.history_offset(), 29);
    // A level-2 copy that reaches before the level-2 history is an error from the chain.
    let mut bad = vec![0x11, 0x21];
    bad.extend(pack_msb(&m_copy(60_000, 3, true)));
    assert!(matches!(
        d.decompress_packet(&bad, &mut Vec::new()),
        Err(Error::Invalid(_))
    ));
    // Level-2 type 8K inside the chain is refused.
    let mut wrong = vec![0x11, 0x20];
    wrong.extend(pack_msb(&m_lits(b"a")));
    assert!(matches!(
        d.decompress_packet(&wrong, &mut Vec::new()),
        Err(Error::Invalid(_))
    ));
}

// ---- RDP 6.0 (NCRUSH; MS-RDPEGDI 3.1.8.1) ----
//
// Tables: the length and code tables 1, 2, 4 and 5 and the lookup tables 3 and 6 of 3.1.8.1.4, as
// printed there. The packing of the stream is not settled by the specification pages, so every stream
// test runs in both `Rdp6BitOrder`s from one logical bit sequence (DERIVED encoder below).

const LEC_LENGTHS: [u8; 293] = [
    6, 6, 6, 7, 7, 7, 7, 7, 7, 7, 7, 8, 8, 8, 8, 8, 8, 8, 9, 8, 9, 9, 9, 9, 8, 8, 9, 9, 9, 9, 9, 9,
    8, 9, 9, 10, 9, 9, 9, 9, 9, 9, 9, 10, 9, 10, 10, 10, 9, 9, 10, 9, 10, 9, 10, 9, 9, 9, 10, 10,
    9, 10, 9, 9, 8, 9, 9, 9, 9, 10, 10, 10, 9, 9, 10, 10, 10, 10, 10, 10, 9, 9, 10, 10, 10, 10, 10,
    10, 10, 9, 10, 10, 10, 10, 10, 10, 8, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10,
    10, 9, 10, 10, 10, 10, 10, 10, 10, 9, 10, 10, 10, 10, 10, 10, 9, 7, 9, 9, 10, 9, 10, 10, 10, 9,
    10, 10, 10, 10, 10, 10, 10, 9, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10,
    10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 13, 10, 10, 10, 10, 10, 10, 11, 10, 10, 10, 10, 10, 10,
    10, 10, 10, 10, 10, 10, 10, 9, 10, 10, 10, 10, 10, 9, 10, 10, 10, 10, 10, 9, 10, 10, 10, 9, 10,
    10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 9, 10, 10, 10, 10, 10, 10, 10, 10, 10,
    10, 10, 10, 10, 9, 10, 8, 9, 9, 10, 9, 10, 10, 10, 9, 10, 10, 10, 9, 9, 8, 7, 13, 13, 7, 7, 10,
    7, 7, 6, 6, 6, 6, 5, 6, 6, 6, 5, 6, 5, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 8, 5, 6, 7, 7,
];

const L_LENGTHS: [u8; 32] = [
    4, 2, 3, 4, 3, 4, 4, 5, 4, 5, 5, 6, 6, 7, 7, 8, 7, 8, 8, 9, 9, 8, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
];

const COPY_OFFSET_BITS: [u8; 32] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14,
];

const COPY_OFFSET_BASE: [u32; 32] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577, 32769, 49153,
];

const LOM_BITS: [u8; 28] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 6, 6, 8, 8,
];

const LOM_BASE: [u32; 28] = [
    2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 16, 18, 22, 26, 30, 34, 42, 50, 58, 66, 82, 98, 114, 130,
    194, 258, 514,
];
const LEC_CODES: [u16; 293] = [
    0x0004, 0x0024, 0x0014, 0x0011, 0x0051, 0x0031, 0x0071, 0x0009, 0x0049, 0x0029, 0x0069, 0x0015,
    0x0095, 0x0055, 0x00d5, 0x0035, 0x00b5, 0x0075, 0x001d, 0x00f5, 0x011d, 0x009d, 0x019d, 0x005d,
    0x000d, 0x008d, 0x015d, 0x00dd, 0x01dd, 0x003d, 0x013d, 0x00bd, 0x004d, 0x01bd, 0x007d, 0x006b,
    0x017d, 0x00fd, 0x01fd, 0x0003, 0x0103, 0x0083, 0x0183, 0x026b, 0x0043, 0x016b, 0x036b, 0x00eb,
    0x0143, 0x00c3, 0x02eb, 0x01c3, 0x01eb, 0x0023, 0x03eb, 0x0123, 0x00a3, 0x01a3, 0x001b, 0x021b,
    0x0063, 0x011b, 0x0163, 0x00e3, 0x00cd, 0x01e3, 0x0013, 0x0113, 0x0093, 0x031b, 0x009b, 0x029b,
    0x0193, 0x0053, 0x019b, 0x039b, 0x005b, 0x025b, 0x015b, 0x035b, 0x0153, 0x00d3, 0x00db, 0x02db,
    0x01db, 0x03db, 0x003b, 0x023b, 0x013b, 0x01d3, 0x033b, 0x00bb, 0x02bb, 0x01bb, 0x03bb, 0x007b,
    0x002d, 0x027b, 0x017b, 0x037b, 0x00fb, 0x02fb, 0x01fb, 0x03fb, 0x0007, 0x0207, 0x0107, 0x0307,
    0x0087, 0x0287, 0x0187, 0x0387, 0x0033, 0x0047, 0x0247, 0x0147, 0x0347, 0x00c7, 0x02c7, 0x01c7,
    0x0133, 0x03c7, 0x0027, 0x0227, 0x0127, 0x0327, 0x00a7, 0x00b3, 0x0019, 0x01b3, 0x0073, 0x02a7,
    0x0173, 0x01a7, 0x03a7, 0x0067, 0x00f3, 0x0267, 0x0167, 0x0367, 0x00e7, 0x02e7, 0x01e7, 0x03e7,
    0x01f3, 0x0017, 0x0217, 0x0117, 0x0317, 0x0097, 0x0297, 0x0197, 0x0397, 0x0057, 0x0257, 0x0157,
    0x0357, 0x00d7, 0x02d7, 0x01d7, 0x03d7, 0x0037, 0x0237, 0x0137, 0x0337, 0x00b7, 0x02b7, 0x01b7,
    0x03b7, 0x0077, 0x0277, 0x07ff, 0x0177, 0x0377, 0x00f7, 0x02f7, 0x01f7, 0x03f7, 0x03ff, 0x000f,
    0x020f, 0x010f, 0x030f, 0x008f, 0x028f, 0x018f, 0x038f, 0x004f, 0x024f, 0x014f, 0x034f, 0x00cf,
    0x000b, 0x02cf, 0x01cf, 0x03cf, 0x002f, 0x022f, 0x010b, 0x012f, 0x032f, 0x00af, 0x02af, 0x01af,
    0x008b, 0x03af, 0x006f, 0x026f, 0x018b, 0x016f, 0x036f, 0x00ef, 0x02ef, 0x01ef, 0x03ef, 0x001f,
    0x021f, 0x011f, 0x031f, 0x009f, 0x029f, 0x019f, 0x039f, 0x005f, 0x004b, 0x025f, 0x015f, 0x035f,
    0x00df, 0x02df, 0x01df, 0x03df, 0x003f, 0x023f, 0x013f, 0x033f, 0x00bf, 0x02bf, 0x014b, 0x01bf,
    0x00ad, 0x00cb, 0x01cb, 0x03bf, 0x002b, 0x007f, 0x027f, 0x017f, 0x012b, 0x037f, 0x00ff, 0x02ff,
    0x00ab, 0x01ab, 0x006d, 0x0059, 0x17ff, 0x0fff, 0x0039, 0x0079, 0x01ff, 0x0005, 0x0045, 0x0034,
    0x000c, 0x002c, 0x001c, 0x0000, 0x003c, 0x0002, 0x0022, 0x0010, 0x0012, 0x0008, 0x0032, 0x000a,
    0x002a, 0x001a, 0x003a, 0x0006, 0x0026, 0x0016, 0x0036, 0x000e, 0x002e, 0x001e, 0x003e, 0x0001,
    0x00ed, 0x0018, 0x0021, 0x0025, 0x0065,
];

const L_CODES: [u16; 32] = [
    0x0001, 0x0000, 0x0002, 0x0009, 0x0006, 0x0005, 0x000d, 0x000b, 0x0003, 0x001b, 0x0007, 0x0017,
    0x0037, 0x000f, 0x004f, 0x006f, 0x002f, 0x00ef, 0x001f, 0x005f, 0x015f, 0x009f, 0x00df, 0x01df,
    0x003f, 0x013f, 0x00bf, 0x01bf, 0x007f, 0x017f, 0x00ff, 0x01ff,
];

#[derive(Default)]
struct Enc {
    bits: Vec<bool>,
    cache: [usize; 4],
    model: Vec<u8>,
}

impl Enc {
    fn huff(&mut self, code: u16, len: u8) {
        // The first bit on the stream is the least significant bit of the table value; this is the
        // only reading in which the table is prefix free.
        for i in 0..len {
            self.bits.push((code >> i) & 1 == 1);
        }
    }

    /// An extra-bit field; `n` bits of `v`, first bit as the order says (`lsb_first`).
    fn extra(&mut self, v: u32, n: u8, lsb_first: bool) {
        for i in 0..n {
            let k = if lsb_first { i } else { n - 1 - i };
            self.bits.push((v >> k) & 1 == 1);
        }
    }

    fn lit(&mut self, c: u8) {
        self.huff(LEC_CODES[usize::from(c)], LEC_LENGTHS[usize::from(c)]);
        self.model.push(c);
    }

    fn lits(&mut self, s: &[u8]) {
        for &c in s {
            self.lit(c);
        }
    }

    fn eos(&mut self) {
        self.huff(LEC_CODES[256], LEC_LENGTHS[256]);
    }

    /// Figure 8: a copy-tuple through the offset cache.
    fn copy(&mut self, distance: usize, len: usize, lsb_first: bool) {
        if let Some(i) = self.cache.iter().position(|&c| c == distance) {
            self.cache.swap(0, i);
            let sym = 289 + i;
            self.huff(LEC_CODES[sym], LEC_LENGTHS[sym]);
        } else {
            self.cache = [distance, self.cache[0], self.cache[1], self.cache[2]];
            let i = COPY_OFFSET_BASE
                .iter()
                .rposition(|&base| base as usize <= distance + 1)
                .unwrap();
            let sym = 257 + i;
            self.huff(LEC_CODES[sym], LEC_LENGTHS[sym]);
            let e = u32::try_from(distance + 1).unwrap() - COPY_OFFSET_BASE[i];
            self.extra(e, COPY_OFFSET_BITS[i], lsb_first);
        }
        let l = LOM_BASE
            .iter()
            .rposition(|&base| base as usize <= len)
            .unwrap();
        self.huff(L_CODES[l], L_LENGTHS[l]);
        let e = u32::try_from(len).unwrap() - LOM_BASE[l];
        self.extra(e, LOM_BITS[l], lsb_first);
        for _ in 0..len {
            let c = self
                .model
                .len()
                .checked_sub(distance)
                .map_or(0, |i| self.model[i]);
            self.model.push(c);
        }
    }

    fn pack(&self, order: Rdp6BitOrder) -> Vec<u8> {
        let mut v = vec![0u8; self.bits.len().div_ceil(8)];
        for (k, &bit) in self.bits.iter().enumerate() {
            if bit {
                v[k / 8] |= match order {
                    Rdp6BitOrder::LsbFirst => 1 << (k % 8),
                    Rdp6BitOrder::MsbFirst => 0x80 >> (k % 8),
                };
            }
        }
        v
    }
}

const ORDERS: [(Rdp6BitOrder, bool); 2] = [
    (Rdp6BitOrder::LsbFirst, true),
    (Rdp6BitOrder::MsbFirst, false),
];
const RDP6_FLAGS: u8 = PACKET_COMPRESSED | PACKET_COMPR_TYPE_RDP6;

/// Encode with `f` and decode in both orders; return the decoder of the last run after asserting that
/// both agree with the model.
fn ncrush_round_trip(f: impl Fn(&mut Enc, bool)) -> Rdp6Decompressor {
    let mut last = None;
    for (order, lsb) in ORDERS {
        let mut e = Enc::default();
        f(&mut e, lsb);
        let mut d = Rdp6Decompressor::new(order);
        let mut out = Vec::new();
        d.decompress(RDP6_FLAGS, &e.pack(order), &mut out).unwrap();
        assert_eq!(out, e.model, "{order:?}");
        last = Some(d);
    }
    last.unwrap()
}

#[test]
fn ncrush_spec_examples_of_offset_and_length_coding() {
    // 3.1.8.1.4.3.1.1: copy-offset 8 is index 6, code 0x0034 in 6 bits, extra bits 0; 11 gives 3.
    let idx = |cp: usize| {
        COPY_OFFSET_BASE
            .iter()
            .rposition(|&base| base as usize <= cp + 1)
            .unwrap()
    };
    assert_eq!(idx(8) + 257, 263);
    assert_eq!((LEC_CODES[263], LEC_LENGTHS[263]), (0x0034, 6));
    assert_eq!(COPY_OFFSET_BITS[6], 2);
    assert_eq!(9 - COPY_OFFSET_BASE[6], 0);
    assert_eq!(idx(11), 6);
    assert_eq!(12 - COPY_OFFSET_BASE[6], 3);
    // 3.1.8.1.4.3.2.1: length 2 is index 0 (0x0001, 4 bits); 117 is index 23 (0x01df, 9 bits), extra 3.
    let li = |l: usize| {
        LOM_BASE
            .iter()
            .rposition(|&base| base as usize <= l)
            .unwrap()
    };
    assert_eq!(li(2), 0);
    assert_eq!((L_CODES[0], L_LENGTHS[0]), (0x0001, 4));
    assert_eq!(li(117), 23);
    assert_eq!((L_CODES[23], L_LENGTHS[23]), (0x01df, 9));
    assert_eq!(117 - LOM_BASE[23], 3);
    // The two code examples of 3.1.8.1.4.1: index 0 is 6 bits, index 131 is 10 bits (0x02a7).
    assert_eq!((LEC_CODES[0], LEC_LENGTHS[0]), (0x0004, 6));
    assert_eq!((LEC_CODES[131], LEC_LENGTHS[131]), (0x02a7, 10));
}

#[test]
fn ncrush_decodes_the_decoding_examples_of_the_specification() {
    // 3.1.8.1.4.4.1.1: code 263 then 2 extra bits of value 0 / 3 gives CopyOffset 8 / 11, then the
    // length codes of 3.1.8.1.4.4.2.1: length 2, and length 117.
    for (extra, distance) in [(0u32, 8usize), (3, 11)] {
        for (order, lsb) in ORDERS {
            let mut e = Enc::default();
            e.lits(&text(distance));
            e.huff(LEC_CODES[263], LEC_LENGTHS[263]);
            e.extra(extra, 2, lsb);
            e.huff(L_CODES[0], L_LENGTHS[0]);
            e.eos();
            let mut d = Rdp6Decompressor::new(order);
            let mut out = Vec::new();
            d.decompress(RDP6_FLAGS, &e.pack(order), &mut out).unwrap();
            assert_eq!(out.len(), distance + 2);
            assert_eq!(&out[distance..], &out[..2]);
            assert_eq!(d.offset_cache()[0], distance);
        }
    }
    ncrush_round_trip(|e, lsb| {
        e.lits(b"ab");
        e.copy(2, 117, lsb);
        e.eos();
    });
}

#[test]
fn ncrush_every_huffman_symbol_decodes_to_itself() {
    // All 256 literals, then EOS: the decoder's tables equal the specification's in every entry.
    let all: Vec<u8> = (0..=255).collect();
    ncrush_round_trip(|e, _| {
        e.lits(&all);
        e.eos();
    });
    // Every copy-offset code 257 to 288 at the first and last distance it names, and every
    // length-of-match code 0 to 27 at the first and last length it names.
    ncrush_round_trip(|e, lsb| {
        e.lits(&text(50_000));
        for i in 0..32 {
            let lo = COPY_OFFSET_BASE[i] as usize - 1;
            let hi = lo + (1usize << COPY_OFFSET_BITS[i]) - 1;
            for d in [lo, hi] {
                if (1..=50_000).contains(&d) {
                    e.copy(d, 2, lsb);
                }
            }
        }
        for l in 0..28 {
            let lo = LOM_BASE[l] as usize;
            let hi = lo + (1usize << LOM_BITS[l]) - 1;
            e.copy(1, lo, lsb);
            e.copy(2, hi, lsb);
        }
        e.eos();
    });
}

#[test]
fn ncrush_offset_cache_insert_and_swap() {
    let mut e = Enc::default();
    e.lits(&text(40));
    for d in [5, 6, 7, 8] {
        e.copy(d, 3, true);
    }
    assert_eq!(e.cache, [8, 7, 6, 5]);
    // A fifth distance pushes the oldest out; a hit on index 2 swaps with the head.
    e.copy(9, 3, true);
    assert_eq!(e.cache, [9, 8, 7, 6]);
    e.copy(7, 4, true);
    assert_eq!(e.cache, [7, 8, 9, 6]);
    e.copy(6, 2, true);
    assert_eq!(e.cache, [6, 8, 9, 7]);
    e.eos();
    let expect = e.cache;
    let model = e.model.clone();
    for (order, lsb) in ORDERS {
        let mut f = Enc::default();
        f.lits(&text(40));
        for (d, l) in [(5, 3), (6, 3), (7, 3), (8, 3), (9, 3), (7, 4), (6, 2)] {
            f.copy(d, l, lsb);
        }
        f.eos();
        let mut d = Rdp6Decompressor::new(order);
        let mut out = Vec::new();
        d.decompress(RDP6_FLAGS, &f.pack(order), &mut out).unwrap();
        assert_eq!(out, model);
        assert_eq!(d.offset_cache(), expect);
    }
}

#[test]
fn ncrush_flags_flush_slide_back_and_uncompressed() {
    let data = text(RDP6_HISTORY_SIZE);
    let mut e = Enc::default();
    e.lits(&data);
    e.eos();
    let mut d = Rdp6Decompressor::new(Rdp6BitOrder::LsbFirst);
    let mut out = Vec::new();
    d.decompress(RDP6_FLAGS, &e.pack(Rdp6BitOrder::LsbFirst), &mut out)
        .unwrap();
    assert_eq!(out, data);
    assert_eq!(d.history_offset(), RDP6_HISTORY_SIZE);
    // Slide back: the upper half becomes the lower half and the offset is 32768, so distance 32768
    // reads the first octets of the old upper half.
    let mut f = Enc::default();
    f.copy(32768, 4, true);
    f.eos();
    let mut out2 = Vec::new();
    d.decompress(
        RDP6_FLAGS | PACKET_AT_FRONT,
        &f.pack(Rdp6BitOrder::LsbFirst),
        &mut out2,
    )
    .unwrap();
    assert_eq!(out2, &data[32768..32772]);
    assert_eq!(d.history_offset(), 32772);
    assert_eq!(d.offset_cache()[0], 32768);
    // An uncompressed packet is copied and does not enter the history.
    let mut raw = Vec::new();
    d.decompress(PACKET_COMPR_TYPE_RDP6, b"abc", &mut raw)
        .unwrap();
    assert_eq!(raw, b"abc");
    assert_eq!(d.history_offset(), 32772);
    // A flush zeroes the history and empties the cache.
    let mut g = Enc::default();
    g.lits(b"x");
    g.copy(1, 2, true);
    g.eos();
    let mut out3 = Vec::new();
    d.decompress(
        RDP6_FLAGS | PACKET_FLUSHED,
        &g.pack(Rdp6BitOrder::LsbFirst),
        &mut out3,
    )
    .unwrap();
    assert_eq!(out3, b"xxx");
    assert_eq!(d.history_offset(), 3);
    assert_eq!(d.offset_cache(), [1, 0, 0, 0]);
}

/// The slide-back keeps the 32,768 octets that END AT THE WRITE OFFSET, not the upper half of the buffer.
/// The two differ whenever the history is not full to its end, which is the normal case: a Windows Server 2025
/// sent `PACKET_AT_FRONT` at offset 62,259 (captured 2026-12-05, `tests/live_pixels.rs`), and only this reading
/// decodes its packets. Here 62,000 octets are written, then a packet reaches back 100 and 32,768 octets from
/// the new offset 32,768: under the upper-half reading the first lands in the zero gap and the second on
/// octets 3,536 further on than the sender meant.
#[test]
fn ncrush_slide_back_keeps_the_octets_that_end_at_the_write_offset() {
    let data = text(62_000);
    let mut first = Enc::default();
    first.lits(&data);
    first.eos();
    let mut dec = Rdp6Decompressor::new(Rdp6BitOrder::LsbFirst);
    let mut out = Vec::new();
    dec.decompress(RDP6_FLAGS, &first.pack(Rdp6BitOrder::LsbFirst), &mut out)
        .unwrap();
    assert_eq!(dec.history_offset(), 62_000);
    let mut jump = Enc::default();
    jump.copy(100, 50, true);
    jump.copy(32_768, 30, true);
    jump.eos();
    let mut out2 = Vec::new();
    dec.decompress(
        RDP6_FLAGS | PACKET_AT_FRONT,
        &jump.pack(Rdp6BitOrder::LsbFirst),
        &mut out2,
    )
    .unwrap();
    assert_eq!(out2.len(), 80);
    assert_eq!(out2[..50], data[61_900..61_950]);
    // The second match starts at the new position 50 and reads 32,768 back: logical index 62,000 - 32,768 + 50.
    assert_eq!(out2[50..], data[29_282..29_312]);
    assert_eq!(dec.history_offset(), 32_848);
    // A second slide, at write offset 52,848, keeps the 32,768 octets that end there.
    let more = text(20_000);
    let mut more_enc = Enc::default();
    more_enc.lits(&more);
    more_enc.eos();
    let mut out3 = Vec::new();
    dec.decompress(
        RDP6_FLAGS,
        &more_enc.pack(Rdp6BitOrder::LsbFirst),
        &mut out3,
    )
    .unwrap();
    assert_eq!(dec.history_offset(), 52_848);
    let mut again = Enc::default();
    again.copy(32_000, 10, true);
    again.eos();
    let mut out4 = Vec::new();
    dec.decompress(
        RDP6_FLAGS | PACKET_AT_FRONT,
        &again.pack(Rdp6BitOrder::LsbFirst),
        &mut out4,
    )
    .unwrap();
    // The octets in order of writing: the first packet, then what the slides left appended.
    let mut stream = data.clone();
    stream.extend_from_slice(&out2);
    stream.extend_from_slice(&out3);
    // New position 32,768 - 32,000 = 768 is the logical index len - 32,768 + 768.
    let at = stream.len() - 32_768 + 768;
    assert_eq!(out4, stream[at..at + 10]);
    assert_eq!(dec.history_offset(), 32_778);
}

#[test]
fn ncrush_rejects_invalid_streams() {
    let run = |f: &dyn Fn(&mut Enc), flags: u8| {
        let mut e = Enc::default();
        f(&mut e);
        Rdp6Decompressor::new(Rdp6BitOrder::LsbFirst).decompress(
            flags,
            &e.pack(Rdp6BitOrder::LsbFirst),
            &mut Vec::new(),
        )
    };
    // No end-of-stream code before the bits end.
    assert_eq!(run(&|e| e.lits(b"abc"), RDP6_FLAGS), Err(Error::Truncated));
    // A copy-offset of 0 (code 257 with base 1), and a reference to an empty cache slot.
    assert!(matches!(
        run(
            &|e| {
                e.lits(b"abc");
                e.huff(LEC_CODES[257], LEC_LENGTHS[257]);
                e.huff(L_CODES[0], L_LENGTHS[0]);
                e.eos();
            },
            RDP6_FLAGS
        ),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        run(
            &|e| {
                e.lits(b"abc");
                e.huff(LEC_CODES[289], LEC_LENGTHS[289]);
                e.huff(L_CODES[0], L_LENGTHS[0]);
                e.eos();
            },
            RDP6_FLAGS
        ),
        Err(Error::Invalid(_))
    ));
    // A distance before the start of the history.
    assert!(matches!(
        run(
            &|e| {
                e.lits(b"abc");
                e.copy(4, 2, true);
                e.eos();
            },
            RDP6_FLAGS
        ),
        Err(Error::Invalid(_))
    ));
    // Output past the end of the history.
    assert!(matches!(
        run(
            &|e| {
                e.lits(&text(RDP6_HISTORY_SIZE - 1));
                e.copy(1, 2, true);
                e.eos();
            },
            RDP6_FLAGS
        ),
        Err(Error::Invalid(_))
    ));
    // The wrong type, and the length codes 30 and 31 (28 and 29 are the 14 bit codes of Table 6).
    assert!(matches!(
        run(&|e| e.eos(), PACKET_COMPRESSED | 0x01),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        run(
            &|e| {
                e.lits(b"abc");
                e.huff(LEC_CODES[257 + 1], LEC_LENGTHS[257 + 1]);
                e.huff(L_CODES[30], L_LENGTHS[30]);
                e.eos();
            },
            RDP6_FLAGS
        ),
        Err(Error::Unsupported(_))
    ));
    // The stream packed the other way round is not the same stream.
    let mut e = Enc::default();
    e.lits(b"hello, world");
    e.eos();
    let mut out = Vec::new();
    let wrong = Rdp6Decompressor::new(Rdp6BitOrder::MsbFirst).decompress(
        RDP6_FLAGS,
        &e.pack(Rdp6BitOrder::LsbFirst),
        &mut out,
    );
    assert!(wrong.is_err() || out != b"hello, world");
}

/// H12. A forged 32-bit `MatchHistoryOffset` near the top of the range, with the largest length:
/// `hist + len` is checked, so the sum cannot wrap on a 32-bit target (on a 64-bit target it cannot
/// overflow anyway, and this pins the refusal either way).
#[test]
fn rdp61_match_history_offset_near_the_top_of_the_range_is_refused() {
    for (len, hist) in [
        (0xFFFFu16, u32::MAX),
        (1, u32::MAX),
        (0xFFFF, u32::MAX - 0xFFFE),
    ] {
        let mut data = vec![1, 0];
        data.extend_from_slice(&len.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&hist.to_le_bytes());
        let mut d = Rdp61Level1Decompressor::new();
        d.decompress(0x02, b"abc", &mut Vec::new()).unwrap();
        assert_eq!(
            d.decompress(0x01, &data, &mut Vec::new()),
            Err(Error::Invalid("MatchHistoryOffset")),
            "{len} {hist}"
        );
    }
}

// ---- the MPPC compressor ----

#[test]
fn mppc_compressor_reproduces_the_specification_tuple_stream() {
    // MS-RDPBCGR 3.1.8.2.3: for.whom.the.bell.tolls,<16,15>.<40,4><19,3>e! . The greedy matcher
    // finds exactly the specification's tuples, so the bits equal the tables' encoding of that stream.
    let text = b"for.whom.the.bell.tolls,.the.bell.tolls.for.thee!";
    let mut s = m_lits(b"for.whom.the.bell.tolls,");
    s += &m_copy(16, 15, false);
    s += &m_lit(b'.');
    s += &m_copy(40, 4, false);
    s += &m_copy(19, 3, false);
    s += &m_lits(b"e!");
    let mut c = MppcCompressor::new(MppcKind::Rdp4);
    let mut out = Vec::new();
    let flags = c.compress(text, &mut out).unwrap();
    assert_eq!(flags, PACKET_COMPRESSED);
    assert_eq!(out, pack_msb(&s));
    assert_eq!(c.history_offset(), 49);
}

#[test]
fn mppc_compressor_replicating_copy_and_literal_classes() {
    // 3.1.8.2: Xcd<2,4>YZ is XcdcdcdYZ; the compressor must use the overlapping source.
    let mut c = MppcCompressor::new(MppcKind::Rdp4);
    let mut out = Vec::new();
    c.compress(b"XcdcdcdYZ", &mut out).unwrap();
    let want = m_lits(b"Xcd") + &m_copy(2, 4, false) + &m_lits(b"YZ");
    assert_eq!(out, pack_msb(&want));
    // 3.1.8.4.1.1: 0x56 is 01010110, 0xE7 is 101100111. The run after them keeps the output
    // shorter than the input, which 3.1.8.2.1 requires of compressed data.
    let mut c = MppcCompressor::new(MppcKind::Rdp5);
    let mut out = Vec::new();
    c.compress(b"\x56\xE7zzzzzz", &mut out).unwrap();
    let want = String::from("01010110101100111") + &m_lit(b'z') + &m_copy(1, 5, true);
    assert_eq!(out, pack_msb(&want));
}

#[test]
fn mppc_compressor_round_trips_over_many_packets_and_wraps() {
    for kind in [MppcKind::Rdp4, MppcKind::Rdp5] {
        let mut c = MppcCompressor::new(kind);
        let mut d = MppcDecompressor::new(kind);
        let base = text(3000);
        let mut fronts = 0;
        for i in 0..60usize {
            // Repetitive data with a changing slice, so matches reach into earlier packets.
            let from = (i * 37) % 500;
            let mut data = base[from..from + 1000 + i * 13].to_vec();
            data.extend(std::iter::repeat_n(u8::try_from(i).unwrap(), i % 7 * 50));
            if i == 30 {
                c.flush();
            }
            let mut out = Vec::new();
            let flags = c.compress(&data, &mut out).unwrap();
            fronts += usize::from(flags & PACKET_AT_FRONT != 0);
            let mut back = Vec::new();
            d.decompress(flags, &out, &mut back).unwrap();
            assert_eq!(back, data, "{kind:?} packet {i}");
            assert_eq!(d.history_offset(), c.history_offset());
        }
        assert!(fronts >= 1, "{kind:?}: the history must wrap at least once");
    }
}

#[test]
fn mppc_compressor_uses_far_offset_classes_and_long_lengths() {
    for (kind, size) in [(MppcKind::Rdp4, 8192usize), (MppcKind::Rdp5, 65536usize)] {
        let mut c = MppcCompressor::new(kind);
        let mut d = MppcDecompressor::new(kind);
        // A block, noise to push distances into the far classes, then the block again and a long run.
        let block = text(40);
        let noise = text(if size == 8192 { 2500 } else { 20_000 });
        let mut data = block.clone();
        data.extend_from_slice(&noise);
        data.extend_from_slice(&block);
        data.extend(std::iter::repeat_n(7u8, 5000));
        let mut out = Vec::new();
        let flags = c.compress(&data, &mut out).unwrap();
        let mut back = Vec::new();
        d.decompress(flags, &out, &mut back).unwrap();
        assert_eq!(back, data, "{kind:?}");
        assert!(out.len() < data.len(), "{kind:?}: the runs must compress");
    }
}

#[test]
fn mppc_compressor_emits_the_table_code_of_each_offset_class() {
    // A ten-octet block P, a run of one other octet A, P again. The compressor writes P as literals,
    // one literal A, a copy at distance 1 over the rest of the run, then P as one copy at the distance
    // d between the two blocks. The expected bits come from the tables of 3.1.8.4.1.2.1 and
    // 3.1.8.4.2.2.1 (the helpers above), so every class and its base are pinned by the first copy.
    for (kind, wide, dists) in [
        (MppcKind::Rdp4, false, vec![63usize, 64, 319, 320, 5000]),
        (
            MppcKind::Rdp5,
            true,
            vec![63, 64, 319, 320, 2367, 2368, 30_000],
        ),
    ] {
        for d in dists {
            let block = text(10);
            let a = block[0] ^ 0x55;
            let mut data = block.clone();
            data.extend(std::iter::repeat_n(a, d - 10));
            data.extend_from_slice(&block);
            let mut want = m_lits(&block) + &m_lit(a);
            want += &m_copy(1, d - 11, wide);
            want += &m_copy(d, 10, wide);
            let mut c = MppcCompressor::new(kind);
            let mut out = Vec::new();
            c.compress(&data, &mut out).unwrap();
            assert_eq!(out, pack_msb(&want), "{kind:?} distance {d}");
        }
    }
}

#[test]
fn mppc_compressor_refuses_a_packet_longer_than_the_history() {
    let mut c = MppcCompressor::new(MppcKind::Rdp4);
    let mut out = Vec::new();
    // 3.1.8.1: the data "MUST be smaller in size than the history buffer".
    assert!(c.compress(&vec![0u8; 8193], &mut out).is_err());
    assert!(c.compress(&vec![0u8; 8192], &mut out).is_err());
    assert_eq!(out, [] as [u8; 0]);
    assert!(c.compress(&vec![0u8; 8191], &mut out).is_ok());
    let mut c = MppcCompressor::new(MppcKind::Rdp5);
    assert!(c.compress(&vec![0u8; 65_536], &mut out).is_err());
    assert!(c.compress(&vec![0u8; 65_535], &mut out).is_ok());
}

#[test]
fn mppc_compressor_sends_expanding_data_flushed_and_uncompressed() {
    // 3.1.8.2.1: data tagged as compressed "MUST NOT be larger in size than the original data";
    // Figure 6: when the output grows past the input, PACKET_FLUSHED is added and the source
    // bytes are sent. Distinct octets of 0x80 and above have no match and take nine bits each.
    for (kind, type_code) in [(MppcKind::Rdp4, 0u8), (MppcKind::Rdp5, 1u8)] {
        let mut c = MppcCompressor::new(kind);
        let mut d = MppcDecompressor::new(kind);
        let earlier = b"abcabcabcabcabcabc".to_vec();
        let high: Vec<u8> = (0x80..=0xFF).collect();
        for (i, (data, want)) in [
            (&earlier, type_code | PACKET_COMPRESSED),
            (&high, type_code | PACKET_FLUSHED),
            (&earlier, type_code | PACKET_COMPRESSED),
        ]
        .into_iter()
        .enumerate()
        {
            let mut out = Vec::new();
            let flags = c.compress(data, &mut out).unwrap();
            assert_eq!(flags, want, "{kind:?} packet {i}");
            if flags & PACKET_COMPRESSED == 0 {
                assert_eq!(&out, data);
                assert_eq!(c.history_offset(), 0);
            }
            assert!(out.len() <= data.len());
            let mut back = Vec::new();
            d.decompress(flags, &out, &mut back).unwrap();
            assert_eq!(&back, data, "{kind:?} packet {i}");
            assert_eq!(d.history_offset(), c.history_offset());
        }
    }
}

#[test]
fn mppc_compressor_keeps_output_of_equal_size_compressed() {
    // 3.1.8.2.1: compressed data may be "the same size as the original data". Literals below
    // 0x80 take eight bits, so data without a match comes out at its own length.
    let data: Vec<u8> = (0..0x80).collect();
    let mut c = MppcCompressor::new(MppcKind::Rdp5);
    let mut out = Vec::new();
    let flags = c.compress(&data, &mut out).unwrap();
    assert_eq!(flags, 0x01 | PACKET_COMPRESSED);
    assert_eq!(out, data);
    assert_eq!(c.history_offset(), 128);
}

// ---- RDP 6.0 compressor (Rdp6Compressor) ----
//
// The expected bit strings come from the test-local `Enc`, which is built from the specification's
// printed tables 1 to 6 and not from the canonical-code derivation the compressor uses, so a match
// is an independent check of that derivation. Both packings are exercised from one logical sequence.

use rdpkit::bulk::Rdp6Compressor;

#[test]
fn ncrush_compressor_emits_the_table_codes_and_the_offset_cache() {
    // "abc1234567abcX23Y": a copy at distance 10 (length 3), then a two-octet copy at the cached
    // distance 10, which is a hit on slot 0 (code 289) and not a new copy-offset.
    // The run of zeros in front keeps the packet smaller than its source (3.1.8.2.1).
    let mut data = vec![0u8; 64];
    data.extend_from_slice(b"abc1234567abcX23Y");
    for (order, lsb) in ORDERS {
        let mut e = Enc::default();
        e.lit(0);
        e.copy(1, 63, lsb);
        e.lits(b"abc1234567");
        e.copy(10, 3, lsb);
        e.lit(b'X');
        e.copy(10, 2, lsb);
        e.lit(b'Y');
        e.eos();
        assert_eq!(e.model, data);
        let mut c = Rdp6Compressor::new(order);
        let mut out = Vec::new();
        let flags = c.compress(&data, &mut out).unwrap();
        assert_eq!(flags, RDP6_FLAGS);
        assert_eq!(out, e.pack(order), "{order:?}");
        assert_eq!(c.offset_cache(), [10, 1, 0, 0]);
        assert_eq!(c.history_offset(), data.len());
    }
}

#[test]
fn ncrush_compressor_sends_expanding_data_flushed_and_uncompressed() {
    // MS-RDPEGDI 3.1.8.1.2 takes the principles of MS-RDPBCGR 3.1.8.2 (expansion results in a
    // flush and the data goes uncompressed); 3.1.8.2.1: compressed data MUST NOT be larger than
    // the original. Distinct octets of 0x80 and above have no match and codes of 8 to 13 bits.
    for (order, _) in ORDERS {
        let mut c = Rdp6Compressor::new(order);
        let mut d = Rdp6Decompressor::new(order);
        let earlier = b"abcabcabcabcabcabcabcabcabcabcabcabc".to_vec();
        let high: Vec<u8> = (0x80..=0xFF).collect();
        for (i, (data, want)) in [
            (&earlier, RDP6_FLAGS),
            (&high, PACKET_COMPR_TYPE_RDP6 | PACKET_FLUSHED),
            (&earlier, RDP6_FLAGS),
        ]
        .into_iter()
        .enumerate()
        {
            let mut out = Vec::new();
            let flags = c.compress(data, &mut out).unwrap();
            assert_eq!(flags, want, "{order:?} packet {i}");
            if flags & PACKET_COMPRESSED == 0 {
                assert_eq!(&out, data);
                assert_eq!(c.history_offset(), 0);
                assert_eq!(c.offset_cache(), [0; 4]);
            }
            assert!(out.len() <= data.len());
            let mut back = Vec::new();
            d.decompress(flags, &out, &mut back).unwrap();
            assert_eq!(&back, data, "{order:?} packet {i}");
            assert_eq!(d.history_offset(), c.history_offset());
            assert_eq!(d.offset_cache(), c.offset_cache());
        }
    }
}

#[test]
fn ncrush_compressor_keeps_output_of_equal_size_compressed() {
    // 3.1.8.2.1: compressed data may be "the same size as the original data". Table 1: octets 0 to
    // 2 take 6 bits, 3 to 10 take 7, 11 to 17 take 8 and the end code 13, so these eighteen
    // distinct octets are 143 bits, which is eighteen octets. Without the first eleven the rest
    // is 69 bits, nine octets for seven, and goes out as it is.
    let same: Vec<u8> = (0..18).collect();
    let mut c = Rdp6Compressor::new(Rdp6BitOrder::LsbFirst);
    let mut out = Vec::new();
    assert_eq!(c.compress(&same, &mut out).unwrap(), RDP6_FLAGS);
    assert_eq!(out.len(), same.len());
    let larger: Vec<u8> = (11..18).collect();
    let mut c = Rdp6Compressor::new(Rdp6BitOrder::LsbFirst);
    let mut out = Vec::new();
    assert_eq!(
        c.compress(&larger, &mut out).unwrap(),
        PACKET_COMPR_TYPE_RDP6 | PACKET_FLUSHED
    );
    assert_eq!(out, larger);
}

#[test]
fn ncrush_compressor_round_trips_far_distances_and_long_runs() {
    // Blocks repeated across gaps of 1 to 9000 octets, and runs of 3 to 770 octets (the longest
    // match is 769, so the longest run is split), decoded back and compared with the input.
    for (order, _) in ORDERS {
        let mut c = Rdp6Compressor::new(order);
        let mut d = Rdp6Decompressor::new(order);
        let noise = text(60_000);
        for (n, size) in [(0usize, 40_000usize), (1, 3_000)] {
            let mut data = noise[n * 7..n * 7 + size].to_vec();
            // A block, a gap of `g` distinct octets, the block again.
            for g in [1usize, 4, 40, 300, 2000, 9000] {
                let block: Vec<u8> = text(12)
                    .iter()
                    .map(|b| b ^ u8::try_from(g % 251).unwrap())
                    .collect();
                let start = data.len();
                data.extend_from_slice(&block);
                data.extend(noise[500 * (g % 7)..500 * (g % 7) + g].iter().map(|b| !b));
                data.extend_from_slice(&block);
                assert!(data.len() > start);
            }
            for len in [2usize, 3, 9, 10, 17, 18, 129, 130, 257, 513, 769] {
                data.extend(std::iter::repeat_n(0x41u8, len + 1));
                data.push(0x42);
            }
            let mut out = Vec::new();
            let flags = c.compress(&data, &mut out).unwrap();
            let mut back = Vec::new();
            d.decompress(flags, &out, &mut back).unwrap();
            assert_eq!(back, data, "{order:?} packet {n}");
            assert_eq!(d.offset_cache(), c.offset_cache());
            assert!(out.len() < data.len() + data.len() / 8, "no runaway size");
        }
    }
}

/// Octets below sixteen: their codes are shorter than eight bits, so a packet of them compresses
/// whether or not the history holds a match.
fn nibbles(n: usize) -> Vec<u8> {
    text(n).iter().map(|b| b & 0x0F).collect()
}

#[test]
fn ncrush_compressor_round_trips_over_many_packets_slides_and_flushes() {
    for (order, _) in ORDERS {
        let mut c = Rdp6Compressor::new(order);
        let mut d = Rdp6Decompressor::new(order);
        let base = nibbles(6000);
        let (mut fronts, mut flushes) = (0, 0);
        for i in 0..80usize {
            let from = (i * 37) % 900;
            let mut data = base[from..from + 1500 + i * 29].to_vec();
            data.extend(std::iter::repeat_n(u8::try_from(i).unwrap(), i % 7 * 60));
            if i == 50 {
                c.flush();
            }
            let mut out = Vec::new();
            let flags = c.compress(&data, &mut out).unwrap();
            fronts += usize::from(flags & PACKET_AT_FRONT != 0);
            flushes += usize::from(flags & PACKET_FLUSHED != 0);
            let mut back = Vec::new();
            d.decompress(flags, &out, &mut back).unwrap();
            assert_eq!(back, data, "{order:?} packet {i}");
            assert_eq!(d.history_offset(), c.history_offset());
            assert_eq!(d.offset_cache(), c.offset_cache());
        }
        assert!(
            fronts >= 2,
            "{order:?}: the history must slide more than once"
        );
        assert_eq!(flushes, 1);
    }
}

#[test]
fn ncrush_compressor_flushes_for_a_packet_no_slide_can_hold_and_refuses_longer() {
    for (order, _) in ORDERS {
        let mut c = Rdp6Compressor::new(order);
        let mut d = Rdp6Decompressor::new(order);
        // Fill most of the history, then send a packet above half of it: no slide leaves room.
        for data in [
            nibbles(50_000),
            nibbles(40_000),
            nibbles(RDP6_HISTORY_SIZE - 1),
        ] {
            let mut out = Vec::new();
            let flags = c.compress(&data, &mut out).unwrap();
            assert_ne!(flags & PACKET_COMPRESSED, 0, "{} octets", data.len());
            let mut back = Vec::new();
            d.decompress(flags, &out, &mut back).unwrap();
            assert_eq!(back, data);
            if data.len() >= 40_000 && data.len() != 50_000 {
                assert_ne!(flags & PACKET_FLUSHED, 0, "{} octets", data.len());
            }
        }
        let mut out = Vec::new();
        assert!(c.compress(&vec![0u8; RDP6_HISTORY_SIZE], &mut out).is_err());
        // An empty packet decodes to nothing; the end code alone would be larger than it.
        let mut out = Vec::new();
        let flags = c.compress(&[], &mut out).unwrap();
        let mut back = Vec::new();
        d.decompress(flags, &out, &mut back).unwrap();
        assert_eq!(back.len(), 0);
    }
}

#[test]
fn ncrush_decoder_never_panics_on_corrupted_streams() {
    // Truncations, single-bit flips and noise through both packings: every outcome is a value, and
    // after an error the decoder still works on a flushed packet.
    let data: Vec<u8> = text(300)
        .into_iter()
        .chain(text(300))
        .chain(std::iter::repeat_n(7, 900))
        .collect();
    for (order, _) in ORDERS {
        let mut c = Rdp6Compressor::new(order);
        let mut good = Vec::new();
        c.compress(&data, &mut good).unwrap();
        let mut d = Rdp6Decompressor::new(order);
        let mut cases: Vec<Vec<u8>> = Vec::new();
        for cut in 0..good.len() {
            cases.push(good[..cut].to_vec());
        }
        for i in 0..good.len() * 8 {
            let mut m = good.clone();
            m[i / 8] ^= 1 << (i % 8);
            cases.push(m);
        }
        for s in 0..200u32 {
            cases.push(
                text(1 + (s as usize) % 90)
                    .iter()
                    .map(|b| b ^ u8::try_from(s).unwrap())
                    .collect(),
            );
        }
        for m in cases {
            let mut out = Vec::new();
            let _ = d.decompress(RDP6_FLAGS | PACKET_FLUSHED, &m, &mut out);
            assert!(out.len() <= RDP6_HISTORY_SIZE);
        }
        let mut out = Vec::new();
        d.decompress(RDP6_FLAGS | PACKET_FLUSHED, &good, &mut out)
            .unwrap();
        assert_eq!(out, data);
    }
}

#[test]
fn ncrush_the_two_packings_are_not_interchangeable() {
    // The packing is a caller choice because the text does not settle it; the choice must matter,
    // or naming it would be theatre.
    let data = nibbles(200);
    let mut c = Rdp6Compressor::new(Rdp6BitOrder::LsbFirst);
    let mut lsb = Vec::new();
    c.compress(&data, &mut lsb).unwrap();
    let mut c = Rdp6Compressor::new(Rdp6BitOrder::MsbFirst);
    let mut msb = Vec::new();
    c.compress(&data, &mut msb).unwrap();
    assert_ne!(lsb, msb);
    let mut out = Vec::new();
    let r = Rdp6Decompressor::new(Rdp6BitOrder::MsbFirst).decompress(RDP6_FLAGS, &lsb, &mut out);
    assert!(r.is_err() || out != data);
}

// ---- RDP 8.0 Lite (MS-RDPEDYC 2.2.3.3, 2.2.3.4) -------------------------------------------------

/// The `Data` octets of MS-RDPEDYC 4.3.3 (a literal "q" and a match of distance 1, length 1594) and
/// of 4.3.4 (a match of distance 1, length 1597 into the history the first one left).
const LITE_FIRST: [u8; 8] = [0xe0, 0x26, 0x38, 0xc4, 0x3f, 0xf4, 0x74, 0x01];
const LITE_NEXT: [u8; 7] = [0xe0, 0x26, 0x88, 0x7f, 0xe8, 0xf4, 0x02];

/// A DERIVED Lite segment: `W`'s finish with the type octet changed to 6 (0x26).
fn lite_segment(w: &W) -> Vec<u8> {
    let mut seg = w.finish();
    seg[0] = 0x26;
    single(&seg)
}

#[test]
fn lite_decodes_the_two_dvc_dumps_with_one_history() {
    let mut d = Rdp8Decompressor::new_lite();
    let first = d.decompress(&LITE_FIRST, 8192).unwrap();
    assert_eq!(first, vec![b'q'; 1595]);
    // The second block refers to the "q" the first one left in the history.
    let next = d.decompress(&LITE_NEXT, 8192).unwrap();
    assert_eq!(next, vec![b'q'; 1597]);
    // A fresh history has no "q" to refer to.
    assert!(matches!(
        Rdp8Decompressor::new_lite().decompress(&LITE_NEXT, 8192),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn the_two_variants_refuse_each_others_type_code() {
    assert!(matches!(
        Rdp8Decompressor::new().decompress(&LITE_FIRST, BIG),
        Err(Error::Unsupported(_))
    ));
    let mut as_rdp8 = LITE_FIRST;
    as_rdp8[1] = 0x24;
    assert!(matches!(
        Rdp8Decompressor::new_lite().decompress(&as_rdp8, 8192),
        Err(Error::Unsupported(_))
    ));
}

/// A literal 0x71 and a match of distance 1 and length `len` (DERIVED, 3.1.9.1.2.4: the length prefix
/// is a 1, then `k` ones and a zero, then `k + 2` bits holding `len - (4 << k)`).
fn q_run(len: u32) -> W {
    let mut w = W::default();
    w.bits(0b0_0111_0001, 9);
    w.bits(0b10001_00001, 10);
    let k = (len / 4).ilog2().min(13);
    w.bits(1, 1);
    for _ in 0..k {
        w.bits(1, 1);
    }
    w.bits(0, 1);
    w.bits(len - (4 << k), k + 2);
    w
}

#[test]
fn lite_bounds_a_segment_at_8192() {
    // 1 + 8191 = 8192 octets is the most; one more is refused, although RDP 8.0 allows it.
    assert_eq!(
        Rdp8Decompressor::new_lite()
            .decompress(&lite_segment(&q_run(8191)), BIG)
            .unwrap()
            .len(),
        8192
    );
    assert!(matches!(
        Rdp8Decompressor::new_lite().decompress(&lite_segment(&q_run(8192)), BIG),
        Err(Error::Invalid("segment output over 8192"))
    ));
    let mut seg = q_run(8192).finish();
    seg[0] = 0x24;
    assert_eq!(
        Rdp8Decompressor::new()
            .decompress(&single(&seg), BIG)
            .unwrap()
            .len(),
        8193
    );
    // An unflagged Lite segment over the bound is refused too.
    let mut big = vec![0xE0, 0x06];
    big.extend(vec![0u8; 8193]);
    assert!(matches!(
        Rdp8Decompressor::new_lite().decompress(&big, BIG),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn lite_history_wraps_at_8192() {
    let mut d = Rdp8Decompressor::new_lite();
    // Two unflagged segments of 6000 octets: the history keeps the last 8192 of the 12000, which
    // are 2192 ones and 6000 twos.
    for fill in [1u8, 2] {
        let mut seg = vec![0xE0, 0x06];
        seg.extend(vec![fill; 6000]);
        d.decompress(&seg, 8192).unwrap();
    }
    assert_eq!(d.history_len(), 8192);
    // Distance 8192 (prefix 101100, 14 bits holding 8192 - 5792) reaches the oldest octet held, a
    // one; length 3 is the single bit 0.
    let mut w = W::default();
    w.bits(0b10_1100, 6);
    w.bits(2400, 14);
    w.bits(0, 1);
    assert_eq!(d.decompress(&lite_segment(&w), 8192).unwrap(), [1, 1, 1]);
    // Distance 8193 is past the history.
    let mut w = W::default();
    w.bits(0b10_1100, 6);
    w.bits(2401, 14);
    w.bits(0, 1);
    assert!(matches!(
        d.decompress(&lite_segment(&w), 8192),
        Err(Error::Invalid(_))
    ));
}

// ---- the RDP 8.0 Lite compressor (MS-RDPEDYC 3.1.5.1.3, 3.1.5.1.4) -------------------------------

/// A deterministic byte source (xorshift32).
struct Rng(u32);

impl Rng {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        self.0
    }

    fn byte(&mut self) -> u8 {
        u8::try_from((self.next() >> 8) & 0xFF).unwrap()
    }

    fn below(&mut self, n: usize) -> usize {
        self.next() as usize % n
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
}

/// Compress `block`, decode it with a Lite decoder in lockstep and check the bounds.
fn lite_step(c: &mut Rdp8LiteCompressor, d: &mut Rdp8Decompressor, block: &[u8]) -> Vec<u8> {
    let seg = c.compress(block).unwrap();
    assert!(
        seg.len() <= block.len() + 2,
        "never more than two octets over"
    );
    assert_eq!(seg[0], 0xE0);
    assert_eq!(d.decompress(&seg, 8192).unwrap(), block);
    seg
}

#[test]
fn lite_compressor_reproduces_the_two_dvc_dumps_byte_for_byte() {
    // MS-RDPEDYC 4.3.3: a literal "q" and a match of distance 1 and length 1594; 4.3.4: a match of
    // distance 1 and length 1597 into the history the first block left.
    let mut c = Rdp8LiteCompressor::new();
    assert_eq!(c.compress(&vec![b'q'; 1595]).unwrap(), LITE_FIRST);
    assert_eq!(c.history_len(), 1595);
    assert_eq!(c.compress(&vec![b'q'; 1597]).unwrap(), LITE_NEXT);
    // A fresh compressor has no history, so the second block is a literal and a match, not the dump.
    assert_ne!(
        Rdp8LiteCompressor::new()
            .compress(&vec![b'q'; 1597])
            .unwrap(),
        LITE_NEXT
    );
}

#[test]
fn lite_compressor_round_trips_a_long_redundant_stream_through_the_decoder() {
    let mut rng = Rng(0x1234_5678);
    let (mut c, mut d) = (Rdp8LiteCompressor::new(), Rdp8Decompressor::new_lite());
    let mut plain = 0usize;
    let mut sent = 0usize;
    let mut sent_all: Vec<u8> = Vec::new();
    for round in 0..400 {
        // Pieces: fresh bytes, a copy of recent output, a run, a text-like repeat.
        let mut block = Vec::new();
        let want = 1 + rng.below(1590);
        while block.len() < want {
            match rng.below(4) {
                0 => {
                    let n = 1 + rng.below(40);
                    block.extend(rng.bytes(n));
                }
                1 if sent_all.len() > 8 => {
                    let n = 3 + rng.below(200);
                    let window = sent_all.len().min(8000);
                    let from = sent_all.len() - window + rng.below(window - 4);
                    block.extend_from_slice(&sent_all[from..(from + n).min(sent_all.len())]);
                }
                2 => {
                    let n = 1 + rng.below(300);
                    block.extend(vec![rng.byte(); n]);
                }
                _ => block.extend_from_slice(b"the quick brown fox jumps over the lazy dog "),
            }
        }
        block.truncate(want);
        let seg = lite_step(&mut c, &mut d, &block);
        plain += block.len();
        sent += seg.len();
        sent_all.extend_from_slice(&block);
        assert!(c.history_len() <= 8192, "round {round}");
        assert_eq!(c.history_len(), d.history_len());
    }
    assert!(sent_all.len() > 8192, "the history wrapped");
    assert!(sent * 2 < plain, "{sent} octets for {plain}");
}

#[test]
fn lite_compressor_covers_every_distance_class_and_the_8192_bound() {
    // Block one is a marker and filler of `d` octets in all; block two repeats the marker and the
    // start of the filler, so a match reaches back exactly `d` octets. The classes of 3.1.9.1.2.4
    // begin at 1, 32, 160, 672, 1696 and 5792 and the history ends at 8192.
    let marker = [1u8, 2, 3];
    for d in [
        3usize, 4, 31, 32, 33, 159, 160, 161, 671, 672, 673, 1695, 1696, 1697, 5791, 5792, 5793,
        8191, 8192,
    ] {
        let mut first = marker.to_vec();
        first.resize(d, 0);
        let mut second = marker.to_vec();
        second.resize(63, 0);
        let (mut c, mut dec) = (Rdp8LiteCompressor::new(), Rdp8Decompressor::new_lite());
        lite_step(&mut c, &mut dec, &first);
        let seg = lite_step(&mut c, &mut dec, &second);
        // One match, however long the first block was.
        assert_eq!(seg[1], 0x26, "distance {d} is a match");
        assert!(seg.len() < 10, "distance {d}: {} octets", seg.len());
    }
    // 8193 reaches past the history: the compressor must not emit it (the decoder would refuse it).
    let mut first = marker.to_vec();
    first.resize(8193, 0);
    let mut second = marker.to_vec();
    second.resize(63, 0);
    let (mut c, mut dec) = (Rdp8LiteCompressor::new(), Rdp8Decompressor::new_lite());
    lite_step(&mut c, &mut dec, &first[..4000]);
    lite_step(&mut c, &mut dec, &first[4000..]);
    let seg = lite_step(&mut c, &mut dec, &second);
    assert!(seg.len() > 6, "the marker is literal: {seg:02x?}");
}

#[test]
fn lite_compressor_keeps_incompressible_blocks_and_edge_sizes_bounded() {
    let mut rng = Rng(7);
    let (mut c, mut d) = (Rdp8LiteCompressor::new(), Rdp8Decompressor::new_lite());
    // Random octets do not shrink: the block goes as it is, two octets longer.
    let random = rng.bytes(1590);
    let seg = lite_step(&mut c, &mut d, &random);
    assert_eq!((seg.len(), seg[1]), (1592, 0x06));
    // The block still entered the history: a repeat of it refers back to it.
    let again = lite_step(&mut c, &mut d, &random[..100]);
    assert_eq!(again[1], 0x26);
    assert!(again.len() < 20);
    // Edge sizes: 1, 2, 3 octets, every octet value, and the largest block of one octet value.
    let every: Vec<u8> = (0..=255).collect();
    for block in [&[0u8][..], &[0xFF, 0xFF][..], &[7, 7, 7][..], &every[..]] {
        lite_step(&mut c, &mut d, block);
    }
    let seg = lite_step(&mut c, &mut d, &vec![0u8; 8192]);
    assert_eq!(seg[1], 0x26);
    let seg = lite_step(&mut c, &mut d, &vec![0xAAu8; 8192]);
    assert_eq!(seg[1], 0x26);
    // A reset forgets the history; the peer must too.
    c.reset();
    d.reset();
    assert_eq!(c.history_len(), 0);
    lite_step(&mut c, &mut d, &vec![0x55u8; 5000]);
}

#[test]
fn lite_compressor_refuses_empty_and_oversize_blocks_and_stays_usable() {
    let mut c = Rdp8LiteCompressor::default();
    assert!(matches!(c.compress(&[]), Err(Error::Invalid(_))));
    assert!(matches!(
        c.compress(&vec![1u8; 8193]),
        Err(Error::Invalid(_))
    ));
    assert_eq!(c.history_len(), 0);
    let mut d = Rdp8Decompressor::new_lite();
    lite_step(&mut c, &mut d, b"abcabcabcabc");
}
