//! Tests added by the mutation audit of the codec modules (`docs/notes/audit-codecs.md`).
//!
//! Every test here was written for one surviving mutant of the audit: a one-token change to `src/` that
//! the existing tests of the module (and of every other test target that touches it) did not notice. Each
//! one was shown to fail on its mutant and pass on the real source; the note lists mutant and test.
//!
//! Where a test pins output bytes of a compressor or a transform for which the specification gives no
//! vector (the choice of orders and matches is the crate's, `docs/notes/display.md`, `docs/notes/bulk.md`),
//! it says so: the digest is a regression pin of this crate's behaviour, taken together with a round trip
//! through the independent decoder, not a specification vector.

// Test vectors are short; the casts from small lengths cannot truncate.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::cast_lossless,
    clippy::unreadable_literal,
    clippy::many_single_char_names,
    clippy::similar_names
)]

use rdpkit::Error;

/// FNV-1a over octets, the digest of the regression pins.
fn fnv(state: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *state ^= u64::from(b);
        *state = state.wrapping_mul(0x0100_0000_01b3);
    }
}

const FNV_START: u64 = 0xcbf2_9ce4_8422_2325;

/// A reproducible pseudo-random text.
fn text(n: usize) -> Vec<u8> {
    let mut x = 0x2545_F491u32;
    (0..n)
        .map(|_| {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            u8::try_from(x >> 24).unwrap()
        })
        .collect()
}

#[path = "audit_codecs/corpus.rs"]
mod corpus;
use corpus::Lcg;

// ---------------------------------------------------------------------------------------------
// nscodec

mod nsc {
    use super::Error;
    use rdpkit::nscodec::{
        EncodeParams, HEADER_LEN, Header, MAX_PIXELS, decode, decode_plane, encode,
    };

    const COUNT: Error = Error::Invalid("nscodec plane byte count");
    const DIMS: Error = Error::Invalid("nscodec dimensions");

    #[test]
    fn a_plane_of_four_octets_or_fewer_cannot_be_compressed() {
        // expected 4: the segments would cover zero octets, so anything short of the raw size is refused.
        assert_eq!(decode_plane(&[1, 2, 3], 4), Err(COUNT));
        // expected 5: one octet of body and four of EndData need five octets; four end the data early.
        assert_eq!(decode_plane(&[7, 1, 2, 3], 5), Err(Error::Truncated));
        // More than the plane holds is refused, exactly the plane is raw.
        assert_eq!(decode_plane(&[1, 2, 3, 4, 5, 6], 5), Err(COUNT));
        assert_eq!(decode_plane(&[1, 2, 3, 4, 5], 5), Ok(vec![1, 2, 3, 4, 5]));
    }

    #[test]
    fn a_header_of_exactly_twenty_octets_parses() {
        let mut h = vec![0u8; HEADER_LEN];
        h[0] = 1;
        h[4] = 1;
        h[8] = 1;
        h[16] = 3;
        let parsed = Header::parse(&h).unwrap();
        assert_eq!((parsed.luma_len, parsed.color_loss_level), (1, 3));
        assert_eq!(Header::parse(&h[..HEADER_LEN - 1]), Err(Error::Truncated));
    }

    #[test]
    fn dimension_limits_are_exact_for_the_decoder() {
        assert_eq!(MAX_PIXELS, 4096 * 4096);
        // Exactly MAX_PIXELS is allowed (the empty stream then fails on the header); one more row is not.
        assert_eq!(decode(&[], 4096, 4096), Err(Error::Truncated));
        assert_eq!(decode(&[], 4097, 4096), Err(DIMS));
        // A zero in either dimension alone is refused, whatever the other is.
        assert_eq!(decode(&[], 0, 5), Err(DIMS));
        assert_eq!(decode(&[], 5, 0), Err(DIMS));
    }

    #[test]
    fn dimension_limits_are_exact_for_the_encoder() {
        let p = EncodeParams {
            color_loss_level: 1,
            chroma_subsampling: false,
            alpha: false,
        };
        let len = Error::Invalid("nscodec pixel buffer length");
        assert_eq!(encode(&[], 4096, 4096, &p), Err(len));
        assert_eq!(encode(&[], 4097, 4096, &p), Err(DIMS));
        assert_eq!(encode(&[], 0, 5, &p), Err(DIMS));
        assert_eq!(encode(&[], 5, 0, &p), Err(DIMS));
        // The product, not the sum, is limited: a tall thin bitmap of a few pixels is fine.
        assert_eq!(encode(&[], 60000, 2, &p), Err(len));
    }

    #[test]
    fn chroma_averaging_rounds_half_up() {
        // MS-RDPNSC 3.1.8.1.3 / Figure 4 average 2 by 2 blocks; the rounding is this crate's choice
        // (sum + 2) >> 2. A 2 by 2 image with Co = R - B of 2, 1, 1, 1 sums to 5, which is 1 (1.25 rounded),
        // not 2 (the average with the rounding constant 3); colour loss 1 then shifts that 1 to 0.
        let px = [
            0u8, 0, 2, 0xFF, // R=2
            0, 0, 1, 0xFF, // R=1
            0, 0, 1, 0xFF, // R=1
            0, 0, 1, 0xFF, // R=1
        ];
        let p = EncodeParams {
            color_loss_level: 1,
            chroma_subsampling: true,
            alpha: false,
        };
        let s = encode(&px, 2, 2, &p).unwrap();
        let h = Header::parse(&s).unwrap();
        assert_eq!(h.orange_len, 4);
        let at = HEADER_LEN + h.luma_len as usize;
        assert_eq!(&s[at..at + 4], [0, 0, 0, 0]);
    }
}

// ---------------------------------------------------------------------------------------------
// planar

mod planar {
    use super::Error;
    use rdpkit::display::MAX_FRAMEBUFFER_PIXELS;
    use rdpkit::planar::{EncodeParams, decode_rle_plane, encode, encode_rle_plane};

    #[test]
    fn the_pixel_limit_of_the_encoder_is_inclusive() {
        let p = EncodeParams {
            color_loss_level: 0,
            chroma_subsampling: false,
            rle: false,
            alpha: false,
        };
        // Exactly the limit passes the size check and fails on the missing pixels; one more row is too long.
        assert_eq!(
            encode(&[], MAX_FRAMEBUFFER_PIXELS, 1, &p),
            Err(Error::Invalid("planar pixel buffer length"))
        );
        assert_eq!(
            encode(&[], MAX_FRAMEBUFFER_PIXELS, 2, &p),
            Err(Error::TooLong("planar bitmap"))
        );
    }

    #[test]
    fn three_zeros_at_the_start_of_a_line_are_a_run_only_segment() {
        // 3.1.9.2: a RUN of at least three values of zero at the start of the first line is the single
        // octet nRunLength 3, cRawBytes 0; a RAW segment would spend four octets.
        let line = [0u8, 0, 0];
        let e = encode_rle_plane(&line, 3, 1).unwrap();
        assert_eq!(e, [0x03]);
        assert_eq!(decode_rle_plane(&e, 3, 1).unwrap().0, line);
        // Two zeros are not a run.
        let e = encode_rle_plane(&[0u8, 0], 2, 1).unwrap();
        assert_ne!(e, [0x02]);
        assert_eq!(decode_rle_plane(&e, 2, 1).unwrap().0, [0, 0]);
    }
}

// ---------------------------------------------------------------------------------------------
// clearcodec

mod clear {
    use super::Error;
    use rdpkit::clearcodec::{ClearCodec, ClearEncoder, Composite, EncodeOptions, SubCodec};

    /// The 14-octet stream header followed by the three layers.
    fn stream(residual: &[u8], bands: &[u8], sub: &[u8]) -> Vec<u8> {
        let mut v = vec![0u8, 0];
        for l in [residual, bands, sub] {
            v.extend_from_slice(&u32::try_from(l.len()).unwrap().to_le_bytes());
        }
        v.extend_from_slice(residual);
        v.extend_from_slice(bands);
        v.extend_from_slice(sub);
        v
    }

    fn rlex_stream(w: u16, rlex: &[u8]) -> Vec<u8> {
        let mut sub = vec![0, 0, 0, 0];
        sub.extend_from_slice(&w.to_le_bytes());
        sub.extend_from_slice(&[1, 0]);
        sub.extend_from_slice(&u32::try_from(rlex.len()).unwrap().to_le_bytes());
        sub.push(0x02);
        sub.extend_from_slice(rlex);
        stream(&[], &[], &sub)
    }

    #[test]
    fn an_rlex_stop_index_equal_to_the_palette_count_is_refused() {
        // Three colours: the stop index takes two bits, so the octet 0x03 names a fourth, absent entry.
        let mut rlex = vec![0x03];
        rlex.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9]);
        rlex.extend_from_slice(&[0x03, 0x00]);
        assert_eq!(
            ClearCodec::new().decode(&rlex_stream(4, &rlex), 4, 1),
            Err(Error::Invalid("RLEX stopIndex or suiteDepth"))
        );
    }

    #[test]
    fn a_band_ending_at_the_bitmap_width_is_outside_the_bitmap() {
        // xEnd is inclusive, so xEnd == width is one column too far.
        let mut band = Vec::new();
        for v in [0u16, 2, 0, 0] {
            band.extend_from_slice(&v.to_le_bytes());
        }
        band.extend_from_slice(&[0, 0, 0]);
        assert_eq!(
            ClearCodec::new().decode(&stream(&[], &band, &[]), 2, 1),
            Err(Error::Invalid("band outside the bitmap"))
        );
    }

    #[test]
    fn a_rectangle_of_128_colours_does_not_use_rlex() {
        // Palette indices run 0 to 126: 127 colours is the most a palette holds (2.2.4.1.1.3.1.1 gives
        // the count in 7 bits and the encoder keeps 0x7F free); 128 colours, each twice, fall back to raw.
        let img: Vec<u8> = (0..128u8)
            .flat_map(|v| [v, v, 7, 0xFF, v, v, 7, 0xFF])
            .collect();
        let c = Composite::subcodec_for(256, 1, SubCodec::Rlex);
        let (mut enc, mut dec) = (ClearEncoder::new(), ClearCodec::new());
        let s = enc
            .encode(&img, 256, 1, &c, &EncodeOptions::default())
            .unwrap();
        assert_eq!(s[14 + 12], 0, "subCodecId 0 is raw");
        let out = dec.decode(&s, 256, 1).unwrap();
        let want: Vec<u8> = img
            .chunks_exact(4)
            .flat_map(|p| [p[0], p[1], p[2], 0xFF])
            .collect();
        assert_eq!(out, want);
    }
}

// ---------------------------------------------------------------------------------------------
// rfx

mod rfx {
    use super::{FNV_START, Lcg, fnv};
    use rdpkit::Error;
    use rdpkit::rfx::{
        CT_TILE_64X64, Channel, Context, Message, Quant, Rlgr, TileSet, build_channels,
        build_codec_versions, build_context, build_tileset, inverse_dwt_ll1, inverse_dwt_ll2,
        inverse_dwt_reduce_extrapolate, parse_messages,
    };

    fn ctx() -> Context {
        Context {
            ctx_id: 0,
            tile_size: CT_TILE_64X64,
            flags: 0,
            cct: 0,
            xft: 0,
            et: 0,
            qt: 0,
        }
    }

    #[test]
    fn every_context_bit_field_is_limited_to_its_width() {
        // 2.2.2.2.4: flags 3 bits, cct 2, xft 4, et 4, qt 2. The largest value passes, one more is refused,
        // for each field on its own.
        type Set = fn(&mut Context, u8);
        let fields: [(&str, Set, u8); 5] = [
            ("flags", |c, v| c.flags = v, 7),
            ("cct", |c, v| c.cct = v, 3),
            ("xft", |c, v| c.xft = v, 15),
            ("et", |c, v| c.et = v, 15),
            ("qt", |c, v| c.qt = v, 3),
        ];
        for (name, set, max) in fields {
            let mut c = ctx();
            set(&mut c, max);
            assert!(build_context(&c).is_ok(), "{name} = {max}");
            set(&mut c, max + 1);
            assert_eq!(
                build_context(&c),
                Err(Error::Invalid("context property field out of range")),
                "{name} = {}",
                max + 1
            );
        }
    }

    #[test]
    fn codec_versions_and_channels_keep_every_entry_in_place() {
        let v = vec![(1u8, 0x0100u16), (2, 0x0203), (3, 0x0405)];
        let b = build_codec_versions(&v).unwrap();
        assert_eq!(parse_messages(&b).unwrap(), [Message::CodecVersions(v)]);
        let ch = vec![
            Channel {
                channel_id: 0,
                width: 1920,
                height: 1080,
            },
            Channel {
                channel_id: 0,
                width: 1280,
                height: 720,
            },
            Channel {
                channel_id: 0,
                width: -3,
                height: 4,
            },
        ];
        let b = build_channels(&ch).unwrap();
        assert_eq!(parse_messages(&b).unwrap(), [Message::Channels(ch)]);
    }

    #[test]
    fn a_quantisation_factor_of_15_parses() {
        // 2.2.2.1.5: each factor is 4 bits, 6 to 15 allowed.
        for n in [6u8, 15] {
            let q = Quant {
                ll3: n,
                lh3: n,
                hl3: n,
                hh3: n,
                lh2: n,
                hl2: n,
                hh2: n,
                lh1: n,
                hl1: n,
                hh1: n,
            };
            let ts = TileSet {
                last: true,
                entropy: Rlgr::Rlgr1,
                quants: vec![q],
                tiles_data_size: 0,
                tiles: vec![],
            };
            let b = build_tileset(&ts, 0).unwrap();
            let m = parse_messages(&b).unwrap();
            match &m[0] {
                Message::TileSet(t) => assert_eq!(t.quants, [q]),
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    #[should_panic(expected = "assertion")]
    fn the_inverse_dwt_refuses_more_than_4096_values() {
        // The documented panic: a band array of the wrong length, here one value too many.
        let _ = inverse_dwt_ll2(&vec![0; 4097]);
    }

    #[test]
    #[should_panic(expected = "assertion")]
    fn the_inverse_dwt_to_ll1_refuses_more_than_4096_values() {
        let _ = inverse_dwt_ll1(&vec![0; 4097]);
    }

    /// REGRESSION PIN, not a specification vector: MS-RDPEGFX gives no Reduce-Extrapolate test vector
    /// (`docs/notes/rfx.md`), so the rounding of the lifting pass is the crate's reading. The digest of the
    /// output for four pseudo-random band arrays fixes it.
    #[test]
    fn reduce_extrapolate_inverse_dwt_is_pinned() {
        let mut rng = Lcg(99);
        let mut d = FNV_START;
        for amp in [3u32, 40, 700, 20000] {
            let bands: Vec<i32> = (0..4096)
                .map(|_| (rng.next() % (2 * amp + 1)) as i32 - amp as i32)
                .collect();
            let out = inverse_dwt_reduce_extrapolate(&bands);
            assert_eq!(out.len(), 4096);
            for v in out {
                fnv(&mut d, &v.to_le_bytes());
            }
        }
        assert_eq!(d, 0x966154a18bbf7d51, "digest {d:#018x}");
    }
}

// ---------------------------------------------------------------------------------------------
// bulk

mod bulk {
    use super::{FNV_START, fnv, text};
    use rdpkit::Error;
    use rdpkit::bulk::{
        MppcCompressor, MppcDecompressor, MppcKind, PACKET_COMPR_TYPE_RDP6, PACKET_COMPRESSED,
        RDP6_HISTORY_SIZE, Rdp6BitOrder, Rdp6Compressor, Rdp6Decompressor, Rdp8Decompressor,
        Rdp8LiteCompressor, Rdp61Level1Decompressor,
    };

    const BIG: usize = 1 << 24;
    const ORDERS: [Rdp6BitOrder; 2] = [Rdp6BitOrder::LsbFirst, Rdp6BitOrder::MsbFirst];

    /// MSB-first bit writer for hand-built RDP 8.0 segments (3.1.9.1.2.4).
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

        fn pad(&mut self) -> &mut Self {
            let n = (8 - self.nbits % 8) % 8;
            self.bits(0, u32::try_from(n).unwrap())
        }

        fn segment(&self) -> Vec<u8> {
            let mut v = vec![0xE0, 0x24];
            v.extend_from_slice(&self.bytes);
            v.push(u8::try_from((8 - self.nbits % 8) % 8).unwrap());
            v
        }
    }

    #[test]
    fn the_multipart_size_field_is_read_from_all_four_octets() {
        // 0xE1, count 1, uncompressedSize 256 (octets 00 01 00 00), one segment of two octets. The limit
        // is checked against the whole 32-bit size.
        let mut v = vec![0xE1];
        v.extend_from_slice(&1u16.to_le_bytes());
        v.extend_from_slice(&256u32.to_le_bytes());
        v.extend_from_slice(&2u32.to_le_bytes());
        v.extend_from_slice(&[0x04, 0x41]);
        assert_eq!(
            Rdp8Decompressor::new().decompress(&v, 255),
            Err(Error::Invalid("uncompressedSize over limit"))
        );
    }

    #[test]
    fn an_unencoded_run_cut_short_is_truncated_not_a_panic() {
        // Three octets announced, two present: 16 bits remain where 24 are needed.
        let mut w = W::default();
        w.bits(0b10001, 5).bits(0, 5).bits(3, 15).pad();
        w.bits(0xAAAA, 16);
        assert_eq!(
            Rdp8Decompressor::new().decompress(&w.segment(), BIG),
            Err(Error::Truncated)
        );
    }

    #[test]
    fn an_unencoded_run_far_into_the_segment_is_read_from_its_own_octet() {
        // Seven literals (63 bits), then the run token: the run starts at octet 11 (bit 88).
        let mut w = W::default();
        for c in 0x41u32..0x48 {
            w.bits(0, 1).bits(c, 8);
        }
        w.bits(0b10001, 5).bits(0, 5).bits(2, 15).pad();
        w.bits(0xAB, 8).bits(0xCD, 8);
        let out = Rdp8Decompressor::new()
            .decompress(&w.segment(), BIG)
            .unwrap();
        let mut want = b"ABCDEFG".to_vec();
        want.extend_from_slice(&[0xAB, 0xCD]);
        assert_eq!(out, want);
    }

    #[test]
    fn a_level_one_match_reads_all_four_octets_of_the_history_offset() {
        // MS-RDPEGDI 2.2.2.4.1.1: MatchHistoryOffset is a 32-bit field. Fill 65,536 octets of history with
        // 0xAA, put "XYZ" at offset 65,536, then copy it with a match whose offset has a non-zero third octet.
        let mut d = Rdp61Level1Decompressor::new();
        let mut sink = Vec::new();
        for n in [13_000usize, 13_000, 13_000, 13_000, 13_536] {
            d.decompress(0x02, &vec![0xAA; n], &mut sink).unwrap();
        }
        assert_eq!(d.history_offset(), 65_536);
        d.decompress(0x02, b"XYZ", &mut sink).unwrap();
        let mut m = vec![1, 0];
        m.extend_from_slice(&3u16.to_le_bytes());
        m.extend_from_slice(&0u16.to_le_bytes());
        m.extend_from_slice(&65_536u32.to_le_bytes());
        let mut out = Vec::new();
        d.decompress(0x01, &m, &mut out).unwrap();
        assert_eq!(out, b"XYZ");
    }

    #[test]
    fn rdp6_accepts_a_copy_that_ends_on_the_last_octet_of_the_history() {
        // 65,536 zeros in two packets, each smaller than the history (3.1.8.1.1): the matches of
        // the second end exactly at the end of the history.
        for order in ORDERS {
            let mut c = Rdp6Compressor::new(order);
            let mut d = Rdp6Decompressor::new(order);
            for len in [65_000, RDP6_HISTORY_SIZE - 65_000] {
                let data = vec![0u8; len];
                let mut out = Vec::new();
                let flags = c.compress(&data, &mut out).unwrap();
                let mut back = Vec::new();
                d.decompress(flags, &out, &mut back).unwrap();
                assert_eq!(back, data, "{order:?} {len}");
            }
            assert_eq!(d.history_offset(), RDP6_HISTORY_SIZE);
        }
    }

    #[test]
    fn rdp6_restores_offset_and_cache_when_a_packet_fails() {
        let base = text(3000);
        let p1 = base[..2000].to_vec();
        let mut p2 = Vec::new();
        for (a, b) in [
            (100, 400),
            (900, 1300),
            (100, 400),
            (1500, 1700),
            (100, 400),
            (900, 1300),
        ] {
            p2.extend_from_slice(&base[a..b]);
        }
        for order in ORDERS {
            let mut c = Rdp6Compressor::new(order);
            let mut d = Rdp6Decompressor::new(order);
            let (mut o1, mut o2) = (Vec::new(), Vec::new());
            let f1 = c.compress(&p1, &mut o1).unwrap();
            d.decompress(f1, &o1, &mut Vec::new()).unwrap();
            let f2 = c.compress(&p2, &mut o2).unwrap();
            let before = (d.history_offset(), d.offset_cache());
            let mut full = d.clone();
            full.decompress(f2, &o2, &mut Vec::new()).unwrap();
            assert_ne!(
                full.offset_cache(),
                before.1,
                "the packet must change the cache or the test shows nothing"
            );
            let mut errors = 0;
            for cut in 0..o2.len() {
                let mut t = d.clone();
                if t.decompress(f2, &o2[..cut], &mut Vec::new()).is_err() {
                    errors += 1;
                    assert_eq!(
                        (t.history_offset(), t.offset_cache()),
                        before,
                        "{order:?} cut {cut}"
                    );
                }
            }
            assert!(errors > o2.len() / 2, "{errors} refusals");
        }
    }

    #[test]
    fn the_lite_trailer_counts_zero_to_seven_unused_bits() {
        // 3.1.9.1.2.4: the last octet is 0 to 7. A bit stream that fills its last octet ends in 0, not 8.
        let mut zero = 0;
        let mut seven = 0;
        for len in 1..=400usize {
            let pat = len % 6 + 1;
            let block: Vec<u8> = (0..len).map(|i| b"abcdefg"[i % pat]).collect();
            let seg = Rdp8LiteCompressor::new().compress(&block).unwrap();
            assert_eq!(seg[0], 0xE0);
            if seg[1] & PACKET_COMPRESSED != 0 {
                let trailer = *seg.last().unwrap();
                assert!(trailer <= 7, "len {len}: trailer {trailer}");
                zero += usize::from(trailer == 0);
                seven += usize::from(trailer == 7);
            }
            let back = Rdp8Decompressor::new_lite().decompress(&seg, BIG).unwrap();
            assert_eq!(back, block);
        }
        assert!(
            zero > 0 && seven > 0,
            "{zero} {seven}: both ends of the range occur"
        );
    }

    /// REGRESSION PIN, not a specification vector: the choice of matches is the compressor's (the
    /// specification fixes the format, not the parse), so the digest of the segments for a fixed input fixes
    /// the parse this crate makes. Each segment is also decoded back by the independent decoder.
    #[test]
    fn the_lite_compressor_parse_is_pinned() {
        let base = text(6000);
        let mut c = Rdp8LiteCompressor::new();
        let mut d = Rdp8Decompressor::new_lite();
        let mut dg = FNV_START;
        for i in 0..70usize {
            let from = (i * 131) % 3000;
            let len = 200 + (i * 97) % 1800;
            let mut blk = base[from..from + len].to_vec();
            blk.extend(std::iter::repeat_n(u8::try_from(i).unwrap(), (i % 9) * 20));
            let seg = c.compress(&blk).unwrap();
            fnv(&mut dg, &seg);
            assert_eq!(d.decompress(&seg, BIG).unwrap(), blk, "block {i}");
        }
        // A four-letter alphabet: short matches of three to six octets everywhere, and a block that
        // ends on one.
        for i in 0..40usize {
            let len = 50 + (i * 61) % 900;
            let mut blk: Vec<u8> = base[i * 17..i * 17 + len]
                .iter()
                .map(|b| b'a' + (b & 3))
                .collect();
            if i % 3 == 0 {
                let tail = blk[5..8].to_vec();
                blk.extend_from_slice(&tail);
            }
            let seg = c.compress(&blk).unwrap();
            fnv(&mut dg, &seg);
            assert_eq!(d.decompress(&seg, BIG).unwrap(), blk, "alphabet block {i}");
        }
        assert_eq!(dg, 0x8fbb5c24a09a2016, "digest {dg:#018x}");
    }

    /// REGRESSION PIN as above, for the RDP 6.0 compressor in both bit orders.
    #[test]
    fn the_rdp6_compressor_parse_is_pinned() {
        // Octets below sixteen, so no packet expands and goes out as it is.
        let base: Vec<u8> = text(4000).iter().map(|b| b & 0x0F).collect();
        let mut dg = FNV_START;
        for order in ORDERS {
            let mut c = Rdp6Compressor::new(order);
            let mut d = Rdp6Decompressor::new(order);
            for i in 0..50usize {
                let from = (i * 37) % 500;
                let mut data = base[from..from + 900 + i * 53].to_vec();
                data.extend(std::iter::repeat_n(u8::try_from(i).unwrap(), i % 7 * 50));
                let mut out = Vec::new();
                let flags = c.compress(&data, &mut out).unwrap();
                fnv(&mut dg, &[flags]);
                fnv(&mut dg, &out);
                let mut back = Vec::new();
                d.decompress(flags, &out, &mut back).unwrap();
                assert_eq!(back, data, "{order:?} packet {i}");
            }
            // A four-letter alphabet, packets that end on a three-octet repeat.
            for i in 0..30usize {
                let len = 50 + (i * 61) % 900;
                let mut data: Vec<u8> = base[i * 17..i * 17 + len]
                    .iter()
                    .map(|b| b'a' + (b & 3))
                    .collect();
                if i % 2 == 0 {
                    let tail = data[5..8].to_vec();
                    data.extend_from_slice(&tail);
                }
                let mut out = Vec::new();
                let flags = c.compress(&data, &mut out).unwrap();
                fnv(&mut dg, &[flags]);
                fnv(&mut dg, &out);
                let mut back = Vec::new();
                d.decompress(flags, &out, &mut back).unwrap();
                assert_eq!(back, data, "{order:?} alphabet packet {i}");
            }
        }
        // Re-pinned 2026-12-05: the slide-back after PACKET_AT_FRONT keeps the octets that end at the write offset
        // (docs/notes/live-pixels.md, fault 5), which changed the compressor's output for packets that slide.
        // Re-pinned 2026-12-13 for the input of octets below sixteen; the compressor gives this digest with and
        // without the expansion check.
        assert_eq!(dg, 0x9ebcacbfe01b6927, "digest {dg:#018x}");
        let _ = PACKET_COMPR_TYPE_RDP6;
    }

    /// REGRESSION PIN as above, for the RDP 4.0 and 5.0 compressor.
    #[test]
    fn the_mppc_compressor_parse_is_pinned() {
        let base = text(4000);
        let mut dg = FNV_START;
        for kind in [MppcKind::Rdp4, MppcKind::Rdp5] {
            let mut c = MppcCompressor::new(kind);
            let mut d = MppcDecompressor::new(kind);
            for i in 0..50usize {
                let from = (i * 37) % 500;
                let mut data = base[from..from + 900 + i * 53].to_vec();
                data.extend(std::iter::repeat_n(u8::try_from(i).unwrap(), i % 7 * 50));
                let mut out = Vec::new();
                let flags = c.compress(&data, &mut out).unwrap();
                fnv(&mut dg, &[flags]);
                fnv(&mut dg, &out);
                let mut back = Vec::new();
                d.decompress(flags, &out, &mut back).unwrap();
                assert_eq!(back, data, "{kind:?} packet {i}");
            }
        }
        // Re-pinned 2026-12-13: a packet that would expand now goes out uncompressed under PACKET_FLUSHED
        // (MS-RDPBCGR 3.1.8.2.1); with that rule switched off the earlier digest still comes out.
        assert_eq!(dg, 0xffc5b11569bbe463, "digest {dg:#018x}");
    }
}

// ---------------------------------------------------------------------------------------------
// display

mod display {
    use super::{FNV_START, Lcg, fnv};
    use rdpkit::Error;
    use rdpkit::display::{
        BITMAP_COMPRESSION, BitmapRect, Framebuffer, NO_BITMAP_COMPRESSION_HDR, rle_compress,
    };

    #[allow(clippy::too_many_arguments)]
    fn rect8(
        left: u16,
        top: u16,
        right: u16,
        bottom: u16,
        w: u16,
        h: u16,
        data: &[u8],
    ) -> BitmapRect<'_> {
        BitmapRect {
            dest_left: left,
            dest_top: top,
            dest_right: right,
            dest_bottom: bottom,
            width: w,
            height: h,
            bits_per_pixel: 8,
            flags: 0,
            data,
        }
    }

    #[test]
    fn a_destination_that_ends_before_it_starts_is_refused_on_either_axis() {
        let data = [1u8; 16];
        let bad = Error::Invalid("bitmap destination");
        let mut fb = Framebuffer::new(8, 8, 8).unwrap();
        // Right before left, bottom after top.
        assert_eq!(fb.apply_rect(&rect8(3, 0, 1, 3, 4, 4, &data)), Err(bad));
        // Bottom before top, right after left.
        assert_eq!(fb.apply_rect(&rect8(0, 3, 3, 1, 4, 4, &data)), Err(bad));
        assert!(fb.as_bytes().iter().all(|&b| b == 0), "nothing was drawn");
    }

    #[test]
    fn a_destination_may_touch_but_not_pass_the_last_row_and_column() {
        let data = [1u8; 16];
        let out = Error::Invalid("bitmap outside the framebuffer");
        let mut fb = Framebuffer::new(8, 8, 8).unwrap();
        assert_eq!(fb.apply_rect(&rect8(4, 4, 7, 8, 4, 4, &data)), Err(out));
        assert_eq!(fb.apply_rect(&rect8(4, 4, 8, 7, 4, 4, &data)), Err(out));
        // The last row and column themselves are fine.
        fb.apply_rect(&rect8(4, 4, 7, 7, 4, 4, &data)).unwrap();
        assert_eq!(fb.pixel(7, 7), Some(1));
    }

    #[test]
    fn the_destination_rectangle_clips_the_bitmap_to_its_span() {
        // A 4 by 4 bitmap into a 2 by 2 destination at (2, 1): only the destination is written.
        let data: Vec<u8> = (1..=16).collect();
        let mut fb = Framebuffer::new(8, 8, 8).unwrap();
        fb.apply_rect(&rect8(2, 1, 3, 2, 4, 4, &data)).unwrap();
        let mut drawn = Vec::new();
        for y in 0..8u16 {
            for x in 0..8u16 {
                if fb.pixel(x, y) != Some(0) {
                    drawn.push((x, y));
                }
            }
        }
        assert_eq!(drawn, [(2, 1), (3, 1), (2, 2), (3, 2)]);
    }

    fn mask_for(bpp: u16) -> u32 {
        match bpp {
            8 => 0xFF,
            15 => 0x7FFF,
            16 => 0xFFFF,
            _ => 0xFF_FFFF,
        }
    }

    fn pixel_bytes(bpp: u16) -> usize {
        match bpp {
            8 => 1,
            15 | 16 => 2,
            _ => 3,
        }
    }

    /// REGRESSION PIN, not a specification vector: the choice of orders is the compressor's (the
    /// specification allows many representations of one bitmap), so the digest of the streams for a fixed
    /// corpus fixes the choices of its cost model (which order is cheapest where). Each stream is also decoded
    /// by the independent decoder and compared with the input.
    #[test]
    fn the_rle_compressor_choices_are_pinned() {
        let mut rng = Lcg(7);
        let mut dg = FNV_START;
        for bpp in [8u16, 15, 16, 24] {
            let m = mask_for(bpp);
            for (w, h) in [
                (1usize, 1usize),
                (1, 9),
                (9, 1),
                (4, 4),
                (13, 7),
                (64, 64),
                (100, 3),
                (300, 2),
            ] {
                let n = w * h;
                let kinds: Vec<Vec<u32>> = vec![
                    (0..n).map(|_| rng.next() & m).collect(),
                    vec![0; n],
                    vec![m; n],
                    vec![0x2A & m; n],
                    (0..n)
                        .map(|i| if (i / 5) % 2 == 0 { m } else { 0 })
                        .collect(),
                    (0..n)
                        .map(|i| if (i / 40) % 2 == 0 { m } else { 0 })
                        .collect(),
                    (0..n).map(|i| ((i % w) as u32 * 37) & m).collect(),
                    (0..n)
                        .map(|i| (((i % w) as u32 * 37) ^ if (i / w) % 2 == 1 { m } else { 0 }) & m)
                        .collect(),
                    (0..n)
                        .map(|i| if (i + i / w) % 2 == 0 { m } else { 0x11 & m })
                        .collect(),
                    (0..n)
                        .map(|i| if i % 2 == 0 { 0x21 & m } else { 0x43 & m })
                        .collect(),
                    (0..n)
                        .map(|_| [0, m, 0x33 & m, 0x44 & m][(rng.next() % 4) as usize])
                        .collect(),
                    (0..n).map(|i| (i as u32 * 3) & m).collect(),
                    // Sparse white on black and black on white, as a glyph row would be.
                    (0..n).map(|i| if i % 11 < 3 { m } else { 0 }).collect(),
                    (0..n)
                        .map(|i| if i % 13 < 9 { 0 } else { 0x55 & m })
                        .collect(),
                ];
                for px in &kinds {
                    let stream: Vec<u8> = px
                        .iter()
                        .flat_map(|p| p.to_le_bytes()[..pixel_bytes(bpp)].to_vec())
                        .collect();
                    let rle = rle_compress(&stream, w, h, bpp).unwrap();
                    fnv(&mut dg, &rle);
                    let mut fb = Framebuffer::new(w as u16, h as u16, bpp).unwrap();
                    let r = BitmapRect {
                        dest_left: 0,
                        dest_top: 0,
                        dest_right: w as u16 - 1,
                        dest_bottom: h as u16 - 1,
                        width: w as u16,
                        height: h as u16,
                        bits_per_pixel: bpp,
                        flags: BITMAP_COMPRESSION | NO_BITMAP_COMPRESSION_HDR,
                        data: &rle,
                    };
                    fb.apply_rect(&r).unwrap();
                    let row = w * pixel_bytes(bpp);
                    for y in 0..h {
                        let s = h - 1 - y;
                        assert_eq!(
                            &fb.as_bytes()[y * row..(y + 1) * row],
                            &stream[s * row..(s + 1) * row],
                            "{w}x{h} at {bpp}: row {y}"
                        );
                    }
                }
            }
        }
        assert_eq!(dg, 0xe6b0d661972b7751, "digest {dg:#018x}");
    }
    /// REGRESSION PIN as above, for a structured corpus: rows built from segments whose lengths sit on the
    /// boundaries of the order headers (15 and 16, 31 and 32, 271 and 272, 287 and 288 pixels), so that every
    /// length form is chosen at its edge, with foreground colours of one, one bit and every bit set.
    #[test]
    fn the_rle_compressor_choices_at_the_header_length_edges_are_pinned() {
        let mut rng = Lcg(2024);
        let mut dg = FNV_START;
        for bpp in [8u16, 15, 16, 24] {
            let m = mask_for(bpp);
            for img in 0..24usize {
                let w = 300 + rng.next() as usize % 400;
                let h = 3usize;
                let px = super::corpus::structured(&mut rng, m, w, h);
                let stream: Vec<u8> = px
                    .iter()
                    .flat_map(|p| p.to_le_bytes()[..pixel_bytes(bpp)].to_vec())
                    .collect();
                let rle = rle_compress(&stream, w, h, bpp).unwrap();
                fnv(&mut dg, &rle);
                let mut fb = Framebuffer::new(w as u16, h as u16, bpp).unwrap();
                let r = BitmapRect {
                    dest_left: 0,
                    dest_top: 0,
                    dest_right: w as u16 - 1,
                    dest_bottom: h as u16 - 1,
                    width: w as u16,
                    height: h as u16,
                    bits_per_pixel: bpp,
                    flags: BITMAP_COMPRESSION | NO_BITMAP_COMPRESSION_HDR,
                    data: &rle,
                };
                fb.apply_rect(&r).unwrap();
                let row = w * pixel_bytes(bpp);
                for y in 0..h {
                    let sr = h - 1 - y;
                    assert_eq!(
                        &fb.as_bytes()[y * row..(y + 1) * row],
                        &stream[sr * row..(sr + 1) * row],
                        "image {img} {w}x{h} at {bpp}: row {y}"
                    );
                }
            }
        }
        assert_eq!(dg, 0x61c340dc3ec75bbf, "digest {dg:#018x}");
    }

    /// REGRESSION PIN as above, for the images of the audit's search corpus (`corpus::seeded`): the first
    /// sixty seeds at every depth. Seed 37 at 8 bits per pixel is an image on which the cost of a 15-pixel
    /// lite order decides between two plans (found by comparing the compressor with a mutant of it over
    /// 6,000 images), so it pins the lite length boundary of the cost model.
    #[test]
    fn the_rle_compressor_choices_on_the_search_corpus_are_pinned() {
        let mut dg = FNV_START;
        for bpp in [8u16, 15, 16, 24] {
            let m = mask_for(bpp);
            for seed in 0..60u64 {
                let (w, h, px) = super::corpus::seeded(seed, m);
                let stream: Vec<u8> = px
                    .iter()
                    .flat_map(|p| p.to_le_bytes()[..pixel_bytes(bpp)].to_vec())
                    .collect();
                let rle = rle_compress(&stream, w, h, bpp).unwrap();
                fnv(&mut dg, &rle);
                let mut fb = Framebuffer::new(w as u16, h as u16, bpp).unwrap();
                let r = BitmapRect {
                    dest_left: 0,
                    dest_top: 0,
                    dest_right: w as u16 - 1,
                    dest_bottom: h as u16 - 1,
                    width: w as u16,
                    height: h as u16,
                    bits_per_pixel: bpp,
                    flags: BITMAP_COMPRESSION | NO_BITMAP_COMPRESSION_HDR,
                    data: &rle,
                };
                fb.apply_rect(&r).unwrap();
                let row = w * pixel_bytes(bpp);
                for y in 0..h {
                    let sr = h - 1 - y;
                    assert_eq!(
                        &fb.as_bytes()[y * row..(y + 1) * row],
                        &stream[sr * row..(sr + 1) * row],
                        "seed {seed} {w}x{h} at {bpp}: row {y}"
                    );
                }
            }
        }
        assert_eq!(dg, 0xdd5c5375309b2d56, "digest {dg:#018x}");
    }
}

// ---------------------------------------------------------------------------------------------
// progressive

mod prog {
    use super::Error;
    use rdpkit::progressive::{
        Coeffs, ComponentQuant, Decoder, FULL_QUALITY, Region, Tile, TileFirst, TileSimple,
        build_frame_begin, build_frame_end, build_region, encode_first_pass, encode_upgrade_pass,
        tile_layout,
    };
    use rdpkit::rfx::{self, Rect, Rlgr};

    #[test]
    fn a_first_pass_clears_the_sign_state() {
        // 3.3.8.2.1.1: the Persistent progressive state is cleared by a first pass.
        let layout = tile_layout(false);
        let zeros = rfx::rlgr_encode(Rlgr::Rlgr1, &vec![0i16; 4096]).unwrap();
        let mut c = Coeffs::new(4096);
        c.sign = vec![1; 4096];
        c.first_pass(&layout, &[0; 10], &zeros, false).unwrap();
        assert!(c.sign.iter().all(|&s| s == 0));
        let mut c = Coeffs::new(4096);
        c.sign = vec![-1; 4096];
        c.first_pass(&layout, &[0; 10], &zeros, true).unwrap();
        assert!(c.sign.iter().all(|&s| s == 0));
    }

    #[test]
    fn a_bit_position_of_15_is_allowed_and_16_is_not() {
        let layout = tile_layout(false);
        let target = vec![0i32; 4096];
        let above = Error::Invalid("progressive bit position above 15");
        assert!(encode_first_pass(&layout, &[15; 10], &target).is_ok());
        assert_eq!(encode_first_pass(&layout, &[16; 10], &target), Err(above));
        assert!(encode_upgrade_pass(&layout, &[15; 10], &[0; 10], &target).is_ok());
        assert_eq!(
            encode_upgrade_pass(&layout, &[16; 10], &[0; 10], &target),
            Err(above)
        );
        assert_eq!(
            encode_upgrade_pass(&layout, &[15; 10], &[16; 10], &target),
            Err(above)
        );
    }

    #[test]
    fn an_upgrade_checks_the_previous_bit_positions_too() {
        let layout = tile_layout(false);
        let mut c = Coeffs::new(4096);
        assert_eq!(
            c.upgrade_pass(&layout, &[16; 10], &[0; 10], &[], &[]),
            Err(Error::Invalid("progressive bit position above 15"))
        );
        assert_eq!(
            c.upgrade_pass(&layout, &[1; 9], &[0; 10], &[], &[]),
            Err(Error::Invalid("progressive band layout"))
        );
        assert!(c.dwt.iter().all(|&v| v == 0));
    }

    #[test]
    fn an_exhausted_srl_stream_reads_as_zeros() {
        // 4.1.2.1.5: the SRL stream may end; every later element is zero. With no SRL octets at all the
        // non-LL elements are zero and the LL band (64 elements, one raw bit each) gets 1.
        let layout = tile_layout(false);
        let mut c = Coeffs::new(4096);
        c.upgrade_pass(&layout, &[1; 10], &[0; 10], &[], &[0xFF; 8])
            .unwrap();
        assert!(c.dwt[..4032].iter().all(|&v| v == 0));
        assert!(c.dwt[4032..].iter().all(|&v| v == 1));
    }

    #[test]
    fn an_srl_stream_that_ends_inside_a_remainder_reads_as_zeros() {
        // Seven "0" bits (zero runs of 2, 2, 4, 4, 8, 8 and 16 elements, 44 in all) and a final "1" whose
        // four remainder bits are missing: the stream ends inside the run, so every element after it is zero.
        let layout = tile_layout(false);
        let mut c = Coeffs::new(4096);
        c.upgrade_pass(&layout, &[1; 10], &[0; 10], &[0x01], &[0xFF; 8])
            .unwrap();
        assert!(c.dwt[..4032].iter().all(|&v| v == 0));
        assert!(c.dwt[4032..].iter().all(|&v| v == 1));
    }

    fn quant_6() -> ComponentQuant {
        ComponentQuant {
            ll3: 6,
            hl3: 6,
            lh3: 6,
            hh3: 6,
            hl2: 6,
            lh2: 6,
            hh2: 6,
            hl1: 6,
            lh1: 6,
            hh1: 6,
        }
    }

    fn full() -> Rect {
        Rect {
            x: 0,
            y: 0,
            width: 64,
            height: 64,
        }
    }

    /// One frame with one region holding `tile`.
    fn frame(tile: Tile<'_>) -> Vec<u8> {
        let region = Region {
            flags: 0,
            rects: vec![full()],
            quant_vals: vec![quant_6()],
            quant_prog_vals: vec![],
            tiles: vec![tile],
        };
        let mut s = build_frame_begin(0, 1);
        s.extend(build_region(&region).unwrap());
        s.extend(build_frame_end());
        s
    }

    /// RLGR1 data of a component whose LL band is five everywhere and every other coefficient zero.
    fn ll_five() -> Vec<u8> {
        let mut target = vec![0i32; 4096];
        for v in &mut target[4032..] {
            *v = 5;
        }
        encode_first_pass(&tile_layout(false), &[0; 10], &target).unwrap()
    }

    fn ll(d: &Decoder) -> i32 {
        let c = &d.tile(0, 0).unwrap().components[0];
        assert!(c.dwt[4032..].iter().all(|&v| v == c.dwt[4032]));
        c.dwt[4032]
    }

    #[test]
    fn only_a_difference_first_pass_adds_to_the_tile() {
        let data = ll_five();
        let first = |flags| {
            frame(Tile::First(TileFirst {
                quant_idx: [0; 3],
                x_idx: 0,
                y_idx: 0,
                flags,
                progressive_quality: FULL_QUALITY,
                data: [&data, &data, &data],
                tail: &[],
            }))
        };
        let mut d = Decoder::new();
        d.process(&first(0)).unwrap();
        assert_eq!(ll(&d), 5);
        // An original tile replaces what was there ...
        d.process(&first(0)).unwrap();
        assert_eq!(ll(&d), 5);
        // ... a difference tile adds to it.
        d.process(&first(1)).unwrap();
        assert_eq!(ll(&d), 10);
        // Bits other than the difference bit mean nothing: 0x02 is an original tile.
        d.process(&first(2)).unwrap();
        assert_eq!(ll(&d), 5);
    }

    #[test]
    fn only_a_difference_simple_tile_adds_to_the_tile() {
        let data = ll_five();
        let simple = |flags| {
            frame(Tile::Simple(TileSimple {
                quant_idx: [0; 3],
                x_idx: 0,
                y_idx: 0,
                flags,
                data: [&data, &data, &data],
                tail: &[],
            }))
        };
        let mut d = Decoder::new();
        d.process(&simple(0)).unwrap();
        assert_eq!(ll(&d), 5);
        d.process(&simple(0)).unwrap();
        assert_eq!(ll(&d), 5);
        d.process(&simple(1)).unwrap();
        assert_eq!(ll(&d), 10);
        d.process(&simple(2)).unwrap();
        assert_eq!(ll(&d), 5);
    }

    #[test]
    fn a_region_holds_seven_quantisation_tables_and_not_eight() {
        let region = |n: usize| Region {
            flags: 0,
            rects: vec![full()],
            quant_vals: vec![quant_6(); n],
            quant_prog_vals: vec![],
            tiles: vec![],
        };
        assert!(build_region(&region(7)).is_ok());
        assert_eq!(
            build_region(&region(8)),
            Err(Error::Invalid("progressive region numQuant above 7"))
        );
    }
}

// ---------------------------------------------------------------------------------------------
// egfx

mod egfx {
    use super::Error;
    use rdpkit::egfx::{
        CACHE_ENTRIES_LIMIT, CacheEntryMetadata, HEADER_LEN, Header, MAX_GRAPHICS_DIMENSION,
        MAX_MONITORS, MonitorDef, Pdu, SegmentedData,
    };

    fn pdu(cmd: u16, body: &[u8]) -> Vec<u8> {
        let mut v = cmd.to_le_bytes().to_vec();
        v.extend_from_slice(&[0, 0]);
        v.extend_from_slice(
            &u32::try_from(HEADER_LEN + body.len())
                .unwrap()
                .to_le_bytes(),
        );
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn a_header_only_pdu_is_a_pdu() {
        // pduLength 8 is the header alone (2.2.1.5); 7 cannot hold it.
        let h = Header::decode(&pdu(0x000C, &[])).unwrap();
        assert_eq!((h.cmd_id, h.pdu_length), (0x000C, 8));
        let mut short = pdu(0x000C, &[]);
        short[4] = 7;
        assert_eq!(Header::decode(&short), Err(Error::Invalid("pduLength")));
    }

    fn reset(width: u32, height: u32, monitors: usize) -> Pdu {
        Pdu::ResetGraphics {
            width,
            height,
            monitors: vec![
                MonitorDef {
                    left: 0,
                    top: 0,
                    right: 1,
                    bottom: 1,
                    flags: 1,
                };
                monitors
            ],
        }
    }

    #[test]
    fn graphics_dimensions_and_monitor_counts_are_inclusive_limits() {
        let dim = Error::Invalid("graphics dimension");
        let mon = Error::Invalid("monitorCount");
        let max = MAX_GRAPHICS_DIMENSION;
        for (w, h) in [(max, 1), (1, max), (max, max)] {
            let p = reset(w, h, 1);
            let b = p.encode().unwrap();
            assert_eq!(Pdu::decode(&b).unwrap().0, p);
        }
        for (w, h) in [(max + 1, 1), (1, max + 1)] {
            assert_eq!(reset(w, h, 1).encode(), Err(dim));
            // The same on the wire: patch the fields of a valid PDU.
            let mut b = reset(1, 1, 1).encode().unwrap();
            b[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&w.to_le_bytes());
            b[HEADER_LEN + 4..HEADER_LEN + 8].copy_from_slice(&h.to_le_bytes());
            assert_eq!(Pdu::decode(&b), Err(dim));
        }
        let p = reset(1, 1, MAX_MONITORS);
        assert_eq!(Pdu::decode(&p.encode().unwrap()).unwrap().0, p);
        assert_eq!(reset(1, 1, MAX_MONITORS + 1).encode(), Err(mon));
        let mut b = reset(1, 1, 1).encode().unwrap();
        b[HEADER_LEN + 8..HEADER_LEN + 12]
            .copy_from_slice(&u32::try_from(MAX_MONITORS + 1).unwrap().to_le_bytes());
        assert_eq!(Pdu::decode(&b), Err(mon));
    }

    #[test]
    fn a_cache_offer_holds_one_entry_fewer_than_the_limit() {
        // 2.2.2.16: cacheEntriesCount MUST be less than 0x1556.
        let entry = CacheEntryMetadata {
            cache_key: 1,
            bitmap_length: 2,
        };
        let n = usize::from(CACHE_ENTRIES_LIMIT);
        let ok = Pdu::CacheImportOffer {
            entries: vec![entry; n - 1],
        };
        assert_eq!(Pdu::decode(&ok.encode().unwrap()).unwrap().0, ok);
        let bad = Pdu::CacheImportOffer {
            entries: vec![entry; n],
        };
        assert_eq!(bad.encode(), Err(Error::Invalid("cacheEntriesCount")));
    }

    /// Bytes the decoder held at once for `bytes`, and its result.
    fn measured(bytes: &[u8]) -> (usize, Result<(Pdu, usize), Error>) {
        alloc_counter::reset();
        let r = Pdu::decode(bytes);
        (alloc_counter::peak(), r)
    }

    #[test]
    fn a_forged_element_count_is_refused_before_anything_is_reserved() {
        // The count of each array PDU is checked against the octets that follow before the vector is
        // reserved: 65,535 claimed elements with no octets behind them must not cost a large allocation.
        let cases: [(&str, u16, Vec<u8>); 4] = [
            ("solid fill", 0x0004, vec![0, 0, 1, 2, 3, 4, 0xFF, 0xFF]),
            ("cache offer", 0x0010, vec![0x55, 0x15]),
            ("cache reply", 0x0011, vec![0xFF, 0xFF]),
            ("caps advertise", 0x0012, vec![0xFF, 0xFF]),
        ];
        for (name, cmd, body) in cases {
            let (peak, r) = measured(&pdu(cmd, &body));
            assert_eq!(r, Err(Error::Truncated), "{name}");
            assert!(
                peak < 4096,
                "{name}: {peak} octets reserved for a forged count"
            );
        }
        // The multipart segment array of RDP_SEGMENTED_DATA likewise.
        let mut seg = vec![0xE1, 0xFF, 0xFF];
        seg.extend_from_slice(&0u32.to_le_bytes());
        alloc_counter::reset();
        let r = SegmentedData::decode(&seg);
        let peak = alloc_counter::peak();
        assert_eq!(r, Err(Error::Truncated));
        assert!(peak < 4096, "segmented data: {peak} octets reserved");
    }

    #[test]
    fn a_count_that_the_octets_cannot_hold_is_refused_without_reserving_it() {
        // Each array PDU has a smallest element; a count whose smallest elements do not fit in the rest of
        // the PDU is refused before the vector is reserved, even when it is only a little too large.
        // (count, octets behind it, bytes of elements per entry) per PDU.
        let cases: [(&str, u16, Vec<u8>); 3] = [
            // CapsAdvertise: 3000 sets of at least eight octets, 22,000 present.
            (
                "caps advertise",
                0x0012,
                [vec![0xB8, 0x0B], vec![0; 22_000]].concat(),
            ),
            // CacheImportReply: 5000 slots of two octets, 7,500 present.
            (
                "cache reply",
                0x0011,
                [vec![0x88, 0x13], vec![0; 7_500]].concat(),
            ),
            // SurfaceToSurface: 4000 points of four octets, 14,000 present.
            (
                "surface to surface",
                0x0005,
                [
                    vec![0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0xA0, 0x0F],
                    vec![0; 14_000],
                ]
                .concat(),
            ),
        ];
        for (name, cmd, body) in cases {
            let (peak, r) = measured(&pdu(cmd, &body));
            assert_eq!(r, Err(Error::Truncated), "{name}");
            assert!(peak < 4096, "{name}: {peak} octets reserved");
        }
        // The multipart segment array: 3000 segments of at least five octets, 14,000 present.
        let mut seg = vec![0xE1, 0xB8, 0x0B];
        seg.extend_from_slice(&0u32.to_le_bytes());
        seg.extend_from_slice(&[0u8; 14_000]);
        alloc_counter::reset();
        let r = SegmentedData::decode(&seg);
        let peak = alloc_counter::peak();
        assert!(r.is_err());
        assert!(peak < 4096, "segmented data: {peak} octets reserved");
    }

    #[test]
    fn a_multipart_of_minimal_segments_decodes() {
        // Each segment is a four-octet size and at least the one header octet: five octets.
        let mut v = vec![0xE1, 3, 0];
        v.extend_from_slice(&0u32.to_le_bytes());
        for _ in 0..3 {
            v.extend_from_slice(&1u32.to_le_bytes());
            v.push(0x04);
        }
        match SegmentedData::decode(&v).unwrap() {
            SegmentedData::Multipart { segments, .. } => assert_eq!(segments.len(), 3),
            other @ SegmentedData::Single(_) => panic!("{other:?}"),
        }
    }
}
