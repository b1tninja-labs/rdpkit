//! Checks derived from a capture of Windows Server 2025 (build 26100), 2026-12-05, taken with
//! `tools/rdpconnect` against a throwaway lab guest (`docs/notes/live-pixels.md`). The compressed packets below are
//! the first two RDP 6.0 (NCRUSH) fast-path updates the server sent to a client whose Client Info advertised
//! compression type 2: 1,010 and 418 octets that decompress to Bitmap Updates of 192 rectangles each of the lab
//! guest's desktop wallpaper (no credential, no host name, no text). Nothing else of the capture is held here.

use rdpkit::bulk::{MppcDecompressor, MppcKind, Rdp6BitOrder, Rdp6Decompressor};
use rdpkit::display::{Framebuffer, parse_bitmap_update};

const NCRUSH_PACKET_1: &str = concat!(
    "24b180c8695c9e664c2d4146bb3047f7b9acb34ceb93350c8b7b946216c89732053c13be247665c39738c67f318e2cbd",
    "d28c99855fca609ec12f2dc064f14b04558a7154e99566cc2cfc5206f30c7e6901268b5f2222a5181729bdd28c99855f",
    "ca609ec12f2dc064f14bb90011e06256f98550e5085fc99479a6fcd28232d9f24b1c039290a5579a31b3f04b19cc33f8",
    "a505982c7e89a04a50a5579a31b3f04b19cc33f8a505982c7e89889488945e69c6ccc22f6530cfe0971660b2f8a55c64",
    "14489e29bdc03dc298855f0217f908a3f4ca024c16bfc4312009597aa519330bbf94c13c835f5a80c9e29708aa04557a",
    "a519330bbf94c13c835f5a80c9e29788488948e99566cc2cfc5206f30c7e6901268b5f028b0249b6f402f70863167e29",
    "837906bf042ef21146e9158e0149c8d22bcd9859f8a50ce619fcd2024c16bf445025a8d22bcd9859f8a50ce619fcd202",
    "4c16bf44444a444aaf346366e197329867f04b0b3059fc520ee323c6e99728bfc53d38870124e517ca685100f94a0959",
    "4df9158e0149f294df368084c4842f849098f085101213be10022ea8d22b2124267c2184c4842f849098f085101213be",
    "104262c21742484cf8420889095fc845b302c9acd20b202813be62004989f0951221a55738062451d228bf6d0009384a",
    "af842890945e092911be5222a4f44a4889f0951221a557424a84af940829bd1252227ca54448e9959012e12bb9c89478",
    "267c817b84610049f8424899f0953221e557380624518028bf6d0089c243e9951070945e09512029bd1252227ca54448",
    "e9959012e12b25424aaf8494085f2911527a25a444f84a8990d22b6029930d5fe01e619429bf50a644f99512654aaf70",
    "0c48a25c507edb00120592d22b214a19a55742c0517a254481a4f44a4889f0951221a557424a84af940829bd1252227c",
    "a54448e9959012e12b39ac5d31ce9a01e5b7b847180690842f8498ed517a25c4309cd22b1c0392c86eca6f1b40a2e3a2",
    "f44a881685d22b21b29ad22b2114267c2184c2842f845098f085100a13be10022e22a55742284cf8420885095f08a130",
    "e10bb968562099557a010465c2570c202911be5222a4f40ac780245a15ca6f1b40a240527a25a444f84a8990d22b21ca",
    "04a55742c0517a254481a4f44a4889f0951221a557424a84af940829bd1252227c25179912cf842f708f300c20095f08",
    "2913be5226a4fc0ac780243a2fca6f1b40a240527a25a444f84a8990d22b2125c2574a283c945f090147e9959032e12b",
    "6542caaf8494095f2913527e25a44cf80a584a64c317b847180690842f8494095f2913527e856340126324ca6f1b40a2",
    "40527a25a444f84a8990d22b2125c2574a84945e0951ca28bd12028ed22b210a24a557424a84af940829bd1252227ce5",
    "ff02",
);

const NCRUSH_PACKET_2: &str = concat!(
    "a472414e06918005f45bdc23170691807c21c4a238a557c4ae12e10b1ce3bf28537aa1844524caaf8498dd537a25c4b4",
    "8bd22b21c6c3945e093150a1f44a881e84d22b21aa36a557422c8a537a25a444f84a8990d22b2125c2577201220c2229",
    "bf10aa4cf842880249e9959012e12b1c039298e1537edb20120592d22b2125c2574a84945e092911be5222a4f44a4889",
    "f0951221a5576c62ff49d11e25c36debe499776ef3f45ff9280a1662f0e2f569c2762d399df9c9e7b573f3d1fd7b2615",
    "058338c711e7e01eb5b0e32dc5c14b7c3f3a1f45411b8cc139be6ec07de73627ff561c7f3d75e943f9280ada600cce71",
    "e1c5b8ce6021200148345a3cba20629ccc2dc0fbcaf7f3c1bf168ffa7967be8a5b88c83943955190594254364b6f5ab5",
    "742da6e71c1ee2afa7e2b385c27ae5005ae7deb94df7ef4ffe8d65b00a36ce05309583752c5e57d2d7b94fff558b5079",
    "e8c1a316228b8a823658080918d1f116606e9ac75b708a824000d1ba7944b9cef9e4735ee2ce6d245e2c4423c66015ac",
    "a3795d51d459c5cec5a1070ba269a3a51b8b980b36c4a8a2f8fd56bbbdc8adf57f01",
);

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// Two consecutive Windows Server 2025 packets of RDP 6.0 bulk compression, read least significant bit first, decode
/// to the updates the server sends uncompressed: 7,876 and 8,293 octets, Bitmap Updates of 192 rectangles of 16 bpp
/// whose interleaved RLE data decodes without error. The second packet holds a length-of-match code of 28
/// (14 extra bits on a base of 2, Table 6 of MS-RDPEGDI 3.1.8.1.4.2), which the decoder used to refuse, ending the
/// session; the most significant bit first reading does not reach the same update.
#[test]
fn two_windows_rdp6_packets_decode_to_the_updates() {
    let (p1, p2) = (unhex(NCRUSH_PACKET_1), unhex(NCRUSH_PACKET_2));
    assert_eq!((p1.len(), p2.len()), (1010, 418));
    let mut d = Rdp6Decompressor::new(Rdp6BitOrder::LsbFirst);
    let mut fb = Framebuffer::new(1024, 768, 16).unwrap();
    // 0x22: type 2 (RDP 6.0) with PACKET_COMPRESSED, as the server sent it.
    for (packet, len) in [(&p1, 7876), (&p2, 8293)] {
        let mut out = Vec::new();
        d.decompress(0x22, packet, &mut out).unwrap();
        assert_eq!(out.len(), len);
        assert_eq!(parse_bitmap_update(&out).unwrap().len(), 192);
        assert_eq!(fb.apply_bitmap_update(&out).unwrap(), 192);
    }
    let mut wrong = Rdp6Decompressor::new(Rdp6BitOrder::MsbFirst);
    let mut o2 = Vec::new();
    assert!(wrong.decompress(0x22, &p1, &mut o2).is_err() || parse_bitmap_update(&o2).is_err());
}

fn bits_to_bytes(bits: &[u8]) -> Vec<u8> {
    let mut v = vec![0u8; bits.len().div_ceil(8)];
    for (i, b) in bits.iter().enumerate() {
        v[i / 8] |= b << (7 - i % 8);
    }
    v
}

/// One RDP 4.0 copy-tuple of the 13-bit class: the bits `11`, `0`, the offset less 320 in 13 bits most significant
/// first, then `0` (length of match 3). The offset must be 320 to 8,511.
fn rdp4_match_of_three(distance: u32) -> Vec<u8> {
    let mut bits = vec![1, 1, 0];
    for k in (0..13).rev() {
        bits.push(u8::try_from(((distance - 320) >> k) & 1).unwrap());
    }
    bits.push(0);
    bits_to_bytes(&bits)
}

/// RDP 4.0 and 5.0 bulk compression: a match may reach back past the start of the history to its end. Windows
/// Server 2025 sent the first match of a `PACKET_AT_FRONT` RDP 5.0 packet with a distance of 37,412 at write offset 0
/// of the 65,536 octet history, and a decoder that refused it ended the session (161 later packets decoded and the
/// picture was exact once it wrapped). The packet here is built by hand on the 8,192 octet RDP 4.0 history, which
/// follows the same rule: 8,100 literals fill the history with a known pattern, an at-front packet restarts the
/// write position at 0, and a match of distance 500 reads from position 7,692.
#[test]
fn an_at_front_match_may_name_the_end_of_the_history() {
    // Literals below 0x80 are a zero bit and seven bits: 8,100 of them, the value (i mod 100) + 1.
    let mut bits = Vec::new();
    let pattern = |i: usize| u8::try_from(i % 100 + 1).unwrap();
    for i in 0..8100 {
        bits.push(0);
        for k in (0..7).rev() {
            bits.push((pattern(i) >> k) & 1);
        }
    }
    let mut d = MppcDecompressor::new(MppcKind::Rdp4);
    let mut out = Vec::new();
    // Type 0 (RDP 4.0) with PACKET_COMPRESSED.
    d.decompress(0x20, &bits_to_bytes(&bits), &mut out).unwrap();
    assert_eq!(out.len(), 8100);
    assert_eq!(d.history_offset(), 8100);

    // PACKET_AT_FRONT | PACKET_COMPRESSED.
    out.clear();
    d.decompress(0x40 | 0x20, &rdp4_match_of_three(500), &mut out)
        .unwrap();
    assert_eq!(out, vec![pattern(7692), pattern(7693), pattern(7694)]);
    assert_eq!(d.history_offset(), 3);

    // A distance above the size of the history is still refused (320 + 8,191 is 8,511).
    let mut d = MppcDecompressor::new(MppcKind::Rdp4);
    assert!(
        d.decompress(0x20, &rdp4_match_of_three(8300), &mut Vec::new())
            .is_err()
    );
}

/// A run of consecutive RDP 6.0 fast-path updates from Windows Server 2025, 2026-12-05 (wallpaper only), in the
/// format of `tools/rdpconnect/src/rawdump.rs`: `RDPCDUMP1`, then `u8 header, u8 compression flags, u32 LE length,
/// data` per update. Record 0 is an empty update (header 0x86) that never compressed anything. Records 1 to 9
/// carry flags 0x22 or, at records 6 and 8, 0x62 (`PACKET_AT_FRONT`): 44,087 octets in all.
const NCRUSH_RUN: &[u8] = include_bytes!("data/ncrush_win2025_20261205.bin");

fn ncrush_run() -> Vec<(u8, Vec<u8>)> {
    assert_eq!(&NCRUSH_RUN[..9], b"RDPCDUMP1");
    let mut at = 9;
    let mut records = Vec::new();
    while at < NCRUSH_RUN.len() {
        let flags = NCRUSH_RUN[at + 1];
        let len = u32::from_le_bytes(NCRUSH_RUN[at + 2..at + 6].try_into().unwrap()) as usize;
        records.push((flags, NCRUSH_RUN[at + 6..at + 6 + len].to_vec()));
        at += 6 + len;
    }
    records
}

/// The slide-back of `PACKET_AT_FRONT` in RDP 6.0. The packets of a real server that carry it (the sixth of this run,
/// at write offset 62,259, and the eighth, at 60,145) decode to the sizes the server sends uncompressed and to Bitmap
/// Updates whose every rectangle parses and applies, when the lower half of the history is the 32,768 octets that
/// ended at the write offset. MS-RDPEGDI 3.1.8.1.1 says only that the history "slides back by half"; moving the upper
/// half of the buffer down (the first reading) left a zero gap of 3,277 octets in front of the write offset, and the
/// sixth packet decoded to the right length and the wrong octets (its first match landed in the gap); so did every
/// write offset from 0 to 65,535 tried then.
#[test]
fn rdp6_at_front_packets_of_a_real_server_decode_to_bitmap_updates() {
    let records = ncrush_run();
    assert_eq!(records.len(), 10);
    let mut d = Rdp6Decompressor::new(Rdp6BitOrder::LsbFirst);
    let mut fb = Framebuffer::new(1024, 768, 16).unwrap();
    // Output length and rectangle count of records 1 to 9.
    let expect = [
        (7876, 192),
        (14206, 20),
        (13992, 23),
        (13612, 10),
        (12573, 15),
        (14136, 11),
        (13241, 13),
        (10362, 3),
        (14147, 4),
    ];
    for (i, (len, rects)) in expect.into_iter().enumerate() {
        let (flags, data) = &records[i + 1];
        assert_eq!(*flags & 0x20, 0x20);
        assert_eq!(*flags & 0x40 != 0, i == 5 || i == 7, "update {}", i + 1);
        let mut out = Vec::new();
        d.decompress(*flags, data, &mut out).unwrap();
        assert_eq!(out.len(), len, "update {}", i + 1);
        assert_eq!(
            parse_bitmap_update(&out).unwrap().len(),
            rects,
            "update {}",
            i + 1
        );
        assert_eq!(fb.apply_bitmap_update(&out).unwrap(), rects);
    }
}
