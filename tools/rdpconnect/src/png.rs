//! A PNG and a PPM writer, by hand: no image crate.
//!
//! The PNG is 8-bit RGB, no interlace, filter type 0 on every row, and the zlib stream holds *stored* (uncompressed)
//! deflate blocks, so the file is about the size of the raw pixels. That keeps the encoder to a CRC-32 (ISO 3309 as
//! PNG uses it), an Adler-32 (RFC 1950) and the chunk framing of the PNG specification; any viewer reads it.

use std::fmt::Write as _;

/// The PNG signature.
const SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];

/// The longest stored deflate block.
const STORED_MAX: usize = 65_535;

/// CRC-32 as PNG defines it (reflected, polynomial 0xEDB88320), over `parts` in sequence.
#[must_use]
pub fn crc32(parts: &[&[u8]]) -> u32 {
    let mut table = [0u32; 256];
    for (n, slot) in table.iter_mut().enumerate() {
        let mut c = u32::try_from(n).unwrap_or(0);
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        *slot = c;
    }
    let mut crc = 0xFFFF_FFFFu32;
    for part in parts {
        for &b in *part {
            crc = table[usize::from(u8::try_from((crc ^ u32::from(b)) & 0xff).unwrap_or(0))]
                ^ (crc >> 8);
        }
    }
    crc ^ 0xFFFF_FFFF
}

/// Adler-32 (RFC 1950 section 8.2).
#[must_use]
pub fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += u32::from(x);
            b += a;
        }
        a %= 65_521;
        b %= 65_521;
    }
    (b << 16) | a
}

fn chunk(out: &mut Vec<u8>, kind: [u8; 4], data: &[u8]) {
    let len = u32::try_from(data.len()).expect("a PNG chunk is below 4 GiB here");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&kind);
    out.extend_from_slice(data);
    out.extend_from_slice(&crc32(&[&kind, data]).to_be_bytes());
}

/// A zlib stream of stored blocks holding `raw`.
fn zlib_stored(raw: &[u8]) -> Vec<u8> {
    let mut z = Vec::with_capacity(raw.len() + raw.len() / STORED_MAX * 5 + 16);
    // CMF 0x78 (deflate, 32 KiB window), FLG 0x01 (check bits make the pair a multiple of 31, no dictionary).
    z.extend_from_slice(&[0x78, 0x01]);
    if raw.is_empty() {
        z.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
    }
    let mut blocks = raw.chunks(STORED_MAX).peekable();
    while let Some(b) = blocks.next() {
        z.push(u8::from(blocks.peek().is_none()));
        let len = u16::try_from(b.len()).expect("a stored block is at most 65535 octets");
        z.extend_from_slice(&len.to_le_bytes());
        z.extend_from_slice(&(!len).to_le_bytes());
        z.extend_from_slice(b);
    }
    z.extend_from_slice(&adler32(raw).to_be_bytes());
    z
}

/// An 8-bit RGB PNG of `width` x `height` pixels from RGBA octets (the alpha octet is dropped).
///
/// Returns `None` when `rgba` is not `width * height * 4` octets long, or a dimension is zero or does not fit the
/// 31 bits the PNG specification allows.
#[must_use]
pub fn encode_rgb_from_rgba(width: usize, height: usize, rgba: &[u8]) -> Option<Vec<u8>> {
    if width == 0 || height == 0 || width > 0x7fff_ffff || height > 0x7fff_ffff {
        return None;
    }
    if rgba.len() != width.checked_mul(height)?.checked_mul(4)? {
        return None;
    }
    let mut raw = Vec::with_capacity(height * (1 + width * 3));
    for row in rgba.chunks_exact(width * 4) {
        raw.push(0); // filter type None
        for px in row.chunks_exact(4) {
            raw.extend_from_slice(&px[..3]);
        }
    }
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&u32::try_from(width).ok()?.to_be_bytes());
    ihdr.extend_from_slice(&u32::try_from(height).ok()?.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]); // 8 bits, truecolour, deflate, filter method 0, no interlace
    let mut out = Vec::new();
    out.extend_from_slice(&SIGNATURE);
    chunk(&mut out, *b"IHDR", &ihdr);
    chunk(&mut out, *b"IDAT", &zlib_stored(&raw));
    chunk(&mut out, *b"IEND", &[]);
    Some(out)
}

/// A binary PPM (`P6`) from RGBA octets, or `None` for a length mismatch.
#[must_use]
pub fn encode_ppm_from_rgba(width: usize, height: usize, rgba: &[u8]) -> Option<Vec<u8>> {
    if rgba.len() != width.checked_mul(height)?.checked_mul(4)? {
        return None;
    }
    let mut head = String::new();
    let _ = write!(head, "P6\n{width} {height}\n255\n");
    let mut ppm = head.into_bytes();
    ppm.reserve(width * height * 3);
    for px in rgba.chunks_exact(4) {
        ppm.extend_from_slice(&px[..3]);
    }
    Some(ppm)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_the_check_value() {
        // The standard CRC-32 check value for "123456789".
        assert_eq!(crc32(&[b"123456789"]), 0xCBF4_3926);
        assert_eq!(crc32(&[b"1234", b"56789"]), 0xCBF4_3926);
        assert_eq!(crc32(&[]), 0);
    }

    #[test]
    fn adler32_matches_rfc_examples() {
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
        assert_eq!(adler32(b""), 1);
        // Longer than one 5552-octet run, so the modulo between runs is exercised.
        let long = vec![0xffu8; 100_000];
        let (mut a, mut b) = (1u64, 0u64);
        for &x in &long {
            a = (a + u64::from(x)) % 65_521;
            b = (b + a) % 65_521;
        }
        assert_eq!(u64::from(adler32(&long)), (b << 16) | a);
    }

    /// Reads back what `encode_rgb_from_rgba` wrote, as a conforming reader of stored blocks would.
    fn decode_stored(png: &[u8]) -> (u32, u32, Vec<u8>) {
        assert_eq!(&png[..8], &SIGNATURE);
        let mut pos = 8;
        let (mut w, mut h) = (0, 0);
        let mut idat = Vec::new();
        let mut saw_iend = false;
        while pos < png.len() {
            let len = u32::from_be_bytes(png[pos..pos + 4].try_into().unwrap()) as usize;
            let kind: [u8; 4] = png[pos + 4..pos + 8].try_into().unwrap();
            let data = &png[pos + 8..pos + 8 + len];
            let crc = u32::from_be_bytes(png[pos + 8 + len..pos + 12 + len].try_into().unwrap());
            assert_eq!(crc, crc32(&[&kind, data]), "chunk CRC");
            match &kind {
                b"IHDR" => {
                    w = u32::from_be_bytes(data[..4].try_into().unwrap());
                    h = u32::from_be_bytes(data[4..8].try_into().unwrap());
                    assert_eq!(&data[8..], &[8, 2, 0, 0, 0]);
                }
                b"IDAT" => idat.extend_from_slice(data),
                b"IEND" => saw_iend = true,
                _ => panic!("unexpected chunk"),
            }
            pos += 12 + len;
        }
        assert!(saw_iend);
        assert_eq!(((u16::from(idat[0]) << 8) | u16::from(idat[1])) % 31, 0);
        let mut raw = Vec::new();
        let mut p = 2;
        loop {
            let last = idat[p] & 1 == 1;
            assert_eq!(idat[p] & 0b110, 0, "stored block");
            let len = usize::from(u16::from_le_bytes([idat[p + 1], idat[p + 2]]));
            let nlen = u16::from_le_bytes([idat[p + 3], idat[p + 4]]);
            assert_eq!(nlen, !u16::try_from(len).unwrap());
            raw.extend_from_slice(&idat[p + 5..p + 5 + len]);
            p += 5 + len;
            if last {
                break;
            }
        }
        assert_eq!(
            u32::from_be_bytes(idat[p..p + 4].try_into().unwrap()),
            adler32(&raw)
        );
        assert_eq!(p + 4, idat.len());
        (w, h, raw)
    }

    #[test]
    fn a_small_image_round_trips() {
        let rgba = [
            255, 0, 0, 255, 0, 255, 0, 255, // red, green
            0, 0, 255, 255, 9, 8, 7, 0, // blue, a pixel with alpha 0 (dropped)
        ];
        let png = encode_rgb_from_rgba(2, 2, &rgba).unwrap();
        let (w, h, raw) = decode_stored(&png);
        assert_eq!((w, h), (2, 2));
        assert_eq!(raw, vec![0, 255, 0, 0, 0, 255, 0, 0, 0, 0, 255, 9, 8, 7]);
    }

    #[test]
    fn an_image_larger_than_one_stored_block_round_trips() {
        let (w, h) = (300usize, 300usize);
        let rgba: Vec<u8> = (0..w * h * 4)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let png = encode_rgb_from_rgba(w, h, &rgba).unwrap();
        let (rw, rh, raw) = decode_stored(&png);
        assert_eq!((rw as usize, rh as usize), (w, h));
        assert!(raw.len() > STORED_MAX);
        assert_eq!(raw.len(), h * (1 + w * 3));
        for (y, row) in raw.chunks(1 + w * 3).enumerate() {
            assert_eq!(row[0], 0);
            for x in 0..w {
                let src = (y * w + x) * 4;
                assert_eq!(&row[1 + x * 3..4 + x * 3], &rgba[src..src + 3]);
            }
        }
    }

    #[test]
    fn bad_dimensions_are_refused() {
        assert!(encode_rgb_from_rgba(0, 1, &[]).is_none());
        assert!(encode_rgb_from_rgba(1, 1, &[0; 3]).is_none());
        assert!(encode_ppm_from_rgba(1, 1, &[0; 5]).is_none());
    }

    #[test]
    fn ppm_has_the_header_and_drops_alpha() {
        let ppm = encode_ppm_from_rgba(2, 1, &[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        assert_eq!(ppm, b"P6\n2 1\n255\n\x01\x02\x03\x05\x06\x07");
    }
}
