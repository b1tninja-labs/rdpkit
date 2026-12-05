//! A minimal PNG writer for the server's own picture (`--screen-png`): 8-bit RGB, no interlace, stored (uncompressed)
//! deflate blocks. It exists so a lab run can compare what a client drew with what the server believes it sent, and takes
//! no dependency. RFC 2083 (PNG) 5, 7.2, 9.2, 10 for the chunks and the `zlib` wrapper of RFC 1950.

/// The CRC-32 of PNG chunks (RFC 2083 Annex D), bitwise.
fn crc32(parts: &[&[u8]]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for part in parts {
        for &b in *part {
            c ^= u32::from(b);
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    0xEDB8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
            }
        }
    }
    !c
}

/// The Adler-32 of RFC 1950.
fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &x in data {
        a = (a + u32::from(x)) % 65_521;
        b = (b + a) % 65_521;
    }
    (b << 16) | a
}

fn chunk(out: &mut Vec<u8>, kind: [u8; 4], body: &[u8]) {
    out.extend_from_slice(&u32::try_from(body.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(&kind);
    out.extend_from_slice(body);
    out.extend_from_slice(&crc32(&[&kind, body]).to_be_bytes());
}

/// Encodes a `w` by `h` picture given as BGRX (four octets a pixel, the pattern's layout) as an RGB PNG.
///
/// # Errors
/// A description when `bgrx` is not `w * h * 4` octets or a dimension is zero.
pub fn encode_bgrx(w: u16, h: u16, bgrx: &[u8]) -> Result<Vec<u8>, String> {
    let (wu, hu) = (usize::from(w), usize::from(h));
    if wu == 0 || hu == 0 || bgrx.len() != wu * hu * 4 {
        return Err("the picture does not match its size".into());
    }
    // Scanlines: filter type 0, then R G B.
    let mut raw = Vec::with_capacity(hu * (1 + wu * 3));
    for row in bgrx.chunks_exact(wu * 4) {
        raw.push(0);
        for px in row.chunks_exact(4) {
            raw.extend_from_slice(&[px[2], px[1], px[0]]);
        }
    }
    // zlib: CMF 0x78, FLG 0x01 (no preset dictionary, check bits make it a multiple of 31), stored blocks, Adler-32.
    let mut z = vec![0x78, 0x01];
    let mut blocks = raw.chunks(65_535).peekable();
    while let Some(b) = blocks.next() {
        z.push(u8::from(blocks.peek().is_none()));
        let len = u16::try_from(b.len()).unwrap_or(u16::MAX);
        z.extend_from_slice(&len.to_le_bytes());
        z.extend_from_slice(&(!len).to_le_bytes());
        z.extend_from_slice(b);
    }
    z.extend_from_slice(&adler32(&raw).to_be_bytes());
    let mut out = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&u32::from(w).to_be_bytes());
    ihdr.extend_from_slice(&u32::from(h).to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    chunk(&mut out, *b"IHDR", &ihdr);
    chunk(&mut out, *b"IDAT", &z);
    chunk(&mut out, *b"IEND", &[]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_and_adler_known_values() {
        // The CRC-32 of "IEND" is the PNG trailer's fixed value; Adler-32 of "Wikipedia" is the RFC 1950 example's.
        assert_eq!(crc32(&[b"IEND"]), 0xAE42_6082);
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
    }

    #[test]
    fn two_by_one_picture_has_the_expected_layout() {
        // Pixels: blue (BGRX 255 0 0) and red (0 0 255).
        let png = encode_bgrx(2, 1, &[255, 0, 0, 0, 0, 0, 255, 0]).unwrap();
        assert_eq!(&png[..8], &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
        assert_eq!(&png[12..16], b"IHDR");
        assert_eq!(&png[16..24], &[0, 0, 0, 2, 0, 0, 0, 1]);
        assert_eq!(&png[24..29], &[8, 2, 0, 0, 0]);
        // IDAT: zlib header, one final stored block of 1 + 6 octets, then the filtered row R G B R G B.
        let idat = png.windows(4).position(|w| w == b"IDAT").unwrap() + 4;
        assert_eq!(&png[idat..idat + 2], &[0x78, 0x01]);
        assert_eq!(&png[idat + 2..idat + 8], &[1, 7, 0, 0xF8, 0xFF, 0]);
        assert_eq!(&png[idat + 8..idat + 14], &[0, 0, 255, 255, 0, 0]);
        assert!(png.ends_with(&[0, 0, 0, 0, b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82]));
    }

    #[test]
    fn a_wrong_size_is_refused() {
        assert!(encode_bgrx(2, 2, &[0; 8]).is_err());
        assert!(encode_bgrx(0, 1, &[]).is_err());
    }
}
