//! An opt-in dump of the compressed fast-path updates a server sends (octets only, no interpretation).
//!
//! Made to reverse a bulk compression stream against the specification: the file holds, per fast-path
//! update that carries a `compressionFlags` octet, the update header octet, the flags and the data, in
//! arrival order (bulk history depends on the order). It holds whatever the server sent, so it may hold
//! screen content: write it outside the repository and treat it as the capture it is.
//!
//! Format: the magic `RDPCDUMP1`, then per update `u8 header, u8 compression flags, u32 LE length, data`.
//!
//! Wiring (not on by default; the caller of [`RawTap::from_env`] owns the decision): feed every chunk of
//! plain octets read from the link to [`RawTap::feed`]. It follows the TPKT and fast-path framing itself
//! and ignores encrypted fast-path frames (Standard RDP Security), so it works for a TLS session.

use std::fs::{File, OpenOptions};
use std::io::Write;

/// The environment variable that names the dump file; the file must not exist.
pub const ENV_RAW_DUMP: &str = "RDPCONNECT_RAW_DUMP";

/// Splits the plain stream into frames and writes the compressed fast-path updates.
#[derive(Debug)]
pub struct RawTap {
    file: File,
    pending: Vec<u8>,
    written: usize,
}

impl RawTap {
    /// A tap writing to `path`, which must not exist.
    ///
    /// # Errors
    ///
    /// The `io::Error` of creating the file.
    pub fn create(path: &str) -> std::io::Result<Self> {
        let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
        file.write_all(b"RDPCDUMP1")?;
        Ok(Self {
            file,
            pending: Vec::new(),
            written: 0,
        })
    }

    /// A tap when [`ENV_RAW_DUMP`] is set and the file can be created.
    #[must_use]
    pub fn from_env() -> Option<Self> {
        let path = std::env::var(ENV_RAW_DUMP).ok()?;
        Self::create(&path).ok()
    }

    /// How many updates have been written.
    #[must_use]
    pub fn written(&self) -> usize {
        self.written
    }

    /// Feed plain octets as they arrive from the link.
    pub fn feed(&mut self, bytes: &[u8]) {
        self.pending.extend_from_slice(bytes);
        while let Some((total, hdr)) = frame(&self.pending) {
            if self.pending.len() < total {
                break;
            }
            let frame: Vec<u8> = self.pending.drain(..total).collect();
            if frame[0] & 0xC3 == 0 {
                self.updates(&frame[hdr..]);
            }
        }
    }

    fn updates(&mut self, mut body: &[u8]) {
        while body.len() >= 3 {
            let header = body[0];
            let mut at = 1;
            let flags = if (header >> 6) & 2 != 0 {
                at += 1;
                body[1]
            } else {
                0xFF
            };
            if body.len() < at + 2 {
                return;
            }
            let size = usize::from(u16::from_le_bytes([body[at], body[at + 1]]));
            at += 2;
            if body.len() < at + size {
                return;
            }
            if flags != 0xFF {
                let mut rec = vec![header, flags];
                rec.extend_from_slice(&u32::try_from(size).unwrap_or(0).to_le_bytes());
                rec.extend_from_slice(&body[at..at + size]);
                if self.file.write_all(&rec).is_ok() {
                    self.written += 1;
                }
            }
            body = &body[at + size..];
        }
    }
}

/// The length of the frame at the head of `b` and the length of its header, when known.
fn frame(b: &[u8]) -> Option<(usize, usize)> {
    let first = *b.first()?;
    if first == 3 {
        let len = usize::from(u16::from_be_bytes([*b.get(2)?, *b.get(3)?]));
        return Some((len.max(4), 4));
    }
    let l1 = *b.get(1)?;
    if l1 & 0x80 != 0 {
        let len = (usize::from(l1 & 0x7F) << 8) | usize::from(*b.get(2)?);
        Some((len.max(3), 3))
    } else {
        Some((usize::from(l1).max(2), 2))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_lengths_are_read_from_both_headers() {
        assert_eq!(frame(&[0x03, 0, 0, 9, 1]), Some((9, 4)));
        assert_eq!(frame(&[0x00, 0x05, 1]), Some((5, 2)));
        assert_eq!(frame(&[0x00, 0x81, 0x02, 1]), Some((0x102, 3)));
        assert_eq!(frame(&[0x00]), None);
    }
}
