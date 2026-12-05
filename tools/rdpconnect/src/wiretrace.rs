//! An opt-in, redacted trace of the wire (`--wire-trace`): the TLS record framing in both directions and the
//! structure of every `CredSSP` `TSRequest` with the contents elided.
//!
//! What is written: the direction, a millisecond offset, the TLS record type, version and length (record headers
//! are plaintext on the wire), and, for a decrypted `TSRequest`, its DER skeleton: tags, lengths, INTEGER values
//! (the version, an `errorCode`), the OBJECT IDENTIFIERs of the SPNEGO mechanisms, and for an NTLM message its type,
//! flag word and the length and offset of each field. What is never written: an octet of an OCTET STRING or of a
//! TLS record body, so no NTLM response, hash, session key, sealed public key, nonce, server challenge or password
//! reaches the file. The only caller-visible text is built here from lengths and small integers.

use std::time::Instant;

/// The collected lines and the per-direction record parsers.
pub struct WireLog {
    start: Instant,
    lines: Vec<String>,
    rx: Vec<u8>,
    tx: Vec<u8>,
}

impl Default for WireLog {
    fn default() -> Self {
        Self::new()
    }
}

impl WireLog {
    /// An empty log; offsets count from now.
    #[must_use]
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
            lines: Vec::new(),
            rx: Vec::new(),
            tx: Vec::new(),
        }
    }

    fn stamp(&self) -> u128 {
        self.start.elapsed().as_millis()
    }

    /// A free-form line (static text and numbers only).
    pub fn note(&mut self, text: &str) {
        let t = self.stamp();
        self.lines.push(format!("{t:>6} ms  {text}"));
    }

    /// Octets read from (`true`) or written to (`false`) the socket.
    pub fn bytes(&mut self, incoming: bool, data: &[u8]) {
        let (label, mut pending) = if incoming {
            ("<-", std::mem::take(&mut self.rx))
        } else {
            ("->", std::mem::take(&mut self.tx))
        };
        pending.extend_from_slice(data);
        let t = self.stamp();
        self.lines
            .push(format!("{t:>6} ms  {label} socket {} octets", data.len()));
        loop {
            if pending.len() < 5 {
                break;
            }
            let len = usize::from(u16::from_be_bytes([pending[3], pending[4]]));
            if pending.len() < 5 + len {
                break;
            }
            let ty = pending[0];
            let ver = u16::from_be_bytes([pending[1], pending[2]]);
            self.lines.push(format!(
                "{t:>6} ms  {label} record type {ty} ({}) version {ver:#06x} length {len}",
                record_type_name(ty)
            ));
            pending.drain(..5 + len);
        }
        if incoming {
            self.rx = pending;
        } else {
            self.tx = pending;
        }
    }

    /// The skeleton of a `TSRequest` sent (`true`) or received.
    pub fn ts_request(&mut self, sent: bool, der: &[u8]) {
        let label = if sent { "->" } else { "<-" };
        let t = self.stamp();
        self.lines
            .push(format!("{t:>6} ms  {label} TSRequest {} octets", der.len()));
        for l in describe_der(der) {
            self.lines.push(format!("                {l}"));
        }
    }

    /// The lines, one per entry.
    #[must_use]
    pub fn lines(&self) -> &[String] {
        &self.lines
    }
}

fn record_type_name(t: u8) -> &'static str {
    match t {
        20 => "change_cipher_spec",
        21 => "alert",
        22 => "handshake",
        23 => "application_data",
        _ => "unknown",
    }
}

fn read_tlv(buf: &[u8]) -> Option<(u8, usize, &[u8], &[u8])> {
    let (&tag, rest) = buf.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let len = rest[..n]
            .iter()
            .fold(0usize, |a, &b| (a << 8) | usize::from(b));
        (len, &rest[n..])
    };
    if rest.len() < len {
        return None;
    }
    let hdr = buf.len() - rest.len();
    Some((tag, hdr, &rest[..len], &rest[len..]))
}

/// The DER skeleton of `buf`, one line per element, contents elided (see the module text).
#[must_use]
pub fn describe_der(buf: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    walk(buf, 0, &mut out);
    out
}

fn walk(mut buf: &[u8], depth: usize, out: &mut Vec<String>) {
    let pad = "  ".repeat(depth);
    if depth > 16 {
        out.push(format!("{pad}..."));
        return;
    }
    while !buf.is_empty() {
        let Some((tag, hdr, body, rest)) = read_tlv(buf) else {
            out.push(format!("{pad}malformed DER, {} octets left", buf.len()));
            return;
        };
        let total = hdr + body.len();
        let kind = match tag {
            0x30 => "SEQUENCE".to_string(),
            0x02 => "INTEGER".to_string(),
            0x04 => "OCTET STRING".to_string(),
            0x06 => "OID".to_string(),
            0x0a => "ENUMERATED".to_string(),
            0x60 => "APPLICATION 0".to_string(),
            t if t & 0xe0 == 0xa0 => format!("[{}]", t & 0x1f),
            t => format!("tag {t:#04x}"),
        };
        match tag {
            0x02 | 0x0a if body.len() <= 8 => {
                let mut v: i64 = if body.first().is_some_and(|b| b & 0x80 != 0) {
                    -1
                } else {
                    0
                };
                for &b in body {
                    v = (v << 8) | i64::from(b);
                }
                out.push(format!("{pad}{kind} len {} = {v} ({v:#x})", body.len()));
            }
            0x06 => {
                out.push(format!("{pad}{kind} len {} {}", body.len(), hex(body)));
            }
            0x04 => {
                out.push(format!("{pad}{kind} len {total} (contents elided)"));
                describe_octets(body, depth + 1, out);
            }
            _ if tag == 0x30 || tag == 0x60 || tag & 0xe0 == 0xa0 => {
                out.push(format!("{pad}{kind} len {}", body.len()));
                walk(body, depth + 1, out);
            }
            _ => out.push(format!("{pad}{kind} len {}", body.len())),
        }
        buf = rest;
    }
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// An OCTET STRING may carry an NTLM message or a nested SPNEGO token: describe the shape, never the contents.
fn describe_octets(body: &[u8], depth: usize, out: &mut Vec<String>) {
    let pad = "  ".repeat(depth);
    if body.starts_with(b"NTLMSSP\0") {
        for l in describe_ntlm(body) {
            out.push(format!("{pad}{l}"));
        }
    } else if matches!(body.first(), Some(0x60 | 0xa0 | 0xa1)) && read_tlv(body).is_some() {
        walk(body, depth, out);
    }
}

/// NTLM message type, flag word and every security buffer's length and offset; nothing of their contents.
#[must_use]
pub fn describe_ntlm(m: &[u8]) -> Vec<String> {
    let u16at = |o: usize| m.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let u32at = |o: usize| {
        m.get(o..o + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let field = |name: &str, o: usize| -> String {
        match (u16at(o), u16at(o + 4 - 2), u32at(o + 4)) {
            (Some(len), Some(max), Some(off)) => {
                format!("  {name}: len {len} max {max} offset {off}")
            }
            _ => format!("  {name}: truncated"),
        }
    };
    let Some(ty) = u32at(8) else {
        return vec!["NTLMSSP truncated".into()];
    };
    let mut v = vec![format!("NTLMSSP message type {ty}, {} octets", m.len())];
    match ty {
        1 => {
            if let Some(f) = u32at(12) {
                v.push(format!("  flags {f:#010x}"));
            }
            v.push(field("domain", 16));
            v.push(field("workstation", 24));
            v.push(format!("  version field present: {}", m.len() >= 40));
        }
        2 => {
            v.push(field("target name", 12));
            if let Some(f) = u32at(20) {
                v.push(format!("  flags {f:#010x}"));
            }
            v.push(field("target info", 40));
        }
        3 => {
            for (n, o) in [
                ("lm response", 12),
                ("nt response", 20),
                ("domain", 28),
                ("user", 36),
                ("workstation", 44),
                ("session key", 52),
            ] {
                v.push(field(n, o));
            }
            if let Some(f) = u32at(60) {
                v.push(format!("  flags {f:#010x}"));
            }
            v.push(format!(
                "  header octets up to the payload: MIC present {}",
                m.len() >= 88
            ));
        }
        _ => {}
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tsrequest_shows_its_skeleton_and_none_of_its_octets() {
        // SEQUENCE { [0] INTEGER 6, [2] OCTET STRING "secret-octets", [4] INTEGER -1 }
        const SECRET_LEN: u8 = 13;
        let secret = b"secret-octets";
        assert_eq!(secret.len(), usize::from(SECRET_LEN));
        let mut body = vec![0xa0, 3, 0x02, 1, 6, 0xa2, 2 + SECRET_LEN, 0x04, SECRET_LEN];
        body.extend_from_slice(secret);
        body.extend_from_slice(&[0xa4, 3, 0x02, 1, 0xff]);
        let mut der = vec![0x30, u8::try_from(body.len()).unwrap()];
        der.extend(body);
        let text = describe_der(&der).join("\n");
        assert!(text.contains("INTEGER len 1 = 6"), "{text}");
        assert!(text.contains("= -1"), "{text}");
        assert!(text.contains("contents elided"), "{text}");
        assert!(!text.contains("secret"), "{text}");
        assert!(!text.contains(&hex(secret)), "{text}");
    }

    #[test]
    fn an_ntlm_message_shows_type_flags_and_lengths_only() {
        let mut m = b"NTLMSSP\0".to_vec();
        m.extend_from_slice(&1u32.to_le_bytes());
        m.extend_from_slice(&0xe208_8297u32.to_le_bytes());
        m.extend_from_slice(&[0; 16]);
        let lines = describe_ntlm(&m).join("\n");
        assert!(lines.contains("message type 1"), "{lines}");
        assert!(lines.contains("flags 0xe2088297"), "{lines}");
        assert!(lines.contains("domain: len 0 max 0 offset 0"), "{lines}");
    }

    #[test]
    fn records_are_framed_across_reads_and_bodies_are_not_logged() {
        let mut log = WireLog::new();
        let rec = [23u8, 3, 3, 0, 4, 0xde, 0xad, 0xbe, 0xef];
        log.bytes(false, &rec[..3]);
        log.bytes(false, &rec[3..]);
        let text = log.lines().join("\n");
        assert!(
            text.contains("record type 23 (application_data) version 0x0303 length 4"),
            "{text}"
        );
        assert!(!text.to_lowercase().contains("dead"), "{text}");
    }
}
