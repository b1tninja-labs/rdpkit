//! A lab hook for the RDP-UDP experiments (2026-12-05): with `RDPSERVE_MTLAB=<file>` set, the server
//!
//! 1. offers `TRANSPORTTYPE_UDPFECR` in the Server Multitransport Channel Data,
//! 2. sends one Initiate Multitransport Request (reliable) with a request id and a security cookie of its own
//!    choosing, `RDPSERVE_MTLAB_COOKIE` (32 hex digits; default 16 distinct octets) and `RDPSERVE_MTLAB_ID`
//!    (hex; default `a1b2c3d4`), and
//! 3. binds a UDP socket to the address the TCP connection arrived on and appends every datagram it receives to
//!    `<file>` as `ms from len hex`.
//!
//! The cookie is a test value, never a credential. Nothing is answered on the UDP socket: the point is to see
//! what the real client's SYN holds. Off unless the variable is set.

use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::thread;
use std::time::Instant;

/// The default cookie: sixteen distinct octets.
pub const DEFAULT_COOKIE: [u8; 16] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
];

/// What the hook is asked to do.
#[derive(Clone, Debug)]
pub struct MtLab {
    /// The file the datagrams are appended to.
    pub out: PathBuf,
    /// The `securityCookie` sent in the request.
    pub cookie: [u8; 16],
    /// The `requestId` sent in the request.
    pub request_id: u32,
    /// The `flags` of the Server Multitransport Channel Data (`RDPSERVE_MTLAB_FLAGS`, hex; default `1`).
    pub flags: u32,
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok())
        .collect()
}

impl MtLab {
    /// The hook, when `RDPSERVE_MTLAB` is set.
    #[must_use]
    pub fn from_env() -> Option<Self> {
        let out = PathBuf::from(std::env::var_os("RDPSERVE_MTLAB")?);
        let cookie = std::env::var("RDPSERVE_MTLAB_COOKIE")
            .ok()
            .and_then(|s| unhex(&s))
            .and_then(|v| <[u8; 16]>::try_from(v).ok())
            .unwrap_or(DEFAULT_COOKIE);
        let request_id = std::env::var("RDPSERVE_MTLAB_ID")
            .ok()
            .and_then(|s| u32::from_str_radix(&s, 16).ok())
            .unwrap_or(0xa1b2_c3d4);
        let flags = std::env::var("RDPSERVE_MTLAB_FLAGS")
            .ok()
            .and_then(|s| u32::from_str_radix(&s, 16).ok())
            .unwrap_or(1);
        Some(Self {
            out,
            cookie,
            request_id,
            flags,
        })
    }

    /// Listen on UDP at `addr` and log every datagram, on a thread that lives as long as the process.
    ///
    /// # Errors
    /// The bind error, as text.
    pub fn listen(&self, addr: SocketAddr) -> Result<(), String> {
        let sock = UdpSocket::bind(addr).map_err(|e| format!("udp bind {addr}: {e}"))?;
        let out = self.out.clone();
        let t0 = Instant::now();
        thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = sock.recv_from(&mut buf) {
                let mut line = format!("{} {} {} ", t0.elapsed().as_millis(), from, n);
                for b in &buf[..n] {
                    let _ = write!(line, "{b:02x}");
                }
                line.push('\n');
                if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&out) {
                    let _ = f.write_all(line.as_bytes());
                }
            }
        });
        Ok(())
    }
}
