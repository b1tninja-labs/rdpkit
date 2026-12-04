//! Randomness from the operating system, std only.
//!
//! tlskit asks the caller for "cryptographically secure octets", and so does the `CredSSP` client (nonce, NTLM
//! challenge, session key). std has no generator call, so:
//!
//! * Unix reads `/dev/urandom`.
//! * Windows runs `powershell` once per pool refill and asks .NET's `RandomNumberGenerator` (which is the
//!   operating system's generator) for the octets in hex. No `unsafe`, no foreign call, no crate.
//! * Anything else, or a failure of the above, is an error. The one escape is [`Entropy::weak_lab_only`], which a
//!   command line flag must ask for by name: it keys `std`'s `RandomState` hasher, which is NOT a vetted generator
//!   (the same trick `labrun` uses for a throwaway client random).
//!
//! A failure is reported, never papered over with a constant: a failing source makes the connection fail.

use std::cell::RefCell;
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::rc::Rc;

use tlskit::tls::{Random, RandomError};

const POOL: usize = 4096;

/// Where the octets come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    Os,
    WeakLabOnly,
}

/// A pool of random octets refilled from the operating system.
pub struct Entropy {
    pool: Vec<u8>,
    pos: usize,
    source: Source,
}

impl Entropy {
    /// The operating system's generator. Nothing is read until the first draw.
    #[must_use]
    pub fn os() -> Self {
        Self {
            pool: Vec::new(),
            pos: 0,
            source: Source::Os,
        }
    }

    /// `RandomState`-keyed `SipHash` octets: NOT a vetted generator. Only for a host where [`Entropy::os`] fails
    /// and the guest is a throwaway.
    #[must_use]
    pub fn weak_lab_only() -> Self {
        Self {
            pool: Vec::new(),
            pos: 0,
            source: Source::WeakLabOnly,
        }
    }

    /// Fill `out` completely.
    ///
    /// # Errors
    /// The error of reading the operating system's generator.
    pub fn fill(&mut self, out: &mut [u8]) -> io::Result<()> {
        let mut done = 0;
        while done < out.len() {
            if self.pos >= self.pool.len() {
                self.refill()?;
            }
            let n = (out.len() - done).min(self.pool.len() - self.pos);
            out[done..done + n].copy_from_slice(&self.pool[self.pos..self.pos + n]);
            // Used octets are wiped so a later memory dump of this pool shows only what is still to be handed out.
            self.pool[self.pos..self.pos + n].fill(0);
            self.pos += n;
            done += n;
        }
        Ok(())
    }

    fn refill(&mut self) -> io::Result<()> {
        self.pool = match self.source {
            Source::Os => os_bytes(POOL)?,
            Source::WeakLabOnly => weak_bytes(POOL),
        };
        self.pos = 0;
        if self.pool.len() < POOL {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "short read from the operating system generator",
            ));
        }
        Ok(())
    }
}

#[cfg(unix)]
fn os_bytes(n: usize) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let mut v = vec![0u8; n];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut v)?;
    Ok(v)
}

#[cfg(windows)]
fn os_bytes(n: usize) -> io::Result<Vec<u8>> {
    use std::process::Command;
    // No quote characters, so no escaping question arises between std's command line and PowerShell's parser.
    let script = format!(
        "$b=New-Object byte[] {n};$r=[Security.Cryptography.RandomNumberGenerator]::Create();\
         $r.GetBytes($b);$r.Dispose();[BitConverter]::ToString($b)"
    );
    let mut last = io::Error::new(io::ErrorKind::NotFound, "no PowerShell");
    for exe in ["powershell", "pwsh"] {
        match Command::new(exe)
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
        {
            Ok(out) if out.status.success() => {
                let text = String::from_utf8_lossy(&out.stdout);
                if let Some(v) = parse_dashed_hex(text.trim()) {
                    if v.len() == n {
                        return Ok(v);
                    }
                }
                last = io::Error::new(io::ErrorKind::InvalidData, "unexpected generator output");
            }
            Ok(_) => {
                last = io::Error::other("the PowerShell generator failed");
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

#[cfg(not(any(unix, windows)))]
fn os_bytes(_n: usize) -> io::Result<Vec<u8>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "no operating system generator known for this platform",
    ))
}

/// `AB-CD-01` to octets. Used for the PowerShell output and in tests.
#[must_use]
pub fn parse_dashed_hex(s: &str) -> Option<Vec<u8>> {
    let digits: Vec<u8> = s.bytes().filter(|b| *b != b'-').collect();
    if digits.len() % 2 != 0 {
        return None;
    }
    digits
        .chunks(2)
        .map(|p| {
            let hi = char::from(p[0]).to_digit(16)?;
            let lo = char::from(p[1]).to_digit(16)?;
            u8::try_from(hi * 16 + lo).ok()
        })
        .collect()
}

fn weak_bytes(n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n);
    let mut i = 0u64;
    while out.len() < n {
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u64(i);
        out.extend_from_slice(&h.finish().to_le_bytes());
        i += 1;
    }
    out.truncate(n);
    out
}

/// A shared handle to one [`Entropy`]: tlskit takes its random source by `Box<dyn Random>`, while the `CredSSP`
/// step draws from the same pool.
#[derive(Clone)]
pub struct SharedRng(Rc<RefCell<Entropy>>);

impl SharedRng {
    /// Wraps `entropy`.
    #[must_use]
    pub fn new(entropy: Entropy) -> Self {
        Self(Rc::new(RefCell::new(entropy)))
    }

    /// `N` random octets.
    ///
    /// # Errors
    /// As [`Entropy::fill`].
    pub fn array<const N: usize>(&self) -> io::Result<[u8; N]> {
        let mut a = [0u8; N];
        self.0.borrow_mut().fill(&mut a)?;
        Ok(a)
    }
}

impl std::fmt::Debug for SharedRng {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SharedRng(<pool>)")
    }
}

impl Random for SharedRng {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        self.0.borrow_mut().fill(out).map_err(|_| RandomError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dashed_hex_parses_and_refuses_odd_input() {
        assert_eq!(parse_dashed_hex("00-FF-1a"), Some(vec![0x00, 0xff, 0x1a]));
        assert_eq!(parse_dashed_hex("0"), None);
        assert_eq!(parse_dashed_hex("zz"), None);
    }

    #[test]
    fn os_draws_differ_and_are_not_zero() {
        let mut e = Entropy::os();
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        e.fill(&mut a).unwrap();
        e.fill(&mut b).unwrap();
        assert_ne!(a, b);
        assert_ne!(a, [0; 32]);
    }

    #[test]
    fn a_draw_larger_than_the_pool_is_served() {
        let mut e = Entropy::os();
        let mut big = vec![0u8; POOL + 100];
        e.fill(&mut big).unwrap();
        assert!(big.iter().any(|b| *b != 0));
    }

    #[test]
    fn the_weak_source_is_a_separate_constructor() {
        let mut e = Entropy::weak_lab_only();
        let mut a = [0u8; 16];
        e.fill(&mut a).unwrap();
        assert_ne!(a, [0; 16]);
    }
}
