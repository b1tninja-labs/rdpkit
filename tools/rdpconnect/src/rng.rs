//! Randomness from the operating system, through `tlskit-io`.
//!
//! tlskit asks the caller for "cryptographically secure octets", and so does the `CredSSP` client (nonce, NTLM
//! challenge, session key). `tlskit_io::os::fill_random` is the source: `BCryptGenRandom` on Windows, `getrandom` on
//! Linux, `getentropy` on the BSDs and Apple targets (the last unverified by tlskit-io's own note). A target without
//! a source, or a failing call, is an error and the connection fails; nothing falls back to a constant or to a weaker
//! generator. (The earlier `PowerShell` and `/dev/urandom` code, and the `--allow-weak-random` escape, are gone.)

use std::io;

use tlskit::tls::{Random, RandomError};
use tlskit_io::os::fill_random;

/// The operating system's generator, usable both as tlskit's [`Random`] and for the `CredSSP` step's fixed-size
/// draws. Stateless: every draw is a fresh system call, so clones need no sharing.
#[derive(Clone, Default)]
pub struct SharedRng;

impl SharedRng {
    /// The operating system's generator.
    #[must_use]
    pub fn os() -> Self {
        Self
    }

    /// `N` random octets.
    ///
    /// # Errors
    /// When the system call fails (or the target has none).
    pub fn array<const N: usize>(&self) -> io::Result<[u8; N]> {
        let mut a = [0u8; N];
        fill_random(&mut a)
            .map_err(|RandomError| io::Error::other("the operating system generator failed"))?;
        Ok(a)
    }
}

impl std::fmt::Debug for SharedRng {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SharedRng(os)")
    }
}

impl Random for SharedRng {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        fill_random(out)
    }
}

/// The DTLS 1.2 engine's trait (`tlskit::tls12::Random`) cannot report a failure. A generator that fails must not
/// hand out a repeatable value, so the connection attempt ends by a panic with fixed text (the multitransport thread
/// of this tool is the only user).
impl tlskit::tls12::Random for SharedRng {
    fn fill(&mut self, out: &mut [u8]) {
        assert!(
            fill_random(out).is_ok(),
            "the operating system generator failed"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_draws_differ_and_are_not_zero() {
        let r = SharedRng::os();
        let a = r.array::<32>().unwrap();
        let b = r.array::<32>().unwrap();
        assert_ne!(a, b);
        assert_ne!(a, [0; 32]);
    }

    #[test]
    fn a_large_draw_is_served_through_the_random_trait() {
        let mut r = SharedRng::os();
        let mut big = vec![0u8; 10_000];
        r.fill(&mut big).unwrap();
        assert!(big.iter().any(|b| *b != 0));
    }
}
