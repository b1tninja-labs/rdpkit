//! A sans-I/O Kerberos 5 client: the pieces `CredSSP` needs to authenticate with a ticket instead of
//! NTLM.
//!
//! Layers, each usable without the next:
//!
//! * [`crypto`]: AES-128 and AES-256 (block functions, CBC with ciphertext stealing), PBKDF2 with
//!   HMAC-SHA-1, `n-fold`, the RFC 3961 simplified-profile key derivation (`DK`), the RFC 3962
//!   encryption types 17 and 18, and RC4-HMAC (RFC 4757, type 23), all by hand. Not constant time
//!   in the block cipher; the MAC comparisons are.
//! * DER messages of RFC 4120 Appendix A: [`KdcReq`], [`KdcRep`], [`EncKdcRepPart`], [`Ticket`],
//!   [`ApReq`], [`Authenticator`], [`ApRep`], [`EncApRepPart`], [`KrbError`] and the pre-
//!   authentication payloads. Decoding is strict DER (definite minimal lengths, field order, no
//!   repeats), bounded, and never panics.
//! * The client exchanges: [`AsClient`] (AS-REQ, KRB-ERROR with pre-authentication hints, AS-REP),
//!   [`build_tgs_req`] and [`process_tgs_rep`], [`build_ap_req`] and [`process_ap_rep`], with the
//!   GSS-API framing and the RFC 4121 authenticator checksum.
//! * [`GssContext`]: RFC 4121 per-message tokens (MIC and Wrap) over the AES encryption types, and
//!   the RFC 4757 section 7 tokens (with the verified errata) over RC4-HMAC session keys.
//!
//! Time, nonces and confounders are inputs; nothing here reads a clock or a random source.
//!
//! Secrets: [`EncryptionKey`], [`ClientSecret`] and every struct that holds one print
//! `<redacted>` for the key and are wiped on drop (best effort, as in `credssp`). The module's only
//! error type is the crate's [`Error`], whose payloads are `&'static str`, so no error path can
//! carry a password or a key.
//!
//! [`AsExchange`] and [`TgsExchange`] drive those messages across realms: client referrals
//! (`KDC_ERR_WRONG_REALM`) and server referrals (RFC 6806), the move to TCP on
//! `KRB_ERR_RESPONSE_TOO_BIG` ([`KdcTransport`], [`tcp_frame`]) and a bounded clock correction
//! ([`ClockOffset`]). They say what to send where; the caller sends it.
//!
//! Not here: sockets, KDC discovery, MS-KKDCP, PKINIT, FAST, delegation (KRB-CRED), the server
//! side of the KDC exchanges, and any retry of an AP exchange: there a `KRB-ERROR` is decoded and
//! classified ([`KrbError::classify`]) and the caller decides. See `docs/notes/kerberos.md` and
//! `docs/notes/kerberos-interop.md`.
//!
//! # Clock skew recovery
//!
//! After `KRB_AP_ERR_SKEW` with skew-recovery data ([`KrbError::skew_retry_time`]) the client
//! may rebuild the authenticator once with the time of the error (MS-KILE 3.2.5.8). That time
//! is unauthenticated. The retry is the caller's to make and to bound: take the time with
//! [`KrbError::skew_retry_time_within`] against your own clock, allow one retry per attempt with a
//! [`RetryGuard`], and do not feed the retried time back as a new reference for anything else.
//!
//! # Policy points
//!
//! Where a decision rests on data nobody authenticated, the module offers a policy rather than a
//! silent default: [`AsPolicy`] (canonical names and realms, which encryption types a `KRB-ERROR`
//! hint may pick, the PBKDF2 iteration cap), [`AsClient::process_as_rep_with`] (a caller's check of
//! the opened grant), and the case fold of names ([`names_eq`]), which is an unverified reading of
//! MS-KILE 3.1.5.7.
//!
//! # Account lockout
//!
//! A pre-authenticated AS-REQ built from a wrong password or a wrong salt makes a Windows KDC answer
//! `KDC_ERR_PREAUTH_FAILED` and is recalled (not read in any specification here) to count as a bad
//! password attempt toward account lockout. Nothing in this module retries: do not resend a failed
//! pre-authentication with the same secret, do not loop over guessed salts or encryption types, and
//! treat [`ErrorKind::PreauthFailed`] as final until the user has supplied a different secret.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::Error;
use crate::credssp::crypto::{hmac_md5, md4, md5, rc4};
use crate::credssp::{Reader, tlv};

/// Largest message or encrypted blob this module decodes or produces, in octets.
pub const MAX_MESSAGE: usize = 1 << 20;
/// Most elements accepted in any one `SEQUENCE OF`.
const MAX_ELEMENTS: usize = 64;
/// Longest `KerberosString` accepted, in octets.
const MAX_STRING: usize = 1024;
/// Most iterations of PBKDF2 this client will run. RFC 3962 4 says a limit, if any, SHOULD be at
/// least 50 000.
pub const MAX_S2K_ITERATIONS: u32 = 1_000_000;

/// `etype` 17, RFC 3962 7.
pub const ETYPE_AES128_CTS_HMAC_SHA1_96: i32 = 17;
/// `etype` 18, RFC 3962 7.
pub const ETYPE_AES256_CTS_HMAC_SHA1_96: i32 = 18;
/// `etype` 23, RFC 4757 5.
pub const ETYPE_RC4_HMAC: i32 = 23;

/// Checksum type of `hmac-sha1-96-aes128`, RFC 3962 7.
pub const CKSUM_HMAC_SHA1_96_AES128: i32 = 15;
/// Checksum type of `hmac-sha1-96-aes256`, RFC 3962 7.
pub const CKSUM_HMAC_SHA1_96_AES256: i32 = 16;
/// `KERB_CHECKSUM_HMAC_MD5`, RFC 4757 4.
pub const CKSUM_HMAC_MD5: i32 = -138;
/// The GSS-API authenticator checksum type, RFC 4121 4.1.1.
pub const CKSUM_GSS: i32 = 0x8003;

/// Key usage numbers, RFC 4120 7.5.1 and RFC 4121 2.
pub mod usage {
    /// AS-REQ `PA-ENC-TIMESTAMP`.
    pub const AS_REQ_PA_ENC_TIMESTAMP: u32 = 1;
    /// The encrypted part of a ticket, under the service key (RFC 4120 5.3).
    pub const TICKET: u32 = 2;
    /// AS-REP encrypted part, under the client key.
    pub const AS_REP_ENC_PART: u32 = 3;
    /// TGS-REQ `PA-TGS-REQ` authenticator checksum, under the TGS session key.
    pub const TGS_REQ_AUTH_CKSUM: u32 = 6;
    /// TGS-REQ `PA-TGS-REQ` authenticator, under the TGS session key.
    pub const TGS_REQ_AUTH: u32 = 7;
    /// TGS-REP encrypted part, under the TGS session key.
    pub const TGS_REP_ENC_PART_SESSION: u32 = 8;
    /// TGS-REP encrypted part, under the authenticator subkey.
    pub const TGS_REP_ENC_PART_SUBKEY: u32 = 9;
    /// AP-REQ authenticator, under the application session key.
    pub const AP_REQ_AUTH: u32 = 11;
    /// AP-REP encrypted part.
    pub const AP_REP_ENC_PART: u32 = 12;
    /// RFC 4121 `KG-USAGE-ACCEPTOR-SEAL`.
    pub const ACCEPTOR_SEAL: u32 = 22;
    /// RFC 4121 `KG-USAGE-ACCEPTOR-SIGN`.
    pub const ACCEPTOR_SIGN: u32 = 23;
    /// RFC 4121 `KG-USAGE-INITIATOR-SEAL`.
    pub const INITIATOR_SEAL: u32 = 24;
    /// RFC 4121 `KG-USAGE-INITIATOR-SIGN`.
    pub const INITIATOR_SIGN: u32 = 25;
}

fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = 0;
    }
    core::hint::black_box(&*buf);
}

/// Equality without an early exit.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    core::hint::black_box(diff) == 0
}

/// Octets that are wiped when dropped. Private scratch for derived keys.
struct Scratch(Vec<u8>);

impl Drop for Scratch {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// The encoded fields of a message that may hold a key; each is wiped when dropped.
struct Wiping(Vec<Vec<u8>>);

impl Drop for Wiping {
    fn drop(&mut self) {
        for p in &mut self.0 {
            wipe(p);
        }
    }
}

impl core::ops::Deref for Wiping {
    type Target = Vec<Vec<u8>>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl core::ops::DerefMut for Wiping {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

// ---------------------------------------------------------------------------------------------
// Crypto
// ---------------------------------------------------------------------------------------------

/// The primitives under the encryption types. Public so the vectors can be checked from outside.
pub mod crypto {
    use alloc::vec::Vec;

    use super::{Scratch, wipe};
    use crate::Error;
    use crate::security::hmac_sha1;

    const fn xtime(x: u8) -> u8 {
        (x << 1) ^ if x & 0x80 != 0 { 0x1b } else { 0 }
    }

    /// GF(2^8) multiplication modulo x^8 + x^4 + x^3 + x + 1 (FIPS 197 4.2).
    const fn gmul(mut a: u8, mut b: u8) -> u8 {
        let mut p = 0u8;
        let mut i = 0;
        while i < 8 {
            if b & 1 != 0 {
                p ^= a;
            }
            a = xtime(a);
            b >>= 1;
            i += 1;
        }
        p
    }

    /// The S-box, built from the field inverse and the affine map instead of typed in, so a typo
    /// cannot hide in a table. The tests check the whole cipher against RFC 3962 vectors.
    #[allow(clippy::cast_possible_truncation)] // x < 256 by the loop bound
    const fn build_sbox() -> [u8; 256] {
        let mut sbox = [0u8; 256];
        let mut x = 0usize;
        while x < 256 {
            // Inverse by exponentiation: a^254 in GF(2^8); 0 maps to 0.
            let a = x as u8;
            let mut inv = 1u8;
            let mut base = a;
            let mut e = 254u32;
            while e > 0 {
                if e & 1 != 0 {
                    inv = gmul(inv, base);
                }
                base = gmul(base, base);
                e >>= 1;
            }
            if a == 0 {
                inv = 0;
            }
            let s = inv
                ^ inv.rotate_left(1)
                ^ inv.rotate_left(2)
                ^ inv.rotate_left(3)
                ^ inv.rotate_left(4)
                ^ 0x63;
            sbox[x] = s;
            x += 1;
        }
        sbox
    }

    #[allow(clippy::cast_possible_truncation)] // i < 256 by the loop bound
    const fn invert(sbox: &[u8; 256]) -> [u8; 256] {
        let mut inv = [0u8; 256];
        let mut i = 0usize;
        while i < 256 {
            inv[sbox[i] as usize] = i as u8;
            i += 1;
        }
        inv
    }

    static SBOX: [u8; 256] = build_sbox();
    static INV_SBOX: [u8; 256] = invert(&build_sbox());

    /// AES with a 128-bit or 256-bit key (FIPS 197). Table lookups: not constant time.
    #[derive(Clone)]
    pub struct Aes {
        round_keys: [[u8; 16]; 15],
        rounds: usize,
    }

    impl core::fmt::Debug for Aes {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("Aes(<redacted>)")
        }
    }

    impl Drop for Aes {
        fn drop(&mut self) {
            for k in &mut self.round_keys {
                wipe(k);
            }
        }
    }

    fn sub_word(w: [u8; 4]) -> [u8; 4] {
        w.map(|b| SBOX[usize::from(b)])
    }

    impl Aes {
        /// Expand `key`.
        ///
        /// # Errors
        ///
        /// [`Error::Invalid`] unless `key` is 16 or 32 octets.
        pub fn new(key: &[u8]) -> Result<Self, Error> {
            let nk = match key.len() {
                16 => 4,
                32 => 8,
                _ => return Err(Error::Invalid("AES key length")),
            };
            let rounds = nk + 6;
            let total = 4 * (rounds + 1);
            let mut w: Vec<[u8; 4]> = Vec::with_capacity(total);
            for c in key.chunks_exact(4) {
                w.push([c[0], c[1], c[2], c[3]]);
            }
            let mut rcon = 1u8;
            for i in nk..total {
                let mut t = w[i - 1];
                if i % nk == 0 {
                    t = sub_word([t[1], t[2], t[3], t[0]]);
                    t[0] ^= rcon;
                    rcon = xtime(rcon);
                } else if nk > 6 && i % nk == 4 {
                    t = sub_word(t);
                }
                let p = w[i - nk];
                w.push([p[0] ^ t[0], p[1] ^ t[1], p[2] ^ t[2], p[3] ^ t[3]]);
            }
            let mut round_keys = [[0u8; 16]; 15];
            for (r, rk) in round_keys.iter_mut().enumerate().take(rounds + 1) {
                for c in 0..4 {
                    rk[4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
                }
            }
            for word in &mut w {
                wipe(word);
            }
            Ok(Self { round_keys, rounds })
        }

        fn add_round_key(state: &mut [u8; 16], rk: &[u8; 16]) {
            for (s, k) in state.iter_mut().zip(rk) {
                *s ^= k;
            }
        }

        /// Encrypt one block.
        #[must_use]
        pub fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
            let mut s = *block;
            Self::add_round_key(&mut s, &self.round_keys[0]);
            for round in 1..=self.rounds {
                for b in &mut s {
                    *b = SBOX[usize::from(*b)];
                }
                // ShiftRows: row r of column c comes from column c + r.
                let t = s;
                for c in 0..4 {
                    for r in 0..4 {
                        s[4 * c + r] = t[4 * ((c + r) % 4) + r];
                    }
                }
                if round != self.rounds {
                    for c in 0..4 {
                        let col = [s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]];
                        s[4 * c] = xtime(col[0]) ^ (xtime(col[1]) ^ col[1]) ^ col[2] ^ col[3];
                        s[4 * c + 1] = col[0] ^ xtime(col[1]) ^ (xtime(col[2]) ^ col[2]) ^ col[3];
                        s[4 * c + 2] = col[0] ^ col[1] ^ xtime(col[2]) ^ (xtime(col[3]) ^ col[3]);
                        s[4 * c + 3] = (xtime(col[0]) ^ col[0]) ^ col[1] ^ col[2] ^ xtime(col[3]);
                    }
                }
                Self::add_round_key(&mut s, &self.round_keys[round]);
            }
            s
        }

        /// Decrypt one block.
        #[must_use]
        pub fn decrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
            let mut s = *block;
            Self::add_round_key(&mut s, &self.round_keys[self.rounds]);
            for round in (0..self.rounds).rev() {
                let t = s;
                for c in 0..4 {
                    for r in 0..4 {
                        s[4 * ((c + r) % 4) + r] = t[4 * c + r];
                    }
                }
                for b in &mut s {
                    *b = INV_SBOX[usize::from(*b)];
                }
                Self::add_round_key(&mut s, &self.round_keys[round]);
                if round != 0 {
                    for c in 0..4 {
                        let a = [s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]];
                        for r in 0..4 {
                            s[4 * c + r] = gmul(a[r], 14)
                                ^ gmul(a[(r + 1) % 4], 11)
                                ^ gmul(a[(r + 2) % 4], 13)
                                ^ gmul(a[(r + 3) % 4], 9);
                        }
                    }
                }
            }
            s
        }
    }

    fn xor16(a: &[u8], b: &[u8; 16]) -> [u8; 16] {
        let mut out = [0u8; 16];
        for i in 0..16 {
            out[i] = a[i] ^ b[i];
        }
        out
    }

    /// AES-CBC with ciphertext stealing and a zero initial vector (RFC 3962 5; the layout is the
    /// one of RFC 2040 CTS with the last two blocks swapped). `data` must be at least one block.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a bad key length or for input shorter than 16 octets.
    pub fn cts_encrypt(key: &[u8], data: &[u8]) -> Result<Vec<u8>, Error> {
        let aes = Aes::new(key)?;
        if data.len() < 16 {
            return Err(Error::Invalid("CTS input shorter than a block"));
        }
        if data.len() == 16 {
            let mut b = [0u8; 16];
            b.copy_from_slice(data);
            return Ok(aes.encrypt_block(&b).to_vec());
        }
        let tail = match data.len() % 16 {
            0 => 16,
            d => d,
        };
        let full = (data.len() - tail) / 16;
        let mut out = Vec::with_capacity(data.len());
        let mut prev = [0u8; 16];
        for chunk in data[..full * 16].chunks_exact(16) {
            prev = aes.encrypt_block(&xor16(chunk, &prev));
            out.extend_from_slice(&prev);
        }
        // `prev` is C(n-1) (or the zero IV when n is 1, which data.len() > 16 excludes).
        let mut last = [0u8; 16];
        last[..tail].copy_from_slice(&data[full * 16..]);
        let c_n = aes.encrypt_block(&xor16(&last, &prev));
        // Output: C1..C(n-2), C(n), C(n-1) truncated; `out` holds C1..C(n-1) so drop C(n-1).
        out.truncate(full * 16 - 16);
        out.extend_from_slice(&c_n);
        out.extend_from_slice(&prev[..tail]);
        Ok(out)
    }

    /// Inverse of [`cts_encrypt`].
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a bad key length or for input shorter than 16 octets.
    pub fn cts_decrypt(key: &[u8], data: &[u8]) -> Result<Vec<u8>, Error> {
        let aes = Aes::new(key)?;
        if data.len() < 16 {
            return Err(Error::Invalid("CTS input shorter than a block"));
        }
        if data.len() == 16 {
            let mut b = [0u8; 16];
            b.copy_from_slice(data);
            return Ok(aes.decrypt_block(&b).to_vec());
        }
        let tail = match data.len() % 16 {
            0 => 16,
            d => d,
        };
        let head = data.len() - tail - 16; // C1..C(n-2)
        let mut out = Vec::with_capacity(data.len());
        let mut prev = [0u8; 16];
        for chunk in data[..head].chunks_exact(16) {
            let mut b = [0u8; 16];
            b.copy_from_slice(chunk);
            let p = aes.decrypt_block(&b);
            out.extend_from_slice(&xor16(&p, &prev));
            prev = b;
        }
        let mut c_n = [0u8; 16];
        c_n.copy_from_slice(&data[head..head + 16]);
        let y = &data[head + 16..];
        let d = aes.decrypt_block(&c_n);
        // C(n-1) is the truncated block followed by the tail of D.
        let mut c_prev = [0u8; 16];
        c_prev[..tail].copy_from_slice(y);
        c_prev[tail..].copy_from_slice(&d[tail..]);
        let p_prev = aes.decrypt_block(&c_prev);
        out.extend_from_slice(&xor16(&p_prev, &prev));
        for i in 0..tail {
            out.push(d[i] ^ y[i]);
        }
        Ok(out)
    }

    /// The largest output [`pbkdf2_hmac_sha1`] and [`pbkdf2_hmac_sha1_limited`] produce: 1024
    /// octets, far above the 32 a Kerberos key needs.
    pub const MAX_PBKDF2_LEN: usize = 1024;
    /// The largest iteration count [`pbkdf2_hmac_sha1`] runs (2^24, minutes of CPU here). The
    /// iteration count is a 32-bit field a peer may set; callers that need more pass their own
    /// ceiling to [`pbkdf2_hmac_sha1_limited`].
    pub const MAX_PBKDF2_ITERATIONS: u32 = 1 << 24;

    /// PBKDF2 with HMAC-SHA-1 as the pseudo-random function (RFC 2898 5.2; RFC 3962 4).
    ///
    /// Returns an empty vector, never panics and never allocates for a request that
    /// [`pbkdf2_hmac_sha1_limited`] refuses: `iterations` of 0, `iterations` above
    /// [`MAX_PBKDF2_ITERATIONS`], or `len` above [`MAX_PBKDF2_LEN`]. A caller that must tell
    /// "refused" from "empty" calls [`pbkdf2_hmac_sha1_limited`].
    #[must_use]
    pub fn pbkdf2_hmac_sha1(password: &[u8], salt: &[u8], iterations: u32, len: usize) -> Vec<u8> {
        pbkdf2_hmac_sha1_limited(password, salt, iterations, len, MAX_PBKDF2_ITERATIONS)
            .unwrap_or_default()
    }

    /// PBKDF2-HMAC-SHA-1 with a caller-chosen iteration ceiling (pass `u32::MAX` for the whole
    /// 32-bit range).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for zero `iterations`; [`Error::TooLong`] when `iterations` exceeds
    /// `max_iterations` or `len` exceeds [`MAX_PBKDF2_LEN`].
    pub fn pbkdf2_hmac_sha1_limited(
        password: &[u8],
        salt: &[u8],
        iterations: u32,
        len: usize,
        max_iterations: u32,
    ) -> Result<Vec<u8>, Error> {
        if iterations == 0 {
            return Err(Error::Invalid("PBKDF2 iteration count"));
        }
        if iterations > max_iterations {
            return Err(Error::TooLong("PBKDF2 iteration count"));
        }
        let cap = len
            .checked_add(20)
            .filter(|_| len <= MAX_PBKDF2_LEN)
            .ok_or(Error::TooLong("PBKDF2 output"))?;
        let mut out = Vec::with_capacity(cap);
        let mut block = 1u32;
        while out.len() < len {
            let mut msg = salt.to_vec();
            msg.extend_from_slice(&block.to_be_bytes());
            let mut u = hmac_sha1(password, &msg);
            let mut t = u;
            for _ in 1..iterations {
                u = hmac_sha1(password, &u);
                for (a, b) in t.iter_mut().zip(&u) {
                    *a ^= b;
                }
            }
            out.extend_from_slice(&t);
            super::wipe(&mut u);
            super::wipe(&mut t);
            super::wipe(&mut msg);
            block += 1;
        }
        // The last block may overshoot `len`: do not leave the surplus key material behind.
        if out.len() > len {
            super::wipe(&mut out[len..]);
        }
        out.truncate(len);
        Ok(out)
    }

    /// `n-fold` of RFC 3961 5.1: stretch or fold `input` to `out_len` octets.
    ///
    /// # Panics
    ///
    /// Panics if `input` is empty, `out_len` is zero, or the least common multiple of the two
    /// lengths overflows `usize`.
    #[must_use]
    pub fn n_fold(input: &[u8], out_len: usize) -> Vec<u8> {
        assert!(!input.is_empty() && out_len > 0, "n_fold of nothing");
        let in_len = input.len();
        let (mut a, mut b) = (in_len, out_len);
        while b != 0 {
            (a, b) = (b, a % b);
        }
        let lcm = (in_len / a)
            .checked_mul(out_len)
            .expect("n_fold: input and output lengths too large");
        let in_bits = in_len * 8;
        // Copy k of the input, rotated right by 13k bits; the copies are laid end to end.
        let mut long = Vec::with_capacity(lcm);
        for k in 0..lcm / in_len {
            let rot = (13 * k) % in_bits;
            for byte in 0..in_len {
                let mut v = 0u8;
                for bit in 0..8 {
                    let dst = byte * 8 + bit;
                    let src = (dst + in_bits - rot) % in_bits;
                    let sbit = (input[src / 8] >> (7 - src % 8)) & 1;
                    v |= sbit << (7 - bit);
                }
                long.push(v);
            }
        }
        let mut acc = alloc::vec![0u8; out_len];
        for chunk in long.chunks_exact(out_len) {
            let mut carry = 0u16;
            for i in (0..out_len).rev() {
                let s = u16::from(acc[i]) + u16::from(chunk[i]) + carry;
                acc[i] = s.to_be_bytes()[1];
                carry = s >> 8;
            }
            // End-around carry.
            while carry != 0 {
                for i in (0..out_len).rev() {
                    let s = u16::from(acc[i]) + carry;
                    acc[i] = s.to_be_bytes()[1];
                    carry = s >> 8;
                }
            }
        }
        acc
    }

    /// `DK(key, constant)` for AES keys (RFC 3961 5.1): repeated one-block encryption of the
    /// 16-octet `n-fold` of `constant`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a bad key length or a constant over 16 octets.
    pub fn derive_key(key: &[u8], constant: &[u8]) -> Result<Vec<u8>, Error> {
        if constant.is_empty() || constant.len() > 16 {
            return Err(Error::Invalid("DK constant length"));
        }
        let aes = Aes::new(key)?;
        let mut block = [0u8; 16];
        block.copy_from_slice(&n_fold(constant, 16));
        let mut out = Vec::with_capacity(key.len() + 16);
        while out.len() < key.len() {
            block = aes.encrypt_block(&block);
            out.extend_from_slice(&block);
        }
        out.truncate(key.len());
        Ok(out)
    }

    /// The three keys of the simplified profile for one key usage (RFC 3961 5.3).
    pub(super) struct UsageKeys {
        pub kc: Scratch,
        pub ke: Scratch,
        pub ki: Scratch,
    }

    pub(super) fn usage_keys(base: &[u8], usage: u32) -> Result<UsageKeys, Error> {
        let mut constant = [0u8; 5];
        constant[..4].copy_from_slice(&usage.to_be_bytes());
        let mut one = |tag: u8| -> Result<Scratch, Error> {
            constant[4] = tag;
            derive_key(base, &constant).map(Scratch)
        };
        Ok(UsageKeys {
            kc: one(0x99)?,
            ke: one(0xaa)?,
            ki: one(0x55)?,
        })
    }

    /// Length of the truncated HMAC in the AES encryption types (RFC 3962 6: 96 bits).
    pub const AES_MAC_LEN: usize = 12;

    /// `HMAC-SHA1-96`.
    #[must_use]
    pub fn hmac_sha1_96(key: &[u8], data: &[u8]) -> [u8; AES_MAC_LEN] {
        let full = hmac_sha1(key, data);
        let mut out = [0u8; AES_MAC_LEN];
        out.copy_from_slice(&full[..AES_MAC_LEN]);
        out
    }
}

// ---------------------------------------------------------------------------------------------
// Encryption types and keys
// ---------------------------------------------------------------------------------------------

/// The encryption types this module implements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncType {
    /// `aes128-cts-hmac-sha1-96` (17).
    Aes128,
    /// `aes256-cts-hmac-sha1-96` (18).
    Aes256,
    /// `rc4-hmac` (23). RFC 4757 is HISTORIC; kept because Active Directory still issues it.
    Rc4Hmac,
}

impl EncType {
    /// The type for an `etype` number, if implemented.
    #[must_use]
    pub fn from_code(code: i32) -> Option<Self> {
        match code {
            ETYPE_AES128_CTS_HMAC_SHA1_96 => Some(Self::Aes128),
            ETYPE_AES256_CTS_HMAC_SHA1_96 => Some(Self::Aes256),
            ETYPE_RC4_HMAC => Some(Self::Rc4Hmac),
            _ => None,
        }
    }

    /// The `etype` number.
    #[must_use]
    pub const fn code(self) -> i32 {
        match self {
            Self::Aes128 => ETYPE_AES128_CTS_HMAC_SHA1_96,
            Self::Aes256 => ETYPE_AES256_CTS_HMAC_SHA1_96,
            Self::Rc4Hmac => ETYPE_RC4_HMAC,
        }
    }

    /// Key length in octets.
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128 | Self::Rc4Hmac => 16,
            Self::Aes256 => 32,
        }
    }

    /// Confounder length in octets (the cipher block size `c` for AES; 8 for RC4-HMAC).
    #[must_use]
    pub const fn confounder_len(self) -> usize {
        match self {
            Self::Aes128 | Self::Aes256 => 16,
            Self::Rc4Hmac => 8,
        }
    }

    /// The checksum type that goes with this encryption type.
    #[must_use]
    pub const fn checksum_type(self) -> i32 {
        match self {
            Self::Aes128 => CKSUM_HMAC_SHA1_96_AES128,
            Self::Aes256 => CKSUM_HMAC_SHA1_96_AES256,
            Self::Rc4Hmac => CKSUM_HMAC_MD5,
        }
    }

    /// Length of the checksum in octets.
    #[must_use]
    pub const fn checksum_len(self) -> usize {
        match self {
            Self::Aes128 | Self::Aes256 => crypto::AES_MAC_LEN,
            Self::Rc4Hmac => 16,
        }
    }
}

/// Which RC4-HMAC message type `T` key usage 9 (TGS-REP encrypted part under the authenticator
/// subkey) maps to. The sources disagree, so the choice is the caller's.
///
/// RFC 4757 section 3 item 9 labels this case `T=8`; verified erratum 2562 of RFC 4757 corrects
/// the label to `T=9`. MS-KILE (3.1.5.9) only adds key usages 16 and 17 and says nothing that
/// settles it, so [`Rc4Usage9::Rfc4757Text`] stays the default. Only RC4-HMAC keys are affected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Rc4Usage9 {
    /// `T=8`, as the RFC 4757 text reads (the default).
    #[default]
    Rfc4757Text,
    /// `T=9`, as erratum 2562 corrects the text.
    Erratum2562,
}

impl Rc4Usage9 {
    /// The other reading.
    #[must_use]
    pub const fn other(self) -> Self {
        match self {
            Self::Rfc4757Text => Self::Erratum2562,
            Self::Erratum2562 => Self::Rfc4757Text,
        }
    }
}

/// Decrypted octets: wiped when dropped, and never shown by `Debug`.
///
/// Derefs to `&[u8]`; [`Plaintext::into_vec`] hands the octets over, after which the caller is
/// responsible for wiping them.
pub struct Plaintext(Vec<u8>);

impl Plaintext {
    /// Take the octets out. The returned vector is not wiped on drop.
    #[must_use]
    pub fn into_vec(mut self) -> Vec<u8> {
        core::mem::take(&mut self.0)
    }
}

impl Drop for Plaintext {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl core::ops::Deref for Plaintext {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for Plaintext {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Plaintext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Plaintext(<redacted {} octets>)", self.0.len())
    }
}

impl PartialEq for Plaintext {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(&self.0, &other.0)
    }
}

impl PartialEq<[u8]> for Plaintext {
    fn eq(&self, other: &[u8]) -> bool {
        ct_eq(&self.0, other)
    }
}

impl PartialEq<&[u8]> for Plaintext {
    fn eq(&self, other: &&[u8]) -> bool {
        ct_eq(&self.0, other)
    }
}

impl<const N: usize> PartialEq<&[u8; N]> for Plaintext {
    fn eq(&self, other: &&[u8; N]) -> bool {
        ct_eq(&self.0, *other)
    }
}

impl PartialEq<Vec<u8>> for Plaintext {
    fn eq(&self, other: &Vec<u8>) -> bool {
        ct_eq(&self.0, other)
    }
}

/// A protocol key with its encryption type (`EncryptionKey`, RFC 4120 5.2.9). The octets never
/// appear in `Debug`; they are wiped on drop.
#[derive(Clone)]
pub struct EncryptionKey {
    /// `keytype`: an `etype` number.
    pub keytype: i32,
    value: Vec<u8>,
    rc4_usage9: Rc4Usage9,
}

impl EncryptionKey {
    /// A key from its octets. Nothing is checked until the key is used.
    #[must_use]
    pub fn new(keytype: i32, value: Vec<u8>) -> Self {
        Self {
            keytype,
            value,
            rc4_usage9: Rc4Usage9::default(),
        }
    }

    /// Choose the RC4-HMAC message type for key usage 9; see [`Rc4Usage9`].
    #[must_use]
    pub fn with_rc4_usage9(mut self, policy: Rc4Usage9) -> Self {
        self.rc4_usage9 = policy;
        self
    }

    /// The key octets. Do not log them.
    #[must_use]
    pub fn expose_value(&self) -> &[u8] {
        &self.value
    }

    /// The implemented type of this key.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for an unknown `keytype`; [`Error::Invalid`] for a wrong length.
    pub fn enc_type(&self) -> Result<EncType, Error> {
        let t = EncType::from_code(self.keytype).ok_or(Error::Unsupported("encryption type"))?;
        if self.value.len() == t.key_len() {
            Ok(t)
        } else {
            Err(Error::Invalid("key length"))
        }
    }

    /// `encrypt` of RFC 3961 5.3 (or RFC 4757 5), with the caller's confounder.
    ///
    /// The output is the ciphertext as it goes into `EncryptedData.cipher`: for AES the CTS
    /// ciphertext of `confounder | plaintext` then a 96-bit HMAC; for RC4-HMAC the 16-octet
    /// checksum then the RC4 output of `confounder | plaintext`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if the confounder length is not [`EncType::confounder_len`] or the key is
    /// malformed; [`Error::TooLong`] over [`MAX_MESSAGE`].
    pub fn encrypt(
        &self,
        usage: u32,
        confounder: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let t = self.enc_type()?;
        if confounder.len() != t.confounder_len() {
            return Err(Error::Invalid("confounder length"));
        }
        if plaintext.len() > MAX_MESSAGE {
            return Err(Error::TooLong("plaintext"));
        }
        let mut msg = Scratch(Vec::with_capacity(confounder.len() + plaintext.len()));
        msg.0.extend_from_slice(confounder);
        msg.0.extend_from_slice(plaintext);
        match t {
            EncType::Aes128 | EncType::Aes256 => {
                let keys = crypto::usage_keys(&self.value, usage)?;
                let mut out = crypto::cts_encrypt(&keys.ke.0, &msg.0)?;
                out.extend_from_slice(&crypto::hmac_sha1_96(&keys.ki.0, &msg.0));
                Ok(out)
            }
            EncType::Rc4Hmac => {
                let k1 = Scratch(rc4_usage_key(&self.value, usage, self.rc4_usage9).to_vec());
                let checksum = hmac_md5(&k1.0, &msg.0);
                let k3 = Scratch(hmac_md5(&k1.0, &checksum).to_vec());
                let mut out = checksum.to_vec();
                out.extend_from_slice(&rc4(&k3.0, &msg.0));
                Ok(out)
            }
        }
    }

    /// `decrypt`: verify the integrity check, then return the plaintext without the confounder,
    /// in a wrapper that wipes it on drop ([`Plaintext::into_vec`] opts out).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if the input is too short or the check fails (the message does not say
    /// which, and nothing derived from the key is in it).
    pub fn decrypt(&self, usage: u32, cipher: &[u8]) -> Result<Plaintext, Error> {
        let t = self.enc_type()?;
        if cipher.len() > MAX_MESSAGE + 64 {
            return Err(Error::TooLong("ciphertext"));
        }
        match t {
            EncType::Aes128 | EncType::Aes256 => {
                if cipher.len() < 16 + crypto::AES_MAC_LEN {
                    return Err(Error::Invalid("ciphertext length"));
                }
                let (body, mac) = cipher.split_at(cipher.len() - crypto::AES_MAC_LEN);
                let keys = crypto::usage_keys(&self.value, usage)?;
                let plain = Scratch(crypto::cts_decrypt(&keys.ke.0, body)?);
                if !ct_eq(&crypto::hmac_sha1_96(&keys.ki.0, &plain.0), mac) {
                    return Err(Error::Invalid("integrity check"));
                }
                Ok(Plaintext(plain.0[16..].to_vec()))
            }
            EncType::Rc4Hmac => {
                if cipher.len() < 24 {
                    return Err(Error::Invalid("ciphertext length"));
                }
                let (checksum, body) = cipher.split_at(16);
                let k1 = Scratch(rc4_usage_key(&self.value, usage, self.rc4_usage9).to_vec());
                let k3 = Scratch(hmac_md5(&k1.0, checksum).to_vec());
                let plain = Scratch(rc4(&k3.0, body));
                if !ct_eq(&hmac_md5(&k1.0, &plain.0), checksum) {
                    return Err(Error::Invalid("integrity check"));
                }
                Ok(Plaintext(plain.0[8..].to_vec()))
            }
        }
    }

    /// `get_mic` of the checksum profile: `HMAC(Kc, data)[1..96]` for AES (RFC 3961 5.4), the
    /// RFC 4757 4 `CHKSUM` for RC4-HMAC.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a malformed key.
    pub fn checksum(&self, usage: u32, data: &[u8]) -> Result<Vec<u8>, Error> {
        match self.enc_type()? {
            EncType::Aes128 | EncType::Aes256 => {
                let keys = crypto::usage_keys(&self.value, usage)?;
                Ok(crypto::hmac_sha1_96(&keys.kc.0, data).to_vec())
            }
            EncType::Rc4Hmac => {
                let ksign = Scratch(hmac_md5(&self.value, b"signaturekey\0").to_vec());
                let mut m = rc4_usage(usage, self.rc4_usage9).to_le_bytes().to_vec();
                m.extend_from_slice(data);
                Ok(hmac_md5(&ksign.0, &md5(&m)).to_vec())
            }
        }
    }

    /// Recompute [`EncryptionKey::checksum`] and compare without an early exit.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] on a mismatch.
    pub fn verify_checksum(&self, usage: u32, data: &[u8], checksum: &[u8]) -> Result<(), Error> {
        if ct_eq(&self.checksum(usage, data)?, checksum) {
            Ok(())
        } else {
            Err(Error::Invalid("checksum"))
        }
    }
}

/// RFC 4757 3 lists the message type `T` for each use; AS-REP (3) maps to 8, and TGS-REP under a
/// subkey (9) maps to 8 or 9 by `policy` (see [`Rc4Usage9`]).
fn rc4_usage(usage: u32, policy: Rc4Usage9) -> u32 {
    match (usage, policy) {
        (3, _) | (9, Rc4Usage9::Rfc4757Text) => 8,
        (u, _) => u,
    }
}

fn rc4_usage_key(key: &[u8], usage: u32, policy: Rc4Usage9) -> [u8; 16] {
    hmac_md5(key, &rc4_usage(usage, policy).to_le_bytes())
}

impl Drop for EncryptionKey {
    fn drop(&mut self) {
        wipe(&mut self.value);
    }
}

impl PartialEq for EncryptionKey {
    fn eq(&self, other: &Self) -> bool {
        self.keytype == other.keytype && ct_eq(&self.value, &other.value)
    }
}

impl Eq for EncryptionKey {}

impl fmt::Debug for EncryptionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "EncryptionKey {{ keytype: {}, value: <redacted {} octets> }}",
            self.keytype,
            self.value.len()
        )
    }
}

/// `string-to-key` (RFC 3961 / RFC 3962 4 / RFC 4757 2).
///
/// `params` is the `s2kparams` of `ETYPE-INFO2`: four octets, big-endian iteration count for the
/// AES types (absent means 4096, RFC 3962 4). A count of zero means 2^32 and is refused, as is
/// anything over [`MAX_S2K_ITERATIONS`]. RC4-HMAC ignores `salt` and `params` and needs a UTF-8
/// password.
///
/// # Errors
///
/// [`Error::Unsupported`] for an unknown `etype`; [`Error::Invalid`] for malformed parameters or a
/// non-UTF-8 password with RC4-HMAC; [`Error::TooLong`] for an iteration count over the limit.
pub fn string_to_key(
    etype: i32,
    password: &[u8],
    salt: &[u8],
    params: Option<&[u8]>,
) -> Result<EncryptionKey, Error> {
    let t = EncType::from_code(etype).ok_or(Error::Unsupported("encryption type"))?;
    match t {
        EncType::Aes128 | EncType::Aes256 => {
            let iterations = match params {
                None => 4096,
                Some(p) => {
                    let b: [u8; 4] = p.try_into().map_err(|_| Error::Invalid("s2kparams"))?;
                    u32::from_be_bytes(b)
                }
            };
            if iterations == 0 || iterations > MAX_S2K_ITERATIONS {
                return Err(Error::TooLong("string-to-key iteration count"));
            }
            let tkey = Scratch(crypto::pbkdf2_hmac_sha1(
                password,
                salt,
                iterations,
                t.key_len(),
            ));
            let key = crypto::derive_key(&tkey.0, b"kerberos")?;
            Ok(EncryptionKey::new(etype, key))
        }
        EncType::Rc4Hmac => {
            let s = core::str::from_utf8(password).map_err(|_| Error::Invalid("password"))?;
            let mut units = Scratch(Vec::with_capacity(password.len() * 2));
            for u in s.encode_utf16() {
                units.0.extend_from_slice(&u.to_le_bytes());
            }
            Ok(EncryptionKey::new(etype, md4(&units.0).to_vec()))
        }
    }
}

/// The default salt of RFC 4120 4: the realm followed by the name components, no separators.
#[must_use]
pub fn default_salt(realm: &str, name: &PrincipalName) -> Vec<u8> {
    let mut s = realm.as_bytes().to_vec();
    for c in &name.name_string {
        s.extend_from_slice(c.as_bytes());
    }
    s
}

/// One character folded for the comparison of names. **This is the single policy point of every name
/// comparison in this module** ([`names_eq`], [`principals_eq`], and through them the checks of
/// the AS and TGS replies and of the ticket against its encrypted part): change the mapping here
/// and all of them follow. It is an unverified reading, see below, and nothing else in the crate
/// folds case.
///
/// MS-KILE 3.1.5.7: name comparisons for users
/// and domains MUST NOT be case sensitive, names are UTF-8, normalization MUST NOT be performed and
/// surrogates MUST NOT be supported. Read here as: a character in the Basic Multilingual Plane
/// is compared by its single-character lower-case mapping (or itself when the mapping is not a single
/// character), and a character outside it is compared exactly. This is a reading of the sentence,
/// not a table taken from a Windows system.
fn fold_char(c: char) -> char {
    if u32::from(c) > 0xffff {
        return c;
    }
    let mut lower = c.to_lowercase();
    match (lower.next(), lower.next()) {
        (Some(x), None) => x,
        _ => c,
    }
}

/// Realm names (and any other `KerberosString`) equal under MS-KILE 3.1.5.7: case-insensitive, no
/// normalization.
///
/// The fold is an unverified reading of that sentence (a single-character lower-case mapping for the
/// Basic Multilingual Plane, exact comparison above it), not a table taken from Windows, which maps
/// per UTF-16 code unit by its own rules. Two names Windows treats as equal may compare unequal
/// here (a refusal, the safe direction), and two it treats as different could in principle
/// compare equal (an acceptance where it would refuse): a caller for whom that matters, for
/// example when the compared name decides an authorization, compares the exact strings itself.
#[must_use]
pub fn names_eq(a: &str, b: &str) -> bool {
    a.chars().map(fold_char).eq(b.chars().map(fold_char))
}

/// Principal names equal under MS-KILE 3.1.5.7: the same `name-type` and the same number of
/// components, each compared case-insensitively by [`names_eq`].
#[must_use]
pub fn principals_eq(a: &PrincipalName, b: &PrincipalName) -> bool {
    a.name_type == b.name_type
        && a.name_string.len() == b.name_string.len()
        && a.name_string
            .iter()
            .zip(&b.name_string)
            .all(|(x, y)| names_eq(x, y))
}

// ---------------------------------------------------------------------------------------------
// DER helpers
// ---------------------------------------------------------------------------------------------

const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_GENERAL_STRING: u8 = 0x1b;
const TAG_GENERALIZED_TIME: u8 = 0x18;
const TAG_SEQUENCE: u8 = 0x30;

/// `[APPLICATION n]`, constructed, `n` below 31.
const fn app(n: u8) -> u8 {
    0x60 | n
}

/// `[n]`, context-specific, constructed, `n` below 31.
const fn ctx(n: u8) -> u8 {
    0xa0 | n
}

fn der_int(v: i64) -> Result<Vec<u8>, Error> {
    let bytes = v.to_be_bytes();
    let mut start = 0;
    while start < 7
        && ((bytes[start] == 0x00 && bytes[start + 1] & 0x80 == 0)
            || (bytes[start] == 0xff && bytes[start + 1] & 0x80 != 0))
    {
        start += 1;
    }
    tlv(TAG_INTEGER, &bytes[start..])
}

fn der_octets(data: &[u8]) -> Result<Vec<u8>, Error> {
    tlv(TAG_OCTET_STRING, data)
}

fn der_string(s: &str) -> Result<Vec<u8>, Error> {
    if s.len() > MAX_STRING {
        return Err(Error::TooLong("KerberosString"));
    }
    tlv(TAG_GENERAL_STRING, s.as_bytes())
}

fn der_seq(parts: &[Vec<u8>]) -> Result<Vec<u8>, Error> {
    let body = Scratch(parts.concat());
    tlv(TAG_SEQUENCE, &body.0)
}

fn field(n: u8, inner: &[u8]) -> Result<Vec<u8>, Error> {
    tlv(ctx(n), inner)
}

fn der_flags(v: u32) -> Result<Vec<u8>, Error> {
    let mut body = vec![0u8];
    body.extend_from_slice(&v.to_be_bytes());
    tlv(TAG_BIT_STRING, &body)
}

fn der_seq_of<T>(
    items: &[T],
    enc: impl Fn(&T) -> Result<Vec<u8>, Error>,
) -> Result<Vec<u8>, Error> {
    if items.len() > MAX_ELEMENTS {
        return Err(Error::TooLong("SEQUENCE OF"));
    }
    let mut body = Scratch(Vec::new());
    for i in items {
        let e = Scratch(enc(i)?);
        body.0.extend_from_slice(&e.0);
    }
    tlv(TAG_SEQUENCE, &body.0)
}

/// An optional field: appended only when present.
fn push_opt(
    parts: &mut Vec<Vec<u8>>,
    n: u8,
    v: Option<Result<Vec<u8>, Error>>,
) -> Result<(), Error> {
    if let Some(v) = v {
        let v = Scratch(v?);
        parts.push(field(n, &v.0)?);
    }
    Ok(())
}

/// Cursor over the context-tagged fields of one `SEQUENCE` body.
struct Fields<'a> {
    r: Reader<'a>,
}

impl<'a> Fields<'a> {
    fn new(body: &'a [u8]) -> Self {
        Self {
            r: Reader::new(body),
        }
    }

    /// The content of field `[n]` (the one explicit TLV inside it) if it comes next. A field
    /// with a lower number than `n`, or a tag that is not context-specific, is an error: fields
    /// must come in ascending order.
    fn opt(&mut self, n: u8) -> Result<Option<&'a [u8]>, Error> {
        let Some(tag) = self.r.peek() else {
            return Ok(None);
        };
        if tag & 0xe0 != 0xa0 {
            return Err(Error::Invalid("field tag"));
        }
        let got = tag & 0x1f;
        if got == 0x1f {
            return Err(Error::Unsupported("high tag number"));
        }
        if got < n {
            return Err(Error::Invalid("field order"));
        }
        if got > n {
            return Ok(None);
        }
        let (_, body) = self.r.take_tlv()?;
        Ok(Some(body))
    }

    fn req(&mut self, n: u8) -> Result<&'a [u8], Error> {
        self.opt(n)?.ok_or(Error::Invalid("missing field"))
    }

    /// Skip trailing fields with numbers above those this module knows (extensions of later
    /// RFCs), still demanding well-formed, ascending context-tagged TLVs.
    fn finish(mut self, last_known: u8) -> Result<(), Error> {
        let mut prev = last_known;
        while let Some(tag) = self.r.peek() {
            if tag & 0xe0 != 0xa0 || tag & 0x1f <= prev || tag & 0x1f == 0x1f {
                return Err(Error::Invalid("trailing field"));
            }
            prev = tag & 0x1f;
            self.r.take_tlv()?;
        }
        Ok(())
    }
}

fn one<'a>(inner: &'a [u8], tag: u8, what: &'static str) -> Result<&'a [u8], Error> {
    let mut r = Reader::new(inner);
    let body = r.take(tag, what)?;
    r.finish()?;
    Ok(body)
}

fn parse_int(body: &[u8]) -> Result<i64, Error> {
    if body.is_empty() || body.len() > 8 {
        return Err(Error::Invalid("INTEGER length"));
    }
    if body.len() > 1
        && ((body[0] == 0x00 && body[1] & 0x80 == 0) || (body[0] == 0xff && body[1] & 0x80 != 0))
    {
        return Err(Error::Invalid("INTEGER not minimal"));
    }
    let mut v = i64::from(i8::from_ne_bytes([body[0]]));
    for &b in &body[1..] {
        v = (v << 8) | i64::from(b);
    }
    Ok(v)
}

fn int64(inner: &[u8]) -> Result<i64, Error> {
    parse_int(one(inner, TAG_INTEGER, "INTEGER")?)
}

fn int32(inner: &[u8]) -> Result<i32, Error> {
    i32::try_from(int64(inner)?).map_err(|_| Error::Invalid("Int32 range"))
}

fn uint32(inner: &[u8]) -> Result<u32, Error> {
    u32::try_from(int64(inner)?).map_err(|_| Error::Invalid("UInt32 range"))
}

/// A key version number: `Int32` (MS-KILE 3.1.5.8), or `UInt32` (RFC 4120) read as the same 32 bits.
fn kvno(inner: &[u8]) -> Result<i32, Error> {
    let v = int64(inner)?;
    i32::try_from(v)
        .or_else(|_| u32::try_from(v).map(|u| i32::from_ne_bytes(u.to_ne_bytes())))
        .map_err(|_| Error::Invalid("kvno range"))
}

fn micros(inner: &[u8]) -> Result<u32, Error> {
    let v = uint32(inner)?;
    if v > 999_999 {
        return Err(Error::Invalid("Microseconds range"));
    }
    Ok(v)
}

fn octets(inner: &[u8]) -> Result<Vec<u8>, Error> {
    let b = one(inner, TAG_OCTET_STRING, "OCTET STRING")?;
    if b.len() > MAX_MESSAGE {
        return Err(Error::TooLong("OCTET STRING"));
    }
    Ok(b.to_vec())
}

fn string(inner: &[u8]) -> Result<String, Error> {
    let b = one(inner, TAG_GENERAL_STRING, "KerberosString")?;
    if b.len() > MAX_STRING {
        return Err(Error::TooLong("KerberosString"));
    }
    core::str::from_utf8(b)
        .map(String::from)
        .map_err(|_| Error::Invalid("KerberosString"))
}

fn flags(inner: &[u8]) -> Result<u32, Error> {
    let b = one(inner, TAG_BIT_STRING, "KerberosFlags")?;
    let (&unused, bits) = b.split_first().ok_or(Error::Invalid("KerberosFlags"))?;
    if unused > 7 || (bits.is_empty() && unused != 0) {
        return Err(Error::Invalid("KerberosFlags"));
    }
    if let Some(&last) = bits.last() {
        if unused != 0 && last & ((1u8 << unused) - 1) != 0 {
            return Err(Error::Invalid("KerberosFlags padding"));
        }
    }
    // RFC 4120 5.2.8: `BIT STRING (SIZE (32..MAX))`. The RFC lets a lenient reader accept fewer
    // bits as zero; this decoder does not.
    if bits.len() * 8 - usize::from(unused) < 32 {
        return Err(Error::Invalid("KerberosFlags shorter than 32 bits"));
    }
    let mut v = 0u32;
    for i in 0..4 {
        v = (v << 8) | u32::from(bits.get(i).copied().unwrap_or(0));
    }
    Ok(v)
}

/// A sequence of `elem`s, at most [`MAX_ELEMENTS`].
fn seq_of<T>(
    inner: &[u8],
    dec: impl Fn(&[u8]) -> Result<T, Error>,
    tag: u8,
) -> Result<Vec<T>, Error> {
    let body = one(inner, TAG_SEQUENCE, "SEQUENCE OF")?;
    let mut r = Reader::new(body);
    let mut out = Vec::new();
    while !r.is_empty() {
        if out.len() == MAX_ELEMENTS {
            return Err(Error::TooLong("SEQUENCE OF"));
        }
        let (t, b) = r.take_tlv()?;
        if t != tag {
            return Err(Error::Invalid("element tag"));
        }
        let whole = tlv(t, b)?;
        out.push(dec(&whole)?);
    }
    Ok(out)
}

/// A message `[APPLICATION n] ...`: the content of the application tag, nothing after it.
fn application<'a>(buf: &'a [u8], n: u8, what: &'static str) -> Result<&'a [u8], Error> {
    if buf.len() > MAX_MESSAGE {
        return Err(Error::TooLong("message"));
    }
    let mut r = Reader::new(buf);
    let body = r.take(app(n), what)?;
    r.finish()?;
    Ok(body)
}

fn pvno(f: &mut Fields<'_>, n: u8) -> Result<(), Error> {
    if int64(f.req(n)?)? == 5 {
        Ok(())
    } else {
        Err(Error::Invalid("protocol version"))
    }
}

fn msg_type(f: &mut Fields<'_>, n: u8) -> Result<i64, Error> {
    int64(f.req(n)?)
}

// ---------------------------------------------------------------------------------------------
// Basic types
// ---------------------------------------------------------------------------------------------

/// `KerberosTime`: whole seconds since 1970-01-01T00:00:00Z, years 1970 to 9999.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct KerberosTime(i64);

/// 9999-12-31T23:59:59Z.
const MAX_TIME: i64 = 253_402_300_799;

impl KerberosTime {
    /// From seconds since the Unix epoch.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] outside 1970-01-01 to 9999-12-31.
    pub fn from_unix(secs: i64) -> Result<Self, Error> {
        if (0..=MAX_TIME).contains(&secs) {
            Ok(Self(secs))
        } else {
            Err(Error::Invalid("KerberosTime range"))
        }
    }

    /// Seconds since the Unix epoch.
    #[must_use]
    pub const fn unix(self) -> i64 {
        self.0
    }

    /// `YYYYMMDDHHMMSSZ` (RFC 4120 5.2.3).
    #[must_use]
    pub fn to_string_der(self) -> [u8; 15] {
        let days = self.0.div_euclid(86_400);
        let rem = self.0.rem_euclid(86_400);
        // Days to civil date, proleptic Gregorian (Howard Hinnant's algorithm).
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = yoe + era * 400 + i64::from(m <= 2);
        let fields = [
            y / 1000,
            y / 100 % 10,
            y / 10 % 10,
            y % 10,
            m / 10,
            m % 10,
            d / 10,
            d % 10,
            rem / 36_000,
            rem / 3600 % 10,
            rem % 3600 / 600,
            rem % 600 / 60,
            rem % 60 / 10,
            rem % 10,
        ];
        let mut out = [b'Z'; 15];
        for (o, f) in out.iter_mut().zip(fields) {
            *o = b'0' + u8::try_from(f).unwrap_or(0);
        }
        out
    }

    /// Parse the 15-octet DER form. Only `YYYYMMDDHHMMSSZ` is accepted.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for any other shape or an impossible date.
    #[allow(clippy::many_single_char_names)] // y, m, d, hh, mm, ss: the civil-date formulas
    pub fn parse(s: &[u8]) -> Result<Self, Error> {
        if s.len() != 15 || s[14] != b'Z' || !s[..14].iter().all(u8::is_ascii_digit) {
            return Err(Error::Invalid("KerberosTime"));
        }
        let num = |a: usize, b: usize| -> i64 {
            s[a..b]
                .iter()
                .fold(0i64, |acc, &d| acc * 10 + i64::from(d - b'0'))
        };
        let (y, m, d) = (num(0, 4), num(4, 6), num(6, 8));
        let (hh, mm, ss) = (num(8, 10), num(10, 12), num(12, 14));
        if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 59 {
            return Err(Error::Invalid("KerberosTime"));
        }
        // Civil date to days.
        let y2 = if m <= 2 { y - 1 } else { y };
        let era = y2.div_euclid(400);
        let yoe = y2.rem_euclid(400);
        let mp = if m > 2 { m - 3 } else { m + 9 };
        let doy = (153 * mp + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146_097 + doe - 719_468;
        let t = Self::from_unix(days * 86_400 + hh * 3600 + mm * 60 + ss)?;
        // Reject dates such as February 30: they do not survive the round trip.
        if t.to_string_der() == s[..15] {
            Ok(t)
        } else {
            Err(Error::Invalid("KerberosTime"))
        }
    }

    fn der(self) -> Result<Vec<u8>, Error> {
        tlv(TAG_GENERALIZED_TIME, &self.to_string_der())
    }
}

fn time(inner: &[u8]) -> Result<KerberosTime, Error> {
    KerberosTime::parse(one(inner, TAG_GENERALIZED_TIME, "KerberosTime")?)
}

/// `name-type` values of RFC 4120 6.2.
pub mod name_type {
    /// `NT-UNKNOWN`.
    pub const UNKNOWN: i32 = 0;
    /// `NT-PRINCIPAL`.
    pub const PRINCIPAL: i32 = 1;
    /// `NT-SRV-INST`.
    pub const SRV_INST: i32 = 2;
    /// `NT-SRV-HST`.
    pub const SRV_HST: i32 = 3;
    /// `NT-ENTERPRISE`.
    pub const ENTERPRISE: i32 = 10;
}

/// `PrincipalName`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipalName {
    /// `name-type`.
    pub name_type: i32,
    /// `name-string`: one or more components (at most 16).
    pub name_string: Vec<String>,
}

impl PrincipalName {
    /// A name from its components.
    #[must_use]
    pub fn new(name_type: i32, parts: &[&str]) -> Self {
        Self {
            name_type,
            name_string: parts.iter().map(|s| String::from(*s)).collect(),
        }
    }

    /// The ticket-granting service of `realm`: `krbtgt/REALM`, `NT-SRV-INST`.
    #[must_use]
    pub fn krbtgt(realm: &str) -> Self {
        Self::new(name_type::SRV_INST, &["krbtgt", realm])
    }

    fn der(&self) -> Result<Vec<u8>, Error> {
        if self.name_string.len() > 16 {
            return Err(Error::TooLong("name-string"));
        }
        der_seq(&[
            field(0, &der_int(i64::from(self.name_type))?)?,
            field(1, &der_seq_of(&self.name_string, |s| der_string(s))?)?,
        ])
    }

    fn parse(inner: &[u8]) -> Result<Self, Error> {
        let mut f = Fields::new(one(inner, TAG_SEQUENCE, "PrincipalName")?);
        let name_type = int32(f.req(0)?)?;
        let name_string = seq_of(f.req(1)?, string, TAG_GENERAL_STRING)?;
        f.finish(1)?;
        if name_string.len() > 16 {
            return Err(Error::TooLong("name-string"));
        }
        Ok(Self {
            name_type,
            name_string,
        })
    }
}

/// `EncryptedData`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedData {
    /// `etype`.
    pub etype: i32,
    /// `kvno`, a signed 32-bit integer: MS-KILE 3.1.5.8 says key version numbers are encoded and
    /// decoded as signed 32-bit integers, and that the 16 most significant bits identify a read-only
    /// domain controller, so a negative value is ordinary. RFC 4120 declares `UInt32`; on decoding,
    /// a value from 2^31 up to 2^32 - 1 is accepted and read as the same 32 bits, which makes it
    /// negative here (it then encodes as the negative number, so keep the original DER of a ticket
    /// that must be forwarded: [`TicketGrant::ticket_der`]).
    pub kvno: Option<i32>,
    /// `cipher`.
    pub cipher: Vec<u8>,
}

impl EncryptedData {
    fn der(&self) -> Result<Vec<u8>, Error> {
        let mut p = vec![field(0, &der_int(i64::from(self.etype))?)?];
        push_opt(&mut p, 1, self.kvno.map(|k| der_int(i64::from(k))))?;
        p.push(field(2, &der_octets(&self.cipher)?)?);
        der_seq(&p)
    }

    fn parse(inner: &[u8]) -> Result<Self, Error> {
        let mut f = Fields::new(one(inner, TAG_SEQUENCE, "EncryptedData")?);
        let etype = int32(f.req(0)?)?;
        let kvno = f.opt(1)?.map(kvno).transpose()?;
        let cipher = octets(f.req(2)?)?;
        f.finish(2)?;
        Ok(Self {
            etype,
            kvno,
            cipher,
        })
    }
}

impl EncryptionKey {
    fn der(&self) -> Result<Vec<u8>, Error> {
        // Every intermediate buffer below holds the key octets and is wiped when it goes.
        let octets = Scratch(der_octets(&self.value)?);
        let parts = Wiping(vec![
            field(0, &der_int(i64::from(self.keytype))?)?,
            field(1, &octets.0)?,
        ]);
        der_seq(&parts)
    }

    fn parse(inner: &[u8]) -> Result<Self, Error> {
        let mut f = Fields::new(one(inner, TAG_SEQUENCE, "EncryptionKey")?);
        let keytype = int32(f.req(0)?)?;
        let value = octets(f.req(1)?)?;
        f.finish(1)?;
        Ok(Self::new(keytype, value))
    }
}

/// `Checksum`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checksum {
    /// `cksumtype`.
    pub cksumtype: i32,
    /// `checksum`.
    pub checksum: Vec<u8>,
}

impl Checksum {
    fn der(&self) -> Result<Vec<u8>, Error> {
        der_seq(&[
            field(0, &der_int(i64::from(self.cksumtype))?)?,
            field(1, &der_octets(&self.checksum)?)?,
        ])
    }

    fn parse(inner: &[u8]) -> Result<Self, Error> {
        let mut f = Fields::new(one(inner, TAG_SEQUENCE, "Checksum")?);
        let cksumtype = int32(f.req(0)?)?;
        let checksum = octets(f.req(1)?)?;
        f.finish(1)?;
        Ok(Self {
            cksumtype,
            checksum,
        })
    }
}

/// `PA-DATA`. Note the field numbers 1 and 2 (RFC 4120 Appendix A).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaData {
    /// `padata-type`.
    pub padata_type: i32,
    /// `padata-value`.
    pub padata_value: Vec<u8>,
}

/// `PA-TGS-REQ`.
pub const PA_TGS_REQ: i32 = 1;
/// `PA-ENC-TIMESTAMP`.
pub const PA_ENC_TIMESTAMP: i32 = 2;
/// `PA-ETYPE-INFO`.
pub const PA_ETYPE_INFO: i32 = 11;
/// `PA-ETYPE-INFO2`.
pub const PA_ETYPE_INFO2: i32 = 19;
/// `PA-PAC-REQUEST` (MS-KILE 3.1.5.1, 2.2.3).
pub const PA_PAC_REQUEST: i32 = 128;

impl PaData {
    /// `PA-PAC-REQUEST` (type 128) holding `KERB-PA-PAC-REQUEST` (MS-KILE 2.2.3): `include-pac`
    /// TRUE asks the KDC to include a PAC in the ticket when none would be, FALSE to remove one.
    /// MS-KILE 3.1.5.1 says a client "can" send it; a PAC is issued by default without it.
    ///
    /// # Errors
    ///
    /// Never in practice; the type is shared with the other encoders.
    pub fn pac_request(include_pac: bool) -> Result<Self, Error> {
        let boolean = tlv(0x01, &[if include_pac { 0xff } else { 0x00 }])?;
        Ok(Self {
            padata_type: PA_PAC_REQUEST,
            padata_value: der_seq(&[field(0, &boolean)?])?,
        })
    }

    fn der(&self) -> Result<Vec<u8>, Error> {
        der_seq(&[
            field(1, &der_int(i64::from(self.padata_type))?)?,
            field(2, &der_octets(&self.padata_value)?)?,
        ])
    }

    fn parse(inner: &[u8]) -> Result<Self, Error> {
        let mut f = Fields::new(one(inner, TAG_SEQUENCE, "PA-DATA")?);
        let padata_type = int32(f.req(1)?)?;
        let padata_value = octets(f.req(2)?)?;
        f.finish(2)?;
        Ok(Self {
            padata_type,
            padata_value,
        })
    }
}

/// `METHOD-DATA`: `SEQUENCE OF PA-DATA`, the usual content of `KRB-ERROR.e-data`.
///
/// # Errors
///
/// As the decoders of this module.
pub fn decode_method_data(buf: &[u8]) -> Result<Vec<PaData>, Error> {
    if buf.len() > MAX_MESSAGE {
        return Err(Error::TooLong("METHOD-DATA"));
    }
    seq_of(buf, PaData::parse, TAG_SEQUENCE)
}

/// `HostAddress`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostAddress {
    /// `addr-type`.
    pub addr_type: i32,
    /// `address`.
    pub address: Vec<u8>,
}

impl HostAddress {
    fn der(&self) -> Result<Vec<u8>, Error> {
        der_seq(&[
            field(0, &der_int(i64::from(self.addr_type))?)?,
            field(1, &der_octets(&self.address)?)?,
        ])
    }

    fn parse(inner: &[u8]) -> Result<Self, Error> {
        let mut f = Fields::new(one(inner, TAG_SEQUENCE, "HostAddress")?);
        let addr_type = int32(f.req(0)?)?;
        let address = octets(f.req(1)?)?;
        f.finish(1)?;
        Ok(Self { addr_type, address })
    }
}

/// One element of `AuthorizationData`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationDatum {
    /// `ad-type`.
    pub ad_type: i32,
    /// `ad-data`.
    pub ad_data: Vec<u8>,
}

impl AuthorizationDatum {
    fn der(&self) -> Result<Vec<u8>, Error> {
        der_seq(&[
            field(0, &der_int(i64::from(self.ad_type))?)?,
            field(1, &der_octets(&self.ad_data)?)?,
        ])
    }

    fn parse(inner: &[u8]) -> Result<Self, Error> {
        let mut f = Fields::new(one(inner, TAG_SEQUENCE, "AuthorizationData")?);
        let ad_type = int32(f.req(0)?)?;
        let ad_data = octets(f.req(1)?)?;
        f.finish(1)?;
        Ok(Self { ad_type, ad_data })
    }
}

fn addresses(inner: &[u8]) -> Result<Vec<HostAddress>, Error> {
    seq_of(inner, HostAddress::parse, TAG_SEQUENCE)
}

fn authz(inner: &[u8]) -> Result<Vec<AuthorizationDatum>, Error> {
    seq_of(inner, AuthorizationDatum::parse, TAG_SEQUENCE)
}

/// `TicketFlags` and `KDCOptions` bit masks. Bit 0 of RFC 4120 is the most significant bit.
pub mod flag {
    /// `forwardable` (bit 1).
    pub const FORWARDABLE: u32 = 1 << 30;
    /// `forwarded` (bit 2).
    pub const FORWARDED: u32 = 1 << 29;
    /// `proxiable` (bit 3).
    pub const PROXIABLE: u32 = 1 << 28;
    /// `invalid` (bit 7): the ticket must be validated by the KDC before use; application servers
    /// reject it (RFC 4120 5.3).
    pub const INVALID: u32 = 1 << 24;
    /// `transited-policy-checked` (bit 12): the KDC checked the transited field (RFC 4120 5.3).
    pub const TRANSITED_POLICY_CHECKED: u32 = 1 << 19;
    /// `renewable` (bit 8).
    pub const RENEWABLE: u32 = 1 << 23;
    /// `initial` (bit 9, ticket flags).
    pub const INITIAL: u32 = 1 << 22;
    /// `pre-authent` (bit 10, ticket flags).
    pub const PRE_AUTHENT: u32 = 1 << 21;
    /// `ok-as-delegate` (bit 13, ticket flags).
    pub const OK_AS_DELEGATE: u32 = 1 << 18;
    /// `canonicalize` (bit 15, KDC options; RFC 4120 Appendix A comment).
    pub const CANONICALIZE: u32 = 1 << 16;
    /// `renewable-ok` (bit 27, KDC options).
    pub const RENEWABLE_OK: u32 = 1 << 4;
    /// `mutual-required` (bit 2, AP options).
    pub const MUTUAL_REQUIRED: u32 = 1 << 29;
    /// `use-session-key` (bit 1, AP options).
    pub const USE_SESSION_KEY: u32 = 1 << 30;
}

// ---------------------------------------------------------------------------------------------
// Tickets and KDC messages
// ---------------------------------------------------------------------------------------------

/// `Ticket` (`[APPLICATION 1]`). The encrypted part is opaque to a client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ticket {
    /// `realm`.
    pub realm: String,
    /// `sname`.
    pub sname: PrincipalName,
    /// `enc-part`.
    pub enc_part: EncryptedData,
}

impl Ticket {
    /// DER.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] when a field exceeds this module's bounds.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        tlv(
            app(1),
            &der_seq(&[
                field(0, &der_int(5)?)?,
                field(1, &der_string(&self.realm)?)?,
                field(2, &self.sname.der()?)?,
                field(3, &self.enc_part.der()?)?,
            ])?,
        )
    }

    /// Decode a ticket.
    ///
    /// # Errors
    ///
    /// [`Error`] for any deviation from strict DER or the ASN.1 of RFC 4120.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        Self::parse(application(buf, 1, "Ticket")?)
    }

    fn parse(body: &[u8]) -> Result<Self, Error> {
        let mut f = Fields::new(one(body, TAG_SEQUENCE, "Ticket")?);
        pvno(&mut f, 0)?;
        let realm = string(f.req(1)?)?;
        let sname = PrincipalName::parse(f.req(2)?)?;
        let enc_part = EncryptedData::parse(f.req(3)?)?;
        f.finish(3)?;
        Ok(Self {
            realm,
            sname,
            enc_part,
        })
    }
}

/// `TransitedEncoding` (RFC 4120 5.3). The contents are kept as octets: this crate does not
/// expand `DOMAIN-X500-COMPRESS` (RFC 4120 3.3.3.2), so it cannot check a non-empty list itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitedEncoding {
    /// `tr-type`: 1 is `DOMAIN-X500-COMPRESS` (RFC 4120 3.3.3.2).
    pub tr_type: i32,
    /// `contents`. Empty means no realm was transited beyond the two endpoints (RFC 4120
    /// 3.3.3.2: local and single-hop inter-realm authentication both give an empty field).
    pub contents: Vec<u8>,
}

/// `EncTicketPart` (`[APPLICATION 3]`, RFC 4120 5.3): what is inside a ticket, readable only
/// with the service key. The session key never appears in `Debug`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncTicketPart {
    /// `flags` (`TicketFlags`; masks in [`flag`]).
    pub flags: u32,
    /// `key`: the session key the client and the service share.
    pub key: EncryptionKey,
    /// `crealm`.
    pub crealm: String,
    /// `cname`.
    pub cname: PrincipalName,
    /// `transited`.
    pub transited: TransitedEncoding,
    /// `authtime`.
    pub authtime: KerberosTime,
    /// `starttime`; when absent RFC 4120 5.3 says `authtime` stands in for it.
    pub starttime: Option<KerberosTime>,
    /// `endtime`.
    pub endtime: KerberosTime,
    /// `renew-till`.
    pub renew_till: Option<KerberosTime>,
    /// `caddr`: the addresses the ticket may be used from, if restricted.
    pub caddr: Option<Vec<HostAddress>>,
    /// `authorization-data`: carries the PAC of an Active Directory ticket inside
    /// `AD-IF-RELEVANT` ([`AD_IF_RELEVANT`]); this crate does not interpret it.
    pub authorization_data: Option<Vec<AuthorizationDatum>>,
}

impl EncTicketPart {
    /// DER of the part (what goes under `enc-part` of the [`Ticket`] once encrypted with key
    /// usage [`usage::TICKET`]).
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] when a field exceeds this module's bounds.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let key_der = Scratch(self.key.der()?);
        let mut p = Wiping(vec![
            field(0, &der_flags(self.flags)?)?,
            field(1, &key_der.0)?,
            field(2, &der_string(&self.crealm)?)?,
            field(3, &self.cname.der()?)?,
            field(
                4,
                &der_seq(&[
                    field(0, &der_int(i64::from(self.transited.tr_type))?)?,
                    field(1, &der_octets(&self.transited.contents)?)?,
                ])?,
            )?,
            field(5, &self.authtime.der()?)?,
        ]);
        push_opt(&mut p, 6, self.starttime.map(KerberosTime::der))?;
        p.push(field(7, &self.endtime.der()?)?);
        push_opt(&mut p, 8, self.renew_till.map(KerberosTime::der))?;
        push_opt(
            &mut p,
            9,
            self.caddr.as_ref().map(|a| der_seq_of(a, HostAddress::der)),
        )?;
        push_opt(
            &mut p,
            10,
            self.authorization_data
                .as_ref()
                .map(|a| der_seq_of(a, AuthorizationDatum::der)),
        )?;
        let body = Scratch(der_seq(&p)?);
        tlv(app(3), &body.0)
    }

    /// Decode the plaintext of a ticket's `enc-part`. Unknown trailing fields (extensions of
    /// later RFCs) are skipped; the order and tags of the known ones are strict.
    ///
    /// # Errors
    ///
    /// [`Error`] for any deviation from strict DER or the ASN.1 of RFC 4120 5.3.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut f = Fields::new(one(
            application(buf, 3, "EncTicketPart")?,
            TAG_SEQUENCE,
            "EncTicketPart",
        )?);
        let flags = flags(f.req(0)?)?;
        let key = EncryptionKey::parse(f.req(1)?)?;
        let crealm = string(f.req(2)?)?;
        let cname = PrincipalName::parse(f.req(3)?)?;
        let mut t = Fields::new(one(f.req(4)?, TAG_SEQUENCE, "TransitedEncoding")?);
        let tr_type = int32(t.req(0)?)?;
        let contents = octets(t.req(1)?)?;
        t.finish(1)?;
        let authtime = time(f.req(5)?)?;
        let starttime = f.opt(6)?.map(time).transpose()?;
        let endtime = time(f.req(7)?)?;
        let renew_till = f.opt(8)?.map(time).transpose()?;
        let caddr = f.opt(9)?.map(addresses).transpose()?;
        let authorization_data = f.opt(10)?.map(authz).transpose()?;
        f.finish(10)?;
        Ok(Self {
            flags,
            key,
            crealm,
            cname,
            transited: TransitedEncoding { tr_type, contents },
            authtime,
            starttime,
            endtime,
            renew_till,
            caddr,
            authorization_data,
        })
    }

    /// Decrypt `ticket.enc_part` with the service key (key usage [`usage::TICKET`], RFC 4120
    /// 5.3) and decode it. Nothing about the ticket's contents is judged here; see
    /// [`EncTicketPart::check_validity`].
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the ticket's `etype` is not the key's, the integrity check fails
    /// or the plaintext is not an `EncTicketPart`; [`Error::Unsupported`] for an unknown key type.
    pub fn open(ticket: &Ticket, service_key: &EncryptionKey) -> Result<Self, Error> {
        if ticket.enc_part.etype != service_key.keytype {
            return Err(Error::Invalid("ticket encryption type"));
        }
        let plain = service_key.decrypt(usage::TICKET, &ticket.enc_part.cipher)?;
        Self::decode(&plain)
    }

    /// The checks of RFC 4120 3.2.3 on the ticket's own times and flags, against the caller's
    /// clock: the `INVALID` flag, or a start time (`authtime` when absent) later than `now` by
    /// more than `skew_secs`, is [`TicketTime::NotYetValid`]; an `endtime` earlier than `now` by
    /// more than `skew_secs` is [`TicketTime::Expired`].
    #[must_use]
    pub fn check_validity(&self, now: KerberosTime, skew_secs: u64) -> TicketTime {
        let skew = i64::try_from(skew_secs).unwrap_or(i64::MAX);
        let start = self.starttime.unwrap_or(self.authtime).unix();
        if self.flags & flag::INVALID != 0 || start.saturating_sub(now.unix()) > skew {
            TicketTime::NotYetValid
        } else if now.unix().saturating_sub(self.endtime.unix()) > skew {
            TicketTime::Expired
        } else {
            TicketTime::Valid
        }
    }
}

/// The verdict of [`EncTicketPart::check_validity`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketTime {
    /// Within its life, allowing the skew.
    Valid,
    /// `KRB_AP_ERR_TKT_NYV` ([`KRB_AP_ERR_TKT_NYV`]): not yet valid, or flagged `INVALID`.
    NotYetValid,
    /// `KRB_AP_ERR_TKT_EXPIRED` ([`KRB_AP_ERR_TKT_EXPIRED`]).
    Expired,
}

/// Which exchange a KDC request or reply belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exchange {
    /// Authentication service: AS-REQ (10), AS-REP (11).
    As,
    /// Ticket-granting service: TGS-REQ (12), TGS-REP (13).
    Tgs,
}

/// `KDC-REQ-BODY`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KdcReqBody {
    /// `kdc-options`.
    pub kdc_options: u32,
    /// `cname` (AS-REQ only).
    pub cname: Option<PrincipalName>,
    /// `realm`: the server's realm, which is also the client's in an AS-REQ.
    pub realm: String,
    /// `sname`.
    pub sname: Option<PrincipalName>,
    /// `from`.
    pub from: Option<KerberosTime>,
    /// `till`.
    pub till: KerberosTime,
    /// `rtime`.
    pub rtime: Option<KerberosTime>,
    /// `nonce`.
    pub nonce: u32,
    /// `etype`, in preference order.
    pub etype: Vec<i32>,
    /// `addresses`.
    pub addresses: Option<Vec<HostAddress>>,
    /// `enc-authorization-data`.
    pub enc_authorization_data: Option<EncryptedData>,
    /// `additional-tickets`.
    pub additional_tickets: Option<Vec<Ticket>>,
}

impl KdcReqBody {
    /// DER of the body, which is also the input of the TGS-REQ authenticator checksum.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] when a field exceeds this module's bounds.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut p = vec![field(0, &der_flags(self.kdc_options)?)?];
        push_opt(&mut p, 1, self.cname.as_ref().map(PrincipalName::der))?;
        p.push(field(2, &der_string(&self.realm)?)?);
        push_opt(&mut p, 3, self.sname.as_ref().map(PrincipalName::der))?;
        push_opt(&mut p, 4, self.from.map(KerberosTime::der))?;
        p.push(field(5, &self.till.der()?)?);
        push_opt(&mut p, 6, self.rtime.map(KerberosTime::der))?;
        p.push(field(7, &der_int(i64::from(self.nonce))?)?);
        p.push(field(
            8,
            &der_seq_of(&self.etype, |e| der_int(i64::from(*e)))?,
        )?);
        push_opt(
            &mut p,
            9,
            self.addresses
                .as_ref()
                .map(|a| der_seq_of(a, HostAddress::der)),
        )?;
        push_opt(
            &mut p,
            10,
            self.enc_authorization_data.as_ref().map(EncryptedData::der),
        )?;
        push_opt(
            &mut p,
            11,
            self.additional_tickets
                .as_ref()
                .map(|t| der_seq_of(t, Ticket::encode)),
        )?;
        der_seq(&p)
    }

    #[allow(clippy::many_single_char_names)] // f, r, v, b: a field cursor and a loop
    fn parse(body: &[u8]) -> Result<Self, Error> {
        let mut f = Fields::new(one(body, TAG_SEQUENCE, "KDC-REQ-BODY")?);
        let kdc_options = flags(f.req(0)?)?;
        let cname = f.opt(1)?.map(PrincipalName::parse).transpose()?;
        let realm = string(f.req(2)?)?;
        let sname = f.opt(3)?.map(PrincipalName::parse).transpose()?;
        let from = f.opt(4)?.map(time).transpose()?;
        let till = time(f.req(5)?)?;
        let rtime = f.opt(6)?.map(time).transpose()?;
        let nonce = uint32(f.req(7)?)?;
        let etype = seq_of(f.req(8)?, int32, TAG_INTEGER)?;
        let addresses = f.opt(9)?.map(addresses).transpose()?;
        let enc_authorization_data = f.opt(10)?.map(EncryptedData::parse).transpose()?;
        let additional_tickets = f
            .opt(11)?
            .map(|i| {
                let b = one(i, TAG_SEQUENCE, "additional-tickets")?;
                let mut r = Reader::new(b);
                let mut v = Vec::new();
                while !r.is_empty() {
                    if v.len() == MAX_ELEMENTS {
                        return Err(Error::TooLong("additional-tickets"));
                    }
                    let (t, body) = r.take_tlv()?;
                    if t != app(1) {
                        return Err(Error::Invalid("additional-tickets element"));
                    }
                    v.push(Ticket::parse(body)?);
                }
                Ok(v)
            })
            .transpose()?
            // RFC 4120 5.1.3: an empty optional SEQUENCE OF is the same as an omitted one.
            .filter(|v| !v.is_empty());
        f.finish(11)?;
        Ok(Self {
            kdc_options,
            cname,
            realm,
            sname,
            from,
            till,
            rtime,
            nonce,
            etype,
            addresses,
            enc_authorization_data,
            additional_tickets,
        })
    }
}

/// `AS-REQ` or `TGS-REQ` (`KDC-REQ`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KdcReq {
    /// AS (tag 10) or TGS (tag 12).
    pub exchange: Exchange,
    /// `padata`.
    pub padata: Vec<PaData>,
    /// `req-body`.
    pub req_body: KdcReqBody,
}

impl KdcReq {
    /// DER of the whole request.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] when a field exceeds this module's bounds.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let (tag, mt) = match self.exchange {
            Exchange::As => (app(10), 10),
            Exchange::Tgs => (app(12), 12),
        };
        let mut p = vec![field(1, &der_int(5)?)?, field(2, &der_int(mt)?)?];
        if !self.padata.is_empty() {
            p.push(field(3, &der_seq_of(&self.padata, PaData::der)?)?);
        }
        p.push(field(4, &self.req_body.encode()?)?);
        tlv(tag, &der_seq(&p)?)
    }

    /// Decode an AS-REQ or TGS-REQ.
    ///
    /// # Errors
    ///
    /// [`Error`] for any deviation from strict DER or the ASN.1 of RFC 4120.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        if buf.len() > MAX_MESSAGE {
            return Err(Error::TooLong("message"));
        }
        let mut r = Reader::new(buf);
        let (tag, body) = r.take_tlv()?;
        r.finish()?;
        let exchange = match tag {
            t if t == app(10) => Exchange::As,
            t if t == app(12) => Exchange::Tgs,
            _ => return Err(Error::Invalid("KDC-REQ tag")),
        };
        let mut f = Fields::new(one(body, TAG_SEQUENCE, "KDC-REQ")?);
        pvno(&mut f, 1)?;
        let mt = msg_type(&mut f, 2)?;
        if mt != if exchange == Exchange::As { 10 } else { 12 } {
            return Err(Error::Invalid("KDC-REQ msg-type"));
        }
        let padata = match f.opt(3)? {
            Some(i) => {
                let v = seq_of(i, PaData::parse, TAG_SEQUENCE)?;
                if v.is_empty() {
                    return Err(Error::Invalid("empty padata"));
                }
                v
            }
            None => Vec::new(),
        };
        let req_body = KdcReqBody::parse(f.req(4)?)?;
        f.finish(4)?;
        Ok(Self {
            exchange,
            padata,
            req_body,
        })
    }
}

/// `AS-REP` or `TGS-REP` (`KDC-REP`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KdcRep {
    /// AS (tag 11) or TGS (tag 13).
    pub exchange: Exchange,
    /// `padata`.
    pub padata: Vec<PaData>,
    /// `crealm`.
    pub crealm: String,
    /// `cname`.
    pub cname: PrincipalName,
    /// `ticket`.
    pub ticket: Ticket,
    /// `enc-part`.
    pub enc_part: EncryptedData,
}

impl KdcRep {
    /// DER of the whole reply.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] when a field exceeds this module's bounds.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let (tag, mt) = match self.exchange {
            Exchange::As => (app(11), 11),
            Exchange::Tgs => (app(13), 13),
        };
        let mut p = vec![field(0, &der_int(5)?)?, field(1, &der_int(mt)?)?];
        if !self.padata.is_empty() {
            p.push(field(2, &der_seq_of(&self.padata, PaData::der)?)?);
        }
        p.push(field(3, &der_string(&self.crealm)?)?);
        p.push(field(4, &self.cname.der()?)?);
        p.push(field(5, &self.ticket.encode()?)?);
        p.push(field(6, &self.enc_part.der()?)?);
        tlv(tag, &der_seq(&p)?)
    }

    /// Decode an AS-REP or TGS-REP.
    ///
    /// # Errors
    ///
    /// [`Error`] for any deviation from strict DER or the ASN.1 of RFC 4120.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        Self::decode_with_ticket_der(buf).map(|(rep, _)| rep)
    }

    /// [`KdcRep::decode`], and the DER of the ticket exactly as it arrived. A client cannot open a
    /// ticket, so forwarding these octets verbatim (rather than re-encoding the decoded
    /// [`Ticket`]) is what keeps it byte-identical, whatever the KDC put in it (MS-KILE 3.1.5.8:
    /// signed key version numbers).
    ///
    /// # Errors
    ///
    /// As [`KdcRep::decode`].
    pub fn decode_with_ticket_der(buf: &[u8]) -> Result<(Self, Vec<u8>), Error> {
        if buf.len() > MAX_MESSAGE {
            return Err(Error::TooLong("message"));
        }
        let mut r = Reader::new(buf);
        let (tag, body) = r.take_tlv()?;
        r.finish()?;
        let exchange = match tag {
            t if t == app(11) => Exchange::As,
            t if t == app(13) => Exchange::Tgs,
            _ => return Err(Error::Invalid("KDC-REP tag")),
        };
        let mut f = Fields::new(one(body, TAG_SEQUENCE, "KDC-REP")?);
        pvno(&mut f, 0)?;
        let mt = msg_type(&mut f, 1)?;
        if mt != if exchange == Exchange::As { 11 } else { 13 } {
            return Err(Error::Invalid("KDC-REP msg-type"));
        }
        let padata = match f.opt(2)? {
            Some(i) => {
                let v = seq_of(i, PaData::parse, TAG_SEQUENCE)?;
                if v.is_empty() {
                    return Err(Error::Invalid("empty padata"));
                }
                v
            }
            None => Vec::new(),
        };
        let crealm = string(f.req(3)?)?;
        let cname = PrincipalName::parse(f.req(4)?)?;
        let ticket_der = f.req(5)?;
        let ticket = Ticket::parse(one(ticket_der, app(1), "Ticket")?)?;
        let enc_part = EncryptedData::parse(f.req(6)?)?;
        f.finish(6)?;
        Ok((
            Self {
                exchange,
                padata,
                crealm,
                cname,
                ticket,
                enc_part,
            },
            ticket_der.to_vec(),
        ))
    }
}

/// One entry of `LastReq`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastReqEntry {
    /// `lr-type`.
    pub lr_type: i32,
    /// `lr-value`.
    pub lr_value: KerberosTime,
}

/// `EncASRepPart` (`[APPLICATION 25]`) or `EncTGSRepPart` (`[APPLICATION 26]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncKdcRepPart {
    /// Which tag the part carries.
    pub exchange: Exchange,
    /// `key`: the session key.
    pub key: EncryptionKey,
    /// `last-req`.
    pub last_req: Vec<LastReqEntry>,
    /// `nonce`.
    pub nonce: u32,
    /// `key-expiration`.
    pub key_expiration: Option<KerberosTime>,
    /// `flags`.
    pub flags: u32,
    /// `authtime`.
    pub authtime: KerberosTime,
    /// `starttime`.
    pub starttime: Option<KerberosTime>,
    /// `endtime`.
    pub endtime: KerberosTime,
    /// `renew-till`.
    pub renew_till: Option<KerberosTime>,
    /// `srealm`.
    pub srealm: String,
    /// `sname`.
    pub sname: PrincipalName,
    /// `caddr`.
    pub caddr: Option<Vec<HostAddress>>,
}

impl EncKdcRepPart {
    /// DER (what goes under `enc-part` once encrypted).
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] when a field exceeds this module's bounds.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let tag = match self.exchange {
            Exchange::As => app(25),
            Exchange::Tgs => app(26),
        };
        let key_der = Scratch(self.key.der()?);
        let mut p = Wiping(vec![
            field(0, &key_der.0)?,
            field(
                1,
                &der_seq_of(&self.last_req, |e| {
                    der_seq(&[
                        field(0, &der_int(i64::from(e.lr_type))?)?,
                        field(1, &e.lr_value.der()?)?,
                    ])
                })?,
            )?,
            field(2, &der_int(i64::from(self.nonce))?)?,
        ]);
        push_opt(&mut p, 3, self.key_expiration.map(KerberosTime::der))?;
        p.push(field(4, &der_flags(self.flags)?)?);
        p.push(field(5, &self.authtime.der()?)?);
        push_opt(&mut p, 6, self.starttime.map(KerberosTime::der))?;
        p.push(field(7, &self.endtime.der()?)?);
        push_opt(&mut p, 8, self.renew_till.map(KerberosTime::der))?;
        p.push(field(9, &der_string(&self.srealm)?)?);
        p.push(field(10, &self.sname.der()?)?);
        push_opt(
            &mut p,
            11,
            self.caddr.as_ref().map(|a| der_seq_of(a, HostAddress::der)),
        )?;
        let body = Scratch(der_seq(&p)?);
        tlv(tag, &body.0)
    }

    /// Decode. Some KDCs tag an AS-REP part as `EncTGSRepPart`; both tags are accepted and
    /// reported in [`EncKdcRepPart::exchange`].
    ///
    /// # Errors
    ///
    /// [`Error`] for any deviation from strict DER or the ASN.1 of RFC 4120.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        if buf.len() > MAX_MESSAGE {
            return Err(Error::TooLong("message"));
        }
        let mut r = Reader::new(buf);
        let (tag, body) = r.take_tlv()?;
        r.finish()?;
        let exchange = match tag {
            t if t == app(25) => Exchange::As,
            t if t == app(26) => Exchange::Tgs,
            _ => return Err(Error::Invalid("EncKDCRepPart tag")),
        };
        let mut f = Fields::new(one(body, TAG_SEQUENCE, "EncKDCRepPart")?);
        let key = EncryptionKey::parse(f.req(0)?)?;
        let last_req = seq_of(
            f.req(1)?,
            |b| {
                let mut g = Fields::new(one(b, TAG_SEQUENCE, "LastReq")?);
                let lr_type = int32(g.req(0)?)?;
                let lr_value = time(g.req(1)?)?;
                g.finish(1)?;
                Ok(LastReqEntry { lr_type, lr_value })
            },
            TAG_SEQUENCE,
        )?;
        let nonce = uint32(f.req(2)?)?;
        let key_expiration = f.opt(3)?.map(time).transpose()?;
        let flags = flags(f.req(4)?)?;
        let authtime = time(f.req(5)?)?;
        let starttime = f.opt(6)?.map(time).transpose()?;
        let endtime = time(f.req(7)?)?;
        let renew_till = f.opt(8)?.map(time).transpose()?;
        let srealm = string(f.req(9)?)?;
        let sname = PrincipalName::parse(f.req(10)?)?;
        let caddr = f.opt(11)?.map(addresses).transpose()?;
        f.finish(11)?;
        Ok(Self {
            exchange,
            key,
            last_req,
            nonce,
            key_expiration,
            flags,
            authtime,
            starttime,
            endtime,
            renew_till,
            srealm,
            sname,
            caddr,
        })
    }
}

/// `KRB-ERROR` (`[APPLICATION 30]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KrbError {
    /// `ctime`.
    pub ctime: Option<KerberosTime>,
    /// `cusec`.
    pub cusec: Option<u32>,
    /// `stime`.
    pub stime: KerberosTime,
    /// `susec`.
    pub susec: u32,
    /// `error-code` (RFC 4120 7.5.9).
    pub error_code: i32,
    /// `crealm`.
    pub crealm: Option<String>,
    /// `cname`.
    pub cname: Option<PrincipalName>,
    /// `realm`.
    pub realm: String,
    /// `sname`.
    pub sname: PrincipalName,
    /// `e-text`. Text from the network: display it, never act on it.
    pub e_text: Option<String>,
    /// `e-data`.
    pub e_data: Option<Vec<u8>>,
}

/// `KDC_ERR_PREAUTH_REQUIRED`, RFC 4120 7.5.9.
pub const KDC_ERR_PREAUTH_REQUIRED: i32 = 25;
/// `KDC_ERR_PREAUTH_FAILED`.
pub const KDC_ERR_PREAUTH_FAILED: i32 = 24;
/// `KDC_ERR_ETYPE_NOSUPP`.
pub const KDC_ERR_ETYPE_NOSUPP: i32 = 14;
/// `KRB_AP_ERR_SKEW`.
pub const KRB_AP_ERR_SKEW: i32 = 37;
/// `KRB_AP_ERR_BAD_INTEGRITY`, RFC 4120 7.5.9.
pub const KRB_AP_ERR_BAD_INTEGRITY: i32 = 31;
/// `KRB_AP_ERR_MODIFIED`, RFC 4120 7.5.9 ("Message stream modified"). MS-KILE 3.4.5 names it for a
/// ticket or authenticator whose decryption shows a modification, where RFC 4120 3.2.3 names
/// [`KRB_AP_ERR_BAD_INTEGRITY`].
pub const KRB_AP_ERR_MODIFIED: i32 = 41;
/// `KRB_AP_ERR_TKT_EXPIRED`, RFC 4120 7.5.9.
pub const KRB_AP_ERR_TKT_EXPIRED: i32 = 32;
/// `KRB_AP_ERR_TKT_NYV`, RFC 4120 7.5.9.
pub const KRB_AP_ERR_TKT_NYV: i32 = 33;
/// `KRB_AP_ERR_REPEAT`, RFC 4120 7.5.9.
pub const KRB_AP_ERR_REPEAT: i32 = 34;
/// `KRB_AP_ERR_NOT_US`, RFC 4120 7.5.9.
pub const KRB_AP_ERR_NOT_US: i32 = 35;
/// `KRB_AP_ERR_BADMATCH`, RFC 4120 7.5.9.
pub const KRB_AP_ERR_BADMATCH: i32 = 36;
/// `KRB_AP_ERR_MSG_TYPE`, RFC 4120 7.5.9.
pub const KRB_AP_ERR_MSG_TYPE: i32 = 40;
/// `KRB_AP_ERR_BADKEYVER`, RFC 4120 7.5.9.
pub const KRB_AP_ERR_BADKEYVER: i32 = 44;
/// `KRB_AP_ERR_NOKEY`, RFC 4120 7.5.9.
pub const KRB_AP_ERR_NOKEY: i32 = 45;
/// `KRB_AP_ERR_INAPP_CKSUM`, RFC 4120 7.5.9.
pub const KRB_AP_ERR_INAPP_CKSUM: i32 = 50;
/// `KRB_AP_PATH_NOT_ACCEPTED`, RFC 4120 7.5.9.
pub const KRB_AP_PATH_NOT_ACCEPTED: i32 = 51;
/// `KRB_ERR_GENERIC`, RFC 4120 7.5.9.
pub const KRB_ERR_GENERIC: i32 = 60;
/// `KDC_ERR_C_PRINCIPAL_UNKNOWN`, RFC 4120 7.5.9.
pub const KDC_ERR_C_PRINCIPAL_UNKNOWN: i32 = 6;
/// `KDC_ERR_S_PRINCIPAL_UNKNOWN`, RFC 4120 7.5.9.
pub const KDC_ERR_S_PRINCIPAL_UNKNOWN: i32 = 7;
/// `KRB_ERR_RESPONSE_TOO_BIG`, RFC 4120 7.5.9: the reply does not fit a UDP datagram; retry over
/// TCP (MS-KILE 3.1.5.5 says it MUST be supported). This crate does no transport: use TCP only.
pub const KRB_ERR_RESPONSE_TOO_BIG: i32 = 52;
/// `KDC_ERR_WRONG_REALM`. RFC 4120 7.5.9 lists 68 as reserved; RFC 6806 7 uses it for a client
/// referral, with the true realm of the client (or a realm that knows better) in `crealm`.
pub const KDC_ERR_WRONG_REALM: i32 = 68;

impl KrbError {
    /// DER.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] when a field exceeds this module's bounds.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut p = vec![field(0, &der_int(5)?)?, field(1, &der_int(30)?)?];
        push_opt(&mut p, 2, self.ctime.map(KerberosTime::der))?;
        push_opt(&mut p, 3, self.cusec.map(|u| der_int(i64::from(u))))?;
        p.push(field(4, &self.stime.der()?)?);
        p.push(field(5, &der_int(i64::from(self.susec))?)?);
        p.push(field(6, &der_int(i64::from(self.error_code))?)?);
        push_opt(&mut p, 7, self.crealm.as_deref().map(der_string))?;
        push_opt(&mut p, 8, self.cname.as_ref().map(PrincipalName::der))?;
        p.push(field(9, &der_string(&self.realm)?)?);
        p.push(field(10, &self.sname.der()?)?);
        push_opt(&mut p, 11, self.e_text.as_deref().map(der_string))?;
        push_opt(&mut p, 12, self.e_data.as_deref().map(der_octets))?;
        tlv(app(30), &der_seq(&p)?)
    }

    /// Decode a `KRB-ERROR`.
    ///
    /// # Errors
    ///
    /// [`Error`] for any deviation from strict DER or the ASN.1 of RFC 4120.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut f = Fields::new(one(
            application(buf, 30, "KRB-ERROR")?,
            TAG_SEQUENCE,
            "KRB-ERROR",
        )?);
        pvno(&mut f, 0)?;
        if msg_type(&mut f, 1)? != 30 {
            return Err(Error::Invalid("KRB-ERROR msg-type"));
        }
        let ctime = f.opt(2)?.map(time).transpose()?;
        let cusec = f.opt(3)?.map(micros).transpose()?;
        let stime = time(f.req(4)?)?;
        let susec = micros(f.req(5)?)?;
        let error_code = int32(f.req(6)?)?;
        let crealm = f.opt(7)?.map(string).transpose()?;
        let cname = f.opt(8)?.map(PrincipalName::parse).transpose()?;
        let realm = string(f.req(9)?)?;
        let sname = PrincipalName::parse(f.req(10)?)?;
        let e_text = f.opt(11)?.map(string).transpose()?;
        let e_data = f.opt(12)?.map(octets).transpose()?;
        f.finish(12)?;
        Ok(Self {
            ctime,
            cusec,
            stime,
            susec,
            error_code,
            crealm,
            cname,
            realm,
            sname,
            e_text,
            e_data,
        })
    }

    /// The pre-authentication hints of a `KDC_ERR_PREAUTH_REQUIRED` error: the entries of
    /// `PA-ETYPE-INFO2`, else of `PA-ETYPE-INFO` (RFC 4120 5.2.7.5: that is the preferred order),
    /// found in `e-data` read as `METHOD-DATA`.
    ///
    /// # Errors
    ///
    /// [`Error`] if `e-data` is present but malformed.
    pub fn etype_info(&self) -> Result<Vec<EtypeInfoEntry>, Error> {
        match &self.e_data {
            Some(d) => etype_info_from(&decode_method_data(d)?),
            None => Ok(Vec::new()),
        }
    }

    /// `e-data` read as `KERB-ERROR-DATA` (MS-KILE 2.2.2), the shape an application server uses
    /// for skew recovery and a KDC for extended errors. `None` when there is no `e-data`.
    ///
    /// # Errors
    ///
    /// [`Error`] if `e-data` is present but is not a `KERB-ERROR-DATA`: for most error codes it
    /// is `METHOD-DATA` or free-form, so call this only where the code says so.
    pub fn kerb_error_data(&self) -> Result<Option<KerbErrorData>, Error> {
        self.e_data
            .as_deref()
            .map(KerbErrorData::decode)
            .transpose()
    }

    /// The `KERB-EXT-ERROR` (MS-KILE 2.2.1) of a `KERB-ERROR-DATA` of type
    /// [`KERB_ERR_TYPE_EXTENDED`], if `e-data` is one. Only a client that set
    /// `GSS_C_EXTENDED_ERROR_FLAG` can expect one.
    ///
    /// # Errors
    ///
    /// [`Error`] if `e-data` is present but malformed, or the extended error is not 12 octets.
    pub fn kerb_ext_error(&self) -> Result<Option<KerbExtError>, Error> {
        match self.kerb_error_data()? {
            Some(d) if d.data_type == KERB_ERR_TYPE_EXTENDED => {
                let v = d
                    .data_value
                    .ok_or(Error::Invalid("KERB-EXT-ERROR missing"))?;
                KerbExtError::decode(&v).map(Some)
            }
            _ => Ok(None),
        }
    }

    /// Say what the error means for the caller, as far as the specifications define the
    /// structure. Nothing is retried; see [`ErrorKind`].
    ///
    /// # Errors
    ///
    /// [`Error`] if the `e-data` of a `KDC_ERR_PREAUTH_REQUIRED` is not well-formed `METHOD-DATA`.
    pub fn classify(&self) -> Result<ErrorKind, Error> {
        Ok(match self.error_code {
            KDC_ERR_PREAUTH_REQUIRED => {
                let padata = match &self.e_data {
                    Some(d) => decode_method_data(d)?,
                    None => Vec::new(),
                };
                ErrorKind::PreauthRequired {
                    etype_info: etype_info_from(&padata)?,
                    methods: padata.iter().map(|p| p.padata_type).collect(),
                }
            }
            KDC_ERR_PREAUTH_FAILED => ErrorKind::PreauthFailed,
            KRB_AP_ERR_SKEW => ErrorKind::ClockSkew {
                server_time: self.stime,
                server_usec: self.susec,
                recovery_offered: matches!(
                    self.kerb_error_data(),
                    Ok(Some(d)) if d.data_type == KERB_AP_ERR_TYPE_SKEW_RECOVERY
                ),
            },
            KRB_ERR_RESPONSE_TOO_BIG => ErrorKind::ResponseTooBig,
            KDC_ERR_WRONG_REALM => ErrorKind::WrongRealm {
                crealm: self.crealm.clone(),
                realm: self.realm.clone(),
            },
            other => ErrorKind::Other(other),
        })
    }

    /// The time to build a new authenticator with after `KRB_AP_ERR_SKEW`, but only when the
    /// error carries a `KERB-ERROR-DATA` of type [`KERB_AP_ERR_TYPE_SKEW_RECOVERY`], which is the
    /// case in which MS-KILE 3.2.5.8 has a client retry the AP-REQ with the time of the
    /// `KRB-ERROR`. Whether to retry, once, is the caller's decision.
    ///
    /// The time is the peer's, unauthenticated (a `KRB-ERROR` is not integrity protected), and
    /// nothing here bounds it: an attacker on the path can make a client mint an authenticator for
    /// any instant. See [`KrbError::skew_retry_time_within`] for a bounded form and [`RetryGuard`]
    /// for the one-retry rule.
    #[must_use]
    pub fn skew_retry_time(&self) -> Option<(KerberosTime, u32)> {
        match self.classify() {
            Ok(ErrorKind::ClockSkew {
                server_time,
                server_usec,
                recovery_offered: true,
            }) => Some((server_time, server_usec)),
            _ => None,
        }
    }

    /// [`KrbError::skew_retry_time`], but `None` also when the offered time is more than
    /// `max_offset_secs` seconds away from `local_now`, the caller's own clock reading. The
    /// default of the unbounded form is no bound; a caller that only wants to correct a skew of
    /// minutes passes, say, a day, so that a forged `KRB-ERROR` cannot push the authenticator
    /// years into the past or future. The window is a policy of the caller: this crate reads no
    /// clock.
    #[must_use]
    pub fn skew_retry_time_within(
        &self,
        local_now: KerberosTime,
        max_offset_secs: u32,
    ) -> Option<(KerberosTime, u32)> {
        let (t, usec) = self.skew_retry_time()?;
        let off = t.unix().abs_diff(local_now.unix());
        (off <= u64::from(max_offset_secs)).then_some((t, usec))
    }
}

/// The one-retry rule of MS-KILE 3.2.5.8 for clock skew recovery, as a value the caller holds
/// for one authentication attempt. Nothing in this module retries by itself: the caller decides,
/// and an unbounded retry loop against a hostile or broken peer is the failure this guards
/// against.
///
/// ```
/// use rdpkit::kerberos::RetryGuard;
/// let mut guard = RetryGuard::default();
/// assert!(guard.try_acquire()); // the first retry is allowed
/// assert!(!guard.try_acquire()); // a second is not
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetryGuard {
    used: bool,
}

impl RetryGuard {
    /// A guard that has not allowed a retry yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `true` the first time, `false` every time after. Call it just before building the retried
    /// message, after [`KrbError::skew_retry_time_within`] has returned a time.
    pub fn try_acquire(&mut self) -> bool {
        !core::mem::replace(&mut self.used, true)
    }
}

/// `KERB-ERROR-DATA.data-type` for clock skew recovery (MS-KILE 2.2.2,
/// `KERB_AP_ERR_TYPE_SKEW_RECOVERY`).
pub const KERB_AP_ERR_TYPE_SKEW_RECOVERY: i32 = 2;
/// `KERB-ERROR-DATA.data-type` for extended errors (MS-KILE 2.2.2, `KERB_ERR_TYPE_EXTENDED`).
pub const KERB_ERR_TYPE_EXTENDED: i32 = 3;

/// `KERB-ERROR-DATA` (MS-KILE 2.2.2), the `e-data` of some `KRB-ERROR`s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KerbErrorData {
    /// `data-type` ([`KERB_AP_ERR_TYPE_SKEW_RECOVERY`] or [`KERB_ERR_TYPE_EXTENDED`]).
    pub data_type: i32,
    /// `data-value`: NULL (absent) for skew recovery, a `KERB-EXT-ERROR` for extended errors.
    ///
    /// MS-KILE 2.2.2 says the value is "NULL" for skew recovery while the ASN.1 is `[2] OCTET
    /// STRING OPTIONAL`, which can carry only an absent field or an octet string. A peer that writes
    /// the word literally would send `[2] { 05 00 }`, an ASN.1 `NULL`: [`KerbErrorData::decode`]
    /// accepts exactly that as present and empty (`Some(vec![])`). That is this crate's reading
    /// of the text, not a captured form; the encoder never writes it.
    pub data_value: Option<Vec<u8>>,
}

impl KerbErrorData {
    /// The `KERB-ERROR-DATA` an application server puts in the `e-data` of a `KRB_AP_ERR_SKEW`
    /// (MS-KILE 3.4.5 and 2.2.2): `data-type` [`KERB_AP_ERR_TYPE_SKEW_RECOVERY`] and no
    /// `data-value`. MS-KILE says the value is "NULL"; the ASN.1 (`OCTET STRING OPTIONAL`) is
    /// read as absent. Whether Windows needs a literal `05 00` there is unverified.
    #[must_use]
    pub fn skew_recovery() -> Self {
        Self {
            data_type: KERB_AP_ERR_TYPE_SKEW_RECOVERY,
            data_value: None,
        }
    }

    /// DER.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] when a field exceeds this module's bounds.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut p = vec![field(1, &der_int(i64::from(self.data_type))?)?];
        push_opt(&mut p, 2, self.data_value.as_deref().map(der_octets))?;
        der_seq(&p)
    }

    /// Decode.
    ///
    /// # Errors
    ///
    /// [`Error`] for any deviation from strict DER or the ASN.1 of MS-KILE 2.2.2.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        if buf.len() > MAX_MESSAGE {
            return Err(Error::TooLong("KERB-ERROR-DATA"));
        }
        let mut f = Fields::new(one(buf, TAG_SEQUENCE, "KERB-ERROR-DATA")?);
        let data_type = int32(f.req(1)?)?;
        let data_value = match f.opt(2)? {
            // The literal ASN.1 NULL for the "NULL" of MS-KILE 2.2.2: present and empty.
            Some([0x05, 0x00]) => Some(Vec::new()),
            Some(inner) => Some(octets(inner)?),
            None => None,
        };
        f.finish(2)?;
        Ok(Self {
            data_type,
            data_value,
        })
    }
}

/// `KERB-EXT-ERROR` (MS-KILE 2.2.1): three 32-bit words. **The octet layout is not stated** (the
/// page gives a C `typedef` only); little-endian words, 12 octets in all, is the reading here and
/// is unverified against a KDC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KerbExtError {
    /// `status`: an NTSTATUS value (MS-ERREF 2.3).
    pub status: u32,
    /// `reserved`: zero, ignored on receipt.
    pub reserved: u32,
    /// `flags`: 1; other bits SHOULD be ignored on receipt.
    pub flags: u32,
}

impl KerbExtError {
    /// Read the 12 octets.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] unless there are exactly 12.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let b: [u8; 12] = buf
            .try_into()
            .map_err(|_| Error::Invalid("KERB-EXT-ERROR"))?;
        let w = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        Ok(Self {
            status: w(0),
            reserved: w(4),
            flags: w(8),
        })
    }

    /// The 12 octets, little-endian words.
    #[must_use]
    pub fn encode(&self) -> [u8; 12] {
        let mut o = [0u8; 12];
        o[..4].copy_from_slice(&self.status.to_le_bytes());
        o[4..8].copy_from_slice(&self.reserved.to_le_bytes());
        o[8..].copy_from_slice(&self.flags.to_le_bytes());
        o
    }
}

/// What a `KRB-ERROR` means for the caller ([`KrbError::classify`]). **Nothing here retries
/// anything**: every variant is information for the caller, who owns the decision and the
/// transport.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// `KDC_ERR_PREAUTH_REQUIRED` (RFC 4120 5.2.7.4, 5.9.1): the `METHOD-DATA` of the error. Answer
    /// with [`AsClient::build_as_req_preauth`] (the client remembers the hints itself when the
    /// error went through [`AsClient::process_error`]).
    PreauthRequired {
        /// The `PA-ETYPE-INFO2` entries, else the `PA-ETYPE-INFO` ones.
        etype_info: Vec<EtypeInfoEntry>,
        /// The `padata-type` of every element, in order: which pre-authentication methods the KDC
        /// listed (`PA_ENC_TIMESTAMP` is 2, `PA-PK-AS-REQ` 16, `PA-FX-FAST` 136, ...).
        methods: Vec<i32>,
    },
    /// `KDC_ERR_PREAUTH_FAILED`: the pre-authentication did not verify, the usual meaning being a
    /// wrong key. **Do not resend with the same secret.** A Windows account is recalled (not read
    /// in the specifications here) to count each such failure toward lockout.
    PreauthFailed,
    /// `KRB_AP_ERR_SKEW` (RFC 4120 7.5.9): the clocks differ too much. `server_time` and
    /// `server_usec` are the `stime` and `susec` of the error. `recovery_offered` says the error
    /// carries a `KERB-ERROR-DATA` of type [`KERB_AP_ERR_TYPE_SKEW_RECOVERY`], the case in which
    /// MS-KILE 3.2.5.8 has a client retry the AP-REQ with this time
    /// ([`KrbError::skew_retry_time`]).
    ClockSkew {
        /// `stime`.
        server_time: KerberosTime,
        /// `susec`.
        server_usec: u32,
        /// Whether `e-data` is a skew-recovery `KERB-ERROR-DATA`.
        recovery_offered: bool,
    },
    /// `KDC_ERR_WRONG_REALM` (RFC 6806 7): a client referral. The new AS-REQ goes to the realm in
    /// `crealm` with the same client name. (RFC 6806 7 also says "the realm field of the Kerberos
    /// error message", which for an error from that realm's own KDC names the realm that answered
    /// and cannot be the referral; `crealm` is the reading used here, and both are given.) The
    /// client MUST NOT use the `cname` of the error; limit the referrals followed (RFC 6806 7
    /// suggests 5) and accept only realms local policy trusts. [`AsExchange`] does so.
    WrongRealm {
        /// `crealm` of the error: the referral target.
        crealm: Option<String>,
        /// `realm` of the error: the realm that answered.
        realm: String,
    },
    /// `KRB_ERR_RESPONSE_TOO_BIG` (RFC 4120 7.2.1): the reply does not fit a UDP datagram, so the
    /// request must be sent over TCP.
    ResponseTooBig,
    /// Any other error code.
    Other(i32),
}

/// One entry of `ETYPE-INFO` or `ETYPE-INFO2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EtypeInfoEntry {
    /// `etype`.
    pub etype: i32,
    /// `salt` (the octets of the `OCTET STRING` or `KerberosString`).
    pub salt: Option<Vec<u8>>,
    /// `s2kparams` (`ETYPE-INFO2` only).
    pub s2kparams: Option<Vec<u8>>,
}

impl EtypeInfoEntry {
    /// DER of an `ETYPE-INFO2` (`info2`) or `ETYPE-INFO` list.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] when a field exceeds this module's bounds.
    pub fn encode_list(entries: &[Self], info2: bool) -> Result<Vec<u8>, Error> {
        der_seq_of(entries, |e| {
            let mut p = vec![field(0, &der_int(i64::from(e.etype))?)?];
            if let Some(s) = &e.salt {
                let inner = if info2 {
                    tlv(TAG_GENERAL_STRING, s)?
                } else {
                    der_octets(s)?
                };
                p.push(field(1, &inner)?);
            }
            if info2 {
                push_opt(&mut p, 2, e.s2kparams.as_deref().map(der_octets))?;
            }
            der_seq(&p)
        })
    }

    fn parse_list(buf: &[u8], info2: bool) -> Result<Vec<Self>, Error> {
        let list = seq_of(
            buf,
            |b| {
                let mut f = Fields::new(one(b, TAG_SEQUENCE, "ETYPE-INFO")?);
                let etype = int32(f.req(0)?)?;
                let salt = match f.opt(1)? {
                    Some(i) if info2 => Some(one(i, TAG_GENERAL_STRING, "salt")?.to_vec()),
                    Some(i) => Some(octets(i)?),
                    None => None,
                };
                if matches!(&salt, Some(s) if s.len() > MAX_STRING) {
                    return Err(Error::TooLong("salt"));
                }
                let s2kparams = if info2 {
                    f.opt(2)?.map(octets).transpose()?
                } else {
                    None
                };
                f.finish(if info2 { 2 } else { 1 })?;
                Ok(Self {
                    etype,
                    salt,
                    s2kparams,
                })
            },
            TAG_SEQUENCE,
        )?;
        // ETYPE-INFO2 is `SEQUENCE SIZE (1..MAX) OF` (RFC 4120 5.2.7.5); ETYPE-INFO has no bound.
        if info2 && list.is_empty() {
            return Err(Error::Invalid("empty ETYPE-INFO2"));
        }
        Ok(list)
    }
}

/// The key-selection hints in a set of `PA-DATA`: `PA-ETYPE-INFO2` first, then `PA-ETYPE-INFO`.
///
/// # Errors
///
/// [`Error`] if the chosen hint is malformed.
pub fn etype_info_from(padata: &[PaData]) -> Result<Vec<EtypeInfoEntry>, Error> {
    if let Some(p) = padata.iter().find(|p| p.padata_type == PA_ETYPE_INFO2) {
        return EtypeInfoEntry::parse_list(&p.padata_value, true);
    }
    if let Some(p) = padata.iter().find(|p| p.padata_type == PA_ETYPE_INFO) {
        return EtypeInfoEntry::parse_list(&p.padata_value, false);
    }
    Ok(Vec::new())
}

/// `PA-ENC-TS-ENC`, the plaintext of the pre-authentication timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaEncTsEnc {
    /// `patimestamp`.
    pub patimestamp: KerberosTime,
    /// `pausec`.
    pub pausec: Option<u32>,
}

impl PaEncTsEnc {
    /// DER.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] cannot occur in practice; the type is shared with the other encoders.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut p = vec![field(0, &self.patimestamp.der()?)?];
        push_opt(&mut p, 1, self.pausec.map(|u| der_int(i64::from(u))))?;
        der_seq(&p)
    }

    /// Decode.
    ///
    /// # Errors
    ///
    /// [`Error`] for any deviation from strict DER or the ASN.1 of RFC 4120.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut f = Fields::new(one(buf, TAG_SEQUENCE, "PA-ENC-TS-ENC")?);
        let patimestamp = time(f.req(0)?)?;
        let pausec = f.opt(1)?.map(micros).transpose()?;
        f.finish(1)?;
        Ok(Self {
            patimestamp,
            pausec,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// AP exchange messages
// ---------------------------------------------------------------------------------------------

/// `AP-REQ` (`[APPLICATION 14]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApReq {
    /// `ap-options`.
    pub ap_options: u32,
    /// `ticket`.
    pub ticket: Ticket,
    /// `authenticator`, encrypted.
    pub authenticator: EncryptedData,
}

impl ApReq {
    /// DER.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] when a field exceeds this module's bounds.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.encode_with_ticket_der(&self.ticket.encode()?)
    }

    /// DER with `ticket_der` (a complete `Ticket`, for example [`TicketGrant::ticket_der`]) in place
    /// of the re-encoded [`ApReq::ticket`].
    ///
    /// # Errors
    ///
    /// [`Error`] if `ticket_der` is not a well-formed ticket; [`Error::TooLong`] as
    /// [`ApReq::encode`].
    pub fn encode_with_ticket_der(&self, ticket_der: &[u8]) -> Result<Vec<u8>, Error> {
        Ticket::decode(ticket_der)?;
        tlv(
            app(14),
            &der_seq(&[
                field(0, &der_int(5)?)?,
                field(1, &der_int(14)?)?,
                field(2, &der_flags(self.ap_options)?)?,
                field(3, ticket_der)?,
                field(4, &self.authenticator.der()?)?,
            ])?,
        )
    }

    /// Decode.
    ///
    /// # Errors
    ///
    /// [`Error`] for any deviation from strict DER or the ASN.1 of RFC 4120.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut f = Fields::new(one(
            application(buf, 14, "AP-REQ")?,
            TAG_SEQUENCE,
            "AP-REQ",
        )?);
        pvno(&mut f, 0)?;
        if msg_type(&mut f, 1)? != 14 {
            return Err(Error::Invalid("AP-REQ msg-type"));
        }
        let ap_options = flags(f.req(2)?)?;
        let ticket = Ticket::parse(one(f.req(3)?, app(1), "Ticket")?)?;
        let authenticator = EncryptedData::parse(f.req(4)?)?;
        f.finish(4)?;
        Ok(Self {
            ap_options,
            ticket,
            authenticator,
        })
    }
}

/// `Authenticator` (`[APPLICATION 2]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authenticator {
    /// `crealm`.
    pub crealm: String,
    /// `cname`.
    pub cname: PrincipalName,
    /// `cksum`.
    pub cksum: Option<Checksum>,
    /// `cusec`.
    pub cusec: u32,
    /// `ctime`.
    pub ctime: KerberosTime,
    /// `subkey`.
    pub subkey: Option<EncryptionKey>,
    /// `seq-number`.
    pub seq_number: Option<u32>,
    /// `authorization-data`.
    pub authorization_data: Option<Vec<AuthorizationDatum>>,
}

impl Authenticator {
    /// DER.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] when a field exceeds this module's bounds.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut p = Wiping(vec![
            field(0, &der_int(5)?)?,
            field(1, &der_string(&self.crealm)?)?,
            field(2, &self.cname.der()?)?,
        ]);
        push_opt(&mut p, 3, self.cksum.as_ref().map(Checksum::der))?;
        p.push(field(4, &der_int(i64::from(self.cusec))?)?);
        p.push(field(5, &self.ctime.der()?)?);
        push_opt(&mut p, 6, self.subkey.as_ref().map(EncryptionKey::der))?;
        push_opt(&mut p, 7, self.seq_number.map(|s| der_int(i64::from(s))))?;
        push_opt(
            &mut p,
            8,
            self.authorization_data
                .as_ref()
                .map(|a| der_seq_of(a, AuthorizationDatum::der)),
        )?;
        let body = Scratch(der_seq(&p)?);
        tlv(app(2), &body.0)
    }

    /// Decode.
    ///
    /// # Errors
    ///
    /// [`Error`] for any deviation from strict DER or the ASN.1 of RFC 4120.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut f = Fields::new(one(
            application(buf, 2, "Authenticator")?,
            TAG_SEQUENCE,
            "Authenticator",
        )?);
        pvno(&mut f, 0)?;
        let crealm = string(f.req(1)?)?;
        let cname = PrincipalName::parse(f.req(2)?)?;
        let cksum = f.opt(3)?.map(Checksum::parse).transpose()?;
        let cusec = micros(f.req(4)?)?;
        let ctime = time(f.req(5)?)?;
        let subkey = f.opt(6)?.map(EncryptionKey::parse).transpose()?;
        let seq_number = f.opt(7)?.map(uint32).transpose()?;
        let authorization_data = f.opt(8)?.map(authz).transpose()?;
        f.finish(8)?;
        Ok(Self {
            crealm,
            cname,
            cksum,
            cusec,
            ctime,
            subkey,
            seq_number,
            authorization_data,
        })
    }
}

/// `AP-REP` (`[APPLICATION 15]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApRep {
    /// `enc-part`.
    pub enc_part: EncryptedData,
}

impl ApRep {
    /// DER.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] when a field exceeds this module's bounds.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        tlv(
            app(15),
            &der_seq(&[
                field(0, &der_int(5)?)?,
                field(1, &der_int(15)?)?,
                field(2, &self.enc_part.der()?)?,
            ])?,
        )
    }

    /// Decode.
    ///
    /// # Errors
    ///
    /// [`Error`] for any deviation from strict DER or the ASN.1 of RFC 4120.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut f = Fields::new(one(
            application(buf, 15, "AP-REP")?,
            TAG_SEQUENCE,
            "AP-REP",
        )?);
        pvno(&mut f, 0)?;
        if msg_type(&mut f, 1)? != 15 {
            return Err(Error::Invalid("AP-REP msg-type"));
        }
        let enc_part = EncryptedData::parse(f.req(2)?)?;
        f.finish(2)?;
        Ok(Self { enc_part })
    }
}

/// `EncAPRepPart` (`[APPLICATION 27]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncApRepPart {
    /// `ctime`: must equal the authenticator's.
    pub ctime: KerberosTime,
    /// `cusec`: must equal the authenticator's.
    pub cusec: u32,
    /// `subkey`: the acceptor's subkey, if it asserts one.
    pub subkey: Option<EncryptionKey>,
    /// `seq-number`.
    pub seq_number: Option<u32>,
}

impl EncApRepPart {
    /// DER.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] when a field exceeds this module's bounds.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut p = Wiping(vec![
            field(0, &self.ctime.der()?)?,
            field(1, &der_int(i64::from(self.cusec))?)?,
        ]);
        push_opt(&mut p, 2, self.subkey.as_ref().map(EncryptionKey::der))?;
        push_opt(&mut p, 3, self.seq_number.map(|s| der_int(i64::from(s))))?;
        let body = Scratch(der_seq(&p)?);
        tlv(app(27), &body.0)
    }

    /// Decode.
    ///
    /// # Errors
    ///
    /// [`Error`] for any deviation from strict DER or the ASN.1 of RFC 4120.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut f = Fields::new(one(
            application(buf, 27, "EncAPRepPart")?,
            TAG_SEQUENCE,
            "EncAPRepPart",
        )?);
        let ctime = time(f.req(0)?)?;
        let cusec = micros(f.req(1)?)?;
        let subkey = f.opt(2)?.map(EncryptionKey::parse).transpose()?;
        let seq_number = f.opt(3)?.map(uint32).transpose()?;
        f.finish(3)?;
        Ok(Self {
            ctime,
            cusec,
            subkey,
            seq_number,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// The client exchanges
// ---------------------------------------------------------------------------------------------

/// What the client knows that unlocks its long-term key: a password (turned into a key once the
/// KDC has said which salt and iteration count to use) or a key computed elsewhere. Redacted on
/// `Debug`; the password is wiped on drop.
pub struct ClientSecret(SecretInner);

enum SecretInner {
    Password(Vec<u8>),
    Key(EncryptionKey),
}

impl ClientSecret {
    /// A password.
    #[must_use]
    pub fn password(password: &str) -> Self {
        Self(SecretInner::Password(password.as_bytes().to_vec()))
    }

    /// A long-term key, for example from a keytab or `string_to_key` run earlier.
    #[must_use]
    pub fn key(key: EncryptionKey) -> Self {
        Self(SecretInner::Key(key))
    }

    fn key_for(
        &self,
        etype: i32,
        salt: &[u8],
        s2kparams: Option<&[u8]>,
    ) -> Result<EncryptionKey, Error> {
        match &self.0 {
            SecretInner::Password(p) => string_to_key(etype, p, salt, s2kparams),
            SecretInner::Key(k) if k.keytype == etype => Ok(k.clone()),
            SecretInner::Key(_) => Err(Error::Invalid("key does not match encryption type")),
        }
    }
}

impl Drop for ClientSecret {
    fn drop(&mut self) {
        if let SecretInner::Password(p) = &mut self.0 {
            wipe(p);
        }
    }
}

impl fmt::Debug for ClientSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientSecret(<redacted>)")
    }
}

/// The answer of a KDC or an acceptor: the thing asked for, or a `KRB-ERROR`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply<T> {
    /// The expected reply, checked.
    Granted(T),
    /// A `KRB-ERROR` instead (decoded, not acted on).
    Error(KrbError),
}

/// A ticket with the session key and the times that came with it: the output of an AS or TGS
/// exchange and the input of the next step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketGrant {
    /// The ticket.
    pub ticket: Ticket,
    /// The DER of the ticket exactly as the KDC sent it (empty if the grant was built by hand).
    /// [`build_tgs_req`] and [`ApReqOptions::ticket_der`] put it into messages verbatim instead of
    /// re-encoding [`TicketGrant::ticket`].
    pub ticket_der: Vec<u8>,
    /// The session key from the encrypted part.
    pub session_key: EncryptionKey,
    /// `crealm`.
    pub crealm: String,
    /// `cname`.
    pub cname: PrincipalName,
    /// `srealm`.
    pub srealm: String,
    /// `sname`.
    pub sname: PrincipalName,
    /// `flags`.
    pub flags: u32,
    /// `authtime`.
    pub authtime: KerberosTime,
    /// `starttime`.
    pub starttime: Option<KerberosTime>,
    /// `endtime`.
    pub endtime: KerberosTime,
    /// `renew-till`.
    pub renew_till: Option<KerberosTime>,
}

/// Inputs of an AS-REQ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsParams {
    /// Client principal.
    pub cname: PrincipalName,
    /// Client (and KDC) realm.
    pub realm: String,
    /// Service asked for, `krbtgt/REALM` for a TGT.
    pub sname: PrincipalName,
    /// `kdc-options`.
    pub kdc_options: u32,
    /// Requested end time.
    pub till: KerberosTime,
    /// Fresh random `nonce`, from the caller.
    pub nonce: u32,
    /// Encryption types in preference order.
    pub etypes: Vec<i32>,
}

impl AsParams {
    /// A request for a TGT: `NT-PRINCIPAL` client, `krbtgt/REALM`, `forwardable`, `renewable-ok`,
    /// `canonicalize`, types AES-256, AES-128, RC4-HMAC.
    #[must_use]
    pub fn for_tgt(user: &str, realm: &str, till: KerberosTime, nonce: u32) -> Self {
        Self {
            cname: PrincipalName::new(name_type::PRINCIPAL, &[user]),
            realm: String::from(realm),
            sname: PrincipalName::krbtgt(realm),
            kdc_options: flag::FORWARDABLE | flag::RENEWABLE_OK | flag::CANONICALIZE,
            till,
            nonce,
            etypes: vec![
                ETYPE_AES256_CTS_HMAC_SHA1_96,
                ETYPE_AES128_CTS_HMAC_SHA1_96,
                ETYPE_RC4_HMAC,
            ],
        }
    }
}

/// What an [`AsClient`] accepts from the KDC beyond what the request fixes: the policy points
/// of the AS exchange (RFC 6806 13.1 warns that `canonicalize` lets a KDC answer with other names,
/// and the key-selection hints of a `KRB-ERROR` are unauthenticated).
///
/// The default is strict where the data is unauthenticated:
///
/// * `allow_canonical_change` is `false`: with `canonicalize` requested, the reply's `crealm` and
///   `srealm` must still be the requested realm (compared case-insensitively, [`names_eq`]). A
///   change of realm (an enterprise name that maps to another realm) needs `true`. The client
///   name inside the realm may change under `canonicalize` (RFC 6806 4, for example a UPN to a
///   logon name); `cname` and `crealm` of a `KDC-REP` are NOT covered by the encrypted part (RFC
///   4120 5.4.2: `EncKDCRepPart` carries `srealm` and `sname` only), so a KDC or an attacker that
///   shares a password between two principals can substitute one for the other and the key still
///   opens the reply. A caller that must pin the client name checks it itself with
///   [`AsClient::process_as_rep_with`].
/// * `allow_rc4` is `false`: an encryption type named by a `PA-ETYPE-INFO2` or `PA-ETYPE-INFO`
///   hint in a `KRB-ERROR` (unauthenticated, so an attacker can forge it) selects the type of the
///   `PA-ENC-TIMESTAMP` only if it is AES (17 or 18), unless this is set. RC4-HMAC would put an
///   offline-crackable timestamp on the wire under the password hash. The type the caller listed
///   first in [`AsParams::etypes`] is used when no hint is acceptable, as before.
/// * `max_s2k_iterations` is [`MAX_S2K_ITERATIONS`] (1 000 000, a few seconds of PBKDF2 in this
///   crate); the `s2kparams` of a hint above the cap are refused with [`Error::TooLong`] before
///   any hashing. RFC 3962 4 says a limit SHOULD be at least 50 000; lower this if the KDC is not
///   trusted to bound its own cost.
/// * `min_s2k_iterations` is 4096, the default count of RFC 3962 4. A forged `KRB-ERROR` with a
///   low count would otherwise have the client send a `PA-ENC-TIMESTAMP` under a key that is cheap
///   to search from the password (RFC 3962 8 says bounds may be enforced and should be
///   configurable). It applies to a password only; lower it for a KDC that uses fewer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsPolicy {
    /// Accept a reply whose realm differs from the requested one when `canonicalize` was
    /// requested. Default `false`.
    pub allow_canonical_change: bool,
    /// Let a `KRB-ERROR` hint select RC4-HMAC. Default `false`.
    pub allow_rc4: bool,
    /// Largest PBKDF2 iteration count taken from a hint. Default [`MAX_S2K_ITERATIONS`].
    pub max_s2k_iterations: u32,
    /// Smallest PBKDF2 iteration count used with a password. Default 4096.
    pub min_s2k_iterations: u32,
}

impl Default for AsPolicy {
    fn default() -> Self {
        Self {
            allow_canonical_change: false,
            allow_rc4: false,
            max_s2k_iterations: MAX_S2K_ITERATIONS,
            min_s2k_iterations: 4096,
        }
    }
}

impl AsPolicy {
    /// Whether a hint may select `etype`.
    fn hint_allows(&self, etype: i32) -> bool {
        matches!(
            etype,
            ETYPE_AES128_CTS_HMAC_SHA1_96 | ETYPE_AES256_CTS_HMAC_SHA1_96
        ) || (self.allow_rc4 && etype == ETYPE_RC4_HMAC)
    }
}

fn is_error(buf: &[u8]) -> bool {
    buf.first() == Some(&app(30))
}

/// The AS exchange, client side (RFC 4120 3.1).
///
/// ```text
/// build_as_req ----------------------> KDC
///              <---------------------- KRB-ERROR(PREAUTH_REQUIRED)   process_error
/// build_as_req_preauth --------------> KDC
///              <---------------------- AS-REP                        process_as_rep
/// ```
#[derive(Debug)]
pub struct AsClient {
    params: AsParams,
    secret: ClientSecret,
    hints: Vec<EtypeInfoEntry>,
    pac_request: Option<bool>,
    policy: AsPolicy,
}

impl AsClient {
    /// Start an exchange.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if no encryption type is requested or one is not implemented.
    pub fn new(params: AsParams, secret: ClientSecret) -> Result<Self, Error> {
        check_etypes(&params.etypes)?;
        Ok(Self {
            params,
            secret,
            hints: Vec::new(),
            pac_request: None,
            policy: AsPolicy::default(),
        })
    }

    /// Replace the [`AsPolicy`] (the default is the strict one).
    #[must_use]
    pub fn with_policy(mut self, policy: AsPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// The policy's bounds on the iteration count taken from a hint.
    fn check_s2k(&self, etype: i32, s2k: Option<&[u8]>) -> Result<(), Error> {
        if etype == ETYPE_RC4_HMAC {
            return Ok(());
        }
        let password = matches!(self.secret.0, SecretInner::Password(_));
        let count = match s2k.map(<[u8; 4]>::try_from) {
            None => 4096,
            Some(Ok(b)) => u32::from_be_bytes(b),
            Some(Err(_)) if password => return Err(Error::Invalid("s2kparams")),
            Some(Err(_)) => return Ok(()),
        };
        // Zero means 2^32 (RFC 3962 4).
        let max = self.policy.max_s2k_iterations.min(MAX_S2K_ITERATIONS);
        if count > max || (password && count == 0) {
            return Err(Error::TooLong("string-to-key iteration count"));
        }
        if password && count < self.policy.min_s2k_iterations {
            return Err(Error::Invalid(
                "string-to-key iteration count below the policy minimum",
            ));
        }
        Ok(())
    }

    /// The key for `etype`, after the policy's bounds on the iteration count taken from a hint.
    fn key_for(&self, etype: i32, salt: &[u8], s2k: Option<&[u8]>) -> Result<EncryptionKey, Error> {
        self.check_s2k(etype, s2k)?;
        self.secret.key_for(etype, salt, s2k)
    }

    /// Take the hints of a `KDC_ERR_PREAUTH_REQUIRED` only if the pre-authentication they lead
    /// to can be built: otherwise a forged error would leave an exchange unable to go on.
    fn accept_hints(&mut self, hints: Vec<EtypeInfoEntry>) -> Result<(), Error> {
        let previous = core::mem::replace(&mut self.hints, hints);
        let etype = self.preauth_etype();
        let (_, s2k) = self.salt_for(etype, &[]);
        let checked = self.check_s2k(etype, s2k.as_deref());
        if checked.is_err() {
            self.hints = previous;
        }
        checked
    }

    /// Put `PA-PAC-REQUEST` ([`PaData::pac_request`]) with this `include-pac` value into both
    /// AS-REQs, after any `PA-ENC-TIMESTAMP` (the order is this crate's choice; no specification
    /// read fixes it). MS-KILE 3.2.5.5 is recalled, in the interop note, to say the Windows client
    /// always sends it; a KDC issues a PAC by default, so omitting it (the default here) drops
    /// nothing.
    #[must_use]
    pub fn with_pac_request(mut self, include_pac: bool) -> Self {
        self.pac_request = Some(include_pac);
        self
    }

    fn extra_padata(&self) -> Result<Vec<PaData>, Error> {
        self.pac_request
            .map(PaData::pac_request)
            .into_iter()
            .collect()
    }

    fn body(&self) -> KdcReqBody {
        KdcReqBody {
            kdc_options: self.params.kdc_options,
            cname: Some(self.params.cname.clone()),
            realm: self.params.realm.clone(),
            sname: Some(self.params.sname.clone()),
            from: None,
            till: self.params.till,
            rtime: None,
            nonce: self.params.nonce,
            etype: self.params.etypes.clone(),
            addresses: None,
            enc_authorization_data: None,
            additional_tickets: None,
        }
    }

    /// The first AS-REQ, without pre-authentication.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] when a parameter exceeds this module's bounds.
    pub fn build_as_req(&self) -> Result<Vec<u8>, Error> {
        KdcReq {
            exchange: Exchange::As,
            padata: self.extra_padata()?,
            req_body: self.body(),
        }
        .encode()
    }

    /// Decode a `KRB-ERROR` answer and remember its key-selection hints (`PA-ETYPE-INFO2`, else
    /// `PA-ETYPE-INFO`) when it is `KDC_ERR_PREAUTH_REQUIRED`. The caller decides what any error
    /// means.
    ///
    /// # Errors
    ///
    /// [`Error`] if the message is not a well-formed `KRB-ERROR`.
    pub fn process_error(&mut self, buf: &[u8]) -> Result<KrbError, Error> {
        let e = KrbError::decode(buf)?;
        if e.error_code == KDC_ERR_PREAUTH_REQUIRED {
            self.hints = e.etype_info()?;
        }
        Ok(e)
    }

    /// The hint used for `etype`, else the default salt.
    fn salt_for(&self, etype: i32, from_reply: &[EtypeInfoEntry]) -> (Vec<u8>, Option<Vec<u8>>) {
        let entry = from_reply
            .iter()
            .chain(&self.hints)
            .find(|h| h.etype == etype);
        let salt = entry
            .and_then(|h| h.salt.clone())
            .unwrap_or_else(|| default_salt(&self.params.realm, &self.params.cname));
        (salt, entry.and_then(|h| h.s2kparams.clone()))
    }

    /// The type of the `PA-ENC-TIMESTAMP` of [`AsClient::build_as_req_preauth`].
    fn preauth_etype(&self) -> i32 {
        self.hints
            .iter()
            .map(|h| h.etype)
            .find(|e| {
                self.params.etypes.contains(e)
                    && EncType::from_code(*e).is_some()
                    && self.policy.hint_allows(*e)
            })
            .unwrap_or(self.params.etypes[0])
    }

    /// The AS-REQ with `PA-ENC-TIMESTAMP` (key usage 1). The encryption type is the first hint
    /// the KDC gave that this client also asked for, else the first requested type.
    ///
    /// `confounder` must be [`EncType::confounder_len`] random octets.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a wrong confounder length or an unusable key; [`Error`] from
    /// `string_to_key`.
    pub fn build_as_req_preauth(
        &self,
        now: KerberosTime,
        usec: u32,
        confounder: &[u8],
    ) -> Result<Vec<u8>, Error> {
        if usec > 999_999 {
            return Err(Error::Invalid("Microseconds range"));
        }
        let etype = self.preauth_etype();
        let (salt, s2k) = self.salt_for(etype, &[]);
        let key = self.key_for(etype, &salt, s2k.as_deref())?;
        let plain = PaEncTsEnc {
            patimestamp: now,
            pausec: Some(usec),
        }
        .encode()?;
        let enc = EncryptedData {
            etype,
            kvno: None,
            cipher: key.encrypt(usage::AS_REQ_PA_ENC_TIMESTAMP, confounder, &plain)?,
        };
        let mut padata = vec![PaData {
            padata_type: PA_ENC_TIMESTAMP,
            padata_value: enc.der()?,
        }];
        padata.extend(self.extra_padata()?);
        KdcReq {
            exchange: Exchange::As,
            padata,
            req_body: self.body(),
        }
        .encode()
    }

    /// Check and open an AS-REP (RFC 4120 3.1.5): the encryption type must be one that was
    /// requested, the encrypted part must decrypt under the client key (key usage 3) and carry the
    /// request's nonce.
    ///
    /// Without `canonicalize` the client and server names must be the requested ones. With it
    /// (the default of [`AsParams::for_tgt`]) the realms must still be the requested realm unless
    /// [`AsPolicy::allow_canonical_change`] is set, and the client name inside the realm may change
    /// (RFC 6806 4). The server name may not (RFC 6806 6: the request's `sname` is not protected),
    /// except that with `allow_canonical_change` a ticket-granting service may become that of the
    /// reply's realm. The client name of the reply is not authenticated by the encrypted part: see
    /// [`AsPolicy`] and use [`AsClient::process_as_rep_with`] to pin it.
    ///
    /// A `KRB-ERROR` comes back as [`Reply::Error`].
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a reply that does not match the request or fails its integrity
    /// check; [`Error`] for malformed DER.
    pub fn process_as_rep(&self, buf: &[u8]) -> Result<Reply<TicketGrant>, Error> {
        self.process_as_rep_with(buf, |_| true)
    }

    /// [`AsClient::process_as_rep`] with a caller-supplied check of the opened grant, called after
    /// the reply has been decrypted and the policy applied: `accept` sees `crealm` and `cname`
    /// (unauthenticated, from the `KDC-REP`) and `srealm` and `sname` (authenticated, from the
    /// encrypted part) and returns `false` to refuse. Use it to pin the exact principal the user
    /// typed, or the canonical form a directory lookup gave.
    ///
    /// # Errors
    ///
    /// As [`AsClient::process_as_rep`], and [`Error::Invalid`] when `accept` returns `false`.
    pub fn process_as_rep_with<F>(&self, buf: &[u8], accept: F) -> Result<Reply<TicketGrant>, Error>
    where
        F: FnOnce(&TicketGrant) -> bool,
    {
        if is_error(buf) {
            return Ok(Reply::Error(KrbError::decode(buf)?));
        }
        let (rep, ticket_der) = KdcRep::decode_with_ticket_der(buf)?;
        if rep.exchange != Exchange::As {
            return Err(Error::Invalid("not an AS-REP"));
        }
        let etype = rep.enc_part.etype;
        if !self.params.etypes.contains(&etype) {
            return Err(Error::Invalid("encryption type not requested"));
        }
        // RFC 4120 3.1.5: crealm and cname must be what was requested. With the `canonicalize`
        // option the KDC may change client and server names (RFC 6806 4), so only then are
        // the names not compared; the realm still is, unless the policy lets it change.
        let canonical = self.params.kdc_options & flag::CANONICALIZE != 0;
        let strict_realm = canonical && !self.policy.allow_canonical_change;
        if !canonical
            && (!names_eq(&rep.crealm, &self.params.realm)
                || !principals_eq(&rep.cname, &self.params.cname))
        {
            return Err(Error::Invalid("reply client name differs from the request"));
        }
        if strict_realm && !names_eq(&rep.crealm, &self.params.realm) {
            return Err(Error::Invalid(
                "reply client realm differs from the request",
            ));
        }
        let reply_hints = etype_info_from(&rep.padata)?;
        let (salt, s2k) = self.salt_for(etype, &reply_hints);
        let key = self.key_for(etype, &salt, s2k.as_deref())?;
        let grant = open_kdc_rep(
            &rep,
            &ticket_der,
            &key,
            usage::AS_REP_ENC_PART,
            self.params.nonce,
        )?;
        // ... and so are sname and srealm.
        if !canonical
            && (!names_eq(&grant.srealm, &self.params.realm)
                || !principals_eq(&grant.sname, &self.params.sname))
        {
            return Err(Error::Invalid("reply server name differs from the request"));
        }
        if strict_realm && !names_eq(&grant.srealm, &self.params.realm) {
            return Err(Error::Invalid(
                "reply server realm differs from the request",
            ));
        }
        if canonical && !same_components(&grant.sname, &self.params.sname) {
            let renamed_tgs = self.policy.allow_canonical_change
                && tgs_realm(&self.params.sname).is_some()
                && tgs_realm(&grant.sname).is_some_and(|r| names_eq(r, &grant.srealm));
            if !renamed_tgs {
                return Err(Error::Invalid("reply server name differs from the request"));
            }
        }
        if !accept(&grant) {
            return Err(Error::Invalid("reply refused by the caller's policy"));
        }
        Ok(Reply::Granted(grant))
    }
}

/// [`principals_eq`] without the name type, which is a hint (RFC 4120 6.2).
fn same_components(a: &PrincipalName, b: &PrincipalName) -> bool {
    a.name_string.len() == b.name_string.len()
        && a.name_string
            .iter()
            .zip(&b.name_string)
            .all(|(x, y)| names_eq(x, y))
}

fn check_etypes(etypes: &[i32]) -> Result<(), Error> {
    if etypes.is_empty() || etypes.len() > MAX_ELEMENTS {
        return Err(Error::Invalid("etype list"));
    }
    if etypes.iter().any(|e| EncType::from_code(*e).is_none()) {
        return Err(Error::Unsupported("encryption type"));
    }
    Ok(())
}

fn open_kdc_rep(
    rep: &KdcRep,
    ticket_der: &[u8],
    key: &EncryptionKey,
    key_usage: u32,
    nonce: u32,
) -> Result<TicketGrant, Error> {
    let plain = key.decrypt(key_usage, &rep.enc_part.cipher)?;
    let part = EncKdcRepPart::decode(&plain.0)?;
    if part.nonce != nonce {
        return Err(Error::Invalid("nonce"));
    }
    part.key.enc_type()?;
    // The cleartext ticket names must agree with the authenticated copy in the encrypted part.
    if !names_eq(&rep.ticket.realm, &part.srealm) || !principals_eq(&rep.ticket.sname, &part.sname)
    {
        return Err(Error::Invalid(
            "ticket names differ from the encrypted part",
        ));
    }
    Ok(TicketGrant {
        ticket: rep.ticket.clone(),
        ticket_der: ticket_der.to_vec(),
        session_key: part.key,
        crealm: rep.crealm.clone(),
        cname: rep.cname.clone(),
        srealm: part.srealm,
        sname: part.sname,
        flags: part.flags,
        authtime: part.authtime,
        starttime: part.starttime,
        endtime: part.endtime,
        renew_till: part.renew_till,
    })
}

fn require_confounder(key: &EncryptionKey, confounder: &[u8]) -> Result<(), Error> {
    if confounder.len() == key.enc_type()?.confounder_len() {
        Ok(())
    } else {
        Err(Error::Invalid("confounder length"))
    }
}

/// Inputs of a TGS-REQ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TgsParams {
    /// Service asked for.
    pub sname: PrincipalName,
    /// The service's realm (goes in `req-body.realm`).
    pub realm: String,
    /// `kdc-options`.
    pub kdc_options: u32,
    /// Requested end time.
    pub till: KerberosTime,
    /// Fresh random `nonce`.
    pub nonce: u32,
    /// Encryption types in preference order.
    pub etypes: Vec<i32>,
    /// The client's clock, for the authenticator.
    pub now: KerberosTime,
    /// Microseconds of the client's clock.
    pub usec: u32,
    /// An authenticator subkey to protect the reply (key usage 9 instead of 8), if wanted.
    pub subkey: Option<EncryptionKey>,
}

/// Build a TGS-REQ (RFC 4120 3.3.1): `PA-TGS-REQ` carrying an AP-REQ whose authenticator holds a
/// checksum of the request body (key usage 6) and is encrypted under the TGT session key (key
/// usage 7).
///
/// `confounder` must be [`EncType::confounder_len`] random octets of the TGT session key's type.
///
/// # Errors
///
/// [`Error::Invalid`] for a wrong confounder length, a bad key or a bad parameter.
pub fn build_tgs_req(
    tgt: &TicketGrant,
    p: &TgsParams,
    confounder: &[u8],
) -> Result<Vec<u8>, Error> {
    check_etypes(&p.etypes)?;
    if p.usec > 999_999 {
        return Err(Error::Invalid("Microseconds range"));
    }
    let key = &tgt.session_key;
    require_confounder(key, confounder)?;
    let body = KdcReqBody {
        kdc_options: p.kdc_options,
        cname: None,
        realm: p.realm.clone(),
        sname: Some(p.sname.clone()),
        from: None,
        till: p.till,
        rtime: None,
        nonce: p.nonce,
        etype: p.etypes.clone(),
        addresses: None,
        enc_authorization_data: None,
        additional_tickets: None,
    };
    let body_der = body.encode()?;
    let auth = Authenticator {
        crealm: tgt.crealm.clone(),
        cname: tgt.cname.clone(),
        cksum: Some(Checksum {
            cksumtype: key.enc_type()?.checksum_type(),
            checksum: key.checksum(usage::TGS_REQ_AUTH_CKSUM, &body_der)?,
        }),
        cusec: p.usec,
        ctime: p.now,
        subkey: p.subkey.clone(),
        seq_number: None,
        authorization_data: None,
    };
    let auth_plain = Scratch(auth.encode()?);
    let ap_req = ApReq {
        ap_options: 0,
        ticket: tgt.ticket.clone(),
        authenticator: EncryptedData {
            etype: key.keytype,
            kvno: None,
            cipher: key.encrypt(usage::TGS_REQ_AUTH, confounder, &auth_plain.0)?,
        },
    };
    let ap_req_der = if tgt.ticket_der.is_empty() {
        ap_req.encode()?
    } else {
        ap_req.encode_with_ticket_der(&tgt.ticket_der)?
    };
    KdcReq {
        exchange: Exchange::Tgs,
        padata: vec![PaData {
            padata_type: PA_TGS_REQ,
            padata_value: ap_req_der,
        }],
        req_body: body,
    }
    .encode()
}

/// Check and open a TGS-REP (RFC 4120 3.3.4): decrypt with `subkey` (key usage 9) if the request
/// carried one, else with the TGT session key (usage 8); the nonce must match, `crealm` and
/// `cname` must be those of `tgt` (RFC 6806 4: names MUST NOT be changed in a TGS response), and
/// the ticket's `realm` and `sname` must equal the encrypted part's.
///
/// The server name is not compared here, since the request is not an argument: the caller checks
/// `srealm` and `sname` of the result, or uses [`process_tgs_rep_for`].
///
/// # Errors
///
/// [`Error::Invalid`] for a reply that does not match the request or fails its integrity check.
pub fn process_tgs_rep(
    buf: &[u8],
    tgt: &TicketGrant,
    subkey: Option<&EncryptionKey>,
    nonce: u32,
) -> Result<Reply<TicketGrant>, Error> {
    if is_error(buf) {
        return Ok(Reply::Error(KrbError::decode(buf)?));
    }
    let (rep, ticket_der) = KdcRep::decode_with_ticket_der(buf)?;
    if rep.exchange != Exchange::Tgs {
        return Err(Error::Invalid("not a TGS-REP"));
    }
    if !names_eq(&rep.crealm, &tgt.crealm) || !principals_eq(&rep.cname, &tgt.cname) {
        return Err(Error::Invalid("reply client name differs from the TGT"));
    }
    let (key, key_usage) = match subkey {
        Some(k) => (k, usage::TGS_REP_ENC_PART_SUBKEY),
        None => (&tgt.session_key, usage::TGS_REP_ENC_PART_SESSION),
    };
    if rep.enc_part.etype != key.keytype {
        return Err(Error::Invalid("encryption type"));
    }
    Ok(Reply::Granted(open_kdc_rep(
        &rep,
        &ticket_der,
        key,
        key_usage,
        nonce,
    )?))
}

/// [`process_tgs_rep`] with the request's own parameters: the nonce and subkey come from `p`,
/// and unless `p.kdc_options` has `canonicalize` set (a KDC may then answer with a referral,
/// RFC 6806 9) the reply's `srealm` and `sname` must be `p.realm` and `p.sname`.
///
/// # Errors
///
/// As [`process_tgs_rep`], and [`Error::Invalid`] for a different server name.
pub fn process_tgs_rep_for(
    buf: &[u8],
    tgt: &TicketGrant,
    p: &TgsParams,
) -> Result<Reply<TicketGrant>, Error> {
    let reply = process_tgs_rep(buf, tgt, p.subkey.as_ref(), p.nonce)?;
    if let Reply::Granted(g) = &reply {
        if p.kdc_options & flag::CANONICALIZE == 0
            && (!names_eq(&g.srealm, &p.realm) || !principals_eq(&g.sname, &p.sname))
        {
            return Err(Error::Invalid("reply server name differs from the request"));
        }
    }
    Ok(reply)
}

/// Which reading of RFC 4757 key usage 9 opened a TGS-REP ([`process_tgs_rep_probing_usage9`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Usage9Outcome {
    /// The request had no authenticator subkey or the key is not RC4-HMAC, or the answer was a
    /// `KRB-ERROR` (which is not encrypted under the subkey): usage 9 did not arise and no trial
    /// was made. The caller must not record a reading for the KDC on this outcome.
    NotApplicable,
    /// The reply opened under this reading. Remember it for the KDC.
    Opened(Rc4Usage9),
}

/// [`process_tgs_rep_for`] for a request with an RC4-HMAC authenticator subkey, trying both
/// readings of key usage 9 (RFC 4757 3 item 9 says `T=8`; verified erratum 2562 says `T=9`), the
/// one set on the subkey first, and saying which opened the reply. Both are integrity-checked, so a
/// wrong reading is refused, never mis-decrypted, and trying one then the other costs one extra
/// decryption on the failure path. The default of the key is not changed. If neither opens it the
/// error of the first reading is returned.
///
/// Which reading a given KDC uses is unverified here; this settles it per connection without a
/// capture.
///
/// # Errors
///
/// As [`process_tgs_rep_for`].
pub fn process_tgs_rep_probing_usage9(
    buf: &[u8],
    tgt: &TicketGrant,
    p: &TgsParams,
) -> Result<(Reply<TicketGrant>, Usage9Outcome), Error> {
    let first = process_tgs_rep_for(buf, tgt, p);
    // A KRB-ERROR is not encrypted under the subkey: no reading of usage 9 opened anything.
    if matches!(first, Ok(Reply::Error(_))) {
        return first.map(|r| (r, Usage9Outcome::NotApplicable));
    }
    let Some(sub) = p.subkey.as_ref().filter(|k| k.keytype == ETYPE_RC4_HMAC) else {
        return first.map(|r| (r, Usage9Outcome::NotApplicable));
    };
    match first {
        Ok(r) => Ok((r, Usage9Outcome::Opened(sub.rc4_usage9))),
        Err(first_err) => {
            let other = sub.rc4_usage9.other();
            let mut q = p.clone();
            q.subkey = Some(sub.clone().with_rc4_usage9(other));
            match process_tgs_rep_for(buf, tgt, &q) {
                Ok(r) => Ok((r, Usage9Outcome::Opened(other))),
                Err(_) => Err(first_err),
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Transport fallback, clock offset and cross-realm referrals
// ---------------------------------------------------------------------------------------------

/// Which transport to send a `KDC-REQ` over (RFC 4120 7.2). The octets are the caller's to move.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KdcTransport {
    /// One datagram holding only the message (RFC 4120 7.2.1).
    #[default]
    Udp,
    /// A stream on which every message is preceded by its length (RFC 4120 7.2.2): see
    /// [`tcp_frame`] and [`tcp_unframe`].
    Tcp,
}

/// A KDC message as it goes on a TCP stream: four octets of length in network byte order, then the
/// message (RFC 4120 7.2.2).
///
/// # Errors
///
/// [`Error::Invalid`] for an empty message, [`Error::TooLong`] above [`MAX_MESSAGE`].
pub fn tcp_frame(message: &[u8]) -> Result<Vec<u8>, Error> {
    if message.is_empty() {
        return Err(Error::Invalid("empty KDC message"));
    }
    if message.len() > MAX_MESSAGE {
        return Err(Error::TooLong("KDC message"));
    }
    let len = u32::try_from(message.len()).map_err(|_| Error::TooLong("KDC message"))?;
    let mut out = len.to_be_bytes().to_vec();
    out.extend_from_slice(message);
    Ok(out)
}

/// The first message of the octets read so far from a KDC's TCP stream, and how many octets of
/// `stream` it used. `None` means more octets are needed. The length is judged as soon as its four
/// octets are there, so a caller never buffers for a length this module would refuse.
///
/// # Errors
///
/// [`Error::Invalid`] when the high bit of the length is set (reserved, RFC 4120 7.2.2) or the
/// length is zero; [`Error::TooLong`] above [`MAX_MESSAGE`]. The stream is unusable after either.
pub fn tcp_unframe(stream: &[u8]) -> Result<Option<(&[u8], usize)>, Error> {
    let Some((head, rest)) = stream.split_first_chunk::<4>() else {
        return Ok(None);
    };
    let len = u32::from_be_bytes(*head);
    if len & 0x8000_0000 != 0 {
        return Err(Error::Invalid("TCP length high bit"));
    }
    let len = usize::try_from(len).map_err(|_| Error::TooLong("KDC message"))?;
    if len == 0 {
        return Err(Error::Invalid("empty KDC message"));
    }
    if len > MAX_MESSAGE {
        return Err(Error::TooLong("KDC message"));
    }
    Ok(rest.get(..len).map(|m| (m, 4 + len)))
}

const MICROS: i64 = 1_000_000;

/// The difference between a peer's clock and the caller's, to be added to the caller's clock when
/// building messages for that peer. Nothing here sets a clock: RFC 4120 3.1.5 requires an offset
/// rather than a change of the system clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClockOffset {
    micros: i64,
}

impl ClockOffset {
    /// No correction.
    pub const ZERO: Self = Self { micros: 0 };

    fn stamp(t: KerberosTime, usec: u32) -> Result<i64, Error> {
        if usec > 999_999 {
            return Err(Error::Invalid("Microseconds range"));
        }
        // At most 253_402_300_799_999_999, well inside i64.
        Ok(t.unix() * MICROS + i64::from(usec))
    }

    /// `peer - local`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for microseconds above 999 999.
    pub fn between(
        peer: KerberosTime,
        peer_usec: u32,
        local: KerberosTime,
        local_usec: u32,
    ) -> Result<Self, Error> {
        Ok(Self {
            micros: Self::stamp(peer, peer_usec)? - Self::stamp(local, local_usec)?,
        })
    }

    /// The correction a `KRB_AP_ERR_SKEW` offers: the error's `stime` and `susec` (the peer's
    /// clock, RFC 4120 5.9.1) less the caller's. `None` for any other error code, or when the
    /// difference is more than `max_offset_secs`. The error is not integrity protected, so the
    /// bound is the only limit on what an attacker on the path can make the client sign.
    #[must_use]
    pub fn from_error(
        error: &KrbError,
        local: KerberosTime,
        local_usec: u32,
        max_offset_secs: u32,
    ) -> Option<Self> {
        if error.error_code != KRB_AP_ERR_SKEW {
            return None;
        }
        let offset = Self::between(error.stime, error.susec, local, local_usec).ok()?;
        (offset.micros.unsigned_abs() <= u64::from(max_offset_secs) * MICROS.unsigned_abs())
            .then_some(offset)
    }

    /// The offset in microseconds.
    #[must_use]
    pub const fn micros(self) -> i64 {
        self.micros
    }

    /// The caller's clock reading moved by the offset.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for microseconds above 999 999 or a result outside [`KerberosTime`].
    pub fn apply(self, local: KerberosTime, usec: u32) -> Result<(KerberosTime, u32), Error> {
        let at = Self::stamp(local, usec)?.saturating_add(self.micros);
        let usec = u32::try_from(at.rem_euclid(MICROS))
            .map_err(|_| Error::Invalid("Microseconds range"))?;
        Ok((KerberosTime::from_unix(at.div_euclid(MICROS))?, usec))
    }

    /// A requested end time moved by the offset, held inside the range of [`KerberosTime`].
    fn shift(self, t: KerberosTime) -> KerberosTime {
        KerberosTime((t.unix() + self.micros.div_euclid(MICROS)).clamp(0, MAX_TIME))
    }
}

/// What an [`AsExchange`] or a [`TgsExchange`] may do on the strength of what a KDC says.
///
/// Realm names in the two lists are compared **exactly** (RFC 4120 7.2.3.1: realm names are case
/// sensitive), which can only refuse more than a case fold would.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KdcPolicy {
    /// The transport of the first request. Default UDP. `KRB_ERR_RESPONSE_TOO_BIG` moves the
    /// exchange to TCP for good.
    pub transport: KdcTransport,
    /// Most referrals followed. Default 5 (RFC 6806 7 and 8 suggest it).
    pub max_referrals: u8,
    /// Realms a **client** referral (`KDC_ERR_WRONG_REALM`) may send the user to. Default empty:
    /// none is followed. The referral is a `KRB-ERROR`, which nothing protects (RFC 6806 13), and
    /// following it sends a timestamp under the user's key to that realm, so RFC 6806 7 asks for a
    /// local trust policy. A refused referral comes back as [`KdcStep::Failed`], whose `crealm` a
    /// caller may show the user before trying again with it listed.
    pub client_referral_realms: Vec<String>,
    /// Realms a **server** referral (a cross-realm TGT in a TGS-REP) may lead to. Default `None`:
    /// any realm the KDC names, which it does inside the encrypted part of its reply. RFC 4120
    /// 3.3.1 lets a client check the path by local policy: list the realms to do so.
    pub server_referral_realms: Option<Vec<String>>,
    /// Largest clock correction taken from a `KRB_AP_ERR_SKEW`, which is unauthenticated.
    /// Default 86 400 seconds, this crate's choice (no specification read gives one). 0 turns the
    /// correction off.
    pub max_skew_secs: u32,
}

impl Default for KdcPolicy {
    fn default() -> Self {
        Self {
            transport: KdcTransport::Udp,
            max_referrals: 5,
            client_referral_realms: Vec::new(),
            server_referral_realms: None,
            max_skew_secs: 86_400,
        }
    }
}

/// What to do after giving a KDC's reply to an [`AsExchange`] or a [`TgsExchange`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KdcStep {
    /// Build the next request (with fresh time, nonce and confounder) and send it to the KDC of
    /// `realm()` over `transport()`.
    Send,
    /// The ticket. The exchange is over.
    Granted(TicketGrant),
    /// A `KRB-ERROR` this exchange does not recover from. The exchange is over: nothing is
    /// resent. See [`KdcPolicy::client_referral_realms`] for a refused client referral.
    Failed(KrbError),
}

/// The state both exchanges keep about delivery and time.
#[derive(Debug, Clone)]
struct KdcLink {
    policy: KdcPolicy,
    transport: KdcTransport,
    offset: ClockOffset,
    skew: RetryGuard,
    visited: Vec<String>,
    referrals: u8,
    done: bool,
}

impl KdcLink {
    fn new(policy: KdcPolicy, visited: Vec<String>) -> Self {
        Self {
            transport: policy.transport,
            policy,
            offset: ClockOffset::ZERO,
            skew: RetryGuard::new(),
            visited,
            referrals: 0,
            done: false,
        }
    }

    fn open(&self) -> Result<(), Error> {
        if self.done {
            Err(Error::Invalid("KDC exchange is over"))
        } else {
            Ok(())
        }
    }

    /// The errors both exchanges treat alike: a reply too big for UDP (RFC 4120 7.2.1) and a
    /// clock skew (one correction for each realm).
    fn recover(&mut self, error: KrbError, sent: (KerberosTime, u32)) -> KdcStep {
        if error.error_code == KRB_ERR_RESPONSE_TOO_BIG && self.transport == KdcTransport::Udp {
            self.transport = KdcTransport::Tcp;
            return KdcStep::Send;
        }
        if let Some(offset) =
            ClockOffset::from_error(&error, sent.0, sent.1, self.policy.max_skew_secs)
        {
            if self.skew.try_acquire() {
                self.offset = offset;
                return KdcStep::Send;
            }
        }
        self.done = true;
        KdcStep::Failed(error)
    }

    /// Count a referral to `realm`, refusing a realm already on the path (compared by
    /// [`names_eq`], which finds more loops than an exact comparison) and a chain over the limit.
    fn follow(&mut self, realm: &str) -> Result<(), Error> {
        if self.visited.iter().any(|r| names_eq(r, realm)) {
            return Err(Error::Invalid("referral loop"));
        }
        if self.referrals >= self.policy.max_referrals {
            return Err(Error::TooLong("referral chain"));
        }
        self.referrals += 1;
        self.visited.push(String::from(realm));
        self.skew = RetryGuard::new();
        Ok(())
    }
}

/// The AS exchange as a sans-I/O state machine over [`AsClient`]: pre-authentication, client
/// referrals (RFC 6806 7), the move to TCP and one clock correction.
///
/// ```text
/// loop { send request(..) to the KDC of realm() over transport(); process(reply) }
/// ```
///
/// An error from [`AsExchange::process`] leaves the exchange as it was, so a reply that fails a
/// check does not end it. The number of requests a KDC can cause is bounded: each realm gets at
/// most one pre-authentication request and one clock correction, the exchange moves to TCP at
/// most once, and referrals are limited. `KDC_ERR_PREAUTH_FAILED` is always final.
///
/// After a referral the user may be authenticating in another realm than the one typed: see RFC
/// 6806 13 before mapping the result to a local account.
#[derive(Debug)]
pub struct AsExchange {
    client: AsClient,
    link: KdcLink,
    preauth: bool,
    sent: Option<(KerberosTime, u32)>,
}

impl AsExchange {
    /// Start, at the realm of the client's parameters.
    #[must_use]
    pub fn new(client: AsClient, policy: KdcPolicy) -> Self {
        let link = KdcLink::new(policy, vec![client.params.realm.clone()]);
        Self {
            client,
            link,
            preauth: false,
            sent: None,
        }
    }

    /// The realm whose KDC gets the next request.
    #[must_use]
    pub fn realm(&self) -> &str {
        &self.client.params.realm
    }

    /// The transport for the next request.
    #[must_use]
    pub fn transport(&self) -> KdcTransport {
        self.link.transport
    }

    /// The clock correction in use: zero until a KDC reported a skew. After a grant that follows a
    /// correction it is the one the reply's `authtime` gives. Carry it to
    /// [`TgsExchange::with_clock_offset`].
    #[must_use]
    pub fn clock_offset(&self) -> ClockOffset {
        self.link.offset
    }

    /// The realms asked so far, the current one last.
    #[must_use]
    pub fn realm_path(&self) -> &[String] {
        &self.link.visited
    }

    /// How many confounder octets the next [`AsExchange::request`] needs: none before the KDC has
    /// asked for pre-authentication.
    #[must_use]
    pub fn confounder_len(&self) -> usize {
        if !self.preauth {
            return 0;
        }
        EncType::from_code(self.client.preauth_etype()).map_or(0, EncType::confounder_len)
    }

    /// The next AS-REQ. `now` and `usec` are the caller's clock, uncorrected; `nonce` is fresh and
    /// random; `confounder` is [`AsExchange::confounder_len`] random octets. Calling it again
    /// before a reply (a retransmission) replaces the request whose reply is awaited.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] after the exchange is over; otherwise as
    /// [`AsClient::build_as_req_preauth`].
    pub fn request(
        &mut self,
        now: KerberosTime,
        usec: u32,
        nonce: u32,
        confounder: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.link.open()?;
        let (at, at_usec) = self.link.offset.apply(now, usec)?;
        let till = self.client.params.till;
        let previous = self.client.params.nonce;
        self.client.params.nonce = nonce;
        self.client.params.till = self.link.offset.shift(till);
        let built = if self.preauth {
            self.client.build_as_req_preauth(at, at_usec, confounder)
        } else {
            self.client.build_as_req()
        };
        self.client.params.till = till;
        match built {
            Ok(message) => {
                self.sent = Some((now, usec));
                Ok(message)
            }
            Err(e) => {
                self.client.params.nonce = previous;
                Err(e)
            }
        }
    }

    /// Judge the reply to the last request.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when no request awaits a reply, the reply fails a check of
    /// [`AsClient::process_as_rep`] or a trusted referral loops; [`Error::TooLong`] for a referral
    /// over the limit; [`Error`] for malformed DER.
    pub fn process(&mut self, reply: &[u8]) -> Result<KdcStep, Error> {
        self.process_with(reply, |_| true)
    }

    /// [`AsExchange::process`] with the check of [`AsClient::process_as_rep_with`] on the grant.
    ///
    /// # Errors
    ///
    /// As [`AsExchange::process`], and [`Error::Invalid`] when `accept` returns `false`.
    pub fn process_with<F>(&mut self, reply: &[u8], accept: F) -> Result<KdcStep, Error>
    where
        F: FnOnce(&TicketGrant) -> bool,
    {
        self.link.open()?;
        let sent = self
            .sent
            .ok_or(Error::Invalid("no request awaits a reply"))?;
        let step = match self.client.process_as_rep_with(reply, accept)? {
            Reply::Granted(grant) => {
                // RFC 4120 3.1.5: `authtime` is the KDC's clock, under the user's key. It
                // replaces a correction taken from an unauthenticated `KRB-ERROR`.
                if self.link.offset != ClockOffset::ZERO {
                    self.link.offset = ClockOffset::between(grant.authtime, 0, sent.0, sent.1)?;
                }
                self.link.done = true;
                KdcStep::Granted(grant)
            }
            Reply::Error(error) => self.on_error(error, sent)?,
        };
        self.sent = None;
        Ok(step)
    }

    fn on_error(&mut self, error: KrbError, sent: (KerberosTime, u32)) -> Result<KdcStep, Error> {
        match error.error_code {
            KDC_ERR_PREAUTH_REQUIRED if !self.preauth => {
                self.client.accept_hints(error.etype_info()?)?;
                self.preauth = true;
                Ok(KdcStep::Send)
            }
            KDC_ERR_WRONG_REALM => self.refer(error),
            _ => Ok(self.link.recover(error, sent)),
        }
    }

    /// RFC 6806 7: the same client name, asked of the realm in `crealm`. Nothing else of the
    /// error is used, and never its `cname`.
    fn refer(&mut self, error: KrbError) -> Result<KdcStep, Error> {
        let trusted = self.client.params.kdc_options & flag::CANONICALIZE != 0
            && error
                .crealm
                .as_ref()
                .is_some_and(|r| self.link.policy.client_referral_realms.contains(r));
        let Some(target) = error.crealm.clone().filter(|_| trusted) else {
            self.link.done = true;
            return Ok(KdcStep::Failed(error));
        };
        self.link.follow(&target)?;
        let params = &mut self.client.params;
        // A request for the ticket-granting service of the old realm becomes one for the new.
        if tgs_realm(&params.sname).is_some_and(|r| names_eq(r, &params.realm)) {
            params.sname = PrincipalName::krbtgt(&target);
        }
        params.realm = target;
        // Salts and iteration counts belong to the realm that gave them.
        self.client.hints.clear();
        self.preauth = false;
        Ok(KdcStep::Send)
    }
}

/// The realm a ticket-granting ticket is good at: the second component of `krbtgt/REALM` (RFC
/// 4120 7.3).
fn tgs_realm(sname: &PrincipalName) -> Option<&str> {
    match sname.name_string.as_slice() {
        [service, realm] if service == "krbtgt" && !realm.is_empty() => Some(realm),
        _ => None,
    }
}

/// The TGS exchange as a sans-I/O state machine that follows server referrals (RFC 6806 8 and 9)
/// from one realm to the next until the service ticket is issued, with the move to TCP and one
/// clock correction for each realm.
///
/// A referral is taken only from the **encrypted part** of a reply that decrypted under this
/// exchange's key and carried its nonce: the next realm is the second component of an `sname` of
/// `krbtgt/NEXT` issued by the realm that was asked. The cleartext ticket names must agree with
/// it, and the client name must be the TGT's. A realm already on the path, or more than
/// [`KdcPolicy::max_referrals`] referrals, ends the chase with an error.
///
/// An error from [`TgsExchange::process`] leaves the exchange as it was.
#[derive(Debug)]
pub struct TgsExchange {
    tgt: TicketGrant,
    realm: String,
    sname: PrincipalName,
    kdc_options: u32,
    till: KerberosTime,
    etypes: Vec<i32>,
    link: KdcLink,
    sent: Option<(TgsParams, (KerberosTime, u32))>,
}

impl TgsExchange {
    /// Ask for `sname`, starting at the realm `tgt` is good at. `canonicalize` is added to
    /// `kdc_options`, since a KDC refers only when it is set (RFC 6806 8).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if `tgt` is not for `krbtgt/REALM` or no encryption type is given;
    /// [`Error::Unsupported`] for an encryption type not implemented.
    pub fn new(
        tgt: TicketGrant,
        sname: PrincipalName,
        kdc_options: u32,
        till: KerberosTime,
        etypes: Vec<i32>,
        policy: KdcPolicy,
    ) -> Result<Self, Error> {
        check_etypes(&etypes)?;
        let realm = String::from(
            tgs_realm(&tgt.sname).ok_or(Error::Invalid("not a ticket-granting ticket"))?,
        );
        let mut visited = vec![realm.clone()];
        if !names_eq(&tgt.srealm, &realm) {
            visited.insert(0, tgt.srealm.clone());
        }
        Ok(Self {
            link: KdcLink::new(policy, visited),
            tgt,
            realm,
            sname,
            kdc_options: kdc_options | flag::CANONICALIZE,
            till,
            etypes,
            sent: None,
        })
    }

    /// Start with a clock correction already known, for example [`AsExchange::clock_offset`].
    #[must_use]
    pub fn with_clock_offset(mut self, offset: ClockOffset) -> Self {
        self.link.offset = offset;
        self
    }

    /// The realm whose KDC gets the next request.
    #[must_use]
    pub fn realm(&self) -> &str {
        &self.realm
    }

    /// The transport for the next request.
    #[must_use]
    pub fn transport(&self) -> KdcTransport {
        self.link.transport
    }

    /// The clock correction in use.
    #[must_use]
    pub fn clock_offset(&self) -> ClockOffset {
        self.link.offset
    }

    /// The realms on the path so far, the current one last (RFC 4120 3.3.1 asks a client to judge
    /// them before it keeps a ticket for later use).
    #[must_use]
    pub fn realm_path(&self) -> &[String] {
        &self.link.visited
    }

    /// How many confounder octets the next [`TgsExchange::request`] needs: it follows the type of
    /// the session key of the current TGT, which a referral changes.
    #[must_use]
    pub fn confounder_len(&self) -> usize {
        self.tgt
            .session_key
            .enc_type()
            .map_or(0, EncType::confounder_len)
    }

    /// The next TGS-REQ. `now` and `usec` are the caller's clock, uncorrected; `nonce` is fresh
    /// and random; `subkey`, if wanted, is a fresh random key; `confounder` is
    /// [`TgsExchange::confounder_len`] random octets.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] after the exchange is over; otherwise as [`build_tgs_req`].
    pub fn request(
        &mut self,
        now: KerberosTime,
        usec: u32,
        nonce: u32,
        subkey: Option<EncryptionKey>,
        confounder: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.link.open()?;
        let (at, at_usec) = self.link.offset.apply(now, usec)?;
        let params = TgsParams {
            sname: self.sname.clone(),
            // RFC 6806 9: the request that follows a referral names the referred-to realm.
            realm: self.realm.clone(),
            kdc_options: self.kdc_options,
            till: self.link.offset.shift(self.till),
            nonce,
            etypes: self.etypes.clone(),
            now: at,
            usec: at_usec,
            subkey,
        };
        let message = build_tgs_req(&self.tgt, &params, confounder)?;
        self.sent = Some((params, (now, usec)));
        Ok(message)
    }

    /// Judge the reply to the last request.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when no request awaits a reply, the reply fails a check of
    /// [`process_tgs_rep`], was issued by another realm than the one asked, names a service that
    /// was not asked for, or refers to a realm on the path already or outside the policy;
    /// [`Error::TooLong`] for a referral over the limit; [`Error`] for malformed DER.
    pub fn process(&mut self, reply: &[u8]) -> Result<KdcStep, Error> {
        self.link.open()?;
        let (params, sent) = self
            .sent
            .as_ref()
            .ok_or(Error::Invalid("no request awaits a reply"))?;
        let sent = *sent;
        let step = match process_tgs_rep(reply, &self.tgt, params.subkey.as_ref(), params.nonce)? {
            Reply::Error(error) => self.link.recover(error, sent),
            Reply::Granted(grant) => self.on_grant(grant)?,
        };
        self.sent = None;
        Ok(step)
    }

    fn on_grant(&mut self, grant: TicketGrant) -> Result<KdcStep, Error> {
        // `srealm` and `sname` are from the encrypted part.
        if !names_eq(&grant.srealm, &self.realm) {
            return Err(Error::Invalid("reply was issued by another realm"));
        }
        if same_components(&grant.sname, &self.sname) {
            self.link.done = true;
            return Ok(KdcStep::Granted(grant));
        }
        // RFC 6806 6: the only other name a TGS reply may carry is a referral TGT.
        let next = String::from(
            tgs_realm(&grant.sname)
                .ok_or(Error::Invalid("reply server name differs from the request"))?,
        );
        if let Some(allowed) = &self.link.policy.server_referral_realms {
            if !allowed.contains(&next) {
                return Err(Error::Invalid("referral realm not allowed by policy"));
            }
        }
        self.link.follow(&next)?;
        self.realm = next;
        self.tgt = grant;
        Ok(KdcStep::Send)
    }
}

/// GSS-API context flags for the authenticator checksum, RFC 4121 4.1.1.1.
pub mod gss_flag {
    /// `GSS_C_DELEG_FLAG`. Delegation (a `KRB-CRED` in the checksum) is not built; do not set it.
    pub const DELEG: u32 = 1;
    /// `GSS_C_MUTUAL_FLAG`.
    pub const MUTUAL: u32 = 2;
    /// `GSS_C_REPLAY_FLAG`.
    pub const REPLAY: u32 = 4;
    /// `GSS_C_SEQUENCE_FLAG`.
    pub const SEQUENCE: u32 = 8;
    /// `GSS_C_CONF_FLAG`.
    pub const CONF: u32 = 16;
    /// `GSS_C_INTEG_FLAG`.
    pub const INTEG: u32 = 32;
    /// `GSS_C_DCE_STYLE` (0x1000): a third leg, and bare AP messages (RFC 4757 7.1; MS-KILE
    /// 3.4.5.1).
    pub const DCE_STYLE: u32 = 0x1000;
    /// `GSS_C_IDENTIFY_FLAG` (0x2000): the server may identify the client but not impersonate it
    /// (RFC 4757 7.1).
    pub const IDENTIFY: u32 = 0x2000;
    /// `GSS_C_EXTENDED_ERROR_FLAG` (0x4000): the client wants extended error information
    /// (RFC 4757 7.1).
    pub const EXTENDED_ERROR: u32 = 0x4000;
}

/// Inputs of an AP-REQ.
#[derive(Debug, Clone)]
pub struct ApReqParams<'a> {
    /// The service ticket.
    pub ticket: &'a Ticket,
    /// Its session key.
    pub session_key: &'a EncryptionKey,
    /// `crealm` of the authenticator.
    pub crealm: &'a str,
    /// `cname` of the authenticator.
    pub cname: &'a PrincipalName,
    /// The client's clock.
    pub ctime: KerberosTime,
    /// Microseconds of the client's clock.
    pub cusec: u32,
    /// The initiator's subkey, if any; per-message tokens then use it (RFC 4121 2).
    pub subkey: Option<&'a EncryptionKey>,
    /// The initial sequence number (RFC 4121 4.1.1: the authenticator MUST carry one).
    pub seq_number: u32,
    /// Context flags, [`gss_flag`] bits.
    pub gss_flags: u32,
    /// The `Bnd` field of RFC 4121 4.1.1.2: sixteen zero octets for no channel bindings.
    pub channel_bindings: [u8; 16],
    /// Set `mutual-required` in `ap-options`; the acceptor then answers with an AP-REP.
    pub mutual_required: bool,
}

/// `AD-IF-RELEVANT`, the `ad-type` that wraps authorization data an acceptor may ignore
/// (RFC 4120 5.2.6.1).
pub const AD_IF_RELEVANT: i32 = 1;
/// `AD-AUTH-DATA-AP-OPTIONS` (MS-KILE 3.2.5.8).
pub const AD_AUTH_DATA_AP_OPTIONS: i32 = 143;
/// `KERB_AP_OPTIONS_CBT` (MS-KILE 3.2.5.8): the client expects the application to supply channel
/// bindings.
pub const KERB_AP_OPTIONS_CBT: u32 = 0x4000;
/// `KERB_AP_OPTIONS_UNVERIFIED_TARGET_NAME` (MS-KILE 3.2.5.8).
pub const KERB_AP_OPTIONS_UNVERIFIED_TARGET_NAME: u32 = 0x8000;

/// The authorization data of MS-KILE 3.2.5.8 that announces channel bindings: one `AD-IF-RELEVANT`
/// element whose content is an `AD-AUTH-DATA-AP-OPTIONS` (143) element holding `options` as four
/// little-endian octets. Put it in the authenticator's `authorization-data` (it must be the first
/// `AD-IF-RELEVANT` element: Windows servers read only the first, MS-KILE note 85). Windows
/// also sends types 141 and 144 in the same container for non-`krbtgt` servers; they are not built.
///
/// # Errors
///
/// Never in practice; the type is shared with the other encoders.
pub fn ap_options_authorization_data(options: u32) -> Result<Vec<AuthorizationDatum>, Error> {
    let inner = [AuthorizationDatum {
        ad_type: AD_AUTH_DATA_AP_OPTIONS,
        ad_data: options.to_le_bytes().to_vec(),
    }];
    Ok(vec![AuthorizationDatum {
        ad_type: AD_IF_RELEVANT,
        ad_data: der_seq_of(&inner, AuthorizationDatum::der)?,
    }])
}

/// The `AD-AUTH-DATA-AP-OPTIONS` option bits of an authenticator's authorization data: the
/// 4-octet little-endian value inside the first `AD-IF-RELEVANT` element (the shape
/// [`ap_options_authorization_data`] builds; Windows servers read only the first element,
/// MS-KILE note 85). `None` when there is no such element.
///
/// # Errors
///
/// [`Error`] if the first `AD-IF-RELEVANT` element is not a well-formed `AuthorizationData`, or the
/// option value is not 4 octets.
pub fn ap_options_from_authorization_data(
    data: &[AuthorizationDatum],
) -> Result<Option<u32>, Error> {
    let Some(first) = data.iter().find(|d| d.ad_type == AD_IF_RELEVANT) else {
        return Ok(None);
    };
    let inner = authz(&first.ad_data)?;
    match inner.iter().find(|d| d.ad_type == AD_AUTH_DATA_AP_OPTIONS) {
        None => Ok(None),
        Some(d) => {
            let b: [u8; 4] = d
                .ad_data
                .as_slice()
                .try_into()
                .map_err(|_| Error::Invalid("AD-AUTH-DATA-AP-OPTIONS length"))?;
            Ok(Some(u32::from_le_bytes(b)))
        }
    }
}

/// What [`build_ap_req_with`] does about `AD-AUTH-DATA-AP-OPTIONS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ApOptionsAd {
    /// The element with [`KERB_AP_OPTIONS_CBT`] when [`ApReqParams::channel_bindings`] is not all
    /// zero (channel bindings are supplied), none otherwise (MS-KILE 3.2.5.8).
    #[default]
    Auto,
    /// No such element.
    Omit,
    /// The element with exactly these option bits.
    Flags(u32),
}

/// Extras of [`build_ap_req_with`] that [`ApReqParams`] cannot carry without a breaking change.
#[derive(Debug, Clone, Default)]
pub struct ApReqOptions<'a> {
    /// The DER of the ticket to embed verbatim ([`TicketGrant::ticket_der`]); `None` re-encodes
    /// [`ApReqParams::ticket`].
    pub ticket_der: Option<&'a [u8]>,
    /// `AD-AUTH-DATA-AP-OPTIONS`.
    pub ap_options_ad: ApOptionsAd,
}

/// The authenticator checksum of RFC 4121 4.1.1 without delegation: `Lgth`, `Bnd`, `Flags`.
#[must_use]
pub fn gss_checksum_body(channel_bindings: &[u8; 16], gss_flags: u32) -> Vec<u8> {
    let mut v = Vec::with_capacity(24);
    v.extend_from_slice(&16u32.to_le_bytes());
    v.extend_from_slice(channel_bindings);
    v.extend_from_slice(&gss_flags.to_le_bytes());
    v
}

/// Build the AP-REQ of a GSS-API initiator: the authenticator carries the checksum of type
/// 0x8003 (RFC 4121 4.1.1), the sequence number and the optional subkey, and is encrypted under
/// the session key with key usage 11. The result is the bare Kerberos message; frame it with
/// [`gss_frame`] for the wire.
///
/// `confounder` must be [`EncType::confounder_len`] random octets.
///
/// # Errors
///
/// [`Error::Invalid`] for a wrong confounder length, a bad key, delegation requested, or a bad
/// parameter.
///
/// When `channel_bindings` is not all zero the authenticator also carries `AD-AUTH-DATA-AP-OPTIONS`
/// with `KERB_AP_OPTIONS_CBT` (MS-KILE 3.2.5.8; see [`ApOptionsAd`]).
pub fn build_ap_req(p: &ApReqParams<'_>, confounder: &[u8]) -> Result<Vec<u8>, Error> {
    build_ap_req_with(p, confounder, &ApReqOptions::default())
}

/// [`build_ap_req`] with the extras of [`ApReqOptions`].
///
/// # Errors
///
/// As [`build_ap_req`]; [`Error`] if `options.ticket_der` is not a well-formed ticket.
pub fn build_ap_req_with(
    p: &ApReqParams<'_>,
    confounder: &[u8],
    options: &ApReqOptions<'_>,
) -> Result<Vec<u8>, Error> {
    if p.gss_flags & gss_flag::DELEG != 0 {
        return Err(Error::Unsupported("delegation"));
    }
    if p.cusec > 999_999 {
        return Err(Error::Invalid("Microseconds range"));
    }
    require_confounder(p.session_key, confounder)?;
    let auth = Authenticator {
        crealm: String::from(p.crealm),
        cname: p.cname.clone(),
        cksum: Some(Checksum {
            cksumtype: CKSUM_GSS,
            checksum: gss_checksum_body(&p.channel_bindings, p.gss_flags),
        }),
        cusec: p.cusec,
        ctime: p.ctime,
        subkey: p.subkey.cloned(),
        seq_number: Some(p.seq_number),
        authorization_data: match options.ap_options_ad {
            ApOptionsAd::Auto if p.channel_bindings != [0; 16] => {
                Some(ap_options_authorization_data(KERB_AP_OPTIONS_CBT)?)
            }
            ApOptionsAd::Auto | ApOptionsAd::Omit => None,
            ApOptionsAd::Flags(f) => Some(ap_options_authorization_data(f)?),
        },
    };
    let plain = Scratch(auth.encode()?);
    let ap_req = ApReq {
        ap_options: if p.mutual_required {
            flag::MUTUAL_REQUIRED
        } else {
            0
        },
        ticket: p.ticket.clone(),
        authenticator: EncryptedData {
            etype: p.session_key.keytype,
            kvno: None,
            cipher: p
                .session_key
                .encrypt(usage::AP_REQ_AUTH, confounder, &plain.0)?,
        },
    };
    match options.ticket_der {
        Some(der) => ap_req.encode_with_ticket_der(der),
        None => ap_req.encode(),
    }
}

/// What an acceptor's AP-REP carries that the initiator needs afterwards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApRepInfo {
    /// The acceptor's subkey: if present, per-message tokens use it and carry `AcceptorSubkey`.
    pub subkey: Option<EncryptionKey>,
    /// The acceptor's initial sequence number.
    pub seq_number: Option<u32>,
}

/// Check and open an AP-REP (RFC 4120 3.2.5): decrypt under the session key (key usage 12) and
/// require the `ctime` and `cusec` of the authenticator that was sent. A `KRB-ERROR` comes back
/// as [`Reply::Error`].
///
/// # Errors
///
/// [`Error::Invalid`] if the integrity check fails or the time does not match (mutual
/// authentication failed).
pub fn process_ap_rep(
    buf: &[u8],
    session_key: &EncryptionKey,
    ctime: KerberosTime,
    cusec: u32,
) -> Result<Reply<ApRepInfo>, Error> {
    if is_error(buf) {
        return Ok(Reply::Error(KrbError::decode(buf)?));
    }
    let rep = ApRep::decode(buf)?;
    if rep.enc_part.etype != session_key.keytype {
        return Err(Error::Invalid("encryption type"));
    }
    let plain = session_key.decrypt(usage::AP_REP_ENC_PART, &rep.enc_part.cipher)?;
    let part = EncApRepPart::decode(&plain.0)?;
    if part.ctime != ctime || part.cusec != cusec {
        return Err(Error::Invalid("mutual authentication"));
    }
    if let Some(k) = &part.subkey {
        k.enc_type()?;
    }
    Ok(Reply::Granted(ApRepInfo {
        subkey: part.subkey,
        seq_number: part.seq_number,
    }))
}

// ---------------------------------------------------------------------------------------------
// GSS-API framing and per-message tokens
// ---------------------------------------------------------------------------------------------

/// `TOK_ID` of `KRB_AP_REQ`, RFC 4121 4.1.
pub const TOK_AP_REQ: [u8; 2] = [0x01, 0x00];
/// `TOK_ID` of `KRB_AP_REP`.
pub const TOK_AP_REP: [u8; 2] = [0x02, 0x00];
/// `TOK_ID` of `KRB_ERROR`.
pub const TOK_ERROR: [u8; 2] = [0x03, 0x00];

/// The Microsoft form of the Kerberos mechanism OID, 1.2.840.48018.1.2.2 (MS-KILE 3.1.1.7), in
/// DER content octets. Derived by base-128 encoding of the arcs, not copied from a dump.
pub const OID_MS_KERBEROS_V5: &[u8] = &[0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02];

/// Wrap a Kerberos message in the `[APPLICATION 0]` framing of RFC 2743 3.1 with `mech` (use
/// [`crate::spnego::OID_KERBEROS_V5`] or [`OID_MS_KERBEROS_V5`]) and the two-octet `tok_id` of RFC 4121 4.1.
///
/// # Errors
///
/// [`Error::TooLong`] over [`MAX_MESSAGE`].
pub fn gss_frame(mech: &[u8], tok_id: [u8; 2], message: &[u8]) -> Result<Vec<u8>, Error> {
    if message.len() > MAX_MESSAGE || mech.len() > 32 {
        return Err(Error::TooLong("GSS token"));
    }
    let mut body = tlv(0x06, mech)?;
    body.extend_from_slice(&tok_id);
    body.extend_from_slice(message);
    tlv(0x60, &body)
}

/// A context establishment token with its framing removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GssToken {
    /// The mechanism OID content octets as received.
    pub mech: Vec<u8>,
    /// `TOK_ID`.
    pub tok_id: [u8; 2],
    /// The Kerberos message after `TOK_ID`.
    pub message: Vec<u8>,
}

/// Inverse of [`gss_frame`]. The mechanism is returned, not checked: the caller compares it with
/// the OIDs it accepts.
///
/// # Errors
///
/// [`Error`] for malformed framing.
pub fn gss_unframe(token: &[u8]) -> Result<GssToken, Error> {
    if token.len() > MAX_MESSAGE + 64 {
        return Err(Error::TooLong("GSS token"));
    }
    let mut r = Reader::new(token);
    let body = r.take(0x60, "GSS token tag")?;
    r.finish()?;
    // The OID is short, so its TLV is two octets of header and the content.
    let (&tag, rest) = body.split_first().ok_or(Error::Truncated)?;
    let (&len, rest) = rest.split_first().ok_or(Error::Truncated)?;
    let len = usize::from(len);
    if tag != 0x06 || len == 0 || len > 32 {
        return Err(Error::Invalid("mechanism OID"));
    }
    if rest.len() < len + 2 {
        return Err(Error::Truncated);
    }
    let (mech, rest) = rest.split_at(len);
    Ok(GssToken {
        mech: mech.to_vec(),
        tok_id: [rest[0], rest[1]],
        message: rest[2..].to_vec(),
    })
}

/// Per-message token flags, RFC 4121 4.2.2.
const FLAG_SENT_BY_ACCEPTOR: u8 = 0x01;
const FLAG_SEALED: u8 = 0x02;
const FLAG_ACCEPTOR_SUBKEY: u8 = 0x04;
/// `EC` of a sealed Wrap token this side sends: one AES block of filler (MS-KILE 3.4.5.4.1).
const SEAL_EC: u16 = 16;
/// `RRC` of a sealed Wrap token this side sends (MS-KILE 3.4.5.4.1).
const SEAL_RRC: u16 = 28;
/// `RRC` of an unsealed Wrap token this side sends (MS-KILE 3.4.5.4.1).
const UNSEALED_RRC: u16 = 12;

/// How the sender of a Wrap token rotates it. RFC 4121 4.2.5 makes the `RRC` field the rotation
/// count; MS-KILE 3.4.5.4.1 says the trailing meta-data is "rotated by RRC+EC bytes, which is
/// different from RRC alone". The two readings are not reconciled by any page read, and only a live
/// Windows peer settles which it sends and reads (`docs/notes/kerberos-interop.md` 2.2). The receiver
/// ([`GssContext::unwrap`]) does not depend on it: it tries both and lets the integrity check decide.
///
/// # Default
///
/// The default is [`WrapStyle::WindowsSspi`], the one style a live Windows acceptor was seen to
/// accept: Windows Server 2025 (a domain controller, AES-256 session keys) completed the `CredSSP`
/// exchange with sealed tokens of `EC` 0 and `RRC` 28 rotated by 28, and with `EC` 0 and `RRC` 0, and
/// answered an `EC` 16 token (`RRC` 28, rotated by 28 or by 44) with a TLS `InternalError` alert
/// (`docs/notes/kerberos-live.md`). A Windows initiator (`NegotiateStream`, `EncryptAndSign`) was
/// captured sending `EC` 0, `RRC` 28 and a body whose layout is RFC 4121 4.2.5 rotation by 28. The
/// reading of MS-KILE 3.4.5.4.1 that was the default before ("EC 16, rotated by RRC+EC") was a
/// guess from prose and is wrong for this peer. The styles send different tokens for the same
/// message:
///
/// * [`WrapStyle::WindowsSspi`] (default): sealed `EC` 0 and `RRC` 28, rotated by 28; unsealed as
///   [`WrapStyle::MsKile`] (never observed).
/// * [`WrapStyle::MsKileLiteral`]: sealed `EC` 16 and `RRC` 28, unsealed `RRC` 12; the body is
///   rotated by `RRC + EC` (44 sealed, 24 unsealed). Rejected by the Windows acceptor tried.
/// * [`WrapStyle::MsKile`]: the same `EC` and `RRC` fields, rotated by the `RRC` field alone (28
///   or 12), as RFC 4121 4.2.5 defines the field. Rejected by the Windows acceptor tried (sealed).
/// * [`WrapStyle::Rfc4121Plain`]: sealed `EC` 0 and `RRC` 0, unsealed `RRC` 0; no rotation. Accepted.
///
/// The receiver accepts all of them, so only the sending side depends on the choice (see
/// [`GssContext::with_wrap_style`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WrapStyle {
    /// MS-KILE's numbers (sealed `EC` 16 and `RRC` 28, unsealed `RRC` 12) with the rotation count
    /// taken from the `RRC` field alone, as RFC 4121 4.2.5 defines. Not the default.
    MsKile,
    /// RFC 4121 with nothing added: sealed `EC` 0 and `RRC` 0, unsealed `EC` the checksum length
    /// and `RRC` 0 (no rotation). Breaks MS-KILE's "EC must not be zero" if Windows enforces it.
    Rfc4121Plain,
    /// MS-KILE's numbers, rotated physically by `RRC + EC` (sealed 44) while the field says `RRC`
    /// (MS-KILE 3.4.5.4.1 and 4.3). The earlier default; a Windows acceptor rejected it.
    MsKileLiteral,
    /// What a Windows SSPI initiator was observed to send (Windows Server 2025, `NegotiateStream`
    /// with `EncryptAndSign`, AES-256, 2026-12-05, `docs/notes/kerberos-live.md`): sealed `EC` 0,
    /// `RRC` 28, the body rotated by the `RRC` field alone. An unsealed token follows
    /// [`WrapStyle::MsKile`] (no Windows unsealed token was observed). The default.
    #[default]
    WindowsSspi,
}

/// RFC 4121 per-message tokens (4.2) over an AES key: `GSS_GetMIC`, `GSS_VerifyMIC`, `GSS_Wrap`
/// and `GSS_Unwrap`. Sequence numbers are checked strictly: a token must carry exactly the next
/// number. RC4-HMAC session keys use the RFC 4757 7 tokens instead (see [`GssContext::new`]).
pub struct GssContext {
    key: EncryptionKey,
    initiator: bool,
    acceptor_subkey: bool,
    send_seq: u64,
    recv_seq: u64,
    style: WrapStyle,
}

impl fmt::Debug for GssContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GssContext")
            .field("key", &self.key)
            .field("initiator", &self.initiator)
            .field("send_seq", &self.send_seq)
            .field("recv_seq", &self.recv_seq)
            .finish_non_exhaustive()
    }
}

impl GssContext {
    /// A context over `key`: the acceptor's subkey if it sent one (then `acceptor_subkey` is
    /// true), else the initiator's subkey, else the ticket session key (RFC 4121 2).
    /// `send_seq` is the first sequence number this side sends; `recv_seq` the first it expects.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] unless `key` is an AES or RC4-HMAC key. With an RC4-HMAC key the
    /// context speaks the RFC 4757 7 tokens (with the verified errata and the MS-KILE 4.5 reading
    /// of them; see `docs/notes/kerberos.md`): each token is framed as RFC 2743 3.1 with the
    /// Kerberos OID, the sequence number is 32 bits and goes out big-endian, and the Wrap
    /// `confounder` must be 8 octets whether or not the data is sealed. `acceptor_subkey` and
    /// [`WrapStyle`] have no meaning for RC4.
    pub fn new(
        key: EncryptionKey,
        initiator: bool,
        acceptor_subkey: bool,
        send_seq: u64,
        recv_seq: u64,
    ) -> Result<Self, Error> {
        match key.enc_type()? {
            EncType::Aes128 | EncType::Aes256 | EncType::Rc4Hmac => Ok(Self {
                key,
                initiator,
                acceptor_subkey,
                send_seq,
                recv_seq,
                style: WrapStyle::default(),
            }),
        }
    }

    fn is_rc4(&self) -> bool {
        self.key.keytype == ETYPE_RC4_HMAC
    }

    /// The confounder length [`GssContext::wrap`] needs when sealing: 8 octets for an RC4-HMAC
    /// context key (RFC 4757 7.3), 16 for an AES key (RFC 4121 4.2.4). A caller that holds one
    /// 16-octet random block slices it to this length.
    #[must_use]
    pub fn wrap_confounder_len(&self) -> usize {
        if self.is_rc4() { 8 } else { 16 }
    }

    /// Choose how this side rotates the Wrap tokens it sends; see [`WrapStyle`]. Receiving is
    /// unaffected.
    #[must_use]
    pub fn with_wrap_style(mut self, style: WrapStyle) -> Self {
        self.style = style;
        self
    }

    fn flags(&self, sealed: bool) -> u8 {
        let mut f = 0;
        if !self.initiator {
            f |= FLAG_SENT_BY_ACCEPTOR;
        }
        if sealed {
            f |= FLAG_SEALED;
        }
        if self.acceptor_subkey {
            f |= FLAG_ACCEPTOR_SUBKEY;
        }
        f
    }

    /// Key usage for tokens this side sends (`sending`) or receives.
    fn usage(&self, sending: bool, seal: bool) -> u32 {
        let from_initiator = self.initiator == sending;
        match (from_initiator, seal) {
            (true, true) => usage::INITIATOR_SEAL,
            (true, false) => usage::INITIATOR_SIGN,
            (false, true) => usage::ACCEPTOR_SEAL,
            (false, false) => usage::ACCEPTOR_SIGN,
        }
    }

    fn next_send(&mut self) -> Result<u64, Error> {
        let s = self.send_seq;
        self.send_seq = s.checked_add(1).ok_or(Error::Invalid("sequence number"))?;
        Ok(s)
    }

    fn check_recv(&mut self, seq: u64) -> Result<(), Error> {
        if seq != self.recv_seq {
            return Err(Error::Invalid("sequence number"));
        }
        self.recv_seq += 1;
        Ok(())
    }

    /// `GSS_GetMIC` (RFC 4121 4.2.6.1).
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] over [`MAX_MESSAGE`].
    pub fn get_mic(&mut self, data: &[u8]) -> Result<Vec<u8>, Error> {
        if data.len() > MAX_MESSAGE {
            return Err(Error::TooLong("message"));
        }
        if self.is_rc4() {
            return self.rc4_get_mic(data);
        }
        let seq = self.next_send()?;
        let mut tok = vec![0x04, 0x04, self.flags(false), 0xff, 0xff, 0xff, 0xff, 0xff];
        tok.extend_from_slice(&seq.to_be_bytes());
        let mut input = data.to_vec();
        input.extend_from_slice(&tok);
        tok.extend_from_slice(&self.key.checksum(self.usage(true, false), &input)?);
        Ok(tok)
    }

    /// `GSS_VerifyMIC`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a wrong header, direction, flags, checksum or sequence number.
    pub fn verify_mic(&mut self, token: &[u8], data: &[u8]) -> Result<(), Error> {
        if data.len() > MAX_MESSAGE {
            return Err(Error::TooLong("message"));
        }
        if self.is_rc4() {
            return self.rc4_verify_mic(token, data);
        }
        if token.len() < 16 + crypto::AES_MAC_LEN {
            return Err(Error::Truncated);
        }
        let (hdr, mac) = token.split_at(16);
        if hdr[..2] != [0x04, 0x04] || hdr[3..8] != [0xff; 5] {
            return Err(Error::Invalid("MIC token header"));
        }
        self.check_flags(hdr[2], false)?;
        let mut input = data.to_vec();
        input.extend_from_slice(hdr);
        self.key
            .verify_checksum(self.usage(false, false), &input, mac)?;
        self.check_recv(seq_of_header(hdr))
    }

    /// The direction and subkey flags must be what the peer would set.
    fn check_flags(&self, flags: u8, sealed_ok: bool) -> Result<(), Error> {
        let from_acceptor = flags & FLAG_SENT_BY_ACCEPTOR != 0;
        if from_acceptor != self.initiator {
            return Err(Error::Invalid("token direction"));
        }
        if (flags & FLAG_ACCEPTOR_SUBKEY != 0) != self.acceptor_subkey {
            return Err(Error::Invalid("AcceptorSubkey flag"));
        }
        if flags & FLAG_SEALED != 0 && !sealed_ok {
            return Err(Error::Invalid("Sealed flag in a MIC token"));
        }
        Ok(())
    }

    /// `GSS_Wrap` (RFC 4121 4.2.6.2) as MS-KILE 3.4.5.4.1 has the sender build it for the AES
    /// types. With `seal` the data is encrypted; without, it is sent in the clear with a
    /// checksum. `confounder` is used only when sealing and must be 16 random octets.
    ///
    /// Sealed: `EC` is 16 (one block of filler between the data and the encrypted header copy;
    /// MS-KILE says `EC` must not be zero and the sender should use 16) and `RRC` is 28. Not
    /// sealed: `EC` is the checksum length (RFC 4121 4.2.3) and `RRC` is 12. The body after the
    /// 16-octet header is rotated right by `RRC + EC` octets by default (44 sealed, 24 not
    /// sealed; [`WrapStyle::MsKileLiteral`], MS-KILE 3.4.5.4.1 and 4.3), so the filler, the
    /// encrypted header copy and the checksum come first. [`WrapStyle::MsKile`] rotates by the
    /// `RRC` field alone (RFC 4121 4.2.5).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a wrong confounder length; [`Error::TooLong`] over [`MAX_MESSAGE`].
    pub fn wrap(&mut self, data: &[u8], seal: bool, confounder: &[u8]) -> Result<Vec<u8>, Error> {
        if data.len() > MAX_MESSAGE {
            return Err(Error::TooLong("message"));
        }
        if self.is_rc4() {
            return self.rc4_wrap(data, seal, confounder);
        }
        if seal && confounder.len() != 16 {
            return Err(Error::Invalid("confounder length"));
        }
        let seq = self.send_seq;
        let next = seq
            .checked_add(1)
            .ok_or(Error::Invalid("sequence number"))?;
        let mut hdr = vec![0x05, 0x04, self.flags(seal), 0xff, 0, 0, 0, 0];
        hdr.extend_from_slice(&seq.to_be_bytes());
        let plain_style = self.style == WrapStyle::Rfc4121Plain;
        let sspi_style = self.style == WrapStyle::WindowsSspi;
        let (body, rrc, ec) = if seal {
            // The encrypted copy of the header carries EC but RRC zero (RFC 4121 4.2.4).
            let ec = if plain_style || sspi_style {
                0
            } else {
                SEAL_EC
            };
            hdr[4..6].copy_from_slice(&ec.to_be_bytes());
            let mut plain = Scratch(data.to_vec());
            plain.0.extend_from_slice(&vec![0; usize::from(ec)]);
            plain.0.extend_from_slice(&hdr);
            let cipher = self
                .key
                .encrypt(self.usage(true, true), confounder, &plain.0)?;
            (cipher, if plain_style { 0 } else { SEAL_RRC }, ec)
        } else {
            let mut input = data.to_vec();
            input.extend_from_slice(&hdr);
            // RFC 4121 2: the Wrap usage values apply even without confidentiality.
            let mac = self.key.checksum(self.usage(true, true), &input)?;
            // EC carries the checksum length when not sealing.
            let ec = u16::try_from(mac.len()).unwrap_or(0);
            hdr[4..6].copy_from_slice(&ec.to_be_bytes());
            let mut body = data.to_vec();
            body.extend_from_slice(&mac);
            (body, if plain_style { 0 } else { UNSEALED_RRC }, ec)
        };
        hdr[6..8].copy_from_slice(&rrc.to_be_bytes());
        let rotation = if self.style == WrapStyle::MsKileLiteral {
            usize::from(rrc) + usize::from(ec)
        } else {
            usize::from(rrc)
        };
        let r = rotation % body.len();
        hdr.extend_from_slice(&body[body.len() - r..]);
        hdr.extend_from_slice(&body[..body.len() - r]);
        self.send_seq = next;
        Ok(hdr)
    }

    /// `GSS_Unwrap`: accepts any `RRC`, sealed or not.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a wrong header, direction, flags, integrity check or sequence number.
    pub fn unwrap(&mut self, token: &[u8]) -> Result<Vec<u8>, Error> {
        self.unwrap_checked(token, false)
    }

    /// `GSS_Unwrap` that refuses a token without the Sealed flag, for callers whose protocol
    /// demands confidentiality (MS-CSSP 2.2.1: `pubKeyAuth` and `authInfo` are encrypted). Nothing
    /// is consumed on refusal.
    ///
    /// # Errors
    ///
    /// As [`GssContext::unwrap`], and [`Error::Invalid`] if the token is not sealed.
    pub fn unwrap_sealed(&mut self, token: &[u8]) -> Result<Vec<u8>, Error> {
        self.unwrap_checked(token, true)
    }

    fn unwrap_checked(&mut self, token: &[u8], require_sealed: bool) -> Result<Vec<u8>, Error> {
        if self.is_rc4() {
            return self.rc4_unwrap(token, require_sealed);
        }
        if token.len() < 16 {
            return Err(Error::Truncated);
        }
        if token.len() > MAX_MESSAGE + 128 {
            return Err(Error::TooLong("token"));
        }
        let hdr = &token[..16];
        if hdr[..2] != [0x05, 0x04] || hdr[3] != 0xff {
            return Err(Error::Invalid("Wrap token header"));
        }
        self.check_flags(hdr[2], true)?;
        let sealed = hdr[2] & FLAG_SEALED != 0;
        if require_sealed && !sealed {
            return Err(Error::Invalid("Wrap token is not sealed"));
        }
        let ec = usize::from(u16::from_be_bytes([hdr[4], hdr[5]]));
        let rrc = usize::from(u16::from_be_bytes([hdr[6], hdr[7]]));
        let body = &token[16..];
        if body.is_empty() {
            return Err(Error::Truncated);
        }
        // Undo the right rotation: the last RRC octets were moved in front (RFC 4121 4.2.5). The
        // other reading is RRC + EC (MS-KILE 3.4.5.4.1); the integrity check decides between
        // them, so a token that authenticates under neither is refused with the first error.
        let first = rrc % body.len();
        let second = (rrc + ec) % body.len();
        let attempt = |r: usize| {
            let mut unrotated = Scratch(Vec::with_capacity(body.len()));
            unrotated.0.extend_from_slice(&body[r..]);
            unrotated.0.extend_from_slice(&body[..r]);
            self.open_body(hdr, &unrotated.0, sealed, ec)
        };
        let data = match attempt(first) {
            Ok(d) => d,
            Err(err) if second != first => attempt(second).map_err(|_| err)?,
            Err(err) => return Err(err),
        };
        self.check_recv(seq_of_header(hdr))?;
        Ok(data)
    }

    /// Decrypt or verify an unrotated Wrap body, without touching the sequence numbers.
    fn open_body(
        &self,
        hdr: &[u8],
        unrotated: &[u8],
        sealed: bool,
        ec: usize,
    ) -> Result<Vec<u8>, Error> {
        if sealed {
            let plain = self.key.decrypt(self.usage(false, true), unrotated)?;
            if plain.0.len() < 16 + ec {
                return Err(Error::Invalid("Wrap token length"));
            }
            let (rest, inner) = plain.0.split_at(plain.0.len() - 16);
            // The encrypted copy of the header has RRC zero; everything else must match.
            if inner[..6] != hdr[..6] || inner[6..8] != [0, 0] || inner[8..] != hdr[8..] {
                return Err(Error::Invalid("Wrap token header copy"));
            }
            Ok(rest[..rest.len() - ec].to_vec())
        } else {
            let mac_len = crypto::AES_MAC_LEN;
            if ec != mac_len || unrotated.len() < mac_len {
                return Err(Error::Invalid("Wrap token checksum length"));
            }
            let (data, mac) = unrotated.split_at(unrotated.len() - mac_len);
            let mut input = data.to_vec();
            input.extend_from_slice(&hdr[..4]);
            input.extend_from_slice(&[0, 0, 0, 0]);
            input.extend_from_slice(&hdr[8..]);
            self.key
                .verify_checksum(self.usage(false, true), &input, mac)?;
            Ok(data.to_vec())
        }
    }
}

// ---------------------------------------------------------------------------------------------
// DCE style multi-buffer Wrap (MS-KILE 3.4.5.4.1, 4.3)
// ---------------------------------------------------------------------------------------------

/// Octets of the signature token [`GssContext::wrap_in_place`] fills: the 16-octet token header,
/// `RRC` (28) and `EC` (16) octets of rotated trailing data and the 16-octet encrypted confounder.
pub const WRAP_EX_TOKEN_LEN: usize = 16 + 28 + 16 + 16;

/// Octets of an AES `GSS_GetMIC` token (RFC 4121 4.2.6.1): the header and the checksum.
pub const MIC_TOKEN_LEN: usize = 16 + crypto::AES_MAC_LEN;

impl GssContext {
    /// `GSS_WrapEx` for an AES context key as DCE RPC uses it (MS-KILE 3.4.5.4.1 and 4.3):
    /// `data` is encrypted in place and keeps its length, the rest of the Wrap token goes into
    /// `token`. The checksum covers `before`, `data` and `after` in that order; the two are
    /// integrity protected only and left as they are. Pass both empty to protect `data` alone
    /// (a connection without header signing, MS-RPCE 3.3.1.5.2.2). `EC` is 16, `RRC` is 28 and
    /// the trailing data is rotated by `RRC + EC`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for an RC4-HMAC key; [`Error::Invalid`] unless `confounder` is 16
    /// octets and `token` is [`WRAP_EX_TOKEN_LEN`]; [`Error::TooLong`] over [`MAX_MESSAGE`].
    pub fn wrap_in_place(
        &mut self,
        before: &[u8],
        data: &mut [u8],
        after: &[u8],
        confounder: &[u8],
        token: &mut [u8],
    ) -> Result<(), Error> {
        if self.is_rc4() {
            return Err(Error::Unsupported("RC4-HMAC GSS_WrapEx"));
        }
        if confounder.len() != 16 || token.len() != WRAP_EX_TOKEN_LEN {
            return Err(Error::Invalid("confounder or token length"));
        }
        if before.len() + data.len() + after.len() > MAX_MESSAGE {
            return Err(Error::TooLong("message"));
        }
        let seq = self.send_seq;
        let next = seq
            .checked_add(1)
            .ok_or(Error::Invalid("sequence number"))?;
        let mut hdr = [0u8; 16];
        hdr[..4].copy_from_slice(&[0x05, 0x04, self.flags(true), 0xff]);
        hdr[4..6].copy_from_slice(&SEAL_EC.to_be_bytes());
        hdr[8..].copy_from_slice(&seq.to_be_bytes());
        let filler = [0u8; SEAL_EC as usize];
        let clear = |parts: &[&[u8]]| {
            let mut v = Scratch(Vec::with_capacity(parts.iter().map(|p| p.len()).sum()));
            for p in parts {
                v.0.extend_from_slice(p);
            }
            v
        };
        let sealed = clear(&[confounder, data, &filler, &hdr]);
        let signed = clear(&[confounder, before, data, after, &filler, &hdr]);
        let keys = crypto::usage_keys(&self.key.value, self.usage(true, true))?;
        let mut cipher = crypto::cts_encrypt(&keys.ke.0, &sealed.0)?;
        cipher.extend_from_slice(&crypto::hmac_sha1_96(&keys.ki.0, &signed.0));
        cipher.rotate_right(usize::from(SEAL_RRC) + usize::from(SEAL_EC));
        hdr[6..8].copy_from_slice(&SEAL_RRC.to_be_bytes());
        let (in_token, in_data) = cipher.split_at(WRAP_EX_TOKEN_LEN - 16);
        token[..16].copy_from_slice(&hdr);
        token[16..].copy_from_slice(in_token);
        data.copy_from_slice(in_data);
        self.send_seq = next;
        Ok(())
    }

    /// `GSS_UnwrapEx`, the inverse of [`GssContext::wrap_in_place`]. `EC` and `RRC` are taken
    /// from the token (MS-KILE 3.4.5.4.1: the recipient must follow `EC`).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a wrong header, direction, flags, length, integrity check or
    /// sequence number (`data` is then left as received); [`Error::Unsupported`] for an
    /// RC4-HMAC key.
    pub fn unwrap_in_place(
        &mut self,
        before: &[u8],
        data: &mut [u8],
        after: &[u8],
        token: &[u8],
    ) -> Result<(), Error> {
        if self.is_rc4() {
            return Err(Error::Unsupported("RC4-HMAC GSS_UnwrapEx"));
        }
        if token.len() < 16 + 16 + crypto::AES_MAC_LEN || data.len() > MAX_MESSAGE {
            return Err(Error::Invalid("Wrap token length"));
        }
        let (hdr, in_token) = token.split_at(16);
        if hdr[..2] != [0x05, 0x04] || hdr[3] != 0xff {
            return Err(Error::Invalid("Wrap token header"));
        }
        self.check_flags(hdr[2], true)?;
        if hdr[2] & FLAG_SEALED == 0 {
            return Err(Error::Invalid("Wrap token is not sealed"));
        }
        let ec = usize::from(u16::from_be_bytes([hdr[4], hdr[5]]));
        let rrc = usize::from(u16::from_be_bytes([hdr[6], hdr[7]]));
        let mut cipher = Vec::with_capacity(in_token.len() + data.len());
        cipher.extend_from_slice(in_token);
        cipher.extend_from_slice(data);
        // Confounder, data, filler, header copy and checksum.
        if cipher.len() != 16 + data.len() + ec + 16 + crypto::AES_MAC_LEN {
            return Err(Error::Invalid("Wrap token length"));
        }
        let r = (rrc + ec) % cipher.len();
        cipher.rotate_left(r);
        let (body, mac) = cipher.split_at(cipher.len() - crypto::AES_MAC_LEN);
        let keys = crypto::usage_keys(&self.key.value, self.usage(false, true))?;
        let plain = Scratch(crypto::cts_decrypt(&keys.ke.0, body)?);
        let (head, inner) = plain.0.split_at(plain.0.len() - 16);
        let text = &head[16..16 + data.len()];
        let mut signed = Scratch(Vec::with_capacity(
            plain.0.len() + before.len() + after.len(),
        ));
        signed.0.extend_from_slice(&head[..16]);
        signed.0.extend_from_slice(before);
        signed.0.extend_from_slice(text);
        signed.0.extend_from_slice(after);
        signed.0.extend_from_slice(&plain.0[16 + data.len()..]);
        if !ct_eq(&crypto::hmac_sha1_96(&keys.ki.0, &signed.0), mac) {
            return Err(Error::Invalid("integrity check"));
        }
        // The encrypted copy of the header has RRC zero; everything else must match.
        if inner[..6] != hdr[..6] || inner[6..8] != [0, 0] || inner[8..] != hdr[8..] {
            return Err(Error::Invalid("Wrap token header copy"));
        }
        self.check_recv(seq_of_header(hdr))?;
        data.copy_from_slice(text);
        Ok(())
    }
}

fn seq_of_header(hdr: &[u8]) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&hdr[8..16]);
    u64::from_be_bytes(b)
}

// ---------------------------------------------------------------------------------------------
// RC4-HMAC per-message tokens (RFC 4757 7.2 and 7.3)
// ---------------------------------------------------------------------------------------------
//
// The pseudo-code of RFC 4757 7.3 is read with the verified errata 1372 (the Wrap checksum salt is
// 13), 1674 (the confounder and the data are one RC4 stream), 1675 (the initiator's direction
// octets are 00 and the acceptor's ff) and 1646/1647/1651 (editorial or export-only). Two more
// readings are not in the errata and are settled by the MS-KILE 4.5 vector, which reproduces
// byte for byte: `Sgn_Cksum += MD5(data)` continues one MD5 over salt, header, confounder and
// padded data rather than appending a second digest, and the sequence number enters the data-key
// derivation big-endian (RFC 4757 7.1: the sequence number is always big-endian). The exportable
// (56-bit, "fortybits") variant is not built: SEAL_ALG 00 00 (DES) and export keys are refused.

/// RFC 4757 7.2 key derivation salt for the MIC checksum.
const RC4_SALT_MIC: u32 = 15;
/// Salt for the Wrap checksum (verified erratum 1372).
const RC4_SALT_WRAP: u32 = 13;
/// Octets of a MIC token after the framing (`TOK_ID` to `SGN_CKSUM`).
const RC4_MIC_LEN: usize = 24;
/// Octets of a Wrap token header after the framing (`TOK_ID` to `Confounder`).
const RC4_WRAP_LEN: usize = 32;

fn rc4_ksign(kss: &[u8]) -> Scratch {
    // The key string includes its terminating null (RFC 4757 7.2).
    Scratch(hmac_md5(kss, b"signaturekey\0").to_vec())
}

/// The first 8 octets of the checksum: `HMAC(Ksign, MD5(salt | header | confounder | data))`.
fn rc4_checksum(kss: &[u8], salt: u32, header: &[u8], confounder: &[u8], data: &[u8]) -> [u8; 8] {
    let mut m = Scratch(Vec::with_capacity(
        4 + header.len() + confounder.len() + data.len(),
    ));
    m.0.extend_from_slice(&salt.to_le_bytes());
    m.0.extend_from_slice(header);
    m.0.extend_from_slice(confounder);
    m.0.extend_from_slice(data);
    let digest = Scratch(md5(&m.0).to_vec());
    let full = hmac_md5(&rc4_ksign(kss).0, &digest.0);
    let mut out = [0u8; 8];
    out.copy_from_slice(&full[..8]);
    out
}

/// `Kseq`, the key for the encrypted sequence number, from the checksum.
fn rc4_seq_key(kss: &[u8], cksum: &[u8]) -> Scratch {
    let k0 = Scratch(hmac_md5(kss, &0u32.to_le_bytes()).to_vec());
    Scratch(hmac_md5(&k0.0, cksum).to_vec())
}

/// `Kcrypt`, the key for the Wrap confounder and data, salted with the sequence number.
fn rc4_data_key(kss: &[u8], seq: u32) -> Scratch {
    let klocal = Scratch(kss.iter().map(|b| b ^ 0xf0).collect());
    let k0 = Scratch(hmac_md5(&klocal.0, &0u32.to_le_bytes()).to_vec());
    Scratch(hmac_md5(&k0.0, &seq.to_be_bytes()).to_vec())
}

/// The direction octets of `SND_SEQ[4..8]`: 00 from the initiator, ff from the acceptor
/// (verified erratum 1675).
fn rc4_direction(from_initiator: bool) -> u8 {
    if from_initiator { 0x00 } else { 0xff }
}

/// `06 09` and the Kerberos mechanism OID.
fn rc4_oid_tlv() -> Result<Vec<u8>, Error> {
    tlv(0x06, crate::spnego::OID_KERBEROS_V5)
}

/// `[APPLICATION 0]` around the OID and `body` (RFC 2743 3.1; the length covers the data too).
fn rc4_frame(body: &[u8]) -> Result<Vec<u8>, Error> {
    let mut inner = rc4_oid_tlv()?;
    inner.extend_from_slice(body);
    tlv(0x60, &inner)
}

/// Strip the framing and return what follows the OID. Either Kerberos OID is accepted, and the
/// length must be exact.
fn rc4_unframe(token: &[u8]) -> Result<&[u8], Error> {
    let (&tag, rest) = token.split_first().ok_or(Error::Truncated)?;
    if tag != 0x60 {
        return Err(Error::Invalid("GSS token tag"));
    }
    let (&first, rest) = rest.split_first().ok_or(Error::Truncated)?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 3 || rest.len() < n {
            return Err(Error::Invalid("GSS token length"));
        }
        let (l, rest) = rest.split_at(n);
        (
            l.iter().fold(0usize, |a, &b| (a << 8) | usize::from(b)),
            rest,
        )
    };
    if len != rest.len() {
        return Err(Error::Invalid("GSS token length"));
    }
    let oid = rc4_oid_tlv()?;
    let ms_oid = tlv(0x06, OID_MS_KERBEROS_V5)?;
    if rest.starts_with(&oid) {
        Ok(&rest[oid.len()..])
    } else if rest.starts_with(&ms_oid) {
        Ok(&rest[ms_oid.len()..])
    } else {
        Err(Error::Invalid("mechanism OID"))
    }
}

impl GssContext {
    fn rc4_send_seq(&self) -> Result<u32, Error> {
        u32::try_from(self.send_seq).map_err(|_| Error::Invalid("sequence number"))
    }

    /// `SND_SEQ` encrypted under the key derived from the checksum.
    fn rc4_snd_seq(&self, seq: u32, cksum: [u8; 8]) -> Vec<u8> {
        let mut plain = [rc4_direction(self.initiator); 8];
        plain[..4].copy_from_slice(&seq.to_be_bytes());
        rc4(&rc4_seq_key(&self.key.value, &cksum).0, &plain)
    }

    /// Decrypt `SND_SEQ`; the sequence number and the direction octet it carries.
    fn rc4_open_seq(&self, enc: &[u8], cksum: &[u8]) -> Result<(u32, u8), Error> {
        let plain = Scratch(rc4(&rc4_seq_key(&self.key.value, cksum).0, enc));
        if plain.0.len() != 8 || plain.0[4..].iter().any(|&b| b != plain.0[4]) {
            return Err(Error::Invalid("token direction"));
        }
        Ok((
            u32::from_be_bytes([plain.0[0], plain.0[1], plain.0[2], plain.0[3]]),
            plain.0[4],
        ))
    }

    fn rc4_check_direction(&self, dir: u8) -> Result<(), Error> {
        // The peer is the initiator when this side is not.
        if dir == rc4_direction(!self.initiator) {
            Ok(())
        } else {
            Err(Error::Invalid("token direction"))
        }
    }

    fn rc4_get_mic(&mut self, data: &[u8]) -> Result<Vec<u8>, Error> {
        let seq = self.rc4_send_seq()?;
        let hdr = [0x01, 0x01, 0x11, 0x00, 0xff, 0xff, 0xff, 0xff];
        let ck = rc4_checksum(&self.key.value, RC4_SALT_MIC, &hdr, &[], data);
        let mut tok = hdr.to_vec();
        tok.extend_from_slice(&self.rc4_snd_seq(seq, ck));
        tok.extend_from_slice(&ck);
        let framed = rc4_frame(&tok)?;
        self.next_send()?;
        Ok(framed)
    }

    fn rc4_verify_mic(&mut self, token: &[u8], data: &[u8]) -> Result<(), Error> {
        let body = rc4_unframe(token)?;
        if body.len() < RC4_MIC_LEN {
            return Err(Error::Truncated);
        }
        if body.len() != RC4_MIC_LEN {
            return Err(Error::Invalid("MIC token length"));
        }
        let hdr = &body[..8];
        if hdr != [0x01, 0x01, 0x11, 0x00, 0xff, 0xff, 0xff, 0xff] {
            return Err(Error::Invalid("MIC token header"));
        }
        let ck = &body[16..24];
        let want = rc4_checksum(&self.key.value, RC4_SALT_MIC, hdr, &[], data);
        if !ct_eq(&want, ck) {
            return Err(Error::Invalid("MIC checksum"));
        }
        let (seq, dir) = self.rc4_open_seq(&body[8..16], ck)?;
        self.rc4_check_direction(dir)?;
        self.check_recv(u64::from(seq))
    }

    /// Sealed or not, the data is padded with one octet `01` (RFC 4757 7.3: padding is rounded
    /// to one octet) and sent after the 32-octet token header.
    fn rc4_wrap(&mut self, data: &[u8], seal: bool, confounder: &[u8]) -> Result<Vec<u8>, Error> {
        if confounder.len() != 8 {
            return Err(Error::Invalid("confounder length"));
        }
        let seq = self.rc4_send_seq()?;
        let seal_alg: [u8; 2] = if seal { [0x10, 0x00] } else { [0xff, 0xff] };
        let hdr = [0x02, 0x01, 0x11, 0x00, seal_alg[0], seal_alg[1], 0xff, 0xff];
        let mut padded = Scratch(Vec::with_capacity(data.len() + 1));
        padded.0.extend_from_slice(data);
        padded.0.push(0x01);
        let ck = rc4_checksum(&self.key.value, RC4_SALT_WRAP, &hdr, confounder, &padded.0);
        let mut tok = hdr.to_vec();
        tok.extend_from_slice(&self.rc4_snd_seq(seq, ck));
        tok.extend_from_slice(&ck);
        if seal {
            let mut stream = Scratch(Vec::with_capacity(8 + padded.0.len()));
            stream.0.extend_from_slice(confounder);
            stream.0.extend_from_slice(&padded.0);
            tok.extend_from_slice(&rc4(&rc4_data_key(&self.key.value, seq).0, &stream.0));
        } else {
            tok.extend_from_slice(confounder);
            tok.extend_from_slice(&padded.0);
        }
        let framed = rc4_frame(&tok)?;
        self.next_send()?;
        Ok(framed)
    }

    fn rc4_unwrap(&mut self, token: &[u8], require_sealed: bool) -> Result<Vec<u8>, Error> {
        if token.len() > MAX_MESSAGE + 128 {
            return Err(Error::TooLong("token"));
        }
        let body = rc4_unframe(token)?;
        if body.len() <= RC4_WRAP_LEN {
            return Err(Error::Truncated);
        }
        let hdr = &body[..8];
        if hdr[..4] != [0x02, 0x01, 0x11, 0x00] || hdr[6..] != [0xff, 0xff] {
            return Err(Error::Invalid("Wrap token header"));
        }
        let sealed = match [hdr[4], hdr[5]] {
            [0x10, 0x00] => true,
            [0xff, 0xff] => false,
            _ => {
                return Err(Error::Unsupported(
                    "RC4-HMAC SEAL_ALG other than RC4 or none",
                ));
            }
        };
        if require_sealed && !sealed {
            return Err(Error::Invalid("Wrap token is not sealed"));
        }
        let ck = &body[16..24];
        // The sequence number that keys the data is inside the encrypted `SND_SEQ`.
        let (seq, dir) = self.rc4_open_seq(&body[8..16], ck)?;
        let tail = &body[24..];
        let plain = if sealed {
            Scratch(rc4(&rc4_data_key(&self.key.value, seq).0, tail))
        } else {
            Scratch(tail.to_vec())
        };
        let (conf, padded) = plain.0.split_at(8);
        let want = rc4_checksum(&self.key.value, RC4_SALT_WRAP, hdr, conf, padded);
        if !ct_eq(&want, ck) {
            return Err(Error::Invalid("Wrap token checksum"));
        }
        self.rc4_check_direction(dir)?;
        let pad = usize::from(*padded.last().ok_or(Error::Truncated)?);
        if pad == 0
            || pad > 8
            || pad > padded.len()
            || padded[padded.len() - pad..]
                .iter()
                .any(|&b| usize::from(b) != pad)
        {
            return Err(Error::Invalid("Wrap token padding"));
        }
        let data = padded[..padded.len() - pad].to_vec();
        self.check_recv(u64::from(seq))?;
        Ok(data)
    }
}
