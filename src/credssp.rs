//! `CredSSP` `TSRequest` (MS-CSSP 2.2.1) and the NTLM messages it carries (MS-NLMP 2.2.1), sans I/O.
//!
//! Three layers, all pure functions of their inputs:
//!
//! * [`TsRequest`], [`TsCredentials`], [`TsPasswordCreds`]: DER, written by hand (ITU-T X.690 clause
//!   8 and 10 rules: definite minimal lengths, minimal INTEGERs), field layout from MS-CSSP 2.2.1,
//!   2.2.1.1, 2.2.1.2 and 2.2.1.2.1.
//! * [`NegotiateMessage`], [`ChallengeMessage`], [`AuthenticateMessage`] and [`NtlmClient`]: the
//!   NTLM v2 client side, with `NTOWFv2`, `NTProofStr` and the session base key of MS-NLMP 3.3.2.
//!   Randomness and the clock are inputs ([`AuthInputs`]); nothing here reads either.
//! * [`crypto`]: MD4 (RFC 1320), MD5 (RFC 1321), HMAC-MD5 (RFC 2104) and RC4, checked in the tests
//!   against the published vectors. They exist because NTLM needs them; they are not constant
//!   time and are not for any other use.
//!
//! Also here: [`NtlmSession`] (MS-NLMP 3.4 signing and sealing), the `pubKeyAuth` values of
//! MS-CSSP 3.1.5 (SHA-256 binding hashes for versions 5 and 6, public key plus one below) and
//! [`CredSsp`], the client state machine over bare NTLM tokens.
//!
//! SPNEGO wrapping is optional ([`CredSsp::with_spnego`], tokens in [`crate::spnego`]).
//!
//! A caller that has its own security context, such as one from Windows SSPI for the signed-in
//! user, uses [`ContextCredSsp`] with a [`SecurityContext`] instead: the context makes the tokens
//! and seals, this crate does the `TSRequest` sequence and the public-key binding, and the caller
//! says what `TSCredentials` to delegate. No password is needed by the crate on that path.
//!
//! The Kerberos mechanism ([`CredSsp::with_kerberos`], [`KerberosConfig`]) is the client side only:
//! the caller does the KDC exchanges and builds the AP-REQ. The client side completed a `CredSSP`
//! exchange with a Windows Server 2025 domain controller (KDC and RDP server in one machine) on
//! 2026-12-05, for AES-256, AES-128 and RC4-HMAC session keys and versions 2 to 6
//! (`docs/notes/kerberos-live.md`); the server side and the NTLM fallback have met no live peer.
//!
//! What is *not* here: the TLS handshake, KDC exchanges, a SPNEGO or `CredSSP` server side and
//! mechanism fallback. See `docs/notes/credssp.md`.
//!
//! Credentials: [`Credentials`] and every key type here redact on `Debug` and `Display`, and the
//! module's only error type is the crate's [`Error`], whose payloads are `&'static str`, so no
//! error path can carry a password. The DER of [`TsPasswordCreds`] necessarily contains the
//! password in the clear (it is what gets encrypted); treat that buffer accordingly.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::Error;
use crate::kerberos::{
    ApReq, Authenticator, CKSUM_GSS, EncryptionKey, GssContext, KerberosTime, KrbError,
    OID_MS_KERBEROS_V5, Reply, TOK_AP_REP, TOK_AP_REQ, TOK_ERROR, WrapStyle, flag as krb_flag,
    gss_flag, gss_frame, gss_unframe, process_ap_rep, usage as krb_usage,
};
use crate::spnego::{
    NegState, NegTokenInit, NegTokenResp, NegotiationToken, OID_KERBEROS_V5, OID_NTLM,
    decode_negotiation_token,
};

// ---------------------------------------------------------------------------------------------
// Secrets
// ---------------------------------------------------------------------------------------------

/// Overwrite `buf` with zeros. Best effort only: without `unsafe` there is no volatile write, so
/// `black_box` is the nearest thing to a guarantee the optimiser keeps the stores.
fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = 0;
    }
    core::hint::black_box(&*buf);
}

/// Overwrite a word array with zeros (same caveat as [`wipe`]).
fn wipe_words(buf: &mut [u32]) {
    for w in buf.iter_mut() {
        *w = 0;
    }
    core::hint::black_box(&*buf);
}

/// A byte buffer that is overwritten when dropped: the home of clear-text secrets in
/// temporaries (padded hash input, DER wrapping levels, MAC inputs). Dereferences to `Vec<u8>`.
/// Best effort, as [`wipe`]: a `Vec` that grows leaves its old allocation behind, so callers size
/// it up front.
#[derive(Default)]
pub(crate) struct Wiped(Vec<u8>);

impl Wiped {
    pub(crate) fn with_capacity(n: usize) -> Self {
        Self(Vec::with_capacity(n))
    }

    /// The octets, no longer wiped by this wrapper: the caller now owns the secret.
    pub(crate) fn into_vec(mut self) -> Vec<u8> {
        core::mem::take(&mut self.0)
    }
}

impl From<Vec<u8>> for Wiped {
    fn from(v: Vec<u8>) -> Self {
        Self(v)
    }
}

impl core::ops::Deref for Wiped {
    type Target = Vec<u8>;
    fn deref(&self) -> &Vec<u8> {
        &self.0
    }
}

impl core::ops::DerefMut for Wiped {
    fn deref_mut(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }
}

impl Drop for Wiped {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// What a caller supplies per connection (`ROADMAP.md` D3): domain, user and password. The
/// password never appears in `Debug` or `Display` output and is overwritten on drop (best effort).
#[derive(Clone)]
pub struct Credentials {
    domain: String,
    user: String,
    password: String,
}

impl Credentials {
    /// Bundle a domain (may be empty), user name and password.
    #[must_use]
    pub fn new(domain: &str, user: &str, password: &str) -> Self {
        Self {
            domain: domain.into(),
            user: user.into(),
            password: password.into(),
        }
    }

    /// The account domain.
    #[must_use]
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// The account name.
    #[must_use]
    pub fn user(&self) -> &str {
        &self.user
    }

    /// The password, in the clear. The name is the warning: do not log what this returns.
    #[must_use]
    pub fn expose_password(&self) -> &str {
        &self.password
    }
}

impl Drop for Credentials {
    fn drop(&mut self) {
        let mut bytes = core::mem::take(&mut self.password).into_bytes();
        wipe(&mut bytes);
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("domain", &self.domain)
            .field("user", &self.user)
            .field("password", &"<redacted>")
            .finish()
    }
}

impl fmt::Display for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}\\{} (password redacted)", self.domain, self.user)
    }
}

/// A 16-octet key derived from the password or negotiated by NTLM. Redacts on `Debug`, has no
/// `Display`, and is overwritten on drop.
pub struct SecretKey([u8; 16]);

impl SecretKey {
    /// Wrap 16 octets.
    #[must_use]
    pub fn new(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The key octets. Do not log them.
    #[must_use]
    pub fn expose(&self) -> &[u8; 16] {
        &self.0
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey(<redacted>)")
    }
}

/// Length-only stand-in used by the `Debug` impls so byte buffers never print.
struct Len(usize);

impl fmt::Debug for Len {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{} bytes>", self.0)
    }
}

// ---------------------------------------------------------------------------------------------
// Hash primitives
// ---------------------------------------------------------------------------------------------

/// MD4, MD5, HMAC-MD5, RC4, CRC-32 and SHA-256, as NTLM and `CredSSP` use them.
pub mod crypto {
    use super::{Wiped, wipe, wipe_words};
    use alloc::vec::Vec;

    /// Merkle-Damgard padding shared by MD4 and MD5 (both little-endian, 64-octet blocks).
    fn pad(data: &[u8]) -> Wiped {
        let mut m = Wiped::with_capacity(data.len() + 72);
        m.extend_from_slice(data);
        m.push(0x80);
        while m.len() % 64 != 56 {
            m.push(0);
        }
        let bits = (data.len() as u64).wrapping_mul(8);
        m.extend_from_slice(&bits.to_le_bytes());
        m
    }

    fn words(block: &[u8]) -> [u32; 16] {
        let mut x = [0u32; 16];
        for (w, c) in x.iter_mut().zip(block.chunks_exact(4)) {
            *w = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        }
        x
    }

    fn digest(state: [u32; 4]) -> [u8; 16] {
        let mut out = [0u8; 16];
        for (o, s) in out.chunks_exact_mut(4).zip(state) {
            o.copy_from_slice(&s.to_le_bytes());
        }
        out
    }

    /// MD4 (RFC 1320).
    #[must_use]
    #[allow(clippy::many_single_char_names)]
    pub fn md4(data: &[u8]) -> [u8; 16] {
        const R2: [usize; 16] = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15];
        const R3: [usize; 16] = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
        let mut st = [0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
        for block in pad(data).chunks_exact(64) {
            let mut x = words(block);
            let [mut a, mut b, mut c, mut d] = st;
            for i in 0..48 {
                let (f, k, add, s) = match i / 16 {
                    0 => ((b & c) | (!b & d), i, 0, [3, 7, 11, 19][i % 4]),
                    1 => (
                        (b & c) | (b & d) | (c & d),
                        R2[i % 16],
                        0x5a82_7999u32,
                        [3, 5, 9, 13][i % 4],
                    ),
                    _ => (b ^ c ^ d, R3[i % 16], 0x6ed9_eba1u32, [3, 9, 11, 15][i % 4]),
                };
                let t = a
                    .wrapping_add(f)
                    .wrapping_add(x[k])
                    .wrapping_add(add)
                    .rotate_left(s);
                a = d;
                d = c;
                c = b;
                b = t;
            }
            for (s, v) in st.iter_mut().zip([a, b, c, d]) {
                *s = s.wrapping_add(v);
            }
            wipe_words(&mut x);
        }
        digest(st)
    }

    /// The 64 additive constants `T[1..=64]` of MD5, `floor(2^32 * abs(sin(i)))` for `i` in
    /// radians (RFC 1321 section 3.4). The values were extracted from the RFC's reference code
    /// (appendix A.3, the `FF`, `GG`, `HH` and `II` calls) by a script and compared with this
    /// table; the RFC prints entry 22 as `0x2441453`, a dropped leading zero, which is
    /// `0x02441453`. The unit test `md5_k_is_floor_of_sine` recomputes the table from the
    /// definition with integer arithmetic. Second-read 2026-12-03: all 64 entries equal the `FF`,
    /// `GG`, `HH`, `II` constants of RFC 1321 A.3 (`tests/second_reader_2.rs`, `docs/notes/second-reader.md`).
    pub(crate) const MD5_K: [u32; 64] = [
        0xd76a_a478,
        0xe8c7_b756,
        0x2420_70db,
        0xc1bd_ceee,
        0xf57c_0faf,
        0x4787_c62a,
        0xa830_4613,
        0xfd46_9501,
        0x6980_98d8,
        0x8b44_f7af,
        0xffff_5bb1,
        0x895c_d7be,
        0x6b90_1122,
        0xfd98_7193,
        0xa679_438e,
        0x49b4_0821,
        0xf61e_2562,
        0xc040_b340,
        0x265e_5a51,
        0xe9b6_c7aa,
        0xd62f_105d,
        0x0244_1453,
        0xd8a1_e681,
        0xe7d3_fbc8,
        0x21e1_cde6,
        0xc337_07d6,
        0xf4d5_0d87,
        0x455a_14ed,
        0xa9e3_e905,
        0xfcef_a3f8,
        0x676f_02d9,
        0x8d2a_4c8a,
        0xfffa_3942,
        0x8771_f681,
        0x6d9d_6122,
        0xfde5_380c,
        0xa4be_ea44,
        0x4bde_cfa9,
        0xf6bb_4b60,
        0xbebf_bc70,
        0x289b_7ec6,
        0xeaa1_27fa,
        0xd4ef_3085,
        0x0488_1d05,
        0xd9d4_d039,
        0xe6db_99e5,
        0x1fa2_7cf8,
        0xc4ac_5665,
        0xf429_2244,
        0x432a_ff97,
        0xab94_23a7,
        0xfc93_a039,
        0x655b_59c3,
        0x8f0c_cc92,
        0xffef_f47d,
        0x8584_5dd1,
        0x6fa8_7e4f,
        0xfe2c_e6e0,
        0xa301_4314,
        0x4e08_11a1,
        0xf753_7e82,
        0xbd3a_f235,
        0x2ad7_d2bb,
        0xeb86_d391,
    ];
    const MD5_S: [[u32; 4]; 4] = [
        [7, 12, 17, 22],
        [5, 9, 14, 20],
        [4, 11, 16, 23],
        [6, 10, 15, 21],
    ];

    /// MD5 (RFC 1321).
    #[must_use]
    #[allow(clippy::many_single_char_names)]
    pub fn md5(data: &[u8]) -> [u8; 16] {
        let mut st = [0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
        for block in pad(data).chunks_exact(64) {
            let mut m = words(block);
            let [mut a, mut b, mut c, mut d] = st;
            for i in 0..64 {
                let (f, g) = match i / 16 {
                    0 => ((b & c) | (!b & d), i),
                    1 => ((b & d) | (c & !d), (5 * i + 1) % 16),
                    2 => (b ^ c ^ d, (3 * i + 5) % 16),
                    _ => (c ^ (b | !d), (7 * i) % 16),
                };
                let t = b.wrapping_add(
                    a.wrapping_add(f)
                        .wrapping_add(MD5_K[i])
                        .wrapping_add(m[g])
                        .rotate_left(MD5_S[i / 16][i % 4]),
                );
                a = d;
                d = c;
                c = b;
                b = t;
            }
            for (s, v) in st.iter_mut().zip([a, b, c, d]) {
                *s = s.wrapping_add(v);
            }
            wipe_words(&mut m);
        }
        digest(st)
    }

    /// HMAC-MD5 (RFC 2104 with MD5 as the hash).
    #[must_use]
    pub fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
        let mut k = [0u8; 64];
        if key.len() > 64 {
            k[..16].copy_from_slice(&md5(key));
        } else {
            k[..key.len()].copy_from_slice(key);
        }
        let mut inner = Wiped::with_capacity(64 + data.len());
        inner.extend(k.iter().map(|b| b ^ 0x36));
        inner.extend_from_slice(data);
        let inner_hash = md5(&inner);
        let mut outer = Wiped::with_capacity(80);
        outer.extend(k.iter().map(|b| b ^ 0x5c));
        outer.extend_from_slice(&inner_hash);
        let out = md5(&outer);
        wipe(&mut k);
        out
    }

    /// RC4 keystream applied to `data` (encryption and decryption are the same operation).
    ///
    /// # Panics
    ///
    /// Panics if `key` is empty.
    #[must_use]
    pub fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
        Rc4::new(key).apply(data)
    }

    /// RC4 key state: the "handle" of MS-NLMP 3.4, which keeps its position across calls.
    #[derive(Clone)]
    pub struct Rc4 {
        s: [u8; 256],
        i: u8,
        j: u8,
    }

    impl core::fmt::Debug for Rc4 {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("Rc4(<redacted>)")
        }
    }

    impl Drop for Rc4 {
        fn drop(&mut self) {
            super::wipe(&mut self.s);
            self.i = 0;
            self.j = 0;
        }
    }

    impl Rc4 {
        /// Key schedule.
        ///
        /// # Panics
        ///
        /// Panics if `key` is empty.
        #[must_use]
        pub fn new(key: &[u8]) -> Self {
            let mut s: [u8; 256] = core::array::from_fn(|i| u8::try_from(i).unwrap_or(0));
            let mut j = 0u8;
            for i in 0..256 {
                j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
                s.swap(i, usize::from(j));
            }
            Self { s, i: 0, j: 0 }
        }

        /// Apply the next keystream octets to `data` (encryption and decryption are the same).
        pub fn apply(&mut self, data: &[u8]) -> Vec<u8> {
            data.iter()
                .map(|&byte| {
                    self.i = self.i.wrapping_add(1);
                    self.j = self.j.wrapping_add(self.s[usize::from(self.i)]);
                    self.s.swap(usize::from(self.i), usize::from(self.j));
                    let k = self.s[usize::from(self.i)].wrapping_add(self.s[usize::from(self.j)]);
                    byte ^ self.s[usize::from(k)]
                })
                .collect()
        }
    }

    /// CRC-32 as MS-NLMP 6 names `CRC32(M)`. The polynomial and bit order are not stated in the
    /// pages read; the reflected IEEE polynomial reproduces the MS-NLMP 4.2.2.4 checksum.
    #[must_use]
    pub fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = if crc & 1 == 1 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }

    /// The 64 round constants of SHA-224 and SHA-256: the first 32 bits of the fractional parts of
    /// the cube roots of the first 64 primes (RFC 6234 section 5.1, read through `rfc_read` on 2026-12-03; the FIPS 180-4 section number 4.2.2 is unverified, `nist_search` failed that day). The
    /// values were compared by a script with the table in the RFC 6234 reference code (`K[64]` of
    /// `SHA224_256ProcessMessageBlock`), and the unit test `sha256_k_is_cube_root_fractions`
    /// recomputes them from the definition with integer arithmetic. Second-read 2026-12-03: all 64
    /// entries equal the `K[64]` table of RFC 6234 8.2.2 (`docs/notes/second-reader.md`).
    #[allow(clippy::unreadable_literal)]
    pub(crate) const SHA256_K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    /// SHA-256 (RFC 6234; the constants are those of the RFC 6234 C code, section 8.2.2).
    #[must_use]
    #[allow(clippy::many_single_char_names, clippy::unreadable_literal)]
    pub fn sha256(data: &[u8]) -> [u8; 32] {
        let mut h: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];
        let mut m = Wiped::with_capacity(data.len() + 72);
        m.extend_from_slice(data);
        m.push(0x80);
        while m.len() % 64 != 56 {
            m.push(0);
        }
        m.extend_from_slice(&(data.len() as u64).wrapping_mul(8).to_be_bytes());
        for block in m.chunks_exact(64) {
            let mut w = [0u32; 64];
            for (t, c) in block.chunks_exact(4).enumerate() {
                w[t] = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
            }
            for t in 16..64 {
                let s0 = w[t - 15].rotate_right(7) ^ w[t - 15].rotate_right(18) ^ (w[t - 15] >> 3);
                let s1 = w[t - 2].rotate_right(17) ^ w[t - 2].rotate_right(19) ^ (w[t - 2] >> 10);
                w[t] = s1
                    .wrapping_add(w[t - 7])
                    .wrapping_add(s0)
                    .wrapping_add(w[t - 16]);
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
            for t in 0..64 {
                let t1 = hh
                    .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
                    .wrapping_add((e & f) ^ (!e & g))
                    .wrapping_add(SHA256_K[t])
                    .wrapping_add(w[t]);
                let t2 = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22))
                    .wrapping_add((a & b) ^ (a & c) ^ (b & c));
                hh = g;
                g = f;
                f = e;
                e = d.wrapping_add(t1);
                d = c;
                c = b;
                b = a;
                a = t1.wrapping_add(t2);
            }
            for (x, y) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
                *x = x.wrapping_add(y);
            }
            wipe_words(&mut w);
        }
        let mut out = [0u8; 32];
        for (o, x) in out.chunks_exact_mut(4).zip(h) {
            o.copy_from_slice(&x.to_be_bytes());
        }
        out
    }
}

// ---------------------------------------------------------------------------------------------
// DER
// ---------------------------------------------------------------------------------------------

const TAG_INTEGER: u8 = 0x02;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_SEQUENCE: u8 = 0x30;
/// Context-specific, constructed, tag number `n` (`n` below 31).
const fn ctx(n: u8) -> u8 {
    0xa0 | n
}

pub(crate) fn put_len(out: &mut Vec<u8>, len: usize) -> Result<(), Error> {
    let len = u32::try_from(len).map_err(|_| Error::TooLong("DER length"))?;
    if len < 0x80 {
        out.push(u8::try_from(len).map_err(|_| Error::TooLong("DER length"))?);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        out.push(0x80 | u8::try_from(4 - skip).map_err(|_| Error::TooLong("DER length"))?);
        out.extend_from_slice(&bytes[skip..]);
    }
    Ok(())
}

pub(crate) fn tlv(tag: u8, body: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(body.len() + 6);
    out.push(tag);
    put_len(&mut out, body.len())?;
    out.extend_from_slice(body);
    Ok(out)
}

/// Minimal two's-complement INTEGER, X.690 8.3.
fn integer(v: i64) -> Result<Vec<u8>, Error> {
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

/// `[n] EXPLICIT inner`.
fn explicit(n: u8, inner: &[u8]) -> Result<Vec<u8>, Error> {
    tlv(ctx(n), inner)
}

fn octets(n: u8, data: &[u8]) -> Result<Vec<u8>, Error> {
    explicit(n, &tlv(TAG_OCTET_STRING, data)?)
}

/// [`octets`] for secret data: both wrapping levels are overwritten when dropped.
fn octets_wiped(n: u8, data: &[u8]) -> Result<Wiped, Error> {
    let inner = Wiped::from(tlv(TAG_OCTET_STRING, data)?);
    Ok(Wiped::from(explicit(n, &inner)?))
}

/// Cursor over DER. Rejects indefinite and non-minimal lengths and truncated values.
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    pub(crate) fn peek(&self) -> Option<u8> {
        self.buf.first().copied()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub(crate) fn take_tlv(&mut self) -> Result<(u8, &'a [u8]), Error> {
        let (&tag, rest) = self.buf.split_first().ok_or(Error::Truncated)?;
        let (&first, rest) = rest.split_first().ok_or(Error::Truncated)?;
        let (len, rest) = if first < 0x80 {
            (usize::from(first), rest)
        } else {
            let n = usize::from(first & 0x7f);
            if n == 0 {
                return Err(Error::Invalid("DER indefinite length"));
            }
            if n > 4 {
                return Err(Error::Unsupported("DER length over 4 octets"));
            }
            if rest.len() < n {
                return Err(Error::Truncated);
            }
            let (lb, rest) = rest.split_at(n);
            if lb[0] == 0 || (n == 1 && lb[0] < 0x80) {
                return Err(Error::Invalid("DER length not minimal"));
            }
            let len = lb
                .iter()
                .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
            (len, rest)
        };
        if rest.len() < len {
            return Err(Error::Truncated);
        }
        let (body, rest) = rest.split_at(len);
        self.buf = rest;
        Ok((tag, body))
    }

    pub(crate) fn take(&mut self, tag: u8, what: &'static str) -> Result<&'a [u8], Error> {
        let (t, body) = self.take_tlv()?;
        if t == tag {
            Ok(body)
        } else {
            Err(Error::Invalid(what))
        }
    }

    fn take_integer(&mut self) -> Result<i64, Error> {
        let body = self.take(TAG_INTEGER, "INTEGER tag")?;
        if body.is_empty() || body.len() > 8 {
            return Err(Error::Invalid("INTEGER length"));
        }
        if body.len() > 1
            && ((body[0] == 0x00 && body[1] & 0x80 == 0)
                || (body[0] == 0xff && body[1] & 0x80 != 0))
        {
            return Err(Error::Invalid("INTEGER not minimal"));
        }
        let mut v = i64::from(i8::from_ne_bytes([body[0]]));
        for &b in &body[1..] {
            v = (v << 8) | i64::from(b);
        }
        Ok(v)
    }

    /// `[n] INTEGER` when the next element has that tag.
    fn explicit_integer(&mut self, n: u8) -> Result<Option<i64>, Error> {
        if self.peek() != Some(ctx(n)) {
            return Ok(None);
        }
        let body = self.take(ctx(n), "context tag")?;
        let mut inner = Reader::new(body);
        let v = inner.take_integer()?;
        inner.finish()?;
        Ok(Some(v))
    }

    /// `[n] OCTET STRING`, mandatory.
    fn explicit_octets(&mut self, n: u8, what: &'static str) -> Result<&'a [u8], Error> {
        let body = self.take(ctx(n), what)?;
        let mut inner = Reader::new(body);
        let v = inner.take(TAG_OCTET_STRING, what)?;
        inner.finish()?;
        Ok(v)
    }

    fn optional_octets(&mut self, n: u8, what: &'static str) -> Result<Option<&'a [u8]>, Error> {
        if self.peek() == Some(ctx(n)) {
            self.explicit_octets(n, what).map(Some)
        } else {
            Ok(None)
        }
    }

    pub(crate) fn finish(&self) -> Result<(), Error> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(Error::Invalid("trailing data"))
        }
    }
}

// ---------------------------------------------------------------------------------------------
// MS-CSSP structures
// ---------------------------------------------------------------------------------------------

/// `TSRequest` (MS-CSSP 2.2.1). Encrypted fields stay opaque octets: producing them needs the
/// NTLM sealing that this module does not implement.
#[derive(Clone, PartialEq, Eq)]
pub struct TsRequest {
    /// `version`: 2 to 6 when encoding; anything from 2 up decodes (the specification says to treat a
    /// larger version as the newest one understood).
    pub version: u32,
    /// `negoTokens`: each element is the `negoToken` of one `NegoData` entry.
    pub nego_tokens: Option<Vec<Vec<u8>>>,
    /// `authInfo`: the encrypted `TSCredentials`.
    pub auth_info: Option<Vec<u8>>,
    /// `pubKeyAuth`.
    pub pub_key_auth: Option<Vec<u8>>,
    /// `errorCode`: an NTSTATUS. Encoded as the signed 32-bit reading, see `docs/notes/credssp.md`.
    pub error_code: Option<u32>,
    /// `clientNonce`: exactly 32 octets.
    pub client_nonce: Option<[u8; 32]>,
}

impl fmt::Debug for TsRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TsRequest")
            .field("version", &self.version)
            .field("nego_tokens", &self.nego_tokens.as_ref().map(Vec::len))
            .field(
                "auth_info",
                &self.auth_info.as_deref().map(|b| Len(b.len())),
            )
            .field(
                "pub_key_auth",
                &self.pub_key_auth.as_deref().map(|b| Len(b.len())),
            )
            .field("error_code", &self.error_code)
            .field("client_nonce", &self.client_nonce.map(|_| "<32 bytes>"))
            .finish()
    }
}

impl TsRequest {
    /// A request with only a version, for the caller to fill in.
    #[must_use]
    pub fn new(version: u32) -> Self {
        Self {
            version,
            nego_tokens: None,
            auth_info: None,
            pub_key_auth: None,
            error_code: None,
            client_nonce: None,
        }
    }

    /// DER-encode.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a version outside 2 to 6; [`Error::TooLong`] for a field over 4 GiB.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if !(2..=6).contains(&self.version) {
            return Err(Error::Invalid("CredSSP version"));
        }
        let mut body = explicit(0, &integer(i64::from(self.version))?)?;
        if let Some(tokens) = &self.nego_tokens {
            let mut seq = Vec::new();
            for t in tokens {
                let item = tlv(TAG_SEQUENCE, &octets(0, t)?)?;
                seq.extend_from_slice(&item);
            }
            body.extend_from_slice(&explicit(1, &tlv(TAG_SEQUENCE, &seq)?)?);
        }
        if let Some(v) = &self.auth_info {
            body.extend_from_slice(&octets(2, v)?);
        }
        if let Some(v) = &self.pub_key_auth {
            body.extend_from_slice(&octets(3, v)?);
        }
        if let Some(code) = self.error_code {
            let signed = i32::from_ne_bytes(code.to_ne_bytes());
            body.extend_from_slice(&explicit(4, &integer(i64::from(signed))?)?);
        }
        if let Some(n) = &self.client_nonce {
            body.extend_from_slice(&octets(5, n)?);
        }
        tlv(TAG_SEQUENCE, &body)
    }

    /// Decode exactly one `TSRequest`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] or [`Error::Invalid`] for malformed DER, an out-of-order or unknown
    /// field, a version below 2, a `clientNonce` that is not 32 octets, or trailing octets.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut outer = Reader::new(buf);
        let body = outer.take(TAG_SEQUENCE, "TSRequest tag")?;
        outer.finish()?;
        let mut r = Reader::new(body);
        let version = r
            .explicit_integer(0)?
            .ok_or(Error::Invalid("TSRequest version missing"))?;
        let version = u32::try_from(version).map_err(|_| Error::Invalid("CredSSP version"))?;
        if version < 2 {
            return Err(Error::Invalid("CredSSP version"));
        }
        let mut req = Self::new(version);
        if r.peek() == Some(ctx(1)) {
            let wrapped = r.take(ctx(1), "negoTokens tag")?;
            let mut w = Reader::new(wrapped);
            let seq = w.take(TAG_SEQUENCE, "NegoData tag")?;
            w.finish()?;
            let mut items = Reader::new(seq);
            let mut tokens = Vec::new();
            while !items.is_empty() {
                let item = items.take(TAG_SEQUENCE, "NegoData item tag")?;
                let mut ir = Reader::new(item);
                tokens.push(ir.explicit_octets(0, "negoToken")?.to_vec());
                ir.finish()?;
            }
            req.nego_tokens = Some(tokens);
        }
        req.auth_info = r.optional_octets(2, "authInfo")?.map(<[u8]>::to_vec);
        req.pub_key_auth = r.optional_octets(3, "pubKeyAuth")?.map(<[u8]>::to_vec);
        if let Some(v) = r.explicit_integer(4)? {
            let code = if v < 0 {
                u32::from_ne_bytes(
                    i32::try_from(v)
                        .map_err(|_| Error::Invalid("errorCode range"))?
                        .to_ne_bytes(),
                )
            } else {
                u32::try_from(v).map_err(|_| Error::Invalid("errorCode range"))?
            };
            req.error_code = Some(code);
        }
        if let Some(n) = r.optional_octets(5, "clientNonce")? {
            req.client_nonce = Some(
                n.try_into()
                    .map_err(|_| Error::Invalid("clientNonce length"))?,
            );
        }
        r.finish()?;
        Ok(req)
    }
}

/// `credType` of a `TSCredentials` holding a `TSPasswordCreds` (MS-CSSP 2.2.1.2).
pub const CRED_TYPE_PASSWORD: u32 = 1;
/// `credType` of a `TSCredentials` holding a `TSSmartCardCreds`.
pub const CRED_TYPE_SMART_CARD: u32 = 2;
/// `credType` of a `TSCredentials` holding a `TSRemoteGuardCreds`.
pub const CRED_TYPE_REMOTE_GUARD: u32 = 6;

/// `TSCredentials` (MS-CSSP 2.2.1.2): the credential type and the DER of the structure it names.
/// The inner octets are opaque here; a smart-card or remote-guard body is carried, not parsed.
#[derive(Clone, PartialEq, Eq)]
pub struct TsCredentials {
    /// `credType`.
    pub cred_type: u32,
    /// `credentials`: the encoded `TSPasswordCreds` and so on. May hold a password in the clear.
    pub credentials: Vec<u8>,
}

impl Drop for TsCredentials {
    fn drop(&mut self) {
        wipe(&mut self.credentials);
    }
}

impl fmt::Debug for TsCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TsCredentials")
            .field("cred_type", &self.cred_type)
            .field("credentials", &Len(self.credentials.len()))
            .finish()
    }
}

impl TsCredentials {
    /// A `credType` 1 structure whose domain, user and password are all empty. MS-RDPBCGR
    /// 2.2.1.1.1 and 2.2.1.2.1 call this acceptable for Restricted Admin mode (the negotiation flag
    /// `RESTRICTED_ADMIN_MODE_REQUIRED` or `_SUPPORTED`). No specification read here says what a
    /// server that did not agree to that mode does with it.
    ///
    /// # Errors
    ///
    /// As [`TsPasswordCreds::encode`].
    pub fn empty_password() -> Result<Self, Error> {
        Self::from_password(&TsPasswordCreds {
            domain_name: Vec::new(),
            user_name: Vec::new(),
            password: Vec::new(),
        })
    }

    /// Wrap a password structure as `credType` 1.
    ///
    /// # Errors
    ///
    /// As [`TsPasswordCreds::encode`].
    pub fn from_password(creds: &TsPasswordCreds) -> Result<Self, Error> {
        Ok(Self {
            cred_type: CRED_TYPE_PASSWORD,
            credentials: creds.encode()?,
        })
    }

    /// DER-encode.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] when the body exceeds the DER length range.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut body = Wiped::with_capacity(self.credentials.len() + 32);
        body.extend_from_slice(&explicit(0, &integer(i64::from(self.cred_type))?)?);
        body.extend_from_slice(&octets_wiped(1, &self.credentials)?);
        tlv(TAG_SEQUENCE, &body)
    }

    /// Decode exactly one `TSCredentials`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] or [`Error::Invalid`] for malformed DER, a negative or oversized
    /// `credType`, or trailing octets.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut outer = Reader::new(buf);
        let body = outer.take(TAG_SEQUENCE, "TSCredentials tag")?;
        outer.finish()?;
        let mut r = Reader::new(body);
        let t = r
            .explicit_integer(0)?
            .ok_or(Error::Invalid("credType missing"))?;
        let cred_type = u32::try_from(t).map_err(|_| Error::Invalid("credType range"))?;
        let credentials = r.explicit_octets(1, "credentials")?.to_vec();
        r.finish()?;
        Ok(Self {
            cred_type,
            credentials,
        })
    }
}

/// `TSPasswordCreds` (MS-CSSP 2.2.1.2.1). The three fields are octet strings; this crate fills them
/// with UTF-16LE (unverified, see `docs/notes/credssp.md`).
#[derive(Clone, PartialEq, Eq)]
pub struct TsPasswordCreds {
    /// `domainName`.
    pub domain_name: Vec<u8>,
    /// `userName`.
    pub user_name: Vec<u8>,
    /// `password`, in the clear.
    pub password: Vec<u8>,
}

impl Drop for TsPasswordCreds {
    fn drop(&mut self) {
        wipe(&mut self.password);
    }
}

impl fmt::Debug for TsPasswordCreds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TsPasswordCreds")
            .field("domain_name", &Len(self.domain_name.len()))
            .field("user_name", &Len(self.user_name.len()))
            .field("password", &"<redacted>")
            .finish()
    }
}

impl TsPasswordCreds {
    /// Build from caller credentials, UTF-16LE.
    #[must_use]
    pub fn from_credentials(c: &Credentials) -> Self {
        Self {
            domain_name: utf16le(c.domain()),
            user_name: utf16le(c.user()),
            password: utf16le(c.expose_password()),
        }
    }

    /// DER-encode. The result contains the password in the clear.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] when a field exceeds the DER length range.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut body = Wiped::with_capacity(
            self.domain_name.len() + self.user_name.len() + self.password.len() + 36,
        );
        body.extend_from_slice(&octets(0, &self.domain_name)?);
        body.extend_from_slice(&octets(1, &self.user_name)?);
        body.extend_from_slice(&octets_wiped(2, &self.password)?);
        tlv(TAG_SEQUENCE, &body)
    }

    /// Decode exactly one `TSPasswordCreds`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] or [`Error::Invalid`] for malformed DER or trailing octets.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut outer = Reader::new(buf);
        let body = outer.take(TAG_SEQUENCE, "TSPasswordCreds tag")?;
        outer.finish()?;
        let mut r = Reader::new(body);
        let domain_name = r.explicit_octets(0, "domainName")?.to_vec();
        let user_name = r.explicit_octets(1, "userName")?.to_vec();
        let password = r.explicit_octets(2, "password")?.to_vec();
        r.finish()?;
        Ok(Self {
            domain_name,
            user_name,
            password,
        })
    }
}

fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

// ---------------------------------------------------------------------------------------------
// NTLM messages
// ---------------------------------------------------------------------------------------------

/// `NegotiateFlags` bits (MS-NLMP 2.2.2.5). Values derive from the field diagram there (bit 0 of
/// the diagram is the most significant bit).
pub mod flag {
    /// `NTLMSSP_NEGOTIATE_56`.
    pub const NEGOTIATE_56: u32 = 0x8000_0000;
    /// `NTLMSSP_NEGOTIATE_KEY_EXCH`.
    pub const NEGOTIATE_KEY_EXCH: u32 = 0x4000_0000;
    /// `NTLMSSP_NEGOTIATE_128`.
    pub const NEGOTIATE_128: u32 = 0x2000_0000;
    /// `NTLMSSP_NEGOTIATE_VERSION`.
    pub const NEGOTIATE_VERSION: u32 = 0x0200_0000;
    /// `NTLMSSP_NEGOTIATE_TARGET_INFO`.
    pub const NEGOTIATE_TARGET_INFO: u32 = 0x0080_0000;
    /// `NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY`.
    pub const NEGOTIATE_EXTENDED_SESSIONSECURITY: u32 = 0x0008_0000;
    /// `NTLMSSP_TARGET_TYPE_SERVER`.
    pub const TARGET_TYPE_SERVER: u32 = 0x0002_0000;
    /// `NTLMSSP_TARGET_TYPE_DOMAIN`.
    pub const TARGET_TYPE_DOMAIN: u32 = 0x0001_0000;
    /// `NTLMSSP_NEGOTIATE_LM_KEY` (bit G of MS-NLMP 2.2.2.5).
    pub const NEGOTIATE_LM_KEY: u32 = 0x0000_0080;
    /// `NTLMSSP_NEGOTIATE_DATAGRAM` (bit F).
    pub const NEGOTIATE_DATAGRAM: u32 = 0x0000_0040;
    /// `NTLMSSP_NEGOTIATE_ALWAYS_SIGN`.
    pub const NEGOTIATE_ALWAYS_SIGN: u32 = 0x0000_8000;
    /// `NTLMSSP_NEGOTIATE_OEM_WORKSTATION_SUPPLIED`.
    pub const NEGOTIATE_OEM_WORKSTATION_SUPPLIED: u32 = 0x0000_2000;
    /// `NTLMSSP_NEGOTIATE_OEM_DOMAIN_SUPPLIED`.
    pub const NEGOTIATE_OEM_DOMAIN_SUPPLIED: u32 = 0x0000_1000;
    /// `NTLMSSP_NEGOTIATE_NTLM`.
    pub const NEGOTIATE_NTLM: u32 = 0x0000_0200;
    /// `NTLMSSP_NEGOTIATE_SEAL`.
    pub const NEGOTIATE_SEAL: u32 = 0x0000_0020;
    /// `NTLMSSP_NEGOTIATE_SIGN`.
    pub const NEGOTIATE_SIGN: u32 = 0x0000_0010;
    /// `NTLMSSP_REQUEST_TARGET`.
    pub const REQUEST_TARGET: u32 = 0x0000_0004;
    /// `NTLM_NEGOTIATE_OEM`.
    pub const NEGOTIATE_OEM: u32 = 0x0000_0002;
    /// `NTLMSSP_NEGOTIATE_UNICODE`.
    pub const NEGOTIATE_UNICODE: u32 = 0x0000_0001;
}

/// `NTLMSSP_REVISION_W2K3` (MS-NLMP 2.2.2.10).
pub const NTLMSSP_REVISION_W2K3: u8 = 0x0f;

/// The `NTLMSSP\0` signature of every NTLM message.
const SIGNATURE: [u8; 8] = *b"NTLMSSP\0";

/// `VERSION` (MS-NLMP 2.2.2.10); debugging information only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Version {
    /// `ProductMajorVersion`.
    pub major: u8,
    /// `ProductMinorVersion`.
    pub minor: u8,
    /// `ProductBuild`.
    pub build: u16,
    /// `NTLMRevisionCurrent`; [`NTLMSSP_REVISION_W2K3`] is the value the specification gives.
    pub revision: u8,
}

impl Version {
    fn to_bytes(self) -> [u8; 8] {
        let b = self.build.to_le_bytes();
        [self.major, self.minor, b[0], b[1], 0, 0, 0, self.revision]
    }

    fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        let b: &[u8; 8] = b.try_into().map_err(|_| Error::Truncated)?;
        Ok(Self {
            major: b[0],
            minor: b[1],
            build: u16::from_le_bytes([b[2], b[3]]),
            revision: b[7],
        })
    }
}

/// Little-endian reads with bounds checks; no panic on short input.
fn rd_u16(b: &[u8], at: usize) -> Result<u16, Error> {
    let s = b.get(at..at + 2).ok_or(Error::Truncated)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn rd_u32(b: &[u8], at: usize) -> Result<u32, Error> {
    let s = b.get(at..at + 4).ok_or(Error::Truncated)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// A `(Len, MaxLen, BufferOffset)` field and the payload it points at.
fn rd_field(msg: &[u8], at: usize) -> Result<&[u8], Error> {
    let len = usize::from(rd_u16(msg, at)?);
    let off = usize::try_from(rd_u32(msg, at + 4)?).map_err(|_| Error::Invalid("field offset"))?;
    if len == 0 {
        return Ok(&[]);
    }
    let end = off.checked_add(len).ok_or(Error::Invalid("field offset"))?;
    msg.get(off..end)
        .ok_or(Error::Invalid("field outside message"))
}

/// Payload builder: records `(Len, MaxLen, Offset)` for each field in header order.
struct Payload {
    header_len: usize,
    data: Vec<u8>,
}

impl Payload {
    fn new(header_len: usize) -> Self {
        Self {
            header_len,
            data: Vec::new(),
        }
    }

    fn field(&mut self, header: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Error> {
        let len = u16::try_from(bytes.len()).map_err(|_| Error::TooLong("NTLM field"))?;
        let off = u32::try_from(self.header_len + self.data.len())
            .map_err(|_| Error::TooLong("NTLM message"))?;
        header.extend_from_slice(&len.to_le_bytes());
        header.extend_from_slice(&len.to_le_bytes());
        header.extend_from_slice(&off.to_le_bytes());
        self.data.extend_from_slice(bytes);
        Ok(())
    }
}

fn check_header(msg: &[u8], kind: u32) -> Result<(), Error> {
    if msg.get(..8).ok_or(Error::Truncated)? != SIGNATURE {
        return Err(Error::Invalid("NTLM signature"));
    }
    if rd_u32(msg, 8)? != kind {
        return Err(Error::Invalid("NTLM message type"));
    }
    Ok(())
}

/// The flags a client sets in its `NEGOTIATE_MESSAGE` when it intends to sign and seal (MS-NLMP
/// 3.1.5.1.1 lists the first group; 56, 128, SEAL and VERSION are the application flags a
/// `CredSSP` client would add, which is this crate's assumption).
pub const DEFAULT_CLIENT_FLAGS: u32 = flag::REQUEST_TARGET
    | flag::NEGOTIATE_NTLM
    | flag::NEGOTIATE_ALWAYS_SIGN
    | flag::NEGOTIATE_UNICODE
    | flag::NEGOTIATE_SIGN
    | flag::NEGOTIATE_KEY_EXCH
    | flag::NEGOTIATE_EXTENDED_SESSIONSECURITY
    | flag::NEGOTIATE_SEAL
    | flag::NEGOTIATE_128
    | flag::NEGOTIATE_56
    | flag::NEGOTIATE_VERSION;

/// `NEGOTIATE_MESSAGE` (MS-NLMP 2.2.1.1). Domain and workstation are OEM-encoded octets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiateMessage {
    /// `NegotiateFlags`.
    pub flags: u32,
    /// `DomainName`; empty means not supplied.
    pub domain: Vec<u8>,
    /// `WorkstationName`; empty means not supplied.
    pub workstation: Vec<u8>,
    /// `Version`; written only when `NEGOTIATE_VERSION` is set, otherwise all zero.
    pub version: Option<Version>,
}

const NEGOTIATE_HEADER: usize = 40;

impl NegotiateMessage {
    /// A message carrying [`DEFAULT_CLIENT_FLAGS`] and no names.
    #[must_use]
    pub fn client_default(version: Option<Version>) -> Self {
        Self {
            flags: DEFAULT_CLIENT_FLAGS,
            domain: Vec::new(),
            workstation: Vec::new(),
            version,
        }
    }

    /// Encode. The `*_SUPPLIED` flags are set from whether the names are present.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] if a name exceeds 65535 octets.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut flags = self.flags
            & !(flag::NEGOTIATE_OEM_DOMAIN_SUPPLIED | flag::NEGOTIATE_OEM_WORKSTATION_SUPPLIED);
        if !self.domain.is_empty() {
            flags |= flag::NEGOTIATE_OEM_DOMAIN_SUPPLIED;
        }
        if !self.workstation.is_empty() {
            flags |= flag::NEGOTIATE_OEM_WORKSTATION_SUPPLIED;
        }
        let mut h = Vec::with_capacity(NEGOTIATE_HEADER);
        h.extend_from_slice(&SIGNATURE);
        h.extend_from_slice(&1u32.to_le_bytes());
        h.extend_from_slice(&flags.to_le_bytes());
        let mut p = Payload::new(NEGOTIATE_HEADER);
        p.field(&mut h, &self.domain)?;
        p.field(&mut h, &self.workstation)?;
        let v = if flags & flag::NEGOTIATE_VERSION != 0 {
            self.version.map_or([0; 8], Version::to_bytes)
        } else {
            [0; 8]
        };
        h.extend_from_slice(&v);
        h.extend_from_slice(&p.data);
        Ok(h)
    }

    /// Decode.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] or [`Error::Invalid`] for a short buffer, wrong signature or type, or a
    /// field that points outside the message.
    pub fn decode(msg: &[u8]) -> Result<Self, Error> {
        check_header(msg, 1)?;
        let flags = rd_u32(msg, 12)?;
        let domain = rd_field(msg, 16)?.to_vec();
        let workstation = rd_field(msg, 24)?.to_vec();
        let version = if flags & flag::NEGOTIATE_VERSION != 0 {
            Some(Version::from_bytes(
                msg.get(32..40).ok_or(Error::Truncated)?,
            )?)
        } else {
            None
        };
        Ok(Self {
            flags,
            domain,
            workstation,
            version,
        })
    }
}

/// `AvId` values (MS-NLMP 2.2.2.1).
pub mod av {
    /// `MsvAvEOL`.
    pub const EOL: u16 = 0x0000;
    /// `MsvAvNbComputerName`.
    pub const NB_COMPUTER_NAME: u16 = 0x0001;
    /// `MsvAvNbDomainName`.
    pub const NB_DOMAIN_NAME: u16 = 0x0002;
    /// `MsvAvFlags`.
    pub const FLAGS: u16 = 0x0006;
    /// `MsvAvTimestamp`.
    pub const TIMESTAMP: u16 = 0x0007;
    /// `MsvAvTargetName`.
    pub const TARGET_NAME: u16 = 0x0009;
    /// `MsvAvChannelBindings`.
    pub const CHANNEL_BINDINGS: u16 = 0x000a;
}

/// `MsvAvFlags` bit: the client supplies a MIC (MS-NLMP 2.2.2.1).
pub const AV_FLAG_MIC_PROVIDED: u32 = 0x0000_0002;
/// `MsvAvFlags` bit: the client's target SPN came from an untrusted source (MS-NLMP 2.2.2.1).
pub const AV_FLAG_UNVERIFIED_TARGET_NAME: u32 = 0x0000_0004;

/// One `AV_PAIR`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvPair {
    /// `AvId`.
    pub id: u16,
    /// `Value`.
    pub value: Vec<u8>,
}

/// Parse an `AV_PAIR` list up to and including its `MsvAvEOL`; the terminator is not returned.
///
/// # Errors
///
/// [`Error::Truncated`] when a pair runs past the buffer or no `MsvAvEOL` is found;
/// [`Error::Invalid`] for an `MsvAvEOL` with a non-zero length.
pub fn parse_av_pairs(buf: &[u8]) -> Result<Vec<AvPair>, Error> {
    let mut out = Vec::new();
    let mut at = 0;
    loop {
        let id = rd_u16(buf, at)?;
        let len = usize::from(rd_u16(buf, at + 2)?);
        at += 4;
        if id == av::EOL {
            return if len == 0 {
                Ok(out)
            } else {
                Err(Error::Invalid("MsvAvEOL length"))
            };
        }
        let value = buf.get(at..at + len).ok_or(Error::Truncated)?.to_vec();
        at += len;
        out.push(AvPair { id, value });
    }
}

/// Serialise pairs and append `MsvAvEOL`.
///
/// # Errors
///
/// [`Error::TooLong`] when a value exceeds 65535 octets.
pub fn encode_av_pairs(pairs: &[AvPair]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    for p in pairs {
        out.extend_from_slice(&p.id.to_le_bytes());
        let len = u16::try_from(p.value.len()).map_err(|_| Error::TooLong("AV_PAIR value"))?;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&p.value);
    }
    out.extend_from_slice(&[0, 0, 0, 0]);
    Ok(out)
}

/// `CHALLENGE_MESSAGE` (MS-NLMP 2.2.1.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChallengeMessage {
    /// `NegotiateFlags`.
    pub flags: u32,
    /// `ServerChallenge`.
    pub server_challenge: [u8; 8],
    /// `TargetName`, in the negotiated character set.
    pub target_name: Vec<u8>,
    /// `TargetInfo`: the raw `AV_PAIR` list, kept byte-exact because `NTLMv2` echoes it.
    pub target_info: Vec<u8>,
    /// `Version`, when `NEGOTIATE_VERSION` is set.
    pub version: Option<Version>,
}

const CHALLENGE_HEADER: usize = 56;

impl ChallengeMessage {
    /// Encode (used by tests and by anyone building a server fixture).
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] when a field exceeds 65535 octets.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut h = Vec::with_capacity(CHALLENGE_HEADER);
        h.extend_from_slice(&SIGNATURE);
        h.extend_from_slice(&2u32.to_le_bytes());
        let mut p = Payload::new(CHALLENGE_HEADER);
        p.field(&mut h, &self.target_name)?;
        h.extend_from_slice(&self.flags.to_le_bytes());
        h.extend_from_slice(&self.server_challenge);
        h.extend_from_slice(&[0; 8]);
        p.field(&mut h, &self.target_info)?;
        let v = if self.flags & flag::NEGOTIATE_VERSION != 0 {
            self.version.map_or([0; 8], Version::to_bytes)
        } else {
            [0; 8]
        };
        h.extend_from_slice(&v);
        h.extend_from_slice(&p.data);
        Ok(h)
    }

    /// Decode.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] or [`Error::Invalid`] for a short buffer, wrong signature or type, or a
    /// field that points outside the message.
    pub fn decode(msg: &[u8]) -> Result<Self, Error> {
        check_header(msg, 2)?;
        let target_name = rd_field(msg, 12)?.to_vec();
        let flags = rd_u32(msg, 20)?;
        let server_challenge: [u8; 8] = msg
            .get(24..32)
            .ok_or(Error::Truncated)?
            .try_into()
            .map_err(|_| Error::Truncated)?;
        let target_info = rd_field(msg, 40)?.to_vec();
        let version = if flags & flag::NEGOTIATE_VERSION != 0 {
            Some(Version::from_bytes(
                msg.get(48..56).ok_or(Error::Truncated)?,
            )?)
        } else {
            None
        };
        Ok(Self {
            flags,
            server_challenge,
            target_name,
            target_info,
            version,
        })
    }

    /// The `MsvAvTimestamp` of `TargetInfo`, a FILETIME, if present.
    ///
    /// # Errors
    ///
    /// As [`parse_av_pairs`], plus [`Error::Invalid`] for a timestamp that is not 8 octets.
    pub fn timestamp(&self) -> Result<Option<u64>, Error> {
        for p in parse_av_pairs(&self.target_info)? {
            if p.id == av::TIMESTAMP {
                let b: [u8; 8] = p
                    .value
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Invalid("MsvAvTimestamp length"))?;
                return Ok(Some(u64::from_le_bytes(b)));
            }
        }
        Ok(None)
    }
}

/// `AUTHENTICATE_MESSAGE` (MS-NLMP 2.2.1.3). Responses are sensitive (an offline-guessing target), so
/// `Debug` prints lengths only.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthenticateMessage {
    /// `LmChallengeResponse`.
    pub lm_response: Vec<u8>,
    /// `NtChallengeResponse` (`NTLMv2_RESPONSE`).
    pub nt_response: Vec<u8>,
    /// `DomainName`.
    pub domain: Vec<u8>,
    /// `UserName`.
    pub user: Vec<u8>,
    /// `Workstation`.
    pub workstation: Vec<u8>,
    /// `EncryptedRandomSessionKey`; empty when key exchange is not used.
    pub encrypted_session_key: Vec<u8>,
    /// `NegotiateFlags`.
    pub flags: u32,
    /// `Version`.
    pub version: Option<Version>,
    /// `MIC`, when present.
    pub mic: Option<[u8; 16]>,
}

impl fmt::Debug for AuthenticateMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthenticateMessage")
            .field("lm_response", &Len(self.lm_response.len()))
            .field("nt_response", &Len(self.nt_response.len()))
            .field("domain", &Len(self.domain.len()))
            .field("user", &Len(self.user.len()))
            .field("workstation", &Len(self.workstation.len()))
            .field(
                "encrypted_session_key",
                &Len(self.encrypted_session_key.len()),
            )
            .field("flags", &format_args!("{:#010x}", self.flags))
            .field("version", &self.version)
            .field("mic", &self.mic.map(|_| "<16 bytes>"))
            .finish()
    }
}

const AUTH_HEADER_NO_MIC: usize = 72;
const AUTH_HEADER_MIC: usize = 88;
const MIC_OFFSET: usize = 72;

impl AuthenticateMessage {
    /// Encode. Payload order is domain, user, workstation, LM, NT, session key, the order of the
    /// MS-NLMP 4.2.4.3 dump.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] when a field exceeds 65535 octets.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let header_len = if self.mic.is_some() {
            AUTH_HEADER_MIC
        } else {
            AUTH_HEADER_NO_MIC
        };
        let mut p = Payload::new(header_len);
        let mut fields: [Vec<u8>; 6] = Default::default();
        // Header order is Lm, Nt, Domain, User, Workstation, Key; payload order differs, so lay the
        // payload out first and keep each field's own header slot.
        let order: [(usize, &[u8]); 6] = [
            (2, &self.domain),
            (3, &self.user),
            (4, &self.workstation),
            (0, &self.lm_response),
            (1, &self.nt_response),
            (5, &self.encrypted_session_key),
        ];
        for (slot, bytes) in order {
            p.field(&mut fields[slot], bytes)?;
        }
        let mut h = Vec::with_capacity(header_len);
        h.extend_from_slice(&SIGNATURE);
        h.extend_from_slice(&3u32.to_le_bytes());
        for f in &fields {
            h.extend_from_slice(f);
        }
        h.extend_from_slice(&self.flags.to_le_bytes());
        let v = if self.flags & flag::NEGOTIATE_VERSION != 0 {
            self.version.map_or([0; 8], Version::to_bytes)
        } else {
            [0; 8]
        };
        h.extend_from_slice(&v);
        if let Some(mic) = &self.mic {
            h.extend_from_slice(mic);
        }
        h.extend_from_slice(&p.data);
        Ok(h)
    }

    /// Decode. The MIC is read when the `NtChallengeResponse` carries `MsvAvFlags` with the
    /// MIC-provided bit, the only in-band signal of its presence.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] or [`Error::Invalid`] for a short buffer, wrong signature or type, a
    /// field that points outside the message, or a malformed `NTLMv2_RESPONSE`.
    pub fn decode(msg: &[u8]) -> Result<Self, Error> {
        check_header(msg, 3)?;
        if msg.len() < AUTH_HEADER_NO_MIC {
            return Err(Error::Truncated);
        }
        let lm_response = rd_field(msg, 12)?.to_vec();
        let nt_response = rd_field(msg, 20)?.to_vec();
        let domain = rd_field(msg, 28)?.to_vec();
        let user = rd_field(msg, 36)?.to_vec();
        let workstation = rd_field(msg, 44)?.to_vec();
        let encrypted_session_key = rd_field(msg, 52)?.to_vec();
        let flags = rd_u32(msg, 60)?;
        let version = if flags & flag::NEGOTIATE_VERSION != 0 {
            Some(Version::from_bytes(&msg[64..72])?)
        } else {
            None
        };
        let mic = if nt_av_flags(&nt_response)?.is_some_and(|f| f & AV_FLAG_MIC_PROVIDED != 0) {
            let m: [u8; 16] = msg
                .get(MIC_OFFSET..AUTH_HEADER_MIC)
                .ok_or(Error::Truncated)?
                .try_into()
                .map_err(|_| Error::Truncated)?;
            Some(m)
        } else {
            None
        };
        Ok(Self {
            lm_response,
            nt_response,
            domain,
            user,
            workstation,
            encrypted_session_key,
            flags,
            version,
            mic,
        })
    }
}

/// Fixed part of `NTLMv2_CLIENT_CHALLENGE` before its `AvPairs` (MS-NLMP 2.2.2.7).
const CLIENT_CHALLENGE_FIXED: usize = 28;

/// `MsvAvFlags` of an `NTLMv2_RESPONSE`'s embedded `AvPairs`, if present.
fn nt_av_flags(nt_response: &[u8]) -> Result<Option<u32>, Error> {
    if nt_response.is_empty() {
        return Ok(None);
    }
    let pairs = nt_response
        .get(16 + CLIENT_CHALLENGE_FIXED..)
        .ok_or(Error::Invalid("NTLMv2_RESPONSE length"))?;
    for p in parse_av_pairs(pairs)? {
        if p.id == av::FLAGS {
            let b: [u8; 4] = p
                .value
                .as_slice()
                .try_into()
                .map_err(|_| Error::Invalid("MsvAvFlags length"))?;
            return Ok(Some(u32::from_le_bytes(b)));
        }
    }
    Ok(None)
}

// ---------------------------------------------------------------------------------------------
// NTLM v2 computation
// ---------------------------------------------------------------------------------------------

/// Simple (one code unit to one code unit) uppercase of a UTF-16 code unit. A surrogate unit, and
/// a unit whose uppercase is more than one character or outside the Basic Multilingual Plane
/// (for example U+00DF), is left as it is.
fn upper_unit(u: u16) -> u16 {
    let Some(c) = char::from_u32(u32::from(u)) else {
        return u;
    };
    let mut up = c.to_uppercase();
    match (up.next(), up.next()) {
        (Some(m), None) => u16::try_from(u32::from(m)).unwrap_or(u),
        _ => u,
    }
}

/// `UNICODE(Uppercase(User) + UserDom)` with the uppercase taken per UTF-16 code unit (see
/// [`ntowf_v2`]).
fn ntowf_v2_identity(user: &str, domain: &str) -> Vec<u8> {
    user.encode_utf16()
        .map(upper_unit)
        .chain(domain.encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// `NTOWFv2(Passwd, User, UserDom)` (MS-NLMP 3.3.2): `HMAC_MD5(MD4(UNICODE(Passwd)),
/// UNICODE(Uppercase(User) + UserDom))`. Also `LMOWFv2`.
///
/// MS-NLMP 6 says only that `UpperCase(string)` "indicates the uppercase representation of
/// string"; no page read in MS-NLMP or MS-DTYP states which mapping. This crate maps each UTF-16
/// code unit by its simple one-to-one uppercase and leaves the rest alone, so `ß` stays `ß` (not
/// `SS`) and a supplementary-plane letter is not mapped. That is a choice, not a reading: the
/// question is open (`docs/notes/credssp.md`). ASCII user names, the only ones the
/// specification's vectors use, are unaffected.
#[must_use]
pub fn ntowf_v2(c: &Credentials) -> SecretKey {
    let pw = Wiped::from(utf16le(c.expose_password()));
    let mut key = crypto::md4(&pw);
    let out = crypto::hmac_md5(&key, &ntowf_v2_identity(c.user(), c.domain()));
    wipe(&mut key);
    SecretKey::new(out)
}

/// Output of [`compute_ntlmv2_response`].
pub struct Ntlmv2Response {
    /// `NtChallengeResponse`: `NTProofStr` then `temp`.
    pub nt_response: Vec<u8>,
    /// `LmChallengeResponse`.
    pub lm_response: Vec<u8>,
    /// `SessionBaseKey`.
    pub session_base_key: SecretKey,
}

impl fmt::Debug for Ntlmv2Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ntlmv2Response")
            .field("nt_response", &Len(self.nt_response.len()))
            .field("lm_response", &Len(self.lm_response.len()))
            .field("session_base_key", &self.session_base_key)
            .finish()
    }
}

/// `ComputeResponse` for NTLM v2 (MS-NLMP 3.3.2). `time` is the FILETIME and `server_name` the
/// `AV_PAIR` list to echo (`TargetInfo`, `MsvAvEOL` included). With `zero_lm` the LM response is
/// `Z(24)` instead of `LMv2`, which MS-NLMP 3.1.5.1.2 asks for when the challenge has a timestamp.
///
/// # Errors
///
/// [`Error::Unsupported`] for the anonymous case (empty user and password), which the
/// specification handles separately and this crate does not.
pub fn compute_ntlmv2_response(
    c: &Credentials,
    server_challenge: &[u8; 8],
    client_challenge: &[u8; 8],
    time: u64,
    server_name: &[u8],
    zero_lm: bool,
) -> Result<Ntlmv2Response, Error> {
    if c.user().is_empty() && c.expose_password().is_empty() {
        return Err(Error::Unsupported("anonymous NTLM"));
    }
    let key = ntowf_v2(c);
    let mut temp = Vec::with_capacity(CLIENT_CHALLENGE_FIXED + server_name.len() + 4);
    temp.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 0]);
    temp.extend_from_slice(&time.to_le_bytes());
    temp.extend_from_slice(client_challenge);
    temp.extend_from_slice(&[0; 4]);
    temp.extend_from_slice(server_name);
    temp.extend_from_slice(&[0; 4]);
    let mut proof_input = server_challenge.to_vec();
    proof_input.extend_from_slice(&temp);
    let proof = crypto::hmac_md5(key.expose(), &proof_input);
    let mut nt_response = proof.to_vec();
    nt_response.extend_from_slice(&temp);
    let lm_response = if zero_lm {
        alloc::vec![0; 24]
    } else {
        let mut lm_in = server_challenge.to_vec();
        lm_in.extend_from_slice(client_challenge);
        let mut lm = crypto::hmac_md5(key.expose(), &lm_in).to_vec();
        lm.extend_from_slice(client_challenge);
        lm
    };
    let session_base_key = SecretKey::new(crypto::hmac_md5(key.expose(), &proof));
    Ok(Ntlmv2Response {
        nt_response,
        lm_response,
        session_base_key,
    })
}

/// `MIC = HMAC_MD5(ExportedSessionKey, NEGOTIATE || CHALLENGE || AUTHENTICATE)` where the
/// AUTHENTICATE carries a zero MIC (MS-NLMP 3.1.5.1.2).
#[must_use]
pub fn compute_mic(
    exported_session_key: &SecretKey,
    negotiate: &[u8],
    challenge: &[u8],
    authenticate_zero_mic: &[u8],
) -> [u8; 16] {
    let mut all =
        Vec::with_capacity(negotiate.len() + challenge.len() + authenticate_zero_mic.len());
    all.extend_from_slice(negotiate);
    all.extend_from_slice(challenge);
    all.extend_from_slice(authenticate_zero_mic);
    crypto::hmac_md5(exported_session_key.expose(), &all)
}

/// Everything [`NtlmClient::authenticate`] needs that is not a pure function of the messages:
/// randomness and the clock, supplied by the caller.
pub struct AuthInputs {
    /// `ClientChallenge`, 8 random octets.
    pub client_challenge: [u8; 8],
    /// `ExportedSessionKey` when key exchange applies, 16 random octets.
    pub random_session_key: [u8; 16],
    /// The current time as a FILETIME, used only when the challenge has no `MsvAvTimestamp`.
    pub current_time: u64,
    /// `NegotiateFlags` to send; `None` sends the challenge's flags.
    pub flags: Option<u32>,
    /// Add `MsvAvFlags` bit 0x2 and a MIC. Needs [`NtlmClient::negotiate`] to have run.
    pub with_mic: bool,
}

impl fmt::Debug for AuthInputs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthInputs")
            .field("client_challenge", &"<8 bytes>")
            .field("random_session_key", &"<redacted>")
            .field("current_time", &self.current_time)
            .field("flags", &self.flags)
            .field("with_mic", &self.with_mic)
            .finish()
    }
}

impl Drop for AuthInputs {
    fn drop(&mut self) {
        wipe(&mut self.random_session_key);
    }
}

/// Result of [`NtlmClient::authenticate`].
pub struct AuthOutput {
    /// The `AUTHENTICATE_MESSAGE` octets.
    pub message: Vec<u8>,
    /// `ExportedSessionKey`, the root of the signing and sealing keys.
    pub exported_session_key: SecretKey,
}

impl fmt::Debug for AuthOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthOutput")
            .field("message", &Len(self.message.len()))
            .field("exported_session_key", &self.exported_session_key)
            .finish()
    }
}

/// When [`NtlmClient::authenticate`] adds a MIC (MS-NLMP 3.1.5.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MicPolicy {
    /// Add the MIC when [`AuthInputs::with_mic`] is set, and also when the challenge carries
    /// `MsvAvTimestamp`, where the specification says the client SHOULD provide one. The default.
    #[default]
    Auto,
    /// Add the MIC only when [`AuthInputs::with_mic`] is set. The MS-NLMP 4.2.4.3 example has no
    /// MIC; reproducing it needs this.
    Explicit,
}

/// Flags a client that asked for them in its NEGOTIATE must find again in the CHALLENGE under
/// [`NtlmPolicy::require_requested_strength`]: sealing, signing, 128-bit keys, key exchange and
/// extended session security.
pub const STRENGTH_FLAGS: u32 = flag::NEGOTIATE_SEAL
    | flag::NEGOTIATE_SIGN
    | flag::NEGOTIATE_128
    | flag::NEGOTIATE_KEY_EXCH
    | flag::NEGOTIATE_EXTENDED_SESSIONSECURITY;

/// The client authentication policy of MS-NLMP 3.1.5.1.2 ("the client MUST determine if the
/// features selected by the server are strong enough for the client authentication policy") and
/// the optional `AV_PAIR`s of the same section. The specification does not define the policy itself;
/// the fields are this crate's way to express it.
///
/// What is always checked, with no switch: `NTLMSSP_NEGOTIATE_UNICODE` and
/// `NTLMSSP_NEGOTIATE_TARGET_INFO` must be set in the CHALLENGE (this client builds no OEM or NTLM v1
/// response; both are [`Error::Unsupported`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // independent policy switches, each named by the specification or the SHOULD it relaxes
pub struct NtlmPolicy {
    /// `ClientRequire128bitEncryption`: fail with [`Error::Unsupported`] unless
    /// `NTLMSSP_NEGOTIATE_128` was negotiated (the specification's `SEC_E_UNSUPPORTED_FUNCTION`).
    /// Default `false`.
    pub require_128bit: bool,
    /// Fail unless every flag of [`STRENGTH_FLAGS`] that the client set in its NEGOTIATE is still
    /// set in the CHALLENGE, so a server (or a man in the middle) cannot quietly clear sealing,
    /// 128-bit keys, key exchange or extended session security. Default `false`: the specification
    /// leaves the policy to the client. [`CredSsp`] seals, so for it
    /// [`NtlmPolicy::strict`] is the sensible setting.
    pub require_requested_strength: bool,
    /// MS-NLMP 3.1.5.1.2: with NTLM v2 and signing or sealing in force the CHALLENGE MUST carry
    /// both `MsvAvNbComputerName` and `MsvAvNbDomainName`, else the client returns
    /// `STATUS_LOGON_FAILURE` ([`Error::Invalid`] here). Default `true`; `false` only for a peer
    /// known to omit them.
    pub require_nb_names: bool,
    /// Whether the MIC is added on its own. Default [`MicPolicy::Auto`].
    pub mic: MicPolicy,
    /// `ClientChannelBindingsUnhashed` (MS-NLMP 3.1.1.2): the octets of the `gss_channel_bindings`
    /// structure (RFC 4121 4.1.1.2 hashes it with MD5, which this client does). When set, an
    /// `MsvAvChannelBindings` pair holding that hash is sent. MS-CSSP says nothing about channel
    /// bindings for the TLS certificate, so what to put here is the caller's decision.
    pub channel_bindings: Option<Vec<u8>>,
    /// `ClientSuppliedTargetName` (MS-NLMP 3.1.1.2), the service principal name. When set, an
    /// `MsvAvTargetName` pair holds it as UTF-16LE.
    pub target_name: Option<String>,
    /// `UnverifiedTargetName`: set `MsvAvFlags` bit 0x4 when `target_name` is sent.
    pub unverified_target_name: bool,
    /// Send both pairs even without a value: `MsvAvChannelBindings` as 16 zero octets and
    /// `MsvAvTargetName` empty, which is what the SHOULD of 3.1.5.1.2 describes. Default `false`
    /// because the extra pairs change the `NTLMv2_RESPONSE` and so every vector of MS-NLMP 4.2.4.
    pub send_binding_pairs: bool,
}

impl Default for NtlmPolicy {
    fn default() -> Self {
        Self {
            require_128bit: false,
            require_requested_strength: false,
            require_nb_names: true,
            mic: MicPolicy::Auto,
            channel_bindings: None,
            target_name: None,
            unverified_target_name: false,
            send_binding_pairs: false,
        }
    }
}

impl NtlmPolicy {
    /// [`NtlmPolicy::default`] plus [`NtlmPolicy::require_128bit`] and
    /// [`NtlmPolicy::require_requested_strength`].
    #[must_use]
    pub fn strict() -> Self {
        Self {
            require_128bit: true,
            require_requested_strength: true,
            ..Self::default()
        }
    }
}

/// NTLM v2 client: produces NEGOTIATE, then AUTHENTICATE from the server's CHALLENGE.
pub struct NtlmClient {
    credentials: Credentials,
    workstation: String,
    version: Option<Version>,
    negotiate: Vec<u8>,
    policy: NtlmPolicy,
}

impl fmt::Debug for NtlmClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NtlmClient")
            .field("credentials", &self.credentials)
            .field("workstation", &self.workstation)
            .field("version", &self.version)
            .field("negotiate", &Len(self.negotiate.len()))
            .field("policy", &self.policy)
            .finish()
    }
}

impl NtlmClient {
    /// A client for `credentials`, naming itself `workstation` (the `NetBIOS` machine name), with
    /// [`NtlmPolicy::default`].
    #[must_use]
    pub fn new(credentials: Credentials, workstation: &str, version: Option<Version>) -> Self {
        Self {
            credentials,
            workstation: workstation.into(),
            version,
            negotiate: Vec::new(),
            policy: NtlmPolicy::default(),
        }
    }

    /// Replace the policy. Call before [`NtlmClient::authenticate`].
    #[must_use]
    pub fn with_policy(mut self, policy: NtlmPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// The policy in force.
    #[must_use]
    pub fn policy(&self) -> &NtlmPolicy {
        &self.policy
    }

    /// Produce the `NEGOTIATE_MESSAGE` and remember it for the MIC.
    ///
    /// # Errors
    ///
    /// Only [`Error::TooLong`], which the fixed message cannot trigger.
    pub fn negotiate(&mut self) -> Result<Vec<u8>, Error> {
        let msg = NegotiateMessage::client_default(self.version).encode()?;
        self.negotiate.clone_from(&msg);
        Ok(msg)
    }

    /// Answer a `CHALLENGE_MESSAGE` with an `AUTHENTICATE_MESSAGE` (MS-NLMP 3.1.5.1.2).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] or [`Error::Truncated`] for a malformed challenge or one whose target
    /// information is missing; [`Error::Unsupported`] for OEM-only character sets, NTLM v1 (no
    /// target information) or anonymous credentials; [`Error::Invalid`] if a MIC is due (see
    /// [`MicPolicy`]) before [`NtlmClient::negotiate`] ran. The [`NtlmPolicy`] checks fail with
    /// [`Error::Unsupported`] (`require_128bit`) or [`Error::Invalid`] (the other two). None of the
    /// messages carry the password.
    pub fn authenticate(
        &mut self,
        challenge_msg: &[u8],
        inputs: &AuthInputs,
    ) -> Result<AuthOutput, Error> {
        let challenge = ChallengeMessage::decode(challenge_msg)?;
        if challenge.flags & flag::NEGOTIATE_UNICODE == 0 {
            return Err(Error::Unsupported("OEM character set"));
        }
        if challenge.flags & flag::NEGOTIATE_TARGET_INFO == 0 {
            return Err(Error::Unsupported("NTLM without target information"));
        }
        let timestamp = challenge.timestamp()?;
        let with_mic =
            inputs.with_mic || (self.policy.mic == MicPolicy::Auto && timestamp.is_some());
        if with_mic && self.negotiate.is_empty() {
            return Err(Error::Invalid("MIC requested before negotiate"));
        }
        let sent_flags = inputs.flags.unwrap_or(challenge.flags);
        self.check_policy(challenge.flags, sent_flags, &challenge.target_info)?;
        let time = timestamp.unwrap_or(inputs.current_time);
        let server_name = self.client_target_info(&challenge.target_info, with_mic)?;
        let resp = compute_ntlmv2_response(
            &self.credentials,
            &challenge.server_challenge,
            &inputs.client_challenge,
            time,
            &server_name,
            timestamp.is_some(),
        )?;
        // KXKEY for NTLM v2 is the session base key (MS-NLMP 3.4.5.1).
        let kx = resp.session_base_key.expose();
        let key_exch = challenge.flags & flag::NEGOTIATE_KEY_EXCH != 0
            && challenge.flags & (flag::NEGOTIATE_SIGN | flag::NEGOTIATE_SEAL) != 0;
        let (exported, encrypted) = if key_exch {
            (
                SecretKey::new(inputs.random_session_key),
                crypto::rc4(kx, &inputs.random_session_key),
            )
        } else {
            (SecretKey::new(*kx), Vec::new())
        };
        let flags = sent_flags;
        let mut auth = AuthenticateMessage {
            lm_response: resp.lm_response.clone(),
            nt_response: resp.nt_response.clone(),
            domain: utf16le(self.credentials.domain()),
            user: utf16le(self.credentials.user()),
            workstation: utf16le(&self.workstation),
            encrypted_session_key: encrypted,
            flags,
            version: self.version,
            mic: with_mic.then_some([0; 16]),
        };
        let mut message = auth.encode()?;
        if with_mic {
            let mic = compute_mic(&exported, &self.negotiate, challenge_msg, &message);
            auth.mic = Some(mic);
            message = auth.encode()?;
        }
        Ok(AuthOutput {
            message,
            exported_session_key: exported,
        })
    }

    /// The flags the NEGOTIATE carried (or would carry, before [`NtlmClient::negotiate`] ran).
    fn requested_flags(&self) -> u32 {
        NegotiateMessage::decode(&self.negotiate).map_or(DEFAULT_CLIENT_FLAGS, |m| m.flags)
    }

    /// The checks of [`NtlmPolicy`] that need the CHALLENGE.
    fn check_policy(
        &self,
        challenge_flags: u32,
        sent_flags: u32,
        target_info: &[u8],
    ) -> Result<(), Error> {
        let p = &self.policy;
        if p.require_128bit && challenge_flags & sent_flags & flag::NEGOTIATE_128 == 0 {
            return Err(Error::Unsupported("NTLM 128-bit encryption not negotiated"));
        }
        if p.require_requested_strength {
            let requested = self.requested_flags() & STRENGTH_FLAGS;
            if challenge_flags & requested != requested {
                return Err(Error::Invalid(
                    "server cleared a requested NTLM security flag",
                ));
            }
        }
        if p.require_nb_names && sent_flags & (flag::NEGOTIATE_SIGN | flag::NEGOTIATE_SEAL) != 0 {
            let pairs = parse_av_pairs(target_info)?;
            let has = |id| pairs.iter().any(|a| a.id == id);
            if !(has(av::NB_COMPUTER_NAME) && has(av::NB_DOMAIN_NAME)) {
                return Err(Error::Invalid(
                    "NTLM target info lacks MsvAvNbComputerName or MsvAvNbDomainName",
                ));
            }
        }
        Ok(())
    }

    /// The `AV_PAIR` list the client echoes in `NTLMv2_CLIENT_CHALLENGE`: the server's without
    /// any `MsvAvChannelBindings` or `MsvAvTargetName` and with at most one `MsvAvFlags`, plus
    /// `MsvAvFlags` bits, `MsvAvChannelBindings` and `MsvAvTargetName` as the policy asks. A list
    /// with nothing to drop or add is returned byte for byte.
    fn client_target_info(&self, target_info: &[u8], with_mic: bool) -> Result<Vec<u8>, Error> {
        let p = &self.policy;
        let send_cb = p.channel_bindings.is_some() || p.send_binding_pairs;
        let send_tn = p.target_name.is_some() || p.send_binding_pairs;
        let mut bits = if with_mic { AV_FLAG_MIC_PROVIDED } else { 0 };
        if p.target_name.is_some() && p.unverified_target_name {
            bits |= AV_FLAG_UNVERIFIED_TARGET_NAME;
        }
        let mut pairs = parse_av_pairs(target_info)?;
        // MS-NLMP 3.1.5.1.2 has the client add these two pairs and these two `MsvAvFlags` bits, and
        // says nothing about copies from the server. Dropping the server's is this crate's choice:
        // echoed under the NTLMv2 proof, they let a relay choose what the client appears to claim,
        // and so pass Extended Protection with the real server's values.
        let client_only = |id| id == av::CHANNEL_BINDINGS || id == av::TARGET_NAME;
        let client_bits = AV_FLAG_MIC_PROVIDED | AV_FLAG_UNVERIFIED_TARGET_NAME;
        let claimed = pairs.iter().any(|a| {
            a.id == av::FLAGS
                && a.value
                    .first()
                    .is_none_or(|b| u32::from(*b) & client_bits != 0)
        });
        let repeated = pairs.iter().filter(|a| a.id == av::FLAGS).count() > 1;
        let rewrite_flags = bits != 0 || claimed || repeated;
        let supplied = pairs.iter().any(|a| client_only(a.id));
        if !rewrite_flags && !supplied && !send_cb && !send_tn {
            return Ok(target_info.to_vec());
        }
        pairs.retain(|a| !client_only(a.id));
        if rewrite_flags {
            // One copy only, where the first one stood: another would carry the server's bits.
            let mut seen = false;
            pairs.retain(|a| a.id != av::FLAGS || !core::mem::replace(&mut seen, true));
            match pairs.iter_mut().find(|a| a.id == av::FLAGS) {
                Some(a) => {
                    let cur = u32::from_le_bytes(
                        a.value
                            .as_slice()
                            .try_into()
                            .map_err(|_| Error::Invalid("MsvAvFlags length"))?,
                    );
                    a.value = ((cur & !client_bits) | bits).to_le_bytes().to_vec();
                }
                None => pairs.push(AvPair {
                    id: av::FLAGS,
                    value: bits.to_le_bytes().to_vec(),
                }),
            }
        }
        if send_cb {
            let hash = p.channel_bindings.as_deref().map_or([0u8; 16], crypto::md5);
            pairs.push(AvPair {
                id: av::CHANNEL_BINDINGS,
                value: hash.to_vec(),
            });
        }
        if send_tn {
            let name = p.target_name.as_deref().map(utf16le).unwrap_or_default();
            pairs.push(AvPair {
                id: av::TARGET_NAME,
                value: name,
            });
        }
        encode_av_pairs(&pairs)
    }
}

// ---------------------------------------------------------------------------------------------
// NTLM session security (MS-NLMP 3.4)
// ---------------------------------------------------------------------------------------------

/// Secret octets of any length (signing and sealing keys). Redacts on `Debug`, wiped on drop.
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    /// The octets. Do not log them.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes(<redacted>)")
    }
}

/// `Mode` of MS-NLMP 3.4.5.2 and 3.4.5.3: which machine computes the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The client; its sending keys use the "client-to-server" constants.
    Client,
    /// The server; its sending keys use the "server-to-client" constants.
    Server,
}

impl Role {
    fn peer(self) -> Self {
        match self {
            Self::Client => Self::Server,
            Self::Server => Self::Client,
        }
    }
}

// The constants are null-terminated ASCII (MS-NLMP 3.4.5.2: "null-terminated ASCII constants");
// the terminator is confirmed by the 4.2.4.4 signing and sealing key vectors.
const SIGN_MAGIC_C2S: &[u8] = b"session key to client-to-server signing key magic constant\0";
const SIGN_MAGIC_S2C: &[u8] = b"session key to server-to-client signing key magic constant\0";
const SEAL_MAGIC_C2S: &[u8] = b"session key to client-to-server sealing key magic constant\0";
const SEAL_MAGIC_S2C: &[u8] = b"session key to server-to-client sealing key magic constant\0";

fn md5_concat(key: &[u8], magic: &[u8]) -> [u8; 16] {
    let mut v = Vec::with_capacity(key.len() + magic.len());
    v.extend_from_slice(key);
    v.extend_from_slice(magic);
    let out = crypto::md5(&v);
    wipe(&mut v);
    out
}

/// `SIGNKEY(NegFlg, ExportedSessionKey, Mode)` (MS-NLMP 3.4.5.2). `None` when extended session
/// security is not negotiated (no signing key exists then).
#[must_use]
pub fn sign_key(flags: u32, exported: &SecretKey, mode: Role) -> Option<SecretBytes> {
    if flags & flag::NEGOTIATE_EXTENDED_SESSIONSECURITY == 0 {
        return None;
    }
    let magic = match mode {
        Role::Client => SIGN_MAGIC_C2S,
        Role::Server => SIGN_MAGIC_S2C,
    };
    Some(SecretBytes(md5_concat(exported.expose(), magic).to_vec()))
}

/// `SEALKEY(NegFlg, ExportedSessionKey, Mode)` (MS-NLMP 3.4.5.3), all three branches.
#[must_use]
pub fn seal_key(flags: u32, exported: &SecretKey, mode: Role) -> SecretBytes {
    let k = exported.expose();
    if flags & flag::NEGOTIATE_EXTENDED_SESSIONSECURITY != 0 {
        let base: &[u8] = if flags & flag::NEGOTIATE_128 != 0 {
            &k[..]
        } else if flags & flag::NEGOTIATE_56 != 0 {
            &k[..7]
        } else {
            &k[..5]
        };
        let magic = match mode {
            Role::Client => SEAL_MAGIC_C2S,
            Role::Server => SEAL_MAGIC_S2C,
        };
        SecretBytes(md5_concat(base, magic).to_vec())
    } else if flags & (flag::NEGOTIATE_LM_KEY | flag::NEGOTIATE_DATAGRAM) != 0 {
        // The specification adds "and NTLMRevisionCurrent >= NTLMSSP_REVISION_W2K3" to the
        // datagram case; the revision is not an input here, so the datagram flag alone selects it.
        let mut v = Vec::with_capacity(8);
        if flags & flag::NEGOTIATE_56 != 0 {
            v.extend_from_slice(&k[..7]);
            v.push(0xa0);
        } else {
            v.extend_from_slice(&k[..5]);
            v.extend_from_slice(&[0xe5, 0x38, 0xb0]);
        }
        SecretBytes(v)
    } else {
        SecretBytes(k.to_vec())
    }
}

const SEND: usize = 0;
const RECV: usize = 1;

/// Connection-oriented NTLM signing and sealing (MS-NLMP 3.4.2, 3.4.3, 3.4.4): the part of the
/// security context that `GSS_WrapEx` and `GSS_UnwrapEx` use. Holds the RC4 handles and the
/// sequence numbers; a failed [`NtlmSession::unseal`] leaves it unusable (the RC4 state has
/// advanced). Debug output shows no key material.
#[derive(Debug)]
pub struct NtlmSession {
    flags: u32,
    sign: [Option<SecretBytes>; 2],
    rc4_send: crypto::Rc4,
    /// `None` without extended session security: one handle serves both directions (3.4).
    rc4_recv: Option<crypto::Rc4>,
    seq: [u32; 2],
}

impl NtlmSession {
    /// Derive the keys for `role` from the exported session key and the negotiated `flags`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for the datagram (connectionless) mode, and when neither
    /// `NTLMSSP_NEGOTIATE_SIGN` nor `NTLMSSP_NEGOTIATE_SEAL` was negotiated.
    pub fn new(exported: &SecretKey, flags: u32, role: Role) -> Result<Self, Error> {
        if flags & flag::NEGOTIATE_DATAGRAM != 0 {
            return Err(Error::Unsupported("connectionless NTLM"));
        }
        if flags & (flag::NEGOTIATE_SIGN | flag::NEGOTIATE_SEAL) == 0 {
            return Err(Error::Unsupported("NTLM without session security"));
        }
        let ess = flags & flag::NEGOTIATE_EXTENDED_SESSIONSECURITY != 0;
        Ok(Self {
            flags,
            sign: [
                sign_key(flags, exported, role),
                sign_key(flags, exported, role.peer()),
            ],
            rc4_send: crypto::Rc4::new(seal_key(flags, exported, role).expose()),
            rc4_recv: ess
                .then(|| crypto::Rc4::new(seal_key(flags, exported, role.peer()).expose())),
            seq: [0, 0],
        })
    }

    fn handle(&mut self, dir: usize) -> &mut crypto::Rc4 {
        match (dir, self.rc4_recv.as_mut()) {
            (RECV, Some(r)) => r,
            _ => &mut self.rc4_send,
        }
    }

    /// `MAC(Handle, SigningKey, SeqNum, Message)`: 3.4.4.2 with extended session security, 3.4.4.1
    /// without. Advances the sequence number of `dir`.
    fn mac(&mut self, dir: usize, msg: &[u8]) -> [u8; 16] {
        let seq = self.seq[dir];
        self.seq[dir] = seq.wrapping_add(1);
        let mut sig = [0u8; 16];
        sig[..4].copy_from_slice(&1u32.to_le_bytes());
        if self.flags & flag::NEGOTIATE_EXTENDED_SESSIONSECURITY != 0 {
            let mut data = Wiped::with_capacity(4 + msg.len());
            data.extend_from_slice(&seq.to_le_bytes());
            data.extend_from_slice(msg);
            let key: &[u8] = self.sign[dir].as_ref().map_or(&[], SecretBytes::expose);
            let full = crypto::hmac_md5(key, &data);
            let mut checksum = full[..8].to_vec();
            if self.flags & flag::NEGOTIATE_KEY_EXCH != 0 {
                checksum = self.handle(dir).apply(&checksum);
            }
            sig[4..12].copy_from_slice(&checksum);
            sig[12..].copy_from_slice(&seq.to_le_bytes());
        } else {
            // RandomPad is 0 ("typically 0"); it is encrypted and sent as such, as the
            // MS-NLMP 4.2.2.4 vector shows (the pseudo-code's last step zeroes it instead).
            let crc = crypto::crc32(msg).to_le_bytes();
            let h = self.handle(dir);
            let pad = h.apply(&[0; 4]);
            let checksum = h.apply(&crc);
            let sq = h.apply(&[0; 4]);
            let enc_seq = u32::from_le_bytes([sq[0], sq[1], sq[2], sq[3]]) ^ seq;
            sig[4..8].copy_from_slice(&pad);
            sig[8..12].copy_from_slice(&checksum);
            sig[12..].copy_from_slice(&enc_seq.to_le_bytes());
        }
        sig
    }

    /// `SEAL`: encrypt `msg`, then compute the signature over the plaintext (3.4.3). Returns the
    /// 16-octet `NTLMSSP_MESSAGE_SIGNATURE` and the ciphertext.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] if `NTLMSSP_NEGOTIATE_SEAL` was not negotiated.
    pub fn seal(&mut self, msg: &[u8]) -> Result<([u8; 16], Vec<u8>), Error> {
        if self.flags & flag::NEGOTIATE_SEAL == 0 {
            return Err(Error::Unsupported("sealing not negotiated"));
        }
        let ct = self.handle(SEND).apply(msg);
        let sig = self.mac(SEND, msg);
        Ok((sig, ct))
    }

    /// [`NtlmSession::seal`] as the `CredSSP` fields carry it: signature, then ciphertext
    /// (MS-CSSP 2.2.1, `authInfo` and `pubKeyAuth`).
    ///
    /// # Errors
    ///
    /// As [`NtlmSession::seal`].
    pub fn seal_message(&mut self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        let (sig, ct) = self.seal(msg)?;
        let mut out = Vec::with_capacity(16 + ct.len());
        out.extend_from_slice(&sig);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Decrypt `ct` with the peer's sealing handle and check `sig` (including the sequence number).
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] without `NTLMSSP_NEGOTIATE_SEAL`; [`Error::Invalid`] when the
    /// signature does not match. The plaintext is not returned in that case.
    pub fn unseal(&mut self, sig: &[u8; 16], ct: &[u8]) -> Result<Vec<u8>, Error> {
        if self.flags & flag::NEGOTIATE_SEAL == 0 {
            return Err(Error::Unsupported("sealing not negotiated"));
        }
        let mut pt = self.handle(RECV).apply(ct);
        let expected = self.mac(RECV, &pt);
        let diff = expected.iter().zip(sig).fold(0u8, |a, (x, y)| a | (x ^ y));
        if diff == 0 {
            Ok(pt)
        } else {
            wipe(&mut pt);
            Err(Error::Invalid("NTLM message signature"))
        }
    }

    /// [`NtlmSession::unseal`] on a signature-then-ciphertext buffer.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] under 16 octets, else as [`NtlmSession::unseal`].
    pub fn unseal_message(&mut self, token: &[u8]) -> Result<Vec<u8>, Error> {
        if token.len() < 16 {
            return Err(Error::Truncated);
        }
        let (sig, ct) = token.split_at(16);
        let sig: [u8; 16] = sig.try_into().map_err(|_| Error::Truncated)?;
        self.unseal(&sig, ct)
    }

    /// `SIGN` without confidentiality: the signature over `msg` (3.4.2).
    #[must_use]
    pub fn sign(&mut self, msg: &[u8]) -> [u8; 16] {
        self.mac(SEND, msg)
    }

    /// `GSS_WrapEx` (MS-NLMP 3.4.6) over three buffers of which only `data` is confidential:
    /// `data` is encrypted in place and the signature is computed over the clear text of
    /// `before`, `data` and `after` together (3.4.6.1: with NTLM v2 every input buffer is
    /// signed), in that order. This is what a connection-oriented RPC request at packet
    /// privacy needs (MS-RPCE 3.3.1.5.2.2: PDU header, PDU body, `sec_trailer`).
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] without `NTLMSSP_NEGOTIATE_SEAL`.
    pub fn seal_in_place(
        &mut self,
        before: &[u8],
        data: &mut [u8],
        after: &[u8],
    ) -> Result<[u8; 16], Error> {
        if self.flags & flag::NEGOTIATE_SEAL == 0 {
            return Err(Error::Unsupported("sealing not negotiated"));
        }
        let clear = concat_wiped(&[before, data, after]);
        let ct = self.handle(SEND).apply(data);
        data.copy_from_slice(&ct);
        Ok(self.mac(SEND, &clear))
    }

    /// `GSS_UnwrapEx` (MS-NLMP 3.4.7), the inverse of [`NtlmSession::seal_in_place`]: `data` is
    /// decrypted in place and `sig` checked over `before`, the clear text and `after`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] without `NTLMSSP_NEGOTIATE_SEAL`; [`Error::Invalid`] when the
    /// signature does not match, in which case `data` is zeroed and the session is no longer
    /// usable (the RC4 state has advanced).
    pub fn unseal_in_place(
        &mut self,
        sig: &[u8],
        before: &[u8],
        data: &mut [u8],
        after: &[u8],
    ) -> Result<(), Error> {
        if self.flags & flag::NEGOTIATE_SEAL == 0 {
            return Err(Error::Unsupported("sealing not negotiated"));
        }
        let pt = Wiped::from(self.handle(RECV).apply(data));
        data.copy_from_slice(&pt);
        let clear = concat_wiped(&[before, data, after]);
        let expected = self.mac(RECV, &clear);
        let checked = check_signature(&expected, sig);
        if checked.is_err() {
            wipe(data);
        }
        checked
    }

    /// `GSS_GetMICEx` (MS-NLMP 3.4.8): one signature over the buffers in order.
    #[must_use]
    pub fn sign_parts(&mut self, parts: &[&[u8]]) -> [u8; 16] {
        let all = concat_wiped(parts);
        self.mac(SEND, &all)
    }

    /// `GSS_VerifyMICEx` (MS-NLMP 3.4.9).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the signature does not match.
    pub fn verify_parts(&mut self, sig: &[u8], parts: &[&[u8]]) -> Result<(), Error> {
        let all = concat_wiped(parts);
        let expected = self.mac(RECV, &all);
        check_signature(&expected, sig)
    }

    /// The `mechListMIC` of SPNEGO: [`NtlmSession::sign`], then the sending RC4 handle is put back
    /// to where it was before, so the next signed message starts from the same key state (MS-SPNG
    /// 3.3.5.1 for a client, 3.2.5.1 for a server: "`OriginalHandle`"). Only the handle is restored;
    /// the sequence number advances, so the next message is number 1. That reading is this
    /// crate's: the specification text speaks of the RC4 key state only.
    #[must_use]
    pub fn sign_restoring_handle(&mut self, msg: &[u8]) -> [u8; 16] {
        let saved = self.handle(SEND).clone();
        let sig = self.mac(SEND, msg);
        *self.handle(SEND) = saved;
        sig
    }

    /// Check a `mechListMIC` made by the peer's [`NtlmSession::sign_restoring_handle`], restoring
    /// the receiving handle afterwards.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the signature does not match.
    pub fn verify_restoring_handle(&mut self, sig: &[u8; 16], msg: &[u8]) -> Result<(), Error> {
        let saved = self.handle(RECV).clone();
        let expected = self.mac(RECV, msg);
        *self.handle(RECV) = saved;
        let diff = expected.iter().zip(sig).fold(0u8, |a, (x, y)| a | (x ^ y));
        if diff == 0 {
            Ok(())
        } else {
            Err(Error::Invalid("mechListMIC"))
        }
    }
}

fn concat_wiped(parts: &[&[u8]]) -> Wiped {
    let mut all = Wiped::with_capacity(parts.iter().map(|p| p.len()).sum());
    for p in parts {
        all.extend_from_slice(p);
    }
    all
}

/// Compare an `NTLMSSP_MESSAGE_SIGNATURE` without an early exit.
fn check_signature(expected: &[u8; 16], sig: &[u8]) -> Result<(), Error> {
    let diff = expected.iter().zip(sig).fold(0u8, |a, (x, y)| a | (x ^ y));
    if sig.len() == expected.len() && diff == 0 {
        Ok(())
    } else {
        Err(Error::Invalid("NTLM message signature"))
    }
}

// ---------------------------------------------------------------------------------------------
// CredSSP pubKeyAuth and the client state machine (MS-CSSP 3.1.5)
// ---------------------------------------------------------------------------------------------

/// `ClientServerHashMagic`, with its null terminator (MS-CSSP 3.1.5, step 3: "MUST include the
/// null terminator").
const CLIENT_SERVER_HASH_MAGIC: &[u8] = b"CredSSP Client-To-Server Binding Hash\0";
/// `ServerClientHashMagic`, with its null terminator (step 4).
const SERVER_CLIENT_HASH_MAGIC: &[u8] = b"CredSSP Server-To-Client Binding Hash\0";

fn binding_hash(magic: &[u8], nonce: &[u8; 32], subject_public_key: &[u8]) -> [u8; 32] {
    let mut v = Vec::with_capacity(magic.len() + 32 + subject_public_key.len());
    v.extend_from_slice(magic);
    v.extend_from_slice(nonce);
    v.extend_from_slice(subject_public_key);
    crypto::sha256(&v)
}

/// `ClientServerHash = SHA256(ClientServerHashMagic, Nonce, SubjectPublicKey)`, versions 5 and 6.
/// The prose of 3.1.5 lists the pieces in a different order; this follows the pseudo-code.
#[must_use]
pub fn client_binding_hash(nonce: &[u8; 32], subject_public_key: &[u8]) -> [u8; 32] {
    binding_hash(CLIENT_SERVER_HASH_MAGIC, nonce, subject_public_key)
}

/// `ServerClientHash = SHA256(ServerClientHashMagic, Nonce, SubjectPublicKey)`, versions 5 and 6.
#[must_use]
pub fn server_binding_hash(nonce: &[u8; 32], subject_public_key: &[u8]) -> [u8; 32] {
    binding_hash(SERVER_CLIENT_HASH_MAGIC, nonce, subject_public_key)
}

/// Pack a `gss_channel_bindings_struct` the way RFC 4121 4.1.1.2 has it hashed: in order of
/// declaration (`initiator_addrtype`, `initiator_address`, `acceptor_addrtype`,
/// `acceptor_address`, `application_data`), each integer and each length as four little-endian
/// octets, each length present even when zero, and each value only when its length is not zero.
/// (RFC 2743 gives no octet layout; RFC 4121 does.)
///
/// The result is what [`NtlmPolicy::channel_bindings`] takes (the client hashes it, MS-NLMP
/// 3.1.1.2) and what [`channel_bindings_hash`] turns into the 16-octet `Bnd` of
/// [`crate::kerberos::ApReqParams::channel_bindings`]. MS-CSSP says nothing about channel bindings
/// for the TLS channel, so what goes into `application_data`, and whether any bindings are sent
/// at all, is the caller's decision. MS-KILE 3.2.5.8 adds that a client with channel binding set
/// also puts `AD-AUTH-DATA-AP-OPTIONS` with `KERB_AP_OPTIONS_CBT` in the authenticator; this crate
/// does not build that authorization data.
///
/// # Errors
///
/// [`Error::TooLong`] if a component is longer than `u32::MAX` octets.
pub fn gss_channel_bindings(
    initiator_addrtype: u32,
    initiator_address: &[u8],
    acceptor_addrtype: u32,
    acceptor_address: &[u8],
    application_data: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(
        20 + initiator_address.len() + acceptor_address.len() + application_data.len(),
    );
    for (addrtype, data) in [
        (Some(initiator_addrtype), initiator_address),
        (Some(acceptor_addrtype), acceptor_address),
        (None, application_data),
    ] {
        if let Some(t) = addrtype {
            out.extend_from_slice(&t.to_le_bytes());
        }
        let len = u32::try_from(data.len()).map_err(|_| Error::TooLong("channel bindings"))?;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(data);
    }
    Ok(out)
}

/// The `Bnd` field of RFC 4121 4.1.1.2: the MD5 of the packed structure from
/// [`gss_channel_bindings`]. For no channel bindings use sixteen zero octets instead (RFC 4121
/// 4.1.1.2 (3)), not the hash of an empty structure.
#[must_use]
pub fn channel_bindings_hash(packed: &[u8]) -> [u8; 16] {
    crypto::md5(packed)
}

/// The version 2 to 4 server reply, checked: the public key with 1 added to its first octet and
/// no carry (3.1.5, step 4: "adds 1 to the first byte representing the public key"). The first
/// octet of the ASN.1 structure is its identifier octet (`0x30` for an RSA key), which is why the
/// text speaks of a byte and not of an integer. An empty key and a key whose first octet is `0xFF`
/// (no valid DER identifier octet; the sum would need a carry the text does not define) are
/// refused rather than wrapped to `0x00`.
///
/// # Errors
///
/// [`Error::Invalid`] for an empty key or a first octet of `0xFF`.
pub fn try_public_key_plus_one(subject_public_key: &[u8]) -> Result<Vec<u8>, Error> {
    match subject_public_key.first() {
        None | Some(0xff) => Err(Error::Invalid("public key first octet")),
        Some(_) => Ok(public_key_plus_one(subject_public_key)),
    }
}

/// The version 2 to 4 server reply: the public key with 1 added to its first octet (3.1.5, step 4).
/// Wraps `0xFF` to `0x00` and passes an empty key through; prefer [`try_public_key_plus_one`],
/// which refuses both.
#[must_use]
pub fn public_key_plus_one(subject_public_key: &[u8]) -> Vec<u8> {
    let mut v = subject_public_key.to_vec();
    if let Some(first) = v.first_mut() {
        *first = first.wrapping_add(1);
    }
    v
}

const TAG_BIT_STRING: u8 = 0x03;

/// The `subjectPublicKey` octets of a DER `SubjectPublicKeyInfo`: the contents of its BIT STRING
/// without the unused-bits octet (for RSA, the DER of `RSAPublicKey`). MS-CSSP 3.1.5 says only
/// "the ASN.1-encoded `SubjectPublicKey` sub-field". Decision (2026-12-03): the value of the BIT
/// STRING is the ASN.1 structure (for RSA a `SEQUENCE`, so its first octet is `0x30`, which is the
/// octet step 4 adds 1 to); the BIT STRING element's own tag, length and unused-bits octet are not
/// part of it. Against a live peer this is unverified (see `docs/notes/credssp.md`).
///
/// # Errors
///
/// [`Error::Truncated`] or [`Error::Invalid`] for malformed DER, a BIT STRING with unused bits or
/// trailing octets.
pub fn subject_public_key(spki: &[u8]) -> Result<&[u8], Error> {
    let mut outer = Reader::new(spki);
    let body = outer.take(TAG_SEQUENCE, "SubjectPublicKeyInfo tag")?;
    outer.finish()?;
    let mut r = Reader::new(body);
    r.take(TAG_SEQUENCE, "AlgorithmIdentifier tag")?;
    let bits = r.take(TAG_BIT_STRING, "subjectPublicKey tag")?;
    r.finish()?;
    match bits.split_first() {
        Some((0, key)) => Ok(key),
        Some(_) => Err(Error::Invalid("subjectPublicKey unused bits")),
        None => Err(Error::Truncated),
    }
}

/// Which form of the Kerberos mechanism OID the client offers first in the `NegTokenInit` mechanism
/// list. The GSS framing of the AP-REQ always names the standard OID: a Windows initiator does the
/// same (a captured token), and a Windows acceptor answered an AP-REQ framed with the Microsoft OID
/// with `STATUS_INSUFFICIENT_RESOURCES` (`docs/notes/kerberos-live.md`).
///
/// MS-SPNG 3.1.5.2 says an implementation SHOULD use the standard OID; its product note 10 says
/// Windows offers and accepts both, and that Windows clients fail when the acceptor accepts the
/// optimistic token of the truncated OID but answers `supportedMech` with the standard one. The
/// acceptor must therefore answer with the OID chosen here; the other one is offered second only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KerberosOid {
    /// 1.2.840.113554.1.2.2 ([`OID_KERBEROS_V5`]).
    Standard,
    /// 1.2.840.48018.1.2.2 ([`OID_MS_KERBEROS_V5`]), the Microsoft form (MS-KILE 3.1.1.7); the
    /// default, because MS-SPNG note 5 says Windows prefers it as the optimistic mechanism.
    #[default]
    Microsoft,
}

impl KerberosOid {
    fn content(self) -> &'static [u8] {
        match self {
            Self::Standard => OID_KERBEROS_V5,
            Self::Microsoft => OID_MS_KERBEROS_V5,
        }
    }

    fn other(self) -> &'static [u8] {
        match self {
            Self::Standard => OID_MS_KERBEROS_V5,
            Self::Microsoft => OID_KERBEROS_V5,
        }
    }
}

/// What the Kerberos mechanism of [`CredSsp`] needs from its caller. The crate does no KDC
/// exchange: the caller obtained the service ticket for the target and built the AP-REQ with
/// [`crate::kerberos::build_ap_req`] with `mutual_required` set, and passes the same values here.
/// [`CredSsp::start`] decrypts the authenticator and refuses a configuration that does not match.
///
/// Per-message tokens follow the key that results: RFC 4121 tokens for an AES key, RFC 4757
/// section 7 tokens (with the verified errata, see `docs/notes/kerberos.md`) for an RC4-HMAC key.
pub struct KerberosConfig {
    /// The bare AP-REQ from [`crate::kerberos::build_ap_req`]; the client frames it.
    pub ap_req: Vec<u8>,
    /// The ticket's session key, the one `ap_req` was built with.
    pub session_key: EncryptionKey,
    /// The initiator subkey put in the authenticator, if any.
    pub subkey: Option<EncryptionKey>,
    /// `ctime` of the authenticator (what the AP-REP must echo).
    pub ctime: KerberosTime,
    /// `cusec` of the authenticator.
    pub cusec: u32,
    /// The authenticator's `seq-number`: the first sequence number of this side's tokens.
    pub seq_number: u32,
    /// The OID the optimistic token is framed with. The acceptor's `supportedMech` may be either
    /// Kerberos OID.
    pub oid: KerberosOid,
    /// Randomness: 16 octets for each of the two sealed tokens, `pubKeyAuth` then `authInfo`. An
    /// RC4-HMAC context key uses the first 8 octets of each (RFC 4757 7.3).
    ///
    /// # Reuse hazard
    ///
    /// Each value is the confounder of one AES-CTS encryption (RFC 3961) under the context key.
    /// Draw both from a cryptographically secure generator, afresh for every connection, and never
    /// give the two the same value or reuse a value across connections or retries: the confounder
    /// is what makes equal plaintexts encrypt differently under one key, so a repeated one under
    /// the same key gives equal leading plaintext an equal ciphertext prefix. The type is plain arrays so that the crate
    /// stays free of an RNG; the caller owns this. A debug build refuses identical values in
    /// [`CredSsp::start`]; a release build cannot tell.
    ///
    /// ```
    /// # fn fill(_: &mut [u8]) {}
    /// // `fill` stands for the caller's secure random source.
    /// let mut confounders = [[0u8; 16]; 2];
    /// for c in &mut confounders {
    ///     fill(c);
    /// }
    /// # let _ = confounders;
    /// ```
    pub confounders: [[u8; 16]; 2],
}

impl fmt::Debug for KerberosConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KerberosConfig")
            .field("ap_req", &Len(self.ap_req.len()))
            .field("session_key", &self.session_key)
            .field("subkey", &self.subkey)
            .field("oid", &self.oid)
            .finish_non_exhaustive()
    }
}

impl KerberosConfig {
    fn validate(&self) -> Result<(), Error> {
        let ap = ApReq::decode(&self.ap_req)?;
        if ap.ap_options & krb_flag::MUTUAL_REQUIRED == 0 {
            return Err(Error::Invalid("AP-REQ without mutual-required"));
        }
        if ap.authenticator.etype != self.session_key.keytype {
            return Err(Error::Invalid("AP-REQ encryption type"));
        }
        let plain = self
            .session_key
            .decrypt(krb_usage::AP_REQ_AUTH, &ap.authenticator.cipher)?;
        let auth = Authenticator::decode(&plain)?;
        if auth.ctime != self.ctime
            || auth.cusec != self.cusec
            || auth.seq_number != Some(self.seq_number)
            || auth.subkey != self.subkey
        {
            return Err(Error::Invalid("AP-REQ does not match the configuration"));
        }
        // RFC 4121 4.1.1: the checksum is type 0x8003, at least 24 octets (`Lgth` = 16, `Bnd`,
        // `Flags`), and the flags of the services in use MUST be set. This client relies on
        // integrity, confidentiality, mutual authentication and sequence detection, which
        // MS-KILE 3.2.5.2 has the client announce; delegation is not built.
        let cksum = auth
            .cksum
            .ok_or(Error::Invalid("authenticator checksum missing"))?;
        let c = &cksum.checksum;
        if cksum.cksumtype != CKSUM_GSS || c.len() < 24 || c[..4] != 16u32.to_le_bytes() {
            return Err(Error::Invalid("authenticator GSS checksum"));
        }
        let flags = u32::from_le_bytes([c[20], c[21], c[22], c[23]]);
        let needed = gss_flag::INTEG | gss_flag::CONF | gss_flag::MUTUAL | gss_flag::SEQUENCE;
        if flags & needed != needed || flags & gss_flag::DELEG != 0 {
            return Err(Error::Invalid("authenticator GSS flags"));
        }
        Ok(())
    }
}

struct KrbClient {
    config: KerberosConfig,
    ctx: Option<GssContext>,
    style: WrapStyle,
    error: Option<KrbError>,
    /// NTLM is offered after the Kerberos OIDs and taken when the acceptor picks it.
    ntlm_fallback: bool,
}

impl fmt::Debug for KrbClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KrbClient")
            .field("config", &self.config)
            .field("ctx", &self.ctx)
            .field("style", &self.style)
            .field("error", &self.error)
            .field("ntlm_fallback", &self.ntlm_fallback)
            .finish()
    }
}

/// The `KRB-ERROR` a GSS Kerberos token carries (RFC 4121 4.1, `TOK_ID` 0x0300), if it is one.
fn krb_error_of_token(token: &[u8]) -> Option<KrbError> {
    let g = gss_unframe(token).ok()?;
    if g.tok_id == TOK_ERROR {
        KrbError::decode(&g.message).ok()
    } else {
        None
    }
}

/// Constant-time comparison of two byte strings (the length is not secret).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// What a [`CredSsp`] client needs from its caller: everything that is not a pure function of the
/// messages. Randomness, the clock and the TLS public key are inputs.
pub struct CredSspConfig {
    /// Highest `CredSSP` version to offer, 2 to 6.
    pub version: u32,
    /// Account to delegate.
    pub credentials: Credentials,
    /// `NetBIOS` workstation name for NTLM.
    pub workstation: String,
    /// NTLM `VERSION`, if sent.
    pub ntlm_version: Option<Version>,
    /// `SubjectPublicKey` of the server certificate seen in the TLS handshake (see
    /// [`subject_public_key`]).
    pub server_public_key: Vec<u8>,
    /// `clientNonce`, 32 random octets (used when the negotiated version is 5 or 6).
    pub client_nonce: [u8; 32],
    /// NTLM randomness and clock.
    pub auth_inputs: AuthInputs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CsState {
    Start,
    AwaitChallenge,
    AwaitPubKeyAuth,
    Done,
    Failed,
}

/// `CredSSP` client over NTLM, sans I/O: [`CredSsp::start`] yields the first `TSRequest`, each
/// server `TSRequest` goes into [`CredSsp::receive`], which yields the next client `TSRequest`.
/// Three messages leave the client: NEGOTIATE; AUTHENTICATE with `pubKeyAuth`; `authInfo`.
///
/// By default the NTLM tokens travel bare in `negoTokens`. [`CredSsp::with_spnego`] wraps them in
/// SPNEGO (RFC 4178, MS-SPNG): NEGOTIATE in a `NegTokenInit`, AUTHENTICATE in a `NegTokenResp`
/// with a `mechListMIC`, and the server's closing `NegTokenResp` is checked. The caller owns the TLS channel and
/// frames; nothing here reads a socket or a clock.
pub struct CredSsp {
    state: CsState,
    version: u32,
    negotiated: u32,
    credentials: Credentials,
    ntlm: NtlmClient,
    public_key: Vec<u8>,
    nonce: [u8; 32],
    inputs: AuthInputs,
    session: Option<NtlmSession>,
    server_error: Option<u32>,
    spnego: bool,
    /// DER of the `MechTypeList` offered, the `mechListMIC` input.
    mech_list: Vec<u8>,
    krb: Option<KrbClient>,
}

impl fmt::Debug for CredSsp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredSsp")
            .field("state", &self.state)
            .field("version", &self.version)
            .field("negotiated", &self.negotiated)
            .field("credentials", &self.credentials)
            .field("session", &self.session)
            .field("server_error", &self.server_error)
            .field("spnego", &self.spnego)
            .field("kerberos", &self.krb)
            .finish_non_exhaustive()
    }
}

impl CredSsp {
    /// A client in its initial state.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a version outside 2 to 6, an empty public key or one whose first
    /// octet is `0xFF`.
    pub fn new(config: CredSspConfig) -> Result<Self, Error> {
        if !(2..=6).contains(&config.version) {
            return Err(Error::Invalid("CredSSP version"));
        }
        if config.server_public_key.first().is_none_or(|&b| b == 0xff) {
            // Empty, or a first octet the version 2 to 4 reply cannot be formed from.
            return Err(Error::Invalid("server public key"));
        }
        Ok(Self {
            state: CsState::Start,
            version: config.version,
            negotiated: config.version,
            ntlm: NtlmClient::new(
                config.credentials.clone(),
                &config.workstation,
                config.ntlm_version,
            ),
            credentials: config.credentials,
            public_key: config.server_public_key,
            nonce: config.client_nonce,
            inputs: config.auth_inputs,
            session: None,
            server_error: None,
            spnego: false,
            mech_list: Vec::new(),
            krb: None,
        })
    }

    /// Carry the NTLM tokens inside SPNEGO (`true`) or bare (`false`, the default). Call before
    /// [`CredSsp::start`]; a later call has no effect on an exchange under way.
    #[must_use]
    pub fn with_spnego(mut self, on: bool) -> Self {
        if self.state == CsState::Start {
            self.spnego = on;
        }
        self
    }

    /// Use the Kerberos mechanism instead of NTLM, inside SPNEGO (MS-CSSP 3.1.5 step 2). The caller
    /// has done the KDC exchanges and built the AP-REQ (see [`KerberosConfig`]); `workstation`,
    /// `ntlm_version` and `auth_inputs` of [`CredSspConfig`] are then unused, while `credentials`
    /// is still what `authInfo` delegates. The configuration is checked by [`CredSsp::start`].
    /// Call before [`CredSsp::start`]; a later call has no effect.
    ///
    /// Falling back to NTLM when the acceptor picks another mechanism is opt-in:
    /// [`CredSsp::with_ntlm_fallback`]. Not built: delegation of a ticket (`TSRemoteGuardCreds`).
    ///
    /// # Against Windows
    ///
    /// The sealed tokens this side sends follow [`WrapStyle::WindowsSspi`] by default (`EC` 0,
    /// `RRC` 28, body rotated by 28), which is what a Windows initiator was captured sending and
    /// what a Windows Server 2025 acceptor accepted. The earlier default,
    /// [`WrapStyle::MsKileLiteral`] (`EC` 16, rotation 44, from the prose of MS-KILE 3.4.5.4.1 and
    /// 4.3), and [`WrapStyle::MsKile`] (`EC` 16, rotation 28) were answered with a TLS
    /// `InternalError` alert; [`WrapStyle::Rfc4121Plain`] (`EC` 0, `RRC` 0) was accepted. The
    /// optimistic token is framed with the standard Kerberos OID whatever [`KerberosOid`] says
    /// (the Microsoft OID there is refused with `0xC000009A`); that choice only orders the
    /// mechanism list.
    #[must_use]
    pub fn with_kerberos(mut self, config: KerberosConfig) -> Self {
        if self.state == CsState::Start {
            self.spnego = true;
            self.krb = Some(KrbClient {
                config,
                ctx: None,
                style: WrapStyle::default(),
                error: None,
                ntlm_fallback: false,
            });
        }
        self
    }

    /// Offer NTLM after the Kerberos mechanisms in the same SPNEGO `NegTokenInit`, and carry on
    /// with NTLM when the acceptor answers with NTLM as `supportedMech` and no token (RFC 4178
    /// section 3.2 steps c II: the optimistic Kerberos token is then ignored). This is the client
    /// half of the fallback; it needs the NTLM inputs of [`CredSspConfig`] (`workstation`,
    /// `ntlm_version`, `auth_inputs`, and `credentials`), which are otherwise unused under
    /// Kerberos. The NTLM exchange is the one [`CredSsp::with_spnego`] does, with the
    /// `mechListMIC` over the whole three-entry list, so a downgrade by an attacker who edits the
    /// list is caught by the MIC (RFC 4178 section 5). Without this call an acceptor that picks
    /// NTLM is an error ([`Error::Unsupported`]), which is the safe default: an `NTLM` exchange
    /// sends an `NTLMv2` response, a password-derived proof, where a Kerberos one does not.
    ///
    /// Call after [`CredSsp::with_kerberos`] and before [`CredSsp::start`]; with no Kerberos
    /// configuration it has no effect.
    #[must_use]
    pub fn with_ntlm_fallback(mut self, on: bool) -> Self {
        if self.state == CsState::Start {
            if let Some(k) = self.krb.as_mut() {
                k.ntlm_fallback = on;
            }
        }
        self
    }

    /// How the Kerberos mechanism rotates the sealed tokens it sends ([`WrapStyle`]); the default
    /// is what a Windows initiator sends ([`WrapStyle::WindowsSspi`]). Call after
    /// [`CredSsp::with_kerberos`] and before [`CredSsp::start`]. Received tokens are accepted
    /// under every reading. This is a
    /// method rather than a [`KerberosConfig`] field so that existing struct literals keep compiling.
    #[must_use]
    pub fn with_kerberos_wrap_style(mut self, style: WrapStyle) -> Self {
        if self.state == CsState::Start {
            if let Some(k) = self.krb.as_mut() {
                k.style = style;
            }
        }
        self
    }

    /// The `KRB-ERROR` the acceptor sent instead of an AP-REP, if it did. Classify it with
    /// [`KrbError::classify`]; for `KRB_AP_ERR_SKEW` with skew recovery offered,
    /// [`KrbError::skew_retry_time`] gives the time for a new AP-REQ (MS-KILE 3.2.5.8). The
    /// exchange has failed and does not recover: a retry is a new [`CredSsp`] with a new
    /// authenticator, and is the caller's decision.
    #[must_use]
    pub fn kerberos_error(&self) -> Option<&KrbError> {
        self.krb.as_ref().and_then(|k| k.error.as_ref())
    }

    /// Set the NTLM client policy (see [`NtlmPolicy`]; [`NtlmPolicy::strict`] refuses a server
    /// that clears sealing, 128-bit keys, key exchange or extended session security). Call before
    /// [`CredSsp::start`]; a later call has no effect on an exchange under way.
    #[must_use]
    pub fn with_ntlm_policy(mut self, policy: NtlmPolicy) -> Self {
        if self.state == CsState::Start {
            self.ntlm = self.ntlm.with_policy(policy);
        }
        self
    }

    /// The first `TSRequest`: the NTLM NEGOTIATE in `negoTokens`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when called twice.
    pub fn start(&mut self) -> Result<Vec<u8>, Error> {
        if self.state != CsState::Start {
            return Err(Error::Invalid("CredSSP state"));
        }
        if self.krb.is_some() {
            return self.start_kerberos();
        }
        let mut req = TsRequest::new(self.version);
        let negotiate = self.ntlm.negotiate()?;
        let token = if self.spnego {
            let init = NegTokenInit {
                mech_types: alloc::vec![OID_NTLM.to_vec()],
                mech_token: Some(negotiate),
                ..NegTokenInit::default()
            };
            self.mech_list = init.mech_list_der()?;
            init.encode_initial_context_token()?
        } else {
            negotiate
        };
        req.nego_tokens = Some(alloc::vec![token]);
        self.state = CsState::AwaitChallenge;
        req.encode()
    }

    /// Whether the `authInfo` message has been produced.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.state == CsState::Done
    }

    /// The `errorCode` of a server `TSRequest` that made [`CredSsp::receive`] fail, if any.
    #[must_use]
    pub fn server_error(&self) -> Option<u32> {
        self.server_error
    }

    /// The version in force after the server's first reply: the lower of the two (MS-CSSP 2.2.1
    /// says to treat a higher peer version as the one understood; taking the minimum is this
    /// crate's reading).
    #[must_use]
    pub fn negotiated_version(&self) -> u32 {
        self.negotiated
    }

    /// Feed one server `TSRequest` (DER) and get the client's reply (DER). Any error ends the
    /// exchange; the state machine does not recover.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a malformed or unexpected message, a server `errorCode` (read it
    /// with [`CredSsp::server_error`]; the client fails at once, MS-CSSP 3.1.5), a signature that
    /// does not verify or a public-key binding that does not match; [`Error::Unsupported`] for
    /// NTLM parameters this crate does not do.
    pub fn receive(&mut self, bytes: &[u8]) -> Result<Vec<u8>, Error> {
        let r = self.receive_inner(bytes);
        if r.is_err() {
            self.state = CsState::Failed;
        }
        r
    }

    fn receive_inner(&mut self, bytes: &[u8]) -> Result<Vec<u8>, Error> {
        if !matches!(
            self.state,
            CsState::AwaitChallenge | CsState::AwaitPubKeyAuth
        ) {
            return Err(Error::Invalid("CredSSP state"));
        }
        let req = TsRequest::decode(bytes)?;
        if let Some(code) = req.error_code {
            self.server_error = Some(code);
            // An acceptor may send its KRB-ERROR beside the errorCode; keep it for the caller.
            if self.state == CsState::AwaitChallenge {
                self.note_rejection(&req);
            }
            return Err(Error::Invalid("server errorCode"));
        }
        match (self.state, self.krb.is_some()) {
            (CsState::AwaitChallenge, true) => self.on_ap_rep(&req),
            (CsState::AwaitChallenge, false) => self.on_challenge(&req),
            (_, true) => self.on_pub_key_auth_kerberos(&req),
            (_, false) => self.on_pub_key_auth(&req),
        }
    }

    fn on_challenge(&mut self, req: &TsRequest) -> Result<Vec<u8>, Error> {
        self.negotiated = self.version.min(req.version);
        let tokens = req
            .nego_tokens
            .as_ref()
            .ok_or(Error::Invalid("negoTokens missing"))?;
        let [challenge] = tokens.as_slice() else {
            return Err(Error::Invalid("negoTokens count"));
        };
        let challenge = if self.spnego {
            let NegotiationToken::Resp(resp) = decode_negotiation_token(challenge)? else {
                return Err(Error::Invalid("SPNEGO reply is not NegTokenResp"));
            };
            if !matches!(
                resp.neg_state,
                Some(NegState::AcceptIncomplete | NegState::RequestMic)
            ) {
                return Err(Error::Invalid("SPNEGO negState"));
            }
            if resp
                .supported_mech
                .as_deref()
                .is_some_and(|m| m != OID_NTLM)
            {
                return Err(Error::Invalid("SPNEGO supportedMech"));
            }
            resp.response_token
                .ok_or(Error::Invalid("SPNEGO responseToken missing"))?
        } else {
            challenge.clone()
        };
        let out = self.ntlm.authenticate(&challenge, &self.inputs)?;
        let sent_flags = AuthenticateMessage::decode(&out.message)?.flags;
        let mut session = NtlmSession::new(&out.exported_session_key, sent_flags, Role::Client)?;
        let mut plain = if self.negotiated >= 5 {
            client_binding_hash(&self.nonce, &self.public_key).to_vec()
        } else {
            self.public_key.clone()
        };
        // Under SPNEGO the mechListMIC is the session's first signature and is made before
        // pubKeyAuth is sealed; the RC4 state is put back so both start from the same key state.
        let mic = self
            .spnego
            .then(|| session.sign_restoring_handle(&self.mech_list));
        let sealed = session.seal_message(&plain);
        wipe(&mut plain);
        let mut next = TsRequest::new(self.negotiated);
        let token = match mic {
            Some(mic) => NegTokenResp {
                response_token: Some(out.message),
                mech_list_mic: Some(mic.to_vec()),
                ..NegTokenResp::default()
            }
            .encode()?,
            None => out.message,
        };
        next.nego_tokens = Some(alloc::vec![token]);
        next.pub_key_auth = Some(sealed?);
        if self.negotiated >= 5 {
            next.client_nonce = Some(self.nonce);
        }
        self.session = Some(session);
        self.state = CsState::AwaitPubKeyAuth;
        next.encode()
    }

    /// The server's closing `NegTokenResp`: `accept-completed` (or no state) and a `mechListMIC`
    /// that verifies over the mechanism list we sent (RFC 4178 section 5, case c I).
    fn check_server_mic(&mut self, req: &TsRequest) -> Result<(), Error> {
        let tokens = req
            .nego_tokens
            .as_ref()
            .ok_or(Error::Invalid("SPNEGO closing token missing"))?;
        let [token] = tokens.as_slice() else {
            return Err(Error::Invalid("negoTokens count"));
        };
        let NegotiationToken::Resp(resp) = decode_negotiation_token(token)? else {
            return Err(Error::Invalid("SPNEGO reply is not NegTokenResp"));
        };
        if !matches!(resp.neg_state, None | Some(NegState::AcceptCompleted)) {
            return Err(Error::Invalid("SPNEGO negState"));
        }
        let mic: [u8; 16] = resp
            .mech_list_mic
            .as_deref()
            .ok_or(Error::Invalid("server mechListMIC missing"))?
            .try_into()
            .map_err(|_| Error::Invalid("mechListMIC length"))?;
        self.session
            .as_mut()
            .ok_or(Error::Invalid("CredSSP state"))?
            .verify_restoring_handle(&mic, &self.mech_list)
    }

    fn start_kerberos(&mut self) -> Result<Vec<u8>, Error> {
        let krb = self.krb.as_ref().ok_or(Error::Invalid("CredSSP state"))?;
        krb.config.validate()?;
        debug_assert!(
            krb.config.confounders[0] != krb.config.confounders[1],
            "KerberosConfig::confounders must be distinct random values"
        );
        let chosen = krb.config.oid;
        let mut mech_types = alloc::vec![chosen.content().to_vec(), chosen.other().to_vec()];
        if krb.ntlm_fallback {
            mech_types.push(OID_NTLM.to_vec());
        }
        let init = NegTokenInit {
            mech_types,
            mech_token: Some(gss_frame(OID_KERBEROS_V5, TOK_AP_REQ, &krb.config.ap_req)?),
            ..NegTokenInit::default()
        };
        self.mech_list = init.mech_list_der()?;
        let mut req = TsRequest::new(self.version);
        req.nego_tokens = Some(alloc::vec![init.encode_initial_context_token()?]);
        self.state = CsState::AwaitChallenge;
        req.encode()
    }

    /// The acceptor's first `NegTokenResp` under Kerberos: the AP-REP, and usually the
    /// `mechListMIC` of RFC 4178 section 5 case b. With `accept-incomplete` or `request-mic` the
    /// MIC is required; with `accept-completed` it may be absent (case b III, the preferred
    /// mechanism was chosen; MS-SPNG note 8 says older servers send none). A MIC that is present is
    /// verified; this client then answers with its own `mechListMIC` and `accept-completed`
    /// (case b I) and, in the same `TSRequest`, the sealed `pubKeyAuth` (MS-CSSP 3.1.5 step 3). With
    /// the MIC exchanged, the MIC is the first token of the context, the `pubKeyAuth` wrap the
    /// second, `authInfo` the third; with no MIC the wraps are the first and second.
    #[allow(clippy::too_many_lines)] // one linear run of the RFC 4178 section 5 cases
    fn on_ap_rep(&mut self, req: &TsRequest) -> Result<Vec<u8>, Error> {
        self.negotiated = self.version.min(req.version);
        let tokens = req
            .nego_tokens
            .as_ref()
            .ok_or(Error::Invalid("negoTokens missing"))?;
        let [token] = tokens.as_slice() else {
            return Err(Error::Invalid("negoTokens count"));
        };
        let NegotiationToken::Resp(resp) = decode_negotiation_token(token)? else {
            return Err(Error::Invalid("SPNEGO reply is not NegTokenResp"));
        };
        if resp.neg_state == Some(NegState::Reject) {
            return Err(self.on_reject(&resp));
        }
        if !matches!(
            resp.neg_state,
            Some(NegState::AcceptIncomplete | NegState::RequestMic | NegState::AcceptCompleted)
        ) {
            return Err(Error::Invalid("SPNEGO negState"));
        }
        if resp.supported_mech.as_deref() == Some(OID_NTLM) {
            return self.fall_back_to_ntlm(&resp);
        }
        let completed = resp.neg_state == Some(NegState::AcceptCompleted);
        let krb = self.krb.as_mut().ok_or(Error::Invalid("CredSSP state"))?;
        // MS-SPNG 3.2.5: an acceptor that accepts the optimistic token of the 48018 OID answers with
        // that OID; RFC 4178 Appendix C names it the legacy-Windows form. Either Kerberos OID is the
        // same mechanism here; anything else is a fallback, which is not built.
        if resp
            .supported_mech
            .as_deref()
            .is_some_and(|m| m != OID_KERBEROS_V5 && m != OID_MS_KERBEROS_V5)
        {
            return Err(Error::Unsupported("SPNEGO mechanism fallback"));
        }
        let rt = resp
            .response_token
            .ok_or(Error::Invalid("SPNEGO responseToken missing"))?;
        let g = gss_unframe(&rt)?;
        if g.mech != OID_KERBEROS_V5 && g.mech != OID_MS_KERBEROS_V5 {
            return Err(Error::Invalid("AP-REP mechanism"));
        }
        if g.tok_id == TOK_ERROR {
            krb.error = KrbError::decode(&g.message).ok();
            return Err(Error::Invalid("acceptor sent a KRB-ERROR"));
        }
        if g.tok_id != TOK_AP_REP {
            return Err(Error::Invalid("AP-REP token id"));
        }
        let cfg = &krb.config;
        let Reply::Granted(info) =
            process_ap_rep(&g.message, &cfg.session_key, cfg.ctime, cfg.cusec)?
        else {
            return Err(Error::Invalid("acceptor sent a KRB-ERROR"));
        };
        let acc_seq = info
            .seq_number
            .ok_or(Error::Invalid("AP-REP sequence number missing"))?;
        let acceptor_subkey = info.subkey.is_some();
        let key = info
            .subkey
            .or_else(|| cfg.subkey.clone())
            .unwrap_or_else(|| cfg.session_key.clone());
        let mut ctx = GssContext::new(
            key,
            true,
            acceptor_subkey,
            u64::from(cfg.seq_number),
            u64::from(acc_seq),
        )?
        .with_wrap_style(krb.style);
        // RFC 4178 section 5 case b: a MIC that is present must verify (I, II), and then ours is
        // sent back. With none, accept-completed is case III (the exchange is optional because the
        // preferred mechanism was chosen, the legacy Windows form of MS-SPNG note 8) and nothing
        // is sent and no sequence number is used; accept-incomplete and request-mic need the
        // MIC (IV).
        let mic = match resp.mech_list_mic.as_deref() {
            Some(smic) => {
                ctx.verify_mic(smic, &self.mech_list)?;
                Some(ctx.get_mic(&self.mech_list)?)
            }
            None if completed => None,
            None => return Err(Error::Invalid("server mechListMIC missing")),
        };
        let mut plain = if self.negotiated >= 5 {
            client_binding_hash(&self.nonce, &self.public_key).to_vec()
        } else {
            self.public_key.clone()
        };
        let n = ctx.wrap_confounder_len();
        let sealed = ctx.wrap(&plain, true, &cfg.confounders[0][..n]);
        wipe(&mut plain);
        let mut next = TsRequest::new(self.negotiated);
        if let Some(mic) = mic {
            next.nego_tokens = Some(alloc::vec![
                NegTokenResp {
                    neg_state: Some(NegState::AcceptCompleted),
                    mech_list_mic: Some(mic),
                    ..NegTokenResp::default()
                }
                .encode()?
            ]);
        }
        next.pub_key_auth = Some(sealed?);
        if self.negotiated >= 5 {
            next.client_nonce = Some(self.nonce);
        }
        krb.ctx = Some(ctx);
        self.state = CsState::AwaitPubKeyAuth;
        next.encode()
    }

    /// RFC 4178 4.2.2: reject ends the negotiation; a mechanism token may come with it (section
    /// 3.2 c I says it is optional), and for Kerberos it is a `KRB-ERROR`, which is kept.
    fn on_reject(&mut self, resp: &NegTokenResp) -> Error {
        let Some(krb) = self.krb.as_mut() else {
            return Error::Invalid("CredSSP state");
        };
        krb.error = resp.response_token.as_deref().and_then(krb_error_of_token);
        Error::Invalid(if krb.error.is_some() {
            "acceptor sent a KRB-ERROR"
        } else {
            "acceptor rejected the mechanism"
        })
    }

    /// Best effort: keep the `KRB-ERROR` of the first token of a rejecting `TSRequest`.
    fn note_rejection(&mut self, req: &TsRequest) {
        let Some(krb) = self.krb.as_mut() else {
            return;
        };
        let Some([token]) = req.nego_tokens.as_deref() else {
            return;
        };
        if let Ok(NegotiationToken::Resp(resp)) = decode_negotiation_token(token) {
            krb.error = resp.response_token.as_deref().and_then(krb_error_of_token);
        }
    }

    /// The acceptor chose NTLM (`supportedMech`) with no token of its own: it ignored the
    /// optimistic AP-REQ (RFC 4178 section 3.2 step c II). Send the NTLM NEGOTIATE as the first
    /// token of a `NegTokenResp`, and let `on_challenge` take it from there; the
    /// mechanism list the MIC covers is the three-entry one sent first.
    fn fall_back_to_ntlm(&mut self, resp: &NegTokenResp) -> Result<Vec<u8>, Error> {
        let krb = self.krb.as_ref().ok_or(Error::Invalid("CredSSP state"))?;
        if !krb.ntlm_fallback {
            return Err(Error::Unsupported("SPNEGO mechanism fallback"));
        }
        // Nothing of Kerberos is in play: no token, no MIC, and not an `accept-completed` that
        // would say the context is already done.
        if resp.neg_state == Some(NegState::AcceptCompleted)
            || resp.response_token.is_some()
            || resp.mech_list_mic.is_some()
        {
            return Err(Error::Invalid("SPNEGO fallback reply"));
        }
        let negotiate = self.ntlm.negotiate()?;
        let token = NegTokenResp {
            response_token: Some(negotiate),
            ..NegTokenResp::default()
        }
        .encode()?;
        let mut next = TsRequest::new(self.negotiated);
        next.nego_tokens = Some(alloc::vec![token]);
        // From here the exchange is the NTLM one under SPNEGO; the Kerberos secrets go.
        self.krb = None;
        self.state = CsState::AwaitChallenge;
        next.encode()
    }

    fn on_pub_key_auth_kerberos(&mut self, req: &TsRequest) -> Result<Vec<u8>, Error> {
        let krb = self.krb.as_mut().ok_or(Error::Invalid("CredSSP state"))?;
        let ctx = krb.ctx.as_mut().ok_or(Error::Invalid("CredSSP state"))?;
        // RFC 4178 section 5 case b I does not call for an acceptor reply after the initiator's
        // MIC; if one comes it may only complete the negotiation, and its MIC must verify.
        if let Some(tokens) = &req.nego_tokens {
            let [token] = tokens.as_slice() else {
                return Err(Error::Invalid("negoTokens count"));
            };
            let NegotiationToken::Resp(resp) = decode_negotiation_token(token)? else {
                return Err(Error::Invalid("SPNEGO reply is not NegTokenResp"));
            };
            if !matches!(resp.neg_state, None | Some(NegState::AcceptCompleted))
                || resp.response_token.is_some()
            {
                return Err(Error::Invalid("SPNEGO closing token"));
            }
            if let Some(mic) = &resp.mech_list_mic {
                ctx.verify_mic(mic, &self.mech_list)?;
            }
        }
        let sealed = req
            .pub_key_auth
            .as_deref()
            .ok_or(Error::Invalid("pubKeyAuth missing"))?;
        // MS-CSSP 2.2.1: pubKeyAuth is encrypted; an unsealed Wrap is not accepted.
        let mut got = ctx.unwrap_sealed(sealed)?;
        let expected = if self.negotiated >= 5 {
            server_binding_hash(&self.nonce, &self.public_key).to_vec()
        } else {
            try_public_key_plus_one(&self.public_key)?
        };
        let ok = ct_eq(&got, &expected);
        wipe(&mut got);
        if !ok {
            return Err(Error::Invalid("server public key binding"));
        }
        let mut creds =
            TsCredentials::from_password(&TsPasswordCreds::from_credentials(&self.credentials))?
                .encode()?;
        let n = ctx.wrap_confounder_len();
        let sealed = ctx.wrap(&creds, true, &krb.config.confounders[1][..n]);
        wipe(&mut creds);
        let mut next = TsRequest::new(self.negotiated);
        next.auth_info = Some(sealed?);
        self.state = CsState::Done;
        next.encode()
    }

    fn on_pub_key_auth(&mut self, req: &TsRequest) -> Result<Vec<u8>, Error> {
        if self.spnego {
            self.check_server_mic(req)?;
        }
        let sealed = req
            .pub_key_auth
            .as_deref()
            .ok_or(Error::Invalid("pubKeyAuth missing"))?;
        let session = self
            .session
            .as_mut()
            .ok_or(Error::Invalid("CredSSP state"))?;
        let mut got = session.unseal_message(sealed)?;
        let expected = if self.negotiated >= 5 {
            server_binding_hash(&self.nonce, &self.public_key).to_vec()
        } else {
            try_public_key_plus_one(&self.public_key)?
        };
        let diff = got.len() != expected.len()
            || got.iter().zip(&expected).fold(0u8, |a, (x, y)| a | (x ^ y)) != 0;
        wipe(&mut got);
        if diff {
            return Err(Error::Invalid("server public key binding"));
        }
        let mut creds =
            TsCredentials::from_password(&TsPasswordCreds::from_credentials(&self.credentials))?
                .encode()?;
        let sealed = session.seal_message(&creds);
        wipe(&mut creds);
        let mut next = TsRequest::new(self.negotiated);
        next.auth_info = Some(sealed?);
        self.state = CsState::Done;
        next.encode()
    }
}

// ---------------------------------------------------------------------------------------------
// CredSSP over a security context supplied by the caller (MS-CSSP 3.1.5)
// ---------------------------------------------------------------------------------------------

/// What one [`SecurityContext::step`] produced. It maps onto the result of
/// `InitializeSecurityContext`; `Debug` shows lengths only.
///
/// A token goes on the wire exactly as given, one `negoToken` of a `TSRequest`: a host using the
/// SSPI Negotiate package hands over its SPNEGO tokens, `mechListMIC` and all, and this crate adds
/// no framing of its own. An empty token in [`ContextStep::Ready`] or [`ContextStep::Complete`]
/// means there is none.
#[derive(Clone, PartialEq, Eq)]
pub enum ContextStep {
    /// Send this token and feed the server's answer to the next step. The context cannot seal yet
    /// (`SEC_I_CONTINUE_NEEDED`).
    Continue(Vec<u8>),
    /// The context can seal now and this is its last token, if any, but it still expects one token
    /// from the server, which the server's `pubKeyAuth` message must carry. This is for a mechanism
    /// that reports `SEC_I_CONTINUE_NEEDED` while it awaits the acceptor's `mechListMIC` and can
    /// already encrypt. A host that cannot establish the latter returns [`ContextStep::Continue`].
    Ready(Option<Vec<u8>>),
    /// The context is established (`SEC_E_OK`): it is not stepped again. A token, if any, is sent
    /// with `pubKeyAuth`.
    Complete(Option<Vec<u8>>),
}

impl fmt::Debug for ContextStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (name, len) = match self {
            Self::Continue(t) => ("Continue", Some(t.len())),
            Self::Ready(t) => ("Ready", t.as_ref().map(Vec::len)),
            Self::Complete(t) => ("Complete", t.as_ref().map(Vec::len)),
        };
        f.debug_tuple(name).field(&len.map(Len)).finish()
    }
}

/// A client security context that the caller owns, used by [`ContextCredSsp`]. The crate calls it
/// and does no I/O and no key handling of its own for it.
///
/// Errors are the crate [`Error`], whose payloads are `&'static str`; an implementation that has a
/// status code to report keeps it and the caller reads it through [`ContextCredSsp::context`].
///
/// # What the implementation is responsible for
///
/// The crate cannot check any of this from outside:
///
/// * naming the server (the service principal name) when it creates the tokens;
/// * asking for confidentiality, integrity, replay and sequence detection and mutual
///   authentication, and failing a step if the established context lacks them;
/// * calling `CompleteAuthToken` itself where `InitializeSecurityContext` asks for it;
/// * its own message sequence numbers. `CredSSP` has none of its own on the wire, so an SSPI host
///   passes `MessageSeqNo` 0, which the `EncryptMessage` documentation asks of an application that
///   keeps no sequence numbers.
///
/// Per message, [`ContextCredSsp`] calls [`SecurityContext::seal`] for `pubKeyAuth`, then
/// [`SecurityContext::unseal`] for the server's, then [`SecurityContext::seal`] for `authInfo`.
/// `CredSSP` uses no separate signature call: the only MIC in the exchange is SPNEGO's
/// `mechListMIC`, which is inside the mechanism's tokens.
pub trait SecurityContext {
    /// One turn of the token loop: `None` first, then each token the server sent.
    ///
    /// # Errors
    ///
    /// Whatever the mechanism refuses; the exchange ends.
    fn step(&mut self, input: Option<&[u8]>) -> Result<ContextStep, Error>;

    /// `GSS_Wrap` with confidentiality: the octets of `pubKeyAuth` or `authInfo`, which is the
    /// signature (token) followed by the encrypted data (MS-CSSP 2.2.1). With `EncryptMessage`
    /// that is the `SECBUFFER_TOKEN` contents, then the `SECBUFFER_DATA` contents, then any
    /// `SECBUFFER_PADDING`, each cut to the length the call returned.
    ///
    /// # Errors
    ///
    /// Whatever the mechanism refuses; the exchange ends.
    fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, Error>;

    /// The inverse of [`SecurityContext::seal`] for the server's `pubKeyAuth`. It must fail for a
    /// message that was not encrypted (`SECQOP_WRAP_NO_ENCRYPT`), altered or out of sequence.
    ///
    /// # Errors
    ///
    /// Whatever the mechanism refuses; the exchange ends.
    fn unseal(&mut self, sealed: &[u8]) -> Result<Vec<u8>, Error>;
}

/// What a [`ContextCredSsp`] needs from its caller besides the context.
#[derive(Debug)]
pub struct ContextCredSspConfig {
    /// Highest `CredSSP` version to offer, 2 to 6.
    pub version: u32,
    /// What `authInfo` delegates, sent after the server's `pubKeyAuth` has been verified. MS-CSSP
    /// has no form of the exchange without it. [`TsCredentials::empty_password`] is the form for a
    /// caller with no password; [`TsCredentials::from_password`] delegates one; any other
    /// structure is carried as given.
    pub credentials: TsCredentials,
    /// `SubjectPublicKey` of the server certificate seen in the TLS handshake (see
    /// [`subject_public_key`]).
    pub server_public_key: Vec<u8>,
    /// `clientNonce`, 32 random octets (used when the negotiated version is 5 or 6).
    pub client_nonce: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContextState {
    Start,
    /// A token was sent and the context cannot seal yet.
    AwaitToken,
    /// `pubKeyAuth` was sent; `closing` says the context still expects the server's token.
    AwaitPubKeyAuth {
        closing: bool,
    },
    Done,
    Failed,
}

/// `CredSSP` client over a caller-supplied [`SecurityContext`], sans I/O. Driven as [`CredSsp`] is:
/// [`ContextCredSsp::start`] yields the first `TSRequest`, each server `TSRequest` goes into
/// [`ContextCredSsp::receive`], which yields the next client `TSRequest`, until
/// [`ContextCredSsp::is_complete`].
pub struct ContextCredSsp<C> {
    context: C,
    state: ContextState,
    version: u32,
    negotiated: u32,
    /// Whether a server `TSRequest` has fixed `negotiated`.
    answered: bool,
    credentials: TsCredentials,
    public_key: Vec<u8>,
    nonce: [u8; 32],
    server_error: Option<u32>,
}

impl<C> fmt::Debug for ContextCredSsp<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContextCredSsp")
            .field("state", &self.state)
            .field("version", &self.version)
            .field("negotiated", &self.negotiated)
            .field("credentials", &self.credentials)
            .field("server_error", &self.server_error)
            .finish_non_exhaustive()
    }
}

impl<C: SecurityContext> ContextCredSsp<C> {
    /// A client in its initial state.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a version outside 2 to 6, an empty public key or one whose first
    /// octet is `0xFF`.
    pub fn new(config: ContextCredSspConfig, context: C) -> Result<Self, Error> {
        if !(2..=6).contains(&config.version) {
            return Err(Error::Invalid("CredSSP version"));
        }
        if config.server_public_key.first().is_none_or(|&b| b == 0xff) {
            return Err(Error::Invalid("server public key"));
        }
        Ok(Self {
            context,
            state: ContextState::Start,
            version: config.version,
            negotiated: config.version,
            answered: false,
            credentials: config.credentials,
            public_key: config.server_public_key,
            nonce: config.client_nonce,
            server_error: None,
        })
    }

    /// The caller's context, for what the trait does not report (a status code, the package
    /// negotiated).
    #[must_use]
    pub fn context(&self) -> &C {
        &self.context
    }

    /// Whether the `authInfo` message has been produced.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.state == ContextState::Done
    }

    /// The `errorCode` of a server `TSRequest` that made [`ContextCredSsp::receive`] fail, if any.
    #[must_use]
    pub fn server_error(&self) -> Option<u32> {
        self.server_error
    }

    /// The version in force: the offered one until the server's first reply, then the lower of the
    /// two.
    #[must_use]
    pub fn negotiated_version(&self) -> u32 {
        self.negotiated
    }

    /// The first `TSRequest`: the context's first token in `negoTokens`.
    ///
    /// # Errors
    ///
    /// The context's error; [`Error::Invalid`] when called twice, when the first token is empty or
    /// when the context does not ask for the server's answer. A context that can seal before the
    /// server has spoken has not authenticated the server, and the version of the binding is not
    /// yet known.
    pub fn start(&mut self) -> Result<Vec<u8>, Error> {
        if self.state != ContextState::Start {
            return Err(Error::Invalid("CredSSP state"));
        }
        self.state = ContextState::Failed;
        let ContextStep::Continue(token) = self.context.step(None)? else {
            return Err(Error::Invalid("context established without a server token"));
        };
        let out = self.token_request(token)?;
        self.state = ContextState::AwaitToken;
        Ok(out)
    }

    /// Feed one server `TSRequest` (DER) and get the client's reply (DER). Any error ends the
    /// exchange.
    ///
    /// # Errors
    ///
    /// The context's errors; [`Error::Invalid`] for a malformed or unexpected message, a server
    /// `errorCode` (read it with [`ContextCredSsp::server_error`]) or a public-key binding that does
    /// not match.
    pub fn receive(&mut self, bytes: &[u8]) -> Result<Vec<u8>, Error> {
        // Failed until the step succeeds, so that no error path can leave the exchange open.
        let state = core::mem::replace(&mut self.state, ContextState::Failed);
        if !matches!(
            state,
            ContextState::AwaitToken | ContextState::AwaitPubKeyAuth { .. }
        ) {
            return Err(Error::Invalid("CredSSP state"));
        }
        let req = TsRequest::decode(bytes)?;
        if let Some(code) = req.error_code {
            self.server_error = Some(code);
            return Err(Error::Invalid("server errorCode"));
        }
        if !self.answered {
            self.negotiated = self.version.min(req.version);
            self.answered = true;
        }
        match state {
            ContextState::AwaitPubKeyAuth { closing } => self.on_server_binding(&req, closing),
            _ => self.on_server_token(&req),
        }
    }

    fn token_request(&self, token: Vec<u8>) -> Result<Vec<u8>, Error> {
        if token.is_empty() {
            return Err(Error::Invalid("context produced no token"));
        }
        let mut req = TsRequest::new(self.negotiated);
        req.nego_tokens = Some(alloc::vec![token]);
        req.encode()
    }

    fn server_token(req: &TsRequest) -> Result<&[u8], Error> {
        match req.nego_tokens.as_deref() {
            Some([token]) => Ok(token),
            Some(_) => Err(Error::Invalid("negoTokens count")),
            None => Err(Error::Invalid("negoTokens missing")),
        }
    }

    fn on_server_token(&mut self, req: &TsRequest) -> Result<Vec<u8>, Error> {
        if req.pub_key_auth.is_some() {
            return Err(Error::Invalid("pubKeyAuth before the client's"));
        }
        let (token, closing) = match self.context.step(Some(Self::server_token(req)?))? {
            ContextStep::Continue(token) => {
                let out = self.token_request(token)?;
                self.state = ContextState::AwaitToken;
                return Ok(out);
            }
            ContextStep::Ready(token) => (token, true),
            ContextStep::Complete(token) => (token, false),
        };
        let mut plain = Wiped::from(if self.negotiated >= 5 {
            client_binding_hash(&self.nonce, &self.public_key).to_vec()
        } else {
            self.public_key.clone()
        });
        let mut next = TsRequest::new(self.negotiated);
        next.nego_tokens = token.filter(|t| !t.is_empty()).map(|t| alloc::vec![t]);
        next.pub_key_auth = Some(self.context.seal(&plain)?);
        wipe(&mut plain);
        if self.negotiated >= 5 {
            next.client_nonce = Some(self.nonce);
        }
        let out = next.encode()?;
        self.state = ContextState::AwaitPubKeyAuth { closing };
        Ok(out)
    }

    fn on_server_binding(&mut self, req: &TsRequest, closing: bool) -> Result<Vec<u8>, Error> {
        // A context that is complete is not stepped again (for SSPI that would ask for
        // reauthentication), so a token the server adds then is left unread.
        if closing {
            if req.nego_tokens.is_none() {
                return Err(Error::Invalid("context closing token missing"));
            }
            match self.context.step(Some(Self::server_token(req)?))? {
                ContextStep::Complete(t) if t.as_ref().is_none_or(Vec::is_empty) => {}
                _ => return Err(Error::Invalid("context not complete at the closing token")),
            }
        }
        let sealed = req
            .pub_key_auth
            .as_deref()
            .ok_or(Error::Invalid("pubKeyAuth missing"))?;
        let got = Wiped::from(self.context.unseal(sealed)?);
        let expected = if self.negotiated >= 5 {
            server_binding_hash(&self.nonce, &self.public_key).to_vec()
        } else {
            try_public_key_plus_one(&self.public_key)?
        };
        if !ct_eq(&got, &expected) {
            return Err(Error::Invalid("server public key binding"));
        }
        let plain = Wiped::from(self.credentials.encode()?);
        let mut next = TsRequest::new(self.negotiated);
        next.auth_info = Some(self.context.seal(&plain)?);
        let out = next.encode()?;
        self.state = ContextState::Done;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// MD5's table is `floor(2^32 * abs(sin(i)))` for `i` = 1 to 64 radians (RFC 1321 3.4),
    /// recomputed here in 2^-62 fixed point: `sin(1)` and `cos(1)` by Taylor series, then the
    /// angle-addition formulas one step at a time. The rounding error stays below 2^-55, far
    /// smaller than the distance of any of these values from an integer, so a mismatch is a
    /// wrong constant and not a numerical artefact.
    #[test]
    fn md5_k_is_floor_of_sine() {
        const ONE: i128 = 1 << 62;
        fn mul(a: i128, b: i128) -> i128 {
            (a * b) >> 62
        }
        // sin(1) = sum (-1)^k / (2k+1)!, cos(1) = sum (-1)^k / (2k)!.
        let (mut sin1, mut cos1) = (0i128, 0i128);
        let mut term = ONE; // 1 / n!
        let mut n = 0i128;
        while term != 0 {
            let sign = if (n / 2) % 2 == 0 { 1 } else { -1 };
            if n % 2 == 0 {
                cos1 += sign * term;
            } else {
                sin1 += sign * term;
            }
            n += 1;
            term /= n;
        }
        let (mut sin, mut cos) = (0i128, ONE);
        for (i, &k) in crypto::MD5_K.iter().enumerate() {
            (sin, cos) = (
                mul(sin, cos1) + mul(cos, sin1),
                mul(cos, cos1) - mul(sin, sin1),
            );
            let want = u32::try_from(sin.abs() >> 30).unwrap();
            assert_eq!(k, want, "MD5_K[{i}]");
        }
        // The first and last entries as the RFC prints them in its reference code.
        assert_eq!(crypto::MD5_K[0], 0xd76a_a478);
        assert_eq!(crypto::MD5_K[63], 0xeb86_d391);
    }

    /// SHA-256's constants are the first 32 bits of the fractional parts of the cube roots of the
    /// first 64 primes (RFC 6234 5.1): `floor(cbrt(p) * 2^32) mod 2^32`, which is the integer
    /// cube root of `p << 96`, low 32 bits.
    #[test]
    fn sha256_k_is_cube_root_fractions() {
        fn icbrt(n: u128) -> u128 {
            let (mut lo, mut hi) = (0u128, 1u128 << 36);
            while lo < hi {
                let mid = (lo + hi).div_ceil(2);
                if mid * mid * mid <= n {
                    lo = mid;
                } else {
                    hi = mid - 1;
                }
            }
            lo
        }
        let mut primes = alloc::vec::Vec::new();
        let mut c = 2u128;
        while primes.len() < 64 {
            if primes.iter().all(|p| c % p != 0) {
                primes.push(c);
            }
            c += 1;
        }
        for (i, p) in primes.iter().enumerate() {
            let want = u32::try_from(icbrt(p << 96) & 0xffff_ffff).unwrap();
            assert_eq!(crypto::SHA256_K[i], want, "SHA256_K[{i}] for prime {p}");
        }
    }

    /// The overwrite helpers zero what they are given. That a dropped [`Wiped`] runs them cannot be
    /// observed from safe code (the allocation is gone), so the drop is covered by construction:
    /// `Drop` calls `wipe` and nothing else.
    #[test]
    fn wipe_helpers_zero_their_buffers() {
        let mut b = [0xa5u8; 37];
        wipe(&mut b);
        assert_eq!(b, [0u8; 37]);
        let mut w = [0xdead_beefu32; 16];
        wipe_words(&mut w);
        assert_eq!(w, [0u32; 16]);
        let mut v = Wiped::from(alloc::vec![1u8, 2, 3]);
        v.push(4);
        assert_eq!(v.into_vec(), alloc::vec![1, 2, 3, 4]);
    }

    #[test]
    fn upper_unit_is_one_to_one() {
        assert_eq!(upper_unit(u16::from(b'a')), u16::from(b'A'));
        assert_eq!(
            upper_unit(0x00df),
            0x00df,
            "sharp s has no one-unit uppercase"
        );
        assert_eq!(upper_unit(0xd801), 0xd801, "a surrogate stays");
        assert_eq!(upper_unit(0x00e9), 0x00c9);
    }
}
