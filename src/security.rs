//! Standard RDP Security (MS-RDPBCGR 5.3): the server's proprietary certificate, the RSA
//! encryption of the client random, the session key derivation, RC4 encryption with the
//! 4,096-packet key update, and the non-FIPS MAC (plain and salted). See `docs/notes/security.md`
//! for the sections read, the vectors and what is not built.
//!
//! The module is sans-I/O and holds no random number generator: the caller supplies the 32-octet
//! client random. Nothing here encrypts the Enhanced RDP Security (TLS, `CredSSP`) paths.
//!
//! **FIPS (3DES-CBC)** is built: [`Des`] and [`TripleDes`] (tables extracted from FIPS 46-3 and
//! checked against the SP 800-20 known-answer tests), the key derivation ([`derive_fips_keys`],
//! [`expand_fips_key`]), the signature ([`fips_signature`]) and the packet path of MS-RDPBCGR
//! 5.3.6.2 behind [`SecurityContext::new`] with [`EncryptionMethod::Fips`]. What the text leaves
//! open is listed in `docs/notes/security.md`. A Windows Server 2025 settled two of the questions
//! (`docs/notes/live-std-security.md`, 2026-12-05): the CBC state is **chained across packets** (the fixed IV
//! starts only the first packet of a direction; the text reads as a restart per packet), and `padlen` of an aligned
//! payload may be 8 (accepted on receipt, the server also accepts 0, which this side sends). Padding octets are
//! zero for 1 to 7; their values for 8 are not checked.
//!
//! Key material never appears in `Debug` output or in an [`Error`]; it is overwritten on drop
//! (best effort: temporaries inside the hash computations are not). The big-integer arithmetic has
//! no branch or table index that depends on the bits of a private exponent, and no early exit on
//! the operands, but it is **not hardened against all side channels**: there is no blinding and no
//! CRT, multiplication time is that of the target's 64-bit multiplier, and nothing was measured on
//! hardware. The client needs only the public operation; a server using [`RsaPrivateKey`] on
//! attacker-chosen input should not rely on this code. See `docs/notes/security.md`.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::Error;
use crate::credssp::Wiped;
use crate::credssp::crypto::{Rc4, md5};
use crate::fastpath::TSFIPS_VERSION1;
use crate::info::{HeaderForm, Mac, SEC_ENCRYPT, SEC_SECURE_CHECKSUM, SecurityHeader};
use crate::redirect::SEC_REDIRECTION_PKT;

fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = 0;
    }
    core::hint::black_box(&*buf);
}

fn wipe_words(buf: &mut [u32]) {
    for w in buf.iter_mut() {
        *w = 0;
    }
    core::hint::black_box(&*buf);
}

/// Concatenation in a buffer that is overwritten when dropped: the parts are keys, key material
/// or plaintext.
fn cat(parts: &[&[u8]]) -> Wiped {
    let mut v = Wiped::with_capacity(parts.iter().map(|p| p.len()).sum());
    for p in parts {
        v.extend_from_slice(p);
    }
    v
}

// ---------------------------------------------------------------------------------------------
// SHA-1 and HMAC-SHA1 (RFC 3174 section 5 constants and initial state; RFC 2104 HMAC)
// ---------------------------------------------------------------------------------------------

/// SHA-1. The initial state and round constants are those of RFC 3174 (5 and 7.2).
#[must_use]
#[allow(clippy::many_single_char_names, clippy::unreadable_literal)]
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut m = Wiped::with_capacity(data.len() + 72);
    m.extend_from_slice(data);
    m.push(0x80);
    while m.len() % 64 != 56 {
        m.push(0);
    }
    m.extend_from_slice(&((data.len() as u64).wrapping_mul(8)).to_be_bytes());
    for block in m.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, c) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
        }
        for t in 16..80 {
            w[t] = (w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (t, wt) in w.iter().enumerate() {
            let (f, k) = match t {
                0..=19 => ((b & c) | (!b & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(*wt)
                .wrapping_add(k);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        wipe_words(&mut w);
    }
    let mut out = [0u8; 20];
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

/// HMAC with SHA-1 as the hash (RFC 2104).
#[must_use]
pub fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..20].copy_from_slice(&sha1(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Wiped::with_capacity(64 + data.len());
    inner.extend(k.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(data);
    let inner_hash = sha1(&inner);
    let mut outer = Wiped::with_capacity(84);
    outer.extend(k.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&inner_hash);
    wipe(&mut k);
    sha1(&outer)
}

// ---------------------------------------------------------------------------------------------
// Big-integer modular exponentiation (Montgomery, 32-bit limbs)
// ---------------------------------------------------------------------------------------------

/// Smallest and largest modulus, in octets (512 to 2048 bits).
const MIN_MODULUS_LEN: usize = 64;
const MAX_MODULUS_LEN: usize = 256;

fn limbs_from_le(bytes: &[u8], n: usize) -> Vec<u32> {
    let mut v = vec![0u32; n];
    for (i, b) in bytes.iter().enumerate() {
        v[i / 4] |= u32::from(*b) << (8 * (i % 4));
    }
    v
}

fn limbs_to_le(limbs: &[u32], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(limbs.len() * 4);
    for l in limbs {
        out.extend_from_slice(&l.to_le_bytes());
    }
    out.resize(len, 0);
    out
}

/// Borrow out of `a - b` for equal-length little-endian limb slices (1 when `a < b`), without a
/// data-dependent branch or early exit.
#[allow(clippy::cast_possible_truncation)]
fn limbs_borrow(a: &[u32], b: &[u32]) -> u32 {
    let mut borrow = 0u64;
    for i in 0..a.len() {
        let d = u64::from(a[i])
            .wrapping_sub(u64::from(b[i]))
            .wrapping_sub(borrow);
        borrow = (d >> 63) & 1;
    }
    borrow as u32
}

/// `a >= b` for equal-length little-endian limb slices, in time that does not depend on the values.
fn limbs_ge(a: &[u32], b: &[u32]) -> bool {
    limbs_borrow(a, b) == 0
}

#[allow(clippy::cast_possible_truncation)]
fn limbs_sub_assign(a: &mut [u32], b: &[u32]) {
    let mut borrow = 0u64;
    for i in 0..a.len() {
        let d = u64::from(a[i])
            .wrapping_sub(u64::from(b[i]))
            .wrapping_sub(borrow);
        a[i] = d as u32;
        borrow = (d >> 63) & 1;
    }
}

/// An all-ones mask when `bit` is 1, zero when it is 0.
fn mask_of(bit: u32) -> u32 {
    0u32.wrapping_sub(bit & 1)
}

/// The modulus must be odd (Montgomery) and greater than one. The top octet may be zero: the
/// specification (2.2.1.4.3.1.1.1) fixes only the octet count, not the position of the top bit.
fn modulus_usable(m: &[u8]) -> bool {
    m[0] & 1 == 1 && !(m[0] == 1 && m[1..].iter().all(|b| *b == 0))
}

struct Montgomery {
    n: Vec<u32>,
    n0inv: u32,
    r2: Vec<u32>,
}

/// Scratch space of one exponentiation, overwritten on drop.
struct Scratch {
    t: Vec<u32>,
}

impl Montgomery {
    /// `n` must be odd and greater than one.
    fn new(n: Vec<u32>) -> Self {
        let n0 = n[0];
        let mut inv = n0;
        for _ in 0..5 {
            inv = inv.wrapping_mul(2u32.wrapping_sub(n0.wrapping_mul(inv)));
        }
        let n0inv = inv.wrapping_neg();
        // R^2 mod n by 2 * 32 * s doublings of 1.
        let s = n.len();
        let mut x = vec![0u32; s];
        x[0] = 1;
        for _ in 0..(64 * s) {
            let mut carry = 0u32;
            for l in &mut x {
                let next = *l >> 31;
                *l = (*l << 1) | carry;
                carry = next;
            }
            if carry != 0 || limbs_ge(&x, &n) {
                limbs_sub_assign(&mut x, &n);
            }
        }
        Self { n, n0inv, r2: x }
    }

    /// Montgomery product `a * b / R mod n` into `out` (`out` is not `a` or `b`). `t` is scratch
    /// of `s + 2` limbs. Every loop has a fixed trip count and the final reduction always computes
    /// `t - n` and selects with a mask, so the time does not depend on the operands.
    #[allow(clippy::cast_possible_truncation, clippy::many_single_char_names)]
    fn mul_into(&self, a: &[u32], b: &[u32], t: &mut [u32], out: &mut [u32]) {
        let s = self.n.len();
        t.fill(0);
        for &bi in b {
            let mut carry = 0u64;
            for j in 0..s {
                let v = u64::from(t[j]) + u64::from(a[j]) * u64::from(bi) + carry;
                t[j] = v as u32;
                carry = v >> 32;
            }
            let v = u64::from(t[s]) + carry;
            t[s] = v as u32;
            t[s + 1] = (v >> 32) as u32;
            let m = t[0].wrapping_mul(self.n0inv);
            let v = u64::from(t[0]) + u64::from(m) * u64::from(self.n[0]);
            let mut carry = v >> 32;
            for j in 1..s {
                let v = u64::from(t[j]) + u64::from(m) * u64::from(self.n[j]) + carry;
                t[j - 1] = v as u32;
                carry = v >> 32;
            }
            let v = u64::from(t[s]) + carry;
            t[s - 1] = v as u32;
            let v = u64::from(t[s + 1]) + (v >> 32);
            t[s] = v as u32;
            t[s + 1] = 0;
        }
        // out = t - n, then keep it when t >= n (the top limb is set, or the subtraction did not
        // borrow); otherwise keep t.
        let mut borrow = 0u64;
        for j in 0..s {
            let d = u64::from(t[j])
                .wrapping_sub(u64::from(self.n[j]))
                .wrapping_sub(borrow);
            out[j] = d as u32;
            borrow = (d >> 63) & 1;
        }
        let take = mask_of(t[s] | (borrow as u32 ^ 1));
        for j in 0..s {
            out[j] = t[j] ^ ((t[j] ^ out[j]) & take);
        }
    }

    /// `base^exp mod n` with `base < n`; `exp` is little-endian. With `exp_secret` the exponent
    /// is processed in fixed 4-bit windows with a masked scan of the whole table, so neither the
    /// branches nor the memory addresses depend on its bits (only on its length); without it the
    /// exponent is public (an RSA public exponent) and plain square-and-multiply is used.
    fn pow(&self, base: &[u32], exp: &[u8], exp_secret: bool) -> Vec<u32> {
        let s = self.n.len();
        let mut sc = Scratch {
            t: vec![0u32; s + 2],
        };
        let mut one = vec![0u32; s];
        one[0] = 1;
        let mut one_m = vec![0u32; s];
        self.mul_into(&one, &self.r2, &mut sc.t, &mut one_m);
        let mut bm = vec![0u32; s];
        self.mul_into(base, &self.r2, &mut sc.t, &mut bm);
        let mut acc = one_m.clone();
        let mut tmp = vec![0u32; s];
        // Every intermediate holds a function of the secret operand (the client random under a
        // public key, the plaintext under a private one): all of them are overwritten below.
        if exp_secret {
            let mut table: Vec<Vec<u32>> = Vec::with_capacity(16);
            table.push(one_m.clone());
            table.push(bm.clone());
            for i in 2..16 {
                let mut e = vec![0u32; s];
                self.mul_into(&table[i - 1], &bm, &mut sc.t, &mut e);
                table.push(e);
            }
            for k in (0..exp.len() * 2).rev() {
                let digit = usize::from((exp[k / 2] >> (4 * (k % 2))) & 0xf);
                for _ in 0..4 {
                    self.mul_into(&acc, &acc, &mut sc.t, &mut tmp);
                    core::mem::swap(&mut acc, &mut tmp);
                }
                // Masked scan of the whole table.
                let mut sel = vec![0u32; s];
                for (i, entry) in table.iter().enumerate() {
                    let m = mask_of(u32::from(i == digit));
                    for (o, e) in sel.iter_mut().zip(entry) {
                        *o |= *e & m;
                    }
                }
                self.mul_into(&acc, &sel, &mut sc.t, &mut tmp);
                core::mem::swap(&mut acc, &mut tmp);
                wipe_words(&mut sel);
            }
            for e in &mut table {
                wipe_words(e);
            }
        } else {
            for byte in exp.iter().rev() {
                for bit in (0..8).rev() {
                    self.mul_into(&acc, &acc, &mut sc.t, &mut tmp);
                    core::mem::swap(&mut acc, &mut tmp);
                    if (byte >> bit) & 1 == 1 {
                        self.mul_into(&acc, &bm, &mut sc.t, &mut tmp);
                        core::mem::swap(&mut acc, &mut tmp);
                    }
                }
            }
        }
        let mut out = vec![0u32; s];
        self.mul_into(&acc, &one, &mut sc.t, &mut out);
        wipe_words(&mut acc);
        wipe_words(&mut tmp);
        wipe_words(&mut bm);
        wipe_words(&mut one_m);
        out
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        wipe_words(&mut self.t);
    }
}

/// Raw RSA: `input^exp mod modulus`, all little-endian. The result is `modulus.len()` octets.
/// `exp_secret` says whether `exp` is a private exponent (see [`Montgomery::pow`]).
///
/// The comparison of the operand with the modulus does not branch on the values, but whether it
/// succeeds is returned to the caller: for the public operation that is one bit about the secret
/// input, for the private operation the input is the ciphertext.
fn mod_pow(modulus: &[u8], exp: &[u8], input: &[u8], exp_secret: bool) -> Result<Vec<u8>, Error> {
    if !(MIN_MODULUS_LEN..=MAX_MODULUS_LEN).contains(&modulus.len()) {
        return Err(Error::Invalid("RSA modulus length"));
    }
    if !modulus_usable(modulus) {
        return Err(Error::Invalid("RSA modulus"));
    }
    if input.len() > modulus.len() || exp.len() > modulus.len() || exp.iter().all(|b| *b == 0) {
        return Err(Error::Invalid("RSA operand"));
    }
    let s = modulus.len().div_ceil(4);
    let n = limbs_from_le(modulus, s);
    let mut base = limbs_from_le(input, s);
    if limbs_ge(&base, &n) {
        wipe_words(&mut base);
        return Err(Error::Invalid("RSA operand not below the modulus"));
    }
    let mut r = Montgomery::new(n).pow(&base, exp, exp_secret);
    let out = limbs_to_le(&r, modulus.len());
    wipe_words(&mut base);
    wipe_words(&mut r);
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// RSA keys and the Server Proprietary Certificate (2.2.1.4.3.1.1, 2.2.1.4.3.1.1.1, 5.3.3.1)
// ---------------------------------------------------------------------------------------------

/// `RSA_PUBLIC_KEY::magic`.
pub const RSA_MAGIC: u32 = 0x3141_5352;

/// An RSA public key (modulus little-endian, exactly `bitlen / 8` octets).
#[derive(Clone, PartialEq, Eq)]
pub struct RsaPublicKey {
    modulus: Vec<u8>,
    exponent: u32,
}

impl fmt::Debug for RsaPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RsaPublicKey({} bits, e={:#x})",
            self.modulus.len() * 8,
            self.exponent
        )
    }
}

impl RsaPublicKey {
    /// Builds a key from a little-endian modulus and the public exponent.
    ///
    /// # Errors
    /// [`Error::Invalid`] when the modulus is not 64 to 256 octets, is even or is 1, or when
    /// `exponent` is below 3 or even. The 512 to 2048 bit range and the odd modulus are
    /// implementation limits (the arithmetic is Montgomery); the specification states neither, and
    /// does not require the top octet to be non-zero or the length to be a multiple of 4 octets.
    /// An even exponent is refused because RFC 8017 3.1 requires `GCD(e, lambda(n)) = 1` for a valid
    /// public key and `lambda(n)` of a product of odd primes is even, so a valid `e` is odd (this is
    /// derived from that sentence, which does not say "odd"). The upper bound `e <= n - 1` of the
    /// same section cannot fail for a 32-bit exponent and a modulus of 512 bits or more.
    /// Nothing here makes a key *safe*: a 512-bit modulus is within range and can be factored.
    pub fn new(modulus_le: &[u8], exponent: u32) -> Result<Self, Error> {
        if !(MIN_MODULUS_LEN..=MAX_MODULUS_LEN).contains(&modulus_le.len()) {
            return Err(Error::Invalid("RSA modulus length"));
        }
        if !modulus_usable(modulus_le) {
            return Err(Error::Invalid("RSA modulus"));
        }
        if exponent < 3 || exponent % 2 == 0 {
            return Err(Error::Invalid("RSA public exponent"));
        }
        Ok(Self {
            modulus: modulus_le.to_vec(),
            exponent,
        })
    }

    /// Parses an `RSA_PUBLIC_KEY` structure (the `PublicKeyBlob`).
    ///
    /// # Errors
    /// [`Error::Truncated`]; [`Error::Invalid`] for a wrong `magic`, a `keylen` other than
    /// `bitlen / 8 + 8`, a `datalen` other than `bitlen / 8 - 1`, non-zero padding, trailing
    /// octets or a `bitlen` outside 512 to 2048 or not a multiple of 8 (so that `bitlen / 8` is exact).
    pub fn from_blob(blob: &[u8]) -> Result<Self, Error> {
        if blob.len() < 20 {
            return Err(Error::Truncated);
        }
        let word = |i: usize| u32::from_le_bytes([blob[i], blob[i + 1], blob[i + 2], blob[i + 3]]);
        if word(0) != RSA_MAGIC {
            return Err(Error::Invalid("RSA public key magic"));
        }
        let keylen = word(4) as usize;
        let bitlen = word(8) as usize;
        let datalen = word(12) as usize;
        let exponent = word(16);
        if !(MIN_MODULUS_LEN * 8..=MAX_MODULUS_LEN * 8).contains(&bitlen) || bitlen % 8 != 0 {
            return Err(Error::Invalid("RSA public key bitlen"));
        }
        if keylen != bitlen / 8 + 8 || datalen != bitlen / 8 - 1 {
            return Err(Error::Invalid("RSA public key lengths"));
        }
        let rest = &blob[20..];
        if rest.len() < keylen {
            return Err(Error::Truncated);
        }
        if rest.len() > keylen {
            return Err(Error::Invalid("trailing octets after RSA public key"));
        }
        let (modulus, pad) = rest.split_at(bitlen / 8);
        if pad.iter().any(|b| *b != 0) {
            return Err(Error::Invalid("RSA public key padding"));
        }
        Self::new(modulus, exponent)
    }

    /// The little-endian modulus.
    #[must_use]
    pub fn modulus(&self) -> &[u8] {
        &self.modulus
    }

    /// The public exponent.
    #[must_use]
    pub fn exponent(&self) -> u32 {
        self.exponent
    }

    /// The modulus size in bits.
    #[must_use]
    pub fn bit_len(&self) -> usize {
        self.modulus.len() * 8
    }

    /// Raw RSA, `m^e mod n`, little-endian in and out; the result is `bit_len() / 8` octets.
    ///
    /// # Errors
    /// [`Error::Invalid`] when `input` is not smaller than the modulus.
    pub fn public_op(&self, input_le: &[u8]) -> Result<Vec<u8>, Error> {
        mod_pow(&self.modulus, &self.exponent.to_le_bytes(), input_le, false)
    }

    /// Encrypts the client random (5.3.4.1): the random is a little-endian integer, and the
    /// ciphertext is copied into a zeroed buffer of `bitlen / 8 + 8` octets.
    ///
    /// # Errors
    /// [`Error::Invalid`] when the random is not smaller than the modulus.
    pub fn encrypt_client_random(&self, random: &[u8; 32]) -> Result<Vec<u8>, Error> {
        let mut out = self.public_op(random)?;
        out.resize(self.modulus.len() + 8, 0);
        Ok(out)
    }

    /// The Security Exchange PDU (2.2.1.10) carrying the encrypted client random. The 8 octets
    /// of rear padding are added by [`crate::info::SecurityExchange::encode`].
    ///
    /// # Errors
    /// As [`RsaPublicKey::encrypt_client_random`].
    pub fn security_exchange(
        &self,
        random: &[u8; 32],
        license_encrypt: bool,
    ) -> Result<crate::info::SecurityExchange, Error> {
        let mut c = self.encrypt_client_random(random)?;
        c.truncate(self.modulus.len());
        Ok(crate::info::SecurityExchange {
            license_encrypt,
            encrypted_client_random: c,
        })
    }
}

/// An RSA private key, for a server or for tests. `Debug` shows only the size.
pub struct RsaPrivateKey {
    modulus: Vec<u8>,
    exponent: Vec<u8>,
}

impl fmt::Debug for RsaPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RsaPrivateKey({} bits, <redacted>)",
            self.modulus.len() * 8
        )
    }
}

impl Drop for RsaPrivateKey {
    fn drop(&mut self) {
        wipe(&mut self.exponent);
    }
}

impl RsaPrivateKey {
    /// Builds a key from a little-endian modulus and private exponent.
    ///
    /// # Errors
    /// [`Error::Invalid`] on a modulus [`RsaPublicKey::new`] would refuse or an exponent that is
    /// zero or longer than the modulus.
    pub fn new(modulus_le: &[u8], private_exponent_le: &[u8]) -> Result<Self, Error> {
        RsaPublicKey::new(modulus_le, 3)?;
        if private_exponent_le.len() > modulus_le.len()
            || private_exponent_le.iter().all(|b| *b == 0)
        {
            return Err(Error::Invalid("RSA private exponent"));
        }
        Ok(Self {
            modulus: modulus_le.to_vec(),
            exponent: private_exponent_le.to_vec(),
        })
    }

    /// Raw RSA, `c^d mod n` (also the signing operation of 5.3.3.1.2), little-endian.
    ///
    /// # Errors
    /// [`Error::Invalid`] when `input` is not smaller than the modulus.
    pub fn private_op(&self, input_le: &[u8]) -> Result<Vec<u8>, Error> {
        mod_pow(&self.modulus, &self.exponent, input_le, true)
    }

    /// Decrypts a Security Exchange buffer (5.3.4.2) of `bitlen / 8 + 8` octets (or the
    /// `bitlen / 8` octets without the padding) to the 32-octet client random.
    ///
    /// # Errors
    /// One undifferentiated [`Error::Invalid`] for every failure (a wrong length, non-zero
    /// padding, an operand not below the modulus, a plaintext wider than 32 octets), so the
    /// error does not tell a peer which check failed. The plaintext tail is checked without an
    /// early exit. That a plaintext wider than 32 octets is refused at all still tells the peer
    /// one bit; the format requires it.
    pub fn decrypt_client_random(&self, buf: &[u8]) -> Result<[u8; 32], Error> {
        const FAIL: Error = Error::Invalid("client random");
        let n = self.modulus.len();
        let (ct, pad_acc) = if buf.len() == n + 8 {
            (&buf[..n], buf[n..].iter().fold(0u8, |a, b| a | *b))
        } else if buf.len() == n {
            (buf, 0u8)
        } else {
            return Err(FAIL);
        };
        let Ok(mut pt) = self.private_op(ct) else {
            return Err(FAIL);
        };
        let tail = pt[32..].iter().fold(0u8, |a, b| a | *b);
        let mut r = [0u8; 32];
        r.copy_from_slice(&pt[..32]);
        wipe(&mut pt);
        if pad_acc | tail != 0 {
            wipe(&mut r);
            return Err(FAIL);
        }
        Ok(r)
    }
}

/// The modulus of the Terminal Services signing key (5.3.3.1.1), little-endian as listed there.
const TS_SIGNING_MODULUS: [u8; 64] = [
    0x3d, 0x3a, 0x5e, 0xbd, 0x72, 0x43, 0x3e, 0xc9, 0x4d, 0xbb, 0xc1, 0x1e, 0x4a, 0xba, 0x5f, 0xcb,
    0x3e, 0x88, 0x20, 0x87, 0xef, 0xf5, 0xc1, 0xe2, 0xd7, 0xb7, 0x6b, 0x9a, 0xf2, 0x52, 0x45, 0x95,
    0xce, 0x63, 0x65, 0x6b, 0x58, 0x3a, 0xfe, 0xef, 0x7c, 0xe7, 0xbf, 0xfe, 0x3d, 0xf6, 0x5c, 0x7d,
    0x6c, 0x5e, 0x06, 0x09, 0x1a, 0xf5, 0x61, 0xbb, 0x20, 0x93, 0x09, 0x5f, 0x05, 0x6d, 0xea, 0x87,
];

/// The public exponent of the Terminal Services signing key, as the four little-endian octets
/// 5.3.3.1.1 lists (`5b 7b 88 c0`).
const TS_SIGNING_EXPONENT: [u8; 4] = [0x5b, 0x7b, 0x88, 0xc0];

/// The Terminal Services public signing key (5.3.3.1.1).
///
/// # Panics
/// Never: the constants are a valid key (a test checks it).
#[must_use]
pub fn terminal_services_signing_key() -> RsaPublicKey {
    RsaPublicKey::new(&TS_SIGNING_MODULUS, u32::from_le_bytes(TS_SIGNING_EXPONENT))
        .expect("constant key is valid")
}

/// `CERT_CHAIN_VERSION_1`.
pub const CERT_CHAIN_VERSION_1: u32 = 1;
/// `CERT_CHAIN_VERSION_2`.
pub const CERT_CHAIN_VERSION_2: u32 = 2;
/// `SIGNATURE_ALG_RSA` and `KEY_EXCHANGE_ALG_RSA`.
pub const ALG_RSA: u32 = 1;
/// `BB_RSA_KEY_BLOB`.
pub const BB_RSA_KEY_BLOB: u16 = 6;
/// `BB_RSA_SIGNATURE_BLOB`.
pub const BB_RSA_SIGNATURE_BLOB: u16 = 8;

/// A parsed `PROPRIETARYSERVERCERTIFICATE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProprietaryCertificate {
    /// The `t` bit of `dwVersion` (bit 31): the certificate was temporarily issued.
    pub temporary: bool,
    /// The server's public key.
    pub public_key: RsaPublicKey,
    signature: Vec<u8>,
    signed_part: Vec<u8>,
}

impl ProprietaryCertificate {
    /// Parses the `certData` of a `SERVER_CERTIFICATE` (the whole `serverCertificate` field).
    ///
    /// # Errors
    /// [`Error::Unsupported`] for an X.509 chain (`CERT_CHAIN_VERSION_2`); [`Error::Truncated`];
    /// [`Error::Invalid`] for wrong algorithm identifiers or blob types, a bad key blob, a
    /// signature blob that is empty or has non-zero octets past the 64th, or trailing octets.
    pub fn parse(buf: &[u8]) -> Result<Self, Error> {
        fn u16_at(b: &[u8], i: usize) -> Result<u16, Error> {
            b.get(i..i + 2)
                .map(|x| u16::from_le_bytes([x[0], x[1]]))
                .ok_or(Error::Truncated)
        }
        fn u32_at(b: &[u8], i: usize) -> Result<u32, Error> {
            b.get(i..i + 4)
                .map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
                .ok_or(Error::Truncated)
        }
        let dw_version = u32_at(buf, 0)?;
        match dw_version & 0x7fff_ffff {
            CERT_CHAIN_VERSION_1 => {}
            CERT_CHAIN_VERSION_2 => return Err(Error::Unsupported("X.509 certificate chain")),
            _ => return Err(Error::Invalid("certificate version")),
        }
        if u32_at(buf, 4)? != ALG_RSA || u32_at(buf, 8)? != ALG_RSA {
            return Err(Error::Invalid("certificate algorithm identifier"));
        }
        if u16_at(buf, 12)? != BB_RSA_KEY_BLOB {
            return Err(Error::Invalid("public key blob type"));
        }
        let key_len = usize::from(u16_at(buf, 14)?);
        let key_end = 16 + key_len;
        let blob = buf.get(16..key_end).ok_or(Error::Truncated)?;
        let public_key = RsaPublicKey::from_blob(blob)?;
        if u16_at(buf, key_end)? != BB_RSA_SIGNATURE_BLOB {
            return Err(Error::Invalid("signature blob type"));
        }
        let sig_len = usize::from(u16_at(buf, key_end + 2)?);
        let sig = buf
            .get(key_end + 4..key_end + 4 + sig_len)
            .ok_or(Error::Truncated)?;
        if key_end + 4 + sig_len != buf.len() {
            return Err(Error::Invalid("trailing octets after certificate"));
        }
        // The text gives no signature length: it is "the signature bytes as an unsigned
        // little-endian integer", made with a 64-octet key. The 4.1.4 sample is 72 octets (8 of
        // zero padding); 64 octets, or any length whose octets past the 64th are zero, are the
        // same integer.
        if sig.is_empty() || sig.iter().skip(MIN_MODULUS_LEN).any(|b| *b != 0) {
            return Err(Error::Invalid("signature blob"));
        }
        Ok(Self {
            temporary: dw_version >> 31 == 1,
            public_key,
            signature: sig[..sig.len().min(MIN_MODULUS_LEN)].to_vec(),
            signed_part: buf[..key_end].to_vec(),
        })
    }

    /// Verifies the signature with the Terminal Services public key (5.3.3.1.3): the signature
    /// decrypted must hold the MD5 of the first six fields, a zero octet, 45 octets of 0xff and
    /// a final 0x01, in 63 octets.
    ///
    /// # Errors
    /// [`Error::Invalid`] when the signature does not verify.
    pub fn verify_signature(&self) -> Result<(), Error> {
        let m = terminal_services_signing_key().public_op(&self.signature)?;
        let hash = md5(&self.signed_part);
        let ok = m[..16] == hash
            && m[16] == 0
            && m[17..62].iter().all(|b| *b == 0xff)
            && m[62] == 0x01
            && m[63] == 0;
        if ok {
            Ok(())
        } else {
            Err(Error::Invalid("proprietary certificate signature"))
        }
    }
}

/// Builds the 63-octet value 5.3.3.1.2 signs: the MD5 of the first six fields, then the fixed
/// fill. Signing is `private_op` of the Terminal Services private key, which is not held here.
#[must_use]
pub fn certificate_signing_block(signed_part: &[u8]) -> [u8; 63] {
    let mut b = [0xffu8; 63];
    b[..16].copy_from_slice(&md5(signed_part));
    b[16] = 0x00;
    b[62] = 0x01;
    b
}

// ---------------------------------------------------------------------------------------------
// Encryption methods and session key derivation (2.2.1.4.3, 5.3.5)
// ---------------------------------------------------------------------------------------------

/// `encryptionMethod` of the Server Security Data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptionMethod {
    /// `ENCRYPTION_METHOD_40BIT` (0x01).
    Bit40,
    /// `ENCRYPTION_METHOD_128BIT` (0x02).
    Bit128,
    /// `ENCRYPTION_METHOD_56BIT` (0x08).
    Bit56,
    /// `ENCRYPTION_METHOD_FIPS` (0x10).
    Fips,
}

impl EncryptionMethod {
    /// Maps the wire value; `None` for 0 (no encryption) and unknown values.
    #[must_use]
    pub fn from_u32(v: u32) -> Option<Self> {
        match v {
            0x01 => Some(Self::Bit40),
            0x02 => Some(Self::Bit128),
            0x08 => Some(Self::Bit56),
            0x10 => Some(Self::Fips),
            _ => None,
        }
    }

    /// The wire value.
    #[must_use]
    pub fn to_u32(self) -> u32 {
        match self {
            Self::Bit40 => 0x01,
            Self::Bit128 => 0x02,
            Self::Bit56 => 0x08,
            Self::Fips => 0x10,
        }
    }

    /// RC4 key length in octets (Table 1 of 5.3.5.1): 8 for 40 and 56 bits, 16 for 128.
    fn rc4_key_len(self) -> usize {
        if self == Self::Bit128 { 16 } else { 8 }
    }

    /// Applies the Table 1 salt to a 128-bit key (`First64Bits` first, then the salt).
    fn reduce(self, key128: &[u8]) -> Vec<u8> {
        match self {
            Self::Bit128 => key128[..16].to_vec(),
            Self::Bit56 => cat(&[&[0xD1], &key128[1..8]]).into_vec(),
            _ => cat(&[&[0xD1, 0x26, 0x9E], &key128[3..8]]).into_vec(),
        }
    }
}

/// The three keys of 5.3.5.1 at their initial value. `Debug` is redacted; dropped keys are
/// overwritten.
pub struct SessionKeys {
    mac: Vec<u8>,
    client_to_server: Vec<u8>,
    server_to_client: Vec<u8>,
}

impl fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionKeys(<redacted>)")
    }
}

impl Drop for SessionKeys {
    fn drop(&mut self) {
        wipe(&mut self.mac);
        wipe(&mut self.client_to_server);
        wipe(&mut self.server_to_client);
    }
}

impl SessionKeys {
    /// The MAC key: 16 octets for 128-bit, 8 for 40 and 56-bit.
    #[must_use]
    pub fn mac_key(&self) -> &[u8] {
        &self.mac
    }

    /// The initial key of the client-to-server stream (the client's encryption key).
    #[must_use]
    pub fn client_to_server_key(&self) -> &[u8] {
        &self.client_to_server
    }

    /// The initial key of the server-to-client stream (the server's encryption key).
    #[must_use]
    pub fn server_to_client_key(&self) -> &[u8] {
        &self.server_to_client
    }
}

/// `SaltedHash(S, I) = MD5(S + SHA(I + S + ClientRandom + ServerRandom))`.
fn salted_hash(s: &[u8], i: &[u8], cr: &[u8; 32], sr: &[u8; 32]) -> [u8; 16] {
    let mut inner = sha1(&cat(&[i, s, cr, sr]));
    let out = md5(&cat(&[s, &inner]));
    wipe(&mut inner);
    out
}

/// Derives the initial session keys (5.3.5.1).
///
/// # Errors
/// [`Error::Unsupported`] for [`EncryptionMethod::Fips`] (use [`derive_fips_keys`]).
pub fn derive_session_keys(
    method: EncryptionMethod,
    client_random: &[u8; 32],
    server_random: &[u8; 32],
) -> Result<SessionKeys, Error> {
    if method == EncryptionMethod::Fips {
        return Err(Error::Unsupported(
            "FIPS session keys through derive_session_keys",
        ));
    }
    let (cr, sr) = (client_random, server_random);
    let pre = cat(&[&cr[..24], &sr[..24]]);
    let mut master = Wiped::with_capacity(48);
    for i in [&[0x41u8][..], &[0x42; 2], &[0x43; 3]] {
        let mut h = salted_hash(&pre, i, cr, sr);
        master.extend_from_slice(&h);
        wipe(&mut h);
    }
    let mut blob = Wiped::with_capacity(48);
    for i in [&[0x58u8][..], &[0x59; 2], &[0x5A; 3]] {
        let mut h = salted_hash(&master, i, cr, sr);
        blob.extend_from_slice(&h);
        wipe(&mut h);
    }
    let final_hash = |k: &[u8]| md5(&cat(&[k, cr, sr]));
    let mut second = final_hash(&blob[16..32]);
    let mut third = final_hash(&blob[32..48]);
    let keys = SessionKeys {
        mac: method.reduce(&blob[..16]),
        client_to_server: method.reduce(&third),
        server_to_client: method.reduce(&second),
    };
    wipe(&mut second);
    wipe(&mut third);
    Ok(keys)
}

// ---------------------------------------------------------------------------------------------
// MAC (5.3.6.1, 5.3.6.1.1) and the FIPS pieces (5.3.5.2, 5.3.6.2)
// ---------------------------------------------------------------------------------------------

/// The non-FIPS `MACSignature`: the first 8 octets of
/// `MD5(MACKey + Pad2 + SHA(MACKey + Pad1 + DataLength + Data [+ EncryptionCount]))`. Pass the
/// count for the salted form (`SEC_SECURE_CHECKSUM`).
///
/// # Errors
/// [`Error::TooLong`] when `data` does not fit the 32-bit `DataLength`.
pub fn mac_signature(
    mac_key: &[u8],
    data: &[u8],
    encryption_count: Option<u32>,
) -> Result<[u8; 8], Error> {
    let len = u32::try_from(data.len()).map_err(|_| Error::TooLong("data to sign"))?;
    let count = encryption_count.map(u32::to_le_bytes);
    let mut sha = sha1(&cat(&[
        mac_key,
        &[0x36; 40],
        &len.to_le_bytes(),
        data,
        count.as_ref().map_or(&[][..], |c| &c[..]),
    ]));
    let full = md5(&cat(&[mac_key, &[0x5c; 48], &sha]));
    wipe(&mut sha);
    let mut out = [0u8; 8];
    out.copy_from_slice(&full[..8]);
    Ok(out)
}

/// The FIPS `MACSignature`: the first 8 octets of `HMAC(HMACKey, Data + EncryptionCount)`
/// (5.3.6.2), with SHA-1 as the hash.
#[must_use]
pub fn fips_signature(hmac_key: &[u8; 20], data: &[u8], encryption_count: u32) -> [u8; 8] {
    let full = hmac_sha1(hmac_key, &cat(&[data, &encryption_count.to_le_bytes()]));
    let mut out = [0u8; 8];
    out.copy_from_slice(&full[..8]);
    out
}

/// Expands a 21-octet (168-bit) key to 24 octets (192 bits) by adding a zero bit after every
/// seventh bit, then forces odd parity in every octet (5.3.5.2).
#[must_use]
pub fn expand_fips_key(key168: &[u8; 21]) -> [u8; 24] {
    let mut bits = [0u8; 168];
    for (i, b) in key168.iter().enumerate() {
        let r = b.reverse_bits();
        for j in 0..8 {
            bits[i * 8 + j] = (r >> (7 - j)) & 1;
        }
    }
    let mut out = [0u8; 24];
    for (g, group) in bits.chunks_exact(7).enumerate() {
        let mut byte = 0u8;
        for (j, bit) in group.iter().enumerate() {
            byte |= bit << (7 - j);
        }
        // the eighth bit of the group is the inserted zero.
        let mut v = byte.reverse_bits();
        if v.count_ones() % 2 == 0 {
            v ^= 1;
        }
        out[g] = v;
    }
    out
}

/// The FIPS keys of 5.3.5.2. `Debug` is redacted.
pub struct FipsKeys {
    /// Triple DES key of the client-to-server stream (client encrypt, server decrypt).
    pub client_to_server: [u8; 24],
    /// Triple DES key of the server-to-client stream (server encrypt, client decrypt).
    pub server_to_client: [u8; 24],
    /// The HMAC-SHA1 key.
    pub hmac: [u8; 20],
}

impl fmt::Debug for FipsKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FipsKeys(<redacted>)")
    }
}

impl Drop for FipsKeys {
    fn drop(&mut self) {
        wipe(&mut self.client_to_server);
        wipe(&mut self.server_to_client);
        wipe(&mut self.hmac);
    }
}

/// Derives the FIPS keys from the two randoms (5.3.5.2). The 3DES cipher itself is not built.
#[must_use]
pub fn derive_fips_keys(client_random: &[u8; 32], server_random: &[u8; 32]) -> FipsKeys {
    // Client encrypt = server decrypt = SHA(Last128(CR) + Last128(SR)); client decrypt = server
    // encrypt = SHA(First128(CR) + First128(SR)).
    let mut last = sha1(&cat(&[&client_random[16..], &server_random[16..]]));
    let mut first = sha1(&cat(&[&client_random[..16], &server_random[..16]]));
    let expand = |t: &[u8; 20]| {
        let mut k = [0u8; 21];
        k[..20].copy_from_slice(t);
        k[20] = t[0];
        expand_fips_key(&k)
    };
    let keys = FipsKeys {
        client_to_server: expand(&last),
        server_to_client: expand(&first),
        hmac: sha1(&cat(&[&first, &last])),
    };
    wipe(&mut last);
    wipe(&mut first);
    keys
}

// ---------------------------------------------------------------------------------------------
// DES and Triple DES (FIPS 46-3; SP 800-20 for the known-answer tests)
// ---------------------------------------------------------------------------------------------
//
// The tables below were extracted by a script from the text of FIPS 46-3 (`pdftotext -raw` of the
// archived publication under `D:\reference\nist\corpus`), checked for shape by the script (IP, IP-1,
// P and PC-1 are permutations, every row of every S-box holds 0..15, IP-1 is the inverse of IP) and
// then by the SP 800-20 known-answer tests in `tests/security.rs`. Bit 1 of a block is the most
// significant bit of its first octet (FIPS 46-3 footnote 1). The extraction script is
// `tools/provenance/fips46_3_des_tables.py` (its `--check` mode compares these tables).

const IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61,
    53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];
const FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];
const E: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18,
    19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];
const P: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19,
    13, 30, 6, 22, 11, 4, 25,
];
const PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60,
    52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
];
const PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52,
    31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];
const SHIFTS: [u8; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];
const SBOX: [[u8; 64]; 8] = [
    [
        14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12,
        11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9,
        1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
    ],
    [
        15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1,
        10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15,
        4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
    ],
    [
        10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5,
        14, 12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6,
        9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
    ],
    [
        7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2,
        12, 1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1,
        13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
    ],
    [
        2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15,
        10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14,
        2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
    ],
    [
        12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13,
        14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5,
        15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
    ],
    [
        4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5,
        12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4,
        10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
    ],
    [
        13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6,
        11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10,
        8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
    ],
];

/// Selects `table.len()` bits of the `in_bits`-bit value `v`: output bit `i` (counted from the left)
/// is input bit `table[i]` (counted from the left, starting at 1).
fn permute(v: u64, in_bits: u32, table: &[u8]) -> u64 {
    let mut out = 0u64;
    for &t in table {
        out = (out << 1) | ((v >> (in_bits - u32::from(t))) & 1);
    }
    out
}

/// The cipher function f(R, K) of FIPS 46-3 (6) and (7).
#[allow(clippy::cast_possible_truncation)] // a 32-entry permutation yields 32 bits
fn des_f(r: u32, k: u64) -> u32 {
    let x = permute(u64::from(r), 32, &E) ^ k;
    let mut s = 0u32;
    for (i, sbox) in SBOX.iter().enumerate() {
        let six = ((x >> (42 - 6 * i)) & 0x3f) as usize;
        let row = ((six >> 4) & 2) | (six & 1);
        let col = (six >> 1) & 0xf;
        s = (s << 4) | u32::from(sbox[row * 16 + col]);
    }
    // `permute` returns 32 significant bits for a 32-entry table.
    permute(u64::from(s), 32, &P) as u32
}

/// Single DES with a precomputed key schedule. Parity bits of the key are ignored (PC-1 drops
/// them). The schedule is overwritten on drop and `Debug` is redacted.
pub struct Des {
    subkeys: [u64; 16],
}

impl fmt::Debug for Des {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Des(<redacted>)")
    }
}

impl Drop for Des {
    fn drop(&mut self) {
        self.subkeys.fill(0);
        core::hint::black_box(&self.subkeys);
    }
}

impl Des {
    /// Runs the key schedule (PC-1, the left-shift schedule, PC-2) on a 64-bit key.
    #[must_use]
    pub fn new(key: &[u8; 8]) -> Self {
        let cd = permute(u64::from_be_bytes(*key), 64, &PC1);
        let mask = (1u64 << 28) - 1;
        let (mut c, mut d) = ((cd >> 28) & mask, cd & mask);
        let mut subkeys = [0u64; 16];
        for (n, sk) in subkeys.iter_mut().enumerate() {
            let s = u32::from(SHIFTS[n]);
            c = ((c << s) | (c >> (28 - s))) & mask;
            d = ((d << s) | (d >> (28 - s))) & mask;
            *sk = permute((c << 28) | d, 56, &PC2);
        }
        Self { subkeys }
    }

    #[allow(clippy::cast_possible_truncation)] // the halves of a 64-bit value
    fn crypt(&self, block: [u8; 8], decrypt: bool) -> [u8; 8] {
        let v = permute(u64::from_be_bytes(block), 64, &IP);
        let (mut l, mut r) = ((v >> 32) as u32, v as u32);
        for n in 0..16 {
            let k = self.subkeys[if decrypt { 15 - n } else { n }];
            (l, r) = (r, l ^ des_f(r, k));
        }
        // The preoutput is R16 L16.
        let pre = (u64::from(r) << 32) | u64::from(l);
        permute(pre, 64, &FP).to_be_bytes()
    }

    /// Encrypts one 8-octet block.
    #[must_use]
    pub fn encrypt_block(&self, block: [u8; 8]) -> [u8; 8] {
        self.crypt(block, false)
    }

    /// Decrypts one 8-octet block.
    #[must_use]
    pub fn decrypt_block(&self, block: [u8; 8]) -> [u8; 8] {
        self.crypt(block, true)
    }
}

/// Triple DES in the EDE form of FIPS 46-3 (TDEA): `O = E_K3(D_K2(E_K1(I)))`, with three keys
/// (keying option 1). `Debug` is redacted and the schedules are overwritten on drop.
#[derive(Debug)]
pub struct TripleDes {
    k1: Des,
    k2: Des,
    k3: Des,
}

impl TripleDes {
    /// `key` is K1, K2 and K3 in that order, 8 octets each. Parity bits are ignored.
    #[must_use]
    pub fn new(key: &[u8; 24]) -> Self {
        let part = |i: usize| -> [u8; 8] {
            let mut k = [0u8; 8];
            k.copy_from_slice(&key[i * 8..i * 8 + 8]);
            k
        };
        Self {
            k1: Des::new(&part(0)),
            k2: Des::new(&part(1)),
            k3: Des::new(&part(2)),
        }
    }

    /// The TDEA encryption operation on one block.
    #[must_use]
    pub fn encrypt_block(&self, block: [u8; 8]) -> [u8; 8] {
        self.k3
            .encrypt_block(self.k2.decrypt_block(self.k1.encrypt_block(block)))
    }

    /// The TDEA decryption operation on one block: `O = D_K1(E_K2(D_K3(I)))`.
    #[must_use]
    pub fn decrypt_block(&self, block: [u8; 8]) -> [u8; 8] {
        self.k1
            .decrypt_block(self.k2.encrypt_block(self.k3.decrypt_block(block)))
    }

    /// TCBC encryption: each plaintext block is exclusive-ored with the previous ciphertext block (the IV
    /// for the first) before the TDEA operation. `data` must be a multiple of 8 octets.
    ///
    /// # Errors
    /// [`Error::Invalid`] when `data` is not a multiple of 8 octets.
    pub fn cbc_encrypt(&self, iv: [u8; 8], data: &[u8]) -> Result<Vec<u8>, Error> {
        if data.len() % 8 != 0 {
            return Err(Error::Invalid(
                "Triple DES CBC input is not a multiple of 8",
            ));
        }
        let mut prev = iv;
        let mut out = Vec::with_capacity(data.len());
        for chunk in data.chunks_exact(8) {
            let mut b = [0u8; 8];
            for (i, o) in b.iter_mut().enumerate() {
                *o = chunk[i] ^ prev[i];
            }
            prev = self.encrypt_block(b);
            out.extend_from_slice(&prev);
        }
        Ok(out)
    }

    /// TCBC decryption; the inverse of [`TripleDes::cbc_encrypt`].
    ///
    /// # Errors
    /// [`Error::Invalid`] when `data` is not a multiple of 8 octets.
    pub fn cbc_decrypt(&self, iv: [u8; 8], data: &[u8]) -> Result<Vec<u8>, Error> {
        let mut out = Vec::with_capacity(data.len());
        self.cbc_decrypt_into(iv, data, &mut out)?;
        Ok(out)
    }

    /// As [`TripleDes::cbc_decrypt`], appending to `out` (the packet path passes a buffer that is
    /// overwritten when dropped).
    fn cbc_decrypt_into(&self, iv: [u8; 8], data: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        if data.len() % 8 != 0 {
            return Err(Error::Invalid(
                "Triple DES CBC input is not a multiple of 8",
            ));
        }
        let mut prev = iv;
        for chunk in data.chunks_exact(8) {
            let mut c = [0u8; 8];
            c.copy_from_slice(chunk);
            let mut p = self.decrypt_block(c);
            for (i, o) in p.iter_mut().enumerate() {
                *o ^= prev[i];
            }
            out.extend_from_slice(&p);
            wipe(&mut p);
            prev = c;
        }
        Ok(())
    }
}

/// The Triple DES initial vector of MS-RDPBCGR 5.3.6.2, configured before every encryption or
/// decryption operation.
pub const FIPS_IV: [u8; 8] = [0x12, 0x34, 0x56, 0x78, 0x90, 0xAB, 0xCD, 0xEF];

// ---------------------------------------------------------------------------------------------
// The security context (5.3.6.1, 5.3.7.1)
// ---------------------------------------------------------------------------------------------

/// Packets after which a stream's key is replaced (5.3.7.1).
pub const KEY_UPDATE_INTERVAL: u32 = 4096;

/// Which end of the connection this context is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Encrypts with the client-to-server key.
    Client,
    /// Encrypts with the server-to-client key.
    Server,
}

struct Stream {
    initial: Vec<u8>,
    current: Vec<u8>,
    rc4: Rc4,
    /// Packets since the last key update. Under FIPS there is no key update (MS-RDPBCGR 5.3.7),
    /// so it is never reset and never consulted there: it saturates at `u32::MAX` instead of
    /// overflowing after 2^32 packets (a panic in a debug build).
    used: u32,
    /// Cumulative count of packets, the `EncryptionCount` of the salted MAC under
    /// [`SaltedCountMode::Cumulative`].
    total: u32,
    /// Count of the packets whose MAC was salted, the `EncryptionCount` under
    /// [`SaltedCountMode::SaltedOnly`].
    salted_total: u32,
}

impl Drop for Stream {
    fn drop(&mut self) {
        wipe(&mut self.initial);
        wipe(&mut self.current);
    }
}

impl Stream {
    fn new(key: &[u8]) -> Self {
        let rc4 = Rc4::new(key);
        Self {
            initial: key.to_vec(),
            current: key.to_vec(),
            rc4,
            used: 0,
            total: 0,
            salted_total: 0,
        }
    }

    /// 5.3.7.1: derive the new key from the initial and the current key and restart RC4.
    fn update(&mut self, method: EncryptionMethod) {
        let n = method.rc4_key_len();
        let init = &self.initial[..n];
        let cur = &self.current[..n];
        let mut sha = sha1(&cat(&[init, &[0x36; 40], cur]));
        let mut temp = md5(&cat(&[init, &[0x5c; 48], &sha]));
        let new = if method == EncryptionMethod::Bit128 {
            Rc4::new(&temp).apply(&temp)
        } else {
            let mut pre = Rc4::new(&temp[..8]).apply(&temp[..8]);
            let reduced = method.reduce(&pre);
            wipe(&mut pre);
            reduced
        };
        wipe(&mut sha);
        wipe(&mut temp);
        self.rc4 = Rc4::new(&new);
        wipe(&mut self.current);
        self.current = new;
        self.used = 0;
    }

    fn advance(&mut self, method: EncryptionMethod, salted: bool) {
        self.used = self.used.saturating_add(1);
        self.total = self.total.wrapping_add(1);
        if salted {
            self.salted_total = self.salted_total.wrapping_add(1);
        }
        // 5.3.7: no key update under FIPS.
        if self.used >= KEY_UPDATE_INTERVAL && method != EncryptionMethod::Fips {
            self.update(method);
        }
    }
}

/// What the `EncryptionCount` of the salted MAC (MS-RDPBCGR 5.3.6.1.1) counts. The text calls it
/// cumulative but does not say whether packets with the plain MAC are counted, and a real server
/// settles the question; see `docs/notes/security.md`. The mode applies to both directions and is
/// set with [`SecurityContext::set_salted_count_mode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SaltedCountMode {
    /// Every packet sent (or received) in the direction counts, whichever MAC form it carried.
    /// The default, and this crate's reading since the first version.
    #[default]
    Cumulative,
    /// Only packets whose MAC was salted (`SEC_SECURE_CHECKSUM`) count, so the first salted packet
    /// carries zero however many plain ones came before it.
    SaltedOnly,
}

/// An established Standard RDP Security session (non-FIPS). One value per connection and end;
/// it holds the RC4 states, so packets must be passed in wire order, and a failed
/// [`SecurityContext::unprotect`] leaves the stream out of step: drop the connection.
pub struct SecurityContext {
    method: EncryptionMethod,
    mac_key: Vec<u8>,
    send: Stream,
    recv: Stream,
    salted: bool,
    /// Received packets must carry `SEC_SECURE_CHECKSUM` exactly when `salted` is set.
    strict_mac_form: bool,
    count_mode: SaltedCountMode,
    /// The Triple DES state when the method is FIPS; `None` otherwise.
    fips: Option<FipsState>,
}

/// Triple DES schedules and the HMAC key of a FIPS session.
struct FipsState {
    send: TripleDes,
    recv: TripleDes,
    hmac: [u8; 20],
    /// The CBC chaining value of the next packet sent: the fixed IV for the first, then the last ciphertext
    /// block of the previous one. A Windows Server 2025 chains across packets (`docs/notes/live-std-security.md`);
    /// the text of 5.3.6.2 reads as a restart per packet and is wrong about it.
    send_iv: [u8; 8],
    /// As `send_iv`, for the packets received.
    recv_iv: [u8; 8],
}

impl Drop for FipsState {
    fn drop(&mut self) {
        wipe(&mut self.hmac);
    }
}

/// Whether a received PDU must have been encrypted (`SEC_ENCRYPT`) for
/// [`SecurityContext::unprotect_expecting`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptionPolicy {
    /// The PDU must carry `SEC_ENCRYPT`; a packet without it is refused with
    /// [`Error::Invalid`] before anything is read from it.
    Required,
    /// The PDU may arrive without `SEC_ENCRYPT` (it then has a Basic header and is returned as is,
    /// as [`SecurityContext::unprotect`] does).
    Optional,
}

/// The kinds of PDU whose encryption MS-RDPBCGR settles, and what it says about each. Whether a
/// kind that is not listed (message-channel PDUs for heartbeat, auto-detect and multitransport)
/// must be encrypted is not stated in the pages read, so the caller chooses an
/// [`EncryptionPolicy`] for it directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PduKind {
    /// Client Info PDU (`SEC_INFO_PKT`): "MUST also be encrypted" under Standard RDP Security
    /// (2.2.8.1.1.2.1).
    ClientInfo,
    /// Standard Security Server Redirection PDU (`SEC_REDIRECTION_PKT`): "the PDU is encrypted"
    /// (2.2.8.1.1.2.1).
    Redirection,
    /// Client-to-server data: with encryption in force "all client-to-server traffic (except for
    /// licensing PDUs which have optional encryption) will be encrypted" (5.3.6).
    ClientData,
    /// Server-to-client data. Encrypted only at Encryption Level Client Compatible (2) and above;
    /// at Low (1) only client-to-server traffic is (5.3.6), and the level is not known to this
    /// context, so the kind maps to [`EncryptionPolicy::Optional`]: pass
    /// [`EncryptionPolicy::Required`] to [`SecurityContext::unprotect_expecting`] when the level is
    /// 2 or more.
    ServerData,
    /// A licensing PDU (`SEC_LICENSE_PKT`): encryption is optional (5.3.6, 2.2.1.12).
    Licensing,
}

impl PduKind {
    /// The policy MS-RDPBCGR gives for this kind.
    #[must_use]
    pub const fn encryption(self) -> EncryptionPolicy {
        match self {
            Self::ClientInfo | Self::Redirection | Self::ClientData => EncryptionPolicy::Required,
            Self::ServerData | Self::Licensing => EncryptionPolicy::Optional,
        }
    }
}

impl fmt::Debug for SecurityContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecurityContext")
            .field("method", &self.method)
            .field("salted_mac", &self.salted)
            .field("sent", &self.send.total)
            .field("received", &self.recv.total)
            .field("keys", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl Drop for SecurityContext {
    fn drop(&mut self) {
        wipe(&mut self.mac_key);
    }
}

impl SecurityContext {
    /// Derives the keys (5.3.5.1) and starts both RC4 streams; for [`EncryptionMethod::Fips`] it
    /// derives the Triple DES keys and the HMAC key (5.3.5.2) instead.
    ///
    /// # Errors
    /// None is returned for any method today; the `Result` is kept for compatibility.
    pub fn new(
        role: Role,
        method: EncryptionMethod,
        client_random: &[u8; 32],
        server_random: &[u8; 32],
    ) -> Result<Self, Error> {
        if method == EncryptionMethod::Fips {
            let keys = derive_fips_keys(client_random, server_random);
            let (send, recv) = match role {
                Role::Client => (&keys.client_to_server, &keys.server_to_client),
                Role::Server => (&keys.server_to_client, &keys.client_to_server),
            };
            return Ok(Self {
                method,
                mac_key: Vec::new(),
                // The streams carry only the packet counters under FIPS.
                send: Stream::new(&[0]),
                recv: Stream::new(&[0]),
                salted: false,
                strict_mac_form: false,
                count_mode: SaltedCountMode::Cumulative,
                fips: Some(FipsState {
                    send: TripleDes::new(send),
                    recv: TripleDes::new(recv),
                    hmac: keys.hmac,
                    send_iv: FIPS_IV,
                    recv_iv: FIPS_IV,
                }),
            });
        }
        let mut keys = derive_session_keys(method, client_random, server_random)?;
        let (send, recv) = match role {
            Role::Client => (
                core::mem::take(&mut keys.client_to_server),
                core::mem::take(&mut keys.server_to_client),
            ),
            Role::Server => (
                core::mem::take(&mut keys.server_to_client),
                core::mem::take(&mut keys.client_to_server),
            ),
        };
        let mac_key = core::mem::take(&mut keys.mac);
        let (mut send, mut recv) = (send, recv);
        let ctx = Self {
            method,
            mac_key,
            send: Stream::new(&send),
            recv: Stream::new(&recv),
            salted: false,
            strict_mac_form: false,
            count_mode: SaltedCountMode::Cumulative,
            fips: None,
        };
        wipe(&mut send);
        wipe(&mut recv);
        Ok(ctx)
    }

    /// Sets whether [`SecurityContext::protect`] uses the salted MAC and sets
    /// `SEC_SECURE_CHECKSUM` (the General Capability Set decides; 5.3.6.1.1). Received packets
    /// follow their own flag unless [`SecurityContext::set_strict_mac_form`] is on.
    pub fn set_salted_mac(&mut self, salted: bool) {
        self.salted = salted;
    }

    /// Make the receiving side follow [`SecurityContext::set_salted_mac`] too: with this on, a
    /// received packet whose `SEC_SECURE_CHECKSUM` bit differs from the configured salted-MAC
    /// choice is refused with [`Error::Invalid`] before the RC4 stream or the packet counters
    /// move, so the capability exchange (5.3.6.1.1: "dictated by capability flags in the General
    /// Capability Set") cannot be bypassed by the per-packet flag. Off by default, since the
    /// specification also calls the flag the indication of a salted MAC; whether every peer sets
    /// the flag on every packet once the capability is agreed is unverified.
    pub fn set_strict_mac_form(&mut self, strict: bool) {
        self.strict_mac_form = strict;
    }

    /// Choose what the `EncryptionCount` of the salted MAC counts, in both directions. The default
    /// is [`SaltedCountMode::Cumulative`]. Set it before the first packet: the counters of both
    /// kinds run from the start whatever the mode, so switching later is consistent with what a
    /// peer using that mode would have done from the start.
    pub fn set_salted_count_mode(&mut self, mode: SaltedCountMode) {
        self.count_mode = mode;
    }

    fn count_of(&self, stream_is_send: bool) -> u32 {
        let s = if stream_is_send {
            &self.send
        } else {
            &self.recv
        };
        match self.count_mode {
            SaltedCountMode::Cumulative => s.total,
            SaltedCountMode::SaltedOnly => s.salted_total,
        }
    }

    /// The encryption method.
    #[must_use]
    pub fn method(&self) -> EncryptionMethod {
        self.method
    }

    /// Signs and encrypts `payload` and returns the user data: a non-FIPS security header
    /// (`SEC_ENCRYPT` is added to `flags`, and `SEC_SECURE_CHECKSUM` when the salted MAC is on)
    /// followed by the ciphertext. The MAC is taken over the plaintext, before encryption.
    ///
    /// # Errors
    /// [`Error::TooLong`] when `payload` does not fit a 32-bit length.
    pub fn protect(&mut self, flags: u16, payload: &[u8]) -> Result<Vec<u8>, Error> {
        if self.fips.is_some() {
            return self.protect_fips(flags, payload);
        }
        let mut flags = flags | SEC_ENCRYPT;
        if self.salted {
            flags |= SEC_SECURE_CHECKSUM;
        }
        let salted = flags & SEC_SECURE_CHECKSUM != 0;
        let count = salted.then(|| self.count_of(true));
        let sig = mac_signature(&self.mac_key, payload, count)?;
        let cipher = self.send.rc4.apply(payload);
        self.send.advance(self.method, salted);
        let header = SecurityHeader {
            flags,
            flags_hi: 0,
            mac: Mac::NonFips(sig),
        };
        let mut out = Vec::with_capacity(12 + cipher.len());
        header.encode_into(&mut out);
        out.extend_from_slice(&cipher);
        Ok(out)
    }

    /// The FIPS form of [`SecurityContext::protect`] (5.3.6.2): the signature is
    /// `First64Bits(HMAC-SHA1(HMACKey, Data + EncryptionCount))` over the unpadded data, the data is
    /// padded with zero octets to a multiple of 8 (nothing when it already is one, so `padlen` is
    /// 0; the specification does not say, a Windows Server 2025 accepted 0 and itself sends 8) and encrypted with
    /// Triple DES in CBC mode, chained: the fixed IV starts the first packet of the direction and the last
    /// ciphertext block of a packet is the IV of the next (observed on a Windows Server 2025).
    /// `EncryptionCount` is the number of packets sent before this one.
    fn protect_fips(&mut self, flags: u16, payload: &[u8]) -> Result<Vec<u8>, Error> {
        let Some(f) = self.fips.as_mut() else {
            return Err(Error::Invalid("no FIPS state"));
        };
        let flags = flags | SEC_ENCRYPT;
        let sig = fips_signature(&f.hmac, payload, self.send.total);
        let pad = (8 - payload.len() % 8) % 8;
        let mut padded = Wiped::with_capacity(payload.len() + pad);
        padded.extend_from_slice(payload);
        padded.resize(payload.len() + pad, 0);
        let cipher = f.send.cbc_encrypt(f.send_iv, &padded)?;
        if let Some(last) = cipher.last_chunk::<8>() {
            f.send_iv = *last;
        }
        self.send.advance(self.method, false);
        let header = SecurityHeader {
            flags,
            flags_hi: 0,
            mac: Mac::Fips {
                version: TSFIPS_VERSION1,
                pad_len: u8::try_from(pad).map_err(|_| Error::TooLong("padlen"))?,
                data_signature: sig,
            },
        };
        let mut out = Vec::with_capacity(16 + cipher.len());
        header.encode_into(&mut out);
        out.extend_from_slice(&cipher);
        Ok(out)
    }

    /// The FIPS form of [`SecurityContext::unprotect_expecting`] for a packet that is encrypted.
    /// `version` is not checked (the text says SHOULD); `padlen` must be at most 8 (a Windows server
    /// sends a full block for aligned data) and not longer than the data, the ciphertext a multiple of 8. The CBC
    /// chain moves on only for a packet that verifies. A packet that fails any check, or whose
    /// signature does not match, changes nothing in the context, so a forged or replayed packet
    /// does not cost the connection its count.
    fn unprotect_fips(&mut self, data: &[u8]) -> Result<(SecurityHeader, Vec<u8>), Error> {
        let Some(f) = self.fips.as_mut() else {
            return Err(Error::Invalid("no FIPS state"));
        };
        let (header, rest) = SecurityHeader::decode(data, HeaderForm::Fips)?;
        let Mac::Fips {
            pad_len,
            data_signature,
            ..
        } = header.mac
        else {
            return Err(Error::Invalid("security header form"));
        };
        let pad = usize::from(pad_len);
        if pad > 8 || pad > rest.len() {
            return Err(Error::Invalid("FIPS padlen"));
        }
        let mut plain = Wiped::with_capacity(rest.len());
        f.recv.cbc_decrypt_into(f.recv_iv, rest, &mut plain)?;
        plain.truncate(rest.len() - pad);
        let expect = fips_signature(&f.hmac, &plain, self.recv.total);
        let diff = expect
            .iter()
            .zip(data_signature.iter())
            .fold(0u8, |a, (x, y)| a | (x ^ y));
        if diff != 0 {
            return Err(Error::Invalid("MAC signature"));
        }
        if let Some(last) = rest.last_chunk::<8>() {
            f.recv_iv = *last;
        }
        self.recv.advance(self.method, false);
        Ok((header, core::mem::take(&mut *plain)))
    }

    /// Reads the security header of `data` and, when `SEC_ENCRYPT` is set, decrypts the rest and
    /// checks the MAC.
    ///
    /// **A packet without `SEC_ENCRYPT` is not authenticated.** It has a Basic header and its
    /// payload is returned as is, with no MAC check and no error, because some PDUs are legitimately
    /// sent in the clear (licensing PDUs, and all server-to-client traffic at Encryption Level
    /// Low, MS-RDPBCGR 5.3.6). An attacker who can alter the stream can therefore strip `SEC_ENCRYPT`
    /// from a PDU that should have been protected and substitute the payload. A caller must check
    /// the returned header's flags, or use [`SecurityContext::unprotect_expecting`] to refuse a
    /// clear packet for a PDU that has to be encrypted (see [`PduKind`]).
    ///
    /// # Errors
    /// [`Error::Truncated`]; [`Error::Invalid`] when the MAC does not match, or, with
    /// [`SecurityContext::set_strict_mac_form`], when `SEC_SECURE_CHECKSUM` disagrees with the
    /// configured salted-MAC choice.
    pub fn unprotect(&mut self, data: &[u8]) -> Result<(SecurityHeader, Vec<u8>), Error> {
        self.unprotect_expecting(data, EncryptionPolicy::Optional)
    }

    /// [`SecurityContext::unprotect`] with the caller's expectation for this PDU: under
    /// [`EncryptionPolicy::Required`] a packet without `SEC_ENCRYPT` is refused with
    /// [`Error::Invalid`] (and nothing in the context changes), so stripping the flag cannot turn
    /// a protected PDU into an unauthenticated one. [`PduKind::encryption`] gives the policy the
    /// specification states for a kind of PDU.
    ///
    /// A packet whose flags carry `SEC_REDIRECTION_PKT` is read in the encrypted non-FIPS form
    /// whether or not `SEC_ENCRYPT` is set: 2.2.8.1.1.2.1 says that flag indicates the PDU is
    /// encrypted, and the specification's own dump (4.5) has the flags 0x0C00 with a 12-octet
    /// header and an encrypted body. `SEC_ENCRYPT` is the only other flag whose text says the
    /// body is encrypted; `SEC_INFO_PKT` is a requirement on the sender and does not change how a
    /// receiver reads the header.
    ///
    /// # Errors
    /// As [`SecurityContext::unprotect`], and [`Error::Invalid`] for a clear packet when the
    /// policy is [`EncryptionPolicy::Required`].
    pub fn unprotect_expecting(
        &mut self,
        data: &[u8],
        policy: EncryptionPolicy,
    ) -> Result<(SecurityHeader, Vec<u8>), Error> {
        let flags = data
            .get(..2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .ok_or(Error::Truncated)?;
        // 2.2.8.1.1.2.1: SEC_REDIRECTION_PKT "indicates that the packet is a Standard Security Server
        // Redirection PDU ... and that the PDU is encrypted"; 2.2.13.2.1 requires the non-FIPS
        // header for the non-FIPS methods. The 4.5 dump has the flags 0x0C00, `SEC_ENCRYPT` clear,
        // with the 12-octet header and an encrypted body, so the flag alone selects that form.
        let implies_encrypted = flags & SEC_REDIRECTION_PKT != 0;
        if flags & SEC_ENCRYPT == 0 && !implies_encrypted {
            if policy == EncryptionPolicy::Required {
                return Err(Error::Invalid("PDU must be encrypted"));
            }
            let (h, rest) = SecurityHeader::decode(data, HeaderForm::Basic)?;
            return Ok((h, rest.to_vec()));
        }
        if self.fips.is_some() {
            return self.unprotect_fips(data);
        }
        let (header, rest) = SecurityHeader::decode(data, HeaderForm::NonFips)?;
        let Mac::NonFips(sig) = header.mac else {
            return Err(Error::Invalid("security header form"));
        };
        if self.strict_mac_form && (header.flags & SEC_SECURE_CHECKSUM != 0) != self.salted {
            return Err(Error::Invalid("MAC form differs from the negotiated one"));
        }
        let mut plain = self.recv.rc4.apply(rest);
        let salted = header.flags & SEC_SECURE_CHECKSUM != 0;
        let count = salted.then(|| self.count_of(false));
        let expect = mac_signature(&self.mac_key, &plain, count)?;
        self.recv.advance(self.method, salted);
        let diff = expect
            .iter()
            .zip(sig.iter())
            .fold(0u8, |a, (x, y)| a | (x ^ y));
        if diff != 0 {
            wipe(&mut plain);
            return Err(Error::Invalid("MAC signature"));
        }
        Ok((header, plain))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Under FIPS the packet counter that drives key updates is never reset; it must saturate, not
    /// overflow (a panic in a debug build), after 2^32 packets.
    #[test]
    fn fips_packet_counter_saturates() {
        let mut s = Stream::new(&[7u8; 24]);
        s.used = u32::MAX - 1;
        for _ in 0..4 {
            s.advance(EncryptionMethod::Fips, false);
        }
        assert_eq!(s.used, u32::MAX);
        assert_eq!(s.total, 4);
    }
}
