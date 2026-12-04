//! NDR 2.0 primitives (little-endian, 32-bit pointers' referent ids) shared by [`crate::tsgu_rpc`].
//!
//! `scard` carries its own private reader and writer for the same transfer syntax; they were copied
//! here in minimal form rather than moved so that `scard` and its tests stay untouched
//! (`docs/notes/rpce.md` records the duplication). The rules are those of `docs/notes/rpce.md`:
//! every alignment is relative to the start of the stub data, the integers are little-endian, a
//! unique pointer is a referent id (zero for `NULL`), a conformant array is its maximum count and
//! then the elements, and a conformant varying string is maximum count, offset, actual count and
//! the characters with their terminator. C706 chapter 14 is not in any corpus the tools reach, so
//! the layouts are **unverified** against a Windows peer.
//!
//! Every count is checked against the octets that remain before anything is allocated, so a hostile
//! count costs an error and never an allocation beyond the input.

use alloc::string::String;
use alloc::vec::Vec;

use crate::Error;

/// The first referent id the writer hands out; each further one is four more.
pub const FIRST_REFERENT: u32 = 0x0002_0000;

/// A bounded reader over stub data.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Reader<'a> {
    /// A reader at the start of `b`.
    #[must_use]
    pub const fn new(b: &'a [u8]) -> Self {
        Self { b, p: 0 }
    }

    /// Octets consumed so far.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.p
    }

    /// Octets not yet consumed.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.b.len() - self.p
    }

    /// Take `n` octets.
    ///
    /// # Errors
    /// [`Error::Truncated`] when fewer remain.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.p.checked_add(n).ok_or(Error::Truncated)?;
        let s = self.b.get(self.p..end).ok_or(Error::Truncated)?;
        self.p = end;
        Ok(s)
    }

    /// Skip to a multiple of `n` octets (the padding's content is not checked).
    ///
    /// # Errors
    /// [`Error::Truncated`] when the padding is not there.
    pub fn align(&mut self, n: usize) -> Result<(), Error> {
        let pad = (n - self.p % n) % n;
        self.take(pad).map(|_| ())
    }

    /// A `u16`, aligned to two.
    ///
    /// # Errors
    /// [`Error::Truncated`].
    pub fn u16(&mut self) -> Result<u16, Error> {
        self.align(2)?;
        let s = self.take(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    /// A `u32`, aligned to four.
    ///
    /// # Errors
    /// [`Error::Truncated`].
    pub fn u32(&mut self) -> Result<u32, Error> {
        self.align(4)?;
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    /// A `u64`, aligned to eight.
    ///
    /// # Errors
    /// [`Error::Truncated`].
    pub fn u64(&mut self) -> Result<u64, Error> {
        self.align(8)?;
        let s = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(s);
        Ok(u64::from_le_bytes(a))
    }

    /// A `long` read as a Boolean: any non-zero value is TRUE.
    ///
    /// # Errors
    /// [`Error::Truncated`].
    pub fn flag(&mut self) -> Result<bool, Error> {
        Ok(self.u32()? != 0)
    }

    /// A 16-octet GUID or UUID, aligned to four, kept in wire order.
    ///
    /// # Errors
    /// [`Error::Truncated`].
    pub fn guid(&mut self) -> Result<[u8; 16], Error> {
        self.align(4)?;
        let s = self.take(16)?;
        let mut a = [0u8; 16];
        a.copy_from_slice(s);
        Ok(a)
    }

    /// A pointer field: whether the referent id is non-zero.
    ///
    /// # Errors
    /// [`Error::Truncated`].
    pub fn ptr(&mut self) -> Result<bool, Error> {
        Ok(self.u32()? != 0)
    }

    /// A count with an IDL `range(0, max)`.
    ///
    /// # Errors
    /// [`Error::Invalid`] outside the range.
    pub fn count(&mut self, max: usize) -> Result<usize, Error> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(Error::Invalid("count outside its range"));
        }
        Ok(n)
    }

    /// The pointee of a unique pointer to a conformant array of octets whose size is `count`.
    ///
    /// # Errors
    /// [`Error::Invalid`] when the maximum count differs from `count`; [`Error::Truncated`].
    pub fn conformant_bytes(&mut self, count: usize) -> Result<Vec<u8>, Error> {
        if self.u32()? as usize != count {
            return Err(Error::Invalid("maximum count differs from the size field"));
        }
        Ok(self.take(count)?.to_vec())
    }

    /// The pointee of a unique pointer to a conformant array of `count` UTF-16 code units, as text.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a count mismatch or unpaired surrogate; [`Error::Truncated`].
    pub fn conformant_wide(&mut self, count: usize) -> Result<String, Error> {
        if self.u32()? as usize != count {
            return Err(Error::Invalid("maximum count differs from the size field"));
        }
        let n = count.checked_mul(2).ok_or(Error::Truncated)?;
        let raw = self.take(n)?;
        Ok(trim_nul(&decode_utf16(raw)?))
    }

    /// The pointee of a `[string]` pointer to `wchar_t`: maximum count, offset, actual count, the
    /// characters. `expect_max` is the size field that dictates the maximum count, when there is one.
    ///
    /// # Errors
    /// [`Error::Invalid`] for offset, count or surrogate problems; [`Error::Truncated`].
    pub fn wide_string(
        &mut self,
        max_chars: usize,
        expect_max: Option<usize>,
    ) -> Result<String, Error> {
        let max = self.u32()? as usize;
        let off = self.u32()? as usize;
        let actual = self.u32()? as usize;
        if off != 0 || actual > max || max > max_chars {
            return Err(Error::Invalid("string counts"));
        }
        if let Some(e) = expect_max {
            if e != max {
                return Err(Error::Invalid("maximum count differs from the size field"));
            }
        }
        let n = actual.checked_mul(2).ok_or(Error::Truncated)?;
        let raw = self.take(n)?;
        Ok(trim_nul(&decode_utf16(raw)?))
    }
}

fn decode_utf16(raw: &[u8]) -> Result<String, Error> {
    let units = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]));
    char::decode_utf16(units)
        .collect::<Result<String, _>>()
        .map_err(|_| Error::Invalid("UTF-16 text"))
}

fn trim_nul(s: &str) -> String {
    s.split('\0').next().unwrap_or("").into()
}

/// A growing writer for stub data.
#[derive(Debug, Clone)]
pub struct Writer {
    v: Vec<u8>,
    next_ref: u32,
}

impl Default for Writer {
    fn default() -> Self {
        Self::new()
    }
}

impl Writer {
    /// An empty writer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            v: Vec::new(),
            next_ref: FIRST_REFERENT,
        }
    }

    /// The octets so far.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.v
    }

    /// Pad with zeros to a multiple of `n`.
    pub fn align(&mut self, n: usize) {
        while self.v.len() % n != 0 {
            self.v.push(0);
        }
    }

    /// A `u16`, aligned to two.
    pub fn u16(&mut self, x: u16) {
        self.align(2);
        self.v.extend_from_slice(&x.to_le_bytes());
    }

    /// A `u32`, aligned to four.
    pub fn u32(&mut self, x: u32) {
        self.align(4);
        self.v.extend_from_slice(&x.to_le_bytes());
    }

    /// A `u64`, aligned to eight.
    pub fn u64(&mut self, x: u64) {
        self.align(8);
        self.v.extend_from_slice(&x.to_le_bytes());
    }

    /// A Boolean as a `long`.
    pub fn flag(&mut self, x: bool) {
        self.u32(u32::from(x));
    }

    /// A GUID, aligned to four.
    pub fn guid(&mut self, g: &[u8; 16]) {
        self.align(4);
        self.v.extend_from_slice(g);
    }

    /// Raw octets, no alignment.
    pub fn raw(&mut self, b: &[u8]) {
        self.v.extend_from_slice(b);
    }

    /// A pointer field: a fresh referent id when present, zero for `NULL`.
    pub fn ptr(&mut self, present: bool) {
        if present {
            let r = self.next_ref;
            self.next_ref = self.next_ref.wrapping_add(4);
            self.u32(r);
        } else {
            self.u32(0);
        }
    }

    /// The pointee of a unique pointer to a conformant array of octets.
    ///
    /// # Errors
    /// [`Error::TooLong`] past `u32`.
    pub fn conformant_bytes(&mut self, b: &[u8]) -> Result<(), Error> {
        self.u32(len32(b.len())?);
        self.raw(b);
        Ok(())
    }

    /// The pointee of a conformant array of UTF-16 code units (no terminator added).
    ///
    /// # Errors
    /// [`Error::TooLong`] past `u32`.
    pub fn conformant_wide(&mut self, units: &[u16]) -> Result<(), Error> {
        self.u32(len32(units.len())?);
        for u in units {
            self.raw(&u.to_le_bytes());
        }
        Ok(())
    }

    /// The pointee of a `[string]` pointer to `wchar_t`: the terminator is added.
    ///
    /// # Errors
    /// [`Error::Invalid`] for an embedded NUL; [`Error::TooLong`] past `max_chars` characters.
    pub fn wide_string(&mut self, s: &str, max_chars: usize) -> Result<(), Error> {
        let units = wide_units(s, max_chars)?;
        let n = len32(units.len())?;
        self.u32(n);
        self.u32(0);
        self.u32(n);
        for u in units {
            self.raw(&u.to_le_bytes());
        }
        Ok(())
    }
}

/// `s` as UTF-16 code units with a terminator, at most `max_chars` of them.
///
/// # Errors
/// [`Error::Invalid`] for an embedded NUL; [`Error::TooLong`] past `max_chars`.
pub fn wide_units(s: &str, max_chars: usize) -> Result<Vec<u16>, Error> {
    if s.contains('\0') {
        return Err(Error::Invalid("string with a NUL"));
    }
    let mut u: Vec<u16> = s.encode_utf16().collect();
    u.push(0);
    if u.len() > max_chars {
        return Err(Error::TooLong("string"));
    }
    Ok(u)
}

/// `n` as a 32-bit length.
///
/// # Errors
/// [`Error::TooLong`] past `u32`.
pub fn len32(n: usize) -> Result<u32, Error> {
    u32::try_from(n).map_err(|_| Error::TooLong("length"))
}
