//! X.509 server certificate chains for Standard RDP Security (MS-RDPBCGR 5.3.3.2).
//!
//! Three layers, none of which performs I/O or reads a clock:
//!
//! * [`ServerCertificateChain`]: the `SERVER_CERTIFICATE` container of MS-RDPBCGR 2.2.1.4.3.1 for
//!   `CERT_CHAIN_VERSION_2`, whose `certData` is the X.509 Certificate Chain packet of MS-RDPELE
//!   2.2.1.4.2 (`NumCertBlobs`, an array of `CertBlob { cbCert, abCert }`, and padding of
//!   `8 + 4 * NumCertBlobs` octets), root certificate first and the server's certificate last.
//! * [`Certificate`]: a strict DER parser for the RFC 5280 certificate profile. It keeps names
//!   as their DER, reads the validity times, the `SubjectPublicKeyInfo`, the signature and the
//!   four extensions this module can name from the RFC (basic constraints, key usage, extended
//!   key usage, subject alternative name). Every other extension is skipped; a *critical* one is
//!   remembered in [`Certificate::unprocessed_critical`] and makes [`validate_chain`] refuse the
//!   path (RFC 5280 4.2).
//! * [`validate_chain`]: signatures along the chain (RSASSA-PKCS1-v1_5 with SHA-1 or SHA-256,
//!   RFC 8017 8.2.2 and 9.2), validity windows against a caller-supplied `now`, name chaining,
//!   `basicConstraints` and `keyUsage` of every issuer, `pathLenConstraint`, and the usability
//!   of the server's own key, against a caller-supplied set of trust anchors.
//!   [`validate_chain_with`] adds [`ValidationOptions`]: the anchor as RFC 5280 6.1.1 (d) trust
//!   anchor information, RFC 5280 7.1 name comparison for a bounded subset, a minimum RSA key
//!   size, and optional leaf `keyUsage` and `extKeyUsage` checks.
//!
//! # What this module does not decide
//!
//! * **Trust.** No trust anchor ships with the crate. Which roots to trust is the caller's
//!   decision, and so is what to do when [`validate_chain`] says no (MS-RDPBCGR 5.3.3.2 does not
//!   say what a client must do; see `docs/notes/x509.md`).
//! * **Host name, revocation and policy.** The host name is not compared with the subject or the
//!   subject alternative names (they are exposed), no CRL or OCSP is consulted, certificate
//!   policies, policy mappings, name constraints and the extended key usage are not
//!   processed. A certificate carrying a critical extension this module does not process is
//!   rejected rather than ignored.
//! * **Time.** The caller passes `now` as seconds since 1970-01-01T00:00:00Z.
//!
//! Limits: RSA keys of 512 to 2048 bits only, the range of [`RsaPublicKey`] (a longer issuer key
//! is reported as [`ChainError::UnsupportedKey`], not as a bad signature), and exponents that
//! fit 32 bits. By default names are compared as DER octets, which is stricter than RFC 5280 7.1
//! (a re-encoded but equivalent name does not chain); [`NameMatching::Rfc5280`] implements the
//! ASCII subset of 7.1 (see [`Name::matches`]). A [`Certificate`] larger than
//! [`MAX_CERTIFICATE_LEN`] is refused.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write as _};

use crate::Error;
use crate::credssp::crypto::sha256;
use crate::security::{RsaPublicKey, sha1};

/// The largest certificate [`Certificate::parse`] looks at, in octets (1 MiB). Not from a
/// specification: real certificates are a few kilobytes, and the cap bounds the parser's work (and
/// the `Vec` of extensions) on a hostile input. A larger one is [`Error::TooLong`].
pub const MAX_CERTIFICATE_LEN: usize = 1 << 20;

/// `CERT_CHAIN_VERSION_2` (MS-RDPBCGR 2.2.1.4.3.1): `certData` is an X.509 certificate chain.
pub const CERT_CHAIN_VERSION_X509: u32 = 2;
/// Minimum `NumCertBlobs` (MS-RDPELE 2.2.1.4.2: a self-signed license server certificate and the
/// terminal server certificate).
pub const MIN_CHAIN_CERTS: usize = 2;
/// Maximum `NumCertBlobs` (MS-RDPELE 2.2.1.4.2).
pub const MAX_CHAIN_CERTS: usize = 200;

// ---------------------------------------------------------------------------------------------
// The SERVER_CERTIFICATE chain container
// ---------------------------------------------------------------------------------------------

/// An X.509 certificate chain as carried in a `SERVER_CERTIFICATE` with
/// `certChainVersion` 2: DER certificates, root first, the server's certificate last.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerCertificateChain {
    /// The `t` bit of `dwVersion`: the certificate was issued temporarily.
    pub temporary: bool,
    certs: Vec<Vec<u8>>,
}

impl ServerCertificateChain {
    /// Builds a chain from DER certificates (root first).
    ///
    /// # Errors
    /// [`Error::Invalid`] for fewer than 2 or more than 200 certificates or an empty one;
    /// [`Error::TooLong`] for a certificate that does not fit `cbCert`.
    pub fn new(temporary: bool, certs: Vec<Vec<u8>>) -> Result<Self, Error> {
        if !(MIN_CHAIN_CERTS..=MAX_CHAIN_CERTS).contains(&certs.len()) {
            return Err(Error::Invalid("NumCertBlobs"));
        }
        for c in &certs {
            if c.is_empty() {
                return Err(Error::Invalid("empty certificate"));
            }
            if u32::try_from(c.len()).is_err() {
                return Err(Error::TooLong("certificate"));
            }
        }
        Ok(Self { temporary, certs })
    }

    /// Parses the whole `SERVER_CERTIFICATE` (`dwVersion` and `certData`).
    ///
    /// The padding after the last blob is `8 + 4 * NumCertBlobs` octets in MS-RDPELE; a
    /// `SERVER_CERTIFICATE` with none is accepted too, since where the padding sits in the
    /// `serverCertLen` of the Server Security Data is not stated (unverified against a real
    /// server). Padding of any other length is refused, and its octets are not interpreted.
    ///
    /// # Errors
    /// [`Error::Truncated`]; [`Error::Invalid`] for a version other than 2, `NumCertBlobs`
    /// outside 2 to 200, a zero `cbCert` or padding of another length;
    /// [`Error::Unsupported`] for `CERT_CHAIN_VERSION_1` (use
    /// [`crate::security::ProprietaryCertificate`]).
    pub fn parse(buf: &[u8]) -> Result<Self, Error> {
        let dw_version = u32_le(buf, 0)?;
        match dw_version & 0x7fff_ffff {
            CERT_CHAIN_VERSION_X509 => {}
            1 => return Err(Error::Unsupported("proprietary certificate")),
            _ => return Err(Error::Invalid("certificate version")),
        }
        let num = u32_le(buf, 4)? as usize;
        if !(MIN_CHAIN_CERTS..=MAX_CHAIN_CERTS).contains(&num) {
            return Err(Error::Invalid("NumCertBlobs"));
        }
        let mut pos = 8usize;
        let mut certs = Vec::new();
        for _ in 0..num {
            let cb = u32_le(buf, pos)? as usize;
            pos += 4;
            if cb == 0 {
                return Err(Error::Invalid("cbCert"));
            }
            let end = pos.checked_add(cb).ok_or(Error::Truncated)?;
            certs.push(buf.get(pos..end).ok_or(Error::Truncated)?.to_vec());
            pos = end;
        }
        let rest = buf.len() - pos;
        if rest != 0 && rest != 8 + 4 * num {
            return Err(Error::Invalid("padding after certificate chain"));
        }
        Ok(Self {
            temporary: dw_version >> 31 == 1,
            certs,
        })
    }

    /// Encodes the `SERVER_CERTIFICATE`, with zeroed padding of `8 + 4 * NumCertBlobs` octets
    /// (the octets are not specified; zero is a reading).
    ///
    /// # Errors
    /// None for a chain built by [`ServerCertificateChain::new`] or
    /// [`ServerCertificateChain::parse`]; the `Result` keeps the signature stable should a size
    /// check move here.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let n = self.certs.len();
        let body: usize = self.certs.iter().map(|c| 4 + c.len()).sum();
        let mut out = Vec::with_capacity(8 + body + 8 + 4 * n);
        let version = CERT_CHAIN_VERSION_X509 | (u32::from(self.temporary) << 31);
        out.extend_from_slice(&version.to_le_bytes());
        out.extend_from_slice(
            &u32::try_from(n)
                .map_err(|_| Error::TooLong("chain"))?
                .to_le_bytes(),
        );
        for c in &self.certs {
            let cb = u32::try_from(c.len()).map_err(|_| Error::TooLong("certificate"))?;
            out.extend_from_slice(&cb.to_le_bytes());
            out.extend_from_slice(c);
        }
        out.resize(out.len() + 8 + 4 * n, 0);
        Ok(out)
    }

    /// The DER certificates, root first.
    #[must_use]
    pub fn certificates(&self) -> &[Vec<u8>] {
        &self.certs
    }

    /// The server's certificate (the last one).
    ///
    /// # Panics
    /// Never: a chain always holds at least two certificates.
    #[must_use]
    pub fn server_certificate(&self) -> &[u8] {
        self.certs
            .last()
            .expect("a chain holds 2 to 200 certificates")
    }

    /// The RSA key of the server's certificate, for [`RsaPublicKey::encrypt_client_random`]
    /// (MS-RDPBCGR 5.3.4.1). Call it after [`ServerCertificateChain::validate`] has said yes:
    /// the key of an unvalidated chain is only a claim.
    ///
    /// # Errors
    /// Those of [`Certificate::parse`] and [`Certificate::public_key`].
    pub fn server_public_key(&self) -> Result<RsaPublicKey, Error> {
        Certificate::parse(self.server_certificate())?.public_key()
    }

    /// [`validate_chain`] on this chain.
    ///
    /// # Errors
    /// See [`ChainError`].
    pub fn validate(&self, anchors: &[&[u8]], now_unix: i64) -> Result<ChainReport, ChainError> {
        let slices: Vec<&[u8]> = self.certs.iter().map(Vec::as_slice).collect();
        validate_chain(&slices, anchors, now_unix)
    }

    /// [`validate_chain_with`] on this chain.
    ///
    /// # Errors
    /// See [`ValidationError`].
    pub fn validate_with(
        &self,
        anchors: &[&[u8]],
        now_unix: i64,
        options: &ValidationOptions,
    ) -> Result<ChainReport, ValidationError> {
        let slices: Vec<&[u8]> = self.certs.iter().map(Vec::as_slice).collect();
        validate_chain_with(&slices, anchors, now_unix, options)
    }
}

fn u32_le(b: &[u8], i: usize) -> Result<u32, Error> {
    b.get(i..i + 4)
        .map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
        .ok_or(Error::Truncated)
}

// ---------------------------------------------------------------------------------------------
// DER reading (X.690 clause 8 with the DER restrictions of clauses 10 and 11)
// ---------------------------------------------------------------------------------------------

const TAG_BOOLEAN: u8 = 0x01;
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_NULL: u8 = 0x05;
const TAG_OID: u8 = 0x06;
const TAG_UTC_TIME: u8 = 0x17;
const TAG_GENERALIZED_TIME: u8 = 0x18;
const TAG_PRINTABLE_STRING: u8 = 0x13;
const TAG_UTF8_STRING: u8 = 0x0c;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;

/// One element: its tag octet, its contents, and the whole encoding.
#[derive(Clone, Copy)]
struct Tlv<'a> {
    tag: u8,
    content: &'a [u8],
    raw: &'a [u8],
}

/// Reads one definite-length element with a single-octet tag. Refuses the indefinite form, the
/// reserved `0xff` length octet, a long form where the short form fits, leading zero length
/// octets (X.690 8.1.3.5, 10.1) and lengths above four octets.
fn read_tlv(buf: &[u8]) -> Result<(Tlv<'_>, &[u8]), Error> {
    let tag = *buf.first().ok_or(Error::Truncated)?;
    if tag & 0x1f == 0x1f {
        return Err(Error::Invalid("multi-octet DER tag"));
    }
    let l0 = *buf.get(1).ok_or(Error::Truncated)?;
    let (len, hdr) = if l0 < 0x80 {
        (usize::from(l0), 2)
    } else {
        let n = usize::from(l0 & 0x7f);
        if l0 == 0x80 {
            return Err(Error::Invalid("indefinite DER length"));
        }
        if l0 == 0xff || n > 4 {
            return Err(Error::Invalid("DER length"));
        }
        let octets = buf.get(2..2 + n).ok_or(Error::Truncated)?;
        if octets[0] == 0 {
            return Err(Error::Invalid("non-minimal DER length"));
        }
        let len = octets
            .iter()
            .fold(0usize, |a, b| (a << 8) | usize::from(*b));
        if len < 0x80 {
            return Err(Error::Invalid("non-minimal DER length"));
        }
        (len, 2 + n)
    };
    let end = hdr.checked_add(len).ok_or(Error::Truncated)?;
    let raw = buf.get(..end).ok_or(Error::Truncated)?;
    Ok((
        Tlv {
            tag,
            content: &raw[hdr..],
            raw,
        },
        &buf[end..],
    ))
}

struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }
    fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
    fn peek_tag(&self) -> Option<u8> {
        self.buf.first().copied()
    }
    fn read(&mut self) -> Result<Tlv<'a>, Error> {
        let (t, rest) = read_tlv(self.buf)?;
        self.buf = rest;
        Ok(t)
    }
    fn expect(&mut self, tag: u8, what: &'static str) -> Result<Tlv<'a>, Error> {
        if self.buf.is_empty() {
            return Err(Error::Truncated);
        }
        if self.peek_tag() != Some(tag) {
            return Err(Error::Invalid(what));
        }
        self.read()
    }
    fn optional(&mut self, tag: u8) -> Result<Option<Tlv<'a>>, Error> {
        if self.peek_tag() == Some(tag) {
            self.read().map(Some)
        } else {
            Ok(None)
        }
    }
    fn finish(&self) -> Result<(), Error> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(Error::Invalid("trailing octets in DER structure"))
        }
    }
}

/// An INTEGER's contents must be minimal (X.690 8.3.2) and non-empty.
fn integer_minimal(c: &[u8]) -> Result<(), Error> {
    match c {
        [] => Err(Error::Invalid("empty INTEGER")),
        [0, b, ..] if b & 0x80 == 0 => Err(Error::Invalid("non-minimal INTEGER")),
        [0xff, b, ..] if b & 0x80 != 0 => Err(Error::Invalid("non-minimal INTEGER")),
        _ => Ok(()),
    }
}

/// A non-negative INTEGER as its magnitude octets (one leading zero removed).
fn unsigned_magnitude<'a>(c: &'a [u8], what: &'static str) -> Result<&'a [u8], Error> {
    integer_minimal(c)?;
    if c[0] & 0x80 != 0 {
        return Err(Error::Invalid(what));
    }
    Ok(if c[0] == 0 && c.len() > 1 { &c[1..] } else { c })
}

/// Object identifier contents: at least one octet, and no sub-identifier that starts with
/// `0x80` or is left open (X.690 8.19.2).
fn oid_ok(c: &[u8]) -> bool {
    if c.is_empty() || c[c.len() - 1] & 0x80 != 0 {
        return false;
    }
    let mut start = true;
    for b in c {
        if start && *b == 0x80 {
            return false;
        }
        start = b & 0x80 == 0;
    }
    true
}

/// A BIT STRING whose unused-bit count is zero (all the keys and signatures here are whole
/// octets) and its octets.
fn bit_string_octets<'a>(t: Tlv<'a>, what: &'static str) -> Result<&'a [u8], Error> {
    match t.content.split_first() {
        Some((0, rest)) => Ok(rest),
        Some(_) => Err(Error::Invalid(what)),
        None => Err(Error::Invalid("empty BIT STRING")),
    }
}

// ---------------------------------------------------------------------------------------------
// Time
// ---------------------------------------------------------------------------------------------

/// A UTC date and time as RFC 5280 4.1.2.5 carries it (always Zulu, seconds present).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time {
    /// The year (1950 to 2049 from a `UTCTime`, any four digits from a `GeneralizedTime`).
    pub year: u16,
    /// 1 to 12.
    pub month: u8,
    /// 1 to the length of the month.
    pub day: u8,
    /// 0 to 23.
    pub hour: u8,
    /// 0 to 59.
    pub minute: u8,
    /// 0 to 59.
    pub second: u8,
}

impl Time {
    /// Seconds since 1970-01-01T00:00:00Z (negative before it).
    #[must_use]
    pub fn to_unix(&self) -> i64 {
        let y = i64::from(self.year) - i64::from(self.month <= 2);
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let m = i64::from(self.month);
        let mp = if m > 2 { m - 3 } else { m + 9 };
        let doy = (153 * mp + 2) / 5 + i64::from(self.day) - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146_097 + doe - 719_468;
        days * 86_400
            + i64::from(self.hour) * 3600
            + i64::from(self.minute) * 60
            + i64::from(self.second)
    }

    fn parse(t: Tlv<'_>) -> Result<Self, Error> {
        let c = t.content;
        let (digits, year_digits) = match t.tag {
            TAG_UTC_TIME => (13usize, 2usize),
            TAG_GENERALIZED_TIME => (15, 4),
            _ => return Err(Error::Invalid("validity time type")),
        };
        // YYMMDDHHMMSSZ or YYYYMMDDHHMMSSZ: Zulu, seconds present, no fraction (RFC 5280
        // 4.1.2.5.1 and 4.1.2.5.2; X.690 11.7 and 11.8).
        if c.len() != digits
            || c[digits - 1] != b'Z'
            || !c[..digits - 1].iter().all(u8::is_ascii_digit)
        {
            return Err(Error::Invalid("validity time form"));
        }
        let num = |i: usize, n: usize| -> u32 {
            c[i..i + n]
                .iter()
                .fold(0u32, |a, d| a * 10 + u32::from(d - b'0'))
        };
        let mut year = num(0, year_digits);
        if year_digits == 2 {
            year += if year >= 50 { 1900 } else { 2000 };
        }
        let o = year_digits;
        let (month, day, hour, minute, second) = (
            num(o, 2),
            num(o + 2, 2),
            num(o + 4, 2),
            num(o + 6, 2),
            num(o + 8, 2),
        );
        let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
        let dim = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => return Err(Error::Invalid("validity month")),
        };
        if day == 0 || day > dim || hour > 23 || minute > 59 || second > 59 {
            return Err(Error::Invalid("validity date"));
        }
        // All values were range-checked above, so the narrowing is exact.
        Ok(Self {
            year: u16::try_from(year).map_err(|_| Error::Invalid("validity year"))?,
            month: u8::try_from(month).map_err(|_| Error::Invalid("validity month"))?,
            day: u8::try_from(day).map_err(|_| Error::Invalid("validity day"))?,
            hour: u8::try_from(hour).map_err(|_| Error::Invalid("validity hour"))?,
            minute: u8::try_from(minute).map_err(|_| Error::Invalid("validity minute"))?,
            second: u8::try_from(second).map_err(|_| Error::Invalid("validity second"))?,
        })
    }
}

impl fmt::Display for Time {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }
}

// ---------------------------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------------------------

/// A distinguished name (RFC 5280 4.1.2.4), kept as its DER encoding including the outer
/// SEQUENCE header. Two names are equal when their octets are equal.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Name<'a> {
    der: &'a [u8],
}

impl fmt::Debug for Name<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Name({})", self.summary())
    }
}

impl<'a> Name<'a> {
    fn parse(t: Tlv<'a>) -> Result<Self, Error> {
        if t.tag != TAG_SEQUENCE {
            return Err(Error::Invalid("Name"));
        }
        let mut rdns = Reader::new(t.content);
        while !rdns.is_empty() {
            let set = rdns.expect(TAG_SET, "RelativeDistinguishedName")?;
            if set.content.is_empty() {
                return Err(Error::Invalid("empty RelativeDistinguishedName"));
            }
            let mut atvs = Reader::new(set.content);
            while !atvs.is_empty() {
                let atv = atvs.expect(TAG_SEQUENCE, "AttributeTypeAndValue")?;
                let mut r = Reader::new(atv.content);
                let ty = r.expect(TAG_OID, "attribute type")?;
                if !oid_ok(ty.content) {
                    return Err(Error::Invalid("attribute type OID"));
                }
                r.read()?;
                r.finish()?;
            }
        }
        Ok(Self { der: t.raw })
    }

    /// The DER encoding of the whole `Name`.
    #[must_use]
    pub fn der(&self) -> &'a [u8] {
        self.der
    }

    /// Whether two names match in the sense of RFC 5280 7.1, for the subset this module
    /// implements: the same number of RDNs in the same order; in each RDN the same number of
    /// attributes with, for each attribute of one, an attribute of the other with the same type
    /// and a matching value. Two values match when they are the same octets, or when both are
    /// `PrintableString` or `UTF8String` holding only ASCII and are equal after ASCII case folding
    /// and the space compression of RFC 4518 2.6.1 (leading and trailing spaces dropped, a run of
    /// spaces equal to a single space, an empty value equal to one of spaces).
    ///
    /// **Not implemented**, so such names compare as unequal unless their octets are equal: the
    /// rest of the RFC 4518 string preparation (Unicode normalisation, the mapping and
    /// prohibition steps, case folding beyond ASCII), `TeletexString`, `BMPString` and
    /// `UniversalString` (optional in 7.1), the special handling of `domainComponent` (7.3), and
    /// matching rules other than `caseIgnoreMatch` (an `IA5String` or a numeric value compares
    /// exactly). An RDN of more than 32 attributes is compared as octets. This errs on the side
    /// of refusing a chain, never of accepting a name that differs.
    #[must_use]
    pub fn matches(&self, other: &Name<'_>) -> bool {
        if self.der == other.der {
            return true;
        }
        let (Ok((a, _)), Ok((b, _))) = (read_tlv(self.der), read_tlv(other.der)) else {
            return false;
        };
        let (mut ra, mut rb) = (Reader::new(a.content), Reader::new(b.content));
        loop {
            match (ra.is_empty(), rb.is_empty()) {
                (true, true) => return true,
                (false, false) => {}
                _ => return false,
            }
            let (Ok(x), Ok(y)) = (ra.read(), rb.read()) else {
                return false;
            };
            if !rdn_matches(x, y) {
                return false;
            }
        }
    }

    /// Whether the name has no attributes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.der.len() == 2
    }

    /// A printable summary such as `O=Example, CN=host`, in the order encoded. For display only:
    /// it is not RFC 4514 (no escaping, no reversal), unknown attribute types print as dotted
    /// OIDs, undecodable values as hex, and control characters as `?`.
    #[must_use]
    pub fn summary(&self) -> String {
        let mut out = String::new();
        // `parse` has validated the structure, so these reads cannot fail; a failure ends the walk.
        let Ok((seq, _)) = read_tlv(self.der) else {
            return out;
        };
        let mut rdns = Reader::new(seq.content);
        let mut first_rdn = true;
        while let Ok(set) = rdns.read() {
            if !first_rdn {
                out.push_str(", ");
            }
            first_rdn = false;
            let mut atvs = Reader::new(set.content);
            let mut first = true;
            while let Ok(atv) = atvs.read() {
                if !first {
                    out.push_str(" + ");
                }
                first = false;
                let mut r = Reader::new(atv.content);
                let (Ok(ty), Ok(val)) = (r.read(), r.read()) else {
                    return out;
                };
                match attribute_label(ty.content) {
                    Some(l) => out.push_str(l),
                    None => out.push_str(&dotted_oid(ty.content)),
                }
                out.push('=');
                out.push_str(&attribute_text(val));
            }
        }
        out
    }
}

/// Most attributes of one RDN that [`Name::matches`] compares pairwise.
const MAX_RDN_ATTRIBUTES: usize = 32;

/// The attribute type (OID contents) and value of each `AttributeTypeAndValue` of an RDN, or
/// `None` for one that has more than [`MAX_RDN_ATTRIBUTES`] or does not read.
fn rdn_attributes(set: Tlv<'_>) -> Option<Vec<(&[u8], Tlv<'_>)>> {
    let mut out = Vec::new();
    let mut atvs = Reader::new(set.content);
    while !atvs.is_empty() {
        if out.len() == MAX_RDN_ATTRIBUTES {
            return None;
        }
        let atv = atvs.read().ok()?;
        let mut r = Reader::new(atv.content);
        let ty = r.read().ok()?;
        let val = r.read().ok()?;
        out.push((ty.content, val));
    }
    Some(out)
}

fn rdn_matches(a: Tlv<'_>, b: Tlv<'_>) -> bool {
    if a.raw == b.raw {
        return true;
    }
    let (Some(xa), Some(xb)) = (rdn_attributes(a), rdn_attributes(b)) else {
        return false;
    };
    xa.len() == xb.len()
        && xa.iter().all(|(ta, va)| {
            xb.iter()
                .any(|(tb, vb)| ta == tb && attribute_value_matches(*va, *vb))
        })
}

fn ascii_words(s: &[u8]) -> impl Iterator<Item = &[u8]> {
    s.split(|c| *c == b' ').filter(|w| !w.is_empty())
}

fn attribute_value_matches(a: Tlv<'_>, b: Tlv<'_>) -> bool {
    if a.raw == b.raw {
        return true;
    }
    let directory_string = |t: u8| t == TAG_PRINTABLE_STRING || t == TAG_UTF8_STRING;
    if !(directory_string(a.tag)
        && directory_string(b.tag)
        && a.content.is_ascii()
        && b.content.is_ascii())
    {
        return false;
    }
    // Space compression and ASCII case folding: compare the words.
    let words = |s| ascii_words(s).collect::<Vec<_>>();
    let (wa, wb) = (words(a.content), words(b.content));
    wa.len() == wb.len() && wa.iter().zip(&wb).all(|(x, y)| x.eq_ignore_ascii_case(y))
}

/// Labels for the attribute types of RFC 5280 4.1.2.4 that carry a short name (`id-at` is
/// 2.5.4, RFC 5280 A.1).
fn attribute_label(oid: &[u8]) -> Option<&'static str> {
    match oid {
        [0x55, 0x04, 3] => Some("CN"),
        [0x55, 0x04, 5] => Some("serialNumber"),
        [0x55, 0x04, 6] => Some("C"),
        [0x55, 0x04, 7] => Some("L"),
        [0x55, 0x04, 8] => Some("ST"),
        [0x55, 0x04, 10] => Some("O"),
        [0x55, 0x04, 11] => Some("OU"),
        _ => None,
    }
}

/// An object identifier in dotted form (X.690 8.19.4 for the first two arcs). Arcs beyond what
/// `u64` holds print as `?`.
fn dotted_oid(c: &[u8]) -> String {
    let mut out = String::new();
    let mut first = true;
    let mut acc: u64 = 0;
    let mut overflow = false;
    for b in c {
        if acc >> 57 != 0 {
            overflow = true;
        }
        acc = (acc << 7) | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            if first {
                let (a, rest) = if acc < 40 {
                    (0, acc)
                } else if acc < 80 {
                    (1, acc - 40)
                } else {
                    (2, acc - 80)
                };
                let _ = write!(out, "{a}.{rest}");
                first = false;
            } else if overflow {
                out.push_str(".?");
            } else {
                let _ = write!(out, ".{acc}");
            }
            acc = 0;
            overflow = false;
        }
    }
    out
}

fn attribute_text(v: Tlv<'_>) -> String {
    const UNIVERSAL: u8 = 0x1c;
    const UTF8: u8 = 0x0c;
    const PRINTABLE: u8 = 0x13;
    const TELETEX: u8 = 0x14;
    const IA5: u8 = 0x16;
    const BMP: u8 = 0x1e;
    let mut s = String::new();
    match v.tag {
        UTF8 => s.push_str(&String::from_utf8_lossy(v.content)),
        PRINTABLE | TELETEX | IA5 => s.extend(v.content.iter().map(|b| char::from(*b))),
        BMP if v.content.len() % 2 == 0 => {
            let units = v
                .content
                .chunks(2)
                .map(|p| u16::from_be_bytes([p[0], p[1]]));
            s.extend(char::decode_utf16(units).map(|r| r.unwrap_or('?')));
        }
        UNIVERSAL if v.content.len() % 4 == 0 => {
            s.extend(v.content.chunks(4).map(|p| {
                char::from_u32(u32::from_be_bytes([p[0], p[1], p[2], p[3]])).unwrap_or('?')
            }));
        }
        _ => {
            s.push('#');
            for b in v.content {
                let _ = write!(s, "{b:02x}");
            }
            return s;
        }
    }
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Certificates
// ---------------------------------------------------------------------------------------------

// Object identifiers as DER contents. `pkcs-1` is 1.2.840.113549.1.1 (RFC 4055 section 6) and
// the algorithms are its arcs 1, 5 and 11 (RFC 3279 2.2.1, 2.3.1; RFC 4055 5); `id-ce` is
// 2.5.29 (RFC 5280 4.2.1) with basicConstraints 19, keyUsage 15, subjectAltName 17 and
// extKeyUsage 37.
const OID_RSA_ENCRYPTION: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_SHA1_WITH_RSA: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05];
const OID_SHA256_WITH_RSA: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_BASIC_CONSTRAINTS: [u8; 3] = [0x55, 0x1d, 19];
const OID_KEY_USAGE: [u8; 3] = [0x55, 0x1d, 15];
const OID_SUBJECT_ALT_NAME: [u8; 3] = [0x55, 0x1d, 17];
const OID_EXT_KEY_USAGE: [u8; 3] = [0x55, 0x1d, 37];

/// `T` of RFC 8017 9.2 note 1 up to the hash, for SHA-1.
const DIGEST_INFO_SHA1: [u8; 15] = [
    0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
];
/// `T` of RFC 8017 9.2 note 1 up to the hash, for SHA-256.
const DIGEST_INFO_SHA256: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

/// `keyUsage` bit `digitalSignature` (RFC 5280 4.2.1.3, bit 0), as a mask of
/// [`Certificate::key_usage`].
pub const KU_DIGITAL_SIGNATURE: u16 = 1 << 0;
/// `keyEncipherment` (bit 2).
pub const KU_KEY_ENCIPHERMENT: u16 = 1 << 2;
/// `keyCertSign` (bit 5).
pub const KU_KEY_CERT_SIGN: u16 = 1 << 5;

/// A signature algorithm this module verifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    /// `sha1WithRSAEncryption`: RSASSA-PKCS1-v1_5 with SHA-1.
    Sha1WithRsa,
    /// `sha256WithRSAEncryption`: RSASSA-PKCS1-v1_5 with SHA-256.
    Sha256WithRsa,
}

/// The decoded `basicConstraints` extension (RFC 5280 4.2.1.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BasicConstraints {
    /// `cA`.
    pub ca: bool,
    /// `pathLenConstraint`.
    pub path_len: Option<u32>,
    /// The extension was marked critical.
    pub critical: bool,
}

/// One `GeneralName` of a `subjectAltName` (RFC 5280 4.2.1.6), undecoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GeneralName<'a> {
    /// The context tag number: 1 `rfc822Name`, 2 `dNSName`, 4 `directoryName`, 6 URI,
    /// 7 `iPAddress` and so on (RFC 5280 4.2.1.6).
    pub number: u8,
    /// The contents octets (for a constructed choice, the contents of the explicit wrapper).
    pub value: &'a [u8],
}

/// The modulus and public exponent of an RSA key, big-endian with the leading zero of the
/// `INTEGER` removed. Always available for an `rsaEncryption` key; converting it to an
/// [`RsaPublicKey`] can fail on size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RsaKeyParts<'a> {
    /// The modulus, big-endian.
    pub modulus_be: &'a [u8],
    /// The public exponent, big-endian.
    pub exponent_be: &'a [u8],
}

impl RsaKeyParts<'_> {
    /// Converts to the key type of [`crate::security`].
    ///
    /// # Errors
    /// [`Error::Unsupported`] for a modulus outside 64 to 256 octets (512 to 2048 bits) or an
    /// exponent above 32 bits; [`Error::Invalid`] for an even modulus or an exponent below 3.
    pub fn to_public_key(&self) -> Result<RsaPublicKey, Error> {
        if !(64..=256).contains(&self.modulus_be.len()) {
            return Err(Error::Unsupported("RSA key size (512 to 2048 bits only)"));
        }
        if self.exponent_be.len() > 4 {
            return Err(Error::Unsupported("RSA public exponent above 32 bits"));
        }
        let e = self
            .exponent_be
            .iter()
            .fold(0u32, |a, b| (a << 8) | u32::from(*b));
        let mut le = self.modulus_be.to_vec();
        le.reverse();
        RsaPublicKey::new(&le, e)
    }
}

/// An `AlgorithmIdentifier`: the OID contents and the whole parameters element, if present.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AlgId<'a> {
    oid: &'a [u8],
    params: Option<&'a [u8]>,
}

impl<'a> AlgId<'a> {
    fn parse(t: Tlv<'a>, what: &'static str) -> Result<Self, Error> {
        if t.tag != TAG_SEQUENCE {
            return Err(Error::Invalid(what));
        }
        let mut r = Reader::new(t.content);
        let oid = r.expect(TAG_OID, what)?;
        if !oid_ok(oid.content) {
            return Err(Error::Invalid("algorithm OID"));
        }
        let params = if r.is_empty() {
            None
        } else {
            Some(r.read()?.raw)
        };
        r.finish()?;
        Ok(Self {
            oid: oid.content,
            params,
        })
    }

    /// The parameters are absent or `NULL` (RFC 4055 5 accepts both for the algorithms here).
    fn params_null_or_absent(&self) -> bool {
        match self.params {
            None => true,
            Some(p) => p == [TAG_NULL, 0],
        }
    }
}

/// A parsed X.509 certificate. Borrows the DER it was parsed from.
#[derive(Debug, Clone)]
pub struct Certificate<'a> {
    /// The whole certificate DER.
    pub der: &'a [u8],
    /// The `tbsCertificate` DER including its header: the octets the signature covers.
    pub tbs: &'a [u8],
    /// The version: 1, 2 or 3.
    pub version: u8,
    /// The contents octets of `serialNumber` (RFC 5280 4.1.2.2 allows up to 20 octets; longer
    /// ones are kept, not refused).
    pub serial: &'a [u8],
    /// The issuer name.
    pub issuer: Name<'a>,
    /// The subject name (empty only when a critical `subjectAltName` carries the identity).
    pub subject: Name<'a>,
    /// `notBefore`.
    pub not_before: Time,
    /// `notAfter`.
    pub not_after: Time,
    /// The OID contents of `signatureAlgorithm`.
    pub signature_oid: &'a [u8],
    /// The `signatureValue` octets.
    pub signature_value: &'a [u8],
    /// The OID contents of the `SubjectPublicKeyInfo` algorithm.
    pub spki_algorithm_oid: &'a [u8],
    /// The `SubjectPublicKeyInfo` DER.
    pub spki: &'a [u8],
    /// The `basicConstraints` extension, if present.
    pub basic_constraints: Option<BasicConstraints>,
    /// The `keyUsage` extension as a mask (bit `n` of RFC 5280 4.2.1.3 is `1 << n`), if present.
    pub key_usage: Option<u16>,
    /// The `extKeyUsage` purposes as OID contents octets, if the extension is present.
    pub ext_key_usage: Option<Vec<&'a [u8]>>,
    /// The `subjectAltName` names, if the extension is present.
    pub subject_alt_names: Option<Vec<GeneralName<'a>>>,
    /// A critical extension other than the four above is present: a path through this
    /// certificate must be refused (RFC 5280 4.2).
    pub unprocessed_critical: bool,
    spki_key: &'a [u8],
    sig_alg_params_ok: bool,
}

impl<'a> Certificate<'a> {
    /// Parses one DER certificate and checks the structure strictly: definite minimal lengths,
    /// the version/extension/unique-identifier relations of RFC 5280 4.1.2.1 and 4.1.2.9, the
    /// two `AlgorithmIdentifier`s of the signature being identical (4.1.2.3), a non-empty issuer,
    /// at most one instance of each extension, `BOOLEAN` `TRUE` as `0xff` and no encoded default
    /// `FALSE` (X.690 11.1, DER). Trailing octets after the certificate are refused. The
    /// signature is not checked here.
    ///
    /// # Errors
    /// [`Error::Truncated`] or [`Error::Invalid`]; [`Error::Unsupported`] for a version above 3;
    /// [`Error::TooLong`] for an input above [`MAX_CERTIFICATE_LEN`].
    #[allow(clippy::too_many_lines)]
    pub fn parse(der: &'a [u8]) -> Result<Self, Error> {
        if der.len() > MAX_CERTIFICATE_LEN {
            return Err(Error::TooLong("certificate"));
        }
        let mut top = Reader::new(der);
        let cert = top.expect(TAG_SEQUENCE, "Certificate")?;
        top.finish()?;
        let mut c = Reader::new(cert.content);
        let tbs = c.expect(TAG_SEQUENCE, "tbsCertificate")?;
        let sig_alg_tlv = c.expect(TAG_SEQUENCE, "signatureAlgorithm")?;
        let sig_val = c.expect(TAG_BIT_STRING, "signatureValue")?;
        c.finish()?;
        let outer_alg = AlgId::parse(sig_alg_tlv, "signatureAlgorithm")?;
        let signature_value = bit_string_octets(sig_val, "signatureValue unused bits")?;

        let mut t = Reader::new(tbs.content);
        // version [0] EXPLICIT Version DEFAULT v1: DER omits the default.
        let mut version = 1u8;
        if let Some(v) = t.optional(0xa0)? {
            let mut r = Reader::new(v.content);
            let i = r.expect(TAG_INTEGER, "version")?;
            r.finish()?;
            integer_minimal(i.content)?;
            version = match i.content {
                [1] => 2,
                [2] => 3,
                [0] => return Err(Error::Invalid("version v1 encoded explicitly")),
                _ => return Err(Error::Unsupported("certificate version above 3")),
            };
        }
        let serial = t.expect(TAG_INTEGER, "serialNumber")?;
        integer_minimal(serial.content)?;
        let inner_alg_tlv = t.expect(TAG_SEQUENCE, "signature")?;
        if inner_alg_tlv.raw != sig_alg_tlv.raw {
            return Err(Error::Invalid(
                "signature algorithms differ (RFC 5280 4.1.2.3)",
            ));
        }
        let issuer = Name::parse(t.expect(TAG_SEQUENCE, "issuer")?)?;
        if issuer.is_empty() {
            return Err(Error::Invalid("empty issuer (RFC 5280 4.1.2.4)"));
        }
        let validity = t.expect(TAG_SEQUENCE, "validity")?;
        let mut vr = Reader::new(validity.content);
        let not_before = Time::parse(vr.read()?)?;
        let not_after = Time::parse(vr.read()?)?;
        vr.finish()?;
        let subject = Name::parse(t.expect(TAG_SEQUENCE, "subject")?)?;
        let spki_tlv = t.expect(TAG_SEQUENCE, "subjectPublicKeyInfo")?;
        let mut sr = Reader::new(spki_tlv.content);
        let spki_alg = AlgId::parse(sr.expect(TAG_SEQUENCE, "SPKI algorithm")?, "SPKI algorithm")?;
        let spki_key = bit_string_octets(
            sr.expect(TAG_BIT_STRING, "subjectPublicKey")?,
            "subjectPublicKey unused bits",
        )?;
        sr.finish()?;
        // issuerUniqueID [1] and subjectUniqueID [2] are IMPLICIT BIT STRINGs: v2 or v3 only.
        let mut unique_ids = false;
        for tag in [0x81, 0x82] {
            if let Some(u) = t.optional(tag)? {
                if u.content.is_empty() {
                    return Err(Error::Invalid("empty unique identifier"));
                }
                unique_ids = true;
            }
        }
        if unique_ids && version < 2 {
            return Err(Error::Invalid("unique identifier in a v1 certificate"));
        }
        let mut basic_constraints = None;
        let mut key_usage = None;
        let mut ext_key_usage = None;
        let mut subject_alt_names = None;
        let mut unprocessed_critical = false;
        if let Some(e) = t.optional(0xa3)? {
            if version != 3 {
                return Err(Error::Invalid("extensions in a certificate below v3"));
            }
            let mut er = Reader::new(e.content);
            let exts = er.expect(TAG_SEQUENCE, "Extensions")?;
            er.finish()?;
            if exts.content.is_empty() {
                return Err(Error::Invalid("empty Extensions"));
            }
            let mut list = Reader::new(exts.content);
            let mut seen: BTreeSet<&[u8]> = BTreeSet::new();
            while !list.is_empty() {
                let ext = list.expect(TAG_SEQUENCE, "Extension")?;
                let mut x = Reader::new(ext.content);
                let id = x.expect(TAG_OID, "extnID")?;
                if !oid_ok(id.content) {
                    return Err(Error::Invalid("extnID"));
                }
                let critical = match x.optional(TAG_BOOLEAN)? {
                    Some(b) if b.content == [0xff] => true,
                    Some(_) => {
                        return Err(Error::Invalid("critical BOOLEAN (DER: TRUE only, as 0xff)"));
                    }
                    None => false,
                };
                let value = x.expect(TAG_OCTET_STRING, "extnValue")?;
                x.finish()?;
                if !seen.insert(id.content) {
                    return Err(Error::Invalid("duplicate extension (RFC 5280 4.2)"));
                }
                match id.content {
                    c if c == OID_BASIC_CONSTRAINTS => {
                        basic_constraints = Some(parse_basic_constraints(value.content, critical)?);
                    }
                    c if c == OID_KEY_USAGE => key_usage = Some(parse_key_usage(value.content)?),
                    c if c == OID_EXT_KEY_USAGE => {
                        ext_key_usage = Some(parse_ext_key_usage(value.content)?);
                    }
                    c if c == OID_SUBJECT_ALT_NAME => {
                        subject_alt_names = Some(parse_subject_alt_name(value.content)?);
                    }
                    _ => unprocessed_critical |= critical,
                }
            }
        }
        t.finish()?;
        Ok(Self {
            der,
            tbs: tbs.raw,
            version,
            serial: serial.content,
            issuer,
            subject,
            not_before,
            not_after,
            signature_oid: outer_alg.oid,
            signature_value,
            spki_algorithm_oid: spki_alg.oid,
            spki: spki_tlv.raw,
            basic_constraints,
            key_usage,
            ext_key_usage,
            subject_alt_names,
            unprocessed_critical,
            spki_key,
            sig_alg_params_ok: outer_alg.params_null_or_absent(),
        })
    }

    /// Whether issuer and subject are the same DER name (RFC 5280 4.1.2.4, compared as octets).
    #[must_use]
    pub fn is_self_issued(&self) -> bool {
        self.issuer == self.subject
    }

    /// The signature algorithm, when it is one this module verifies.
    #[must_use]
    pub fn signature_algorithm(&self) -> Option<SignatureAlgorithm> {
        if !self.sig_alg_params_ok {
            return None;
        }
        match self.signature_oid {
            o if o == OID_SHA1_WITH_RSA => Some(SignatureAlgorithm::Sha1WithRsa),
            o if o == OID_SHA256_WITH_RSA => Some(SignatureAlgorithm::Sha256WithRsa),
            _ => None,
        }
    }

    /// The RSA modulus and exponent of the subject public key (RFC 8017 A.1.1: `RSAPublicKey`
    /// in the `subjectPublicKey` BIT STRING).
    ///
    /// # Errors
    /// [`Error::Unsupported`] when the key is not `rsaEncryption`; [`Error::Invalid`] for a
    /// malformed `RSAPublicKey`, a negative or zero modulus or exponent.
    pub fn rsa_key_parts(&self) -> Result<RsaKeyParts<'a>, Error> {
        let spki_alg = {
            let (outer, _) = read_tlv(self.spki)?;
            let mut r = Reader::new(outer.content);
            AlgId::parse(r.expect(TAG_SEQUENCE, "SPKI algorithm")?, "SPKI algorithm")?
        };
        if spki_alg.oid != OID_RSA_ENCRYPTION {
            return Err(Error::Unsupported(
                "subject public key algorithm (rsaEncryption only)",
            ));
        }
        if !spki_alg.params_null_or_absent() {
            return Err(Error::Invalid("rsaEncryption parameters"));
        }
        let mut top = Reader::new(self.spki_key);
        let seq = top.expect(TAG_SEQUENCE, "RSAPublicKey")?;
        top.finish()?;
        let mut r = Reader::new(seq.content);
        let n = r.expect(TAG_INTEGER, "modulus")?;
        let e = r.expect(TAG_INTEGER, "publicExponent")?;
        r.finish()?;
        let modulus_be = unsigned_magnitude(n.content, "negative RSA modulus")?;
        let exponent_be = unsigned_magnitude(e.content, "negative RSA exponent")?;
        if modulus_be == [0] || exponent_be == [0] {
            return Err(Error::Invalid("zero RSA modulus or exponent"));
        }
        Ok(RsaKeyParts {
            modulus_be,
            exponent_be,
        })
    }

    /// The subject public key as an [`RsaPublicKey`].
    ///
    /// # Errors
    /// Those of [`Certificate::rsa_key_parts`] and [`RsaKeyParts::to_public_key`].
    pub fn public_key(&self) -> Result<RsaPublicKey, Error> {
        self.rsa_key_parts()?.to_public_key()
    }

    /// Verifies this certificate's signature with `issuer_key` (RSASSA-PKCS1-v1_5-VERIFY of
    /// RFC 8017 8.2.2: the signature must be exactly as long as the modulus, and the recovered
    /// block must equal the `EMSA-PKCS1-v1_5` encoding of the hash of `tbsCertificate`, compared
    /// as a whole).
    ///
    /// # Errors
    /// [`Error::Unsupported`] for a signature algorithm other than SHA-1 or SHA-256 with RSA;
    /// [`Error::Invalid`] when the signature does not verify.
    pub fn verify_signature(&self, issuer_key: &RsaPublicKey) -> Result<(), Error> {
        let alg = self.signature_algorithm().ok_or(Error::Unsupported(
            "signature algorithm (SHA-1 or SHA-256 with RSA only)",
        ))?;
        let k = issuer_key.modulus().len();
        if self.signature_value.len() != k {
            return Err(Error::Invalid("signature length"));
        }
        let mut s_le = self.signature_value.to_vec();
        s_le.reverse();
        let mut em = issuer_key
            .public_op(&s_le)
            .map_err(|_| Error::Invalid("signature"))?;
        em.reverse();
        let expected = emsa_pkcs1_v1_5(alg, self.tbs, k)?;
        if em == expected {
            Ok(())
        } else {
            Err(Error::Invalid("signature"))
        }
    }
}

/// `EMSA-PKCS1-v1_5-ENCODE` (RFC 8017 9.2) of `message` for `em_len` octets.
fn emsa_pkcs1_v1_5(
    alg: SignatureAlgorithm,
    message: &[u8],
    em_len: usize,
) -> Result<Vec<u8>, Error> {
    let (prefix, hash): (&[u8], Vec<u8>) = match alg {
        SignatureAlgorithm::Sha1WithRsa => (&DIGEST_INFO_SHA1, sha1(message).to_vec()),
        SignatureAlgorithm::Sha256WithRsa => (&DIGEST_INFO_SHA256, sha256(message).to_vec()),
    };
    let t_len = prefix.len() + hash.len();
    if em_len < t_len + 11 {
        return Err(Error::Invalid("RSA modulus too short"));
    }
    let mut em = Vec::with_capacity(em_len);
    em.extend_from_slice(&[0x00, 0x01]);
    em.resize(em_len - t_len - 1, 0xff);
    em.push(0x00);
    em.extend_from_slice(prefix);
    em.extend_from_slice(&hash);
    Ok(em)
}

fn parse_basic_constraints(extn_value: &[u8], critical: bool) -> Result<BasicConstraints, Error> {
    let mut top = Reader::new(extn_value);
    let seq = top.expect(TAG_SEQUENCE, "BasicConstraints")?;
    top.finish()?;
    let mut r = Reader::new(seq.content);
    let ca = match r.optional(TAG_BOOLEAN)? {
        Some(b) if b.content == [0xff] => true,
        Some(_) => return Err(Error::Invalid("cA BOOLEAN (DER: TRUE only, as 0xff)")),
        None => false,
    };
    let path_len = match r.optional(TAG_INTEGER)? {
        Some(i) => {
            let m = unsigned_magnitude(i.content, "negative pathLenConstraint")?;
            if m.len() > 4 {
                return Err(Error::Invalid("pathLenConstraint too large"));
            }
            Some(m.iter().fold(0u32, |a, b| (a << 8) | u32::from(*b)))
        }
        None => None,
    };
    r.finish()?;
    if path_len.is_some() && !ca {
        return Err(Error::Invalid(
            "pathLenConstraint without cA (RFC 5280 4.2.1.9)",
        ));
    }
    Ok(BasicConstraints {
        ca,
        path_len,
        critical,
    })
}

fn parse_key_usage(extn_value: &[u8]) -> Result<u16, Error> {
    let mut top = Reader::new(extn_value);
    let bs = top.expect(TAG_BIT_STRING, "KeyUsage")?;
    top.finish()?;
    let (unused, bits) = bs
        .content
        .split_first()
        .ok_or(Error::Invalid("empty KeyUsage"))?;
    if bits.is_empty() || bits.len() > 2 || *unused > 7 {
        return Err(Error::Invalid("KeyUsage"));
    }
    let mut v = 0u16;
    for (i, b) in bits.iter().enumerate() {
        for j in 0..8usize {
            if b & (0x80 >> j) != 0 {
                v |= 1 << (i * 8 + j);
            }
        }
    }
    // The unused bits of the last octet must be zero (X.690 11.2.1), and one bit must be set
    // (RFC 5280 4.2.1.3).
    let last = *bits.last().unwrap_or(&0);
    if last & ((1u8 << *unused) - 1) != 0 || v == 0 {
        return Err(Error::Invalid("KeyUsage bits"));
    }
    Ok(v)
}

fn parse_ext_key_usage(extn_value: &[u8]) -> Result<Vec<&[u8]>, Error> {
    let mut top = Reader::new(extn_value);
    let seq = top.expect(TAG_SEQUENCE, "ExtKeyUsageSyntax")?;
    top.finish()?;
    if seq.content.is_empty() {
        return Err(Error::Invalid("empty ExtKeyUsageSyntax"));
    }
    let mut r = Reader::new(seq.content);
    let mut out = Vec::new();
    while !r.is_empty() {
        let o = r.expect(TAG_OID, "KeyPurposeId")?;
        if !oid_ok(o.content) {
            return Err(Error::Invalid("KeyPurposeId"));
        }
        out.push(o.content);
    }
    Ok(out)
}

fn parse_subject_alt_name(extn_value: &[u8]) -> Result<Vec<GeneralName<'_>>, Error> {
    let mut top = Reader::new(extn_value);
    let seq = top.expect(TAG_SEQUENCE, "GeneralNames")?;
    top.finish()?;
    if seq.content.is_empty() {
        return Err(Error::Invalid("empty GeneralNames"));
    }
    let mut r = Reader::new(seq.content);
    let mut out = Vec::new();
    while !r.is_empty() {
        let g = r.read()?;
        // A GeneralName is a CHOICE of context-specific alternatives [0] to [8].
        let number = g.tag & 0x1f;
        if g.tag & 0xc0 != 0x80 || number > 8 {
            return Err(Error::Invalid("GeneralName"));
        }
        out.push(GeneralName {
            number,
            value: g.content,
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Chain validation
// ---------------------------------------------------------------------------------------------

/// Why [`validate_chain`] refused a chain. `index` counts in the path that was validated: 0 is
/// the trust anchor, 1 the first chain certificate that is not the anchor itself, and so on
/// to the server's certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainError {
    /// The chain is empty.
    EmptyChain,
    /// More than [`MAX_CHAIN_CERTS`] certificates.
    ChainTooLong,
    /// A certificate of the chain (by position in the chain) did not parse.
    Parse {
        /// Position in the chain passed in.
        chain_index: usize,
        /// Why.
        error: Error,
    },
    /// A trust anchor (by position in the set passed in) did not parse.
    AnchorParse {
        /// Position in the anchor set.
        anchor: usize,
        /// Why.
        error: Error,
    },
    /// No trust anchor is the first certificate of the chain or its issuer by name.
    UntrustedRoot,
    /// The certificate's issuer name is not the subject name of the one before it.
    IssuerMismatch {
        /// Path index.
        index: usize,
    },
    /// The signature does not verify under the previous certificate's key.
    BadSignature {
        /// Path index.
        index: usize,
    },
    /// The signature algorithm is not SHA-1 or SHA-256 with RSA.
    UnsupportedSignatureAlgorithm {
        /// Path index.
        index: usize,
    },
    /// The key of the certificate at `index` is not a usable RSA key of 512 to 2048 bits (or is
    /// below [`ValidationOptions::min_rsa_bits`]): an issuing certificate, whose key could not
    /// verify the next signature, or the last certificate, the server's own, whose key the client
    /// random is encrypted under (no `rsaEncryption`, parameters other than `NULL` or absent,
    /// trailing data in the `RSAPublicKey`, a negative or zero modulus or exponent).
    UnsupportedKey {
        /// Path index of the certificate whose key is refused.
        index: usize,
    },
    /// `now` is before `notBefore`.
    NotYetValid {
        /// Path index.
        index: usize,
    },
    /// `now` is after `notAfter`.
    Expired {
        /// Path index.
        index: usize,
    },
    /// A certificate that issues another is not a CA: `basicConstraints` is missing or `cA` is
    /// false, or `keyUsage` is present without `keyCertSign` (RFC 5280 4.2.1.9, 4.2.1.3).
    NotCa {
        /// Path index of the certificate that issued the next.
        index: usize,
    },
    /// More non-self-issued intermediates follow than `pathLenConstraint` allows.
    PathLenExceeded {
        /// Path index of the CA whose constraint is exceeded.
        index: usize,
    },
    /// A critical extension this module does not process (RFC 5280 4.2).
    UnsupportedCriticalExtension {
        /// Path index.
        index: usize,
    },
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyChain => f.write_str("empty certificate chain"),
            Self::ChainTooLong => f.write_str("certificate chain too long"),
            Self::Parse { chain_index, error } => {
                write!(f, "certificate {chain_index} of the chain: {error}")
            }
            Self::AnchorParse { anchor, error } => write!(f, "trust anchor {anchor}: {error}"),
            Self::UntrustedRoot => f.write_str("no trust anchor for the chain"),
            Self::IssuerMismatch { index } => {
                write!(f, "certificate {index}: issuer name mismatch")
            }
            Self::BadSignature { index } => write!(f, "certificate {index}: bad signature"),
            Self::UnsupportedSignatureAlgorithm { index } => {
                write!(f, "certificate {index}: unsupported signature algorithm")
            }
            Self::UnsupportedKey { index } => {
                write!(f, "certificate {index}: unsupported issuer key")
            }
            Self::NotYetValid { index } => write!(f, "certificate {index}: not yet valid"),
            Self::Expired { index } => write!(f, "certificate {index}: expired"),
            Self::NotCa { index } => write!(f, "certificate {index}: not a CA"),
            Self::PathLenExceeded { index } => {
                write!(f, "certificate {index}: path length exceeded")
            }
            Self::UnsupportedCriticalExtension { index } => {
                write!(f, "certificate {index}: unsupported critical extension")
            }
        }
    }
}

impl core::error::Error for ChainError {}

/// A chain that validated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainReport {
    /// The position in the anchor set of the trust anchor the path ends in.
    pub anchor: usize,
    /// The number of certificates in the path, anchor included.
    pub path_len: usize,
}

/// How [`validate_chain_with`] compares distinguished names (issuer against the previous
/// subject, a trust anchor's subject against the first certificate's issuer, and the
/// self-issued test of `pathLenConstraint`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NameMatching {
    /// Equal DER octets. Stricter than RFC 5280 7.1 and the default: a name that is the same text
    /// encoded as `PrintableString` in one certificate and `UTF8String` in the other does not chain.
    #[default]
    Der,
    /// [`Name::matches`]: the subset of RFC 5280 7.1 this module implements (ASCII case folding and
    /// space compression, `PrintableString` equal to `UTF8String`).
    Rfc5280,
}

/// Options of [`validate_chain_with`]. [`ValidationOptions::default`] is what [`validate_chain`]
/// does: the trust anchor is checked like any certificate, names are compared as DER, there is no
/// key-size policy beyond the 512 to 2048 bit range of [`RsaPublicKey`], and the leaf's key usage
/// and extended key usage are not examined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidationOptions {
    /// Treat the trust anchor as RFC 5280 6.1.1 (d) *trust anchor information*: only its subject
    /// name and `subjectPublicKeyInfo` are used. Its validity window, `basicConstraints` (so a v1
    /// certificate or one without the extension can be a CA), `keyUsage`, `pathLenConstraint` and
    /// critical extensions are then **not** examined, because 6.1.1 (d) lists none of them as input.
    /// (OpenSSL accepts a v1 or basicConstraints-less root the same way, but does check a root's
    /// validity window; a caller who wants that sets the anchor's expiry elsewhere.) The anchor's
    /// key is still used to verify the next certificate and is subject to `min_rsa_bits`. Default `false`: the anchor must be in its validity window,
    /// carry no unprocessed critical extension and, when it issues, be a CA.
    pub anchor_is_trust_information: bool,
    /// How names are compared. Default [`NameMatching::Der`].
    pub names: NameMatching,
    /// The smallest RSA modulus, in bits (the position of its highest set bit), accepted for any
    /// key that verifies a signature (the anchor's and every issuer's) and for the leaf's key. A
    /// shorter key is reported as [`ChainError::UnsupportedKey`]. Default 0: only the 512 to 2048
    /// bit range of [`RsaPublicKey`] applies, which is a limit of the implementation and not a
    /// statement that a 512-bit modulus is safe (it can be factored by an attacker with modest
    /// resources, so a caller that trusts a 512-bit anchor is trusting a key anyone can forge
    /// with). A caller that wants a floor sets it, for example to 1024 or 2048.
    pub min_rsa_bits: u32,
    /// Require the leaf's `keyUsage`, when the extension is present, to include `keyEncipherment`
    /// (RFC 5280 4.2.1.3; the client random is RSA-encrypted under the leaf's key, MS-RDPBCGR
    /// 5.3.4.1). An absent extension passes. Default `false`.
    pub require_key_encipherment: bool,
    /// Require the leaf's `extKeyUsage`, when the extension is present, to include
    /// `id-kp-serverAuth` (RFC 5280 4.2.1.12). A certificate that names only
    /// `anyExtendedKeyUsage` is refused, which 4.2.1.12 allows ("MAY reject") and OpenSSL's
    /// `sslserver` purpose does. An absent extension passes. Default `false`.
    pub require_server_auth: bool,
}

impl Default for ValidationOptions {
    fn default() -> Self {
        Self {
            anchor_is_trust_information: false,
            names: NameMatching::Der,
            min_rsa_bits: 0,
            require_key_encipherment: false,
            require_server_auth: false,
        }
    }
}

/// Why [`validate_chain_with`] refused a chain: the failures of [`validate_chain`], and the two
/// optional leaf-policy checks of [`ValidationOptions`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationError {
    /// The chain itself did not validate.
    Chain(ChainError),
    /// `require_key_encipherment` is set and the leaf's `keyUsage` lacks `keyEncipherment`.
    KeyUsage {
        /// Path index of the leaf.
        index: usize,
    },
    /// `require_server_auth` is set and the leaf's `extKeyUsage` does not name `id-kp-serverAuth`.
    ExtendedKeyUsage {
        /// Path index of the leaf.
        index: usize,
    },
}

impl From<ChainError> for ValidationError {
    fn from(e: ChainError) -> Self {
        Self::Chain(e)
    }
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Chain(e) => e.fmt(f),
            Self::KeyUsage { index } => {
                write!(f, "certificate {index}: key usage lacks keyEncipherment")
            }
            Self::ExtendedKeyUsage { index } => {
                write!(
                    f,
                    "certificate {index}: extended key usage lacks serverAuth"
                )
            }
        }
    }
}

impl core::error::Error for ValidationError {}

/// `id-kp-serverAuth`, 1.3.6.1.5.5.7.3.1 (RFC 4.2.1.12 with `id-pkix` of A.1), OID contents.
const OID_KP_SERVER_AUTH: [u8; 8] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

/// Validates a certificate chain (root first, the server's certificate last: the order of
/// MS-RDPBCGR 5.3.3.2) against `anchors` at time `now_unix`.
///
/// The path is the trust anchor followed by the chain; the anchor is either byte-identical to
/// the first chain certificate (then that one is not repeated) or has the subject name that is
/// the first certificate's issuer. For each certificate after the anchor: no unprocessed
/// critical extension, issuer name equals the previous subject, the signature verifies under the
/// previous key, and `notBefore <= now <= notAfter` (RFC 5280 4.1.2.5). Every certificate that
/// issues another must have `basicConstraints` with `cA` set and, if `keyUsage` is present,
/// `keyCertSign`; its `pathLenConstraint` bounds the non-self-issued certificates between it and
/// the last. The trust anchor's own signature is not checked (it is trusted by being in the set)
/// but its validity window, constraints and critical extensions are (see
/// [`ValidationOptions::anchor_is_trust_information`] to relax that).
///
/// The server's own `SubjectPublicKeyInfo` is examined too, so a chain that validates always has a
/// leaf for which [`Certificate::public_key`] (and so
/// [`ServerCertificateChain::server_public_key`]) succeeds: `rsaEncryption` with `NULL` or absent
/// parameters, an `RSAPublicKey` with no trailing data, a positive modulus and exponent, 512 to
/// 2048 bits. A leaf that fails this is [`ChainError::UnsupportedKey`] at the leaf's index.
///
/// Anything not listed is out of scope: host name, revocation, policies, name constraints. The
/// leaf's key usage and extended key usage are examined only when asked, by
/// [`validate_chain_with`]. The caller decides what a failure means for the connection.
///
/// # Errors
/// See [`ChainError`]. When several anchors match by name, the error of the first is reported.
pub fn validate_chain(
    chain: &[&[u8]],
    anchors: &[&[u8]],
    now_unix: i64,
) -> Result<ChainReport, ChainError> {
    validate_core(chain, anchors, now_unix, ValidationOptions::default())
}

/// [`validate_chain`] with [`ValidationOptions`]: the trust anchor as trust anchor information,
/// RFC 5280 7.1 name comparison, a minimum RSA key size, and the optional checks of the leaf's
/// key usage and extended key usage.
///
/// # Errors
/// [`ValidationError::Chain`] with what [`validate_chain`] would say, or the leaf-policy errors
/// when the chain is otherwise valid.
pub fn validate_chain_with(
    chain: &[&[u8]],
    anchors: &[&[u8]],
    now_unix: i64,
    options: &ValidationOptions,
) -> Result<ChainReport, ValidationError> {
    let report = validate_core(chain, anchors, now_unix, *options)?;
    let index = report.path_len - 1;
    // The chain parsed in `validate_core`, so the last element parses again.
    let Some(leaf) = chain.last().and_then(|d| Certificate::parse(d).ok()) else {
        return Ok(report);
    };
    if options.require_key_encipherment
        && leaf
            .key_usage
            .is_some_and(|ku| ku & KU_KEY_ENCIPHERMENT == 0)
    {
        return Err(ValidationError::KeyUsage { index });
    }
    if options.require_server_auth
        && leaf
            .ext_key_usage
            .as_ref()
            .is_some_and(|purposes| !purposes.iter().any(|p| *p == OID_KP_SERVER_AUTH))
    {
        return Err(ValidationError::ExtendedKeyUsage { index });
    }
    Ok(report)
}

fn validate_core(
    chain: &[&[u8]],
    anchors: &[&[u8]],
    now_unix: i64,
    options: ValidationOptions,
) -> Result<ChainReport, ChainError> {
    if chain.is_empty() {
        return Err(ChainError::EmptyChain);
    }
    if chain.len() > MAX_CHAIN_CERTS {
        return Err(ChainError::ChainTooLong);
    }
    let mut parsed = Vec::with_capacity(chain.len());
    for (chain_index, der) in chain.iter().enumerate() {
        parsed.push(
            Certificate::parse(der).map_err(|error| ChainError::Parse { chain_index, error })?,
        );
    }
    let mut first_error: Option<ChainError> = None;
    for (anchor_index, anchor_der) in anchors.iter().enumerate() {
        let anchor = Certificate::parse(anchor_der).map_err(|error| ChainError::AnchorParse {
            anchor: anchor_index,
            error,
        })?;
        let rest: &[Certificate<'_>] = if anchor_der == &chain[0] {
            &parsed[1..]
        } else if same_name(options.names, &anchor.subject, &parsed[0].issuer) {
            &parsed
        } else {
            continue;
        };
        let mut path = Vec::with_capacity(rest.len() + 1);
        path.push(anchor);
        path.extend(rest.iter().cloned());
        match validate_path(&path, now_unix, options) {
            Ok(()) => {
                return Ok(ChainReport {
                    anchor: anchor_index,
                    path_len: path.len(),
                });
            }
            Err(e) => {
                first_error.get_or_insert(e);
            }
        }
    }
    Err(first_error.unwrap_or(ChainError::UntrustedRoot))
}

fn same_name(how: NameMatching, a: &Name<'_>, b: &Name<'_>) -> bool {
    match how {
        NameMatching::Der => a.der == b.der,
        NameMatching::Rfc5280 => a.matches(b),
    }
}

/// The length in bits of the modulus (the position of its highest set bit).
fn modulus_bits(parts: &RsaKeyParts<'_>) -> u32 {
    let first = parts.modulus_be.first().copied().unwrap_or(0);
    let octets = u32::try_from(parts.modulus_be.len()).unwrap_or(u32::MAX);
    octets
        .saturating_mul(8)
        .saturating_sub(first.leading_zeros())
}

fn validate_path(
    path: &[Certificate<'_>],
    now: i64,
    options: ValidationOptions,
) -> Result<(), ChainError> {
    let n = path.len();
    for (i, cert) in path.iter().enumerate() {
        // Trust anchor information carries a name and a key only (RFC 5280 6.1.1 (d)).
        let info = i == 0 && options.anchor_is_trust_information;
        if cert.unprocessed_critical && !info {
            return Err(ChainError::UnsupportedCriticalExtension { index: i });
        }
        if i > 0 {
            let issuer = &path[i - 1];
            if !same_name(options.names, &cert.issuer, &issuer.subject) {
                return Err(ChainError::IssuerMismatch { index: i });
            }
            if cert.signature_algorithm().is_none() {
                return Err(ChainError::UnsupportedSignatureAlgorithm { index: i });
            }
            let parts = issuer
                .rsa_key_parts()
                .map_err(|_| ChainError::UnsupportedKey { index: i - 1 })?;
            if modulus_bits(&parts) < options.min_rsa_bits {
                return Err(ChainError::UnsupportedKey { index: i - 1 });
            }
            let key = parts
                .to_public_key()
                .map_err(|_| ChainError::UnsupportedKey { index: i - 1 })?;
            cert.verify_signature(&key)
                .map_err(|_| ChainError::BadSignature { index: i })?;
        }
        if info {
            continue;
        }
        if now < cert.not_before.to_unix() {
            return Err(ChainError::NotYetValid { index: i });
        }
        if now > cert.not_after.to_unix() {
            return Err(ChainError::Expired { index: i });
        }
        if i + 1 < n {
            let ca = cert.basic_constraints.is_some_and(|b| b.ca);
            let ku_ok = cert.key_usage.is_none_or(|ku| ku & KU_KEY_CERT_SIGN != 0);
            if !ca || !ku_ok {
                return Err(ChainError::NotCa { index: i });
            }
            if let Some(limit) = cert.basic_constraints.and_then(|b| b.path_len) {
                // Intermediates after this CA: everything but the last, not self-issued.
                let following = path[i + 1..n - 1]
                    .iter()
                    .filter(|c| !same_name(options.names, &c.issuer, &c.subject))
                    .count();
                if following > limit as usize {
                    return Err(ChainError::PathLenExceeded { index: i });
                }
            }
        }
    }
    // The server's own key: the one the client random is encrypted under must be usable.
    let leaf = n - 1;
    let parts = path[leaf]
        .rsa_key_parts()
        .map_err(|_| ChainError::UnsupportedKey { index: leaf })?;
    if modulus_bits(&parts) < options.min_rsa_bits {
        return Err(ChainError::UnsupportedKey { index: leaf });
    }
    parts
        .to_public_key()
        .map_err(|_| ChainError::UnsupportedKey { index: leaf })?;
    Ok(())
}
