//! Fast-path framing: the Client Fast-Path Input Event PDU header (MS-RDPBCGR 2.2.8.1.2, 2.2.8.1.2.1),
//! the Server Fast-Path Update PDU header (2.2.9.1.2), the Fast-Path Update structure
//! (2.2.9.1.2.1) and the fragment reassembly rules of 3.2.5.9.3.1.
//!
//! The crate is sans-I/O: [`pdu_length`] tells a stream reader how many octets the next PDU
//! occupies, [`InputPdu`] and [`OutputPdu`] frame one PDU, [`parse_updates`] splits the update array
//! and [`Reassembler`] joins fragments. A PDU with `dataSignature` keeps its body as ciphertext
//! here; [`OutputPdu::protect`] builds one from a server [`SecurityContext`] and the session opens
//! it. Compressed updates are [`Error::Unsupported`] in the reassembler. Update bodies are opaque octets; [`bitmap_rects`] and [`apply_palette_update`]
//! hand bodies to the decoders in [`crate::display`]. See `docs/notes/fastpath.md`.

use alloc::vec::Vec;

use crate::Error;
use crate::display::{BitmapRect, Framebuffer, parse_bitmap_update};
use crate::info::{HeaderForm, Mac, SEC_SECURE_CHECKSUM, SecurityHeader};
use crate::input::{FastPathEvent, decode_fast_path_events, encode_fast_path_events};
use crate::security::{EncryptionMethod, SecurityContext};

/// `FASTPATH_INPUT_SECURE_CHECKSUM` / `FASTPATH_OUTPUT_SECURE_CHECKSUM` (2.2.8.1.2, 2.2.9.1.2).
pub const FASTPATH_SECURE_CHECKSUM: u8 = 0x1;
/// `FASTPATH_INPUT_ENCRYPTED` / `FASTPATH_OUTPUT_ENCRYPTED` (2.2.8.1.2, 2.2.9.1.2).
pub const FASTPATH_ENCRYPTED: u8 = 0x2;

/// Value `length` MUST hold in the Fast-Path FIPS Information (2.2.8.1.2.1).
pub const FIPS_HEADER_LENGTH: u16 = 0x0010;
/// `TSFIPS_VERSION1` (2.2.8.1.2.1).
pub const TSFIPS_VERSION1: u8 = 0x01;

/// The largest PDU length the one- or two-octet length field can carry (15 bits).
pub const MAX_PDU_LENGTH: usize = 0x7FFF;
/// The length the specification says a PDU SHOULD NOT exceed (2.2.8.1.2, 2.2.9.1.2).
pub const RECOMMENDED_MAX_PDU_LENGTH: usize = 16_383;
/// A default reassembly bound chosen by this crate; the specification states none.
pub const DEFAULT_MAX_REASSEMBLED: usize = 4 * 1024 * 1024;

/// The length field is shorter than the fixed fields it must cover.
const SHORT: Error = Error::Invalid("fast-path length shorter than its header fields");

/// Octets of `dataSignature`.
const SIGNATURE_LEN: usize = 8;
/// Octets of `fipsInformation`.
const FIPS_LEN: usize = 4;

/// `compression` value that says `compressionFlags` follows (`FASTPATH_OUTPUT_COMPRESSION_USED`).
const COMPRESSION_USED: u8 = 0x2;

/// Fast-Path FIPS Information (`TS_FP_FIPS_INFO`, 2.2.8.1.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FipsInfo {
    /// `version`; the specification says it SHOULD be [`TSFIPS_VERSION1`].
    pub version: u8,
    /// `padlen`: octets of padding appended before encryption.
    pub pad_len: u8,
}

/// The security fields of a fast-path header: the two flag bits, `fipsInformation` and
/// `dataSignature`. The `FASTPATH_*_ENCRYPTED` flag is set exactly when `signature` is present.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Security {
    /// `FASTPATH_*_SECURE_CHECKSUM`: salted MAC generation.
    pub secure_checksum: bool,
    /// `fipsInformation`, present when the negotiated method is FIPS.
    pub fips: Option<FipsInfo>,
    /// `dataSignature`; its presence means the body is encrypted. The MAC is not checked here.
    pub signature: Option<[u8; 8]>,
}

impl Security {
    fn flags(&self) -> u8 {
        let mut f = 0;
        if self.secure_checksum {
            f |= FASTPATH_SECURE_CHECKSUM;
        }
        if self.signature.is_some() {
            f |= FASTPATH_ENCRYPTED;
        }
        f
    }

    fn encoded_len(&self) -> usize {
        self.fips.map_or(0, |_| FIPS_LEN) + self.signature.map_or(0, |_| SIGNATURE_LEN)
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        if let Some(f) = self.fips {
            out.extend_from_slice(&FIPS_HEADER_LENGTH.to_le_bytes());
            out.push(f.version);
            out.push(f.pad_len);
        }
        if let Some(s) = self.signature {
            out.extend_from_slice(&s);
        }
    }
}

/// What the first bytes of a fast-path PDU say, before the body.
struct Prefix<'a> {
    first: u8,
    security: Security,
    /// Octets after `dataSignature` (and, for input, after the optional `numEvents`).
    rest: &'a [u8],
    /// Total PDU length from the length field.
    total: usize,
}

/// Total length of the fast-path PDU that starts at `buf[0]`, from `length1` / `length2`.
///
/// Returns the length of the whole PDU including its header, so a stream reader can wait for that
/// many octets before calling `decode`.
///
/// # Errors
///
/// [`Error::Truncated`] if `buf` is too short to hold the length field; [`Error::Invalid`] if
/// the action is not fast-path or the length is shorter than its own field.
pub fn pdu_length(buf: &[u8]) -> Result<usize, Error> {
    let first = *buf.first().ok_or(Error::Truncated)?;
    if first & 0x3 != 0 {
        return Err(if first & 0x3 == 0x3 {
            Error::Unsupported("slow-path PDU where fast-path expected")
        } else {
            Error::Invalid("fast-path action")
        });
    }
    let l1 = *buf.get(1).ok_or(Error::Truncated)?;
    let (total, hdr) = if l1 & 0x80 == 0 {
        (usize::from(l1), 2)
    } else {
        let l2 = *buf.get(2).ok_or(Error::Truncated)?;
        (usize::from(l1 & 0x7F) << 8 | usize::from(l2), 3)
    };
    if total < hdr {
        return Err(Error::Invalid("fast-path length"));
    }
    Ok(total)
}

fn parse_prefix(
    buf: &[u8],
    fips: bool,
    with_num_events: bool,
) -> Result<(Prefix<'_>, Option<u8>), Error> {
    let total = pdu_length(buf)?;
    let pdu = buf.get(..total).ok_or(Error::Truncated)?;
    let first = pdu[0];
    let mut at = if pdu[1] & 0x80 == 0 { 2 } else { 3 };
    let flags = first >> 6;
    let mut security = Security {
        secure_checksum: flags & FASTPATH_SECURE_CHECKSUM != 0,
        ..Security::default()
    };
    if fips {
        let f = pdu.get(at..at + FIPS_LEN).ok_or(SHORT)?;
        if u16::from_le_bytes([f[0], f[1]]) != FIPS_HEADER_LENGTH {
            return Err(Error::Invalid("fast-path FIPS information length"));
        }
        security.fips = Some(FipsInfo {
            version: f[2],
            pad_len: f[3],
        });
        at += FIPS_LEN;
    }
    if flags & FASTPATH_ENCRYPTED != 0 {
        let s = pdu.get(at..at + SIGNATURE_LEN).ok_or(SHORT)?;
        let mut sig = [0u8; SIGNATURE_LEN];
        sig.copy_from_slice(s);
        security.signature = Some(sig);
        at += SIGNATURE_LEN;
    }
    let mut extra = None;
    if with_num_events && first & 0x3C == 0 && security.signature.is_none() {
        extra = Some(*pdu.get(at).ok_or(SHORT)?);
        at += 1;
    }
    Ok((
        Prefix {
            first,
            security,
            rest: &pdu[at..],
            total,
        },
        extra,
    ))
}

/// Write `first`, the length field, the security fields, an optional `numEvents` and the body.
fn encode_pdu(
    first_mid_bits: u8,
    security: &Security,
    num_events: Option<u8>,
    body: &[u8],
) -> Result<Vec<u8>, Error> {
    let fixed = security.encoded_len() + usize::from(num_events.is_some()) + body.len();
    let total = if fixed + 2 <= 0x7F {
        fixed + 2
    } else {
        fixed + 3
    };
    if total > MAX_PDU_LENGTH {
        return Err(Error::TooLong("fast-path PDU"));
    }
    let mut out = Vec::with_capacity(total);
    out.push((first_mid_bits << 2) | (security.flags() << 6));
    if total <= 0x7F {
        // Truncation cannot happen: the branch bounds `total` by 0x7F.
        out.push(u8::try_from(total).map_err(|_| Error::TooLong("fast-path PDU"))?);
    } else {
        let hi = u8::try_from(total >> 8).map_err(|_| Error::TooLong("fast-path PDU"))?;
        out.push(0x80 | hi);
        out.push(u8::try_from(total & 0xFF).map_err(|_| Error::TooLong("fast-path PDU"))?);
    }
    security.encode_into(&mut out);
    if let Some(n) = num_events {
        out.push(n);
    }
    out.extend_from_slice(body);
    Ok(out)
}

/// A Client Fast-Path Input Event PDU (`TS_FP_INPUT_PDU`, 2.2.8.1.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputPdu {
    /// Flags, `fipsInformation` and `dataSignature`.
    pub security: Security,
    /// The number of events in `events` (1 to 255). For an encrypted PDU this is the header
    /// `numEvents` field (1 to 15, or 0 when the count is above 15 and so inside the ciphertext).
    pub num_events: u8,
    /// `fpInputEvents`: the event octets, ciphertext when `security.signature` is present (then
    /// including the optional `numEvents` octet, which is encrypted).
    pub events: Vec<u8>,
}

impl InputPdu {
    /// An unencrypted PDU carrying `events` (encoded through [`crate::input`]).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for no events, [`Error::TooLong`] for more than 255, plus any error
    /// of the event encoder.
    pub fn from_events(events: &[FastPathEvent]) -> Result<Self, Error> {
        let n = u8::try_from(events.len()).map_err(|_| Error::TooLong("fast-path event count"))?;
        Ok(Self {
            security: Security::default(),
            num_events: n,
            events: encode_fast_path_events(events)?,
        })
    }

    /// Encode the PDU. A count above 15 sets the header `numEvents` to zero and writes the
    /// separate `numEvents` octet after `dataSignature`; the length is written in the shortest form.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for zero events, [`Error::TooLong`] if the PDU exceeds 0x7FFF octets.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.security.signature.is_some() {
            // The optional `numEvents` octet follows `dataSignature`, and the data after the
            // signature is the encrypted region (MS-RDPBCGR 3.2.5.8.1.2, figures 11 and 12 of 5.3.8),
            // so for an encrypted PDU it belongs to the ciphertext in `events`: header count 0.
            if self.events.is_empty() {
                return Err(Error::Invalid("fast-path input with no events"));
            }
            return match self.num_events {
                0..=15 => encode_pdu(self.num_events, &self.security, None, &self.events),
                _ => Err(Error::Invalid(
                    "encrypted fast-path input count above 15 lives inside the ciphertext; use 0",
                )),
            };
        }
        if self.num_events == 0 {
            return Err(Error::Invalid("fast-path input event count of zero"));
        }
        if self.num_events <= 15 {
            encode_pdu(self.num_events, &self.security, None, &self.events)
        } else {
            encode_pdu(0, &self.security, Some(self.num_events), &self.events)
        }
    }

    /// Decode the PDU at the start of `buf`; returns it and the octets it occupied. `fips` says
    /// whether the negotiated encryption method is FIPS (the header does not).
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if `buf` is shorter than the length field says; [`Error::Invalid`]
    /// for a non-fast-path action, a length shorter than its fields, or a bad FIPS length.
    pub fn decode(buf: &[u8], fips: bool) -> Result<(Self, usize), Error> {
        let (p, extra) = parse_prefix(buf, fips, true)?;
        let num_events = extra.unwrap_or((p.first >> 2) & 0xF);
        Ok((
            Self {
                security: p.security,
                num_events,
                events: p.rest.to_vec(),
            },
            p.total,
        ))
    }

    /// Decode the events of an unencrypted PDU through [`crate::input`].
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] if the PDU is encrypted (this crate has no cipher), plus any
    /// error of the event decoder.
    pub fn decoded_events(&self) -> Result<Vec<FastPathEvent>, Error> {
        if self.security.signature.is_some() {
            return Err(Error::Unsupported("encrypted fast-path input events"));
        }
        decode_fast_path_events(&self.events, usize::from(self.num_events))
    }
}

/// A Server Fast-Path Update PDU (`TS_FP_UPDATE_PDU`, 2.2.9.1.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputPdu {
    /// Flags, `fipsInformation` and `dataSignature`.
    pub security: Security,
    /// `fpOutputUpdates`: the update array, ciphertext when `security.signature` is present.
    pub updates: Vec<u8>,
}

impl OutputPdu {
    /// Encode the PDU (shortest length form).
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] if the PDU exceeds 0x7FFF octets.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        encode_pdu(0, &self.security, None, &self.updates)
    }

    /// Decode the PDU at the start of `buf`; returns it and the octets it occupied.
    ///
    /// # Errors
    ///
    /// As [`InputPdu::decode`]; additionally [`Error::Invalid`] if the reserved header bits
    /// (which MUST be zero) are set.
    pub fn decode(buf: &[u8], fips: bool) -> Result<(Self, usize), Error> {
        let (p, _) = parse_prefix(buf, fips, false)?;
        if (p.first >> 2) & 0xF != 0 {
            return Err(Error::Invalid("fast-path output header reserved bits"));
        }
        Ok((
            Self {
                security: p.security,
                updates: p.rest.to_vec(),
            },
            p.total,
        ))
    }

    /// The most octets [`OutputPdu::protect`] adds to the update array beyond the length field of
    /// at most three octets: the 8-octet `dataSignature` and, for FIPS, the 4-octet
    /// `fipsInformation` and up to seven octets of padding to a block of eight (5.3.6.2).
    #[must_use]
    pub const fn protection_overhead(method: EncryptionMethod) -> usize {
        match method {
            EncryptionMethod::Fips => FIPS_LEN + SIGNATURE_LEN + 7,
            _ => SIGNATURE_LEN,
        }
    }

    /// Sign and encrypt the update array `updates` with the server end of a Standard RDP Security
    /// session and frame it as one Server Fast-Path Update PDU (MS-RDPBCGR 2.2.9.1.2): the MAC
    /// and the optional `fipsInformation` of 5.3.6 are lifted out of the security header into the
    /// fast-path header, `FASTPATH_OUTPUT_ENCRYPTED` is set, and `FASTPATH_OUTPUT_SECURE_CHECKSUM`
    /// when the salted MAC is in force. Any compression was applied to the updates before this
    /// (3.3.5.9.3: before the MAC and encryption). PDUs must be sent in the order they are
    /// protected, because the cipher is a stream.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] when the PDU would exceed [`MAX_PDU_LENGTH`] (checked before the cipher
    /// moves, so a refusal leaves the session usable).
    pub fn protect(ctx: &mut SecurityContext, updates: &[u8]) -> Result<Vec<u8>, Error> {
        let method = ctx.method();
        if updates.len() + Self::protection_overhead(method) + 3 > MAX_PDU_LENGTH {
            return Err(Error::TooLong("fast-path PDU"));
        }
        let wire = ctx.protect(0, updates)?;
        let form = if method == EncryptionMethod::Fips {
            HeaderForm::Fips
        } else {
            HeaderForm::NonFips
        };
        let (header, cipher) = SecurityHeader::decode(&wire, form)?;
        let (fips, signature) = match header.mac {
            Mac::NonFips(s) => (None, s),
            Mac::Fips {
                version,
                pad_len,
                data_signature,
            } => (Some(FipsInfo { version, pad_len }), data_signature),
            Mac::None => return Err(Error::Invalid("security header form")),
        };
        Self {
            security: Security {
                secure_checksum: header.flags & SEC_SECURE_CHECKSUM != 0,
                fips,
                signature: Some(signature),
            },
            updates: cipher.to_vec(),
        }
        .encode()
    }

    /// Split the update array of an unencrypted PDU; see [`parse_updates`].
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] if the PDU is encrypted, plus the errors of [`parse_updates`].
    pub fn parse_updates(&self) -> Result<Vec<Update<'_>>, Error> {
        if self.security.signature.is_some() {
            return Err(Error::Unsupported("encrypted fast-path updates"));
        }
        parse_updates(&self.updates)
    }
}

/// `updateCode` (2.2.9.1.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateCode {
    /// `FASTPATH_UPDATETYPE_ORDERS` (0x0).
    Orders,
    /// `FASTPATH_UPDATETYPE_BITMAP` (0x1).
    Bitmap,
    /// `FASTPATH_UPDATETYPE_PALETTE` (0x2).
    Palette,
    /// `FASTPATH_UPDATETYPE_SYNCHRONIZE` (0x3).
    Synchronize,
    /// `FASTPATH_UPDATETYPE_SURFCMDS` (0x4).
    SurfaceCommands,
    /// `FASTPATH_UPDATETYPE_PTR_NULL` (0x5).
    PointerHidden,
    /// `FASTPATH_UPDATETYPE_PTR_DEFAULT` (0x6).
    PointerDefault,
    /// `FASTPATH_UPDATETYPE_PTR_POSITION` (0x8).
    PointerPosition,
    /// `FASTPATH_UPDATETYPE_COLOR` (0x9).
    ColorPointer,
    /// `FASTPATH_UPDATETYPE_CACHED` (0xA).
    CachedPointer,
    /// `FASTPATH_UPDATETYPE_POINTER` (0xB).
    NewPointer,
    /// `FASTPATH_UPDATETYPE_LARGE_POINTER` (0xC).
    LargePointer,
}

impl UpdateCode {
    /// The 4-bit wire value.
    #[must_use]
    pub fn value(self) -> u8 {
        match self {
            Self::Orders => 0x0,
            Self::Bitmap => 0x1,
            Self::Palette => 0x2,
            Self::Synchronize => 0x3,
            Self::SurfaceCommands => 0x4,
            Self::PointerHidden => 0x5,
            Self::PointerDefault => 0x6,
            Self::PointerPosition => 0x8,
            Self::ColorPointer => 0x9,
            Self::CachedPointer => 0xA,
            Self::NewPointer => 0xB,
            Self::LargePointer => 0xC,
        }
    }

    /// Parse a 4-bit wire value.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a value the specification does not list (0x7, 0xD to 0xF).
    pub fn from_value(v: u8) -> Result<Self, Error> {
        Ok(match v {
            0x0 => Self::Orders,
            0x1 => Self::Bitmap,
            0x2 => Self::Palette,
            0x3 => Self::Synchronize,
            0x4 => Self::SurfaceCommands,
            0x5 => Self::PointerHidden,
            0x6 => Self::PointerDefault,
            0x8 => Self::PointerPosition,
            0x9 => Self::ColorPointer,
            0xA => Self::CachedPointer,
            0xB => Self::NewPointer,
            0xC => Self::LargePointer,
            _ => return Err(Error::Invalid("fast-path update code")),
        })
    }
}

/// `fragmentation` (2.2.9.1.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fragmentation {
    /// `FASTPATH_FRAGMENT_SINGLE` (0x0).
    Single,
    /// `FASTPATH_FRAGMENT_LAST` (0x1).
    Last,
    /// `FASTPATH_FRAGMENT_FIRST` (0x2).
    First,
    /// `FASTPATH_FRAGMENT_NEXT` (0x3).
    Next,
}

impl Fragmentation {
    fn value(self) -> u8 {
        match self {
            Self::Single => 0,
            Self::Last => 1,
            Self::First => 2,
            Self::Next => 3,
        }
    }

    fn from_value(v: u8) -> Self {
        match v & 0x3 {
            0 => Self::Single,
            1 => Self::Last,
            2 => Self::First,
            _ => Self::Next,
        }
    }
}

/// One Fast-Path Update (`TS_FP_UPDATE`, 2.2.9.1.2.1), borrowing its data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Update<'a> {
    /// `updateCode`.
    pub code: UpdateCode,
    /// `fragmentation`.
    pub fragmentation: Fragmentation,
    /// `compressionFlags`, present when the header's compression field says so.
    pub compression_flags: Option<u8>,
    /// `updateData`.
    pub data: &'a [u8],
}

impl Update<'_> {
    /// Append the update (`updateHeader`, optional `compressionFlags`, `size`, data) to `out`.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] if the data does not fit the 16-bit `size`.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        let size =
            u16::try_from(self.data.len()).map_err(|_| Error::TooLong("fast-path update data"))?;
        let compression = if self.compression_flags.is_some() {
            COMPRESSION_USED
        } else {
            0
        };
        out.push(self.code.value() | (self.fragmentation.value() << 4) | (compression << 6));
        if let Some(c) = self.compression_flags {
            out.push(c);
        }
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(self.data);
        Ok(())
    }
}

/// Parse one update at the start of `buf`; returns it and the octets it occupied.
///
/// # Errors
///
/// [`Error::Truncated`] if the header or the data is cut short; [`Error::Invalid`] for an
/// unlisted update code or the undefined compression value 0x1 (only 0x2 is defined).
pub fn parse_update(buf: &[u8]) -> Result<(Update<'_>, usize), Error> {
    let h = *buf.first().ok_or(Error::Truncated)?;
    let code = UpdateCode::from_value(h & 0xF)?;
    let fragmentation = Fragmentation::from_value(h >> 4);
    let mut at = 1;
    let compression_flags = match h >> 6 {
        0 => None,
        COMPRESSION_USED => {
            at += 1;
            Some(*buf.get(1).ok_or(Error::Truncated)?)
        }
        _ => return Err(Error::Invalid("fast-path update compression field")),
    };
    let s = buf.get(at..at + 2).ok_or(Error::Truncated)?;
    let size = usize::from(u16::from_le_bytes([s[0], s[1]]));
    at += 2;
    let data = buf.get(at..at + size).ok_or(Error::Truncated)?;
    Ok((
        Update {
            code,
            fragmentation,
            compression_flags,
            data,
        },
        at + size,
    ))
}

/// Split `fpOutputUpdates` into its updates. The whole array must be consumed.
///
/// # Errors
///
/// Any error of [`parse_update`]; a truncated last update is [`Error::Truncated`].
pub fn parse_updates(buf: &[u8]) -> Result<Vec<Update<'_>>, Error> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < buf.len() {
        let (u, n) = parse_update(&buf[at..])?;
        out.push(u);
        at += n;
    }
    Ok(out)
}

/// Split `data` into pieces of at most `max_piece` octets with the fragmentation values that
/// make a valid sequence (a single piece is `Single`; otherwise `First`, `Next`..., `Last`).
///
/// # Errors
///
/// [`Error::Invalid`] if `max_piece` is zero or above 0xFFFF.
pub fn fragment(data: &[u8], max_piece: usize) -> Result<Vec<(Fragmentation, &[u8])>, Error> {
    if max_piece == 0 || max_piece > usize::from(u16::MAX) {
        return Err(Error::Invalid("fast-path fragment size"));
    }
    let n = data.chunks(max_piece).count();
    Ok(data
        .chunks(max_piece)
        .enumerate()
        .map(|(i, c)| {
            let f = match (n, i) {
                (0 | 1, _) => Fragmentation::Single,
                (_, 0) => Fragmentation::First,
                (n, i) if i + 1 == n => Fragmentation::Last,
                _ => Fragmentation::Next,
            };
            (f, c)
        })
        .collect())
}

/// A complete update after reassembly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reassembled {
    /// The `updateCode` shared by all fragments.
    pub code: UpdateCode,
    /// The joined `updateData`.
    pub data: Vec<u8>,
}

/// Joins fragmented updates (3.2.5.9.3.1). Any error resets it to idle; the specification says a
/// deviation SHOULD end the connection, so the caller normally stops feeding it.
#[derive(Debug, Clone)]
pub struct Reassembler {
    max: usize,
    state: Option<(UpdateCode, Vec<u8>)>,
}

impl Reassembler {
    /// A reassembler that refuses an update larger than `max` octets in total.
    #[must_use]
    pub fn new(max: usize) -> Self {
        Self { max, state: None }
    }

    /// Whether a fragment sequence is in progress.
    #[must_use]
    pub fn in_progress(&self) -> bool {
        self.state.is_some()
    }

    /// Feed one update in arrival order. Returns the complete update for `Single` and `Last`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a compressed update; [`Error::Invalid`] for a `Next` or
    /// `Last` with no `First`, a `First` or `Single` inside a sequence, or a continuation whose
    /// `updateCode` differs; [`Error::TooLong`] if the total would exceed the bound.
    pub fn push(&mut self, u: &Update<'_>) -> Result<Option<Reassembled>, Error> {
        let r = self.push_inner(u);
        if r.is_err() {
            self.state = None;
        }
        r
    }

    fn push_inner(&mut self, u: &Update<'_>) -> Result<Option<Reassembled>, Error> {
        if u.compression_flags.is_some() {
            return Err(Error::Unsupported("compressed fast-path update"));
        }
        match u.fragmentation {
            Fragmentation::Single => {
                if self.state.is_some() {
                    return Err(Error::Invalid(
                        "single fast-path update inside a fragment sequence",
                    ));
                }
                if u.data.len() > self.max {
                    return Err(Error::TooLong("fast-path update"));
                }
                Ok(Some(Reassembled {
                    code: u.code,
                    data: u.data.to_vec(),
                }))
            }
            Fragmentation::First => {
                if self.state.is_some() {
                    return Err(Error::Invalid(
                        "fast-path first fragment inside a fragment sequence",
                    ));
                }
                if u.data.len() > self.max {
                    return Err(Error::TooLong("fast-path update"));
                }
                self.state = Some((u.code, u.data.to_vec()));
                Ok(None)
            }
            Fragmentation::Next | Fragmentation::Last => {
                let (code, buf) = self.state.as_mut().ok_or(Error::Invalid(
                    "fast-path continuation without a first fragment",
                ))?;
                if *code != u.code {
                    return Err(Error::Invalid("fast-path fragment update code mismatch"));
                }
                if buf.len() + u.data.len() > self.max {
                    return Err(Error::TooLong("fast-path update"));
                }
                buf.extend_from_slice(u.data);
                if u.fragmentation == Fragmentation::Last {
                    Ok(self
                        .state
                        .take()
                        .map(|(code, data)| Reassembled { code, data }))
                } else {
                    Ok(None)
                }
            }
        }
    }
}

/// Parse a reassembled Fast-Path Bitmap Update body through [`parse_bitmap_update`].
///
/// # Errors
///
/// [`Error::Invalid`] if `code` is not [`UpdateCode::Bitmap`], plus the decoder's errors.
pub fn bitmap_rects(code: UpdateCode, data: &[u8]) -> Result<Vec<BitmapRect<'_>>, Error> {
    if code != UpdateCode::Bitmap {
        return Err(Error::Invalid("fast-path update is not a bitmap update"));
    }
    parse_bitmap_update(data)
}

/// Apply a reassembled Fast-Path Palette Update body to `fb`.
///
/// # Errors
///
/// [`Error::Invalid`] if `code` is not [`UpdateCode::Palette`], plus the framebuffer's errors.
pub fn apply_palette_update(
    fb: &mut Framebuffer,
    code: UpdateCode,
    data: &[u8],
) -> Result<(), Error> {
    if code != UpdateCode::Palette {
        return Err(Error::Invalid("fast-path update is not a palette update"));
    }
    fb.apply_palette_update(data)
}
