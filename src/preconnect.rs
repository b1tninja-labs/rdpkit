//! The pre-connection PDU of MS-RDPEPS (Remote Desktop Protocol: Session Selection Extension).
//!
//! Layouts: MS-RDPEPS 2.2.1.1 (`RDP_PRECONNECTION_PDU_V1`, 16 octets: `cbSize`, `Flags`, `Version`,
//! `Id`) and 2.2.1.2 (`RDP_PRECONNECTION_PDU_V2`: the V1 header, `cchPCB`, `wszPCB`). Sending rules:
//! 3.1.5, 3.1.5.1, 3.1.5.2. Receiving rules: 3.2.5.1. Windows behaviour and the Hyper-V string form
//! (`GUID` or `GUID;EnhancedMode=1`): Appendix A (section 6) footnotes 1, 2, 5 and 9. Examples:
//! section 4, used verbatim in `tests/preconnect.rs`. See `docs/notes/preconnect.md`.
//!
//! The PDU is **not** TPKT framed: it is sent first on the byte stream, before the X.224 Connection
//! Request, and its own `cbSize` is its length (3.1.5, 3.2.5.1). All integers are little-endian
//! (the section 4 dumps; the prose does not state the byte order, see the notes).
//!
//! What this module refuses: a `cbSize` below 16, equal to 17 or above the largest V2 PDU
//! (18 plus twice 65535); a V2 whose `cbSize` is smaller than `cchPCB` allows; a `Version` of 1 with
//! a `cbSize` above 16 (3.2.5.1, "SHOULD disconnect"); a `wszPCB` that is not well-formed UTF-16 or
//! holds a NUL before its last character. `Flags` is ignored on receipt and `Version` is ignored
//! except for that one rule (2.2.1.1). Octets after `wszPCB` and before `cbSize` are ignored
//! (3.2.5.1 says `cbSize` MUST be at least the computed size; Windows ignores the excess, Appendix A
//! footnote 8).
//!
//! Timing (the 10 second window of 3.1.2 and 3.2.2) and transport are the caller's: this module
//! holds no clock and no socket. Errors carry no PDU content, so a VM GUID never reaches a log.

use alloc::string::String;
use alloc::vec::Vec;

use crate::Error;

/// Octets in `RDP_PRECONNECTION_PDU_V1` (2.2.1.1; 3.1.5.1 says the size is always 16).
pub const V1_LEN: usize = 16;
/// Octets in a V2 PDU with `cchPCB` zero (3.1.5.2: the V1 header plus the 2-octet `cchPCB`).
pub const V2_MIN_LEN: usize = 18;
/// The largest `cbSize` a V2 PDU can carry: `cchPCB` is 16 bits (2.2.1.2), so 18 plus 2 * 65535.
pub const MAX_LEN: usize = V2_MIN_LEN + 2 * 65535;

const VERSION_1: u32 = 1;
const VERSION_2: u32 = 2;

/// A pre-connection PDU (MS-RDPEPS 2.2.1).
///
/// The kind is decided by the size on receipt (3.2.5.1: 16 octets is V1, 18 or more is V2), not by
/// `Version`.
#[derive(Clone, PartialEq, Eq)]
pub enum PreconnectionPdu {
    /// `RDP_PRECONNECTION_PDU_V1`: only the RDP source `Id` (2.2.1.1).
    V1 {
        /// The RDP source ID.
        id: u32,
    },
    /// `RDP_PRECONNECTION_PDU_V2`: `Id` and the opaque string `wszPCB` (2.2.1.2).
    V2 {
        /// The RDP source ID; Windows Hyper-V sends zero and ignores it (Appendix A footnotes 2, 5).
        id: u32,
        /// The personal-connection blob without its terminating NUL. Empty means `cchPCB` is 0.
        /// [`encode`](Self::encode) appends the NUL the Windows server expects (footnote 5);
        /// [`decode`](Self::decode) removes one.
        pcb: String,
    },
}

// The blob can hold a VM GUID; keep it out of `Debug` output.
impl core::fmt::Debug for PreconnectionPdu {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::V1 { id } => f.debug_struct("V1").field("id", id).finish(),
            Self::V2 { id, pcb } => f
                .debug_struct("V2")
                .field("id", id)
                .field("pcb_chars", &pcb.encode_utf16().count())
                .finish_non_exhaustive(),
        }
    }
}

/// Read the total length (`cbSize`) from the first four octets of a PDU, for a stream reader.
///
/// Returns the number of octets a complete PDU occupies. The server MUST read exactly that many
/// and no more (3.2.5.1). The value is bounded by [`MAX_LEN`] so a forged size cannot make a caller
/// buffer more than 131088 octets.
///
/// # Errors
/// [`Error::Truncated`] for fewer than four octets; [`Error::Invalid`] for a size below 16, equal
/// to 17 or above [`MAX_LEN`].
pub fn decode_size(buf: &[u8]) -> Result<usize, Error> {
    let [a, b, c, d, ..] = *buf else {
        return Err(Error::Truncated);
    };
    let size = u32::from_le_bytes([a, b, c, d]);
    let size = usize::try_from(size).map_err(|_| Error::Invalid("preconnection size"))?;
    if size < V1_LEN || size == V1_LEN + 1 || size > MAX_LEN {
        return Err(Error::Invalid("preconnection size"));
    }
    Ok(size)
}

impl PreconnectionPdu {
    /// The Hyper-V form: a V2 PDU, `Id` zero, with the blob of [`hyperv_pcb`].
    ///
    /// # Errors
    /// As [`hyperv_pcb`].
    pub fn hyperv(vm_guid: &str, enhanced_mode: bool) -> Result<Self, Error> {
        Ok(Self::V2 {
            id: 0,
            pcb: hyperv_pcb(vm_guid, enhanced_mode)?,
        })
    }

    /// Encode the PDU (3.1.5.1, 3.1.5.2).
    ///
    /// # Errors
    /// [`Error::Invalid`] if the blob holds a NUL; [`Error::TooLong`] if the blob and its
    /// terminator exceed 65535 UTF-16 code units.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        match self {
            Self::V1 { id } => {
                let mut out = Vec::with_capacity(V1_LEN);
                put_header(&mut out, V1_LEN, VERSION_1, *id);
                Ok(out)
            }
            Self::V2 { id, pcb } => {
                if pcb.contains('\0') {
                    return Err(Error::Invalid("PCB contains NUL"));
                }
                let mut units: Vec<u16> = pcb.encode_utf16().collect();
                if !units.is_empty() {
                    units.push(0);
                }
                let cch = u16::try_from(units.len()).map_err(|_| Error::TooLong("PCB"))?;
                let total = V2_MIN_LEN + 2 * units.len();
                let mut out = Vec::with_capacity(total);
                put_header(&mut out, total, VERSION_2, *id);
                out.extend_from_slice(&cch.to_le_bytes());
                for unit in units {
                    out.extend_from_slice(&unit.to_le_bytes());
                }
                Ok(out)
            }
        }
    }

    /// Decode one PDU from the start of `buf`, returning it and the octets it used. Whatever follows
    /// (the X.224 Connection Request) is left to the caller.
    ///
    /// # Errors
    /// [`Error::Truncated`] if `buf` is shorter than `cbSize`; [`Error::Invalid`] for the
    /// inconsistencies listed in the module documentation.
    pub fn decode_prefix(buf: &[u8]) -> Result<(Self, usize), Error> {
        let size = decode_size(buf)?;
        if buf.len() < size {
            return Err(Error::Truncated);
        }
        let pdu = &buf[..size];
        let version = u32_at(pdu, 8);
        let id = u32_at(pdu, 12);
        if size == V1_LEN {
            return Ok((Self::V1 { id }, size));
        }
        if version == VERSION_1 {
            return Err(Error::Invalid("preconnection V1 version with a V2 size"));
        }
        let cch = usize::from(u16::from_le_bytes([pdu[16], pdu[17]]));
        // The size is at most MAX_LEN, so this cannot overflow and the allocation below is bounded
        // by the octets already in hand.
        if size < V2_MIN_LEN + 2 * cch {
            return Err(Error::Invalid("preconnection cchPCB"));
        }
        let units = pdu[V2_MIN_LEN..V2_MIN_LEN + 2 * cch]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]));
        let mut pcb = String::with_capacity(cch);
        for ch in char::decode_utf16(units) {
            pcb.push(ch.map_err(|_| Error::Invalid("PCB UTF-16"))?);
        }
        if pcb.ends_with('\0') {
            pcb.pop();
        }
        if pcb.contains('\0') {
            return Err(Error::Invalid("PCB contains NUL"));
        }
        Ok((Self::V2 { id, pcb }, size))
    }

    /// Decode a buffer that holds exactly one PDU.
    ///
    /// # Errors
    /// As [`decode_prefix`](Self::decode_prefix), plus [`Error::Invalid`] for octets after the PDU.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let (pdu, used) = Self::decode_prefix(buf)?;
        if used != buf.len() {
            return Err(Error::Invalid("trailing octets after preconnection PDU"));
        }
        Ok(pdu)
    }

    /// Decode as a receiver that supports only V2, such as Windows Hyper-V (Appendix A footnote 9).
    ///
    /// # Errors
    /// As [`decode_prefix`](Self::decode_prefix), plus [`Error::Unsupported`] for a V1 PDU.
    pub fn decode_v2_only(buf: &[u8]) -> Result<(Self, usize), Error> {
        match Self::decode_prefix(buf)? {
            (Self::V1 { .. }, _) => Err(Error::Unsupported("V1 preconnection PDU")),
            ok @ (Self::V2 { .. }, _) => Ok(ok),
        }
    }

    /// Decode as a receiver that supports only V1, such as Windows Remote Assistance (footnote 9).
    ///
    /// # Errors
    /// As [`decode_prefix`](Self::decode_prefix), plus [`Error::Unsupported`] for a V2 PDU.
    pub fn decode_v1_only(buf: &[u8]) -> Result<(Self, usize), Error> {
        match Self::decode_prefix(buf)? {
            (Self::V2 { .. }, _) => Err(Error::Unsupported("V2 preconnection PDU")),
            ok @ (Self::V1 { .. }, _) => Ok(ok),
        }
    }
}

/// Build the personal-connection blob a Hyper-V host expects (Appendix A footnotes 2 and 5): the
/// VM GUID as text, then `;EnhancedMode=1` when `enhanced_mode` is set. Without it the blob is the
/// GUID alone, the form of the older products named in footnote 5.
///
/// The GUID must be `8-4-4-4-12` hexadecimal digits separated by `-`, without braces; the case is
/// kept (footnote 2 says the digits are case-insensitive).
///
/// # Errors
/// [`Error::Invalid`] if `vm_guid` is not in that form. The error does not repeat the text.
pub fn hyperv_pcb(vm_guid: &str, enhanced_mode: bool) -> Result<String, Error> {
    let bytes = vm_guid.as_bytes();
    let well_formed = bytes.len() == 36
        && bytes.iter().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                *b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        });
    if !well_formed {
        return Err(Error::Invalid("VM GUID form"));
    }
    let mut pcb = String::from(vm_guid);
    if enhanced_mode {
        pcb.push_str(";EnhancedMode=1");
    }
    Ok(pcb)
}

fn put_header(out: &mut Vec<u8>, size: usize, version: u32, id: u32) {
    // `size` is at most MAX_LEN, which fits in u32.
    let size = u32::try_from(size).unwrap_or(u32::MAX);
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(&id.to_le_bytes());
}

/// `buf[at..at + 4]` as a little-endian `u32`; the caller has checked the length.
fn u32_at(buf: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]])
}
