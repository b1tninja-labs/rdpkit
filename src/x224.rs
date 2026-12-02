//! TPKT framing and the X.224 class 0 Connection Request / Confirm TPDUs, as RDP uses them.
//!
//! Layouts: ITU-T T.123 clause 8 (TPKT), ITU-T X.224 clauses 13.2.1, 13.3 and 13.4 (fixed part),
//! MS-RDPBCGR 2.2.1.1 and 2.2.1.1.1 (cookie, `RDP_NEG_REQ`). See `docs/sources.md`. The
//! Connection Confirm's `rdpNegData` and the correlation-info structure are not read yet and are
//! not decoded.

use alloc::vec::Vec;

use crate::Error;

/// Octets in a TPKT header.
pub const TPKT_HEADER_LEN: usize = 4;
const TPKT_VERSION: u8 = 3;
const CR_CODE: u8 = 0xE0;
const CC_CODE: u8 = 0xD0;
/// Fixed part after the length indicator: code, DST-REF, SRC-REF, class/option.
const FIXED_AFTER_LI: usize = 6;
const NEG_REQ_TYPE: u8 = 0x01;
const NEG_REQ_LEN: usize = 8;
/// X.224 13.3: the CR-TPDU shall not exceed 128 octets.
const CR_MAX: usize = 128;

/// Encode a TPKT header for a TPDU of `tpdu_len` octets.
///
/// # Errors
/// [`Error::TooLong`] if header plus TPDU exceeds 65535 octets.
pub fn encode_tpkt_header(tpdu_len: usize) -> Result<[u8; TPKT_HEADER_LEN], Error> {
    let total = u16::try_from(tpdu_len + TPKT_HEADER_LEN).map_err(|_| Error::TooLong("TPKT"))?;
    let [hi, lo] = total.to_be_bytes();
    Ok([TPKT_VERSION, 0, hi, lo])
}

/// Decode a TPKT header, returning the total packet length (header included).
///
/// # Errors
/// [`Error::Truncated`] for fewer than four octets; [`Error::Invalid`] for a wrong version or a
/// length below the 7-octet minimum.
pub fn decode_tpkt_header(buf: &[u8]) -> Result<usize, Error> {
    let [version, _reserved, hi, lo, ..] = *buf else {
        return Err(Error::Truncated);
    };
    if version != TPKT_VERSION {
        return Err(Error::Invalid("TPKT version"));
    }
    let len = usize::from(u16::from_be_bytes([hi, lo]));
    if len < 7 {
        return Err(Error::Invalid("TPKT length"));
    }
    Ok(len)
}

/// The `RDP_NEG_REQ` structure (MS-RDPBCGR 2.2.1.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NegReq {
    /// The `flags` octet.
    pub flags: u8,
    /// The `requestedProtocols` bit set.
    pub requested_protocols: u32,
}

/// A Client X.224 Connection Request PDU (MS-RDPBCGR 2.2.1.1), without correlation info.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionRequest {
    /// SRC-REF (DST-REF is always zero).
    pub src_ref: u16,
    /// The routing token or cookie *including* its terminating CR LF, or empty.
    pub routing: Vec<u8>,
    /// The optional negotiation request.
    pub neg_req: Option<NegReq>,
}

impl ConnectionRequest {
    /// Encode the PDU: TPKT header, class 0 CR TPDU, routing text, negotiation request.
    ///
    /// # Errors
    /// [`Error::Invalid`] if `routing` does not end in CR LF; [`Error::TooLong`] if the TPDU
    /// exceeds the 128-octet CR limit.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if !self.routing.is_empty() && !self.routing.ends_with(b"\r\n") {
            return Err(Error::Invalid("routing text terminator"));
        }
        let var = self.routing.len()
            + if self.neg_req.is_some() {
                NEG_REQ_LEN
            } else {
                0
            };
        let li = FIXED_AFTER_LI + var;
        if li + 1 > CR_MAX {
            return Err(Error::TooLong("CR TPDU"));
        }
        let mut out = Vec::with_capacity(TPKT_HEADER_LEN + li + 1);
        out.extend_from_slice(&encode_tpkt_header(li + 1)?);
        out.push(u8::try_from(li).map_err(|_| Error::TooLong("CR TPDU"))?);
        out.push(CR_CODE);
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&self.src_ref.to_be_bytes());
        out.push(0);
        out.extend_from_slice(&self.routing);
        if let Some(n) = self.neg_req {
            out.extend_from_slice(&[NEG_REQ_TYPE, n.flags, 8, 0]);
            out.extend_from_slice(&n.requested_protocols.to_le_bytes());
        }
        Ok(out)
    }

    /// Decode a complete PDU (the buffer must be exactly one TPKT).
    ///
    /// # Errors
    /// [`Error::Truncated`], [`Error::Invalid`], or [`Error::Unsupported`] for variable-part
    /// content other than routing text followed by an 8-octet `RDP_NEG_REQ` (correlation info).
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let tpdu = tpdu_of(buf)?;
        let (src_ref, var) = fixed_part(tpdu, CR_CODE)?;
        let routing_end = var
            .windows(2)
            .position(|w| w == b"\r\n")
            .map_or(0, |i| i + 2);
        let (routing, rest) = var.split_at(routing_end);
        let neg_req = match rest {
            [] => None,
            [NEG_REQ_TYPE, flags, 8, 0, p @ ..] if p.len() == 4 => Some(NegReq {
                flags: *flags,
                requested_protocols: u32::from_le_bytes([p[0], p[1], p[2], p[3]]),
            }),
            [NEG_REQ_TYPE, ..] if rest.len() > NEG_REQ_LEN => {
                return Err(Error::Unsupported("correlation info"));
            }
            _ => return Err(Error::Invalid("variable part")),
        };
        Ok(Self {
            src_ref,
            routing: routing.to_vec(),
            neg_req,
        })
    }
}

/// A Server X.224 Connection Confirm PDU (MS-RDPBCGR 2.2.1.2); `rdpNegData` is kept opaque.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionConfirm {
    /// DST-REF.
    pub dst_ref: u16,
    /// SRC-REF.
    pub src_ref: u16,
    /// The raw variable part (the 8-octet `rdpNegData`, or empty); not yet decoded.
    pub variable: Vec<u8>,
}

impl ConnectionConfirm {
    /// Encode the PDU.
    ///
    /// # Errors
    /// [`Error::TooLong`] if the TPDU exceeds the 254-octet length-indicator maximum.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let li = FIXED_AFTER_LI + self.variable.len();
        if li > 254 {
            return Err(Error::TooLong("CC TPDU"));
        }
        let mut out = Vec::with_capacity(TPKT_HEADER_LEN + li + 1);
        out.extend_from_slice(&encode_tpkt_header(li + 1)?);
        out.extend_from_slice(&[
            u8::try_from(li).map_err(|_| Error::TooLong("CC TPDU"))?,
            CC_CODE,
        ]);
        out.extend_from_slice(&self.dst_ref.to_be_bytes());
        out.extend_from_slice(&self.src_ref.to_be_bytes());
        out.push(0);
        out.extend_from_slice(&self.variable);
        Ok(out)
    }

    /// Decode a complete PDU (the buffer must be exactly one TPKT).
    ///
    /// # Errors
    /// [`Error::Truncated`], [`Error::Invalid`] or [`Error::Unsupported`].
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let tpdu = tpdu_of(buf)?;
        let (src_ref, var) = fixed_part(tpdu, CC_CODE)?;
        let dst_ref = u16::from_be_bytes([tpdu[2], tpdu[3]]);
        Ok(Self {
            dst_ref,
            src_ref,
            variable: var.to_vec(),
        })
    }
}

/// Check the TPKT frame and return the TPDU after it.
fn tpdu_of(buf: &[u8]) -> Result<&[u8], Error> {
    let len = decode_tpkt_header(buf)?;
    if buf.len() < len {
        return Err(Error::Truncated);
    }
    if buf.len() > len {
        return Err(Error::Invalid("trailing octets after TPKT"));
    }
    Ok(&buf[TPKT_HEADER_LEN..])
}

/// Validate LI, code and class 0, return SRC-REF and the variable part.
fn fixed_part(tpdu: &[u8], code: u8) -> Result<(u16, &[u8]), Error> {
    let [li, c, _d0, _d1, s0, s1, class, ..] = *tpdu else {
        return Err(Error::Truncated);
    };
    let li = usize::from(li);
    if li == 255 || li < FIXED_AFTER_LI || li + 1 > tpdu.len() {
        return Err(Error::Invalid("length indicator"));
    }
    if li + 1 < tpdu.len() {
        return Err(Error::Unsupported("user data"));
    }
    if c & 0xF0 != code {
        return Err(Error::Invalid("TPDU code"));
    }
    if class >> 4 != 0 {
        return Err(Error::Unsupported("transport class other than 0"));
    }
    Ok((u16::from_be_bytes([s0, s1]), &tpdu[7..=li]))
}
