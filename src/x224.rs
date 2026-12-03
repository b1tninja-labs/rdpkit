//! TPKT framing and the X.224 class 0 Connection Request / Confirm TPDUs, as RDP uses them.
//!
//! Layouts: ITU-T T.123 (01/2007) clause 8 (TPKT), ITU-T X.224 (11/1995) clauses 13.2.1 (length
//! indicator), 13.2.2 (fixed part), 13.3 and 13.4 (CR and CC) and 13.7 (DT), re-read against the
//! pinned PDFs on 2026-12-02 and cross-checked against ISO/IEC 8073:1997. See
//! `docs/notes/x224.md`. The RDP variable part is not the X.224 13.2.3 parameter list: see
//! [`ConnectionRequest`]. MS-RDPBCGR 2.2.1.1, 2.2.1.1.1, 2.2.1.1.2 (cookie, `RDP_NEG_REQ`, correlation info) and
//! 2.2.1.2.1, 2.2.1.2.2 (`RDP_NEG_RSP`, `RDP_NEG_FAILURE`). See `docs/sources.md`.

use alloc::vec::Vec;

use crate::Error;

/// Octets in a TPKT header.
pub const TPKT_HEADER_LEN: usize = 4;
const TPKT_VERSION: u8 = 3;
/// The class 0 Data TPDU header every RDP PDU after the connection phase starts with
/// (`02 f0 80`): length indicator 2 (X.224 13.2.1), code 1111 000y with ROA 0 (13.7.3 a, b), and
/// octet 3 with EOT = 1 and TPDU-NR = 0 (13.7.3 d, e: bit 8 and bits 7 to 1 of octet 3 in class 0).
pub const DATA_TPDU_HEADER: [u8; 3] = [0x02, 0xF0, 0x80];
const CR_CODE: u8 = 0xE0;
const CC_CODE: u8 = 0xD0;
/// Fixed part after the length indicator: code, DST-REF, SRC-REF, class/option.
const FIXED_AFTER_LI: usize = 6;
const NEG_REQ_TYPE: u8 = 0x01;
const NEG_RSP_TYPE: u8 = 0x02;
const NEG_FAILURE_TYPE: u8 = 0x03;
const CORRELATION_TYPE: u8 = 0x06;
const NEG_LEN: usize = 8;
const CORRELATION_LEN: usize = 36;
/// `CORRELATION_INFO_PRESENT` in the `RDP_NEG_REQ` flags (MS-RDPBCGR 2.2.1.1.1).
pub const CORRELATION_INFO_PRESENT: u8 = 0x08;
/// X.224 13.2.1: the length indicator is one octet, at most 254 (255 is reserved). This bounds a
/// CR as well as a CC. X.224 13.3 also says a CR-TPDU shall not exceed 128 octets, but that
/// statement is not applied here: see [`ConnectionRequest`].
const LI_MAX: usize = 254;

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

/// A Client X.224 Connection Request PDU (MS-RDPBCGR 2.2.1.1).
///
/// The variable part is *not* the X.224 13.2.3 list of code/length/value parameters. RDP puts a
/// routing token or cookie there (13.2.3 would read its first octet, `C` = 0x43, as a parameter
/// code and its second as a length) and an `RDP_NEG_REQ` whose type octet 0x01 has bits 8 and 7
/// zero, a value 13.2.3 says no parameter code uses. This type therefore reads the variable part
/// by the MS-RDPBCGR layout only and rejects an X.224 parameter such as TPDU size (13.3.4 b),
/// which 13.2.3 would have a receiver ignore in a CR-TPDU. User data are not permitted in
/// class 0 (13.3.5) and are reported as unsupported.
///
/// Size limit. The bound is the one-octet length indicator of X.224 13.2.1 (254), not the
/// 128 octets X.224 13.3 gives a CR-TPDU. MS-RDPBCGR 3.2.5.3.1 says a client in possession of a
/// routing token MUST populate `routingToken`, and 2.2.13.1 says the token is the opaque
/// `LoadBalanceInfo` of a Server Redirection PDU, which the client must pass on unchanged; neither
/// bounds its length, and 2.2.1.1 only requires that its length be counted in the Length
/// Indicator. A 128-octet cap would make a legitimate redirection token unusable. The 128-octet
/// rule exists for a general X.224 receiver; RDP's own limit is what the length indicator can
/// express. `encode` and `decode` apply the same bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionRequest {
    /// SRC-REF (DST-REF is always zero).
    pub src_ref: u16,
    /// The routing token or cookie *including* its terminating CR LF, or empty.
    pub routing: Vec<u8>,
    /// The optional negotiation request.
    pub neg_req: Option<NegReq>,
    /// The 16-octet `correlationId`; present exactly when `neg_req` carries
    /// [`CORRELATION_INFO_PRESENT`] (MS-RDPBCGR 2.2.1.1).
    pub correlation_id: Option<[u8; 16]>,
}

impl ConnectionRequest {
    /// Encode the PDU: TPKT header, class 0 CR TPDU, routing text, negotiation request.
    ///
    /// # Errors
    /// [`Error::Invalid`] if `routing` does not end in CR LF, or if `correlation_id` and the
    /// `CORRELATION_INFO_PRESENT` flag disagree; [`Error::TooLong`] if the length indicator
    /// would exceed 254 (X.224 13.2.1).
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if !self.routing.is_empty() && !self.routing.ends_with(b"\r\n") {
            return Err(Error::Invalid("routing text terminator"));
        }
        let flagged = self
            .neg_req
            .is_some_and(|n| n.flags & CORRELATION_INFO_PRESENT != 0);
        if flagged != self.correlation_id.is_some() {
            return Err(Error::Invalid("correlation info against its flag"));
        }
        let var = self.routing.len()
            + if self.neg_req.is_some() { NEG_LEN } else { 0 }
            + if flagged { CORRELATION_LEN } else { 0 };
        let li = FIXED_AFTER_LI + var;
        if li > LI_MAX {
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
        if let Some(id) = self.correlation_id {
            out.extend_from_slice(&[CORRELATION_TYPE, 0, 36, 0]);
            out.extend_from_slice(&id);
            out.extend_from_slice(&[0; 16]);
        }
        Ok(out)
    }

    /// Decode a complete PDU (the buffer must be exactly one TPKT).
    ///
    /// # Errors
    /// [`Error::Truncated`] or [`Error::Invalid`], including a correlation structure that
    /// disagrees with the `CORRELATION_INFO_PRESENT` flag or has a nonzero reserved field.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let tpdu = tpdu_of(buf)?;
        let (src_ref, var) = fixed_part(tpdu, CR_CODE)?;
        // Routing text is whatever precedes its CR LF, unless the variable part is already a
        // negotiation request: its octets (a correlation id may hold 0x0D) must not be scanned.
        let starts_neg = matches!(var, [NEG_REQ_TYPE, _, 8, 0, ..])
            && (var.len() == NEG_LEN
                || (var.len() == NEG_LEN + CORRELATION_LEN && var[NEG_LEN] == CORRELATION_TYPE));
        let routing_end = if starts_neg {
            0
        } else {
            var.windows(2)
                .position(|w| w == b"\r\n")
                .map_or(0, |i| i + 2)
        };
        let (routing, rest) = var.split_at(routing_end);
        let (neg_req, corr) = match rest {
            [] => (None, &[][..]),
            [NEG_REQ_TYPE, flags, 8, 0, p0, p1, p2, p3, corr @ ..] => (
                Some(NegReq {
                    flags: *flags,
                    requested_protocols: u32::from_le_bytes([*p0, *p1, *p2, *p3]),
                }),
                corr,
            ),
            _ => return Err(Error::Invalid("variable part")),
        };
        let flagged = neg_req.is_some_and(|n| n.flags & CORRELATION_INFO_PRESENT != 0);
        let correlation_id = match corr {
            [] if !flagged => None,
            [CORRELATION_TYPE, 0, 36, 0, tail @ ..] if flagged && tail.len() == 32 => {
                if tail[16..].iter().any(|&b| b != 0) {
                    return Err(Error::Invalid("correlation info reserved field"));
                }
                let mut id = [0; 16];
                id.copy_from_slice(&tail[..16]);
                Some(id)
            }
            _ => return Err(Error::Invalid("correlation info against its flag")),
        };
        Ok(Self {
            src_ref,
            routing: routing.to_vec(),
            neg_req,
            correlation_id,
        })
    }
}

/// The negotiation structure of a Connection Confirm (MS-RDPBCGR 2.2.1.2.1, 2.2.1.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NegData {
    /// `RDP_NEG_RSP`: the server's selection.
    Response {
        /// The `flags` octet (for example `EXTENDED_CLIENT_DATA_SUPPORTED`, 0x01).
        flags: u8,
        /// `selectedProtocol`.
        selected_protocol: u32,
    },
    /// `RDP_NEG_FAILURE`: the server refused.
    Failure {
        /// `failureCode`.
        failure_code: u32,
    },
}

impl NegData {
    /// The 8 octets this structure occupies in a Connection Confirm.
    #[must_use]
    pub fn to_bytes(self) -> [u8; NEG_LEN] {
        let (kind, flags, value) = match self {
            Self::Response {
                flags,
                selected_protocol,
            } => (NEG_RSP_TYPE, flags, selected_protocol),
            Self::Failure { failure_code } => (NEG_FAILURE_TYPE, 0, failure_code),
        };
        let [v0, v1, v2, v3] = value.to_le_bytes();
        [kind, flags, 8, 0, v0, v1, v2, v3]
    }

    /// Decode the 8-octet structure.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a wrong length or type, or a nonzero `flags` in a failure.
    pub fn from_bytes(data: &[u8]) -> Result<Self, Error> {
        let [kind, flags, 8, 0, v0, v1, v2, v3] = *data else {
            return Err(Error::Invalid("rdpNegData"));
        };
        let value = u32::from_le_bytes([v0, v1, v2, v3]);
        match kind {
            NEG_RSP_TYPE => Ok(Self::Response {
                flags,
                selected_protocol: value,
            }),
            NEG_FAILURE_TYPE if flags == 0 => Ok(Self::Failure {
                failure_code: value,
            }),
            _ => Err(Error::Invalid("rdpNegData type")),
        }
    }
}

/// A Server X.224 Connection Confirm PDU (MS-RDPBCGR 2.2.1.2); see [`Self::neg_data`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionConfirm {
    /// DST-REF.
    pub dst_ref: u16,
    /// SRC-REF.
    pub src_ref: u16,
    /// The raw variable part (the 8-octet `rdpNegData`, or empty).
    pub variable: Vec<u8>,
}

impl ConnectionConfirm {
    /// Build a confirm carrying `neg`.
    #[must_use]
    pub fn with_neg_data(dst_ref: u16, src_ref: u16, neg: NegData) -> Self {
        Self {
            dst_ref,
            src_ref,
            variable: neg.to_bytes().to_vec(),
        }
    }

    /// Decode the `rdpNegData`, if any.
    ///
    /// # Errors
    /// [`Error::Invalid`] if the variable part is neither empty nor one valid structure.
    pub fn neg_data(&self) -> Result<Option<NegData>, Error> {
        if self.variable.is_empty() {
            Ok(None)
        } else {
            NegData::from_bytes(&self.variable).map(Some)
        }
    }

    /// Encode the PDU.
    ///
    /// # Errors
    /// [`Error::TooLong`] if the TPDU exceeds the 254-octet length-indicator maximum.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let li = FIXED_AFTER_LI + self.variable.len();
        if li > LI_MAX {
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
