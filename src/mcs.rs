//! MCS Connect-Initial and Connect-Response, as RDP carries them in its Basic Settings Exchange.
//!
//! Layouts: ITU-T T.125 (02/1998) clause 7 (ASN.1 of `Connect-Initial`, `Connect-Response`,
//! `DomainParameters`, `Result`) and clauses 11.1 and 11.2, BER per ITU-T X.690 clause 8 (definite
//! lengths; T.125 clause 9 selects BER for the connect MCSPDUs in every protocol version), and the RDP
//! framing in MS-RDPBCGR 2.2.1.3 and 2.2.1.4 (TPKT header, 3-octet X.224 Data TPDU, then the BER
//! PDU). The `userData` octets (the GCC Conference Create Request / Response) are opaque here.
//!
//! The annotated dump in MS-RDPBCGR 4.1.3 encodes `65535` as `02 02 ff ff`. Every T.125
//! `DomainParameters` field is `INTEGER (0..MAX)`, and X.690 8.3.2 and 8.3.3 make `ff ff` the
//! two's-complement value -1, which is outside that range: the dump is not canonical BER. The
//! dump in 4.1.4 pads it correctly (`02 03 00 ff f8`). The decoder accepts the unsigned reading
//! for interoperability and still rejects a redundant leading zero; the encoder always writes
//! the X.690 form (`02 03 00 ff ff`). See `docs/notes/mcs.md`.

use alloc::vec::Vec;

use crate::Error;
use crate::x224::{DATA_TPDU_HEADER, TPKT_HEADER_LEN, decode_tpkt_header, encode_tpkt_header};

/// X.224 class 0 Data TPDU header with EOT set (X.224 13.7.3; MS-RDPBCGR 4.1.3 dump).
const X224_DATA: [u8; 3] = DATA_TPDU_HEADER;
/// BER identifier of `[APPLICATION 101]`, constructed, high-tag-number form.
const TAG_CONNECT_INITIAL: [u8; 2] = [0x7F, 0x65];
/// BER identifier of `[APPLICATION 102]`, constructed, high-tag-number form.
const TAG_CONNECT_RESPONSE: [u8; 2] = [0x7F, 0x66];
const TAG_INTEGER: u8 = 0x02;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_BOOLEAN: u8 = 0x01;
const TAG_ENUMERATED: u8 = 0x0A;
const TAG_SEQUENCE: u8 = 0x30;

/// `DomainParameters` (T.125 clause 7); all eight fields are `INTEGER (0..MAX)`, held as `u32`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DomainParameters {
    /// `maxChannelIds`.
    pub max_channel_ids: u32,
    /// `maxUserIds`.
    pub max_user_ids: u32,
    /// `maxTokenIds`.
    pub max_token_ids: u32,
    /// `numPriorities`.
    pub num_priorities: u32,
    /// `minThroughput`.
    pub min_throughput: u32,
    /// `maxHeight`.
    pub max_height: u32,
    /// `maxMCSPDUsize`.
    pub max_mcs_pdu_size: u32,
    /// `protocolVersion`.
    pub protocol_version: u32,
}

impl DomainParameters {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        let mut body = Vec::new();
        for v in [
            self.max_channel_ids,
            self.max_user_ids,
            self.max_token_ids,
            self.num_priorities,
            self.min_throughput,
            self.max_height,
            self.max_mcs_pdu_size,
            self.protocol_version,
        ] {
            put_integer(&mut body, v)?;
        }
        put_tlv(out, &[TAG_SEQUENCE], &body)
    }

    fn decode_from(r: &mut Reader<'_>) -> Result<Self, Error> {
        let mut seq = Reader::new(r.take_tlv(TAG_SEQUENCE)?);
        let params = Self {
            max_channel_ids: seq.take_integer()?,
            max_user_ids: seq.take_integer()?,
            max_token_ids: seq.take_integer()?,
            num_priorities: seq.take_integer()?,
            min_throughput: seq.take_integer()?,
            max_height: seq.take_integer()?,
            max_mcs_pdu_size: seq.take_integer()?,
            protocol_version: seq.take_integer()?,
        };
        seq.finish()?;
        Ok(params)
    }
}

/// The T.125 `Result` enumeration (clause 7, ASN.1 `Result`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[allow(missing_docs)]
pub enum McsResult {
    Successful = 0,
    DomainMerging = 1,
    DomainNotHierarchical = 2,
    NoSuchChannel = 3,
    NoSuchDomain = 4,
    NoSuchUser = 5,
    NotAdmitted = 6,
    OtherUserId = 7,
    ParametersUnacceptable = 8,
    TokenNotAvailable = 9,
    TokenNotPossessed = 10,
    TooManyChannels = 11,
    TooManyTokens = 12,
    TooManyUsers = 13,
    UnspecifiedFailure = 14,
    UserRejected = 15,
}

impl McsResult {
    const ALL: [Self; 16] = [
        Self::Successful,
        Self::DomainMerging,
        Self::DomainNotHierarchical,
        Self::NoSuchChannel,
        Self::NoSuchDomain,
        Self::NoSuchUser,
        Self::NotAdmitted,
        Self::OtherUserId,
        Self::ParametersUnacceptable,
        Self::TokenNotAvailable,
        Self::TokenNotPossessed,
        Self::TooManyChannels,
        Self::TooManyTokens,
        Self::TooManyUsers,
        Self::UnspecifiedFailure,
        Self::UserRejected,
    ];
}

/// A Client MCS Connect Initial PDU (MS-RDPBCGR 2.2.1.3) with TPKT and X.224 Data headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectInitial {
    /// `callingDomainSelector`.
    pub calling_domain_selector: Vec<u8>,
    /// `calledDomainSelector`.
    pub called_domain_selector: Vec<u8>,
    /// `upwardFlag`.
    pub upward_flag: bool,
    /// `targetParameters`.
    pub target_parameters: DomainParameters,
    /// `minimumParameters`.
    pub minimum_parameters: DomainParameters,
    /// `maximumParameters`.
    pub maximum_parameters: DomainParameters,
    /// `userData`: the GCC Conference Create Request, not interpreted.
    pub user_data: Vec<u8>,
}

impl ConnectInitial {
    /// Encode TPKT header, X.224 Data TPDU and the BER `Connect-Initial`.
    ///
    /// # Errors
    /// [`Error::TooLong`] if the packet exceeds 65535 octets.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut body = Vec::new();
        put_tlv(
            &mut body,
            &[TAG_OCTET_STRING],
            &self.calling_domain_selector,
        )?;
        put_tlv(&mut body, &[TAG_OCTET_STRING], &self.called_domain_selector)?;
        put_tlv(
            &mut body,
            &[TAG_BOOLEAN],
            &[if self.upward_flag { 0xFF } else { 0 }],
        )?;
        self.target_parameters.encode_into(&mut body)?;
        self.minimum_parameters.encode_into(&mut body)?;
        self.maximum_parameters.encode_into(&mut body)?;
        put_tlv(&mut body, &[TAG_OCTET_STRING], &self.user_data)?;
        frame(&TAG_CONNECT_INITIAL, &body)
    }

    /// Decode a complete PDU (the buffer must be exactly one TPKT).
    ///
    /// # Errors
    /// [`Error::Truncated`] if the buffer or a length runs out; [`Error::Invalid`] for a wrong
    /// tag, a redundant INTEGER padding octet, an indefinite length or trailing octets;
    /// [`Error::Unsupported`] for an integer above `u32::MAX` or a length wider than four octets.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(unframe(buf, &TAG_CONNECT_INITIAL)?);
        let calling_domain_selector = r.take_tlv(TAG_OCTET_STRING)?.to_vec();
        let called_domain_selector = r.take_tlv(TAG_OCTET_STRING)?.to_vec();
        let upward_flag = match r.take_tlv(TAG_BOOLEAN)? {
            [b] => *b != 0,
            _ => return Err(Error::Invalid("BOOLEAN length")),
        };
        let target_parameters = DomainParameters::decode_from(&mut r)?;
        let minimum_parameters = DomainParameters::decode_from(&mut r)?;
        let maximum_parameters = DomainParameters::decode_from(&mut r)?;
        let user_data = r.take_tlv(TAG_OCTET_STRING)?.to_vec();
        r.finish()?;
        Ok(Self {
            calling_domain_selector,
            called_domain_selector,
            upward_flag,
            target_parameters,
            minimum_parameters,
            maximum_parameters,
            user_data,
        })
    }
}

/// A Server MCS Connect Response PDU (MS-RDPBCGR 2.2.1.4) with TPKT and X.224 Data headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectResponse {
    /// `result`.
    pub result: McsResult,
    /// `calledConnectId`.
    pub called_connect_id: u32,
    /// `domainParameters`.
    pub domain_parameters: DomainParameters,
    /// `userData`: the GCC Conference Create Response, not interpreted.
    pub user_data: Vec<u8>,
}

impl ConnectResponse {
    /// Encode TPKT header, X.224 Data TPDU and the BER `Connect-Response`.
    ///
    /// # Errors
    /// [`Error::TooLong`] if the packet exceeds 65535 octets.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut body = Vec::new();
        put_tlv(&mut body, &[TAG_ENUMERATED], &[self.result as u8])?;
        put_integer(&mut body, self.called_connect_id)?;
        self.domain_parameters.encode_into(&mut body)?;
        put_tlv(&mut body, &[TAG_OCTET_STRING], &self.user_data)?;
        frame(&TAG_CONNECT_RESPONSE, &body)
    }

    /// Decode a complete PDU (the buffer must be exactly one TPKT).
    ///
    /// # Errors
    /// As [`ConnectInitial::decode`]; also [`Error::Invalid`] for a `result` outside 0..=15.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(unframe(buf, &TAG_CONNECT_RESPONSE)?);
        let result = match r.take_tlv(TAG_ENUMERATED)? {
            [b] => McsResult::ALL
                .get(usize::from(*b))
                .copied()
                .ok_or(Error::Invalid("Result value"))?,
            _ => return Err(Error::Invalid("Result length")),
        };
        let called_connect_id = r.take_integer()?;
        let domain_parameters = DomainParameters::decode_from(&mut r)?;
        let user_data = r.take_tlv(TAG_OCTET_STRING)?.to_vec();
        r.finish()?;
        Ok(Self {
            result,
            called_connect_id,
            domain_parameters,
            user_data,
        })
    }
}

/// Wrap a BER body in the application tag, then the X.224 Data TPDU and TPKT header.
fn frame(tag: &[u8], body: &[u8]) -> Result<Vec<u8>, Error> {
    let mut pdu = Vec::new();
    put_tlv(&mut pdu, tag, body)?;
    let mut out = Vec::with_capacity(TPKT_HEADER_LEN + X224_DATA.len() + pdu.len());
    out.extend_from_slice(&encode_tpkt_header(X224_DATA.len() + pdu.len())?);
    out.extend_from_slice(&X224_DATA);
    out.extend_from_slice(&pdu);
    Ok(out)
}

/// Strip TPKT and X.224 Data headers and the application tag; return the BER body.
fn unframe<'a>(buf: &'a [u8], tag: &[u8]) -> Result<&'a [u8], Error> {
    let total = decode_tpkt_header(buf)?;
    if buf.len() < total {
        return Err(Error::Truncated);
    }
    if buf.len() > total {
        return Err(Error::Invalid("trailing octets after TPKT"));
    }
    let rest = &buf[TPKT_HEADER_LEN..];
    let Some(rest) = rest.strip_prefix(&X224_DATA) else {
        return if rest.len() < X224_DATA.len() {
            Err(Error::Truncated)
        } else {
            Err(Error::Invalid("X.224 Data TPDU"))
        };
    };
    let mut r = Reader::new(rest);
    let body = r.take_tlv_tag(tag)?;
    r.finish()?;
    Ok(body)
}

fn put_tlv(out: &mut Vec<u8>, tag: &[u8], content: &[u8]) -> Result<(), Error> {
    out.extend_from_slice(tag);
    let len = u32::try_from(content.len()).map_err(|_| Error::TooLong("BER length"))?;
    if len < 0x80 {
        out.push(u8::try_from(len).map_err(|_| Error::TooLong("BER length"))?);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        out.push(
            0x80 | u8::try_from(bytes.len() - skip).map_err(|_| Error::TooLong("BER length"))?,
        );
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(content);
    Ok(())
}

/// A non-negative INTEGER in the smallest two's-complement form (X.690 8.3.2).
fn put_integer(out: &mut Vec<u8>, v: u32) -> Result<(), Error> {
    let bytes = v.to_be_bytes();
    let skip = bytes.iter().take_while(|&&b| b == 0).count().min(3);
    let mut content = Vec::with_capacity(5);
    if bytes[skip] & 0x80 != 0 {
        content.push(0);
    }
    content.extend_from_slice(&bytes[skip..]);
    put_tlv(out, &[TAG_INTEGER], &content)
}

struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    fn finish(&self) -> Result<(), Error> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(Error::Invalid("trailing octets in BER structure"))
        }
    }

    fn take_tlv(&mut self, tag: u8) -> Result<&'a [u8], Error> {
        self.take_tlv_tag(&[tag])
    }

    fn take_tlv_tag(&mut self, tag: &[u8]) -> Result<&'a [u8], Error> {
        let Some(rest) = self.buf.strip_prefix(tag) else {
            return if tag.starts_with(self.buf) {
                Err(Error::Truncated)
            } else {
                Err(Error::Invalid("BER tag"))
            };
        };
        let [first, rest @ ..] = rest else {
            return Err(Error::Truncated);
        };
        let (len, rest) = if *first < 0x80 {
            (usize::from(*first), rest)
        } else {
            let n = usize::from(*first & 0x7F);
            match n {
                0 => return Err(Error::Invalid("indefinite BER length")),
                0x7F => return Err(Error::Invalid("BER length octet")),
                5.. => return Err(Error::Unsupported("BER length wider than four octets")),
                _ => {}
            }
            if rest.len() < n {
                return Err(Error::Truncated);
            }
            let (lb, rest) = rest.split_at(n);
            let len = lb.iter().fold(0usize, |a, &b| (a << 8) | usize::from(b));
            (len, rest)
        };
        if rest.len() < len {
            return Err(Error::Truncated);
        }
        let (content, rest) = rest.split_at(len);
        self.buf = rest;
        Ok(content)
    }

    /// Read an INTEGER as an unsigned magnitude; see the module note on the dump in 4.1.3.
    fn take_integer(&mut self) -> Result<u32, Error> {
        let c = self.take_tlv(TAG_INTEGER)?;
        let Some((&first, rest)) = c.split_first() else {
            return Err(Error::Invalid("INTEGER length"));
        };
        if first == 0 && rest.first().is_some_and(|&b| b & 0x80 == 0) {
            return Err(Error::Invalid("redundant INTEGER padding"));
        }
        let digits = if first == 0 { rest } else { c };
        if digits.len() > 4 {
            return Err(Error::Unsupported("INTEGER above u32"));
        }
        Ok(digits.iter().fold(0u32, |a, &b| (a << 8) | u32::from(b)))
    }
}
