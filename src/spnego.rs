//! SPNEGO tokens (RFC 4178 section 4, MS-SPNG 2.2), sans I/O, strict DER.
//!
//! [`NegTokenInit`] and [`NegTokenResp`] are the two `NegotiationToken` alternatives. The first
//! token of an exchange travels inside the GSS-API `InitialContextToken` framing (RFC 4178 4.2, RFC
//! 2743 3.1): [`NegTokenInit::encode_initial_context_token`]. Every later token is a bare
//! `NegotiationToken` ([`NegTokenResp::encode`], [`decode_negotiation_token`]).
//!
//! Decoding is bounded ([`MAX_TOKEN`], [`MAX_MECHS`]) and returns [`Error`] for anything else: it
//! never panics. Encodings are canonical DER, so decode then encode returns the input, except that
//! unknown extension fields (RFC 4178 section 6) are skipped on decode.
//!
//! The `mechListMIC` input is [`mech_list_der`]. Computing and checking the MIC itself belongs to
//! the NTLM session (`credssp::NtlmSession::sign_restoring_handle`). See `docs/notes/spnego.md`.

use alloc::vec::Vec;
use core::fmt;

use crate::Error;
use crate::credssp::{Reader, tlv};

/// Content octets of the OID of SPNEGO, 1.3.6.1.5.5.2 (RFC 4178 4.2; bytes as in the MS-SPNG 4
/// dump, `06 06 2b 06 01 05 05 02`).
pub const OID_SPNEGO: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
/// Content octets of the NTLM mechanism OID, 1.3.6.1.4.1.311.2.2.10 (MS-SPNG 4: "NLMP", bytes
/// `06 0a 2b 06 01 04 01 82 37 02 02 0a`).
pub const OID_NTLM: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a];
/// Content octets of the Kerberos V5 OID, 1.2.840.113554.1.2.2 (RFC 4178 Appendix D).
pub const OID_KERBEROS_V5: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02];

/// Largest token this module decodes.
pub const MAX_TOKEN: usize = 1 << 20;
/// Most mechanisms in a `MechTypeList`.
pub const MAX_MECHS: usize = 16;
/// Longest OID, in content octets.
const MAX_OID: usize = 32;
/// Longest `reqFlags` BIT STRING contents (unused-bits octet plus 32 bits).
const MAX_REQ_FLAGS: usize = 5;

const TAG_APPLICATION_0: u8 = 0x60;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_ENUMERATED: u8 = 0x0a;
const fn ctx(n: u8) -> u8 {
    0xa0 | n
}

/// `negState` of a [`NegTokenResp`] (RFC 4178 4.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NegState {
    /// `accept-completed` (0).
    AcceptCompleted,
    /// `accept-incomplete` (1).
    AcceptIncomplete,
    /// `reject` (2).
    Reject,
    /// `request-mic` (3).
    RequestMic,
}

impl NegState {
    fn value(self) -> u8 {
        match self {
            Self::AcceptCompleted => 0,
            Self::AcceptIncomplete => 1,
            Self::Reject => 2,
            Self::RequestMic => 3,
        }
    }

    fn from_value(v: u8) -> Result<Self, Error> {
        match v {
            0 => Ok(Self::AcceptCompleted),
            1 => Ok(Self::AcceptIncomplete),
            2 => Ok(Self::Reject),
            3 => Ok(Self::RequestMic),
            _ => Err(Error::Invalid("negState value")),
        }
    }
}

/// A `NegTokenInit` (RFC 4178 4.2.1), or the MS-SPNG 2.2.1 `NegTokenInit2`, which has the same
/// outer tag and adds `negHints`.
///
/// Mechanism OIDs are held as their content octets (see [`OID_NTLM`]). Token contents are
/// opaque: a `mechToken` or `mechListMIC` may hold key-derived signatures, so `Debug` shows
/// lengths only.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct NegTokenInit {
    /// `mechTypes`, most preferred first.
    pub mech_types: Vec<Vec<u8>>,
    /// `reqFlags`, the BIT STRING contents (unused-bits octet, then the flag octets). RFC 4178
    /// says to omit it and the acceptor to ignore it.
    pub req_flags: Option<Vec<u8>>,
    /// The optimistic mechanism token.
    pub mech_token: Option<Vec<u8>>,
    /// MS-SPNG `negHints`: the contents of the `NegHints` SEQUENCE, kept raw and checked only to
    /// be well-formed TLVs. When present, `mechListMIC` is tag `[4]` instead of `[3]`.
    pub neg_hints: Option<Vec<u8>>,
    /// `mechListMIC`.
    pub mech_list_mic: Option<Vec<u8>>,
}

/// A `NegTokenResp` (RFC 4178 4.2.2). Debug shows lengths only.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct NegTokenResp {
    /// `negState`, required in the first reply from the acceptor.
    pub neg_state: Option<NegState>,
    /// `supportedMech`, content octets of the OID; only in the first reply.
    pub supported_mech: Option<Vec<u8>>,
    /// `responseToken`.
    pub response_token: Option<Vec<u8>>,
    /// `mechListMIC`.
    pub mech_list_mic: Option<Vec<u8>>,
}

/// A decoded `NegotiationToken` (RFC 4178 4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NegotiationToken {
    /// `negTokenInit [0]`.
    Init(NegTokenInit),
    /// `negTokenResp [1]`.
    Resp(NegTokenResp),
}

struct Len(usize);
impl fmt::Debug for Len {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{} octets>", self.0)
    }
}

fn lens(v: Option<&Vec<u8>>) -> Option<Len> {
    v.map(|x| Len(x.len()))
}

impl fmt::Debug for NegTokenInit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NegTokenInit")
            .field("mech_types", &self.mech_types.len())
            .field("req_flags", &lens(self.req_flags.as_ref()))
            .field("mech_token", &lens(self.mech_token.as_ref()))
            .field("neg_hints", &lens(self.neg_hints.as_ref()))
            .field("mech_list_mic", &lens(self.mech_list_mic.as_ref()))
            .finish()
    }
}

impl fmt::Debug for NegTokenResp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NegTokenResp")
            .field("neg_state", &self.neg_state)
            .field("supported_mech", &self.supported_mech)
            .field("response_token", &lens(self.response_token.as_ref()))
            .field("mech_list_mic", &lens(self.mech_list_mic.as_ref()))
            .finish()
    }
}

fn check_oid(content: &[u8]) -> Result<(), Error> {
    // X.690 8.19: base-128 subidentifiers, minimal (no leading 0x80), last octet without the
    // continuation bit. At least one subidentifier.
    if content.is_empty() || content.len() > MAX_OID {
        return Err(Error::Invalid("OID length"));
    }
    if content.last().is_some_and(|b| b & 0x80 != 0) {
        return Err(Error::Invalid("OID not terminated"));
    }
    let mut start = true;
    for &b in content {
        if start && b == 0x80 {
            return Err(Error::Invalid("OID subidentifier not minimal"));
        }
        start = b & 0x80 == 0;
    }
    Ok(())
}

fn oid_tlv(content: &[u8]) -> Result<Vec<u8>, Error> {
    check_oid(content)?;
    tlv(TAG_OID, content)
}

/// DER of a `MechTypeList`: `SEQUENCE OF OBJECT IDENTIFIER`. This, and not the `[0]`-tagged
/// field, is the input of the `mechListMIC` (RFC 4178 section 5).
///
/// # Errors
///
/// [`Error::Invalid`] for an empty list, more than [`MAX_MECHS`] entries or a malformed OID.
pub fn mech_list_der(mechs: &[Vec<u8>]) -> Result<Vec<u8>, Error> {
    if mechs.is_empty() || mechs.len() > MAX_MECHS {
        return Err(Error::Invalid("mechTypes count"));
    }
    let mut body = Vec::new();
    for m in mechs {
        body.extend_from_slice(&oid_tlv(m)?);
    }
    tlv(TAG_SEQUENCE, &body)
}

fn ctx_octets(n: u8, data: &[u8]) -> Result<Vec<u8>, Error> {
    tlv(ctx(n), &tlv(TAG_OCTET_STRING, data)?)
}

impl NegTokenInit {
    /// DER of the `NegotiationToken` (`[0] NegTokenInit`), without the GSS-API framing.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for an empty or oversized mechanism list, a malformed OID or
    /// `reqFlags`; [`Error::TooLong`] when a length does not fit.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut body = tlv(ctx(0), &mech_list_der(&self.mech_types)?)?;
        if let Some(f) = &self.req_flags {
            check_req_flags(f)?;
            body.extend_from_slice(&tlv(ctx(1), &tlv(TAG_BIT_STRING, f)?)?);
        }
        if let Some(t) = &self.mech_token {
            body.extend_from_slice(&ctx_octets(2, t)?);
        }
        let mic_tag = if let Some(h) = &self.neg_hints {
            check_hints(h)?;
            body.extend_from_slice(&tlv(ctx(3), &tlv(TAG_SEQUENCE, h)?)?);
            4
        } else {
            3
        };
        if let Some(m) = &self.mech_list_mic {
            body.extend_from_slice(&ctx_octets(mic_tag, m)?);
        }
        tlv(ctx(0), &tlv(TAG_SEQUENCE, &body)?)
    }

    /// The `InitialContextToken` of RFC 2743 3.1 as RFC 4178 4.2 uses it:
    /// `[APPLICATION 0] { OID of SPNEGO, NegotiationToken }`.
    ///
    /// # Errors
    ///
    /// As [`NegTokenInit::encode`].
    pub fn encode_initial_context_token(&self) -> Result<Vec<u8>, Error> {
        let mut body = oid_tlv(OID_SPNEGO)?;
        body.extend_from_slice(&self.encode()?);
        tlv(TAG_APPLICATION_0, &body)
    }

    /// DER of the `MechTypeList` of this token, the `mechListMIC` input.
    ///
    /// # Errors
    ///
    /// As [`mech_list_der`].
    pub fn mech_list_der(&self) -> Result<Vec<u8>, Error> {
        mech_list_der(&self.mech_types)
    }

    fn decode_body(body: &[u8]) -> Result<Self, Error> {
        let mut seq = Reader::new(body);
        let inner = seq.take(TAG_SEQUENCE, "NegTokenInit tag")?;
        seq.finish()?;
        let mut r = Reader::new(inner);
        let list = r.take(ctx(0), "mechTypes missing")?;
        let mut lr = Reader::new(list);
        let oids = lr.take(TAG_SEQUENCE, "MechTypeList tag")?;
        lr.finish()?;
        let mut mech_types = Vec::new();
        let mut or = Reader::new(oids);
        while !or.is_empty() {
            if mech_types.len() == MAX_MECHS {
                return Err(Error::Invalid("mechTypes count"));
            }
            let o = or.take(TAG_OID, "mechType tag")?;
            check_oid(o)?;
            mech_types.push(o.to_vec());
        }
        if mech_types.is_empty() {
            return Err(Error::Invalid("mechTypes empty"));
        }
        let mut out = Self {
            mech_types,
            ..Self::default()
        };
        if r.peek() == Some(ctx(1)) {
            let b = r.take(ctx(1), "reqFlags")?;
            let mut br = Reader::new(b);
            let f = br.take(TAG_BIT_STRING, "reqFlags tag")?;
            br.finish()?;
            check_req_flags(f)?;
            out.req_flags = Some(f.to_vec());
        }
        out.mech_token = optional_octets(&mut r, 2, "mechToken")?;
        let mut mic_tag = 3;
        if r.peek() == Some(ctx(3)) {
            // `[3]` is mechListMIC in NegTokenInit and negHints in NegTokenInit2 (MS-SPNG 2.2.1);
            // the inner tag tells them apart.
            let b = r.take(ctx(3), "negHints")?;
            let mut hr = Reader::new(b);
            #[allow(clippy::single_match_else)]
            match hr.peek() {
                Some(TAG_SEQUENCE) => {
                    let h = hr.take(TAG_SEQUENCE, "negHints tag")?;
                    hr.finish()?;
                    check_hints(h)?;
                    out.neg_hints = Some(h.to_vec());
                    mic_tag = 4;
                }
                _ => {
                    let m = hr.take(TAG_OCTET_STRING, "mechListMIC tag")?;
                    hr.finish()?;
                    out.mech_list_mic = Some(m.to_vec());
                    mic_tag = 0;
                }
            }
        }
        if mic_tag == 4 {
            out.mech_list_mic = optional_octets(&mut r, 4, "mechListMIC")?;
        }
        skip_unknown_fields(&mut r, 4)?;
        r.finish()?;
        Ok(out)
    }
}

/// RFC 4178 section 6: "Implementations receiving unknown fields MUST ignore these fields."
/// Extensions of a `SEQUENCE` come after the known fields with higher tag numbers, so what is
/// left once the known fields have been read, if it is context-tagged `[n]` with `n` above
/// `highest_known`, is skipped (as a whole TLV, so it must still be well-formed DER). A repeated
/// or out-of-order known field has a tag at or below `highest_known` and stays an error, as does
/// anything that is not a context tag.
fn skip_unknown_fields(r: &mut Reader<'_>, highest_known: u8) -> Result<(), Error> {
    while let Some(t) = r.peek() {
        // Constructed, context class, single-octet tag number (X.690 8.1.2).
        let number = t & 0x1f;
        if t & 0xe0 != 0xa0 || number == 0x1f || number <= highest_known {
            break;
        }
        r.take_tlv()?;
    }
    Ok(())
}

fn optional_octets(
    r: &mut Reader<'_>,
    n: u8,
    what: &'static str,
) -> Result<Option<Vec<u8>>, Error> {
    if r.peek() != Some(ctx(n)) {
        return Ok(None);
    }
    let b = r.take(ctx(n), what)?;
    let mut br = Reader::new(b);
    let v = br.take(TAG_OCTET_STRING, what)?;
    br.finish()?;
    Ok(Some(v.to_vec()))
}

fn check_req_flags(f: &[u8]) -> Result<(), Error> {
    // BIT STRING contents: unused-bit count, then the bits (X.690 8.6). DER: the unused bits are
    // zero (11.2.1 as applied to a bit string).
    let (&unused, bits) = f.split_first().ok_or(Error::Invalid("reqFlags empty"))?;
    if f.len() > MAX_REQ_FLAGS || unused > 7 {
        return Err(Error::Invalid("reqFlags"));
    }
    if bits.is_empty() && unused != 0 {
        return Err(Error::Invalid("reqFlags"));
    }
    if unused > 0 {
        if let Some(last) = bits.last() {
            if last & ((1u8 << unused) - 1) != 0 {
                return Err(Error::Invalid("reqFlags padding bits"));
            }
        }
    }
    Ok(())
}

fn check_hints(h: &[u8]) -> Result<(), Error> {
    let mut r = Reader::new(h);
    while !r.is_empty() {
        r.take_tlv()?;
    }
    Ok(())
}

impl NegTokenResp {
    /// DER of the `NegotiationToken` (`[1] NegTokenResp`). Tokens after the first are not framed.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a malformed OID; [`Error::TooLong`] when a length does not fit.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut body = Vec::new();
        if let Some(s) = self.neg_state {
            body.extend_from_slice(&tlv(ctx(0), &tlv(TAG_ENUMERATED, &[s.value()])?)?);
        }
        if let Some(m) = &self.supported_mech {
            body.extend_from_slice(&tlv(ctx(1), &oid_tlv(m)?)?);
        }
        if let Some(t) = &self.response_token {
            body.extend_from_slice(&ctx_octets(2, t)?);
        }
        if let Some(m) = &self.mech_list_mic {
            body.extend_from_slice(&ctx_octets(3, m)?);
        }
        tlv(ctx(1), &tlv(TAG_SEQUENCE, &body)?)
    }

    fn decode_body(body: &[u8]) -> Result<Self, Error> {
        let mut seq = Reader::new(body);
        let inner = seq.take(TAG_SEQUENCE, "NegTokenResp tag")?;
        seq.finish()?;
        let mut r = Reader::new(inner);
        let mut out = Self::default();
        if r.peek() == Some(ctx(0)) {
            let b = r.take(ctx(0), "negState")?;
            let mut br = Reader::new(b);
            let e = br.take(TAG_ENUMERATED, "negState tag")?;
            br.finish()?;
            let [v] = e else {
                return Err(Error::Invalid("negState length"));
            };
            out.neg_state = Some(NegState::from_value(*v)?);
        }
        if r.peek() == Some(ctx(1)) {
            let b = r.take(ctx(1), "supportedMech")?;
            let mut br = Reader::new(b);
            let o = br.take(TAG_OID, "supportedMech tag")?;
            br.finish()?;
            check_oid(o)?;
            out.supported_mech = Some(o.to_vec());
        }
        out.response_token = optional_octets(&mut r, 2, "responseToken")?;
        out.mech_list_mic = optional_octets(&mut r, 3, "mechListMIC")?;
        // `[4]` is the MS-SPNG Late Fallback `mechTypes`: known, not built, so not skipped.
        skip_unknown_fields(&mut r, 4)?;
        r.finish()?;
        Ok(out)
    }
}

/// Decode a bare `NegotiationToken` (the form of every token after the first).
///
/// # Errors
///
/// [`Error::Truncated`], [`Error::Invalid`] for anything not strict DER of RFC 4178 4.2 (wrong
/// order, repeated fields, trailing octets, non-minimal lengths), and [`Error::TooLong`] above
/// [`MAX_TOKEN`]. Unknown extension fields (context tags above the known ones) are skipped, as
/// RFC 4178 section 6 requires; the MS-SPNG Late Fallback field `[4]` of a `NegTokenResp` is not
/// skipped but refused. Never panics.
pub fn decode_negotiation_token(buf: &[u8]) -> Result<NegotiationToken, Error> {
    if buf.len() > MAX_TOKEN {
        return Err(Error::TooLong("SPNEGO token"));
    }
    let mut r = Reader::new(buf);
    let (tag, body) = r.take_tlv()?;
    r.finish()?;
    match tag {
        t if t == ctx(0) => NegTokenInit::decode_body(body).map(NegotiationToken::Init),
        t if t == ctx(1) => NegTokenResp::decode_body(body).map(NegotiationToken::Resp),
        _ => Err(Error::Invalid("NegotiationToken tag")),
    }
}

/// Decode an `InitialContextToken` whose mechanism is SPNEGO and whose inner token is a
/// `NegTokenInit` (RFC 4178 4.2: the first token only is framed).
///
/// # Errors
///
/// As [`decode_negotiation_token`]; also [`Error::Invalid`] when the framing is absent, the
/// mechanism is not SPNEGO or the inner token is a `NegTokenResp`.
pub fn decode_initial_context_token(buf: &[u8]) -> Result<NegTokenInit, Error> {
    if buf.len() > MAX_TOKEN {
        return Err(Error::TooLong("SPNEGO token"));
    }
    let mut r = Reader::new(buf);
    let body = r.take(TAG_APPLICATION_0, "InitialContextToken tag")?;
    r.finish()?;
    let mut br = Reader::new(body);
    let oid = br.take(TAG_OID, "thisMech tag")?;
    if oid != OID_SPNEGO {
        return Err(Error::Invalid("thisMech is not SPNEGO"));
    }
    // A short-form OID header is two octets (OID_SPNEGO is 6 long, so this is the case).
    // The inner token is the rest of the body, whole.
    let (_, rest) = body.split_at(2 + oid.len());
    match decode_negotiation_token(rest)? {
        NegotiationToken::Init(i) => Ok(i),
        NegotiationToken::Resp(_) => Err(Error::Invalid("first token is not NegTokenInit")),
    }
}
