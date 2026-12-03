//! Connection-management PDUs of MS-RDPBCGR that sit outside the capability exchange: Server
//! Redirection, Auto-Detect, Multitransport bootstrapping, Server Heartbeat and Deactivate All.
//!
//! Layouts: 2.2.13.1 (`RDP_SERVER_REDIRECTION_PACKET`) with 2.2.13.1.1 and 2.2.13.1.2, 2.2.13.3.1
//! (Enhanced Security Server Redirection PDU), 2.2.14.1 and 2.2.14.2 (the auto-detect messages),
//! 2.2.15.1 and 2.2.15.2 (Initiate Multitransport), 2.2.1.3.8 and 2.2.1.4.6 (the multitransport
//! GCC data blocks), 2.2.16.1 (Heartbeat) and 2.2.3.1.1 (Deactivate All). All multi-octet fields
//! are little-endian, as the dumps in 4.5 and 4.6 show.
//!
//! Every function takes or returns the octets *after* the security header (or, for the Enhanced
//! Security Server Redirection PDU and Deactivate All, starting at the Share Control Header). The
//! TPKT, X.224, MCS and security headers are the caller's; the `SEC_*` flag the security header
//! must carry is exported as a constant. Nothing here touches MS-RDPEMT or MS-RDPEUDP, and the
//! Base64 text inside the redirection GUID and certificate fields is left undecoded. Credential-like
//! fields ([`Secret`], [`SecurityCookie`]) are redacted in `Debug` and `Display`. See
//! `docs/notes/redirect.md`.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::Error;
use crate::share::{PDUTYPE_DEACTIVATEALLPDU, PDUTYPE_SERVER_REDIR_PKT, ShareControlHeader};
use crate::share::{SHARE_CONTROL_HEADER_LEN, TS_PROTOCOL_VERSION};

/// `SEC_REDIRECTION_PKT` (2.2.8.1.1.2.1, as quoted by 2.2.13.1): the value of the packet's `Flags`.
pub const SEC_REDIRECTION_PKT: u16 = 0x0400;
/// `SEC_TRANSPORT_REQ`: the security header flag of the Initiate Multitransport Request PDU.
pub const SEC_TRANSPORT_REQ: u16 = 0x0002;
/// `SEC_TRANSPORT_RSP`: the security header flag of the Initiate Multitransport Response PDU.
pub const SEC_TRANSPORT_RSP: u16 = 0x0004;
/// `SEC_AUTODETECT_REQ`: the security header flag of the Auto-Detect Request PDU.
pub const SEC_AUTODETECT_REQ: u16 = 0x1000;
/// `SEC_AUTODETECT_RSP`: the security header flag of the Auto-Detect Response PDU.
pub const SEC_AUTODETECT_RSP: u16 = 0x2000;
/// `SEC_HEARTBEAT`: the security header flag of the Server Heartbeat PDU.
pub const SEC_HEARTBEAT: u16 = 0x4000;

/// `LB_TARGET_NET_ADDRESS` (2.2.13.1).
pub const LB_TARGET_NET_ADDRESS: u32 = 0x0000_0001;
/// `LB_LOAD_BALANCE_INFO` (2.2.13.1).
pub const LB_LOAD_BALANCE_INFO: u32 = 0x0000_0002;
/// `LB_USERNAME` (2.2.13.1).
pub const LB_USERNAME: u32 = 0x0000_0004;
/// `LB_DOMAIN` (2.2.13.1).
pub const LB_DOMAIN: u32 = 0x0000_0008;
/// `LB_PASSWORD` (2.2.13.1).
pub const LB_PASSWORD: u32 = 0x0000_0010;
/// `LB_DONTSTOREUSERNAME` (2.2.13.1): a modifier, no field follows.
pub const LB_DONTSTOREUSERNAME: u32 = 0x0000_0020;
/// `LB_SMARTCARD_LOGON` (2.2.13.1): a modifier, no field follows.
pub const LB_SMARTCARD_LOGON: u32 = 0x0000_0040;
/// `LB_NOREDIRECT` (2.2.13.1): a modifier, no field follows.
pub const LB_NOREDIRECT: u32 = 0x0000_0080;
/// `LB_TARGET_FQDN` (2.2.13.1).
pub const LB_TARGET_FQDN: u32 = 0x0000_0100;
/// `LB_TARGET_NETBIOS_NAME` (2.2.13.1).
pub const LB_TARGET_NETBIOS_NAME: u32 = 0x0000_0200;
/// `LB_TARGET_NET_ADDRESSES` (2.2.13.1).
pub const LB_TARGET_NET_ADDRESSES: u32 = 0x0000_0800;
/// `LB_CLIENT_TSV_URL` (2.2.13.1).
pub const LB_CLIENT_TSV_URL: u32 = 0x0000_1000;
/// `LB_SERVER_TSV_CAPABLE` (2.2.13.1): a modifier, no field follows.
pub const LB_SERVER_TSV_CAPABLE: u32 = 0x0000_2000;
/// `LB_PASSWORD_IS_PK_ENCRYPTED` (2.2.13.1): a modifier, no field follows.
pub const LB_PASSWORD_IS_PK_ENCRYPTED: u32 = 0x0000_4000;
/// `LB_REDIRECTION_GUID` (2.2.13.1).
pub const LB_REDIRECTION_GUID: u32 = 0x0000_8000;
/// `LB_TARGET_CERTIFICATE` (2.2.13.1).
pub const LB_TARGET_CERTIFICATE: u32 = 0x0001_0000;

/// The `RedirFlags` bits that carry no field: they are kept in
/// [`ServerRedirectionPacket::modifiers`].
pub const LB_MODIFIER_MASK: u32 = LB_DONTSTOREUSERNAME
    | LB_SMARTCARD_LOGON
    | LB_NOREDIRECT
    | LB_SERVER_TSV_CAPABLE
    | LB_PASSWORD_IS_PK_ENCRYPTED;
const LB_PRESENCE_MASK: u32 = LB_TARGET_NET_ADDRESS
    | LB_LOAD_BALANCE_INFO
    | LB_USERNAME
    | LB_DOMAIN
    | LB_PASSWORD
    | LB_TARGET_FQDN
    | LB_TARGET_NETBIOS_NAME
    | LB_TARGET_NET_ADDRESSES
    | LB_CLIENT_TSV_URL
    | LB_REDIRECTION_GUID
    | LB_TARGET_CERTIFICATE;

/// `ELEMENT_TYPE_CERTIFICATE` (2.2.13.1.2).
pub const ELEMENT_TYPE_CERTIFICATE: u32 = 32;
/// `ENCODING_TYPE_ASN1_DER` (2.2.13.1.2.1).
pub const ENCODING_TYPE_ASN1_DER: u32 = 1;

/// `TYPE_ID_AUTODETECT_REQUEST` (2.2.14.1.1).
pub const TYPE_ID_AUTODETECT_REQUEST: u8 = 0x00;
/// `TYPE_ID_AUTODETECT_RESPONSE` (2.2.14.2.1).
pub const TYPE_ID_AUTODETECT_RESPONSE: u8 = 0x01;

/// `TRANSPORTTYPE_UDPFECR` (2.2.1.3.8, 2.2.1.4.6).
pub const TRANSPORTTYPE_UDPFECR: u32 = 0x01;
/// `TRANSPORTTYPE_UDPFECL` (2.2.1.3.8, 2.2.1.4.6).
pub const TRANSPORTTYPE_UDPFECL: u32 = 0x04;
/// `TRANSPORTTYPE_UDP_PREFERRED` (2.2.1.3.8, 2.2.1.4.6).
pub const TRANSPORTTYPE_UDP_PREFERRED: u32 = 0x100;
/// `SOFTSYNC_TCP_TO_UDP` (2.2.1.3.8, 2.2.1.4.6).
pub const SOFTSYNC_TCP_TO_UDP: u32 = 0x200;
/// `CS_MULTITRANSPORT` (2.2.1.3.8): the type of the client data block.
pub const CS_MULTITRANSPORT: u16 = 0xC00A;
/// `SC_MULTITRANSPORT` (2.2.1.4.6): the type of the server data block.
pub const SC_MULTITRANSPORT: u16 = 0x0C08;

/// `S_OK` as carried in `hrResponse` (2.2.15.2).
pub const HR_S_OK: u32 = 0x0000_0000;
/// `E_ABORT` as carried in `hrResponse` (2.2.15.2).
pub const HR_E_ABORT: u32 = 0x8000_4004;

/// Octets of the fixed head of a redirection packet: `Flags`, `Length`, `SessionID`, `RedirFlags`.
const REDIR_FIXED_LEN: usize = 12;
/// Octets of the optional trailing `Pad`.
const REDIR_PAD_LEN: usize = 8;

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (head, tail) = self.0.split_at_checked(n).ok_or(Error::Truncated)?;
        self.0 = tail;
        Ok(head)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, Error> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32, Error> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    /// A 32-bit length followed by that many octets; the length is checked against what is left,
    /// so no allocation is sized by an unchecked field.
    fn lv32(&mut self) -> Result<&'a [u8], Error> {
        let n = usize::try_from(self.u32()?).map_err(|_| Error::Truncated)?;
        self.take(n)
    }
    fn done(&self, what: &'static str) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Invalid(what))
        }
    }
}

fn put_lv32(out: &mut Vec<u8>, data: &[u8]) -> Result<(), Error> {
    let n = u32::try_from(data.len()).map_err(|_| Error::TooLong("redirection field"))?;
    out.extend_from_slice(&n.to_le_bytes());
    out.extend_from_slice(data);
    Ok(())
}

/// Opaque octets that may hold a credential or a user identity. `Debug` and `Display` print the
/// length only, never the content.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Secret(Vec<u8>);

impl Secret {
    /// Wrap `bytes`.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
    /// The content. The caller decides where it goes; nothing here logs it.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret(<redacted, {} octets>)", self.0.len())
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// The 16-octet `securityCookie` of the Initiate Multitransport Request PDU. Redacted in `Debug`
/// and `Display`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SecurityCookie(pub [u8; 16]);

impl fmt::Debug for SecurityCookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecurityCookie(<redacted, 16 octets>)")
    }
}

impl fmt::Display for SecurityCookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Decode a Unicode (UTF-16LE) field as the redirection packet carries it. One trailing NUL
/// (the spec says the terminator is included) is dropped.
///
/// # Errors
/// [`Error::Invalid`] for an odd octet count or unpaired surrogates.
pub fn decode_unicode_string(bytes: &[u8]) -> Result<String, Error> {
    if bytes.len() % 2 != 0 {
        return Err(Error::Invalid("unicode string length"));
    }
    let units = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]));
    let mut s = String::new();
    for ch in char::decode_utf16(units) {
        s.push(ch.map_err(|_| Error::Invalid("unicode string"))?);
    }
    if s.ends_with('\0') {
        s.pop();
    }
    Ok(s)
}

/// Encode `s` as UTF-16LE with a null terminator.
#[must_use]
pub fn encode_unicode_string(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2 + 2);
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out.extend_from_slice(&[0, 0]);
    out
}

/// The Server Redirection Packet (`RDP_SERVER_REDIRECTION_PACKET`, 2.2.13.1).
///
/// Each optional field is `Some` exactly when the matching `LB_*` presence flag is set; `RedirFlags`
/// is computed from them on encode. String fields are kept as the raw octets of the wire (UTF-16LE
/// with terminator); use [`decode_unicode_string`]. The user name, password and load balance info
/// are [`Secret`]s.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServerRedirectionPacket {
    /// `SessionID`.
    pub session_id: u32,
    /// The `RedirFlags` bits that carry no field ([`LB_MODIFIER_MASK`]).
    pub modifiers: u32,
    /// `TargetNetAddress`.
    pub target_net_address: Option<Vec<u8>>,
    /// `LoadBalanceInfo`: opaque to the client.
    pub load_balance_info: Option<Secret>,
    /// `UserName`.
    pub user_name: Option<Secret>,
    /// `Domain`.
    pub domain: Option<Vec<u8>>,
    /// `Password`: a cleartext Unicode password, or an opaque encrypted blob when
    /// `LB_PASSWORD_IS_PK_ENCRYPTED` is in `modifiers`.
    pub password: Option<Secret>,
    /// `TargetFQDN`.
    pub target_fqdn: Option<Vec<u8>>,
    /// `TargetNetBiosName`.
    pub target_netbios_name: Option<Vec<u8>>,
    /// `TsvUrl`.
    pub tsv_url: Option<Vec<u8>>,
    /// `RedirectionGuid`: Base64 text in Unicode, not decoded here.
    pub redirection_guid: Option<Vec<u8>>,
    /// `TargetCertificate`: Base64 text in Unicode of a Target Certificate Container, not decoded.
    pub target_certificate: Option<Vec<u8>>,
    /// `TargetNetAddresses`: the `TARGET_NET_ADDRESS` entries, each raw Unicode octets.
    pub target_net_addresses: Option<Vec<Vec<u8>>>,
    /// The optional 8-octet `Pad`; its values are ignored, kept so a dump re-encodes exactly.
    pub pad: Option<[u8; 8]>,
}

impl ServerRedirectionPacket {
    /// The `RedirFlags` this packet encodes: its presence flags plus `modifiers`.
    #[must_use]
    pub fn redir_flags(&self) -> u32 {
        let mut f = self.modifiers;
        let present = [
            (self.target_net_address.is_some(), LB_TARGET_NET_ADDRESS),
            (self.load_balance_info.is_some(), LB_LOAD_BALANCE_INFO),
            (self.user_name.is_some(), LB_USERNAME),
            (self.domain.is_some(), LB_DOMAIN),
            (self.password.is_some(), LB_PASSWORD),
            (self.target_fqdn.is_some(), LB_TARGET_FQDN),
            (self.target_netbios_name.is_some(), LB_TARGET_NETBIOS_NAME),
            (self.target_net_addresses.is_some(), LB_TARGET_NET_ADDRESSES),
            (self.tsv_url.is_some(), LB_CLIENT_TSV_URL),
            (self.redirection_guid.is_some(), LB_REDIRECTION_GUID),
            (self.target_certificate.is_some(), LB_TARGET_CERTIFICATE),
        ];
        for (is_set, flag) in present {
            if is_set {
                f |= flag;
            }
        }
        f
    }

    /// Encode the packet, `Flags` and `Length` included.
    ///
    /// # Errors
    /// [`Error::Invalid`] if `modifiers` holds a bit outside [`LB_MODIFIER_MASK`];
    /// [`Error::TooLong`] if the packet exceeds the 16-bit `Length`.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.modifiers & !LB_MODIFIER_MASK != 0 {
            return Err(Error::Invalid("redirection modifier flags"));
        }
        let mut body = Vec::new();
        if let Some(v) = &self.target_net_address {
            put_lv32(&mut body, v)?;
        }
        if let Some(v) = &self.load_balance_info {
            put_lv32(&mut body, v.expose())?;
        }
        if let Some(v) = &self.user_name {
            put_lv32(&mut body, v.expose())?;
        }
        if let Some(v) = &self.domain {
            put_lv32(&mut body, v)?;
        }
        if let Some(v) = &self.password {
            put_lv32(&mut body, v.expose())?;
        }
        if let Some(v) = &self.target_fqdn {
            put_lv32(&mut body, v)?;
        }
        if let Some(v) = &self.target_netbios_name {
            put_lv32(&mut body, v)?;
        }
        if let Some(v) = &self.tsv_url {
            put_lv32(&mut body, v)?;
        }
        if let Some(v) = &self.redirection_guid {
            put_lv32(&mut body, v)?;
        }
        if let Some(v) = &self.target_certificate {
            put_lv32(&mut body, v)?;
        }
        if let Some(addrs) = &self.target_net_addresses {
            let mut inner = Vec::new();
            let count =
                u32::try_from(addrs.len()).map_err(|_| Error::TooLong("target net addresses"))?;
            inner.extend_from_slice(&count.to_le_bytes());
            for a in addrs {
                put_lv32(&mut inner, a)?;
            }
            put_lv32(&mut body, &inner)?;
        }
        let pad_len = if self.pad.is_some() { REDIR_PAD_LEN } else { 0 };
        let total = u16::try_from(REDIR_FIXED_LEN + body.len() + pad_len)
            .map_err(|_| Error::TooLong("server redirection packet"))?;
        let mut out = Vec::with_capacity(usize::from(total));
        out.extend_from_slice(&SEC_REDIRECTION_PKT.to_le_bytes());
        out.extend_from_slice(&total.to_le_bytes());
        out.extend_from_slice(&self.session_id.to_le_bytes());
        out.extend_from_slice(&self.redir_flags().to_le_bytes());
        out.extend_from_slice(&body);
        if let Some(p) = &self.pad {
            out.extend_from_slice(p);
        }
        Ok(out)
    }

    /// Decode one packet from the start of `buf` and return it with the number of octets its
    /// `Length` covered.
    ///
    /// # Errors
    /// [`Error::Truncated`] if `buf` is shorter than `Length` or a field overruns the packet;
    /// [`Error::Invalid`] for a `Flags` other than `SEC_REDIRECTION_PKT`, a `Length` below the fixed
    /// head, a malformed `TargetNetAddresses`, or leftover octets that are not the 8-octet `Pad`;
    /// [`Error::Unsupported`] for a `RedirFlags` bit the specification does not define.
    pub fn decode_prefix(buf: &[u8]) -> Result<(Self, usize), Error> {
        let mut head = Reader(buf);
        if head.u16()? != SEC_REDIRECTION_PKT {
            return Err(Error::Invalid("redirection packet flags"));
        }
        let length = usize::from(head.u16()?);
        if length < REDIR_FIXED_LEN {
            return Err(Error::Invalid("redirection packet length"));
        }
        let packet = buf.get(..length).ok_or(Error::Truncated)?;
        let mut r = Reader(&packet[4..]);
        let session_id = r.u32()?;
        let flags = r.u32()?;
        if flags & !(LB_PRESENCE_MASK | LB_MODIFIER_MASK) != 0 {
            return Err(Error::Unsupported("redirection flag"));
        }
        let mut pkt = Self {
            session_id,
            modifiers: flags & LB_MODIFIER_MASK,
            ..Self::default()
        };
        let mut field = |flag: u32| -> Result<Option<Vec<u8>>, Error> {
            if flags & flag == 0 {
                Ok(None)
            } else {
                Ok(Some(r.lv32()?.to_vec()))
            }
        };
        pkt.target_net_address = field(LB_TARGET_NET_ADDRESS)?;
        pkt.load_balance_info = field(LB_LOAD_BALANCE_INFO)?.map(Secret);
        pkt.user_name = field(LB_USERNAME)?.map(Secret);
        pkt.domain = field(LB_DOMAIN)?;
        pkt.password = field(LB_PASSWORD)?.map(Secret);
        pkt.target_fqdn = field(LB_TARGET_FQDN)?;
        pkt.target_netbios_name = field(LB_TARGET_NETBIOS_NAME)?;
        pkt.tsv_url = field(LB_CLIENT_TSV_URL)?;
        pkt.redirection_guid = field(LB_REDIRECTION_GUID)?;
        pkt.target_certificate = field(LB_TARGET_CERTIFICATE)?;
        if let Some(raw) = field(LB_TARGET_NET_ADDRESSES)? {
            pkt.target_net_addresses = Some(decode_target_net_addresses(&raw)?);
        }
        match r.0.len() {
            0 => {}
            REDIR_PAD_LEN => {
                let mut p = [0u8; REDIR_PAD_LEN];
                p.copy_from_slice(r.0);
                pkt.pad = Some(p);
            }
            _ => return Err(Error::Invalid("redirection packet trailing octets")),
        }
        Ok((pkt, length))
    }

    /// Decode a packet that fills `buf` exactly.
    ///
    /// # Errors
    /// As [`Self::decode_prefix`], and [`Error::Invalid`] if octets follow the packet.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let (pkt, used) = Self::decode_prefix(buf)?;
        if used != buf.len() {
            return Err(Error::Invalid("octets after redirection packet"));
        }
        Ok(pkt)
    }
}

impl fmt::Display for ServerRedirectionPacket {
    /// Session id and flag word only: no field content, so nothing credential-like can leak.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "server redirection: session {}, RedirFlags {:#010x}",
            self.session_id,
            self.redir_flags()
        )
    }
}

fn decode_target_net_addresses(raw: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    let mut r = Reader(raw);
    let count = usize::try_from(r.u32()?).map_err(|_| Error::Invalid("addressCount"))?;
    // Each entry needs at least its 4-octet length, so the count cannot exceed what remains.
    if count > r.0.len() / 4 {
        return Err(Error::Invalid("addressCount"));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(r.lv32()?.to_vec());
    }
    r.done("TargetNetAddresses trailing octets")?;
    Ok(out)
}

/// The Enhanced Security Server Redirection PDU (2.2.13.3.1) from its Share Control Header on:
/// the header (type `PDUTYPE_SERVER_REDIR_PKT`, `PDUVersion` zero), `pad2Octets`, the packet and
/// the optional `pad1Octet`. The Standard Security form (2.2.13.2.1) carries the bare packet after
/// its security header; decode that with [`ServerRedirectionPacket::decode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnhancedServerRedirection {
    /// `pduSource` of the Share Control Header.
    pub pdu_source: u16,
    /// `pad2Octets`: ignored by the receiver, kept for exact re-encoding.
    pub pad2: [u8; 2],
    /// The embedded packet.
    pub packet: ServerRedirectionPacket,
    /// The optional `pad1Octet`.
    pub pad1: Option<u8>,
}

impl EnhancedServerRedirection {
    /// Encode the PDU.
    ///
    /// # Errors
    /// As [`ServerRedirectionPacket::encode`]; [`Error::TooLong`] if the PDU exceeds 16 bits.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let packet = self.packet.encode()?;
        let len = SHARE_CONTROL_HEADER_LEN + 2 + packet.len() + usize::from(self.pad1.is_some());
        let total_length =
            u16::try_from(len).map_err(|_| Error::TooLong("server redirection PDU"))?;
        let mut out = Vec::with_capacity(len);
        ShareControlHeader {
            total_length,
            pdu_type: PDUTYPE_SERVER_REDIR_PKT,
            pdu_version: 0,
            pdu_source: self.pdu_source,
        }
        .encode_into(&mut out)?;
        out.extend_from_slice(&self.pad2);
        out.extend_from_slice(&packet);
        if let Some(p) = self.pad1 {
            out.push(p);
        }
        Ok(out)
    }

    /// Decode one PDU that fills `buf`.
    ///
    /// # Errors
    /// [`Error::Truncated`] or [`Error::Invalid`] from the share control header or the packet;
    /// [`Error::Invalid`] if the `type` is not `PDUTYPE_SERVER_REDIR_PKT`, the `PDUVersion` is not
    /// zero, or more than one octet follows the packet.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let (h, body) = ShareControlHeader::decode(buf)?;
        if h.pdu_type != PDUTYPE_SERVER_REDIR_PKT {
            return Err(Error::Invalid("share control pduType"));
        }
        if h.pdu_version != 0 {
            return Err(Error::Invalid("server redirection PDUVersion"));
        }
        let mut r = Reader(body);
        let pad2 = [r.u8()?, r.u8()?];
        let (packet, used) = ServerRedirectionPacket::decode_prefix(r.0)?;
        let rest = &r.0[used..];
        let pad1 = match rest {
            [] => None,
            [b] => Some(*b),
            _ => return Err(Error::Invalid("octets after redirection packet")),
        };
        Ok(Self {
            pdu_source: h.pdu_source,
            pad2,
            packet,
            pad1,
        })
    }
}

/// One `CERTIFICATE_META_ELEMENT` (2.2.13.1.2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateMetaElement {
    /// `type`; only [`ELEMENT_TYPE_CERTIFICATE`] is meaningful.
    pub element_type: u32,
    /// `encoding`; only [`ENCODING_TYPE_ASN1_DER`] is meaningful.
    pub encoding: u32,
    /// `elementData`.
    pub data: Vec<u8>,
}

/// Parse a Target Certificate Container (2.2.13.1.2): a run of meta elements filling `buf`. This is
/// the container *after* the Base64 text of the `TargetCertificate` field has been decoded.
///
/// # Errors
/// [`Error::Truncated`] if an element overruns `buf`.
pub fn decode_certificate_container(buf: &[u8]) -> Result<Vec<CertificateMetaElement>, Error> {
    let mut r = Reader(buf);
    let mut out = Vec::new();
    while !r.0.is_empty() {
        let element_type = r.u32()?;
        let encoding = r.u32()?;
        let data = r.lv32()?.to_vec();
        out.push(CertificateMetaElement {
            element_type,
            encoding,
            data,
        });
    }
    Ok(out)
}

/// Serialise meta elements as a Target Certificate Container.
///
/// # Errors
/// [`Error::TooLong`] if an element does not fit a 32-bit size.
pub fn encode_certificate_container(elements: &[CertificateMetaElement]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    for e in elements {
        out.extend_from_slice(&e.element_type.to_le_bytes());
        out.extend_from_slice(&e.encoding.to_le_bytes());
        put_lv32(&mut out, &e.data)?;
    }
    Ok(out)
}

/// The DER certificate of a container: the element of type `ELEMENT_TYPE_CERTIFICATE` and encoding
/// `ENCODING_TYPE_ASN1_DER`. All other elements are ignored, as the specification says.
#[must_use]
pub fn certificate_der(elements: &[CertificateMetaElement]) -> Option<&[u8]> {
    elements
        .iter()
        .find(|e| {
            e.element_type == ELEMENT_TYPE_CERTIFICATE && e.encoding == ENCODING_TYPE_ASN1_DER
        })
        .map(|e| e.data.as_slice())
}

// ---------------------------------------------------------------------------------------------
// Auto-Detect

/// The `requestType` of an RTT Measure Request (2.2.14.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RttRequestKind {
    /// 0x0001: sent after the connection sequence.
    Continuous,
    /// 0x1001: sent during connect-time auto-detection.
    ConnectTime,
}

/// The `requestType` of a Bandwidth Measure Start (2.2.14.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BwStartKind {
    /// 0x0014: reliable UDP tunnel, or the main connection after the connection sequence.
    Continuous,
    /// 0x0114: lossy UDP tunnel.
    LossyUdp,
    /// 0x1014: connect-time auto-detection.
    ConnectTime,
}

/// A Bandwidth Measure Stop (2.2.14.1.4) by `requestType`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BwStopKind {
    /// 0x002B: connect-time; carries `payloadLength` (greater than zero) and the payload.
    ConnectTime {
        /// The random payload.
        payload: Vec<u8>,
    },
    /// 0x0429: reliable UDP tunnel, or the main connection after the connection sequence.
    Continuous,
    /// 0x0629: lossy UDP tunnel.
    LossyUdp,
}

/// The forms of the Network Characteristics Result (2.2.14.1.5), by which fields are present.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetCharForm {
    /// 0x0840: `baseRTT` and `averageRTT`.
    BaseAndAverageRtt {
        /// Lowest detected round-trip time, milliseconds.
        base_rtt: u32,
        /// Current average round-trip time, milliseconds.
        average_rtt: u32,
    },
    /// 0x0880: `bandwidth` and `averageRTT`.
    BandwidthAndAverageRtt {
        /// Current bandwidth, kilobits per second.
        bandwidth: u32,
        /// Current average round-trip time, milliseconds.
        average_rtt: u32,
    },
    /// 0x08C0: all three.
    All {
        /// Lowest detected round-trip time, milliseconds.
        base_rtt: u32,
        /// Current bandwidth, kilobits per second.
        bandwidth: u32,
        /// Current average round-trip time, milliseconds.
        average_rtt: u32,
    },
}

/// A server-to-client auto-detect message, the `autoDetectReqPduData` of 2.2.14.3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutoDetectRequest {
    /// RTT Measure Request (2.2.14.1.1).
    RttRequest {
        /// `sequenceNumber`.
        sequence_number: u16,
        /// `requestType`.
        kind: RttRequestKind,
    },
    /// Bandwidth Measure Start (2.2.14.1.2).
    BwStart {
        /// `sequenceNumber`.
        sequence_number: u16,
        /// `requestType`.
        kind: BwStartKind,
    },
    /// Bandwidth Measure Payload (2.2.14.1.3), `requestType` 0x0002.
    BwPayload {
        /// `sequenceNumber`.
        sequence_number: u16,
        /// The random payload.
        payload: Vec<u8>,
    },
    /// Bandwidth Measure Stop (2.2.14.1.4).
    BwStop {
        /// `sequenceNumber`.
        sequence_number: u16,
        /// `requestType` and, for the connect-time form, the payload.
        kind: BwStopKind,
    },
    /// Network Characteristics Result (2.2.14.1.5).
    NetCharResult {
        /// `sequenceNumber`.
        sequence_number: u16,
        /// Which fields are present.
        form: NetCharForm,
    },
}

const REQ_RTT_CONTINUOUS: u16 = 0x0001;
const REQ_RTT_CONNECT: u16 = 0x1001;
const REQ_BW_START_CONTINUOUS: u16 = 0x0014;
const REQ_BW_START_LOSSY: u16 = 0x0114;
const REQ_BW_START_CONNECT: u16 = 0x1014;
const REQ_BW_PAYLOAD: u16 = 0x0002;
const REQ_BW_STOP_CONNECT: u16 = 0x002B;
const REQ_BW_STOP_CONTINUOUS: u16 = 0x0429;
const REQ_BW_STOP_LOSSY: u16 = 0x0629;
const REQ_NETCHAR_BASE_AVG: u16 = 0x0840;
const REQ_NETCHAR_BW_AVG: u16 = 0x0880;
const REQ_NETCHAR_ALL: u16 = 0x08C0;
const RSP_RTT: u16 = 0x0000;
const RSP_BW_RESULTS_CONNECT: u16 = 0x0003;
const RSP_BW_RESULTS_CONTINUOUS: u16 = 0x000B;
const RSP_NETCHAR_SYNC: u16 = 0x0018;

fn put_ad_header(out: &mut Vec<u8>, header_len: u8, type_id: u8, seq: u16, code: u16) {
    out.push(header_len);
    out.push(type_id);
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&code.to_le_bytes());
}

fn expect_header_len(got: u8, want: u8) -> Result<(), Error> {
    if got == want {
        Ok(())
    } else {
        Err(Error::Invalid("auto-detect headerLength"))
    }
}

impl AutoDetectRequest {
    /// The `sequenceNumber` of any form.
    #[must_use]
    pub fn sequence_number(&self) -> u16 {
        match self {
            Self::RttRequest {
                sequence_number, ..
            }
            | Self::BwStart {
                sequence_number, ..
            }
            | Self::BwPayload {
                sequence_number, ..
            }
            | Self::BwStop {
                sequence_number, ..
            }
            | Self::NetCharResult {
                sequence_number, ..
            } => *sequence_number,
        }
    }

    /// Encode the message (no security header).
    ///
    /// # Errors
    /// [`Error::TooLong`] if a payload exceeds the 16-bit `payloadLength`; [`Error::Invalid`] for a
    /// connect-time Bandwidth Measure Stop with an empty payload (the specification requires a
    /// length greater than zero).
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let t = TYPE_ID_AUTODETECT_REQUEST;
        let mut out = Vec::new();
        match self {
            Self::RttRequest {
                sequence_number,
                kind,
            } => {
                let code = match kind {
                    RttRequestKind::Continuous => REQ_RTT_CONTINUOUS,
                    RttRequestKind::ConnectTime => REQ_RTT_CONNECT,
                };
                put_ad_header(&mut out, 6, t, *sequence_number, code);
            }
            Self::BwStart {
                sequence_number,
                kind,
            } => {
                let code = match kind {
                    BwStartKind::Continuous => REQ_BW_START_CONTINUOUS,
                    BwStartKind::LossyUdp => REQ_BW_START_LOSSY,
                    BwStartKind::ConnectTime => REQ_BW_START_CONNECT,
                };
                put_ad_header(&mut out, 6, t, *sequence_number, code);
            }
            Self::BwPayload {
                sequence_number,
                payload,
            } => {
                let n = u16::try_from(payload.len())
                    .map_err(|_| Error::TooLong("bandwidth payload"))?;
                put_ad_header(&mut out, 8, t, *sequence_number, REQ_BW_PAYLOAD);
                out.extend_from_slice(&n.to_le_bytes());
                out.extend_from_slice(payload);
            }
            Self::BwStop {
                sequence_number,
                kind,
            } => match kind {
                BwStopKind::ConnectTime { payload } => {
                    if payload.is_empty() {
                        return Err(Error::Invalid("bandwidth stop payloadLength"));
                    }
                    let n = u16::try_from(payload.len())
                        .map_err(|_| Error::TooLong("bandwidth payload"))?;
                    put_ad_header(&mut out, 8, t, *sequence_number, REQ_BW_STOP_CONNECT);
                    out.extend_from_slice(&n.to_le_bytes());
                    out.extend_from_slice(payload);
                }
                BwStopKind::Continuous => {
                    put_ad_header(&mut out, 6, t, *sequence_number, REQ_BW_STOP_CONTINUOUS);
                }
                BwStopKind::LossyUdp => {
                    put_ad_header(&mut out, 6, t, *sequence_number, REQ_BW_STOP_LOSSY);
                }
            },
            Self::NetCharResult {
                sequence_number,
                form,
            } => match *form {
                NetCharForm::BaseAndAverageRtt {
                    base_rtt,
                    average_rtt,
                } => {
                    put_ad_header(&mut out, 0x0E, t, *sequence_number, REQ_NETCHAR_BASE_AVG);
                    out.extend_from_slice(&base_rtt.to_le_bytes());
                    out.extend_from_slice(&average_rtt.to_le_bytes());
                }
                NetCharForm::BandwidthAndAverageRtt {
                    bandwidth,
                    average_rtt,
                } => {
                    put_ad_header(&mut out, 0x0E, t, *sequence_number, REQ_NETCHAR_BW_AVG);
                    out.extend_from_slice(&bandwidth.to_le_bytes());
                    out.extend_from_slice(&average_rtt.to_le_bytes());
                }
                NetCharForm::All {
                    base_rtt,
                    bandwidth,
                    average_rtt,
                } => {
                    put_ad_header(&mut out, 0x12, t, *sequence_number, REQ_NETCHAR_ALL);
                    out.extend_from_slice(&base_rtt.to_le_bytes());
                    out.extend_from_slice(&bandwidth.to_le_bytes());
                    out.extend_from_slice(&average_rtt.to_le_bytes());
                }
            },
        }
        Ok(out)
    }

    /// Decode one message that fills `buf`.
    ///
    /// # Errors
    /// [`Error::Truncated`] if `buf` is short; [`Error::Invalid`] for a wrong `headerTypeId` or
    /// `headerLength`, a payload length that disagrees with the octets present, a zero payload
    /// length on the connect-time stop, or trailing octets; [`Error::Unsupported`] for a
    /// `requestType` not listed in the specification.
    #[allow(clippy::too_many_lines)] // one flat arm per message reads better than helpers
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(buf);
        let header_len = r.u8()?;
        if r.u8()? != TYPE_ID_AUTODETECT_REQUEST {
            return Err(Error::Invalid("auto-detect headerTypeId"));
        }
        let sequence_number = r.u16()?;
        let code = r.u16()?;
        let msg = match code {
            REQ_RTT_CONTINUOUS | REQ_RTT_CONNECT => {
                expect_header_len(header_len, 6)?;
                let kind = if code == REQ_RTT_CONNECT {
                    RttRequestKind::ConnectTime
                } else {
                    RttRequestKind::Continuous
                };
                Self::RttRequest {
                    sequence_number,
                    kind,
                }
            }
            REQ_BW_START_CONTINUOUS | REQ_BW_START_LOSSY | REQ_BW_START_CONNECT => {
                expect_header_len(header_len, 6)?;
                let kind = match code {
                    REQ_BW_START_CONTINUOUS => BwStartKind::Continuous,
                    REQ_BW_START_LOSSY => BwStartKind::LossyUdp,
                    _ => BwStartKind::ConnectTime,
                };
                Self::BwStart {
                    sequence_number,
                    kind,
                }
            }
            REQ_BW_PAYLOAD => {
                expect_header_len(header_len, 8)?;
                let n = usize::from(r.u16()?);
                let payload = r.take(n)?.to_vec();
                Self::BwPayload {
                    sequence_number,
                    payload,
                }
            }
            REQ_BW_STOP_CONNECT => {
                expect_header_len(header_len, 8)?;
                let n = usize::from(r.u16()?);
                if n == 0 {
                    return Err(Error::Invalid("bandwidth stop payloadLength"));
                }
                let payload = r.take(n)?.to_vec();
                Self::BwStop {
                    sequence_number,
                    kind: BwStopKind::ConnectTime { payload },
                }
            }
            REQ_BW_STOP_CONTINUOUS | REQ_BW_STOP_LOSSY => {
                expect_header_len(header_len, 6)?;
                let kind = if code == REQ_BW_STOP_LOSSY {
                    BwStopKind::LossyUdp
                } else {
                    BwStopKind::Continuous
                };
                Self::BwStop {
                    sequence_number,
                    kind,
                }
            }
            REQ_NETCHAR_BASE_AVG => {
                expect_header_len(header_len, 0x0E)?;
                let base_rtt = r.u32()?;
                let average_rtt = r.u32()?;
                Self::NetCharResult {
                    sequence_number,
                    form: NetCharForm::BaseAndAverageRtt {
                        base_rtt,
                        average_rtt,
                    },
                }
            }
            REQ_NETCHAR_BW_AVG => {
                expect_header_len(header_len, 0x0E)?;
                let bandwidth = r.u32()?;
                let average_rtt = r.u32()?;
                Self::NetCharResult {
                    sequence_number,
                    form: NetCharForm::BandwidthAndAverageRtt {
                        bandwidth,
                        average_rtt,
                    },
                }
            }
            REQ_NETCHAR_ALL => {
                expect_header_len(header_len, 0x12)?;
                let base_rtt = r.u32()?;
                let bandwidth = r.u32()?;
                let average_rtt = r.u32()?;
                Self::NetCharResult {
                    sequence_number,
                    form: NetCharForm::All {
                        base_rtt,
                        bandwidth,
                        average_rtt,
                    },
                }
            }
            _ => return Err(Error::Unsupported("auto-detect requestType")),
        };
        r.done("auto-detect trailing octets")?;
        Ok(msg)
    }
}

/// The `responseType` of a Bandwidth Measure Results (2.2.14.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BwResultsKind {
    /// 0x0003: connect-time auto-detection.
    ConnectTime,
    /// 0x000B: after the connection sequence, or tunneled.
    Continuous,
}

/// A client-to-server auto-detect message, the `autoDetectRspPduData` of 2.2.14.4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoDetectResponse {
    /// RTT Measure Response (2.2.14.2.1), `responseType` 0x0000.
    RttResponse {
        /// `sequenceNumber`; SHOULD echo the request's.
        sequence_number: u16,
    },
    /// Bandwidth Measure Results (2.2.14.2.2).
    BwResults {
        /// `sequenceNumber`; SHOULD echo the stop message's.
        sequence_number: u16,
        /// `responseType`.
        kind: BwResultsKind,
        /// `timeDelta`, milliseconds between the start and stop messages.
        time_delta: u32,
        /// `byteCount` received in the payload messages.
        byte_count: u32,
    },
    /// Network Characteristics Sync (2.2.14.2.3), `responseType` 0x0018.
    NetCharSync {
        /// `sequenceNumber`.
        sequence_number: u16,
        /// Previously detected bandwidth, kilobits per second.
        bandwidth: u32,
        /// Previously detected round-trip time, milliseconds.
        rtt: u32,
    },
}

impl AutoDetectResponse {
    /// The `sequenceNumber` of any form.
    #[must_use]
    pub fn sequence_number(&self) -> u16 {
        match self {
            Self::RttResponse { sequence_number }
            | Self::BwResults {
                sequence_number, ..
            }
            | Self::NetCharSync {
                sequence_number, ..
            } => *sequence_number,
        }
    }

    /// Encode the message (no security header).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let t = TYPE_ID_AUTODETECT_RESPONSE;
        let mut out = Vec::new();
        match *self {
            Self::RttResponse { sequence_number } => {
                put_ad_header(&mut out, 6, t, sequence_number, RSP_RTT);
            }
            Self::BwResults {
                sequence_number,
                kind,
                time_delta,
                byte_count,
            } => {
                let code = match kind {
                    BwResultsKind::ConnectTime => RSP_BW_RESULTS_CONNECT,
                    BwResultsKind::Continuous => RSP_BW_RESULTS_CONTINUOUS,
                };
                put_ad_header(&mut out, 0x0E, t, sequence_number, code);
                out.extend_from_slice(&time_delta.to_le_bytes());
                out.extend_from_slice(&byte_count.to_le_bytes());
            }
            Self::NetCharSync {
                sequence_number,
                bandwidth,
                rtt,
            } => {
                put_ad_header(&mut out, 0x0E, t, sequence_number, RSP_NETCHAR_SYNC);
                out.extend_from_slice(&bandwidth.to_le_bytes());
                out.extend_from_slice(&rtt.to_le_bytes());
            }
        }
        out
    }

    /// Decode one message that fills `buf`.
    ///
    /// # Errors
    /// [`Error::Truncated`] if `buf` is short; [`Error::Invalid`] for a wrong `headerTypeId` or
    /// `headerLength`, or trailing octets; [`Error::Unsupported`] for an unlisted `responseType`.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(buf);
        let header_len = r.u8()?;
        if r.u8()? != TYPE_ID_AUTODETECT_RESPONSE {
            return Err(Error::Invalid("auto-detect headerTypeId"));
        }
        let sequence_number = r.u16()?;
        let code = r.u16()?;
        let msg = match code {
            RSP_RTT => {
                expect_header_len(header_len, 6)?;
                Self::RttResponse { sequence_number }
            }
            RSP_BW_RESULTS_CONNECT | RSP_BW_RESULTS_CONTINUOUS => {
                expect_header_len(header_len, 0x0E)?;
                let time_delta = r.u32()?;
                let byte_count = r.u32()?;
                let kind = if code == RSP_BW_RESULTS_CONNECT {
                    BwResultsKind::ConnectTime
                } else {
                    BwResultsKind::Continuous
                };
                Self::BwResults {
                    sequence_number,
                    kind,
                    time_delta,
                    byte_count,
                }
            }
            RSP_NETCHAR_SYNC => {
                expect_header_len(header_len, 0x0E)?;
                let bandwidth = r.u32()?;
                let rtt = r.u32()?;
                Self::NetCharSync {
                    sequence_number,
                    bandwidth,
                    rtt,
                }
            }
            _ => return Err(Error::Unsupported("auto-detect responseType")),
        };
        r.done("auto-detect trailing octets")?;
        Ok(msg)
    }
}

// ---------------------------------------------------------------------------------------------
// Multitransport

/// `requestedProtocol` of the Initiate Multitransport Request PDU (2.2.15.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestedProtocol {
    /// `INITITATE_REQUEST_PROTOCOL_UDPFECR` (0x01): reliable RDP-UDP FEC transport. The
    /// specification spells the constant with the misspelling kept here.
    UdpFecReliable,
    /// `INITITATE_REQUEST_PROTOCOL_UDPFECL` (0x02): lossy RDP-UDP FEC transport.
    UdpFecLossy,
}

/// The body of the Server Initiate Multitransport Request PDU (2.2.15.1) after the security header,
/// which MUST carry [`SEC_TRANSPORT_REQ`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitiateMultitransportRequest {
    /// `requestId`: the server matches the later Tunnel Create Request against it.
    pub request_id: u32,
    /// `requestedProtocol`.
    pub requested_protocol: RequestedProtocol,
    /// `securityCookie`.
    pub security_cookie: SecurityCookie,
}

/// Octets of the Initiate Multitransport Request body.
pub const INITIATE_MULTITRANSPORT_REQUEST_LEN: usize = 24;

impl InitiateMultitransportRequest {
    /// Encode the body.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(INITIATE_MULTITRANSPORT_REQUEST_LEN);
        out.extend_from_slice(&self.request_id.to_le_bytes());
        let p: u16 = match self.requested_protocol {
            RequestedProtocol::UdpFecReliable => 0x01,
            RequestedProtocol::UdpFecLossy => 0x02,
        };
        out.extend_from_slice(&p.to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&self.security_cookie.0);
        out
    }

    /// Decode a body that fills `buf`.
    ///
    /// # Errors
    /// [`Error::Truncated`] if short; [`Error::Invalid`] for an unknown `requestedProtocol`, a
    /// nonzero `reserved` (the specification says MUST be zero) or trailing octets.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(buf);
        let request_id = r.u32()?;
        let requested_protocol = match r.u16()? {
            0x01 => RequestedProtocol::UdpFecReliable,
            0x02 => RequestedProtocol::UdpFecLossy,
            _ => return Err(Error::Invalid("requestedProtocol")),
        };
        if r.u16()? != 0 {
            return Err(Error::Invalid("multitransport reserved"));
        }
        let mut cookie = [0u8; 16];
        cookie.copy_from_slice(r.take(16)?);
        r.done("multitransport request trailing octets")?;
        Ok(Self {
            request_id,
            requested_protocol,
            security_cookie: SecurityCookie(cookie),
        })
    }
}

/// `hrResponse` of the Initiate Multitransport Response PDU (2.2.15.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MultitransportResult {
    /// `S_OK`: only for a server that advertised `SOFTSYNC_TCP_TO_UDP`; not enforced here.
    Ok,
    /// `E_ABORT`: the client could not establish the connection.
    Abort,
}

/// The body of the Client Initiate Multitransport Response PDU (2.2.15.2) after the security
/// header, which MUST carry [`SEC_TRANSPORT_RSP`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitiateMultitransportResponse {
    /// `requestId`, echoing the request.
    pub request_id: u32,
    /// `hrResponse`.
    pub result: MultitransportResult,
}

/// Octets of the Initiate Multitransport Response body.
pub const INITIATE_MULTITRANSPORT_RESPONSE_LEN: usize = 8;

impl InitiateMultitransportResponse {
    /// Encode the body.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let hr = match self.result {
            MultitransportResult::Ok => HR_S_OK,
            MultitransportResult::Abort => HR_E_ABORT,
        };
        let mut out = Vec::with_capacity(INITIATE_MULTITRANSPORT_RESPONSE_LEN);
        out.extend_from_slice(&self.request_id.to_le_bytes());
        out.extend_from_slice(&hr.to_le_bytes());
        out
    }

    /// Decode a body that fills `buf`.
    ///
    /// # Errors
    /// [`Error::Truncated`] if short; [`Error::Invalid`] for an `hrResponse` other than `S_OK` or
    /// `E_ABORT`, or trailing octets.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(buf);
        let request_id = r.u32()?;
        let result = match r.u32()? {
            HR_S_OK => MultitransportResult::Ok,
            HR_E_ABORT => MultitransportResult::Abort,
            _ => return Err(Error::Invalid("hrResponse")),
        };
        r.done("multitransport response trailing octets")?;
        Ok(Self { request_id, result })
    }
}

/// Which side a multitransport GCC data block belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MultitransportSide {
    /// `TS_UD_CS_MULTITRANSPORT` (2.2.1.3.8), type [`CS_MULTITRANSPORT`].
    Client,
    /// `TS_UD_SC_MULTITRANSPORT` (2.2.1.4.6), type [`SC_MULTITRANSPORT`].
    Server,
}

/// The multitransport GCC data block (2.2.1.3.8 and 2.2.1.4.6): a user data header and a 32-bit
/// `flags` word of `TRANSPORTTYPE_*` bits. Bits the specification does not define are kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MultitransportChannelData {
    /// `flags`.
    pub flags: u32,
}

/// Octets of the whole block, header included.
pub const MULTITRANSPORT_BLOCK_LEN: usize = 8;

impl MultitransportChannelData {
    /// Encode the whole block for `side`, `TS_UD_HEADER` included.
    #[must_use]
    pub fn encode(&self, side: MultitransportSide) -> Vec<u8> {
        let ty = match side {
            MultitransportSide::Client => CS_MULTITRANSPORT,
            MultitransportSide::Server => SC_MULTITRANSPORT,
        };
        let mut out = Vec::with_capacity(MULTITRANSPORT_BLOCK_LEN);
        out.extend_from_slice(&ty.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out
    }

    /// Decode a whole block (`TS_UD_HEADER` included) and report which side it is.
    ///
    /// # Errors
    /// [`Error::Truncated`] if short; [`Error::Invalid`] for a type that is neither
    /// `CS_MULTITRANSPORT` nor `SC_MULTITRANSPORT`, a `length` other than 8, or trailing octets.
    pub fn decode(buf: &[u8]) -> Result<(MultitransportSide, Self), Error> {
        let mut r = Reader(buf);
        let side = match r.u16()? {
            CS_MULTITRANSPORT => MultitransportSide::Client,
            SC_MULTITRANSPORT => MultitransportSide::Server,
            _ => return Err(Error::Invalid("multitransport block type")),
        };
        if usize::from(r.u16()?) != MULTITRANSPORT_BLOCK_LEN {
            return Err(Error::Invalid("multitransport block length"));
        }
        let flags = r.u32()?;
        r.done("multitransport block trailing octets")?;
        Ok((side, Self { flags }))
    }
}

// ---------------------------------------------------------------------------------------------
// Heartbeat and Deactivate All

/// The body of the Server Heartbeat PDU (2.2.16.1) after the security header, which MUST carry
/// [`SEC_HEARTBEAT`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeartbeatPdu {
    /// `period`: seconds between heartbeats.
    pub period: u8,
    /// `count1`: missed heartbeats that SHOULD trigger a client warning.
    pub count1: u8,
    /// `count2`: further missed heartbeats that SHOULD trigger a reconnection attempt.
    pub count2: u8,
}

/// Octets of the heartbeat body.
pub const HEARTBEAT_LEN: usize = 4;

impl HeartbeatPdu {
    /// Encode the body; `reserved` is written as zero.
    #[must_use]
    pub fn encode(&self) -> [u8; HEARTBEAT_LEN] {
        [0, self.period, self.count1, self.count2]
    }

    /// Decode a body that fills `buf`.
    ///
    /// # Errors
    /// [`Error::Truncated`] if short; [`Error::Invalid`] for a nonzero `reserved` or trailing
    /// octets.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(buf);
        if r.u8()? != 0 {
            return Err(Error::Invalid("heartbeat reserved"));
        }
        let pdu = Self {
            period: r.u8()?,
            count1: r.u8()?,
            count2: r.u8()?,
        };
        r.done("heartbeat trailing octets")?;
        Ok(pdu)
    }
}

/// The Deactivate All PDU (`TS_DEACTIVATE_ALL_PDU`, 2.2.3.1.1), from its Share Control Header on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeactivateAll {
    /// `pduSource` of the Share Control Header.
    pub pdu_source: u16,
    /// `shareID`.
    pub share_id: u32,
    /// `sourceDescriptor`; the specification says it SHOULD be set to 0x00.
    pub source_descriptor: Vec<u8>,
}

impl DeactivateAll {
    /// A PDU with the recommended one-octet `sourceDescriptor` of 0x00.
    #[must_use]
    pub fn new(pdu_source: u16, share_id: u32) -> Self {
        Self {
            pdu_source,
            share_id,
            source_descriptor: alloc::vec![0],
        }
    }

    /// Encode the PDU.
    ///
    /// # Errors
    /// [`Error::TooLong`] if the descriptor or the PDU exceeds 16 bits.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let dlen = u16::try_from(self.source_descriptor.len())
            .map_err(|_| Error::TooLong("sourceDescriptor"))?;
        let total_length =
            u16::try_from(SHARE_CONTROL_HEADER_LEN + 6 + self.source_descriptor.len())
                .map_err(|_| Error::TooLong("deactivate all PDU"))?;
        let mut out = Vec::with_capacity(usize::from(total_length));
        ShareControlHeader {
            total_length,
            pdu_type: PDUTYPE_DEACTIVATEALLPDU,
            pdu_version: TS_PROTOCOL_VERSION,
            pdu_source: self.pdu_source,
        }
        .encode_into(&mut out)?;
        out.extend_from_slice(&self.share_id.to_le_bytes());
        out.extend_from_slice(&dlen.to_le_bytes());
        out.extend_from_slice(&self.source_descriptor);
        Ok(out)
    }

    /// Decode one PDU that fills `buf`.
    ///
    /// # Errors
    /// [`Error::Truncated`] or [`Error::Invalid`] from the share control header; [`Error::Invalid`]
    /// for a wrong type or `PDUVersion`, or a descriptor length that disagrees with the PDU.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let (h, body) = ShareControlHeader::decode(buf)?;
        if h.pdu_type != PDUTYPE_DEACTIVATEALLPDU {
            return Err(Error::Invalid("share control pduType"));
        }
        if h.pdu_version != TS_PROTOCOL_VERSION {
            return Err(Error::Invalid("share control PDUVersion"));
        }
        let mut r = Reader(body);
        let share_id = r.u32()?;
        let n = usize::from(r.u16()?);
        let source_descriptor = r.take(n)?.to_vec();
        r.done("deactivate all trailing octets")?;
        Ok(Self {
            pdu_source: h.pdu_source,
            share_id,
            source_descriptor,
        })
    }
}
