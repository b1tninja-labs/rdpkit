//! The Remote Desktop Gateway UDP transport (RDGUDP) of MS-TSGU 2.2.11, 3.4 and 3.8: the packets
//! carried inside the DTLS association and a sans-I/O client state machine over their plaintext.
//!
//! **What was read** (through `openspecs_read`, 2026-12-04): MS-TSGU 2.2.5.4.1, 2.2.11.1 to
//! 2.2.11.10, 3.4.1, 3.4.3.2 to 3.4.3.4, 3.8.1 to 3.8.3 and 4.3.1. `docs/notes/rdgudp.md` records
//! what is this crate's reading and what is unverified. Only 2.2.11.9 and 2.2.11.10 say the
//! multi-byte fields are little-endian; this module reads the same of every structure.
//!
//! **What is not here:** DTLS (RFC 4347) itself. The caller runs the handshake, passes the plaintext
//! of each decrypted datagram to [`Client::feed`] and encrypts every datagram [`Client`] returns.
//! The signed cookie ([`AuthnCookieData`] after the signature) is the HTTP transport's
//! `authnCookie` and is opaque here.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::Error;
use crate::tsgu::Opaque;

/// `PKT_TYPE_CONNECT_REQ`.
pub const PKT_TYPE_CONNECT_REQ: u16 = 1;
/// `PKT_TYPE_CONNECT_RESP`.
pub const PKT_TYPE_CONNECT_RESP: u16 = 2;
/// `PKT_TYPE_PAYLOAD`.
pub const PKT_TYPE_PAYLOAD: u16 = 3;
/// `PKT_TYPE_DISCONNECT`.
pub const PKT_TYPE_DISCONNECT: u16 = 4;
/// `PKT_TYPE_CONNECT_REQ_FRAGMENT`.
pub const PKT_TYPE_CONNECT_REQ_FRAGMENT: u16 = 5;

/// The length of `UDP_PACKET_HEADER`.
pub const HEADER_LEN: usize = 4;
/// The length of `AASYNDATA`.
pub const AASYNDATA_LEN: usize = 12;
/// The length of `AASYNDATARESP`.
pub const AASYNDATARESP_LEN: usize = 8;
/// The length of the fixed part of `CONNECT_PKT` (header, port, cookie length, `SynData`).
pub const CONNECT_FIXED_LEN: usize = HEADER_LEN + 4 + AASYNDATA_LEN;
/// The length of `AUTHN_COOKIE_DATA`.
pub const AUTHN_COOKIE_DATA_LEN: usize = 1042 + 42 + 8 + 114 + 520 + 4;
/// The length of `UDP_CORRELATION_INFO` (`uCbStruct`).
pub const CORRELATION_INFO_LEN: usize = 26;
/// `MAX_CONNECT_REQ_FRAGMENT_SIZE` (3.8.3).
pub const MAX_CONNECT_REQ_FRAGMENT_SIZE: usize = 1000;
/// `MAX_DTLS_HDR_TRLR` (3.8.3).
pub const MAX_DTLS_HDR_TRLR: usize = 96;
/// `LAYER_2_OVERHEAD` (3.8.3): the DTLS header and trailer and the UDP header.
pub const LAYER_2_OVERHEAD: usize = 100;
/// The most fragments a connect request is assembled from; a cookie of 65535 octets needs 66.
pub const MAX_FRAGMENTS: usize = 70;
/// The largest payload of any packet: `pktLen` is a `u16`.
pub const MAX_PAYLOAD: usize = 0xFFFF;

const SIGNATURE1: u16 = 0x1DAA;
const SIGNATURE2: u16 = 0xAA1D;

/// `AASYNDATA` (2.2.11.1): the channel properties the client proposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AasynData {
    /// `uUpStreamMtu`.
    pub up_stream_mtu: u16,
    /// `uDownStreamMtu`.
    pub down_stream_mtu: u16,
    /// `fLossy`.
    pub lossy: bool,
    /// `snSendISN`, signed (the example of 4.3.1 sends -1).
    pub send_isn: i32,
}

/// `AASYNDATARESP` (2.2.11.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AasynDataResp {
    /// `uUpStreamMtu`.
    pub up_stream_mtu: u16,
    /// `uDownStreamMtu`.
    pub down_stream_mtu: u16,
    /// `snRecvISN`.
    pub recv_isn: i32,
}

/// `CONNECT_PKT` (2.2.11.3).
#[derive(Clone, PartialEq, Eq)]
pub struct ConnectPkt {
    /// `usPortNumber`: the port the target server listens on.
    pub port: u16,
    /// `SynData`.
    pub syn: AasynData,
    /// `authnCookie`.
    pub authn_cookie: Opaque,
}

impl fmt::Debug for ConnectPkt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectPkt")
            .field("port", &self.port)
            .field("syn", &self.syn)
            .field("authn_cookie", &self.authn_cookie)
            .finish()
    }
}

/// `CONNECT_PKT_RESP` (2.2.11.4). The text types `result` as a `LONG` and sizes it at eight octets; a Windows Server
/// 2025 gateway sends four. The octets are kept (a four-octet form zero-extended) and the low 32 bits read as the
/// `HRESULT`. `encode` writes the eight-octet form of the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectPktResp {
    /// `SynResponse`.
    pub syn_response: AasynDataResp,
    /// `result`.
    pub result: u64,
}

impl ConnectPktResp {
    /// The `HRESULT` in the low 32 bits of `result`.
    #[must_use]
    pub const fn hresult(&self) -> u32 {
        (self.result & 0xFFFF_FFFF) as u32
    }

    /// Whether the `HRESULT` is a success code (high bit clear); `S_OK` is zero.
    #[must_use]
    pub const fn succeeded(&self) -> bool {
        self.hresult() & 0x8000_0000 == 0
    }
}

/// `DISC_PKT` (2.2.11.6). `discReason` is typed `LONG` and sized eight octets; kept whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscPkt {
    /// `discReason`.
    pub reason: u64,
}

/// `CONNECT_PKT_FRAGMENT` (2.2.11.10).
#[derive(Clone, PartialEq, Eq)]
pub struct ConnectFragment {
    /// `usFragmentID`, from 0.
    pub fragment_id: u16,
    /// `usNoOfFragments`.
    pub fragment_count: u16,
    /// `fragment`.
    pub fragment: Opaque,
}

impl fmt::Debug for ConnectFragment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectFragment")
            .field("fragment_id", &self.fragment_id)
            .field("fragment_count", &self.fragment_count)
            .field("fragment", &self.fragment)
            .finish()
    }
}

/// One RDGUDP packet: `UDP_PACKET_HEADER` and its body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Packet {
    /// `CONNECT_PKT` (`PKT_TYPE_CONNECT_REQ`); sent in fragments by a client.
    Connect(ConnectPkt),
    /// `CONNECT_PKT_RESP`.
    ConnectResp(ConnectPktResp),
    /// `DATA_PKT`.
    Data(Opaque),
    /// `DISC_PKT`.
    Disc(DiscPkt),
    /// `CONNECT_PKT_FRAGMENT`.
    ConnectFragment(ConnectFragment),
}

impl Packet {
    /// The `pktID`.
    #[must_use]
    pub const fn packet_type(&self) -> u16 {
        match self {
            Self::Connect(_) => PKT_TYPE_CONNECT_REQ,
            Self::ConnectResp(_) => PKT_TYPE_CONNECT_RESP,
            Self::Data(_) => PKT_TYPE_PAYLOAD,
            Self::Disc(_) => PKT_TYPE_DISCONNECT,
            Self::ConnectFragment(_) => PKT_TYPE_CONNECT_REQ_FRAGMENT,
        }
    }

    /// Encode the packet; `pktLen` counts everything after the 4-octet header.
    ///
    /// # Errors
    /// [`Error::TooLong`] when a body exceeds the `u16` of `pktLen` or of the cookie length.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut body = Vec::new();
        match self {
            Self::Connect(c) => {
                body.extend_from_slice(&c.port.to_le_bytes());
                let n = u16::try_from(c.authn_cookie.0.len())
                    .map_err(|_| Error::TooLong("authnCookie"))?;
                body.extend_from_slice(&n.to_le_bytes());
                body.extend_from_slice(&c.syn.up_stream_mtu.to_le_bytes());
                body.extend_from_slice(&c.syn.down_stream_mtu.to_le_bytes());
                body.extend_from_slice(&u32::from(c.syn.lossy).to_le_bytes());
                body.extend_from_slice(&c.syn.send_isn.to_le_bytes());
                body.extend_from_slice(&c.authn_cookie.0);
            }
            Self::ConnectResp(r) => {
                body.extend_from_slice(&r.syn_response.up_stream_mtu.to_le_bytes());
                body.extend_from_slice(&r.syn_response.down_stream_mtu.to_le_bytes());
                body.extend_from_slice(&r.syn_response.recv_isn.to_le_bytes());
                body.extend_from_slice(&r.result.to_le_bytes());
            }
            Self::Data(d) => body.extend_from_slice(&d.0),
            Self::Disc(d) => body.extend_from_slice(&d.reason.to_le_bytes()),
            Self::ConnectFragment(c) => {
                let n =
                    u16::try_from(c.fragment.0.len()).map_err(|_| Error::TooLong("fragment"))?;
                body.extend_from_slice(&c.fragment_id.to_le_bytes());
                body.extend_from_slice(&c.fragment_count.to_le_bytes());
                body.extend_from_slice(&n.to_le_bytes());
                body.extend_from_slice(&c.fragment.0);
            }
        }
        let len = u16::try_from(body.len()).map_err(|_| Error::TooLong("pktLen"))?;
        let mut out = Vec::with_capacity(HEADER_LEN + body.len());
        out.extend_from_slice(&self.packet_type().to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Decode the packet at the start of `buf`. Octets after `4 + pktLen` are ignored: the first
    /// connect fragment is padded to the path MTU (3.8.3 step 7).
    ///
    /// # Errors
    /// [`Error::Truncated`] when `buf` is shorter than `pktLen` says; [`Error::Invalid`] for an
    /// unknown `pktID` or a body that disagrees with its own lengths.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        if buf.len() < HEADER_LEN {
            return Err(Error::Truncated);
        }
        let id = u16::from_le_bytes([buf[0], buf[1]]);
        let len = usize::from(u16::from_le_bytes([buf[2], buf[3]]));
        let body = buf[HEADER_LEN..].get(..len).ok_or(Error::Truncated)?;
        let u16at = |i: usize| u16::from_le_bytes([body[i], body[i + 1]]);
        let u32at = |i: usize| u32::from_le_bytes([body[i], body[i + 1], body[i + 2], body[i + 3]]);
        Ok(match id {
            PKT_TYPE_CONNECT_REQ => {
                if body.len() < CONNECT_FIXED_LEN - HEADER_LEN {
                    return Err(Error::Truncated);
                }
                let cookie_len = usize::from(u16at(2));
                if body.len() != CONNECT_FIXED_LEN - HEADER_LEN + cookie_len {
                    return Err(Error::Invalid("cbAuthnCookieLen"));
                }
                Self::Connect(ConnectPkt {
                    port: u16at(0),
                    syn: AasynData {
                        up_stream_mtu: u16at(4),
                        down_stream_mtu: u16at(6),
                        lossy: u32at(8) != 0,
                        send_isn: i32::from_le_bytes([body[12], body[13], body[14], body[15]]),
                    },
                    authn_cookie: Opaque(body[16..].to_vec()),
                })
            }
            PKT_TYPE_CONNECT_RESP => {
                // The text sizes `result` at eight octets (and its 4.3.1 example sends eight); a Windows Server 2025
                // gateway sends four (`pktLen` 12, `docs/notes/live-gateway.md`). Both are read, the four as a
                // zero-extended 32-bit value.
                if body.len() != AASYNDATARESP_LEN + 8 && body.len() != AASYNDATARESP_LEN + 4 {
                    return Err(Error::Invalid("CONNECT_PKT_RESP length"));
                }
                let mut r = [0u8; 8];
                r[..body.len() - AASYNDATARESP_LEN].copy_from_slice(&body[AASYNDATARESP_LEN..]);
                Self::ConnectResp(ConnectPktResp {
                    syn_response: AasynDataResp {
                        up_stream_mtu: u16at(0),
                        down_stream_mtu: u16at(2),
                        recv_isn: i32::from_le_bytes([body[4], body[5], body[6], body[7]]),
                    },
                    result: u64::from_le_bytes(r),
                })
            }
            PKT_TYPE_PAYLOAD => Self::Data(Opaque(body.to_vec())),
            PKT_TYPE_DISCONNECT => {
                if body.len() != 8 {
                    return Err(Error::Invalid("DISC_PKT length"));
                }
                let mut r = [0u8; 8];
                r.copy_from_slice(body);
                Self::Disc(DiscPkt {
                    reason: u64::from_le_bytes(r),
                })
            }
            PKT_TYPE_CONNECT_REQ_FRAGMENT => {
                if body.len() < 6 {
                    return Err(Error::Truncated);
                }
                let n = usize::from(u16at(4));
                if body.len() != 6 + n {
                    return Err(Error::Invalid("cbFragmentLength"));
                }
                let c = ConnectFragment {
                    fragment_id: u16at(0),
                    fragment_count: u16at(2),
                    fragment: Opaque(body[6..].to_vec()),
                };
                if c.fragment_count == 0
                    || usize::from(c.fragment_count) > MAX_FRAGMENTS
                    || c.fragment_id >= c.fragment_count
                {
                    return Err(Error::Invalid("fragment numbering"));
                }
                Self::ConnectFragment(c)
            }
            _ => return Err(Error::Invalid("pktID")),
        })
    }
}

/// The largest first-datagram size [`fragment_connect`] pads to: the most a UDP datagram can carry.
pub const MAX_PADDED_DATAGRAM: usize = 65_507;

/// Split `pkt` into the `CONNECT_PKT_FRAGMENT` datagrams of 3.8.3: pieces of at most
/// [`MAX_CONNECT_REQ_FRAGMENT_SIZE`] octets of the encoded `CONNECT_PKT` (header included), and the
/// first datagram padded with zeros to `max_udp_packet_size` (`uUpStreamMtu - LAYER_2_OVERHEAD`)
/// when it is shorter. Pass 0 to not pad.
///
/// # Errors
/// As [`Packet::encode`]; [`Error::TooLong`] for more than [`MAX_FRAGMENTS`] pieces, or for a
/// `max_udp_packet_size` above [`MAX_PADDED_DATAGRAM`] (a UDP datagram cannot be larger, and the
/// padding is allocated).
pub fn fragment_connect(
    pkt: &ConnectPkt,
    max_udp_packet_size: usize,
) -> Result<Vec<Vec<u8>>, Error> {
    if max_udp_packet_size > MAX_PADDED_DATAGRAM {
        return Err(Error::TooLong("max_udp_packet_size"));
    }
    let whole = Packet::Connect(pkt.clone()).encode()?;
    let count = whole.len().div_ceil(MAX_CONNECT_REQ_FRAGMENT_SIZE);
    if count > MAX_FRAGMENTS {
        return Err(Error::TooLong("connect request"));
    }
    let mut out = Vec::with_capacity(count);
    for (i, piece) in whole.chunks(MAX_CONNECT_REQ_FRAGMENT_SIZE).enumerate() {
        let mut d = Packet::ConnectFragment(ConnectFragment {
            fragment_id: u16::try_from(i).map_err(|_| Error::TooLong("fragments"))?,
            fragment_count: u16::try_from(count).map_err(|_| Error::TooLong("fragments"))?,
            fragment: Opaque(piece.to_vec()),
        })
        .encode()?;
        if i == 0 && d.len() < max_udp_packet_size {
            d.resize(max_udp_packet_size, 0);
        }
        out.push(d);
    }
    Ok(out)
}

/// Reassembles the fragments of a `CONNECT_PKT` (the server side of 2.2.11.10), in any order.
#[derive(Debug, Default)]
pub struct FragmentAssembler {
    count: usize,
    parts: Vec<Option<Vec<u8>>>,
    have: usize,
    bytes: usize,
}

impl FragmentAssembler {
    /// An empty assembler.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Take one fragment; `Some` with the whole `CONNECT_PKT` once every piece is in.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a different fragment count than the first fragment's, a repeated piece
    /// that differs, or an assembled request over the bound; the result decodes with
    /// [`Packet::decode`].
    pub fn push(&mut self, f: &ConnectFragment) -> Result<Option<Vec<u8>>, Error> {
        let n = usize::from(f.fragment_count);
        if n == 0 || n > MAX_FRAGMENTS {
            return Err(Error::Invalid("fragment numbering"));
        }
        if self.count == 0 {
            self.count = n;
            self.parts = vec![None; n];
        } else if self.count != n {
            return Err(Error::Invalid("fragment count changed"));
        }
        let slot = self
            .parts
            .get_mut(usize::from(f.fragment_id))
            .ok_or(Error::Invalid("fragment numbering"))?;
        match slot {
            Some(old) if *old != f.fragment.0 => {
                return Err(Error::Invalid("fragment repeated differently"));
            }
            Some(_) => return Ok(None),
            None => {
                self.bytes += f.fragment.0.len();
                if self.bytes > MAX_FRAGMENTS * MAX_CONNECT_REQ_FRAGMENT_SIZE {
                    return Err(Error::TooLong("connect request"));
                }
                *slot = Some(f.fragment.0.clone());
                self.have += 1;
            }
        }
        if self.have < self.count {
            return Ok(None);
        }
        let whole = self
            .parts
            .drain(..)
            .flatten()
            .flatten()
            .collect::<Vec<u8>>();
        self.count = 0;
        self.have = 0;
        self.bytes = 0;
        Ok(Some(whole))
    }
}

/// `UDP_CORRELATION_INFO` (2.2.11.9), appended to the DTLS `ClientHello`: the 26 octets carrying the
/// correlation id.
#[must_use]
pub fn correlation_info(correlation_id: &[u8; 16]) -> [u8; CORRELATION_INFO_LEN] {
    let mut o = [0u8; CORRELATION_INFO_LEN];
    o[4..6].copy_from_slice(&SIGNATURE1.to_le_bytes());
    o[6..22].copy_from_slice(correlation_id);
    o[22..24].copy_from_slice(&SIGNATURE2.to_le_bytes());
    o[24..26].copy_from_slice(&26u16.to_le_bytes());
    o
}

/// Read a `UDP_CORRELATION_INFO` back: the correlation id.
///
/// # Errors
/// [`Error::Truncated`] under 26 octets; [`Error::Invalid`] for a reserved word that is not zero, a
/// signature or `uCbStruct` that differs.
pub fn parse_correlation_info(buf: &[u8]) -> Result<[u8; 16], Error> {
    let b = buf.get(..CORRELATION_INFO_LEN).ok_or(Error::Truncated)?;
    if b[..4] != [0; 4]
        || u16::from_le_bytes([b[4], b[5]]) != SIGNATURE1
        || u16::from_le_bytes([b[22], b[23]]) != SIGNATURE2
        || usize::from(u16::from_le_bytes([b[24], b[25]])) != CORRELATION_INFO_LEN
    {
        return Err(Error::Invalid("UDP_CORRELATION_INFO"));
    }
    let mut id = [0u8; 16];
    id.copy_from_slice(&b[6..22]);
    Ok(id)
}

/// `AUTHN_COOKIE_DATA` (2.2.11.8): the decoded cookie a server reads. Each string is a fixed field
/// of UTF-16LE characters, zero padded.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthnCookieData {
    /// `szUserName`, up to 520 characters.
    pub user_name: String,
    /// `szPrimaryUDPAuthScheme`, up to 20 characters.
    pub primary_scheme: String,
    /// `ftExpiryTime`, a FILETIME.
    pub expiry: u64,
    /// `szServerIP`, up to 56 characters.
    pub server_ip: String,
    /// `szServerName`, up to 259 characters.
    pub server_name: String,
    /// `uTSPortNumber`.
    pub ts_port: u32,
}

impl fmt::Debug for AuthnCookieData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthnCookieData")
            .field(
                "user_name",
                &format_args!("<{} chars>", self.user_name.chars().count()),
            )
            .field("expiry", &self.expiry)
            .field(
                "server_name",
                &format_args!("<{} chars>", self.server_name.chars().count()),
            )
            .field("ts_port", &self.ts_port)
            .finish_non_exhaustive()
    }
}

fn put_field(out: &mut Vec<u8>, s: &str, octets: usize) -> Result<(), Error> {
    let units = octets / 2;
    let mut n = 0;
    for u in s.encode_utf16() {
        if u == 0 {
            return Err(Error::Invalid("string with a NUL"));
        }
        n += 1;
        // One unit stays for the terminator.
        if n >= units {
            return Err(Error::TooLong("cookie field"));
        }
        out.extend_from_slice(&u.to_le_bytes());
    }
    out.resize(out.len() + (units - n) * 2, 0);
    Ok(())
}

fn read_field(b: &[u8]) -> Result<String, Error> {
    let units = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|u| *u != 0);
    char::decode_utf16(units)
        .collect::<Result<String, _>>()
        .map_err(|_| Error::Invalid("UTF-16 text"))
}

impl AuthnCookieData {
    /// The 1730 octets of the structure.
    ///
    /// # Errors
    /// [`Error::TooLong`] when a string does not fit its field with a terminator.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut o = Vec::with_capacity(AUTHN_COOKIE_DATA_LEN);
        put_field(&mut o, &self.user_name, 1042)?;
        put_field(&mut o, &self.primary_scheme, 42)?;
        o.extend_from_slice(&self.expiry.to_le_bytes());
        put_field(&mut o, &self.server_ip, 114)?;
        put_field(&mut o, &self.server_name, 520)?;
        o.extend_from_slice(&self.ts_port.to_le_bytes());
        Ok(o)
    }

    /// Decode exactly [`AUTHN_COOKIE_DATA_LEN`] octets.
    ///
    /// # Errors
    /// [`Error::Invalid`] for another length or an unpaired surrogate.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        if buf.len() != AUTHN_COOKIE_DATA_LEN {
            return Err(Error::Invalid("AUTHN_COOKIE_DATA length"));
        }
        let mut e = [0u8; 8];
        e.copy_from_slice(&buf[1084..1092]);
        Ok(Self {
            user_name: read_field(&buf[..1042])?,
            primary_scheme: read_field(&buf[1042..1084])?,
            expiry: u64::from_le_bytes(e),
            server_ip: read_field(&buf[1092..1206])?,
            server_name: read_field(&buf[1206..1726])?,
            ts_port: u32::from_le_bytes([buf[1726], buf[1727], buf[1728], buf[1729]]),
        })
    }
}

/// How the client connects.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// `usPortNumber`: the target server's port (3389).
    pub port: u16,
    /// The UDP authentication cookie from the channel response (the `UDPAuthCookie`), opaque.
    pub authn_cookie: Vec<u8>,
    /// The channel properties to propose.
    pub syn: AasynData,
    /// How many times the connect request is sent before the client gives up (3.8.2 step 3 says "a
    /// predetermined number of retries"; the value is the caller's).
    pub max_attempts: u32,
}

/// The client's progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Nothing sent.
    Idle,
    /// The connect request is out; `attempt` times so far.
    Connecting,
    /// The server accepted; data flows.
    Connected,
    /// A `DISC_PKT` ended the connection.
    Disconnected,
    /// The connection failed: refused, out of attempts or a protocol violation.
    Failed,
}

/// What [`Client`] reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The server accepted the connection.
    Connected {
        /// The path MTU the server found, upstream.
        up_stream_mtu: u16,
        /// The path MTU downstream.
        down_stream_mtu: u16,
        /// `snRecvISN`.
        recv_isn: i32,
    },
    /// The server refused; `result` is the eight octets of `result`.
    Refused {
        /// `result`.
        result: u64,
    },
    /// RDP UDP data (hand it to MS-RDPEUDP).
    Data(Opaque),
    /// The server sent `DISC_PKT`.
    Disconnected {
        /// `discReason`.
        reason: u64,
    },
}

/// The sans-I/O RDGUDP client over the plaintext of the DTLS association.
#[derive(Debug)]
pub struct Client {
    cfg: ClientConfig,
    state: State,
    attempts: u32,
    mtu: usize,
}

impl Client {
    /// A client.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a zero attempt count or an upstream MTU under the layer 2 overhead.
    pub fn new(cfg: ClientConfig) -> Result<Self, Error> {
        if cfg.max_attempts == 0 || usize::from(cfg.syn.up_stream_mtu) <= LAYER_2_OVERHEAD {
            return Err(Error::Invalid("RDGUDP client configuration"));
        }
        Ok(Self {
            cfg,
            state: State::Idle,
            attempts: 0,
            mtu: 0,
        })
    }

    /// The client's progress.
    #[must_use]
    pub const fn state(&self) -> State {
        self.state
    }

    /// The datagram size DTLS should stay under once connected: the smaller of the two path MTUs the
    /// server returned (3.8.2 step 7); zero before.
    #[must_use]
    pub const fn fragment_limit(&self) -> usize {
        self.mtu
    }

    fn connect_datagrams(&self) -> Result<Vec<Vec<u8>>, Error> {
        let pkt = ConnectPkt {
            port: self.cfg.port,
            syn: self.cfg.syn,
            authn_cookie: Opaque(self.cfg.authn_cookie.clone()),
        };
        let max = usize::from(self.cfg.syn.up_stream_mtu) - LAYER_2_OVERHEAD;
        fragment_connect(&pkt, max)
    }

    /// The connect request datagrams to encrypt and send, after the DTLS handshake (3.8.2 steps 2
    /// and 3).
    ///
    /// # Errors
    /// [`Error::Invalid`] when started; encoding errors.
    pub fn start(&mut self) -> Result<Vec<Vec<u8>>, Error> {
        if self.state != State::Idle {
            return Err(Error::Invalid("RDGUDP client already started"));
        }
        let d = self.connect_datagrams()?;
        self.state = State::Connecting;
        self.attempts = 1;
        Ok(d)
    }

    /// The caller's retransmission timer fired with no answer: send the request again, up to the
    /// attempt limit, then fail the connection.
    ///
    /// # Errors
    /// [`Error::Invalid`] outside [`State::Connecting`] or once the attempts are spent (the client
    /// is then [`State::Failed`]).
    pub fn on_timeout(&mut self) -> Result<Vec<Vec<u8>>, Error> {
        if self.state != State::Connecting {
            return Err(Error::Invalid(
                "RDGUDP retransmission outside the connect phase",
            ));
        }
        if self.attempts >= self.cfg.max_attempts {
            self.state = State::Failed;
            return Err(Error::Invalid("RDGUDP connect attempts exhausted"));
        }
        self.attempts += 1;
        self.connect_datagrams()
    }

    /// One decrypted datagram.
    ///
    /// # Errors
    /// Decoding errors, and [`Error::Invalid`] for a packet that does not fit the phase (a
    /// `CONNECT_PKT_RESP` after the connect phase, data before it, a client-to-server packet);
    /// any of these fails the client.
    pub fn feed(&mut self, plaintext: &[u8]) -> Result<Option<Event>, Error> {
        let pkt = match Packet::decode(plaintext) {
            Ok(p) => p,
            Err(e) => {
                if self.state != State::Connecting {
                    self.state = State::Failed;
                }
                return Err(e);
            }
        };
        match (self.state, pkt) {
            (State::Connecting, Packet::ConnectResp(r)) => {
                if r.succeeded() {
                    self.state = State::Connected;
                    self.mtu = usize::from(
                        r.syn_response
                            .up_stream_mtu
                            .min(r.syn_response.down_stream_mtu),
                    );
                    Ok(Some(Event::Connected {
                        up_stream_mtu: r.syn_response.up_stream_mtu,
                        down_stream_mtu: r.syn_response.down_stream_mtu,
                        recv_isn: r.syn_response.recv_isn,
                    }))
                } else {
                    self.state = State::Failed;
                    Ok(Some(Event::Refused { result: r.result }))
                }
            }
            (State::Connected, Packet::Data(d)) => Ok(Some(Event::Data(d))),
            (State::Connected, Packet::Disc(d)) => {
                self.state = State::Disconnected;
                Ok(Some(Event::Disconnected { reason: d.reason }))
            }
            (State::Connecting, Packet::Disc(d)) => {
                self.state = State::Failed;
                Ok(Some(Event::Disconnected { reason: d.reason }))
            }
            _ => {
                self.state = State::Failed;
                Err(Error::Invalid("RDGUDP packet out of sequence"))
            }
        }
    }

    /// One `DATA_PKT` for RDP UDP data (3.8.2 step 8).
    ///
    /// # Errors
    /// [`Error::Invalid`] outside [`State::Connected`]; [`Error::TooLong`] over 65535 octets.
    pub fn send_data(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        if self.state != State::Connected {
            return Err(Error::Invalid("RDGUDP data before the connection"));
        }
        Packet::Data(Opaque(data.to_vec())).encode()
    }

    /// A `DISC_PKT` ending the connection; the client is [`State::Disconnected`].
    ///
    /// # Errors
    /// [`Error::Invalid`] when there is no connection.
    pub fn disconnect(&mut self, reason: u64) -> Result<Vec<u8>, Error> {
        if !matches!(self.state, State::Connected | State::Connecting) {
            return Err(Error::Invalid("RDGUDP disconnect without a connection"));
        }
        self.state = State::Disconnected;
        Packet::Disc(DiscPkt { reason }).encode()
    }
}
