//! GCC (T.124) Conference Create Request/Response and the RDP client and server data blocks.
//!
//! The GCC PDU is the `userData` octet string of the MCS Connect-Initial / Connect-Response
//! (`crate::mcs`). Inside it sit one `ConnectData` (T.124 Part 3: a `Key` and an OCTET STRING
//! `connectPDU`), a `ConferenceCreateRequest` or `ConferenceCreateResponse`, and one user-data
//! set holding concatenated MS-RDPBCGR data blocks, each preceded by a `TS_UD_HEADER`
//! (2.2.1.3.1: type, length including the header, both little-endian).
//!
//! The PER (ALIGNED variant) wrapper is derived from the ASN.1 of T.124 (01/2007) Part 3 and Part 2
//! with the rules of X.691 (clauses 11.5, 11.9, 12, 14, 19, 20, 22, 23, 24, 30), and the encoder's
//! constant octets are exactly what those rules give for the one request and response RDP sends
//! (`tests/gcc.rs` re-derives them bit by bit). The decoders are not a pattern match: they read the
//! preamble bits, the numeric conference name, the booleans, the optional passwords, privilege
//! sets and descriptions, and every user-data set, and pick the one whose `h221NonStandard` key is
//! `Duca` or `McDn`. PER extension additions and a `result` other than success are
//! [`Error::Unsupported`]. See `docs/notes/gcc.md`.
//!
//! Block layouts: MS-RDPBCGR 2.2.1.3.2 to 2.2.1.3.4.1 (client) and 2.2.1.4.2 to 2.2.1.4.4
//! (server). Block types this module does not decode (cluster, monitor, message channel,
//! multitransport and anything newer) are kept as [`UnknownBlock`] and re-encode unchanged.

use alloc::vec;
use alloc::vec::Vec;

use crate::Error;
use crate::redirect::{CS_MULTITRANSPORT, SC_MULTITRANSPORT};

/// `CS_CORE` block type (MS-RDPBCGR 2.2.1.3.1).
pub const CS_CORE: u16 = 0xC001;
/// `CS_SECURITY` block type.
pub const CS_SECURITY: u16 = 0xC002;
/// `CS_NET` block type.
pub const CS_NET: u16 = 0xC003;
/// `CS_CLUSTER`, the client cluster data block (2.2.1.3.5).
pub const CS_CLUSTER: u16 = 0xC004;
/// `CS_MONITOR`, the client monitor data block (2.2.1.3.6).
pub const CS_MONITOR: u16 = 0xC005;
/// `CS_MONITOR_EX`, the client monitor extended data block (2.2.1.3.10).
pub const CS_MONITOR_EX: u16 = 0xC008;
/// `CS_UNUSED1`, the unused data block (2.2.1.3.9).
pub const CS_UNUSED1: u16 = 0xC00C;
/// `SC_CORE` block type.
pub const SC_CORE: u16 = 0x0C01;
/// `SC_SECURITY` block type.
pub const SC_SECURITY: u16 = 0x0C02;
/// `SC_NET` block type.
pub const SC_NET: u16 = 0x0C03;
/// `CS_MCS_MSGCHANNEL` block type (2.2.1.3.1, 2.2.1.3.7).
pub const CS_MCS_MSGCHANNEL: u16 = 0xC006;
/// `SC_MCS_MSGCHANNEL` block type (2.2.1.4.5).
pub const SC_MCS_MSGCHANNEL: u16 = 0x0C04;

/// Octets of a `TS_UD_HEADER`.
const HEADER_LEN: usize = 4;
/// Maximum static virtual channels in `TS_UD_CS_NET` (2.2.1.3.4).
pub const MAX_STATIC_CHANNELS: usize = 31;
/// `serverRandomLen` when encryption is in use (2.2.1.4.3).
pub const SERVER_RANDOM_LEN: usize = 32;

/// `ConnectData::t124Identifier` as the dumps encode it: Key CHOICE `object`, length 5, the
/// OID `{0 0 20 124 0 1}`.
const CONNECT_DATA_KEY: [u8; 7] = [0x00, 0x05, 0x00, 0x14, 0x7C, 0x00, 0x01];
/// `ConferenceCreateRequest` up to its user-data key: PDU choice and presence bitmap (only
/// `userData`), numeric conference name "1", false booleans and `automatic` termination, one
/// user-data set, `h221NonStandard` key present with length 4. This is the PER (ALIGNED) encoding
/// of that value; `tests/gcc.rs` derives it from T.124 and X.691 and it equals the 4.1.3 dump.
const REQUEST_PREFIX: [u8; 8] = [0x00, 0x08, 0x00, 0x10, 0x00, 0x01, 0xC0, 0x00];
/// H.221 key of client-to-server user data.
const KEY_CLIENT: [u8; 4] = *b"Duca";
/// H.221 key of server-to-client user data.
const KEY_SERVER: [u8; 4] = *b"McDn";
/// First octet of a `ConferenceCreateResponse` carrying user data: choice extension bit 0, choice
/// index 1 in three bits, sequence extension bit 0, `userData` present, two padding bits.
const RESPONSE_HEAD: u8 = 0x14;
/// Lower bound of `UserID ::= DynamicChannelID ::= INTEGER (1001..65535)` (T.124 Part 2).
const USER_ID_BASE: u16 = 1001;
/// Octets after the tag in the response: `result` success (extension bit and three index bits,
/// padded), a user-data set count of one, and the octet `0xC0` (value present, key CHOICE
/// `h221NonStandard`, padding). The key length octet itself (`0x00`, a length of 4) is written
/// separately, after this constant.
const RESPONSE_MID: [u8; 3] = [0x00, 0x01, 0xC0];

// ---------------------------------------------------------------------------------------------
// Reader and PER length helpers
// ---------------------------------------------------------------------------------------------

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

    fn len(&self) -> usize {
        self.buf.len()
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.buf.len() < n {
            return Err(Error::Truncated);
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn expect(&mut self, want: &[u8], what: &'static str) -> Result<(), Error> {
        if self.take(want.len())? == want {
            Ok(())
        } else {
            Err(Error::Unsupported(what))
        }
    }

    /// PER length determinant, one or two octets. Fragmented lengths (`0xC0` prefix) are not
    /// supported.
    fn per_length(&mut self) -> Result<usize, Error> {
        let first = self.u8()?;
        if first & 0x80 == 0 {
            Ok(usize::from(first))
        } else if first & 0x40 == 0 {
            let second = self.u8()?;
            Ok(usize::from(first & 0x3F) << 8 | usize::from(second))
        } else {
            Err(Error::Unsupported("fragmented PER length"))
        }
    }
}

fn put_per_length(out: &mut Vec<u8>, n: usize) -> Result<(), Error> {
    if n < 0x80 {
        out.push(u8::try_from(n).map_err(|_| Error::TooLong("PER length"))?);
    } else if n < 0x4000 {
        let hi = u8::try_from(n >> 8).map_err(|_| Error::TooLong("PER length"))?;
        let lo = u8::try_from(n & 0xFF).map_err(|_| Error::TooLong("PER length"))?;
        out.push(0x80 | hi);
        out.push(lo);
    } else {
        return Err(Error::TooLong("PER length"));
    }
    Ok(())
}

/// Packs `s` as UTF-16LE into a zero-padded fixed field of `N` octets (for `clientName`,
/// `imeFileName`, `clientDigProductId`). The field must keep room for a null terminator.
///
/// # Errors
/// [`Error::TooLong`] when `s` needs `N` octets or more.
pub fn pack_utf16<const N: usize>(s: &str) -> Result<[u8; N], Error> {
    let mut out = [0u8; N];
    let mut at = 0;
    for unit in s.encode_utf16() {
        if at + 2 >= N {
            return Err(Error::TooLong("UTF-16 field"));
        }
        out[at..at + 2].copy_from_slice(&unit.to_le_bytes());
        at += 2;
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Blocks
// ---------------------------------------------------------------------------------------------

/// A data block this module does not interpret: its type and the octets after the header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownBlock {
    /// `TS_UD_HEADER::type`.
    pub block_type: u16,
    /// The block body, without the 4-octet header.
    pub data: Vec<u8>,
}

/// `CHANNEL_DEF` (2.2.1.3.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelDef {
    /// Eight octets: up to seven ANSI characters and a null terminator.
    pub name: [u8; 8],
    /// Channel option flags, kept as the raw `u32`.
    pub options: u32,
}

/// Client Core Data, `TS_UD_CS_CORE` (2.2.1.3.2), fixed part.
///
/// The optional tail is in [`ClientCoreOptional`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCoreData {
    /// `version`.
    pub version: u32,
    /// `desktopWidth`.
    pub desktop_width: u16,
    /// `desktopHeight`.
    pub desktop_height: u16,
    /// `colorDepth`.
    pub color_depth: u16,
    /// `SASSequence`.
    pub sas_sequence: u16,
    /// `keyboardLayout`.
    pub keyboard_layout: u32,
    /// `clientBuild`.
    pub client_build: u32,
    /// `clientName`: 32 octets of UTF-16LE, null terminated.
    pub client_name: [u8; 32],
    /// `keyboardType`.
    pub keyboard_type: u32,
    /// `keyboardSubType`.
    pub keyboard_sub_type: u32,
    /// `keyboardFunctionKey`.
    pub keyboard_function_key: u32,
    /// `imeFileName`: 64 octets of UTF-16LE, null terminated.
    pub ime_file_name: [u8; 64],
    /// The optional fields, each of which requires every field before it.
    pub optional: ClientCoreOptional,
}

/// The optional tail of `TS_UD_CS_CORE`, in wire order. A field may be `Some` only when every
/// field before it is `Some` (2.2.1.3.2 states this for each field); encoding rejects a gap.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(missing_docs)] // field names are the specification's own
pub struct ClientCoreOptional {
    pub post_beta2_color_depth: Option<u16>,
    pub client_product_id: Option<u16>,
    pub serial_number: Option<u32>,
    pub high_color_depth: Option<u16>,
    pub supported_color_depths: Option<u16>,
    pub early_capability_flags: Option<u16>,
    pub client_dig_product_id: Option<[u8; 64]>,
    pub connection_type: Option<u8>,
    pub pad1octet: Option<u8>,
    pub server_selected_protocol: Option<u32>,
    pub desktop_physical_width: Option<u32>,
    pub desktop_physical_height: Option<u32>,
    pub desktop_orientation: Option<u16>,
    pub desktop_scale_factor: Option<u32>,
    pub device_scale_factor: Option<u32>,
}

/// Client Security Data, `TS_UD_CS_SEC` (2.2.1.3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientSecurityData {
    /// `encryptionMethods`, raw flags.
    pub encryption_methods: u32,
    /// `extEncryptionMethods`.
    pub ext_encryption_methods: u32,
}

/// Client Network Data, `TS_UD_CS_NET` (2.2.1.3.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientNetworkData {
    /// The requested static virtual channels, at most [`MAX_STATIC_CHANNELS`].
    pub channels: Vec<ChannelDef>,
}

/// Server Core Data, `TS_UD_SC_CORE` (2.2.1.4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerCoreData {
    /// `version`.
    pub version: u32,
    /// `clientRequestedProtocols`; present before `early_capability_flags` may be.
    pub client_requested_protocols: Option<u32>,
    /// `earlyCapabilityFlags`.
    pub early_capability_flags: Option<u32>,
}

/// Server Security Data, `TS_UD_SC_SEC1` (2.2.1.4.3). The certificate body is not parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerSecurityData {
    /// `encryptionMethod`, raw.
    pub encryption_method: u32,
    /// `encryptionLevel`, raw.
    pub encryption_level: u32,
    /// `serverRandom`: empty when method and level are both zero, otherwise 32 octets.
    pub server_random: Vec<u8>,
    /// `serverCertificate`, opaque. Empty when method and level are both zero.
    pub server_certificate: Vec<u8>,
}

/// Server Network Data, `TS_UD_SC_NET` (2.2.1.4.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerNetworkData {
    /// `MCSChannelId`, the I/O channel.
    pub mcs_channel_id: u16,
    /// `channelIdArray`, one per channel requested by the client.
    pub channel_ids: Vec<u16>,
}

/// One client data block.
// A block list holds one core block among a few small ones; boxing it would only add an
// allocation and a deref at every use.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientBlock {
    /// `CS_CORE`.
    Core(ClientCoreData),
    /// `CS_SECURITY`.
    Security(ClientSecurityData),
    /// `CS_NET`.
    Network(ClientNetworkData),
    /// `CS_CLUSTER` (2.2.1.3.5).
    Cluster(ClientClusterData),
    /// `CS_MONITOR` (2.2.1.3.6).
    Monitor(ClientMonitorData),
    /// `CS_MONITOR_EX` (2.2.1.3.10).
    MonitorEx(ClientMonitorExData),
    /// `CS_MCS_MSGCHANNEL` (2.2.1.3.7); the reserved `flags` word is zero.
    MessageChannel,
    /// `CS_MULTITRANSPORT` (2.2.1.3.8): the `flags` word, kept whole so that bits this crate does
    /// not name survive a round trip. The block MUST NOT be sent to a server that did not set
    /// `EXTENDED_CLIENT_DATA_SUPPORTED`.
    Multitransport(u32),
    /// `CS_UNUSED1` (2.2.1.3.9); the two pad octets are ignored by a receiver and kept here.
    Unused1(u16),
    /// Any other type, kept opaque.
    Unknown(UnknownBlock),
}

/// `TS_UD_CS_CLUSTER` (2.2.1.3.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientClusterData {
    /// Cluster information flags; see the `CLUSTER_*` constants.
    pub flags: u32,
    /// Session to associate with the connection; meaningful when
    /// [`CLUSTER_REDIRECTED_SESSIONID_FIELD_VALID`] is set.
    pub redirected_session_id: u32,
}

/// `REDIRECTION_SUPPORTED`.
pub const CLUSTER_REDIRECTION_SUPPORTED: u32 = 0x0000_0001;
/// `REDIRECTED_SESSIONID_FIELD_VALID`.
pub const CLUSTER_REDIRECTED_SESSIONID_FIELD_VALID: u32 = 0x0000_0002;
/// `ServerSessionRedirectionVersionMask`, a 4-bit value starting at bit 2.
pub const CLUSTER_VERSION_MASK: u32 = 0x0000_003C;
/// `REDIRECTED_SMARTCARD`.
pub const CLUSTER_REDIRECTED_SMARTCARD: u32 = 0x0000_0040;
/// Highest defined redirection version value (`REDIRECTION_VERSION6` is 5).
const CLUSTER_MAX_VERSION: u32 = 5;

impl ClientClusterData {
    /// The redirection version value (0 for `REDIRECTION_VERSION1` through 5 for version 6), when
    /// [`CLUSTER_REDIRECTION_SUPPORTED`] is set.
    #[must_use]
    pub fn redirection_version(&self) -> Option<u8> {
        if self.flags & CLUSTER_REDIRECTION_SUPPORTED == 0 {
            return None;
        }
        u8::try_from((self.flags & CLUSTER_VERSION_MASK) >> 2).ok()
    }

    /// The requested session identifier, when the flag marks the field valid.
    #[must_use]
    pub fn requested_session_id(&self) -> Option<u32> {
        (self.flags & CLUSTER_REDIRECTED_SESSIONID_FIELD_VALID != 0)
            .then_some(self.redirected_session_id)
    }

    fn validate(self) -> Result<(), Error> {
        let defined = CLUSTER_REDIRECTION_SUPPORTED
            | CLUSTER_REDIRECTED_SESSIONID_FIELD_VALID
            | CLUSTER_VERSION_MASK
            | CLUSTER_REDIRECTED_SMARTCARD;
        if self.flags & !defined != 0 {
            return Err(Error::Invalid("cluster flags"));
        }
        if self.flags & CLUSTER_REDIRECTION_SUPPORTED != 0
            && (self.flags & CLUSTER_VERSION_MASK) >> 2 > CLUSTER_MAX_VERSION
        {
            return Err(Error::Invalid("cluster redirection version"));
        }
        Ok(())
    }
}

/// Most monitors a `TS_UD_CS_MONITOR` block may describe (2.2.1.3.6).
pub const MAX_MONITORS: usize = 16;
/// Largest virtual desktop extent, in pixels, on either axis (2.2.1.3.6).
pub const MAX_VIRTUAL_DESKTOP: i64 = 32_766;
/// Smallest virtual desktop extent, in pixels, on either axis (2.2.1.3.6).
pub const MIN_VIRTUAL_DESKTOP: i64 = 200;
/// `TS_MONITOR_PRIMARY`.
pub const MONITOR_PRIMARY: u32 = 0x0000_0001;
/// Octets of one `TS_MONITOR_DEF`.
const MONITOR_DEF_LEN: usize = 20;
/// Octets of one `TS_MONITOR_ATTRIBUTES`, the value `monitorAttributeSize` must carry.
pub const MONITOR_ATTRIBUTES_LEN: usize = 20;

/// `TS_MONITOR_DEF` (2.2.1.3.6.1). Coordinates are relative to the primary monitor's upper-left
/// corner; `right` and `bottom` are inclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonitorDef {
    /// Upper-left x.
    pub left: i32,
    /// Upper-left y.
    pub top: i32,
    /// Lower-right x, inclusive.
    pub right: i32,
    /// Lower-right y, inclusive.
    pub bottom: i32,
    /// [`MONITOR_PRIMARY`] or zero.
    pub flags: u32,
}

/// `TS_UD_CS_MONITOR` (2.2.1.3.6). The reserved `flags` word is always zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientMonitorData {
    /// One to [`MAX_MONITORS`] monitors.
    pub monitors: Vec<MonitorDef>,
}

impl ClientMonitorData {
    fn validate(&self) -> Result<(), Error> {
        let n = self.monitors.len();
        if n == 0 || n > MAX_MONITORS {
            return Err(Error::Invalid("monitorCount"));
        }
        for m in &self.monitors {
            if m.flags & !MONITOR_PRIMARY != 0 {
                return Err(Error::Invalid("monitor flags"));
            }
            if m.right < m.left || m.bottom < m.top {
                return Err(Error::Invalid("monitor rectangle"));
            }
            if m.flags & MONITOR_PRIMARY != 0 && (m.left != 0 || m.top != 0) {
                return Err(Error::Invalid("primary monitor not at origin"));
            }
        }
        let (w, h) = self.virtual_desktop_size();
        if !(MIN_VIRTUAL_DESKTOP..=MAX_VIRTUAL_DESKTOP).contains(&w)
            || !(MIN_VIRTUAL_DESKTOP..=MAX_VIRTUAL_DESKTOP).contains(&h)
        {
            return Err(Error::Invalid("virtual desktop size"));
        }
        Ok(())
    }

    /// Width and height of the union of the monitors, in pixels.
    #[must_use]
    pub fn virtual_desktop_size(&self) -> (i64, i64) {
        let l = self.monitors.iter().map(|m| i64::from(m.left)).min();
        let t = self.monitors.iter().map(|m| i64::from(m.top)).min();
        let r = self.monitors.iter().map(|m| i64::from(m.right)).max();
        let b = self.monitors.iter().map(|m| i64::from(m.bottom)).max();
        match (l, t, r, b) {
            (Some(l), Some(t), Some(r), Some(b)) => (r - l + 1, b - t + 1),
            _ => (0, 0),
        }
    }
}

/// `TS_MONITOR_ATTRIBUTES` (2.2.1.3.10.1). Out-of-range values are carried as read: the
/// specification says a receiver ignores them, so the accessors report them as `None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonitorAttributes {
    /// Physical width in millimetres.
    pub physical_width: u32,
    /// Physical height in millimetres.
    pub physical_height: u32,
    /// Orientation in degrees: 0, 90, 180 or 270.
    pub orientation: u32,
    /// Desktop scale factor, percent.
    pub desktop_scale_factor: u32,
    /// Device scale factor, percent.
    pub device_scale_factor: u32,
}

impl MonitorAttributes {
    /// The physical size in millimetres, unless either dimension is outside 10 to 10,000.
    #[must_use]
    pub fn physical_size_mm(&self) -> Option<(u32, u32)> {
        let ok = |v: u32| (10..=10_000).contains(&v);
        (ok(self.physical_width) && ok(self.physical_height))
            .then_some((self.physical_width, self.physical_height))
    }

    /// The orientation, unless it is not one of the four defined values.
    #[must_use]
    pub fn valid_orientation(&self) -> Option<u32> {
        matches!(self.orientation, 0 | 90 | 180 | 270).then_some(self.orientation)
    }

    /// The (desktop, device) scale factors, unless desktop is outside 100 to 500 or device is not
    /// 100, 140 or 180.
    #[must_use]
    pub fn valid_scale_factors(&self) -> Option<(u32, u32)> {
        ((100..=500).contains(&self.desktop_scale_factor)
            && matches!(self.device_scale_factor, 100 | 140 | 180))
        .then_some((self.desktop_scale_factor, self.device_scale_factor))
    }
}

/// `TS_UD_CS_MONITOR_EX` (2.2.1.3.10). The reserved `flags` word is zero and
/// `monitorAttributeSize` is 20.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientMonitorExData {
    /// One entry per monitor of the `CS_MONITOR` block, in the same order.
    pub attributes: Vec<MonitorAttributes>,
}

/// Checks that a `CS_MONITOR_EX` block, when present, has as many entries as the `CS_MONITOR`
/// block (2.2.1.3.10: "MUST be the same").
fn check_monitor_pair(blocks: &[ClientBlock]) -> Result<(), Error> {
    let mon = blocks.iter().find_map(|b| match b {
        ClientBlock::Monitor(m) => Some(m.monitors.len()),
        _ => None,
    });
    let ex = blocks.iter().find_map(|b| match b {
        ClientBlock::MonitorEx(m) => Some(m.attributes.len()),
        _ => None,
    });
    match (mon, ex) {
        (Some(a), Some(b)) if a != b => Err(Error::Invalid("monitor extended count")),
        (None, Some(_)) => Err(Error::Invalid("monitor extended without monitor")),
        _ => Ok(()),
    }
}

/// One server data block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerBlock {
    /// `SC_CORE`.
    Core(ServerCoreData),
    /// `SC_SECURITY`.
    Security(ServerSecurityData),
    /// `SC_NET`.
    Network(ServerNetworkData),
    /// `SC_MULTITRANSPORT` (2.2.1.4.6): the `flags` word, kept whole so that unknown bits survive.
    Multitransport(u32),
    /// Any other type, kept opaque.
    Unknown(UnknownBlock),
}

// ---------------------------------------------------------------------------------------------
// Block encoding
// ---------------------------------------------------------------------------------------------

fn put_block(out: &mut Vec<u8>, block_type: u16, body: &[u8]) -> Result<(), Error> {
    let len = u16::try_from(body.len() + HEADER_LEN).map_err(|_| Error::TooLong("data block"))?;
    out.extend_from_slice(&block_type.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(body);
    Ok(())
}

impl ClientCoreOptional {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        let present = [
            self.post_beta2_color_depth.is_some(),
            self.client_product_id.is_some(),
            self.serial_number.is_some(),
            self.high_color_depth.is_some(),
            self.supported_color_depths.is_some(),
            self.early_capability_flags.is_some(),
            self.client_dig_product_id.is_some(),
            self.connection_type.is_some(),
            self.pad1octet.is_some(),
            self.server_selected_protocol.is_some(),
            self.desktop_physical_width.is_some(),
            self.desktop_physical_height.is_some(),
            self.desktop_orientation.is_some(),
            self.desktop_scale_factor.is_some(),
            self.device_scale_factor.is_some(),
        ];
        if present.windows(2).any(|w| w[1] && !w[0]) {
            return Err(Error::Invalid(
                "client core optional field without its predecessor",
            ));
        }
        let le16 = |out: &mut Vec<u8>, v: Option<u16>| {
            if let Some(v) = v {
                out.extend_from_slice(&v.to_le_bytes());
            }
        };
        let le32 = |out: &mut Vec<u8>, v: Option<u32>| {
            if let Some(v) = v {
                out.extend_from_slice(&v.to_le_bytes());
            }
        };
        le16(out, self.post_beta2_color_depth);
        le16(out, self.client_product_id);
        le32(out, self.serial_number);
        le16(out, self.high_color_depth);
        le16(out, self.supported_color_depths);
        le16(out, self.early_capability_flags);
        if let Some(v) = &self.client_dig_product_id {
            out.extend_from_slice(v);
        }
        out.extend(self.connection_type);
        out.extend(self.pad1octet);
        le32(out, self.server_selected_protocol);
        le32(out, self.desktop_physical_width);
        le32(out, self.desktop_physical_height);
        le16(out, self.desktop_orientation);
        le32(out, self.desktop_scale_factor);
        le32(out, self.device_scale_factor);
        Ok(())
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let mut o = Self::default();
        macro_rules! step {
            ($field:ident, $read:expr) => {
                if r.is_empty() {
                    return Ok(o);
                }
                o.$field = Some($read?);
            };
        }
        step!(post_beta2_color_depth, r.u16());
        step!(client_product_id, r.u16());
        step!(serial_number, r.u32());
        step!(high_color_depth, r.u16());
        step!(supported_color_depths, r.u16());
        step!(early_capability_flags, r.u16());
        step!(client_dig_product_id, r.array::<64>());
        step!(connection_type, r.u8());
        step!(pad1octet, r.u8());
        step!(server_selected_protocol, r.u32());
        step!(desktop_physical_width, r.u32());
        step!(desktop_physical_height, r.u32());
        step!(desktop_orientation, r.u16());
        step!(desktop_scale_factor, r.u32());
        step!(device_scale_factor, r.u32());
        if r.is_empty() {
            Ok(o)
        } else {
            Err(Error::Unsupported(
                "client core data past deviceScaleFactor",
            ))
        }
    }
}

impl ClientBlock {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            Self::Core(c) => {
                let mut b = Vec::new();
                b.extend_from_slice(&c.version.to_le_bytes());
                b.extend_from_slice(&c.desktop_width.to_le_bytes());
                b.extend_from_slice(&c.desktop_height.to_le_bytes());
                b.extend_from_slice(&c.color_depth.to_le_bytes());
                b.extend_from_slice(&c.sas_sequence.to_le_bytes());
                b.extend_from_slice(&c.keyboard_layout.to_le_bytes());
                b.extend_from_slice(&c.client_build.to_le_bytes());
                b.extend_from_slice(&c.client_name);
                b.extend_from_slice(&c.keyboard_type.to_le_bytes());
                b.extend_from_slice(&c.keyboard_sub_type.to_le_bytes());
                b.extend_from_slice(&c.keyboard_function_key.to_le_bytes());
                b.extend_from_slice(&c.ime_file_name);
                c.optional.encode_into(&mut b)?;
                put_block(out, CS_CORE, &b)
            }
            Self::Security(s) => {
                let mut b = Vec::new();
                b.extend_from_slice(&s.encryption_methods.to_le_bytes());
                b.extend_from_slice(&s.ext_encryption_methods.to_le_bytes());
                put_block(out, CS_SECURITY, &b)
            }
            Self::Network(n) => {
                if n.channels.len() > MAX_STATIC_CHANNELS {
                    return Err(Error::TooLong("static channel list"));
                }
                let count = u32::try_from(n.channels.len())
                    .map_err(|_| Error::TooLong("static channel list"))?;
                let mut b = Vec::new();
                b.extend_from_slice(&count.to_le_bytes());
                for c in &n.channels {
                    b.extend_from_slice(&c.name);
                    b.extend_from_slice(&c.options.to_le_bytes());
                }
                put_block(out, CS_NET, &b)
            }
            Self::Cluster(c) => {
                c.validate()?;
                let mut b = Vec::new();
                b.extend_from_slice(&c.flags.to_le_bytes());
                b.extend_from_slice(&c.redirected_session_id.to_le_bytes());
                put_block(out, CS_CLUSTER, &b)
            }
            Self::Monitor(m) => {
                m.validate()?;
                let count =
                    u32::try_from(m.monitors.len()).map_err(|_| Error::TooLong("monitor list"))?;
                let mut b = Vec::new();
                b.extend_from_slice(&0u32.to_le_bytes());
                b.extend_from_slice(&count.to_le_bytes());
                for d in &m.monitors {
                    b.extend_from_slice(&d.left.to_le_bytes());
                    b.extend_from_slice(&d.top.to_le_bytes());
                    b.extend_from_slice(&d.right.to_le_bytes());
                    b.extend_from_slice(&d.bottom.to_le_bytes());
                    b.extend_from_slice(&d.flags.to_le_bytes());
                }
                put_block(out, CS_MONITOR, &b)
            }
            Self::MonitorEx(m) => {
                if m.attributes.is_empty() || m.attributes.len() > MAX_MONITORS {
                    return Err(Error::Invalid("monitorCount"));
                }
                let count = u32::try_from(m.attributes.len())
                    .map_err(|_| Error::TooLong("monitor list"))?;
                let size = u32::try_from(MONITOR_ATTRIBUTES_LEN)
                    .map_err(|_| Error::TooLong("monitorAttributeSize"))?;
                let mut b = Vec::new();
                b.extend_from_slice(&0u32.to_le_bytes());
                b.extend_from_slice(&size.to_le_bytes());
                b.extend_from_slice(&count.to_le_bytes());
                for a in &m.attributes {
                    b.extend_from_slice(&a.physical_width.to_le_bytes());
                    b.extend_from_slice(&a.physical_height.to_le_bytes());
                    b.extend_from_slice(&a.orientation.to_le_bytes());
                    b.extend_from_slice(&a.desktop_scale_factor.to_le_bytes());
                    b.extend_from_slice(&a.device_scale_factor.to_le_bytes());
                }
                put_block(out, CS_MONITOR_EX, &b)
            }
            Self::MessageChannel => put_block(out, CS_MCS_MSGCHANNEL, &0u32.to_le_bytes()),
            Self::Multitransport(f) => put_block(out, CS_MULTITRANSPORT, &f.to_le_bytes()),
            Self::Unused1(pad) => put_block(out, CS_UNUSED1, &pad.to_le_bytes()),
            Self::Unknown(u) => put_block(out, u.block_type, &u.data),
        }
    }

    fn decode(block_type: u16, body: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(body);
        match block_type {
            CS_CLUSTER => {
                let c = ClientClusterData {
                    flags: r.u32()?,
                    redirected_session_id: r.u32()?,
                };
                finish(&r, "client cluster data")?;
                c.validate()?;
                Ok(Self::Cluster(c))
            }
            CS_MONITOR => decode_monitor(&mut r),
            CS_MONITOR_EX => decode_monitor_ex(&mut r),
            CS_MCS_MSGCHANNEL => {
                if r.u32()? != 0 {
                    return Err(Error::Invalid("message channel flags"));
                }
                finish(&r, "client message channel data")?;
                Ok(Self::MessageChannel)
            }
            CS_MULTITRANSPORT => {
                let flags = r.u32()?;
                finish(&r, "client multitransport data")?;
                Ok(Self::Multitransport(flags))
            }
            CS_UNUSED1 => {
                let pad = r.u16()?;
                finish(&r, "client unused1 data")?;
                Ok(Self::Unused1(pad))
            }
            CS_CORE => {
                let version = r.u32()?;
                let desktop_width = r.u16()?;
                let desktop_height = r.u16()?;
                let color_depth = r.u16()?;
                let sas_sequence = r.u16()?;
                let keyboard_layout = r.u32()?;
                let client_build = r.u32()?;
                let client_name = r.array::<32>()?;
                let keyboard_type = r.u32()?;
                let keyboard_sub_type = r.u32()?;
                let keyboard_function_key = r.u32()?;
                let ime_file_name = r.array::<64>()?;
                let optional = ClientCoreOptional::decode(&mut r)?;
                Ok(Self::Core(ClientCoreData {
                    version,
                    desktop_width,
                    desktop_height,
                    color_depth,
                    sas_sequence,
                    keyboard_layout,
                    client_build,
                    client_name,
                    keyboard_type,
                    keyboard_sub_type,
                    keyboard_function_key,
                    ime_file_name,
                    optional,
                }))
            }
            CS_SECURITY => {
                let s = ClientSecurityData {
                    encryption_methods: r.u32()?,
                    ext_encryption_methods: r.u32()?,
                };
                finish(&r, "client security data")?;
                Ok(Self::Security(s))
            }
            CS_NET => {
                let count =
                    usize::try_from(r.u32()?).map_err(|_| Error::Invalid("channelCount"))?;
                if count > MAX_STATIC_CHANNELS {
                    return Err(Error::Invalid("channelCount above 31"));
                }
                if r.len() != count * 12 {
                    return Err(if r.len() < count * 12 {
                        Error::Truncated
                    } else {
                        Error::Invalid("client network data length")
                    });
                }
                let mut channels = Vec::with_capacity(count);
                for _ in 0..count {
                    channels.push(ChannelDef {
                        name: r.array()?,
                        options: r.u32()?,
                    });
                }
                Ok(Self::Network(ClientNetworkData { channels }))
            }
            _ => Ok(Self::Unknown(UnknownBlock {
                block_type,
                data: body.to_vec(),
            })),
        }
    }
}

fn decode_monitor(r: &mut Reader<'_>) -> Result<ClientBlock, Error> {
    if r.u32()? != 0 {
        return Err(Error::Invalid("monitor block flags"));
    }
    let count = usize::try_from(r.u32()?).map_err(|_| Error::Invalid("monitorCount"))?;
    if count == 0 || count > MAX_MONITORS {
        return Err(Error::Invalid("monitorCount"));
    }
    if r.len() != count * MONITOR_DEF_LEN {
        return Err(if r.len() < count * MONITOR_DEF_LEN {
            Error::Truncated
        } else {
            Error::Invalid("client monitor data length")
        });
    }
    let mut monitors = Vec::with_capacity(count);
    for _ in 0..count {
        monitors.push(MonitorDef {
            left: i32::from_le_bytes(r.array()?),
            top: i32::from_le_bytes(r.array()?),
            right: i32::from_le_bytes(r.array()?),
            bottom: i32::from_le_bytes(r.array()?),
            flags: r.u32()?,
        });
    }
    let m = ClientMonitorData { monitors };
    m.validate()?;
    Ok(ClientBlock::Monitor(m))
}

fn decode_monitor_ex(r: &mut Reader<'_>) -> Result<ClientBlock, Error> {
    if r.u32()? != 0 {
        return Err(Error::Invalid("monitor extended flags"));
    }
    if usize::try_from(r.u32()?) != Ok(MONITOR_ATTRIBUTES_LEN) {
        return Err(Error::Invalid("monitorAttributeSize"));
    }
    let count = usize::try_from(r.u32()?).map_err(|_| Error::Invalid("monitorCount"))?;
    if count == 0 || count > MAX_MONITORS {
        return Err(Error::Invalid("monitorCount"));
    }
    if r.len() != count * MONITOR_ATTRIBUTES_LEN {
        return Err(if r.len() < count * MONITOR_ATTRIBUTES_LEN {
            Error::Truncated
        } else {
            Error::Invalid("client monitor extended data length")
        });
    }
    let mut attributes = Vec::with_capacity(count);
    for _ in 0..count {
        attributes.push(MonitorAttributes {
            physical_width: r.u32()?,
            physical_height: r.u32()?,
            orientation: r.u32()?,
            desktop_scale_factor: r.u32()?,
            device_scale_factor: r.u32()?,
        });
    }
    Ok(ClientBlock::MonitorEx(ClientMonitorExData { attributes }))
}

fn finish(r: &Reader<'_>, what: &'static str) -> Result<(), Error> {
    if r.is_empty() {
        Ok(())
    } else {
        Err(Error::Invalid(what))
    }
}

impl ServerBlock {
    fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            Self::Core(c) => {
                if c.client_requested_protocols.is_none() && c.early_capability_flags.is_some() {
                    return Err(Error::Invalid(
                        "earlyCapabilityFlags without clientRequestedProtocols",
                    ));
                }
                let mut b = Vec::new();
                b.extend_from_slice(&c.version.to_le_bytes());
                for v in [c.client_requested_protocols, c.early_capability_flags]
                    .into_iter()
                    .flatten()
                {
                    b.extend_from_slice(&v.to_le_bytes());
                }
                put_block(out, SC_CORE, &b)
            }
            Self::Security(s) => {
                let in_use = s.encryption_method != 0 || s.encryption_level != 0;
                let mut b = Vec::new();
                b.extend_from_slice(&s.encryption_method.to_le_bytes());
                b.extend_from_slice(&s.encryption_level.to_le_bytes());
                if in_use {
                    if s.server_random.len() != SERVER_RANDOM_LEN {
                        return Err(Error::Invalid("serverRandom length"));
                    }
                    let cert_len = u32::try_from(s.server_certificate.len())
                        .map_err(|_| Error::TooLong("serverCertificate"))?;
                    b.extend_from_slice(&0x20u32.to_le_bytes());
                    b.extend_from_slice(&cert_len.to_le_bytes());
                    b.extend_from_slice(&s.server_random);
                    b.extend_from_slice(&s.server_certificate);
                } else if !s.server_random.is_empty() || !s.server_certificate.is_empty() {
                    return Err(Error::Invalid("server security data without encryption"));
                }
                put_block(out, SC_SECURITY, &b)
            }
            Self::Network(n) => {
                let count = u16::try_from(n.channel_ids.len())
                    .map_err(|_| Error::TooLong("channel id array"))?;
                let mut b = Vec::new();
                b.extend_from_slice(&n.mcs_channel_id.to_le_bytes());
                b.extend_from_slice(&count.to_le_bytes());
                for id in &n.channel_ids {
                    b.extend_from_slice(&id.to_le_bytes());
                }
                if n.channel_ids.len() % 2 == 1 {
                    b.extend_from_slice(&[0, 0]); // Pad: total size must be a multiple of 4
                }
                put_block(out, SC_NET, &b)
            }
            Self::Multitransport(f) => put_block(out, SC_MULTITRANSPORT, &f.to_le_bytes()),
            Self::Unknown(u) => put_block(out, u.block_type, &u.data),
        }
    }

    fn decode(block_type: u16, body: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(body);
        match block_type {
            SC_MULTITRANSPORT => {
                let flags = r.u32()?;
                finish(&r, "server multitransport data")?;
                Ok(Self::Multitransport(flags))
            }
            SC_CORE => {
                let version = r.u32()?;
                let client_requested_protocols = if r.is_empty() { None } else { Some(r.u32()?) };
                let early_capability_flags = if r.is_empty() { None } else { Some(r.u32()?) };
                finish(&r, "server core data length")?;
                Ok(Self::Core(ServerCoreData {
                    version,
                    client_requested_protocols,
                    early_capability_flags,
                }))
            }
            SC_SECURITY => {
                let encryption_method = r.u32()?;
                let encryption_level = r.u32()?;
                let mut s = ServerSecurityData {
                    encryption_method,
                    encryption_level,
                    server_random: Vec::new(),
                    server_certificate: Vec::new(),
                };
                if encryption_method != 0 || encryption_level != 0 {
                    let random_len = r.u32()?;
                    if usize::try_from(random_len) != Ok(SERVER_RANDOM_LEN) {
                        return Err(Error::Invalid("serverRandomLen"));
                    }
                    let cert_len =
                        usize::try_from(r.u32()?).map_err(|_| Error::Invalid("serverCertLen"))?;
                    s.server_random = r.take(SERVER_RANDOM_LEN)?.to_vec();
                    s.server_certificate = r.take(cert_len)?.to_vec();
                } else if r.len() == 8 && r.buf.iter().all(|b| *b == 0) {
                    // 2.2.1.4.3 says the two length words MUST NOT be present when method and
                    // level are both zero; that binds the sender. A receiver gets nothing from
                    // two zero lengths, so they are skipped rather than refused.
                    r.take(8)?;
                }
                finish(&r, "server security data length")?;
                Ok(Self::Security(s))
            }
            SC_NET => {
                let mcs_channel_id = r.u16()?;
                let count = usize::from(r.u16()?);
                // The receiver rule (3.2.5.3.4) is only that the block holds `count` identifiers.
                // The pad is a sender obligation (present for an odd count, absent for an even
                // one) and its value is ignored, so a missing pad or a spare two-octet pad is
                // accepted here; any other length is not a pad.
                if r.len() < count * 2 {
                    return Err(Error::Truncated);
                }
                let mut channel_ids = Vec::with_capacity(count);
                for _ in 0..count {
                    channel_ids.push(r.u16()?);
                }
                if !matches!(r.len(), 0 | 2) {
                    return Err(Error::Invalid("server network data length"));
                }
                // The two pad octets, when the block carries them, were validated above; their
                // values are ignored (2.2.1.4.4).
                Ok(Self::Network(ServerNetworkData {
                    mcs_channel_id,
                    channel_ids,
                }))
            }
            _ => Ok(Self::Unknown(UnknownBlock {
                block_type,
                data: body.to_vec(),
            })),
        }
    }
}

/// Splits `data` into `(type, body)` pairs by `TS_UD_HEADER`.
fn split_blocks(data: &[u8]) -> Result<Vec<(u16, &[u8])>, Error> {
    let mut r = Reader::new(data);
    let mut out = Vec::new();
    while !r.is_empty() {
        let block_type = r.u16()?;
        let len = usize::from(r.u16()?);
        if len < HEADER_LEN {
            return Err(Error::Invalid("data block length"));
        }
        out.push((block_type, r.take(len - HEADER_LEN)?));
    }
    Ok(out)
}

/// Encodes client blocks as concatenated `TS_UD_HEADER`-prefixed blocks (no GCC wrapper).
///
/// # Errors
/// Any block that cannot be encoded; see [`ClientBlock`].
pub fn encode_client_blocks(blocks: &[ClientBlock]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    check_monitor_pair(blocks)?;
    for b in blocks {
        b.encode_into(&mut out)?;
    }
    Ok(out)
}

/// Decodes concatenated client data blocks (no GCC wrapper).
///
/// # Errors
/// [`Error::Truncated`] or [`Error::Invalid`] on a malformed block.
pub fn decode_client_blocks(data: &[u8]) -> Result<Vec<ClientBlock>, Error> {
    let blocks: Vec<ClientBlock> = split_blocks(data)?
        .into_iter()
        .map(|(t, body)| ClientBlock::decode(t, body))
        .collect::<Result<_, _>>()?;
    check_monitor_pair(&blocks)?;
    Ok(blocks)
}

/// Encodes server blocks as concatenated `TS_UD_HEADER`-prefixed blocks (no GCC wrapper).
///
/// # Errors
/// Any block that cannot be encoded; see [`ServerBlock`].
pub fn encode_server_blocks(blocks: &[ServerBlock]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    for b in blocks {
        b.encode_into(&mut out)?;
    }
    Ok(out)
}

/// Decodes concatenated server data blocks (no GCC wrapper).
///
/// # Errors
/// [`Error::Truncated`] or [`Error::Invalid`] on a malformed block.
pub fn decode_server_blocks(data: &[u8]) -> Result<Vec<ServerBlock>, Error> {
    split_blocks(data)?
        .into_iter()
        .map(|(t, body)| ServerBlock::decode(t, body))
        .collect()
}

// ---------------------------------------------------------------------------------------------
// PER (ALIGNED variant) bit reader for the T.124 wrapper
// ---------------------------------------------------------------------------------------------

/// A bit reader with the alignment rule of ALIGNED PER (X.691 11.5.7 and 30.5).
struct Per<'a> {
    buf: &'a [u8],
    bit: usize,
}

impl<'a> Per<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, bit: 0 }
    }

    fn bit(&mut self) -> Result<bool, Error> {
        let byte = *self.buf.get(self.bit / 8).ok_or(Error::Truncated)?;
        let v = (byte >> (7 - self.bit % 8)) & 1 == 1;
        self.bit += 1;
        Ok(v)
    }

    fn bits(&mut self, n: u32) -> Result<u32, Error> {
        let mut v = 0u32;
        for _ in 0..n {
            v = (v << 1) | u32::from(self.bit()?);
        }
        Ok(v)
    }

    fn align(&mut self) {
        self.bit = self.bit.div_ceil(8) * 8;
    }

    /// `n` whole octets, after aligning.
    fn octets(&mut self, n: usize) -> Result<&'a [u8], Error> {
        self.align();
        let at = self.bit / 8;
        let end = at.checked_add(n).ok_or(Error::Truncated)?;
        let out = self.buf.get(at..end).ok_or(Error::Truncated)?;
        self.bit = end * 8;
        Ok(out)
    }

    /// A constrained whole number with `range` values, offset from its lower bound (X.691
    /// 11.5.7): a bit-field of the table's width up to 255 values, one aligned octet for 256, two
    /// aligned octets up to 64K.
    fn constrained(&mut self, range: u32) -> Result<u32, Error> {
        if range <= 1 {
            Ok(0)
        } else if range <= 255 {
            self.bits(u32::BITS - (range - 1).leading_zeros())
        } else if range == 256 {
            self.align();
            self.bits(8)
        } else if range <= 65536 {
            self.align();
            self.bits(16)
        } else {
            Err(Error::Unsupported("PER constrained whole number above 64K"))
        }
    }

    /// An unconstrained length determinant (X.691 11.9.3.5 to 11.9.3.8): one octet below 128,
    /// two octets below 16K, fragmentation unsupported.
    fn length(&mut self) -> Result<usize, Error> {
        self.align();
        let first = usize::try_from(self.bits(8)?).map_err(|_| Error::Invalid("PER length"))?;
        if first & 0x80 == 0 {
            Ok(first)
        } else if first & 0x40 == 0 {
            let second =
                usize::try_from(self.bits(8)?).map_err(|_| Error::Invalid("PER length"))?;
            Ok((first & 0x3F) << 8 | second)
        } else {
            Err(Error::Unsupported("fragmented PER length"))
        }
    }

    /// The octets that remain, after aligning, without consuming them.
    fn rest(&mut self) -> &'a [u8] {
        self.align();
        self.buf.get(self.bit / 8..).unwrap_or(&[])
    }

    /// `SimpleNumericString ::= NumericString (SIZE (1..255)) (FROM ("0123456789"))`: an 8-bit
    /// length less one (range 255), then four bits per digit in an octet-aligned field (X.691
    /// 30.5.2 to 30.5.7).
    fn numeric_string(&mut self) -> Result<(), Error> {
        let n = self.constrained(255)? + 1;
        self.align();
        for _ in 0..n {
            if self.bits(4)? > 9 {
                return Err(Error::Invalid("numeric string digit"));
            }
        }
        Ok(())
    }

    /// A `BMPString (SIZE (0..255))`: an aligned length octet (range 256), then `char_bits` per
    /// character, 8 under the `FROM (0..255)` of `SimpleTextString` and 16 for `TextString`.
    fn bmp_string(&mut self, char_bits: u32) -> Result<(), Error> {
        let n = self.constrained(256)?;
        if n > 0 {
            self.align();
            for _ in 0..n {
                self.bits(char_bits)?;
            }
        }
        Ok(())
    }

    /// `Password ::= SEQUENCE { numeric, text OPTIONAL, ... }` with extension additions refused.
    fn password(&mut self) -> Result<(), Error> {
        if self.bit()? {
            return Err(Error::Unsupported("Password extension"));
        }
        let text = self.bit()?;
        self.numeric_string()?;
        if text {
            self.bmp_string(8)?;
        }
        Ok(())
    }

    /// `SET OF Privilege`: aligned count, each `ENUMERATED { ..., 5 root values }` as an
    /// extension bit and three index bits.
    fn privileges(&mut self) -> Result<(), Error> {
        for _ in 0..self.length()? {
            if self.bit()? {
                return Err(Error::Unsupported("Privilege extension"));
            }
            if self.bits(3)? > 4 {
                return Err(Error::Invalid("Privilege"));
            }
        }
        Ok(())
    }

    /// `UserData ::= SET OF SEQUENCE { key Key, value OCTET STRING OPTIONAL }`. Returns the value
    /// of the first set whose key is the `h221NonStandard` identifier `want`.
    fn user_data(&mut self, want: [u8; 4]) -> Result<Option<&'a [u8]>, Error> {
        let mut found = None;
        for _ in 0..self.length()? {
            let has_value = self.bit()?;
            let h221 = self.bit()?;
            let key: Option<&[u8]> = if h221 {
                // H221NonStandardIdentifier ::= OCTET STRING (SIZE (4..255)): range 252.
                let n = usize::try_from(self.constrained(252)?)
                    .map_err(|_| Error::Invalid("H.221 key length"))?
                    + 4;
                Some(self.octets(n)?)
            } else {
                let n = self.length()?;
                self.octets(n)?;
                None
            };
            let value = if has_value {
                let n = self.length()?;
                Some(self.octets(n)?)
            } else {
                None
            };
            if found.is_none() && key == Some(&want[..]) {
                found = Some(value.unwrap_or(&[]));
            }
        }
        Ok(found)
    }
}

// ---------------------------------------------------------------------------------------------
// GCC wrapper
// ---------------------------------------------------------------------------------------------

/// GCC Conference Create Request carrying the client data blocks (MS-RDPBCGR 2.2.1.3).
///
/// [`encode`](Self::encode) produces the octets that go into the MCS Connect-Initial
/// `userData`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConferenceCreateRequest {
    /// The client data blocks, in wire order.
    pub blocks: Vec<ClientBlock>,
}

impl ConferenceCreateRequest {
    /// Encodes the GCC `ConnectData` with its `ConferenceCreateRequest`.
    ///
    /// # Errors
    /// [`Error::TooLong`] when a length does not fit the PER determinant, or a block error.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let blocks = encode_client_blocks(&self.blocks)?;
        let mut inner = Vec::new();
        inner.extend_from_slice(&REQUEST_PREFIX);
        inner.extend_from_slice(&KEY_CLIENT);
        put_per_length(&mut inner, blocks.len())?;
        inner.extend_from_slice(&blocks);
        let mut out = Vec::new();
        out.extend_from_slice(&CONNECT_DATA_KEY);
        put_per_length(&mut out, inner.len())?;
        out.extend_from_slice(&inner);
        Ok(out)
    }

    /// Decodes the `userData` of an MCS Connect-Initial.
    ///
    /// The `ConferenceCreateRequest` is read as PER (T.124 Part 2 with X.691): any numeric
    /// conference name, booleans and termination method are accepted, optional passwords,
    /// privilege sets and descriptions are skipped, and the user-data set keyed `Duca` is used.
    ///
    /// # Errors
    /// [`Error::Truncated`] when short, [`Error::Invalid`] on a length that disagrees with the
    /// buffer, [`Error::Unsupported`] for another `ConnectGCCPDU`, a PER extension addition or a
    /// request without a `Duca` set.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(buf);
        r.expect(&CONNECT_DATA_KEY, "GCC t124Identifier")?;
        let pdu_len = r.per_length()?;
        if r.len() < pdu_len {
            return Err(Error::Truncated);
        }
        if r.len() > pdu_len {
            return Err(Error::Invalid("connectPDU length"));
        }
        let mut p = Per::new(r.take(pdu_len)?);
        // ConnectGCCPDU: extension bit, then three index bits (eight root alternatives);
        // conferenceCreateRequest is index 0 (X.691 23).
        if p.bit()? {
            return Err(Error::Unsupported("ConnectGCCPDU extension"));
        }
        if p.bits(3)? != 0 {
            return Err(Error::Unsupported("not a ConferenceCreateRequest"));
        }
        // ConferenceCreateRequest: extension bit and eight optional-component bits (X.691 19).
        if p.bit()? {
            return Err(Error::Unsupported("ConferenceCreateRequest extension"));
        }
        let present = p.bits(8)?;
        // conferenceName: ConferenceName extension bit, text-present bit, numeric, text.
        if p.bit()? {
            return Err(Error::Unsupported("ConferenceName extension"));
        }
        let name_text = p.bit()?;
        p.numeric_string()?;
        if name_text {
            p.bmp_string(8)?;
        }
        if present & 0x80 != 0 {
            p.password()?;
        }
        if present & 0x40 != 0 {
            p.password()?;
        }
        // lockedConference, listedConference, conductibleConference.
        p.bits(3)?;
        // terminationMethod: extension bit, then one index bit (two root values).
        if p.bit()? {
            return Err(Error::Unsupported("TerminationMethod extension"));
        }
        p.bit()?;
        for flag in [0x20, 0x10, 0x08] {
            if present & flag != 0 {
                p.privileges()?;
            }
        }
        for flag in [0x04, 0x02] {
            if present & flag != 0 {
                p.bmp_string(16)?;
            }
        }
        if present & 0x01 == 0 {
            return Err(Error::Unsupported(
                "ConferenceCreateRequest without userData",
            ));
        }
        let data = p
            .user_data(KEY_CLIENT)?
            .ok_or(Error::Unsupported("no client H.221 user data"))?;
        if !p.rest().is_empty() {
            return Err(Error::Invalid("octets after the ConferenceCreateRequest"));
        }
        Ok(Self {
            blocks: decode_client_blocks(data)?,
        })
    }
}

/// GCC Conference Create Response carrying the server data blocks (MS-RDPBCGR 2.2.1.4).
///
/// Only `result = success` is represented.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConferenceCreateResponse {
    /// `nodeID`, a `UserID` (at least 1001).
    pub node_id: u16,
    /// `tag`, an INTEGER. Encoding writes one octet; decoding accepts one to four and keeps the
    /// low-order octet, because the client ignores the field (MS-RDPBCGR 3.2.5.3.4).
    pub tag: u8,
    /// The server data blocks, in wire order.
    pub blocks: Vec<ServerBlock>,
}

impl ConferenceCreateResponse {
    /// Encodes the GCC `ConnectData` with its `ConferenceCreateResponse`. The `connectPDU`
    /// length is the true length (the 4.1.4 dump carries a wrong one; see `docs/notes/gcc.md`).
    ///
    /// # Errors
    /// [`Error::Invalid`] when `node_id` is below 1001, [`Error::TooLong`], or a block error.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let node = self
            .node_id
            .checked_sub(USER_ID_BASE)
            .ok_or(Error::Invalid("nodeID below 1001"))?;
        let blocks = encode_server_blocks(&self.blocks)?;
        let mut inner = Vec::new();
        inner.push(RESPONSE_HEAD);
        inner.extend_from_slice(&node.to_be_bytes());
        if self.tag < 0x80 {
            inner.extend_from_slice(&[0x01, self.tag]);
        } else {
            // A two's-complement INTEGER needs a leading zero octet for 0x80 and above.
            inner.extend_from_slice(&[0x02, 0x00, self.tag]);
        }
        inner.extend_from_slice(&RESPONSE_MID);
        inner.push(0x00);
        inner.extend_from_slice(&KEY_SERVER);
        put_per_length(&mut inner, blocks.len())?;
        inner.extend_from_slice(&blocks);
        let mut out = Vec::new();
        out.extend_from_slice(&CONNECT_DATA_KEY);
        put_per_length(&mut out, inner.len())?;
        out.extend_from_slice(&inner);
        Ok(out)
    }

    /// Decodes the `userData` of an MCS Connect-Response. The `connectPDU` length is read but
    /// not compared with the buffer: MS-RDPBCGR 4.1.4 says the client ignores it, and its own
    /// dump gets it wrong.
    ///
    /// The `ConferenceCreateResponse` is read as PER (T.124 Part 2 with X.691). `tag` is skipped
    /// when it is one to four octets; a `result` other than success and any extension addition
    /// are [`Error::Unsupported`].
    ///
    /// # Errors
    /// As [`ConferenceCreateRequest::decode`].
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(buf);
        r.expect(&CONNECT_DATA_KEY, "GCC t124Identifier")?;
        let _ignored = r.per_length()?;
        let n = r.len();
        let mut p = Per::new(r.take(n)?);
        if p.bit()? {
            return Err(Error::Unsupported("ConnectGCCPDU extension"));
        }
        if p.bits(3)? != 1 {
            return Err(Error::Unsupported("not a ConferenceCreateResponse"));
        }
        if p.bit()? {
            return Err(Error::Unsupported("ConferenceCreateResponse extension"));
        }
        let has_user_data = p.bit()?;
        // nodeID: UserID (1001..65535), range 64535, two aligned octets.
        let node_id = u16::try_from(p.constrained(64_535)? + u32::from(USER_ID_BASE))
            .map_err(|_| Error::Invalid("nodeID"))?;
        // `tag` is an unconstrained INTEGER: a length determinant and that many octets. The
        // client ignores every Conference Create Response field except `userData` (3.2.5.3.4),
        // so any length of one to four octets is skipped and the low-order octet is kept.
        let tag_len = p.length()?;
        if !(1..=4).contains(&tag_len) {
            return Err(Error::Unsupported("tag length"));
        }
        let tag = *p.octets(tag_len)?.last().unwrap_or(&0);
        // result: ENUMERATED with an extension marker and five root values (extension bit and
        // three index bits); only `success` (0) is represented.
        if p.bit()? || p.bits(3)? != 0 {
            return Err(Error::Unsupported("ConferenceCreateResponse result"));
        }
        if !has_user_data {
            return Err(Error::Unsupported(
                "ConferenceCreateResponse without userData",
            ));
        }
        let data = p
            .user_data(KEY_SERVER)?
            .ok_or(Error::Unsupported("no server H.221 user data"))?;
        if !p.rest().is_empty() {
            return Err(Error::Invalid("user data length"));
        }
        Ok(Self {
            node_id,
            tag,
            blocks: decode_server_blocks(data)?,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Helpers over whole requests and responses
// ---------------------------------------------------------------------------------------------

/// Returns `user_data`, a GCC Conference Create Request, with the `serverSelectedProtocol` of its
/// `CS_CORE` block set to `protocol`.
///
/// MS-RDPBCGR 2.2.1.3.2 says the field carries the `selectedProtocol` the server returned in its
/// RDP Negotiation Response (`PROTOCOL_RDP`, 0, when none was received) and MUST be present when a
/// Negotiation Request was sent. A caller builds the request before the Connection Confirm
/// arrives, so [`crate::session::Session`] calls this once the answer is known. Every other octet
/// is re-encoded unchanged.
///
/// # Errors
/// Any decode error of the request; [`Error::Invalid`] when there is no `CS_CORE` block or its
/// optional part stops before `serverSelectedProtocol` (the field cannot be patched in without
/// inventing the values before it).
pub fn with_server_selected_protocol(user_data: &[u8], protocol: u32) -> Result<Vec<u8>, Error> {
    let mut request = ConferenceCreateRequest::decode(user_data)?;
    let mut found = false;
    for block in &mut request.blocks {
        if let ClientBlock::Core(core) = block {
            if core.optional.server_selected_protocol.is_none() {
                return Err(Error::Invalid(
                    "client core data ends before serverSelectedProtocol",
                ));
            }
            core.optional.server_selected_protocol = Some(protocol);
            found = true;
            break;
        }
    }
    if !found {
        return Err(Error::Invalid("no client core data block"));
    }
    request.encode()
}

/// The `MCSChannelID` of the `SC_MCS_MSGCHANNEL` block among `blocks` (2.2.1.4.5), if the server
/// sent one. A value of zero means the channel MUST NOT be joined and is returned as `Some(0)`.
///
/// # Errors
/// [`Error::Invalid`] when the block is not exactly two octets.
pub fn server_message_channel_id(blocks: &[ServerBlock]) -> Result<Option<u16>, Error> {
    let found = blocks.iter().find_map(|b| match b {
        ServerBlock::Unknown(u) if u.block_type == SC_MCS_MSGCHANNEL => Some(&u.data),
        _ => None,
    });
    match found.map(Vec::as_slice) {
        None => Ok(None),
        Some([a, b]) => Ok(Some(u16::from_le_bytes([*a, *b]))),
        Some(_) => Err(Error::Invalid("server message channel data length")),
    }
}

/// Whether `blocks` carry a `CS_MCS_MSGCHANNEL` block (2.2.1.3.7).
#[must_use]
pub fn requests_message_channel(blocks: &[ClientBlock]) -> bool {
    blocks.iter().any(|b| match b {
        ClientBlock::MessageChannel => true,
        ClientBlock::Unknown(u) => u.block_type == CS_MCS_MSGCHANNEL,
        _ => false,
    })
}

/// Builds the `CS_MONITOR` block, and the `CS_MONITOR_EX` block when `attributes` is given, for a
/// client that wants a multi-monitor desktop (MS-RDPBCGR 2.2.1.3.6, 2.2.1.3.10).
///
/// Checked here, so a caller gets an [`Error`] and never a panic: one to [`MAX_MONITORS`]
/// monitors, a rectangle with `right >= left` and `bottom >= top`, a virtual desktop of
/// [`MIN_VIRTUAL_DESKTOP`] to [`MAX_VIRTUAL_DESKTOP`] on each axis, a primary monitor at the
/// origin, and one attribute entry per monitor. Exactly one monitor must carry
/// [`MONITOR_PRIMARY`]: 2.2.1.3.6.1 measures every coordinate from "the monitor designated as the
/// primary display monitor", so none (or two) leaves the origin undefined. The specification
/// states no rule about monitors that overlap, so none is applied.
///
/// # Errors
/// [`Error::Invalid`] for any of the above.
pub fn monitor_blocks(
    monitors: &[MonitorDef],
    attributes: Option<&[MonitorAttributes]>,
) -> Result<Vec<ClientBlock>, Error> {
    let primaries = monitors
        .iter()
        .filter(|m| m.flags & MONITOR_PRIMARY != 0)
        .count();
    if primaries != 1 {
        return Err(Error::Invalid("exactly one primary monitor is required"));
    }
    let mut blocks = vec![ClientBlock::Monitor(ClientMonitorData {
        monitors: monitors.to_vec(),
    })];
    if let Some(attrs) = attributes {
        blocks.push(ClientBlock::MonitorEx(ClientMonitorExData {
            attributes: attrs.to_vec(),
        }));
    }
    // Encoding runs the one validator the decoder uses, including the count pairing.
    encode_client_blocks(&blocks)?;
    Ok(blocks)
}

/// Builds the `CS_CLUSTER` block of a client that asks to be connected to an existing session
/// (MS-RDPBCGR 2.2.1.3.5): `REDIRECTION_SUPPORTED` with `redirection_version` (0 for version 1 up
/// to 5 for version 6) in the version mask, `REDIRECTED_SESSIONID_FIELD_VALID` and `session_id`
/// as `RedirectedSessionID`, and `REDIRECTED_SMARTCARD` when `smartcard` is set.
///
/// # Errors
/// [`Error::Invalid`] when `redirection_version` is above 5.
pub fn cluster_reconnect_block(
    session_id: u32,
    redirection_version: u8,
    smartcard: bool,
) -> Result<ClientBlock, Error> {
    let mut flags = CLUSTER_REDIRECTION_SUPPORTED
        | CLUSTER_REDIRECTED_SESSIONID_FIELD_VALID
        | (u32::from(redirection_version) << 2);
    if smartcard {
        flags |= CLUSTER_REDIRECTED_SMARTCARD;
    }
    let data = ClientClusterData {
        flags,
        redirected_session_id: session_id,
    };
    data.validate()?;
    Ok(ClientBlock::Cluster(data))
}

/// Returns `user_data`, a GCC Conference Create Request, with `blocks` added. A block replaces
/// every block of its own kind already present (a `Monitor` block also replaces a `MonitorEx`
/// block, whose count must match it). A `Cluster` block goes after the last basic block (core,
/// security, network, cluster), the others at the end; every other block keeps its place.
///
/// # Errors
/// Any decode error of the request, or the encode error of the result.
pub fn with_client_blocks(user_data: &[u8], blocks: Vec<ClientBlock>) -> Result<Vec<u8>, Error> {
    let mut request = ConferenceCreateRequest::decode(user_data)?;
    for new in blocks {
        match &new {
            ClientBlock::Cluster(_) => {
                request
                    .blocks
                    .retain(|b| !matches!(b, ClientBlock::Cluster(_)));
                let at = request
                    .blocks
                    .iter()
                    .rposition(|b| {
                        matches!(
                            b,
                            ClientBlock::Core(_)
                                | ClientBlock::Security(_)
                                | ClientBlock::Network(_)
                        )
                    })
                    .map_or(request.blocks.len(), |i| i + 1);
                request.blocks.insert(at, new);
            }
            ClientBlock::Monitor(_) => {
                request
                    .blocks
                    .retain(|b| !matches!(b, ClientBlock::Monitor(_) | ClientBlock::MonitorEx(_)));
                request.blocks.push(new);
            }
            ClientBlock::MonitorEx(_) => {
                request
                    .blocks
                    .retain(|b| !matches!(b, ClientBlock::MonitorEx(_)));
                request.blocks.push(new);
            }
            ClientBlock::Multitransport(_) => {
                request
                    .blocks
                    .retain(|b| !matches!(b, ClientBlock::Multitransport(_)));
                request.blocks.push(new);
            }
            _ => request.blocks.push(new),
        }
    }
    request.encode()
}
