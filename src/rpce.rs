//! Connection-oriented RPC (MS-RPCE 2.2.2, 3.3): the PDUs of bind, bind_ack, bind_nak,
//! alter_context, rpc_auth_3, request, response and fault, the `sec_trailer`, and a sans-I/O client
//! that binds one presentation context and matches responses to requests by call id.
//!
//! **What was read.** MS-RPCE 2.2.1.1.2, 2.2.1.1.3, 2.2.1.1.5, 2.2.1.1.7, 2.2.1.1.8, 2.2.2.1 to
//! 2.2.2.11 to 2.2.2.15 (with 2.2.2.13.1 to 2.2.2.13.4), 2.2.4.12, 5.1.1, 3.3.1.5.2.1, 3.3.1.5.2.2, 3.3.1.5.3, 3.3.1.5.7, 3.3.2.5.1,
//! 3.3.2.5.2, 3.3.3.5.1 and the examples 4.1 and 4.2 were read through `openspecs_read`. **What the store does not hold:**
//! DCE 1.1 RPC (C706) chapter 12, where the common header and the bodies of bind, bind_ack, request
//! and response are defined, and chapter 14 (NDR). MS-RPCE defers to it for those layouts, and no
//! corpus the tools reach carries it. Those layouts are written here from the author's knowledge of
//! C706 12.6, cross-checked against the numbers MS-RPCE does give (the `rpc_auth_3` header and its
//! `PTYPE` 0x10, the `rpc_fault` length `alloc_hint - 0x20`), and are **unverified**; each is
//! marked in `docs/notes/rpce.md`.
//!
//! The module owns no socket and no security provider. Authentication is a caller-supplied
//! [`Auth`]; the client only frames what it returns. The crate's NTLM and Kerberos implement
//! it in [`crate::rpce_auth`].

#![allow(clippy::doc_markdown)] // PDU and field names such as `bind_ack` are protocol identifiers

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::Error;
use crate::tsgu::Opaque;

/// `rpc_vers`.
pub const RPC_VERS: u8 = 5;
/// The common header length.
pub const HEADER_LEN: usize = 16;
/// `PTYPE` request.
pub const PTYPE_REQUEST: u8 = 0;
/// `PTYPE` response.
pub const PTYPE_RESPONSE: u8 = 2;
/// `PTYPE` fault.
pub const PTYPE_FAULT: u8 = 3;
/// `PTYPE` bind.
pub const PTYPE_BIND: u8 = 11;
/// `PTYPE` bind_ack.
pub const PTYPE_BIND_ACK: u8 = 12;
/// `PTYPE` bind_nak.
pub const PTYPE_BIND_NAK: u8 = 13;
/// `PTYPE` alter_context.
pub const PTYPE_ALTER_CONTEXT: u8 = 14;
/// `PTYPE` alter_context_resp.
pub const PTYPE_ALTER_CONTEXT_RESP: u8 = 15;
/// `PTYPE` rpc_auth_3 (MS-RPCE 2.2.2.10).
pub const PTYPE_AUTH3: u8 = 16;
/// `PTYPE` shutdown.
pub const PTYPE_SHUTDOWN: u8 = 17;
/// `PTYPE` co_cancel.
pub const PTYPE_CO_CANCEL: u8 = 18;
/// `PTYPE` orphaned.
pub const PTYPE_ORPHANED: u8 = 19;

/// `PFC_FIRST_FRAG`.
pub const PFC_FIRST_FRAG: u8 = 0x01;
/// `PFC_LAST_FRAG`.
pub const PFC_LAST_FRAG: u8 = 0x02;
/// `PFC_PENDING_CANCEL`, or `PFC_SUPPORT_HEADER_SIGN` on bind-family PDUs (MS-RPCE 2.2.2.3).
pub const PFC_SUPPORT_HEADER_SIGN: u8 = 0x04;
/// `PFC_CONC_MPX`.
pub const PFC_CONC_MPX: u8 = 0x10;
/// `PFC_DID_NOT_EXECUTE`.
pub const PFC_DID_NOT_EXECUTE: u8 = 0x20;
/// `PFC_MAYBE`.
pub const PFC_MAYBE: u8 = 0x40;
/// `PFC_OBJECT_UUID`.
pub const PFC_OBJECT_UUID: u8 = 0x80;

/// The data representation this module speaks: little-endian integers, ASCII, IEEE floating point.
pub const DREP_LITTLE_ENDIAN: [u8; 4] = [0x10, 0, 0, 0];

/// `RPC_C_AUTHN_LEVEL_NONE` (MS-RPCE 2.2.1.1.8).
pub const AUTHN_LEVEL_NONE: u8 = 1;
/// `RPC_C_AUTHN_LEVEL_CONNECT`.
pub const AUTHN_LEVEL_CONNECT: u8 = 2;
/// `RPC_C_AUTHN_LEVEL_CALL`.
pub const AUTHN_LEVEL_CALL: u8 = 3;
/// `RPC_C_AUTHN_LEVEL_PKT`.
pub const AUTHN_LEVEL_PKT: u8 = 4;
/// `RPC_C_AUTHN_LEVEL_PKT_INTEGRITY`.
pub const AUTHN_LEVEL_PKT_INTEGRITY: u8 = 5;
/// `RPC_C_AUTHN_LEVEL_PKT_PRIVACY`.
pub const AUTHN_LEVEL_PKT_PRIVACY: u8 = 6;
/// `RPC_C_AUTHN_GSS_NEGOTIATE` (MS-RPCE 2.2.1.1.7).
pub const AUTHN_GSS_NEGOTIATE: u8 = 0x09;
/// `RPC_C_AUTHN_WINNT`.
pub const AUTHN_WINNT: u8 = 0x0A;
/// `RPC_C_AUTHN_GSS_SCHANNEL`.
pub const AUTHN_GSS_SCHANNEL: u8 = 0x0E;
/// `RPC_C_AUTHN_GSS_KERBEROS`.
pub const AUTHN_GSS_KERBEROS: u8 = 0x10;

/// `p_cont_def_result_t` acceptance.
pub const RESULT_ACCEPTANCE: u16 = 0;
/// `p_cont_def_result_t` user_rejection.
pub const RESULT_USER_REJECTION: u16 = 1;
/// `p_cont_def_result_t` provider_rejection.
pub const RESULT_PROVIDER_REJECTION: u16 = 2;
/// `negotiate_ack` (MS-RPCE 2.2.2.4).
pub const RESULT_NEGOTIATE_ACK: u16 = 3;

/// `SecurityContextMultiplexingSupported` (MS-RPCE 2.2.2.14).
pub const FEATURE_SECURITY_CONTEXT_MULTIPLEXING: u8 = 0x01;
/// `KeepConnectionOnOrphanSupported`.
pub const FEATURE_KEEP_CONNECTION_ON_ORPHAN: u8 = 0x02;

/// The largest fragment `frag_length` can describe.
pub const MAX_FRAGMENT: usize = 0xFFFF;

/// The octets that start a verification trailer (MS-RPCE 2.2.2.13.1).
pub const VERIFICATION_TRAILER_SIGNATURE: [u8; 8] =
    [0x8a, 0xe3, 0x13, 0x71, 0x02, 0xf4, 0x36, 0x71];
/// The command type of `rpc_sec_vt_bitmask` (MS-RPCE 2.2.2.13).
pub const SEC_VT_COMMAND_BITMASK_1: u16 = 0x0001;
/// The command type of `rpc_sec_vt_pcontext`.
pub const SEC_VT_COMMAND_PCONTEXT: u16 = 0x0002;
/// The command type of `rpc_sec_vt_header2`.
pub const SEC_VT_COMMAND_HEADER2: u16 = 0x0003;
/// Set on the last command of a verification trailer.
pub const SEC_VT_COMMAND_END: u16 = 0x4000;
/// A server that does not know a command with this bit refuses the request.
pub const SEC_VT_MUST_PROCESS_COMMAND: u16 = 0x8000;
/// The one `rpc_sec_vt_bitmask` bit: the client supports header signing (MS-RPCE 2.2.2.13.2).
pub const CLIENT_SUPPORT_HEADER_SIGNING: u32 = 0x0000_0001;
/// The bits of a command word that hold the command type.
const SEC_VT_COMMAND_TYPE: u16 = 0x3FFF;

/// The `bind_nak` signature that announces extended error information (MS-RPCE 2.2.1.1.2),
/// `90740320-fad0-11d3-82d7-009027b130ab`.
pub const EXTENDED_ERROR_SIGNATURE: Uuid = Uuid::from_fields(
    0x9074_0320,
    0xfad0,
    0x11d3,
    [0x82, 0xd7, 0x00, 0x90, 0x27, 0xb1, 0x30, 0xab],
);

/// The NDR transfer syntax, `8a885d04-1ceb-11c9-9fe8-08002b104860` version 2.0 (MS-RPCE 2.2.4.12).
pub const NDR_SYNTAX: SyntaxId = SyntaxId::new(
    Uuid::from_fields(
        0x8a88_5d04,
        0x1ceb,
        0x11c9,
        [0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60],
    ),
    2,
    0,
);

/// Fault status codes a server must not send (MS-RPCE 3.3.3.5.1); a client may treat them as a
/// protocol error, and this one does.
pub const FORBIDDEN_FAULT_STATUS: [u32; 14] = [
    0x0000_0000,
    0x8000_0001,
    0x8000_0002,
    0x8000_0003,
    0xC000_0005,
    0xC000_0006,
    0xC000_001D,
    0xC000_0096,
    0xC000_00AA,
    0xC000_00FD,
    0xC000_0194,
    0xC000_0235,
    0xC000_0409,
    0xC000_0420,
];

/// A UUID kept in wire order (the first three fields little-endian, as MS-RPCE 2.2.1.1.3 treats it
/// as opaque 128 bits and C706 sends it).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Uuid(pub [u8; 16]);

impl Uuid {
    /// The UUID with these fields.
    #[must_use]
    pub const fn from_fields(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> Self {
        let a = d1.to_le_bytes();
        let b = d2.to_le_bytes();
        let c = d3.to_le_bytes();
        Self([
            a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d4[0], d4[1], d4[2], d4[3], d4[4],
            d4[5], d4[6], d4[7],
        ])
    }
}

impl fmt::Debug for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = &self.0;
        write!(
            f,
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            b[3],
            b[2],
            b[1],
            b[0],
            b[5],
            b[4],
            b[7],
            b[6],
            b[8],
            b[9],
            b[10],
            b[11],
            b[12],
            b[13],
            b[14],
            b[15]
        )
    }
}

/// An interface or transfer syntax identifier: a UUID and a 32-bit version, the major version in the
/// low 16 bits (C706 `p_syntax_id_t`; MS-RPCE 2.2.2.7 says it is equivalent).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyntaxId {
    /// The UUID.
    pub uuid: Uuid,
    /// The version word as sent.
    pub version: u32,
}

impl SyntaxId {
    /// The identifier for `uuid` version `major.minor`.
    #[must_use]
    pub const fn new(uuid: Uuid, major: u16, minor: u16) -> Self {
        Self {
            uuid,
            version: (major as u32) | ((minor as u32) << 16),
        }
    }
}

/// One presentation context offered in a bind or alter_context (`p_cont_elem_t`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextElement {
    /// `p_cont_id`.
    pub id: u16,
    /// The interface.
    pub abstract_syntax: SyntaxId,
    /// The transfer syntaxes offered.
    pub transfer_syntaxes: Vec<SyntaxId>,
}

/// One answer in a bind_ack (`p_result_t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextResult {
    /// `p_cont_def_result_t`.
    pub result: u16,
    /// The reason, or the feature bitmask of a `negotiate_ack`.
    pub reason: u16,
    /// The transfer syntax chosen (zero for a `negotiate_ack`).
    pub transfer_syntax: SyntaxId,
}

/// The `sec_trailer` and the authentication token behind it (MS-RPCE 2.2.2.11). The padding that
/// aligns the trailer is computed on encode and dropped on decode.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthTrailer {
    /// `auth_type`, a security provider (`AUTHN_*`).
    pub auth_type: u8,
    /// `auth_level`.
    pub auth_level: u8,
    /// `auth_context_id`.
    pub context_id: u32,
    /// The authentication token.
    pub token: Vec<u8>,
}

impl fmt::Debug for AuthTrailer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthTrailer")
            .field("auth_type", &self.auth_type)
            .field("auth_level", &self.auth_level)
            .field("context_id", &self.context_id)
            .field("token", &Opaque(self.token.clone()))
            .finish()
    }
}

/// The bind and alter_context body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindBody {
    /// `max_xmit_frag`: the largest fragment the sender will send.
    pub max_xmit_frag: u16,
    /// `max_recv_frag`: the largest fragment the sender will accept.
    pub max_recv_frag: u16,
    /// `assoc_group_id`.
    pub assoc_group_id: u32,
    /// The presentation contexts.
    pub contexts: Vec<ContextElement>,
}

/// The bind_ack and alter_context_resp body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindAckBody {
    /// `max_xmit_frag`.
    pub max_xmit_frag: u16,
    /// `max_recv_frag`.
    pub max_recv_frag: u16,
    /// `assoc_group_id`.
    pub assoc_group_id: u32,
    /// `sec_addr`, the secondary address with its terminator, empty when absent.
    pub sec_addr: Vec<u8>,
    /// One result per offered context, in order.
    pub results: Vec<ContextResult>,
}

/// The body of a PDU.
#[derive(Clone, PartialEq, Eq)]
pub enum Body {
    /// bind.
    Bind(BindBody),
    /// alter_context.
    AlterContext(BindBody),
    /// bind_ack.
    BindAck(BindAckBody),
    /// alter_context_resp.
    AlterContextResp(BindAckBody),
    /// bind_nak (MS-RPCE 2.2.2.9).
    BindNak {
        /// `provider_reject_reason`.
        reason: u16,
        /// The protocol versions the server supports.
        versions: Vec<(u8, u8)>,
        /// Extended error information, present only after [`EXTENDED_ERROR_SIGNATURE`].
        extended_error: Option<Vec<u8>>,
    },
    /// rpc_auth_3: the third leg of a three-leg security context; the token is in [`Pdu::auth`].
    Auth3,
    /// request.
    Request {
        /// `alloc_hint`.
        alloc_hint: u32,
        /// `p_cont_id`.
        context_id: u16,
        /// `opnum`.
        opnum: u16,
        /// The object UUID, with `PFC_OBJECT_UUID`.
        object: Option<Uuid>,
        /// The stub data of this fragment.
        stub: Vec<u8>,
    },
    /// response.
    Response {
        /// `alloc_hint`.
        alloc_hint: u32,
        /// `p_cont_id`.
        context_id: u16,
        /// `cancel_count`.
        cancel_count: u8,
        /// The stub data of this fragment.
        stub: Vec<u8>,
    },
    /// fault. Stub data after the fixed part is ignored on read and never written (MS-RPCE 2.2.2.8).
    Fault {
        /// `alloc_hint`.
        alloc_hint: u32,
        /// `p_cont_id`.
        context_id: u16,
        /// `cancel_count`.
        cancel_count: u8,
        /// `status`.
        status: u32,
        /// The least significant bit of the reserved octet: extended error information follows.
        has_extended_error: bool,
    },
    /// shutdown.
    Shutdown,
    /// co_cancel.
    CoCancel,
    /// orphaned.
    Orphaned,
}

impl fmt::Debug for Body {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bind(b) => f.debug_tuple("Bind").field(b).finish(),
            Self::AlterContext(b) => f.debug_tuple("AlterContext").field(b).finish(),
            Self::BindAck(b) => f.debug_tuple("BindAck").field(b).finish(),
            Self::AlterContextResp(b) => f.debug_tuple("AlterContextResp").field(b).finish(),
            Self::BindNak {
                reason, versions, ..
            } => f
                .debug_struct("BindNak")
                .field("reason", reason)
                .field("versions", versions)
                .finish_non_exhaustive(),
            Self::Auth3 => f.write_str("Auth3"),
            Self::Request {
                alloc_hint,
                context_id,
                opnum,
                object,
                stub,
            } => f
                .debug_struct("Request")
                .field("alloc_hint", alloc_hint)
                .field("context_id", context_id)
                .field("opnum", opnum)
                .field("object", object)
                .field("stub", &Opaque(stub.clone()))
                .finish(),
            Self::Response {
                alloc_hint,
                context_id,
                cancel_count,
                stub,
            } => f
                .debug_struct("Response")
                .field("alloc_hint", alloc_hint)
                .field("context_id", context_id)
                .field("cancel_count", cancel_count)
                .field("stub", &Opaque(stub.clone()))
                .finish(),
            Self::Fault {
                alloc_hint,
                context_id,
                cancel_count,
                status,
                has_extended_error,
            } => f
                .debug_struct("Fault")
                .field("alloc_hint", alloc_hint)
                .field("context_id", context_id)
                .field("cancel_count", cancel_count)
                .field("status", &format_args!("{status:#010x}"))
                .field("has_extended_error", has_extended_error)
                .finish(),
            Self::Shutdown => f.write_str("Shutdown"),
            Self::CoCancel => f.write_str("CoCancel"),
            Self::Orphaned => f.write_str("Orphaned"),
        }
    }
}

impl Body {
    /// The `PTYPE` of this body.
    #[must_use]
    pub const fn ptype(&self) -> u8 {
        match self {
            Self::Bind(_) => PTYPE_BIND,
            Self::AlterContext(_) => PTYPE_ALTER_CONTEXT,
            Self::BindAck(_) => PTYPE_BIND_ACK,
            Self::AlterContextResp(_) => PTYPE_ALTER_CONTEXT_RESP,
            Self::BindNak { .. } => PTYPE_BIND_NAK,
            Self::Auth3 => PTYPE_AUTH3,
            Self::Request { .. } => PTYPE_REQUEST,
            Self::Response { .. } => PTYPE_RESPONSE,
            Self::Fault { .. } => PTYPE_FAULT,
            Self::Shutdown => PTYPE_SHUTDOWN,
            Self::CoCancel => PTYPE_CO_CANCEL,
            Self::Orphaned => PTYPE_ORPHANED,
        }
    }

    /// Where the PDU body begins, the point the `sec_trailer` alignment is counted from
    /// (MS-RPCE 2.2.2.11). For request and response it is the stub data: the fixed fields are
    /// PDU header (2.2.2.1), and only so is the sealed segment a multiple of the AES block size,
    /// which MS-KILE 3.2.1 requires. For the other PDU types it is taken to be the end of the
    /// common header (unverified, C706 is not in the store).
    const fn pdu_body_start(&self) -> usize {
        match self {
            Self::Request { object, .. } => HEADER_LEN + 8 + if object.is_some() { 16 } else { 0 },
            Self::Response { .. } => HEADER_LEN + 8,
            _ => HEADER_LEN,
        }
    }

    const fn carries_auth(&self) -> bool {
        !matches!(
            self,
            Self::BindNak { .. }
                | Self::Fault { .. }
                | Self::Shutdown
                | Self::CoCancel
                | Self::Orphaned
        )
    }
}

/// One connection-oriented PDU: a common header, a body and an optional authentication trailer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pdu {
    /// `pfc_flags`.
    pub pfc_flags: u8,
    /// `call_id`.
    pub call_id: u32,
    /// The body.
    pub body: Body,
    /// The `sec_trailer` and token, on the PDU types that carry one.
    pub auth: Option<AuthTrailer>,
}

/// Where the parts of an authenticated request or response lie in its octets, for a security
/// provider that signs the header and seals the body (MS-RPCE 4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthLayout {
    /// The end of the common header and the fixed part of the body; the stub starts here.
    pub fixed_end: usize,
    /// The start of the `sec_trailer`; the stub and its padding end here.
    pub trailer_off: usize,
    /// The start of the token.
    pub token_off: usize,
}

fn put_syntax(b: &mut Vec<u8>, s: &SyntaxId) {
    b.extend_from_slice(&s.uuid.0);
    b.extend_from_slice(&s.version.to_le_bytes());
}

fn read_syntax(r: &mut crate::ndr::Reader<'_>) -> Result<SyntaxId, Error> {
    let u = r.take(16)?;
    let mut a = [0u8; 16];
    a.copy_from_slice(u);
    Ok(SyntaxId {
        uuid: Uuid(a),
        version: r.u32()?,
    })
}

fn len_u16(n: usize, what: &'static str) -> Result<u16, Error> {
    u16::try_from(n).map_err(|_| Error::TooLong(what))
}

fn len_u8(n: usize, what: &'static str) -> Result<u8, Error> {
    u8::try_from(n).map_err(|_| Error::TooLong(what))
}

impl Pdu {
    /// Encode one fragment: header, body, and, when [`Pdu::auth`] is set, padding to 16 octets
    /// from the start of the PDU body (the stub data of a request or response, else the octet
    /// after the common header), the `sec_trailer` and the token (MS-RPCE 2.2.2.11).
    ///
    /// # Errors
    /// [`Error::TooLong`] when a count or the fragment exceeds its field;
    /// [`Error::Invalid`] for an authentication trailer on a PDU type that has none.
    #[allow(clippy::too_many_lines)] // one flat arm per PDU body
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut b = vec![0u8; HEADER_LEN];
        let mut flags = self.pfc_flags;
        match &self.body {
            Body::Bind(x) | Body::AlterContext(x) => {
                b.extend_from_slice(&x.max_xmit_frag.to_le_bytes());
                b.extend_from_slice(&x.max_recv_frag.to_le_bytes());
                b.extend_from_slice(&x.assoc_group_id.to_le_bytes());
                b.push(len_u8(x.contexts.len(), "context list")?);
                b.extend_from_slice(&[0; 3]);
                for c in &x.contexts {
                    b.extend_from_slice(&c.id.to_le_bytes());
                    b.push(len_u8(c.transfer_syntaxes.len(), "transfer syntax list")?);
                    b.push(0);
                    put_syntax(&mut b, &c.abstract_syntax);
                    for t in &c.transfer_syntaxes {
                        put_syntax(&mut b, t);
                    }
                }
            }
            Body::BindAck(x) | Body::AlterContextResp(x) => {
                b.extend_from_slice(&x.max_xmit_frag.to_le_bytes());
                b.extend_from_slice(&x.max_recv_frag.to_le_bytes());
                b.extend_from_slice(&x.assoc_group_id.to_le_bytes());
                b.extend_from_slice(&len_u16(x.sec_addr.len(), "secondary address")?.to_le_bytes());
                b.extend_from_slice(&x.sec_addr);
                while b.len() % 4 != 0 {
                    b.push(0);
                }
                b.push(len_u8(x.results.len(), "result list")?);
                b.extend_from_slice(&[0; 3]);
                for r in &x.results {
                    b.extend_from_slice(&r.result.to_le_bytes());
                    b.extend_from_slice(&r.reason.to_le_bytes());
                    put_syntax(&mut b, &r.transfer_syntax);
                }
            }
            Body::BindNak {
                reason,
                versions,
                extended_error,
            } => {
                b.extend_from_slice(&reason.to_le_bytes());
                b.push(len_u8(versions.len(), "version list")?);
                for (maj, min) in versions {
                    b.push(*maj);
                    b.push(*min);
                }
                if let Some(e) = extended_error {
                    b.extend_from_slice(&EXTENDED_ERROR_SIGNATURE.0);
                    b.extend_from_slice(e);
                }
            }
            Body::Auth3 => b.extend_from_slice(&[0; 4]),
            Body::Request {
                alloc_hint,
                context_id,
                opnum,
                object,
                stub,
            } => {
                b.extend_from_slice(&alloc_hint.to_le_bytes());
                b.extend_from_slice(&context_id.to_le_bytes());
                b.extend_from_slice(&opnum.to_le_bytes());
                if let Some(o) = object {
                    flags |= PFC_OBJECT_UUID;
                    b.extend_from_slice(&o.0);
                } else {
                    flags &= !PFC_OBJECT_UUID;
                }
                b.extend_from_slice(stub);
            }
            Body::Response {
                alloc_hint,
                context_id,
                cancel_count,
                stub,
            } => {
                b.extend_from_slice(&alloc_hint.to_le_bytes());
                b.extend_from_slice(&context_id.to_le_bytes());
                b.push(*cancel_count);
                b.push(0);
                b.extend_from_slice(stub);
            }
            Body::Fault {
                alloc_hint,
                context_id,
                cancel_count,
                status,
                has_extended_error,
            } => {
                b.extend_from_slice(&alloc_hint.to_le_bytes());
                b.extend_from_slice(&context_id.to_le_bytes());
                b.push(*cancel_count);
                b.push(u8::from(*has_extended_error));
                b.extend_from_slice(&status.to_le_bytes());
                b.extend_from_slice(&[0; 4]);
            }
            Body::Shutdown | Body::CoCancel | Body::Orphaned => {}
        }
        let mut auth_length = 0usize;
        if let Some(a) = &self.auth {
            if !self.body.carries_auth() {
                return Err(Error::Invalid("authentication trailer on this PDU type"));
            }
            let body_len = b.len() - self.body.pdu_body_start();
            let pad = (16 - body_len % 16) % 16;
            b.resize(b.len() + pad, 0);
            b.push(a.auth_type);
            b.push(a.auth_level);
            b.push(len_u8(pad, "authentication padding")?);
            b.push(0);
            b.extend_from_slice(&a.context_id.to_le_bytes());
            b.extend_from_slice(&a.token);
            auth_length = a.token.len();
        }
        let frag = len_u16(b.len(), "fragment")?;
        let auth_len = len_u16(auth_length, "authentication token")?;
        b[0] = RPC_VERS;
        b[1] = 0;
        b[2] = self.body.ptype();
        b[3] = flags;
        b[4..8].copy_from_slice(&DREP_LITTLE_ENDIAN);
        b[8..10].copy_from_slice(&frag.to_le_bytes());
        b[10..12].copy_from_slice(&auth_len.to_le_bytes());
        b[12..16].copy_from_slice(&self.call_id.to_le_bytes());
        Ok(b)
    }

    /// The `frag_length` of the fragment that begins `buf`: `None` until the 16 octets of the
    /// header are there.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a version other than 5, a `frag_length` shorter than the header or
    /// a type this module does not know; [`Error::Unsupported`] for a big-endian representation.
    pub fn frame_len(buf: &[u8]) -> Result<Option<usize>, Error> {
        if buf.len() < HEADER_LEN {
            return Ok(None);
        }
        if buf[0] != RPC_VERS || buf[1] > 1 {
            return Err(Error::Invalid("RPC protocol version"));
        }
        if buf[2] > PTYPE_ORPHANED || matches!(buf[2], 1 | 4..=10) {
            return Err(Error::Invalid("RPC PDU type"));
        }
        if buf[4] >> 4 != 1 {
            return Err(Error::Unsupported("big-endian RPC data representation"));
        }
        let frag = usize::from(u16::from_le_bytes([buf[8], buf[9]]));
        if frag < HEADER_LEN {
            return Err(Error::Invalid("RPC frag_length"));
        }
        Ok(Some(frag))
    }

    /// Where the authentication parts of the fragment `buf` lie, when it is a request or response
    /// with `auth_length` non-zero.
    ///
    /// # Errors
    /// As [`Pdu::decode`].
    pub fn auth_layout(buf: &[u8]) -> Result<Option<AuthLayout>, Error> {
        let frag = Self::frame_len(buf)?.ok_or(Error::Truncated)?;
        if buf.len() != frag {
            return Err(Error::Invalid("fragment length differs from frag_length"));
        }
        let auth_length = usize::from(u16::from_le_bytes([buf[10], buf[11]]));
        if auth_length == 0 {
            return Ok(None);
        }
        let trailer_off = frag
            .checked_sub(auth_length + 8)
            .filter(|t| *t >= HEADER_LEN)
            .ok_or(Error::Invalid("authentication length"))?;
        let fixed_end = match buf[2] {
            PTYPE_REQUEST => 24 + if buf[3] & PFC_OBJECT_UUID != 0 { 16 } else { 0 },
            PTYPE_RESPONSE => 24,
            _ => return Ok(None),
        };
        if trailer_off < fixed_end {
            return Err(Error::Invalid("authentication length"));
        }
        Ok(Some(AuthLayout {
            fixed_end,
            trailer_off,
            token_off: trailer_off + 8,
        }))
    }

    /// Decode exactly one fragment.
    ///
    /// # Errors
    /// [`Error::Truncated`] for a fragment shorter than its header says; [`Error::Invalid`] for a
    /// field outside its rules; [`Error::Unsupported`] for a big-endian representation.
    #[allow(clippy::too_many_lines)] // one flat arm per PDU body
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let frag = Self::frame_len(buf)?.ok_or(Error::Truncated)?;
        if buf.len() < frag {
            return Err(Error::Truncated);
        }
        if buf.len() != frag {
            return Err(Error::Invalid("fragment length differs from frag_length"));
        }
        let ptype = buf[2];
        let pfc_flags = buf[3];
        let auth_length = usize::from(u16::from_le_bytes([buf[10], buf[11]]));
        let call_id = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
        let mut body_end = frag;
        let mut auth = None;
        if auth_length != 0 {
            let trailer_off = frag
                .checked_sub(auth_length + 8)
                .filter(|t| *t >= HEADER_LEN)
                .ok_or(Error::Invalid("authentication length"))?;
            let pad = usize::from(buf[trailer_off + 2]);
            if pad > 15 || trailer_off - HEADER_LEN < pad {
                return Err(Error::Invalid("authentication padding"));
            }
            body_end = trailer_off - pad;
            auth = Some(AuthTrailer {
                auth_type: buf[trailer_off],
                auth_level: buf[trailer_off + 1],
                context_id: u32::from_le_bytes([
                    buf[trailer_off + 4],
                    buf[trailer_off + 5],
                    buf[trailer_off + 6],
                    buf[trailer_off + 7],
                ]),
                token: buf[trailer_off + 8..].to_vec(),
            });
        }
        let mut r = crate::ndr::Reader::new(&buf[..body_end]);
        r.take(HEADER_LEN)?;
        let body = match ptype {
            PTYPE_BIND | PTYPE_ALTER_CONTEXT => {
                let max_xmit_frag = r.u16()?;
                let max_recv_frag = r.u16()?;
                let assoc_group_id = r.u32()?;
                let n = usize::from(r.take(4)?[0]);
                // Each element is at least 24 octets: a count cannot outrun the input.
                if n * 24 > r.remaining() {
                    return Err(Error::Truncated);
                }
                let mut contexts = Vec::with_capacity(n);
                for _ in 0..n {
                    let id = r.u16()?;
                    let nt = usize::from(r.take(2)?[0]);
                    if nt * 20 + 20 > r.remaining() {
                        return Err(Error::Truncated);
                    }
                    let abstract_syntax = read_syntax(&mut r)?;
                    let mut transfer_syntaxes = Vec::with_capacity(nt);
                    for _ in 0..nt {
                        transfer_syntaxes.push(read_syntax(&mut r)?);
                    }
                    contexts.push(ContextElement {
                        id,
                        abstract_syntax,
                        transfer_syntaxes,
                    });
                }
                let x = BindBody {
                    max_xmit_frag,
                    max_recv_frag,
                    assoc_group_id,
                    contexts,
                };
                if ptype == PTYPE_BIND {
                    Body::Bind(x)
                } else {
                    Body::AlterContext(x)
                }
            }
            PTYPE_BIND_ACK | PTYPE_ALTER_CONTEXT_RESP => {
                let max_xmit_frag = r.u16()?;
                let max_recv_frag = r.u16()?;
                let assoc_group_id = r.u32()?;
                let sl = usize::from(r.u16()?);
                let sec_addr = r.take(sl)?.to_vec();
                r.align(4)?;
                let n = usize::from(r.take(4)?[0]);
                if n * 24 > r.remaining() {
                    return Err(Error::Truncated);
                }
                let mut results = Vec::with_capacity(n);
                for _ in 0..n {
                    let result = r.u16()?;
                    let reason = r.u16()?;
                    results.push(ContextResult {
                        result,
                        reason,
                        transfer_syntax: read_syntax(&mut r)?,
                    });
                }
                let x = BindAckBody {
                    max_xmit_frag,
                    max_recv_frag,
                    assoc_group_id,
                    sec_addr,
                    results,
                };
                if ptype == PTYPE_BIND_ACK {
                    Body::BindAck(x)
                } else {
                    Body::AlterContextResp(x)
                }
            }
            PTYPE_BIND_NAK => {
                let reason = r.u16()?;
                let n = usize::from(r.take(1)?[0]);
                let mut versions = Vec::with_capacity(n);
                for _ in 0..n {
                    let v = r.take(2)?;
                    versions.push((v[0], v[1]));
                }
                let mut extended_error = None;
                if r.remaining() >= 16 {
                    let sig = r.take(16)?;
                    if sig == EXTENDED_ERROR_SIGNATURE.0 {
                        extended_error = Some(r.take(r.remaining())?.to_vec());
                    }
                }
                Body::BindNak {
                    reason,
                    versions,
                    extended_error,
                }
            }
            PTYPE_AUTH3 => {
                if auth.is_none() {
                    return Err(Error::Invalid("rpc_auth_3 without authentication"));
                }
                r.take(4)?;
                Body::Auth3
            }
            PTYPE_REQUEST => {
                let alloc_hint = r.u32()?;
                let context_id = r.u16()?;
                let opnum = r.u16()?;
                let object = if pfc_flags & PFC_OBJECT_UUID != 0 {
                    let mut a = [0u8; 16];
                    a.copy_from_slice(r.take(16)?);
                    Some(Uuid(a))
                } else {
                    None
                };
                Body::Request {
                    alloc_hint,
                    context_id,
                    opnum,
                    object,
                    stub: r.take(r.remaining())?.to_vec(),
                }
            }
            PTYPE_RESPONSE => {
                let alloc_hint = r.u32()?;
                let context_id = r.u16()?;
                let cancel_count = r.take(2)?[0];
                Body::Response {
                    alloc_hint,
                    context_id,
                    cancel_count,
                    stub: r.take(r.remaining())?.to_vec(),
                }
            }
            PTYPE_FAULT => {
                let alloc_hint = r.u32()?;
                let context_id = r.u16()?;
                let b = r.take(2)?;
                let status = r.u32()?;
                r.take(4)?;
                Body::Fault {
                    alloc_hint,
                    context_id,
                    cancel_count: b[0],
                    status,
                    has_extended_error: b[1] & 1 != 0,
                }
            }
            PTYPE_SHUTDOWN => Body::Shutdown,
            PTYPE_CO_CANCEL => Body::CoCancel,
            PTYPE_ORPHANED => Body::Orphaned,
            _ => return Err(Error::Invalid("RPC PDU type")),
        };
        if auth.is_some() && !body.carries_auth() {
            return Err(Error::Invalid("authentication trailer on this PDU type"));
        }
        Ok(Self {
            pfc_flags,
            call_id,
            body,
            auth,
        })
    }
}

/// The request header fields an `rpc_sec_vt_header2` repeats (MS-RPCE 2.2.2.13.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerificationHeader2 {
    /// `PTYPE` of the request PDU.
    pub ptype: u8,
    /// `packed_drep` of the request PDU.
    pub drep: [u8; 4],
    /// `call_id`.
    pub call_id: u32,
    /// `p_cont_id`.
    pub context_id: u16,
    /// `opnum`.
    pub opnum: u16,
}

/// What a server knows about a request without trusting its verification trailer: the fields of
/// the PDU header and what was negotiated on the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestFacts {
    /// `packed_drep` of the request PDU.
    pub drep: [u8; 4],
    /// `call_id` of the request PDU.
    pub call_id: u32,
    /// `p_cont_id` of the request PDU.
    pub context_id: u16,
    /// `opnum` of the request PDU.
    pub opnum: u16,
    /// The abstract syntax negotiated for `context_id`.
    pub interface: SyntaxId,
    /// The transfer syntax negotiated for `context_id`.
    pub transfer_syntax: SyntaxId,
    /// Whether the bind PDU had `PFC_SUPPORT_HEADER_SIGN`.
    pub bind_header_signing: bool,
}

/// The verification trailer (MS-RPCE 2.2.2.13): it follows the stub data of the last request PDU,
/// inside the protected PDU body, and repeats what a provider without header signing leaves
/// unprotected. Every command is optional, but a trailer holds at least one.
///
/// The little-endian layout is the only one spoken, as in the rest of this module.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VerificationTrailer {
    /// The `bits` of an `rpc_sec_vt_bitmask`.
    pub bitmask: Option<u32>,
    /// `InterfaceId` and `TransferSyntax` of an `rpc_sec_vt_pcontext`.
    pub pcontext: Option<(SyntaxId, SyntaxId)>,
    /// An `rpc_sec_vt_header2`.
    pub header2: Option<VerificationHeader2>,
}

impl VerificationTrailer {
    /// The signature and the commands (bitmask, pcontext, header2), `SEC_VT_COMMAND_END` on the
    /// last. The padding that aligns the signature to four octets is the caller's.
    ///
    /// # Errors
    /// [`Error::Invalid`] without a command.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut commands: Vec<(u16, Vec<u8>)> = Vec::new();
        if let Some(bits) = self.bitmask {
            commands.push((SEC_VT_COMMAND_BITMASK_1, bits.to_le_bytes().to_vec()));
        }
        if let Some((interface, transfer)) = &self.pcontext {
            let mut v = Vec::new();
            put_syntax(&mut v, interface);
            put_syntax(&mut v, transfer);
            commands.push((SEC_VT_COMMAND_PCONTEXT, v));
        }
        if let Some(h) = &self.header2 {
            // PTYPE, Reserved1 and Reserved2 (both zero), then the rest.
            let mut v = vec![h.ptype, 0, 0, 0];
            v.extend_from_slice(&h.drep);
            v.extend_from_slice(&h.call_id.to_le_bytes());
            v.extend_from_slice(&h.context_id.to_le_bytes());
            v.extend_from_slice(&h.opnum.to_le_bytes());
            commands.push((SEC_VT_COMMAND_HEADER2, v));
        }
        let end = commands
            .len()
            .checked_sub(1)
            .ok_or(Error::Invalid("verification trailer without a command"))?;
        let mut out = VERIFICATION_TRAILER_SIGNATURE.to_vec();
        for (i, (mut command, value)) in commands.into_iter().enumerate() {
            if i == end {
                command |= SEC_VT_COMMAND_END;
            }
            let length = u16::try_from(value.len())
                .map_err(|_| Error::TooLong("verification trailer command"))?;
            out.extend_from_slice(&command.to_le_bytes());
            out.extend_from_slice(&length.to_le_bytes());
            out.extend_from_slice(&value);
        }
        Ok(out)
    }

    /// Read a trailer whose signature starts `buf`, up to the command with `SEC_VT_COMMAND_END`;
    /// octets after that command are not looked at. An unknown command is skipped unless it has
    /// `SEC_VT_MUST_PROCESS_COMMAND`.
    ///
    /// # Errors
    /// [`Error::Invalid`] for another signature, a length that is not a multiple of four or not
    /// that of its fixed-size command, or a command given twice; [`Error::Truncated`] when the
    /// octets end before the last command; [`Error::Unsupported`] for an unknown command that must
    /// be processed (a server answers it with status 5, MS-RPCE 2.2.2.13).
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let mut r = crate::ndr::Reader::new(buf);
        if r.take(VERIFICATION_TRAILER_SIGNATURE.len())? != VERIFICATION_TRAILER_SIGNATURE {
            return Err(Error::Invalid("verification trailer signature"));
        }
        let mut out = Self::default();
        loop {
            let command = r.u16()?;
            let length = usize::from(r.u16()?);
            if length % 4 != 0 {
                return Err(Error::Invalid("verification trailer command length"));
            }
            let value = r.take(length)?;
            let kind = command & SEC_VT_COMMAND_TYPE;
            let fixed = match kind {
                SEC_VT_COMMAND_BITMASK_1 => Some((4, out.bitmask.is_some())),
                SEC_VT_COMMAND_PCONTEXT => Some((0x28, out.pcontext.is_some())),
                SEC_VT_COMMAND_HEADER2 => Some((0x10, out.header2.is_some())),
                _ if command & SEC_VT_MUST_PROCESS_COMMAND != 0 => {
                    return Err(Error::Unsupported(
                        "verification trailer command that must be processed",
                    ));
                }
                _ => None,
            };
            if let Some((want, seen)) = fixed {
                if length != want {
                    return Err(Error::Invalid("verification trailer command length"));
                }
                if seen {
                    return Err(Error::Invalid("verification trailer command given twice"));
                }
                let mut v = crate::ndr::Reader::new(value);
                match kind {
                    SEC_VT_COMMAND_BITMASK_1 => out.bitmask = Some(v.u32()?),
                    SEC_VT_COMMAND_PCONTEXT => {
                        out.pcontext = Some((read_syntax(&mut v)?, read_syntax(&mut v)?));
                    }
                    _ => {
                        let ptype = v.take(4)?[0];
                        let mut drep = [0; 4];
                        drep.copy_from_slice(v.take(4)?);
                        out.header2 = Some(VerificationHeader2 {
                            ptype,
                            drep,
                            call_id: v.u32()?,
                            context_id: v.u16()?,
                            opnum: v.u16()?,
                        });
                    }
                }
            }
            if command & SEC_VT_COMMAND_END != 0 {
                return Ok(out);
            }
        }
    }

    /// Search a request's stub data for a trailer, from `stub_end`, the end of what the stub's
    /// decoder consumed, as MS-RPCE 2.2.2.13 asks of a server: the signature may follow stub
    /// padding. `stub` is the protected stub data, reassembled and, at packet privacy, decrypted.
    /// The offset of the signature and the trailer, or `None` when there is no signature.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a `stub_end` past the data; those of [`VerificationTrailer::decode`]
    /// for what follows the first signature.
    pub fn find(stub: &[u8], stub_end: usize) -> Result<Option<(usize, Self)>, Error> {
        let tail = stub
            .get(stub_end..)
            .ok_or(Error::Invalid("stub end past the stub data"))?;
        let n = VERIFICATION_TRAILER_SIGNATURE.len();
        match tail
            .windows(n)
            .position(|w| w == VERIFICATION_TRAILER_SIGNATURE)
        {
            Some(at) => Ok(Some((stub_end + at, Self::decode(&tail[at..])?))),
            None => Ok(None),
        }
    }

    /// Compare every command present with the request it arrived in. A missing command is not an
    /// error: which ones a server insists on is its own policy.
    ///
    /// # Errors
    /// [`Error::Invalid`] naming the command that disagrees.
    pub fn verify(&self, request: &RequestFacts) -> Result<(), Error> {
        if self
            .bitmask
            .is_some_and(|b| b & CLIENT_SUPPORT_HEADER_SIGNING != 0)
            && !request.bind_header_signing
        {
            return Err(Error::Invalid(
                "verification trailer says the bind offered header signing",
            ));
        }
        if self
            .pcontext
            .is_some_and(|p| p != (request.interface, request.transfer_syntax))
        {
            return Err(Error::Invalid("verification trailer presentation context"));
        }
        let header = VerificationHeader2 {
            ptype: PTYPE_REQUEST,
            drep: request.drep,
            call_id: request.call_id,
            context_id: request.context_id,
            opnum: request.opnum,
        };
        if self.header2.is_some_and(|h| h != header) {
            return Err(Error::Invalid("verification trailer request header"));
        }
        Ok(())
    }
}

/// The zero octets that put a verification trailer on a four-octet boundary after `stub_len`
/// octets. The fixed part of a request is a multiple of four long.
const fn trailer_padding(stub_len: usize) -> usize {
    (4 - stub_len % 4) % 4
}

/// How the client's security provider takes part. The module frames `sec_trailer`s and tokens; the
/// provider (NTLM, Kerberos, SPNEGO, Schannel...) produces and checks the tokens. All methods have
/// the caller's secrets behind them; nothing here stores or prints them.
pub trait Auth {
    /// `auth_type` for the `sec_trailer`.
    fn auth_type(&self) -> u8;
    /// `auth_level` for the `sec_trailer`. [`AUTHN_LEVEL_NONE`] is not a provider: pass `None`
    /// to [`Client::new`] instead.
    fn level(&self) -> u8;
    /// `auth_context_id` for the `sec_trailer`.
    fn context_id(&self) -> u32;
    /// The token of the bind (the first call to the provider).
    ///
    /// # Errors
    /// The provider's failure.
    fn initiate(&mut self) -> Result<Vec<u8>, Error>;
    /// Take the token of the bind_ack or alter_context_resp and say what to send next.
    ///
    /// # Errors
    /// The provider's failure.
    fn step(&mut self, server_token: &[u8]) -> Result<AuthStep, Error>;
    /// Whether the provider can sign the PDU header and `sec_trailer` without changing them. A
    /// provider that returns `false` makes the bind leave `PFC_SUPPORT_HEADER_SIGN` clear (MS-RPCE
    /// 3.3.1.5.2.2), and requests at integrity or privacy carry a [`VerificationTrailer`].
    fn supports_header_signing(&self) -> bool {
        true
    }
    /// Whether the server agreed to header signing (`PFC_SUPPORT_HEADER_SIGN` on its
    /// bind_ack, MS-RPCE 3.3.1.5.2.2). Called once, before the first [`Auth::step`]. A provider
    /// for which the flag changes what is signed overrides this.
    fn header_signing(&mut self, _supported: bool) {}
    /// The token length [`Auth::protect`] fills in, for levels that protect each PDU.
    fn token_len(&self) -> usize {
        0
    }
    /// Sign (and for privacy seal) one request. `header` is the common header and the fixed
    /// part of the body, `body` the stub with its padding (sealed in place for privacy), `trailer`
    /// the eight octets of the `sec_trailer`; `token` is [`Auth::token_len`] octets to fill.
    ///
    /// # Errors
    /// [`Error::Unsupported`] by default.
    fn protect(
        &mut self,
        _header: &[u8],
        _body: &mut [u8],
        _trailer: &[u8],
        _token: &mut [u8],
    ) -> Result<(), Error> {
        Err(Error::Unsupported("per-PDU protection"))
    }
    /// Check (and for privacy unseal in place) one response.
    ///
    /// # Errors
    /// [`Error::Unsupported`] by default, or the provider's failure for a bad signature.
    fn unprotect(
        &mut self,
        _header: &[u8],
        _body: &mut [u8],
        _trailer: &[u8],
        _token: &[u8],
    ) -> Result<(), Error> {
        Err(Error::Unsupported("per-PDU protection"))
    }
}

/// What the provider wants sent after a token from the server.
#[derive(Clone, PartialEq, Eq)]
pub enum AuthStep {
    /// Send this token in an rpc_auth_3 PDU; the context is complete (three-leg providers).
    Auth3(Vec<u8>),
    /// Send this token in an alter_context and wait for its response (further legs).
    AlterContext(Vec<u8>),
    /// The context is complete; send nothing.
    Done,
}

impl fmt::Debug for AuthStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auth3(t) => write!(f, "Auth3(<{} octets>)", t.len()),
            Self::AlterContext(t) => write!(f, "AlterContext(<{} octets>)", t.len()),
            Self::Done => f.write_str("Done"),
        }
    }
}

/// What the client binds and how big its fragments are.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// The interface to bind.
    pub interface: SyntaxId,
    /// `p_cont_id` of the context.
    pub context_id: u16,
    /// `max_xmit_frag` offered.
    pub max_xmit_frag: u16,
    /// `max_recv_frag` offered.
    pub max_recv_frag: u16,
    /// `assoc_group_id` in the bind (0 for a new association).
    pub assoc_group_id: u32,
    /// Bind-time feature bits to offer (`FEATURE_*`), or 0 to not offer the negotiation
    /// (MS-RPCE 3.3.1.5.3).
    pub bind_time_features: u8,
    /// The largest stub the client assembles for one call, and the most calls in flight.
    pub max_stub: usize,
    /// The most calls outstanding at once.
    pub max_calls: usize,
    /// Fail the bind unless the server sets `PFC_SUPPORT_HEADER_SIGN` on its bind_ack
    /// (MS-RPCE 3.3.1.5.2.2). Without header signing a provider such as
    /// [`crate::rpce_auth::KerberosAuth`] protects only the stub data, and the flag that agrees it
    /// travels in the clear, so whoever can change the bind_ack can remove the protection of the
    /// header and the `sec_trailer`. The [`VerificationTrailer`] the client then sends repeats
    /// the request's identifying fields, but helps only against a server that checks it. `false`
    /// by default, as the specification defines the fallback; only for [`AUTHN_LEVEL_PKT_INTEGRITY`] and [`AUTHN_LEVEL_PKT_PRIVACY`].
    pub require_header_signing: bool,
}

impl ClientConfig {
    /// A configuration for `interface` with 5840 octet fragments, a 4 MiB stub bound and 64 calls.
    #[must_use]
    pub const fn new(interface: SyntaxId) -> Self {
        Self {
            interface,
            context_id: 0,
            max_xmit_frag: 5840,
            max_recv_frag: 5840,
            assoc_group_id: 0,
            bind_time_features: 0,
            max_stub: 4 << 20,
            max_calls: 64,
            require_header_signing: false,
        }
    }
}

/// How a call's responses are delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallKind {
    /// Responses are reassembled and delivered once, at `PFC_LAST_FRAG`.
    Normal,
    /// An out pipe: every response PDU is delivered as it arrives and the one with
    /// `PFC_LAST_FRAG` ends the call (MS-TSGU 3.2.6.2.2).
    Pipe,
}

/// What the client reports.
#[derive(Clone, PartialEq, Eq)]
pub enum Event {
    /// The context was accepted and the security context, if any, is complete.
    Bound {
        /// The `assoc_group_id` the server returned.
        assoc_group_id: u32,
        /// The bind-time features the server acknowledged, when they were offered.
        features: u8,
    },
    /// The server refused the bind.
    BindRejected {
        /// `provider_reject_reason` of a bind_nak, or the `p_result_t` reason of a refused context.
        reason: u16,
    },
    /// A call completed.
    Response {
        /// The call id.
        call_id: u32,
        /// The stub data.
        stub: Vec<u8>,
    },
    /// One intermediate response of a [`CallKind::Pipe`] call.
    PipeData {
        /// The call id.
        call_id: u32,
        /// The stub data of the response PDU.
        data: Vec<u8>,
    },
    /// A call failed with a fault.
    Fault {
        /// The call id.
        call_id: u32,
        /// `status`.
        status: u32,
    },
    /// The server sent a shutdown PDU.
    Shutdown,
}

impl fmt::Debug for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bound {
                assoc_group_id,
                features,
            } => f
                .debug_struct("Bound")
                .field("assoc_group_id", assoc_group_id)
                .field("features", features)
                .finish(),
            Self::BindRejected { reason } => f
                .debug_struct("BindRejected")
                .field("reason", reason)
                .finish(),
            Self::Response { call_id, stub } => f
                .debug_struct("Response")
                .field("call_id", call_id)
                .field("stub", &Opaque(stub.clone()))
                .finish(),
            Self::PipeData { call_id, data } => f
                .debug_struct("PipeData")
                .field("call_id", call_id)
                .field("data", &Opaque(data.clone()))
                .finish(),
            Self::Fault { call_id, status } => f
                .debug_struct("Fault")
                .field("call_id", call_id)
                .field("status", &format_args!("{status:#010x}"))
                .finish(),
            Self::Shutdown => f.write_str("Shutdown"),
        }
    }
}

/// What [`Client::feed`] returned.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Output {
    /// Octets to write to the transport, in order.
    pub send: Vec<u8>,
    /// Events in the order they happened.
    pub events: Vec<Event>,
}

/// `send` can hold authentication tokens (an NTLM AUTHENTICATE message): only its length prints.
impl fmt::Debug for Output {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Output")
            .field("send", &format_args!("<{} octets>", self.send.len()))
            .field("events", &self.events)
            .finish()
    }
}

/// The client's progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindState {
    /// Nothing sent.
    Idle,
    /// The bind is out.
    BindSent,
    /// An alter_context is out for a further security leg.
    AlterSent,
    /// Calls may be made.
    Bound,
    /// The server refused or the exchange broke; nothing more is accepted.
    Failed,
}

#[derive(Debug)]
struct Call {
    kind: CallKind,
    got_first: bool,
    stub: Vec<u8>,
}

const BIND_CALL_ID: u32 = 1;

/// The sans-I/O connection-oriented RPC client over one presentation context.
pub struct Client {
    cfg: ClientConfig,
    auth: Option<Box<dyn Auth>>,
    state: BindState,
    send_frag: usize,
    next_call: u32,
    calls: BTreeMap<u32, Call>,
    buf: Vec<u8>,
    features_offered: u8,
    features: u8,
    header_signing: bool,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("state", &self.state)
            .field("calls", &self.calls.len())
            .finish_non_exhaustive()
    }
}

impl Client {
    /// A client. `auth` is `None` for [`AUTHN_LEVEL_NONE`].
    ///
    /// # Errors
    /// [`Error::Invalid`] for fragment sizes under 128 octets, no call slots, a provider that
    /// asks for level 0 or 1, or [`ClientConfig::require_header_signing`] without a provider at
    /// packet integrity or privacy that supports it.
    pub fn new(cfg: ClientConfig, auth: Option<Box<dyn Auth>>) -> Result<Self, Error> {
        if cfg.max_xmit_frag < 128 || cfg.max_recv_frag < 128 || cfg.max_calls == 0 {
            return Err(Error::Invalid("RPC client limits"));
        }
        if let Some(a) = &auth {
            if a.level() <= AUTHN_LEVEL_NONE {
                return Err(Error::Invalid("authentication level"));
            }
        }
        let protecting = auth
            .as_ref()
            .is_some_and(|a| a.level() >= AUTHN_LEVEL_PKT_INTEGRITY);
        if cfg.require_header_signing && !protecting {
            return Err(Error::Invalid("header signing without PDU protection"));
        }
        if cfg.require_header_signing && auth.as_ref().is_some_and(|a| !a.supports_header_signing())
        {
            return Err(Error::Invalid(
                "header signing with a provider that lacks it",
            ));
        }
        Ok(Self {
            send_frag: usize::from(cfg.max_xmit_frag),
            features_offered: cfg.bind_time_features,
            features: 0,
            header_signing: false,
            cfg,
            auth,
            state: BindState::Idle,
            next_call: BIND_CALL_ID + 1,
            calls: BTreeMap::new(),
            buf: Vec::new(),
        })
    }

    /// The client's progress.
    #[must_use]
    pub const fn state(&self) -> BindState {
        self.state
    }

    /// Calls in flight.
    #[must_use]
    pub fn calls_in_flight(&self) -> usize {
        self.calls.len()
    }

    /// The largest fragment the client sends: its own `max_xmit_frag` capped by the server's
    /// `max_recv_frag` once bound.
    #[must_use]
    pub const fn send_fragment_size(&self) -> usize {
        self.send_frag
    }

    fn auth_trailer(&mut self, token: Vec<u8>) -> Option<AuthTrailer> {
        self.auth.as_ref().map(|a| AuthTrailer {
            auth_type: a.auth_type(),
            auth_level: a.level(),
            context_id: a.context_id(),
            token,
        })
    }

    fn bind_body(&self) -> BindBody {
        let mut contexts = vec![ContextElement {
            id: self.cfg.context_id,
            abstract_syntax: self.cfg.interface,
            transfer_syntaxes: vec![NDR_SYNTAX],
        }];
        if self.features_offered != 0 {
            let mut u = [0u8; 16];
            u[..8].copy_from_slice(&BIND_TIME_FEATURE_PREFIX);
            u[8] = self.features_offered;
            contexts.push(ContextElement {
                id: self.cfg.context_id.wrapping_add(1),
                abstract_syntax: self.cfg.interface,
                transfer_syntaxes: vec![SyntaxId::new(Uuid(u), 1, 0)],
            });
        }
        BindBody {
            max_xmit_frag: self.cfg.max_xmit_frag,
            max_recv_frag: self.cfg.max_recv_frag,
            assoc_group_id: self.cfg.assoc_group_id,
            contexts,
        }
    }

    /// The bind PDU (call id 1).
    ///
    /// # Errors
    /// [`Error::Invalid`] when already started; the provider's failure.
    pub fn start(&mut self) -> Result<Vec<u8>, Error> {
        if self.state != BindState::Idle {
            return Err(Error::Invalid("RPC client already started"));
        }
        let (token, flags) = match self.auth.as_mut() {
            Some(a) => {
                let sign = if a.supports_header_signing() {
                    PFC_SUPPORT_HEADER_SIGN
                } else {
                    0
                };
                (Some(a.initiate()?), PFC_FIRST_FRAG | PFC_LAST_FRAG | sign)
            }
            None => (None, PFC_FIRST_FRAG | PFC_LAST_FRAG),
        };
        let auth = match token {
            Some(t) => self.auth_trailer(t),
            None => None,
        };
        let pdu = Pdu {
            pfc_flags: flags,
            call_id: BIND_CALL_ID,
            body: Body::Bind(self.bind_body()),
            auth,
        };
        let out = pdu.encode()?;
        self.state = BindState::BindSent;
        Ok(out)
    }

    fn protects(&self) -> bool {
        self.auth
            .as_ref()
            .is_some_and(|a| a.level() >= AUTHN_LEVEL_PKT)
    }

    /// Start a call: the request PDUs (one per fragment) for `stub`, and the call id its
    /// responses will carry.
    ///
    /// At packet integrity or privacy without header signing, the last PDU carries a
    /// [`VerificationTrailer`] after the stub data (MS-RPCE 2.2.2.13).
    ///
    /// # Errors
    /// [`Error::Invalid`] when not bound, too many calls are in flight or a fragment cannot hold
    /// the trailer; [`Error::TooLong`] for a stub over the bound; the provider's failure.
    pub fn call(
        &mut self,
        opnum: u16,
        stub: &[u8],
        kind: CallKind,
    ) -> Result<(u32, Vec<u8>), Error> {
        self.request(opnum, stub, kind, true)
    }

    /// [`Client::call`] for a method whose definition forbids the verification trailer, as
    /// MS-TSGU 3.6.5 does for `TsProxySetupReceivePipe` and `TsProxySendToServer`. Without header
    /// signing such a call's header is unprotected.
    ///
    /// # Errors
    /// As [`Client::call`].
    pub fn call_without_verification_trailer(
        &mut self,
        opnum: u16,
        stub: &[u8],
        kind: CallKind,
    ) -> Result<(u32, Vec<u8>), Error> {
        self.request(opnum, stub, kind, false)
    }

    /// The trailer of the next request, when the connection needs one: a level that protects the
    /// PDU body (nothing else would protect the trailer) and no header signing.
    fn verification_trailer(&self, call_id: u32, opnum: u16) -> Result<Option<Vec<u8>>, Error> {
        let Some(a) = &self.auth else {
            return Ok(None);
        };
        if self.header_signing || a.level() < AUTHN_LEVEL_PKT_INTEGRITY {
            return Ok(None);
        }
        VerificationTrailer {
            // The bit tells a server that the bind had the flag (2.2.2.13.2).
            bitmask: a
                .supports_header_signing()
                .then_some(CLIENT_SUPPORT_HEADER_SIGNING),
            pcontext: Some((self.cfg.interface, NDR_SYNTAX)),
            header2: Some(VerificationHeader2 {
                ptype: PTYPE_REQUEST,
                drep: DREP_LITTLE_ENDIAN,
                call_id,
                context_id: self.cfg.context_id,
                opnum,
            }),
        }
        .encode()
        .map(Some)
    }

    fn request(
        &mut self,
        opnum: u16,
        stub: &[u8],
        kind: CallKind,
        verify: bool,
    ) -> Result<(u32, Vec<u8>), Error> {
        if self.state != BindState::Bound {
            return Err(Error::Invalid("RPC call before the bind completed"));
        }
        if self.calls.len() >= self.cfg.max_calls {
            return Err(Error::Invalid("too many RPC calls in flight"));
        }
        if stub.len() > self.cfg.max_stub {
            return Err(Error::TooLong("stub data"));
        }
        let call_id = self.next_call;
        self.next_call = self.next_call.wrapping_add(1).max(BIND_CALL_ID + 1);
        let protect = self.protects();
        let token_len = if protect {
            self.auth.as_ref().map_or(0, |a| a.token_len())
        } else {
            0
        };
        // Fixed part of a request body is 8 octets; the trailer, token and up to 15 octets of padding
        // come out of the fragment too.
        let overhead = HEADER_LEN + 8 + if protect { 8 + token_len + 15 } else { 0 };
        let chunk = self.send_frag.saturating_sub(overhead);
        if chunk == 0 {
            return Err(Error::Invalid("fragment too small for the request"));
        }
        let trailer = if verify {
            self.verification_trailer(call_id, opnum)?
        } else {
            None
        };
        let trailer = trailer.as_deref();
        // The trailer stays whole in the last PDU, with room for up to four octets of the stub and
        // its padding.
        if trailer.is_some_and(|t| chunk < t.len() + 4) {
            return Err(Error::Invalid(
                "fragment too small for the verification trailer",
            ));
        }
        // What the trailer adds behind `len` octets of stub.
        let added = |len: usize| trailer.map_or(0, |t| trailer_padding(len) + t.len());
        let mut out = Vec::new();
        let mut rest = stub;
        let mut first = true;
        loop {
            let last = rest.len() + added(rest.len()) <= chunk;
            let n = if last {
                rest.len()
            } else if rest.len() > chunk {
                chunk
            } else {
                // The stub fits but the trailer does not: hold one to four octets back.
                rest.len().saturating_sub(1) & !3
            };
            // A pass that is not the last takes some of the stub, whatever the fragment size, so
            // the loop ends.
            if n == 0 && !last {
                return Err(Error::Invalid("fragment too small for the request"));
            }
            let mut flags = 0;
            if first {
                flags |= PFC_FIRST_FRAG;
            }
            if last {
                flags |= PFC_LAST_FRAG;
            }
            let alloc_hint = u32::try_from(rest.len() + added(rest.len()))
                .map_err(|_| Error::TooLong("stub data"))?;
            let mut part = rest[..n].to_vec();
            if let Some(t) = trailer.filter(|_| last) {
                part.resize(n + trailer_padding(n), 0);
                part.extend_from_slice(t);
            }
            let auth = if protect {
                self.auth_trailer(vec![0; token_len])
            } else {
                None
            };
            let pdu = Pdu {
                pfc_flags: flags,
                call_id,
                body: Body::Request {
                    alloc_hint,
                    context_id: self.cfg.context_id,
                    opnum,
                    object: None,
                    stub: part,
                },
                auth,
            };
            let mut bytes = pdu.encode()?;
            if protect {
                self.protect_request(&mut bytes)?;
            }
            out.extend_from_slice(&bytes);
            rest = &rest[n..];
            first = false;
            if last {
                break;
            }
        }
        self.calls.insert(
            call_id,
            Call {
                kind,
                got_first: false,
                stub: Vec::new(),
            },
        );
        Ok((call_id, out))
    }

    /// Have the provider sign (and seal) one encoded request PDU in place.
    fn protect_request(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
        let lay = Pdu::auth_layout(bytes)?.ok_or(Error::Invalid("authentication layout"))?;
        let a = self.auth.as_mut().ok_or(Error::Invalid("authentication"))?;
        let (head, tail) = bytes.split_at_mut(lay.fixed_end);
        let (body, tail) = tail.split_at_mut(lay.trailer_off - lay.fixed_end);
        let (trailer, token) = tail.split_at_mut(8);
        a.protect(head, body, trailer, token)
    }

    /// Feed octets from the transport; whole fragments are processed and a partial one is held.
    ///
    /// # Errors
    /// Any malformed fragment ends the client ([`BindState::Failed`]); so does a response that
    /// breaks the rules of 2.2.2 and 3.3.2.
    pub fn feed(&mut self, data: &[u8]) -> Result<Output, Error> {
        if self.state == BindState::Failed {
            return Err(Error::Invalid("RPC client failed"));
        }
        self.buf.extend_from_slice(data);
        let mut buf = core::mem::take(&mut self.buf);
        let mut out = Output::default();
        match self.process_whole(&mut buf, &mut out) {
            Ok(used) => {
                // What is left is moved once per call, not once per fragment.
                buf.drain(..used);
                buf.shrink_to(MAX_FRAGMENT);
                self.buf = buf;
                Ok(out)
            }
            Err(e) => {
                self.state = BindState::Failed;
                Err(e)
            }
        }
    }

    /// Process the whole fragments at the start of `buf`; returns the octets they took.
    fn process_whole(&mut self, buf: &mut [u8], out: &mut Output) -> Result<usize, Error> {
        let mut used = 0;
        while let Some(frag) = Pdu::frame_len(&buf[used..])? {
            let Some(one) = buf.get_mut(used..used + frag) else {
                break;
            };
            self.process(one, out)?;
            used += frag;
        }
        Ok(used)
    }

    fn process(&mut self, raw: &mut [u8], out: &mut Output) -> Result<(), Error> {
        let ptype = raw[2];
        if matches!(ptype, PTYPE_RESPONSE) && self.protects() {
            match Pdu::auth_layout(raw)? {
                Some(lay) => {
                    let a = self.auth.as_mut().ok_or(Error::Invalid("authentication"))?;
                    let (head, tail) = raw.split_at_mut(lay.fixed_end);
                    let (body, tail) = tail.split_at_mut(lay.trailer_off - lay.fixed_end);
                    let (trailer, token) = tail.split_at(8);
                    // MS-RPCE 2.2.2.11: the response is under the context of the request. A
                    // provider without header signing does not sign these fields.
                    if trailer[0] != a.auth_type()
                        || trailer[1] != a.level()
                        || trailer[4..8] != a.context_id().to_le_bytes()
                    {
                        return Err(Error::Invalid("response security context"));
                    }
                    a.unprotect(head, body, trailer, token)?;
                }
                None => return Err(Error::Invalid("unauthenticated response")),
            }
        }
        let pdu = Pdu::decode(raw)?;
        match pdu.body {
            Body::BindAck(b) | Body::AlterContextResp(b) => {
                self.on_bind_ack(pdu.pfc_flags, pdu.auth.as_ref(), pdu.call_id, &b, out)
            }
            Body::BindNak { reason, .. } => {
                if !matches!(self.state, BindState::BindSent | BindState::AlterSent) {
                    return Err(Error::Invalid("bind_nak outside a bind"));
                }
                self.state = BindState::Failed;
                out.events.push(Event::BindRejected { reason });
                Ok(())
            }
            Body::Response {
                alloc_hint,
                context_id,
                stub,
                ..
            } => self.on_response(
                pdu.pfc_flags,
                pdu.call_id,
                alloc_hint,
                context_id,
                stub,
                out,
            ),
            Body::Fault { status, .. } => {
                if self.calls.remove(&pdu.call_id).is_none() {
                    return Err(Error::Invalid("fault for an unknown call"));
                }
                if FORBIDDEN_FAULT_STATUS.contains(&status) {
                    return Err(Error::Invalid("fault status a server must not send"));
                }
                out.events.push(Event::Fault {
                    call_id: pdu.call_id,
                    status,
                });
                Ok(())
            }
            Body::Shutdown => {
                out.events.push(Event::Shutdown);
                Ok(())
            }
            _ => Err(Error::Invalid("unexpected RPC PDU type")),
        }
    }

    /// What a bind_ack or alter_context_resp must hold before the provider takes its token.
    fn check_security_answer(
        &mut self,
        flags: u8,
        auth: Option<&AuthTrailer>,
        first_leg: bool,
    ) -> Result<(), Error> {
        let Some(a) = self.auth.as_mut() else {
            return Ok(());
        };
        // MS-RPCE 3.3.1.5.2.1: a leg belongs to the context the client named.
        if auth.is_some_and(|t| t.auth_type != a.auth_type() || t.context_id != a.context_id()) {
            return Err(Error::Invalid("bind_ack security context"));
        }
        // 3.3.1.5.2.2: header signing is agreed by the first answer, and needs both sides.
        if first_leg {
            let header_signing =
                a.supports_header_signing() && flags & PFC_SUPPORT_HEADER_SIGN != 0;
            if self.cfg.require_header_signing && !header_signing {
                return Err(Error::Invalid("server did not agree to header signing"));
            }
            a.header_signing(header_signing);
            self.header_signing = header_signing;
        }
        Ok(())
    }

    fn on_bind_ack(
        &mut self,
        flags: u8,
        auth: Option<&AuthTrailer>,
        call_id: u32,
        b: &BindAckBody,
        out: &mut Output,
    ) -> Result<(), Error> {
        if !matches!(self.state, BindState::BindSent | BindState::AlterSent) {
            return Err(Error::Invalid("bind_ack outside a bind"));
        }
        let expected = if self.state == BindState::BindSent {
            BIND_CALL_ID
        } else {
            self.next_call.wrapping_sub(1)
        };
        if call_id != expected {
            return Err(Error::Invalid("bind_ack call id"));
        }
        let first = b
            .results
            .first()
            .ok_or(Error::Invalid("bind_ack without results"))?;
        // An alter_context carries the first context only (MS-RPCE 3.3.1.5.2.1).
        let first_leg = self.state == BindState::BindSent;
        let want = if first_leg && self.features_offered != 0 {
            2
        } else {
            1
        };
        if b.results.len() != want {
            return Err(Error::Invalid("bind_ack result count"));
        }
        if first.result != RESULT_ACCEPTANCE {
            self.state = BindState::Failed;
            out.events.push(Event::BindRejected {
                reason: first.reason,
            });
            return Ok(());
        }
        if first.transfer_syntax != NDR_SYNTAX {
            return Err(Error::Invalid("transfer syntax the client did not offer"));
        }
        if first_leg && self.features_offered != 0 {
            let r = &b.results[1];
            if r.result == RESULT_NEGOTIATE_ACK {
                self.features = (r.reason.to_le_bytes()[0]) & self.features_offered;
            }
        }
        let mut finished = true;
        self.check_security_answer(flags, auth, first_leg)?;
        if let Some(a) = self.auth.as_mut() {
            // A provider that has nothing left to hear gets an empty token: the server SHOULD
            // send a zero-length one with the last alter_context_resp (MS-RPCE 3.3.1.5.2.1).
            let token: &[u8] = match auth {
                Some(t) => &t.token,
                None if !first_leg => &[],
                None => return Err(Error::Invalid("bind_ack without authentication")),
            };
            match a.step(token)? {
                AuthStep::Done => {}
                AuthStep::Auth3(t) => {
                    let pdu = Pdu {
                        pfc_flags: PFC_FIRST_FRAG | PFC_LAST_FRAG,
                        call_id,
                        body: Body::Auth3,
                        auth: Some(AuthTrailer {
                            auth_type: a.auth_type(),
                            auth_level: a.level(),
                            context_id: a.context_id(),
                            token: t,
                        }),
                    };
                    out.send.extend_from_slice(&pdu.encode()?);
                }
                AuthStep::AlterContext(t) => {
                    let id = self.next_call;
                    self.next_call = self.next_call.wrapping_add(1).max(BIND_CALL_ID + 1);
                    let mut body = self.bind_body();
                    body.contexts.truncate(1);
                    let a = self.auth.as_ref().ok_or(Error::Invalid("authentication"))?;
                    let pdu = Pdu {
                        pfc_flags: PFC_FIRST_FRAG | PFC_LAST_FRAG,
                        call_id: id,
                        body: Body::AlterContext(body),
                        auth: Some(AuthTrailer {
                            auth_type: a.auth_type(),
                            auth_level: a.level(),
                            context_id: a.context_id(),
                            token: t,
                        }),
                    };
                    out.send.extend_from_slice(&pdu.encode()?);
                    self.state = BindState::AlterSent;
                    finished = false;
                }
            }
        }
        if finished {
            self.send_frag = self.send_frag.min(usize::from(b.max_recv_frag)).max(128);
            self.state = BindState::Bound;
            out.events.push(Event::Bound {
                assoc_group_id: b.assoc_group_id,
                features: self.features,
            });
        }
        Ok(())
    }

    fn on_response(
        &mut self,
        flags: u8,
        call_id: u32,
        alloc_hint: u32,
        context_id: u16,
        stub: Vec<u8>,
        out: &mut Output,
    ) -> Result<(), Error> {
        if self.state != BindState::Bound {
            return Err(Error::Invalid("response before the bind completed"));
        }
        if context_id != self.cfg.context_id {
            return Err(Error::Invalid("response context id"));
        }
        // MS-RPCE 3.3.2.5.2: a client SHOULD bound alloc_hint to 2^31 - 1.
        if alloc_hint > 0x7FFF_FFFF {
            return Err(Error::Invalid("response alloc_hint"));
        }
        let max_stub = self.cfg.max_stub;
        let call = self
            .calls
            .get_mut(&call_id)
            .ok_or(Error::Invalid("response for an unknown call"))?;
        let last = flags & PFC_LAST_FRAG != 0;
        match call.kind {
            CallKind::Pipe => {
                if last {
                    self.calls.remove(&call_id);
                    out.events.push(Event::Response { call_id, stub });
                } else {
                    out.events.push(Event::PipeData {
                        call_id,
                        data: stub,
                    });
                }
            }
            CallKind::Normal => {
                if (flags & PFC_FIRST_FRAG != 0) == call.got_first {
                    return Err(Error::Invalid("response fragment order"));
                }
                call.got_first = true;
                if call.stub.len() + stub.len() > max_stub {
                    return Err(Error::TooLong("response stub data"));
                }
                call.stub.extend_from_slice(&stub);
                if last {
                    let done = self
                        .calls
                        .remove(&call_id)
                        .map(|c| c.stub)
                        .unwrap_or_default();
                    out.events.push(Event::Response {
                        call_id,
                        stub: done,
                    });
                }
            }
        }
        Ok(())
    }
}

/// The first eight octets of the bind-time feature negotiation UUID `6CB71C2C-9812-4540`
/// (MS-RPCE 3.3.1.5.3) in wire order; the next eight are the feature bitmask.
const BIND_TIME_FEATURE_PREFIX: [u8; 8] = [0x2C, 0x1C, 0xB7, 0x6C, 0x12, 0x98, 0x40, 0x45];
