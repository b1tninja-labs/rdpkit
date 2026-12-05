//! The Multitransport Extension tunnel PDUs (MS-RDPEMT) and the auto-detect answers that travel in
//! them (MS-RDPBCGR 3.2.5.14), with no transport.
//!
//! A multitransport connection runs over RDP-UDP with TLS (reliable) or DTLS (lossy) underneath; none
//! of that is here (`ROADMAP.md`, D6). What is here begins at the octets one tunnel message carries:
//!
//! * [`TunnelPdu`]: the `RDP_TUNNEL_HEADER` of 2.2.1.1 and the three PDUs of 2.2.2 (create request,
//!   create response, data), with the `RDP_TUNNEL_SUBHEADER` array of 2.2.1.1.1 on a data PDU. One
//!   decode takes exactly one message: the connection is in message mode (3.1.5.2).
//! * [`TunnelClient`]: the client side of one tunnel. It builds the create request, waits for a
//!   successful create response before data may be sent (3.1.5.5, 3.3.5.1), hands the payload of data
//!   PDUs to the caller (DVC PDUs, for [`crate::dvc_manager::DvcManager::handle_routed`]) and answers
//!   the bandwidth measurement that rides in the subheaders: Bandwidth Measure Start 0x0114 and Stop
//!   0x0629 on the lossy tunnel (with the Network Characteristics Sequence Number store of 3.2.1.18),
//!   0x0014 and 0x0429 on the reliable one. The Bandwidth Measure Results go back in a subheader on
//!   the same tunnel, which is what 3.2.5.14 requires for these four request types.
//!
//! * [`TunnelServer`]: the server end of one tunnel (MS-RDPEMT 3.2). It checks the Tunnel Create
//!   Request's `RequestID` and `SecurityCookie` against the Initiate Multitransport Requests the
//!   main connection sent ([`MultitransportRequestData`], the Connection Store of 3.2.1), answers
//!   with a Create Response, then carries data, sends the bandwidth measurement in subheaders and
//!   reads the client's Bandwidth Measure Results. It is the mirror of [`TunnelClient`]; the
//!   RDP-UDP connection under it is [`crate::udp::Connection`], which has a server role already.
//!
//! The caller supplies time (`now_ms`, any monotonic millisecond scale) and the octets; the crate
//! holds no clock. What this does not do: open the UDP transport or the (D)TLS session, send the
//! Initiate Multitransport Response on the main connection ([`crate::session::Session`] does, from
//! `finish_multitransport`) or choose when to create a tunnel. A tunnel can run on a `Session`'s
//! auto-detect stores ([`TunnelClient::handle_shared`], `Session::handle_tunnel_datagram`;
//! `docs/notes/tunnel.md`).
//!
//! The layouts are those of MS-RDPEMT 2.2.1.1, 2.2.1.1.1 and 2.2.2.1 to 2.2.2.3. The vectors are the
//! annotated dumps of 4.1 and 4.2, and the auto-detect octets are derived from MS-RDPBCGR 2.2.14.

use alloc::vec::Vec;

use crate::Error;
use crate::dvc::{TUNNELTYPE_UDPFECL, TUNNELTYPE_UDPFECR};
use crate::redirect::{
    AutoDetectRequest, AutoDetectResponse, BwResultsKind, BwStartKind, BwStopKind, HR_E_ABORT,
    HR_S_OK, NetCharForm, RequestedProtocol, SecurityCookie,
};

/// `RDPTUNNEL_ACTION_CREATEREQUEST`.
pub const RDPTUNNEL_ACTION_CREATEREQUEST: u8 = 0x0;
/// `RDPTUNNEL_ACTION_CREATERESPONSE`.
pub const RDPTUNNEL_ACTION_CREATERESPONSE: u8 = 0x1;
/// `RDPTUNNEL_ACTION_DATA`. MS-RDPEMT 3.1.5.4 says 0x3 once; 2.2.1.1 and 2.2.2.3 say 0x2, and the
/// crate follows those two (`docs/notes/tunnel.md`).
pub const RDPTUNNEL_ACTION_DATA: u8 = 0x2;
/// Octets of the `RDP_TUNNEL_HEADER` without subheaders.
pub const TUNNEL_HEADER_LEN: usize = 4;
/// Octets of the Tunnel Create Request after its header (2.2.2.1): `RequestID`, `Reserved`, cookie.
const CREATE_REQUEST_BODY_LEN: usize = 24;
/// Octets of the Tunnel Create Response after its header (2.2.2.2).
const CREATE_RESPONSE_BODY_LEN: usize = 4;

/// One `RDP_TUNNEL_SUBHEADER` (2.2.1.1.1) of a data PDU.
///
/// The auto-detect structures of MS-RDPBCGR 2.2.14 begin with a length octet and a type octet that
/// are the `SubHeaderLength` and `SubHeaderType` of the subheader (the specification calls a
/// subheader one that "conforms to" the structure, and the lengths agree for every structure it
/// lists: 6, 14 and 18), so the subheader *is* the auto-detect message and no wrapper octets are added.
/// That is a reading of 2.2.1.1.1 and unverified against a live peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subheader {
    /// `TYPE_ID_AUTODETECT_REQUEST` (0x00): a Bandwidth Measure Start, a Bandwidth Measure Stop without
    /// payload or a Network Characteristics Result.
    AutoDetectRequest(AutoDetectRequest),
    /// `TYPE_ID_AUTODETECT_RESPONSE` (0x01): the Bandwidth Measure Results.
    AutoDetectResponse(AutoDetectResponse),
    /// A `SubHeaderType` the specification does not define: kept, not interpreted.
    Unknown {
        /// `SubHeaderType`.
        kind: u8,
        /// `SubHeaderData`.
        data: Vec<u8>,
    },
}

impl Subheader {
    /// Encode the subheader: `SubHeaderLength`, `SubHeaderType`, `SubHeaderData`.
    ///
    /// # Errors
    /// [`Error::Invalid`] for an auto-detect message that cannot be a subheader (one with a payload,
    /// or a kind 2.2.1.1.1 does not list); [`Error::TooLong`] if the data does not fit the 8-bit length.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        match self {
            Self::AutoDetectRequest(r) => {
                let ok =
                    match r {
                        AutoDetectRequest::BwStart { .. }
                        | AutoDetectRequest::NetCharResult { .. } => true,
                        AutoDetectRequest::BwStop { kind, .. } => {
                            !matches!(kind, BwStopKind::ConnectTime { .. })
                        }
                        AutoDetectRequest::RttRequest { .. }
                        | AutoDetectRequest::BwPayload { .. } => false,
                    };
                if !ok {
                    return Err(Error::Invalid("auto-detect request in a tunnel subheader"));
                }
                r.encode()
            }
            Self::AutoDetectResponse(r) => {
                if !matches!(r, AutoDetectResponse::BwResults { .. }) {
                    return Err(Error::Invalid("auto-detect response in a tunnel subheader"));
                }
                Ok(r.encode())
            }
            Self::Unknown { kind, data } => {
                let len =
                    u8::try_from(data.len() + 2).map_err(|_| Error::TooLong("tunnel subheader"))?;
                let mut out = Vec::with_capacity(data.len() + 2);
                out.push(len);
                out.push(*kind);
                out.extend_from_slice(data);
                Ok(out)
            }
        }
    }

    /// Decode one subheader that fills `buf`.
    ///
    /// # Errors
    /// [`Error::Truncated`] if `buf` is under two octets; [`Error::Invalid`] if `SubHeaderLength` is
    /// not `buf`'s length or is under 2, or an auto-detect structure is malformed or of a kind that
    /// 2.2.1.1.1 does not list for its type; [`Error::Unsupported`] for an unlisted `requestType`.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let (&len, rest) = buf.split_first().ok_or(Error::Truncated)?;
        let (&kind, data) = rest.split_first().ok_or(Error::Truncated)?;
        if usize::from(len) != buf.len() || len < 2 {
            return Err(Error::Invalid("tunnel SubHeaderLength"));
        }
        match kind {
            crate::redirect::TYPE_ID_AUTODETECT_REQUEST => {
                let r = AutoDetectRequest::decode(buf)?;
                match r {
                    AutoDetectRequest::BwStart { .. }
                    | AutoDetectRequest::NetCharResult { .. }
                    | AutoDetectRequest::BwStop {
                        kind: BwStopKind::Continuous | BwStopKind::LossyUdp,
                        ..
                    } => Ok(Self::AutoDetectRequest(r)),
                    _ => Err(Error::Invalid("auto-detect request in a tunnel subheader")),
                }
            }
            crate::redirect::TYPE_ID_AUTODETECT_RESPONSE => {
                let r = AutoDetectResponse::decode(buf)?;
                if matches!(r, AutoDetectResponse::BwResults { .. }) {
                    Ok(Self::AutoDetectResponse(r))
                } else {
                    Err(Error::Invalid("auto-detect response in a tunnel subheader"))
                }
            }
            _ => Ok(Self::Unknown {
                kind,
                data: data.to_vec(),
            }),
        }
    }
}

/// A multitransport PDU: the `RDP_TUNNEL_HEADER` and what follows it (2.2.2).
#[derive(Clone, PartialEq, Eq)]
pub enum TunnelPdu {
    /// `RDP_TUNNEL_CREATEREQUEST` (2.2.2.1), client to server.
    CreateRequest {
        /// `RequestID`, from the Initiate Multitransport Request.
        request_id: u32,
        /// `SecurityCookie`, from the same PDU. Redacted in `Debug`.
        security_cookie: SecurityCookie,
    },
    /// `RDP_TUNNEL_CREATERESPONSE` (2.2.2.2), server to client.
    CreateResponse {
        /// `HrResponse`: an HRESULT, negative for failure.
        hr_response: i32,
    },
    /// `RDP_TUNNEL_DATA` (2.2.2.3), either way.
    Data {
        /// `SubHeaders`.
        subheaders: Vec<Subheader>,
        /// `HigherLayerData`.
        payload: Vec<u8>,
    },
}

impl core::fmt::Debug for TunnelPdu {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::CreateRequest { request_id, .. } => f
                .debug_struct("CreateRequest")
                .field("request_id", request_id)
                .field("security_cookie", &"<redacted>")
                .finish(),
            Self::CreateResponse { hr_response } => f
                .debug_struct("CreateResponse")
                .field("hr_response", hr_response)
                .finish(),
            Self::Data {
                subheaders,
                payload,
            } => f
                .debug_struct("Data")
                .field("subheaders", subheaders)
                .field("payload_len", &payload.len())
                .finish(),
        }
    }
}

impl TunnelPdu {
    /// Encode the PDU, header first.
    ///
    /// # Errors
    /// [`Error::TooLong`] if the subheaders do not fit the 8-bit `HeaderLength` or the payload the
    /// 16-bit `PayloadLength`; any error of [`Subheader::encode`].
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        match self {
            Self::CreateRequest {
                request_id,
                security_cookie,
            } => {
                put_header(
                    &mut out,
                    RDPTUNNEL_ACTION_CREATEREQUEST,
                    CREATE_REQUEST_BODY_LEN,
                    TUNNEL_HEADER_LEN,
                )?;
                out.extend_from_slice(&request_id.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&security_cookie.0);
            }
            Self::CreateResponse { hr_response } => {
                put_header(
                    &mut out,
                    RDPTUNNEL_ACTION_CREATERESPONSE,
                    CREATE_RESPONSE_BODY_LEN,
                    TUNNEL_HEADER_LEN,
                )?;
                out.extend_from_slice(&hr_response.to_le_bytes());
            }
            Self::Data {
                subheaders,
                payload,
            } => {
                let mut subs = Vec::new();
                for s in subheaders {
                    subs.extend_from_slice(&s.encode()?);
                }
                put_header(
                    &mut out,
                    RDPTUNNEL_ACTION_DATA,
                    payload.len(),
                    TUNNEL_HEADER_LEN + subs.len(),
                )?;
                out.extend_from_slice(&subs);
                out.extend_from_slice(payload);
            }
        }
        Ok(out)
    }

    /// Decode one PDU that fills `buf` (the connection is in message mode, 3.1.5.2).
    ///
    /// `PayloadLength` counts the octets after the whole `RDP_TUNNEL_HEADER`, subheaders included,
    /// and `HeaderLength` is the offset of the payload (3.1.5.3). The two examples of section 4 only
    /// show a header without subheaders, so for a data PDU with subheaders this is a reading.
    ///
    /// # Errors
    /// [`Error::Truncated`] if `buf` is shorter than its header says; [`Error::Invalid`] for non-zero
    /// `Flags`, a `HeaderLength` under 4, a `HeaderLength` other than 4 on a create PDU, a length that
    /// does not match the octets present, a non-zero `Reserved`, or a malformed subheader;
    /// [`Error::Unsupported`] for an `Action` the specification does not define.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let head = buf.get(..TUNNEL_HEADER_LEN).ok_or(Error::Truncated)?;
        let action = head[0] & 0x0F;
        if head[0] >> 4 != 0 {
            return Err(Error::Invalid("tunnel header Flags"));
        }
        let payload_len = usize::from(u16::from_le_bytes([head[1], head[2]]));
        let header_len = usize::from(head[3]);
        if header_len < TUNNEL_HEADER_LEN {
            return Err(Error::Invalid("tunnel HeaderLength"));
        }
        let total = header_len + payload_len;
        if buf.len() < total {
            return Err(Error::Truncated);
        }
        if buf.len() > total {
            return Err(Error::Invalid("tunnel PDU trailing octets"));
        }
        let subs = &buf[TUNNEL_HEADER_LEN..header_len];
        let payload = &buf[header_len..];
        match action {
            RDPTUNNEL_ACTION_CREATEREQUEST => {
                if header_len != TUNNEL_HEADER_LEN || payload_len != CREATE_REQUEST_BODY_LEN {
                    return Err(Error::Invalid("tunnel create request length"));
                }
                let request_id =
                    u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                if payload[4..8] != [0; 4] {
                    return Err(Error::Invalid("tunnel create request Reserved"));
                }
                let mut cookie = [0u8; 16];
                cookie.copy_from_slice(&payload[8..24]);
                Ok(Self::CreateRequest {
                    request_id,
                    security_cookie: SecurityCookie(cookie),
                })
            }
            RDPTUNNEL_ACTION_CREATERESPONSE => {
                if header_len != TUNNEL_HEADER_LEN || payload_len != CREATE_RESPONSE_BODY_LEN {
                    return Err(Error::Invalid("tunnel create response length"));
                }
                Ok(Self::CreateResponse {
                    hr_response: i32::from_le_bytes([
                        payload[0], payload[1], payload[2], payload[3],
                    ]),
                })
            }
            RDPTUNNEL_ACTION_DATA => Ok(Self::Data {
                subheaders: decode_subheaders(subs)?,
                payload: payload.to_vec(),
            }),
            _ => Err(Error::Unsupported("tunnel Action")),
        }
    }
}

fn put_header(
    out: &mut Vec<u8>,
    action: u8,
    payload_len: usize,
    header_len: usize,
) -> Result<(), Error> {
    let p = u16::try_from(payload_len).map_err(|_| Error::TooLong("tunnel PayloadLength"))?;
    let h = u8::try_from(header_len).map_err(|_| Error::TooLong("tunnel HeaderLength"))?;
    out.push(action);
    out.extend_from_slice(&p.to_le_bytes());
    out.push(h);
    Ok(())
}

fn decode_subheaders(mut subs: &[u8]) -> Result<Vec<Subheader>, Error> {
    let mut out = Vec::new();
    while !subs.is_empty() {
        let len = usize::from(subs[0]);
        // 2.2.1.1.1: at least the two octets of length and type, and not past the header.
        if len < 2 || len > subs.len() {
            return Err(Error::Invalid("tunnel SubHeaderLength"));
        }
        let (one, rest) = subs.split_at(len);
        out.push(Subheader::decode(one)?);
        subs = rest;
    }
    Ok(out)
}

/// Which multitransport tunnel a [`TunnelClient`] is: the choice of 3.2.5.14 for the bandwidth
/// measurement and of MS-RDPEDYC 2.2.3.3 for compressed data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelKind {
    /// The reliable tunnel (RDP-UDP over TLS), soft-sync `TunnelType` [`TUNNELTYPE_UDPFECR`].
    Reliable,
    /// The lossy tunnel (RDP-UDP over DTLS), soft-sync `TunnelType` [`TUNNELTYPE_UDPFECL`].
    Lossy,
}

impl TunnelKind {
    /// The soft-sync `TunnelType` (MS-RDPEDYC 2.2.5.1.1) to give [`crate::dvc_manager::Route::Tunnel`]
    /// and [`crate::dvc_manager::DvcManager::tunnel_ready`].
    #[must_use]
    pub fn tunnel_type(self) -> u32 {
        match self {
            Self::Reliable => TUNNELTYPE_UDPFECR,
            Self::Lossy => TUNNELTYPE_UDPFECL,
        }
    }
}

/// What [`TunnelClient::handle`] reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelEvent {
    /// The server accepted the tunnel (a successful create response): data may now be sent.
    Opened,
    /// The server refused it. 3.3.5.1: the client MUST disconnect.
    Rejected {
        /// The `HrResponse`.
        hr_response: i32,
    },
    /// The `HigherLayerData` of a data PDU: DVC PDUs for the DVC manager.
    Data(Vec<u8>),
    /// A Network Characteristics Result that came in a subheader.
    NetworkCharacteristics(NetCharForm),
}

/// What one datagram produced.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TunnelOutput {
    /// Things for the caller, in the order they happened.
    pub events: Vec<TunnelEvent>,
    /// Complete tunnel PDUs to send back on this tunnel.
    pub replies: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    AwaitingResponse,
    Open,
    Failed,
}

/// One bandwidth measurement: the Network Characteristics Timer and Byte Count stores (3.2.2.2,
/// 3.2.1.17).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BandwidthMeasure {
    /// The Bandwidth Measure Start that began it.
    pub kind: BwStartKind,
    /// The caller's clock at the Start message, milliseconds.
    pub started_ms: u64,
    /// Set when the Stop has been answered: the timer is stopped, the count no longer grows.
    pub stopped_ms: Option<u64>,
    /// The Network Characteristics Byte Count store, octets.
    pub bytes: u64,
}

/// The auto-detect stores of 3.2.1.17, 3.2.1.18 and 3.2.2.2. The specification names one of each
/// for the whole client, whichever path a Bandwidth Measure message arrives on, so a main
/// connection ([`crate::session::Session`]) and its tunnels share one set: see
/// [`TunnelClient::handle_shared`] and `Session::handle_tunnel_datagram`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AutoDetectStores {
    /// The Byte Count store and Timer of the measurement in progress or answered last.
    pub measure: Option<BandwidthMeasure>,
    /// The Network Characteristics Sequence Number store (3.2.1.18).
    pub sequence_number: Option<u16>,
}

/// The client end of one multitransport tunnel. See the module documentation.
#[derive(Debug, Clone)]
pub struct TunnelClient {
    kind: TunnelKind,
    state: State,
    stores: AutoDetectStores,
}

impl TunnelClient {
    /// A tunnel of `kind`, and the encoded Tunnel Create Request to send first (2.2.2.1): the
    /// `request_id` and `security_cookie` of the Initiate Multitransport Request PDU.
    ///
    /// # Errors
    /// None in practice (the request always fits); the `Result` is [`TunnelPdu::encode`]'s.
    pub fn new(
        kind: TunnelKind,
        request_id: u32,
        security_cookie: SecurityCookie,
    ) -> Result<(Self, Vec<u8>), Error> {
        let request = TunnelPdu::CreateRequest {
            request_id,
            security_cookie,
        }
        .encode()?;
        Ok((
            Self {
                kind,
                state: State::AwaitingResponse,
                stores: AutoDetectStores::default(),
            },
            request,
        ))
    }

    /// Which tunnel this is.
    #[must_use]
    pub fn kind(&self) -> TunnelKind {
        self.kind
    }

    /// Whether a successful create response has been seen.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.state == State::Open
    }

    /// The Network Characteristics Sequence Number store (3.2.1.18): the `sequenceNumber` of the last
    /// Bandwidth Measure Start 0x0114.
    #[must_use]
    pub fn sequence_number_store(&self) -> Option<u16> {
        self.stores.sequence_number
    }

    /// The Network Characteristics Byte Count store (3.2.1.17) of the measurement in progress or
    /// answered last, in octets.
    #[must_use]
    pub fn byte_count(&self) -> Option<u64> {
        self.stores.measure.map(|m| m.bytes)
    }

    /// Wrap DVC PDUs (or any higher-layer data) as an `RDP_TUNNEL_DATA` for this tunnel.
    ///
    /// # Errors
    /// [`Error::Invalid`] before the create response succeeded (3.1.5.5: the client MUST NOT send data
    /// until then); [`Error::TooLong`] for a payload over 65535 octets.
    pub fn encode_data(&self, payload: &[u8]) -> Result<Vec<u8>, Error> {
        if self.state != State::Open {
            return Err(Error::Invalid("tunnel data before the create response"));
        }
        TunnelPdu::Data {
            subheaders: Vec::new(),
            payload: payload.to_vec(),
        }
        .encode()
    }

    /// The stores this tunnel holds.
    #[must_use]
    pub fn stores(&self) -> &AutoDetectStores {
        &self.stores
    }

    /// [`Self::handle`] against stores the caller shares with other paths (3.2.1.17, 3.2.1.18 and
    /// 3.2.2.2 are one set per client): the tunnel's own stores are swapped for `stores` for the
    /// call. The stores are left as the datagram made them, also on an error.
    ///
    /// # Errors
    /// As [`Self::handle`].
    pub fn handle_shared(
        &mut self,
        now_ms: u64,
        datagram: &[u8],
        stores: &mut AutoDetectStores,
    ) -> Result<TunnelOutput, Error> {
        core::mem::swap(&mut self.stores, stores);
        let result = self.handle(now_ms, datagram);
        core::mem::swap(&mut self.stores, stores);
        result
    }

    /// Process one datagram from the server. `now_ms` is the caller's clock, in milliseconds on any
    /// monotonic scale, at the moment the datagram was received.
    ///
    /// Octets that arrive while a measurement runs are counted: the payload after the whole tunnel
    /// header (3.2.5.14, "only the data following the Tunnel PDU Header"), including the payload of the
    /// datagram that carries the Stop. The datagram that carries the Start is not counted into the
    /// measurement it starts.
    ///
    /// # Errors
    /// Any decode error of [`TunnelPdu::decode`]; [`Error::Invalid`] for a PDU the client may not
    /// receive in its state, an auto-detect request that does not belong on this kind of tunnel (0x0114
    /// and 0x0629 on the reliable one, 0x0014 and 0x0429 on the lossy one, the connect-time forms on
    /// either) or a response in a request's place. The tunnel stays usable after an error except when
    /// the server refused it ([`TunnelEvent::Rejected`], after which every call fails): on a lossy
    /// tunnel the caller drops the datagram.
    pub fn handle(&mut self, now_ms: u64, datagram: &[u8]) -> Result<TunnelOutput, Error> {
        let pdu = TunnelPdu::decode(datagram)?;
        let mut out = TunnelOutput::default();
        match (self.state, pdu) {
            (State::AwaitingResponse, TunnelPdu::CreateResponse { hr_response }) => {
                if hr_response >= 0 {
                    self.state = State::Open;
                    out.events.push(TunnelEvent::Opened);
                } else {
                    self.state = State::Failed;
                    out.events.push(TunnelEvent::Rejected { hr_response });
                }
            }
            (
                State::Open,
                TunnelPdu::Data {
                    subheaders,
                    payload,
                },
            ) => {
                if let Some(m) = self.stores.measure.as_mut() {
                    if m.stopped_ms.is_none() {
                        m.bytes = m.bytes.saturating_add(payload.len() as u64);
                    }
                }
                for s in subheaders {
                    self.subheader(now_ms, s, &mut out)?;
                }
                if !payload.is_empty() {
                    out.events.push(TunnelEvent::Data(payload));
                }
            }
            (State::Failed, _) => return Err(Error::Invalid("tunnel was refused")),
            (State::AwaitingResponse, _) => {
                return Err(Error::Invalid("tunnel PDU before the create response"));
            }
            (State::Open, _) => return Err(Error::Invalid("tunnel PDU not for a client")),
        }
        Ok(out)
    }

    /// One subheader of a data PDU (3.2.5.14).
    fn subheader(
        &mut self,
        now_ms: u64,
        s: Subheader,
        out: &mut TunnelOutput,
    ) -> Result<(), Error> {
        let req = match s {
            Subheader::AutoDetectRequest(r) => r,
            Subheader::AutoDetectResponse(_) => {
                return Err(Error::Invalid("auto-detect response sent to a client"));
            }
            Subheader::Unknown { .. } => return Ok(()),
        };
        match req {
            AutoDetectRequest::BwStart {
                sequence_number,
                kind,
            } => {
                match (kind, self.kind) {
                    (BwStartKind::Continuous, TunnelKind::Reliable) => {}
                    (BwStartKind::LossyUdp, TunnelKind::Lossy) => {
                        // 0x0114 step 1: save the sequenceNumber.
                        self.stores.sequence_number = Some(sequence_number);
                    }
                    _ => return Err(Error::Invalid("bandwidth start for another tunnel")),
                }
                // Step 1 (clear both stores) and step 2 (start the timer); a Start during a
                // measurement begins again (step 4).
                self.stores.measure = Some(BandwidthMeasure {
                    kind,
                    started_ms: now_ms,
                    stopped_ms: None,
                    bytes: 0,
                });
            }
            AutoDetectRequest::BwStop {
                sequence_number,
                kind,
            } => match (kind, self.kind) {
                (BwStopKind::Continuous, TunnelKind::Reliable) => {
                    // 0x0429: stop the timer and answer. A stop with no measurement running, or
                    // one already answered, is ignored.
                    if self.stores.measure.is_some_and(|m| m.stopped_ms.is_none()) {
                        self.answer(now_ms, sequence_number, out)?;
                    }
                }
                (BwStopKind::LossyUdp, TunnelKind::Lossy) => {
                    // 0x0629 step 1: the sequence number must be the stored one, or step 2 is
                    // skipped. A repeated Stop (its answer may have been lost) is answered again
                    // with the same values.
                    if self.stores.sequence_number == Some(sequence_number)
                        && self.stores.measure.is_some()
                    {
                        self.answer(now_ms, sequence_number, out)?;
                    }
                }
                _ => return Err(Error::Invalid("bandwidth stop for another tunnel")),
            },
            AutoDetectRequest::NetCharResult { form, .. } => {
                out.events.push(TunnelEvent::NetworkCharacteristics(form));
            }
            AutoDetectRequest::RttRequest { .. } | AutoDetectRequest::BwPayload { .. } => {
                return Err(Error::Invalid("auto-detect request not for a tunnel"));
            }
        }
        Ok(())
    }

    /// Send the Network Characteristics Timer and Byte Count stores as Bandwidth Measure Results with
    /// a `responseType` of 0x000B, in a subheader of a data PDU on this tunnel. The timer stops at the
    /// first answer.
    fn answer(
        &mut self,
        now_ms: u64,
        sequence_number: u16,
        out: &mut TunnelOutput,
    ) -> Result<(), Error> {
        let Some(m) = self.stores.measure.as_mut() else {
            return Ok(());
        };
        let stop = *m.stopped_ms.get_or_insert(now_ms);
        let rsp = AutoDetectResponse::BwResults {
            sequence_number,
            kind: BwResultsKind::Continuous,
            time_delta: u32::try_from(stop.saturating_sub(m.started_ms)).unwrap_or(u32::MAX),
            byte_count: u32::try_from(m.bytes).unwrap_or(u32::MAX),
        };
        out.replies.push(
            TunnelPdu::Data {
                subheaders: alloc::vec![Subheader::AutoDetectResponse(rsp)],
                payload: Vec::new(),
            }
            .encode()?,
        );
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// The server end (MS-RDPEMT 3.2)
// ---------------------------------------------------------------------------------------------

/// One Initiate Multitransport Request the main connection sent (MS-RDPBCGR 3.3.1.14, the
/// Multitransport Request Data store; MS-RDPEMT 3.2.1, the Connection Store): the request id, the
/// requested protocol and the security cookie a later Tunnel Create Request must repeat. The cookie
/// is redacted in `Debug`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MultitransportRequestData {
    /// `requestId`.
    pub request_id: u32,
    /// `requestedProtocol`.
    pub requested_protocol: RequestedProtocol,
    /// `securityCookie`.
    pub security_cookie: SecurityCookie,
}

impl core::fmt::Debug for MultitransportRequestData {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MultitransportRequestData")
            .field("request_id", &self.request_id)
            .field("requested_protocol", &self.requested_protocol)
            .field("security_cookie", &"<redacted>")
            .finish()
    }
}

impl MultitransportRequestData {
    /// The tunnel this request asks for: the reliable one for `INITITATE_REQUEST_PROTOCOL_UDPFECR`,
    /// the lossy one for `INITITATE_REQUEST_PROTOCOL_UDPFECL`.
    #[must_use]
    pub fn tunnel_kind(&self) -> TunnelKind {
        match self.requested_protocol {
            RequestedProtocol::UdpFecReliable => TunnelKind::Reliable,
            RequestedProtocol::UdpFecLossy => TunnelKind::Lossy,
        }
    }
}

/// The `HrResponse` of a Tunnel Create Response that refuses the tunnel: `E_ABORT`. The
/// specification asks for "an unsuccessful HRESULT" (MS-RDPEMT 3.2.5.1) and names none, so this is
/// the crate's choice (`docs/notes/tunnel.md`).
pub const TUNNEL_REFUSED_HRESULT: i32 = i32::from_le_bytes(HR_E_ABORT.to_le_bytes());

/// What [`TunnelServer::handle`] reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelServerEvent {
    /// The Tunnel Create Request matched an outstanding request and a successful create response
    /// is queued: the caller tells the main connection
    /// (`ServerSession::multitransport_tunnel_opened`) and may now send data.
    Opened {
        /// The matched `requestId`.
        request_id: u32,
        /// The protocol that request asked for.
        requested_protocol: RequestedProtocol,
    },
    /// The Tunnel Create Request matched nothing: an unsuccessful create response is queued and the
    /// caller closes the transport (MS-RDPEMT 3.2.5.1 allows either).
    Refused {
        /// The `requestId` the client sent.
        request_id: u32,
    },
    /// The `HigherLayerData` of a data PDU: DVC PDUs for the server's DVC manager.
    Data(Vec<u8>),
    /// The client's Bandwidth Measure Results for the measurement this tunnel started.
    BandwidthResults {
        /// The `sequenceNumber` echoed.
        sequence_number: u16,
        /// `timeDelta`, milliseconds.
        time_delta: u32,
        /// `byteCount`.
        byte_count: u32,
        /// `(byteCount * 8) / timeDelta` in kilobits per second (MS-RDPBCGR 3.3.5.14); `None` for a
        /// zero `timeDelta`.
        bandwidth_kbps: Option<u32>,
    },
}

/// What one datagram produced on a [`TunnelServer`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TunnelServerOutput {
    /// Things for the caller, in the order they happened.
    pub events: Vec<TunnelServerEvent>,
    /// Complete tunnel PDUs to send back on this tunnel.
    pub replies: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServerPhase {
    AwaitingRequest,
    Open,
    Refused,
}

/// Compare two cookies without stopping at the first differing octet.
fn cookie_eq(a: &SecurityCookie, b: &SecurityCookie) -> bool {
    a.0.iter()
        .zip(b.0.iter())
        .fold(0u8, |d, (x, y)| d | (x ^ y))
        == 0
}

/// The server end of one multitransport tunnel (MS-RDPEMT 3.2). See the module documentation.
///
/// It is built from the requests the main connection has outstanding
/// (`ServerSession::multitransport_requests`), reads the Tunnel Create Request first (3.1.5.5), and
/// sends nothing but the create response until that request matched.
#[derive(Debug, Clone)]
pub struct TunnelServer {
    kind: TunnelKind,
    phase: ServerPhase,
    store: Vec<MultitransportRequestData>,
    matched: Option<MultitransportRequestData>,
    next_sequence: u16,
    measuring: Option<u16>,
}

impl TunnelServer {
    /// A tunnel of `kind` that accepts a create request matching one of `store`.
    #[must_use]
    pub fn new(kind: TunnelKind, store: &[MultitransportRequestData]) -> Self {
        Self {
            kind,
            phase: ServerPhase::AwaitingRequest,
            store: store.to_vec(),
            matched: None,
            next_sequence: 0,
            measuring: None,
        }
    }

    /// Which tunnel this is.
    #[must_use]
    pub fn kind(&self) -> TunnelKind {
        self.kind
    }

    /// Whether a create request matched and the successful response is out.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.phase == ServerPhase::Open
    }

    /// The request this tunnel matched.
    #[must_use]
    pub fn request(&self) -> Option<&MultitransportRequestData> {
        self.matched.as_ref()
    }

    /// Process one datagram from the client.
    ///
    /// The first PDU must be the Tunnel Create Request (3.1.5.5). Its `RequestID` and `SecurityCookie`
    /// are compared with the store (3.2.5.1); on a match the reply is a Create Response with
    /// `S_OK`, otherwise one with [`TUNNEL_REFUSED_HRESULT`] and the tunnel is dead. A data PDU
    /// hands its payload out and applies its subheaders: Bandwidth Measure Results for the
    /// measurement this tunnel started are an event, any other results are ignored (a lossy
    /// answer may arrive twice or late), and an auto-detect request, which only a server sends, is
    /// an error.
    ///
    /// # Errors
    /// Any decode error of [`TunnelPdu::decode`]; [`Error::Invalid`] for a PDU that is not for a
    /// server in this phase (data before the create request, a second create request, a create
    /// response, anything after a refusal) or a results message of the connect-time form. The
    /// tunnel stays usable after an error except once refused.
    pub fn handle(&mut self, datagram: &[u8]) -> Result<TunnelServerOutput, Error> {
        let pdu = TunnelPdu::decode(datagram)?;
        let mut out = TunnelServerOutput::default();
        match (self.phase, pdu) {
            (
                ServerPhase::AwaitingRequest,
                TunnelPdu::CreateRequest {
                    request_id,
                    security_cookie,
                },
            ) => {
                let hit = self.store.iter().find(|r| {
                    r.request_id == request_id
                        && cookie_eq(&r.security_cookie, &security_cookie)
                        && r.tunnel_kind() == self.kind
                });
                if let Some(r) = hit.copied() {
                    self.matched = Some(r);
                    self.phase = ServerPhase::Open;
                    out.replies.push(
                        TunnelPdu::CreateResponse {
                            hr_response: i32::from_le_bytes(HR_S_OK.to_le_bytes()),
                        }
                        .encode()?,
                    );
                    out.events.push(TunnelServerEvent::Opened {
                        request_id,
                        requested_protocol: r.requested_protocol,
                    });
                } else {
                    self.phase = ServerPhase::Refused;
                    out.replies.push(
                        TunnelPdu::CreateResponse {
                            hr_response: TUNNEL_REFUSED_HRESULT,
                        }
                        .encode()?,
                    );
                    out.events.push(TunnelServerEvent::Refused { request_id });
                }
            }
            (
                ServerPhase::Open,
                TunnelPdu::Data {
                    subheaders,
                    payload,
                },
            ) => {
                for s in &subheaders {
                    self.subheader(s, &mut out)?;
                }
                if !payload.is_empty() {
                    out.events.push(TunnelServerEvent::Data(payload));
                }
            }
            (ServerPhase::Refused, _) => return Err(Error::Invalid("tunnel was refused")),
            (ServerPhase::AwaitingRequest, _) => {
                return Err(Error::Invalid("tunnel PDU before the create request"));
            }
            (ServerPhase::Open, _) => return Err(Error::Invalid("tunnel PDU not for a server")),
        }
        Ok(out)
    }

    fn subheader(&mut self, s: &Subheader, out: &mut TunnelServerOutput) -> Result<(), Error> {
        match s {
            Subheader::AutoDetectRequest(_) => {
                Err(Error::Invalid("auto-detect request sent to a server"))
            }
            Subheader::Unknown { .. } => Ok(()),
            &Subheader::AutoDetectResponse(AutoDetectResponse::BwResults {
                sequence_number,
                kind,
                time_delta,
                byte_count,
            }) => {
                if kind != BwResultsKind::Continuous {
                    return Err(Error::Invalid("connect-time results in a tunnel"));
                }
                if self.measuring != Some(sequence_number) {
                    return Ok(());
                }
                self.measuring = None;
                let bandwidth_kbps = (time_delta != 0).then(|| {
                    u32::try_from(u64::from(byte_count) * 8 / u64::from(time_delta))
                        .unwrap_or(u32::MAX)
                });
                out.events.push(TunnelServerEvent::BandwidthResults {
                    sequence_number,
                    time_delta,
                    byte_count,
                    bandwidth_kbps,
                });
                Ok(())
            }
            Subheader::AutoDetectResponse(_) => {
                Err(Error::Invalid("auto-detect response not for a tunnel"))
            }
        }
    }

    fn require_open(&self) -> Result<(), Error> {
        if self.phase == ServerPhase::Open {
            Ok(())
        } else {
            // 3.1.5.5: the server MUST NOT send any data before the successful create response.
            Err(Error::Invalid("tunnel data before the create response"))
        }
    }

    fn take_sequence(&mut self) -> u16 {
        let n = self.next_sequence;
        self.next_sequence = n.wrapping_add(1);
        n
    }

    /// Wrap higher-layer data (DVC PDUs) as an `RDP_TUNNEL_DATA` for this tunnel.
    ///
    /// # Errors
    /// [`Error::Invalid`] before the create request matched; [`Error::TooLong`] for a payload over
    /// 65535 octets.
    pub fn encode_data(&self, payload: &[u8]) -> Result<Vec<u8>, Error> {
        self.require_open()?;
        TunnelPdu::Data {
            subheaders: Vec::new(),
            payload: payload.to_vec(),
        }
        .encode()
    }

    /// Begin a bandwidth measurement: a Bandwidth Measure Start in a subheader, `requestType`
    /// 0x0014 on the reliable tunnel and 0x0114 on the lossy one (MS-RDPBCGR 2.2.14.1.2, 3.2.5.14).
    /// The data PDUs the caller sends until [`Self::bandwidth_stop`] are what the client counts; a
    /// new start replaces the measurement in progress.
    ///
    /// # Errors
    /// [`Error::Invalid`] before the create request matched.
    pub fn bandwidth_start(&mut self) -> Result<Vec<u8>, Error> {
        self.require_open()?;
        let sequence_number = self.take_sequence();
        let kind = match self.kind {
            TunnelKind::Reliable => BwStartKind::Continuous,
            TunnelKind::Lossy => BwStartKind::LossyUdp,
        };
        self.measuring = Some(sequence_number);
        TunnelPdu::Data {
            subheaders: alloc::vec![Subheader::AutoDetectRequest(AutoDetectRequest::BwStart {
                sequence_number,
                kind,
            })],
            payload: Vec::new(),
        }
        .encode()
    }

    /// End the measurement: a Bandwidth Measure Stop, `requestType` 0x0429 on the reliable tunnel
    /// and 0x0629 on the lossy one, carrying the sequence number of the start (the lossy client
    /// answers only a stop whose number is the one it stored, 3.2.5.14).
    ///
    /// # Errors
    /// [`Error::Invalid`] before the create request matched or with no measurement started.
    pub fn bandwidth_stop(&mut self) -> Result<Vec<u8>, Error> {
        self.require_open()?;
        let sequence_number = self
            .measuring
            .ok_or(Error::Invalid("no bandwidth measurement started"))?;
        let kind = match self.kind {
            TunnelKind::Reliable => BwStopKind::Continuous,
            TunnelKind::Lossy => BwStopKind::LossyUdp,
        };
        TunnelPdu::Data {
            subheaders: alloc::vec![Subheader::AutoDetectRequest(AutoDetectRequest::BwStop {
                sequence_number,
                kind,
            })],
            payload: Vec::new(),
        }
        .encode()
    }

    /// A Network Characteristics Result in a subheader (MS-RDPBCGR 2.2.14.1.5), for the client's
    /// DVC manager to read as the tunnel's characteristics.
    ///
    /// # Errors
    /// [`Error::Invalid`] before the create request matched.
    pub fn network_characteristics_result(&mut self, form: NetCharForm) -> Result<Vec<u8>, Error> {
        self.require_open()?;
        let sequence_number = self.take_sequence();
        TunnelPdu::Data {
            subheaders: alloc::vec![Subheader::AutoDetectRequest(
                AutoDetectRequest::NetCharResult {
                    sequence_number,
                    form,
                }
            )],
            payload: Vec::new(),
        }
        .encode()
    }
}
