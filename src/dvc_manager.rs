//! A sans-I/O DVC client manager over the `drdynvc` static channel (MS-RDPEDYC 3.2).
//!
//! The caller hands every complete `drdynvc` message (after static channel reassembly) to
//! [`DvcManager::handle`] and sends the returned messages back on the same channel. The manager
//! answers the capabilities request (3.2.3.1, 3.2.3.1.4), routes a create request by channel name to
//! a handler the caller registered (3.2.3.2.1), reassembles data per channel under a byte cap
//! (3.1.5.2.3), closes (3.2.5.2) and answers soft-sync with an empty tunnel list (3.2.5.3.1,
//! 3.2.5.3.2: this crate has no multitransport tunnel, so none is switched).
//!
//! Policy and honest limits:
//! * A malformed, unrecognized, out-of-sequence or repeated PDU is [`Error`], and the manager is then
//!   dead: every later call fails too. The specification requires the static channel connection to be
//!   terminated (3.1.5.2.4), which the caller does.
//! * A message longer than the per-channel cap is not a protocol error. The channel is closed (a
//!   `DYNVC_CLOSE` is returned and the handler told); the specification says nothing about size limits.
//! * Data for a channel that is not open is ignored, since it can cross our own close on the wire.
//! * A failed create answers `E_FAIL` (MS-ERREF 2.1.1); the specification asks only for a negative
//!   value and the text read names no `NO_LISTENER` code.
//! * Compressed data PDUs stay refused by [`crate::dvc`], so they end the manager.

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::Error;
use crate::dvc::{CapsRequest, DVC_MAX_PDU_LEN, DvcPdu, DvcReassembler, Sender, fragment};

/// `E_FAIL`, the `CreationStatus` sent when no handler is registered or a bound is reached.
pub const CREATE_STATUS_FAILED: i32 = i32::MIN + 0x4005;

/// The application end of one named dynamic channel. No I/O: replies are returned, not sent.
pub trait DvcHandler {
    /// The server asked to open the channel; return `false` to refuse (the create response then
    /// carries a failure status and the channel is not kept). `priority` is the `Pri` field.
    fn open(&mut self, channel_id: u32, priority: u8) -> bool;
    /// One complete message arrived. Each returned payload is sent back on the same channel.
    fn message(&mut self, channel_id: u32, data: &[u8]) -> Vec<Vec<u8>>;
    /// The channel closed, by the peer or because the manager closed it.
    fn closed(&mut self, channel_id: u32);
    /// Messages to send on the channel as soon as it is open, after the create response (the
    /// advertisement of a client-first protocol, say). Default: none.
    fn initial_messages(&mut self, channel_id: u32) -> Vec<Vec<u8>> {
        let _ = channel_id;
        Vec::new()
    }
    /// Asked after every call to [`Self::initial_messages`] and [`Self::message`]: return true to have
    /// the manager close the channel (a `DYNVC_CLOSE` follows the replies and [`Self::closed`] is
    /// called). Default: never.
    fn close_requested(&mut self, channel_id: u32) -> bool {
        let _ = channel_id;
        false
    }
}

/// Bounds and version for a [`DvcManager`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DvcLimits {
    /// Highest capabilities version to answer with (1..=3). The answer is the lower of this and the
    /// server's request.
    pub max_version: u16,
    /// Largest reassembled message per channel, in octets.
    pub max_message: usize,
    /// Most channels open at once.
    pub max_channels: usize,
    /// Largest encoded DVC PDU the manager sends.
    pub max_pdu: usize,
}

impl Default for DvcLimits {
    fn default() -> Self {
        Self {
            // Version 3 adds compressed data, which this crate refuses; 2 is the highest it can honour.
            max_version: 2,
            max_message: 4 * 1024 * 1024,
            max_channels: 64,
            max_pdu: DVC_MAX_PDU_LEN,
        }
    }
}

struct Open {
    id: u32,
    handler: usize,
    reassembler: DvcReassembler,
}

/// The DVC client manager state. See the module documentation.
pub struct DvcManager {
    limits: DvcLimits,
    handlers: Vec<(Vec<u8>, Box<dyn DvcHandler>)>,
    open: Vec<Open>,
    negotiated: Option<u16>,
    soft_synced: bool,
    dead: bool,
}

impl core::fmt::Debug for DvcManager {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DvcManager")
            .field("negotiated", &self.negotiated)
            .field("open", &self.open.len())
            .field("dead", &self.dead)
            .finish_non_exhaustive()
    }
}

impl DvcManager {
    /// A manager with no handlers.
    #[must_use]
    pub fn new(limits: DvcLimits) -> Self {
        Self {
            limits,
            handlers: Vec::new(),
            open: Vec::new(),
            negotiated: None,
            soft_synced: false,
            dead: false,
        }
    }

    /// Register a handler for the channel `name` (matched byte for byte).
    ///
    /// # Errors
    /// [`Error::Invalid`] for an empty name, one holding NUL, or one already registered.
    pub fn register(&mut self, name: &[u8], handler: Box<dyn DvcHandler>) -> Result<(), Error> {
        if name.is_empty() || name.contains(&0) || self.handlers.iter().any(|(n, _)| n == name) {
            return Err(Error::Invalid("DVC listener name"));
        }
        self.handlers.push((name.to_vec(), handler));
        Ok(())
    }

    /// The version answered in the capabilities response, once negotiated.
    #[must_use]
    pub fn version(&self) -> Option<u16> {
        self.negotiated
    }

    /// Whether the channel is open.
    #[must_use]
    pub fn is_open(&self, channel_id: u32) -> bool {
        self.open.iter().any(|o| o.id == channel_id)
    }

    /// Whether the server sent a soft-sync request.
    #[must_use]
    pub fn soft_synced(&self) -> bool {
        self.soft_synced
    }

    /// Whether a protocol error ended the manager.
    #[must_use]
    pub fn is_dead(&self) -> bool {
        self.dead
    }

    /// Process one complete `drdynvc` message from the server; returns the messages to send back.
    ///
    /// # Errors
    /// Any decode error, or [`Error::Invalid`] for a PDU out of sequence. The manager is dead after
    /// one and the caller must terminate the static channel (MS-RDPEDYC 3.1.5.2.4).
    pub fn handle(&mut self, message: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
        if self.dead {
            return Err(Error::Invalid("DVC manager ended"));
        }
        let r = self.handle_inner(message);
        if r.is_err() {
            self.dead = true;
        }
        r
    }

    fn handle_inner(&mut self, message: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
        let pdu = DvcPdu::decode(message, Sender::Server)?;
        let mut out = Vec::new();
        if self.negotiated.is_none() && !matches!(pdu, DvcPdu::CapsRequest(_)) {
            return Err(Error::Invalid("DVC PDU before capabilities"));
        }
        match pdu {
            DvcPdu::CapsRequest(req) => {
                if self.negotiated.is_some() {
                    return Err(Error::Invalid("repeated DVC capabilities"));
                }
                let asked = match req {
                    CapsRequest::V1 => 1,
                    CapsRequest::V2(_) => 2,
                    CapsRequest::V3(_) => 3,
                };
                let version = asked.min(self.limits.max_version.clamp(1, 3));
                self.negotiated = Some(version);
                out.push(DvcPdu::CapsResponse { version }.encode()?);
            }
            DvcPdu::CreateRequest {
                channel_id,
                priority,
                name,
            } => {
                if self.is_open(channel_id) {
                    return Err(Error::Invalid("DVC channel id already open"));
                }
                let status = self.create(channel_id, priority, &name);
                out.push(DvcPdu::CreateResponse { channel_id, status }.encode()?);
                if status == 0 {
                    self.after_handler(channel_id, true, &[], &mut out)?;
                }
            }
            DvcPdu::Data { channel_id, .. } | DvcPdu::DataFirst { channel_id, .. } => {
                self.data(channel_id, &pdu, &mut out)?;
            }
            DvcPdu::Close { channel_id } => {
                // MS-RDPEDYC 3.2.5.2: answer a close for an open channel, ignore any other.
                if let Some(pos) = self.open.iter().position(|o| o.id == channel_id) {
                    let o = self.open.remove(pos);
                    self.handlers[o.handler].1.closed(channel_id);
                    out.push(DvcPdu::Close { channel_id }.encode()?);
                }
            }
            DvcPdu::SoftSyncRequest { .. } => {
                if self.soft_synced {
                    return Err(Error::Invalid("repeated DVC soft-sync"));
                }
                self.soft_synced = true;
                out.push(
                    DvcPdu::SoftSyncResponse {
                        tunnels: Vec::new(),
                    }
                    .encode()?,
                );
            }
            DvcPdu::CapsResponse { .. }
            | DvcPdu::CreateResponse { .. }
            | DvcPdu::SoftSyncResponse { .. } => {
                return Err(Error::Invalid("client-bound DVC PDU from the client side"));
            }
        }
        Ok(out)
    }

    fn create(&mut self, channel_id: u32, priority: u8, name: &[u8]) -> i32 {
        let Some(handler) = self.handlers.iter().position(|(n, _)| n == name) else {
            return CREATE_STATUS_FAILED;
        };
        if self.open.len() >= self.limits.max_channels {
            return CREATE_STATUS_FAILED;
        }
        if !self.handlers[handler].1.open(channel_id, priority) {
            return CREATE_STATUS_FAILED;
        }
        self.open.push(Open {
            id: channel_id,
            handler,
            reassembler: DvcReassembler::new(channel_id, self.limits.max_message),
        });
        0
    }

    fn data(&mut self, channel_id: u32, pdu: &DvcPdu, out: &mut Vec<Vec<u8>>) -> Result<(), Error> {
        let Some(pos) = self.open.iter().position(|o| o.id == channel_id) else {
            return Ok(());
        };
        let msg = match self.open[pos].reassembler.push(pdu) {
            Ok(m) => m,
            Err(Error::TooLong(_)) => {
                let o = self.open.remove(pos);
                self.handlers[o.handler].1.closed(channel_id);
                out.push(DvcPdu::Close { channel_id }.encode()?);
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        if let Some(msg) = msg {
            let handler = self.open[pos].handler;
            let replies = self.handlers[handler].1.message(channel_id, &msg);
            self.after_handler(channel_id, false, &replies, out)?;
        }
        Ok(())
    }

    /// Send what a handler produced (`initial` messages, or the replies to a message), then close
    /// the channel if the handler asks.
    fn after_handler(
        &mut self,
        channel_id: u32,
        initial: bool,
        replies: &[Vec<u8>],
        out: &mut Vec<Vec<u8>>,
    ) -> Result<(), Error> {
        let Some(pos) = self.open.iter().position(|o| o.id == channel_id) else {
            return Ok(());
        };
        let handler = self.open[pos].handler;
        let first = if initial {
            self.handlers[handler].1.initial_messages(channel_id)
        } else {
            Vec::new()
        };
        for reply in first.iter().chain(replies) {
            self.send_into(channel_id, reply, out)?;
        }
        if self.handlers[handler].1.close_requested(channel_id) {
            let o = self.open.remove(pos);
            self.handlers[o.handler].1.closed(channel_id);
            out.push(DvcPdu::Close { channel_id }.encode()?);
        }
        Ok(())
    }

    fn send_into(
        &self,
        channel_id: u32,
        payload: &[u8],
        out: &mut Vec<Vec<u8>>,
    ) -> Result<(), Error> {
        for pdu in fragment(channel_id, payload, self.limits.max_pdu)? {
            out.push(pdu.encode()?);
        }
        Ok(())
    }

    /// Send an application message on an open channel; returns the `drdynvc` messages (one Data PDU,
    /// or a Data First and Data PDUs).
    ///
    /// # Errors
    /// [`Error::Invalid`] if the channel is not open or the manager ended.
    pub fn send(&self, channel_id: u32, payload: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
        if self.dead || !self.is_open(channel_id) {
            return Err(Error::Invalid("DVC channel not open"));
        }
        let mut out = Vec::new();
        self.send_into(channel_id, payload, &mut out)?;
        Ok(out)
    }

    /// Close a channel from this side; returns the unsolicited `DYNVC_CLOSE` (3.2.5.2).
    ///
    /// # Errors
    /// [`Error::Invalid`] if the channel is not open or the manager ended.
    pub fn close(&mut self, channel_id: u32) -> Result<Vec<u8>, Error> {
        if self.dead {
            return Err(Error::Invalid("DVC manager ended"));
        }
        let Some(pos) = self.open.iter().position(|o| o.id == channel_id) else {
            return Err(Error::Invalid("DVC channel not open"));
        };
        let o = self.open.remove(pos);
        self.handlers[o.handler].1.closed(channel_id);
        DvcPdu::Close { channel_id }.encode()
    }
}
