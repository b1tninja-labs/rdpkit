//! The server side of the XPS print virtual channels (MS-RDPEXPS 3.3): a sans-I/O [`XpsServer`] whose two
//! kinds of [`crate::dvc_server::DvcServerHandler`] run the Printer Ticket interface (`TSVCTKT`) and the
//! Printer Driver interface (`XPSRD`) on a [`crate::dvc_server::DvcServerManager`], the peer of
//! [`crate::dvc_manager::DvcManager`] and the client driver [`crate::rdpexps::XpsClient`]. The PDUs are
//! [`crate::rdpexps`]'s: this module adds the order of the exchange, the `InterfaceId` and `MessageId`
//! bookkeeping of 3.1.1 and 3.1.5.1, and the server's side of the asynchronous property dialogs.
//!
//! Create a channel per printer with [`crate::dvc_server::DvcServerManager::create_channel`], giving
//! [`XpsServer::ticket_handler`] or [`XpsServer::driver_handler`] and the printer's `ClientPrinterId` (its
//! `DeviceId` on the `RDPDR` channel, 3.1.1). Requests are queued with [`XpsServer::call`] and go out with the
//! next [`crate::dvc_server::DvcServerManager::poll`]; every response comes back as an
//! [`XpsServerEvent::Response`] carrying the request it answers.
//!
//! # What the server enforces
//!
//! * **Header rules** (3.1.5.1). A response is paired with its request by `InterfaceId` and `MessageId`; one
//!   that matches no outstanding request, or a second one for the same request, drops the connection. A
//!   response of header only is the "not supported" form ([`crate::rdpexps::Response::Unsupported`]). A payload
//!   that does not parse drops the connection. A request of the client with a `FunctionId` the interface does
//!   not list is answered with the header-only failure.
//! * **The server MUST NOT send an interface query** (3.1.5.2.1.1); one from the client is answered with the
//!   failure form of the response (3.1.5.2.1.2).
//! * **`MessageId`s** are the lowest free one among the outstanding requests of the interface (3.1.1: unique
//!   among them, reusable after the reply), which is what the dumps of section 4 show.
//! * **Order.** The first request on a driver channel is Initialize Printer, and the others wait for its
//!   successful response (3.3.5.2.1.1, 3.3.5.2.1.2, 3.3.5.2.2.1); on a ticket channel Get Supported Versions
//!   needs nothing and the others wait for a successful Bind Printer response (3.3.5.1.1.3, 3.3.5.1.1.4).
//!   [`XpsServerLimits::strict_order`] turns this off, for a lab tool that sends calls out of order. This is the
//!   reading the client side takes of the same pages (`docs/notes/rdpexps.md`); the text does not say what
//!   a server MUST do.
//! * **Callbacks** (3.3.5.2.3.1.3, 3.3.5.2.3.2.3): the `Callback` interface id of an asynchronous dialog
//!   request is registered when the request is sent; the client's callback request on it is acknowledged at
//!   once with the header and `Reserved` 0 ("MUST be sent immediately") and reported as
//!   [`XpsServerEvent::Callback`]; the client's Interface Release removes the interface.
//!
//! `docs/notes/rdpexps-server.md` records what was read and which readings are this crate's choice.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;

use crate::Error;
use crate::dvc_server::DvcServerHandler;
use crate::rdpexps::{
    CallbackAck, Interface, Request, Response, ResponseKind, peek_request_header,
};

/// Bounds and switches of an [`XpsServer`]. The specification states none of the bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XpsServerLimits {
    /// Channels open at once, both names together.
    pub max_channels: usize,
    /// Requests outstanding per channel.
    pub max_pending: usize,
    /// Callback interfaces issued per channel.
    pub max_callbacks: usize,
    /// Events kept; the oldest is dropped beyond it.
    pub max_events: usize,
    /// Largest message accepted, in octets; a larger one drops the channel.
    pub max_message: usize,
    /// Refuse requests that come before the initialization of the channel.
    pub strict_order: bool,
}

impl Default for XpsServerLimits {
    fn default() -> Self {
        Self {
            max_channels: 16,
            max_pending: 32,
            max_callbacks: 8,
            max_events: 256,
            max_message: 16 << 20,
            strict_order: true,
        }
    }
}

/// Which interface a channel carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XpsChannelKind {
    /// `TSVCTKT`: the Printer Ticket interface.
    Ticket,
    /// `XPSRD`: the Printer Driver interface.
    Driver,
}

/// Why a request was refused before it was queued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XpsServerError {
    /// A request that cannot be encoded.
    Codec(Error),
    /// The channel is not open.
    NoSuchChannel,
    /// The request is not one a server sends on this channel (a callback request, a release through
    /// [`XpsServer::call`], an interface query, or the other interface's request).
    NotAServerRequest,
    /// The channel has not been initialized yet (see the module documentation).
    NotInitialized,
    /// Initialize Printer or Bind Printer was already sent on this channel.
    AlreadyInitialized,
    /// A bound was reached.
    LimitExceeded(&'static str),
    /// The `Callback` interface id of an asynchronous dialog request is 0 or in use.
    BadCallback,
    /// A release of an interface that was not issued, or of interface 0.
    NoSuchInterface,
}

impl core::fmt::Display for XpsServerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Codec(e) => write!(f, "XPS print channel codec: {e}"),
            Self::NoSuchChannel => f.write_str("XPS channel not open"),
            Self::NotAServerRequest => {
                f.write_str("not a request the server sends on this channel")
            }
            Self::NotInitialized => f.write_str("XPS channel not initialized"),
            Self::AlreadyInitialized => f.write_str("XPS channel already initialized"),
            Self::LimitExceeded(w) => write!(f, "XPS server limit exceeded: {w}"),
            Self::BadCallback => f.write_str("callback interface id is 0 or in use"),
            Self::NoSuchInterface => f.write_str("interface was not issued"),
        }
    }
}

impl core::error::Error for XpsServerError {}

impl From<Error> for XpsServerError {
    fn from(e: Error) -> Self {
        Self::Codec(e)
    }
}

/// What the driver reports; take them with [`XpsServer::take_events`]. `Debug` shows names and sizes only
/// (the requests and responses redact their documents).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XpsServerEvent {
    /// The client accepted a channel.
    ChannelOpened {
        /// The dynamic channel id.
        channel_id: u32,
        /// Which interface it carries.
        kind: XpsChannelKind,
        /// The `ClientPrinterId` the channel is for.
        printer_id: u32,
    },
    /// The response to a request (3.3.5.1.1.2 and the pages after it: "passed to the printing subsystem").
    Response {
        /// The dynamic channel id.
        channel_id: u32,
        /// The `MessageId` of the request.
        message_id: u32,
        /// The request.
        request: Request,
        /// The response; [`Response::Unsupported`] for the header-only failure.
        response: Response,
    },
    /// The client's callback request of an asynchronous dialog (it was acknowledged at once).
    Callback {
        /// The dynamic channel id.
        channel_id: u32,
        /// The callback `InterfaceId`.
        interface_id: u32,
        /// The `MessageId` of the callback request.
        message_id: u32,
        /// The request: [`Request::PrinterPropsCallback`] or [`Request::DocPropsCallback`].
        request: Request,
    },
    /// The client released an interface this server issued.
    InterfaceReleased {
        /// The dynamic channel id.
        channel_id: u32,
        /// The `InterfaceId`.
        interface_id: u32,
    },
    /// The client asked something this server does not do: an interface query (answered with the failure form)
    /// or a request with an unknown `FunctionId` (answered with the header-only failure).
    Refused {
        /// The dynamic channel id.
        channel_id: u32,
        /// The `InterfaceId` of the request.
        interface_id: u32,
        /// The `FunctionId` of the request.
        function_id: u32,
    },
    /// A channel broke the protocol and will be closed.
    ProtocolError {
        /// The dynamic channel id.
        channel_id: u32,
        /// What was wrong.
        reason: &'static str,
    },
    /// A channel closed.
    ChannelClosed {
        /// The dynamic channel id.
        channel_id: u32,
    },
}

struct Outstanding {
    request: Request,
    kind: ResponseKind,
}

struct Chan {
    kind: XpsChannelKind,
    printer_id: u32,
    /// Requests sent and not answered, by `(InterfaceId, MessageId)`; the interface is always 0 here.
    pending: BTreeMap<(u32, u32), Outstanding>,
    /// Callback interfaces issued: the `InterfaceId` and which dialog it is for.
    callbacks: BTreeMap<u32, Interface>,
    init_sent: bool,
    ready: bool,
    outgoing: VecDeque<Vec<u8>>,
    failed: bool,
}

struct Driver {
    limits: XpsServerLimits,
    chans: BTreeMap<u32, Chan>,
    events: VecDeque<XpsServerEvent>,
}

/// The server side of the XPS print channels. See the module documentation.
pub struct XpsServer {
    inner: Rc<RefCell<Driver>>,
}

impl core::fmt::Debug for XpsServer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.inner.try_borrow() {
            Ok(d) => f
                .debug_struct("XpsServer")
                .field("channels", &d.chans.len())
                .finish_non_exhaustive(),
            Err(_) => f.write_str("XpsServer(busy)"),
        }
    }
}

struct ChannelHandler {
    inner: Rc<RefCell<Driver>>,
    kind: XpsChannelKind,
    printer_id: u32,
}

/// The interface a client request on `interface_id` belongs to, for decoding.
fn client_interface(chan: &Chan, interface_id: u32) -> Option<Interface> {
    if interface_id == 0 {
        Some(match chan.kind {
            XpsChannelKind::Ticket => Interface::PrinterTicket,
            XpsChannelKind::Driver => Interface::PrinterDriver,
        })
    } else {
        chan.callbacks.get(&interface_id).copied()
    }
}

impl Driver {
    fn event(&mut self, e: XpsServerEvent) {
        if self.events.len() >= self.limits.max_events {
            self.events.pop_front();
        }
        self.events.push_back(e);
    }

    fn fail(&mut self, channel_id: u32, reason: &'static str) -> Vec<Vec<u8>> {
        if let Some(c) = self.chans.get_mut(&channel_id) {
            c.failed = true;
            c.pending.clear();
            c.outgoing.clear();
        }
        self.event(XpsServerEvent::ProtocolError { channel_id, reason });
        Vec::new()
    }

    #[allow(clippy::too_many_lines)] // one arm per kind of message the client can send
    fn message(&mut self, channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        if data.len() > self.limits.max_message {
            return self.fail(channel_id, "message over the limit");
        }
        let Some((interface_id, message_id)) = peek_header(data) else {
            return self.fail(channel_id, "message shorter than a header");
        };
        let Some(chan) = self.chans.get(&channel_id) else {
            return Vec::new();
        };
        if chan.failed {
            return Vec::new();
        }
        // 3.1.5.1: the InterfaceId must have been issued and not released.
        if interface_id != 0 && !chan.callbacks.contains_key(&interface_id) {
            return self.fail(channel_id, "InterfaceId that was not issued");
        }
        // A message that matches an outstanding request is its response (a response has no FunctionId).
        if let Some(out) = chan.pending.get(&(interface_id, message_id)) {
            let kind = out.kind;
            let decoded = Response::decode(data, kind);
            let Ok((_, _, response)) = decoded else {
                return self.fail(channel_id, "response that does not parse");
            };
            let Some(chan) = self.chans.get_mut(&channel_id) else {
                return Vec::new();
            };
            let Some(done) = chan.pending.remove(&(interface_id, message_id)) else {
                return Vec::new();
            };
            // 3.3.5.2.1.2, 3.3.5.1.1.4: success in the initialization response makes the channel ready.
            let initializing = matches!(
                done.request,
                Request::InitPrinter { .. } | Request::BindPrinter { .. }
            );
            if initializing && response.result().is_some_and(|r| r & 0x8000_0000 == 0) {
                chan.ready = true;
            }
            self.event(XpsServerEvent::Response {
                channel_id,
                message_id,
                request: done.request,
                response,
            });
            return Vec::new();
        }
        // Otherwise it is a request of the client: a callback, a query or a release.
        let Some(iface) = client_interface(chan, interface_id) else {
            return self.fail(channel_id, "request on an unknown interface");
        };
        let Ok((_, _, function)) = peek_request_header(data) else {
            // A message of eight octets that answers nothing: a reply twice, or to nothing (3.1.5.1).
            return self.fail(channel_id, "reply that matches no request");
        };
        match Request::decode(data, iface) {
            Err(Error::Invalid("FunctionId")) => {
                self.event(XpsServerEvent::Refused {
                    channel_id,
                    interface_id,
                    function_id: function,
                });
                // 3.1.5.1: the failure packet is the header alone, with the request's ids.
                Response::Unsupported
                    .encode(interface_id, message_id)
                    .ok()
                    .into_iter()
                    .collect()
            }
            Err(_) => self.fail(channel_id, "request that does not parse"),
            Ok((_, _, Request::QueryInterface { .. })) => {
                // 3.1.5.2.1.2: the failure version of the response.
                self.event(XpsServerEvent::Refused {
                    channel_id,
                    interface_id,
                    function_id: function,
                });
                Response::QueryInterface {
                    new_interface_id: None,
                }
                .encode(interface_id, message_id)
                .ok()
                .into_iter()
                .collect()
            }
            Ok((_, _, Request::Release)) => {
                // 3.1.5.2.2.2: the interface is disabled; the default interface cannot be released here.
                if interface_id == 0 {
                    return self.fail(channel_id, "release of the default interface");
                }
                if let Some(c) = self.chans.get_mut(&channel_id) {
                    c.callbacks.remove(&interface_id);
                }
                self.event(XpsServerEvent::InterfaceReleased {
                    channel_id,
                    interface_id,
                });
                Vec::new()
            }
            Ok((
                _,
                _,
                req @ (Request::PrinterPropsCallback { .. } | Request::DocPropsCallback { .. }),
            )) => {
                if interface_id == 0 {
                    return self.fail(channel_id, "callback request on the default interface");
                }
                self.event(XpsServerEvent::Callback {
                    channel_id,
                    interface_id,
                    message_id,
                    request: req,
                });
                // 3.3.5.2.3.1.4, 3.3.5.2.3.2.4: the response is sent immediately.
                alloc::vec![
                    CallbackAck {
                        interface_id,
                        message_id,
                        reserved: 0,
                    }
                    .encode()
                ]
            }
            Ok(_) => self.fail(channel_id, "a server request arrived from the client"),
        }
    }
}

fn peek_header(data: &[u8]) -> Option<(u32, u32)> {
    let a = data.get(..4)?;
    let b = data.get(4..8)?;
    Some((
        u32::from_le_bytes([a[0], a[1], a[2], a[3]]),
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
    ))
}

impl DvcServerHandler for ChannelHandler {
    fn open(&mut self, channel_id: u32) -> Vec<Vec<u8>> {
        let Ok(mut d) = self.inner.try_borrow_mut() else {
            return Vec::new();
        };
        d.chans.insert(
            channel_id,
            Chan {
                kind: self.kind,
                printer_id: self.printer_id,
                pending: BTreeMap::new(),
                callbacks: BTreeMap::new(),
                init_sent: false,
                ready: false,
                outgoing: VecDeque::new(),
                failed: false,
            },
        );
        d.event(XpsServerEvent::ChannelOpened {
            channel_id,
            kind: self.kind,
            printer_id: self.printer_id,
        });
        Vec::new()
    }

    fn message(&mut self, channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        let Ok(mut d) = self.inner.try_borrow_mut() else {
            return Vec::new();
        };
        d.message(channel_id, data)
    }

    fn close(&mut self, channel_id: u32) {
        let Ok(mut d) = self.inner.try_borrow_mut() else {
            return;
        };
        d.chans.remove(&channel_id);
        d.event(XpsServerEvent::ChannelClosed { channel_id });
    }

    fn outgoing(&mut self, channel_id: u32) -> Vec<Vec<u8>> {
        let Ok(mut d) = self.inner.try_borrow_mut() else {
            return Vec::new();
        };
        d.chans
            .get_mut(&channel_id)
            .map(|c| c.outgoing.drain(..).collect())
            .unwrap_or_default()
    }

    fn close_requested(&mut self, channel_id: u32) -> bool {
        self.inner
            .try_borrow()
            .is_ok_and(|d| d.chans.get(&channel_id).is_some_and(|c| c.failed))
    }
}

impl Default for XpsServer {
    fn default() -> Self {
        Self::new()
    }
}

impl XpsServer {
    /// A server with the default limits.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(XpsServerLimits::default())
    }

    /// A server with the given limits.
    #[must_use]
    pub fn with_limits(limits: XpsServerLimits) -> Self {
        Self {
            inner: Rc::new(RefCell::new(Driver {
                limits,
                chans: BTreeMap::new(),
                events: VecDeque::new(),
            })),
        }
    }

    fn handler(
        &self,
        kind: XpsChannelKind,
        printer_id: u32,
    ) -> Result<Box<dyn DvcServerHandler>, XpsServerError> {
        let d = self
            .inner
            .try_borrow()
            .map_err(|_| XpsServerError::LimitExceeded("driver busy"))?;
        if d.chans.len() >= d.limits.max_channels {
            return Err(XpsServerError::LimitExceeded("channels"));
        }
        Ok(Box::new(ChannelHandler {
            inner: Rc::clone(&self.inner),
            kind,
            printer_id,
        }))
    }

    /// The handler for a channel under [`crate::rdpexps::TICKET_CHANNEL_NAME`], for the printer with
    /// `ClientPrinterId` `printer_id`.
    ///
    /// # Errors
    /// [`XpsServerError::LimitExceeded`] at [`XpsServerLimits::max_channels`] open channels.
    pub fn ticket_handler(
        &self,
        printer_id: u32,
    ) -> Result<Box<dyn DvcServerHandler>, XpsServerError> {
        self.handler(XpsChannelKind::Ticket, printer_id)
    }

    /// The handler for a channel under [`crate::rdpexps::DRIVER_CHANNEL_NAME`], for the printer with
    /// `ClientPrinterId` `printer_id`.
    ///
    /// # Errors
    /// As [`Self::ticket_handler`].
    pub fn driver_handler(
        &self,
        printer_id: u32,
    ) -> Result<Box<dyn DvcServerHandler>, XpsServerError> {
        self.handler(XpsChannelKind::Driver, printer_id)
    }

    /// Whether the channel is open.
    #[must_use]
    pub fn is_open(&self, channel_id: u32) -> bool {
        self.inner
            .try_borrow()
            .is_ok_and(|d| d.chans.get(&channel_id).is_some_and(|c| !c.failed))
    }

    /// Whether the channel's initialization (Initialize Printer or Bind Printer) was answered with success.
    #[must_use]
    pub fn is_ready(&self, channel_id: u32) -> bool {
        self.inner
            .try_borrow()
            .is_ok_and(|d| d.chans.get(&channel_id).is_some_and(|c| c.ready))
    }

    /// Requests outstanding on the channel.
    #[must_use]
    pub fn pending(&self, channel_id: u32) -> usize {
        self.inner
            .try_borrow()
            .ok()
            .and_then(|d| d.chans.get(&channel_id).map(|c| c.pending.len()))
            .unwrap_or(0)
    }

    /// The callback interfaces issued on the channel and not released.
    #[must_use]
    pub fn callbacks(&self, channel_id: u32) -> Vec<u32> {
        self.inner
            .try_borrow()
            .ok()
            .and_then(|d| {
                d.chans
                    .get(&channel_id)
                    .map(|c| c.callbacks.keys().copied().collect())
            })
            .unwrap_or_default()
    }

    /// An `InterfaceId` that is free on the channel, for the `Callback` field of an asynchronous dialog
    /// request: the lowest nonzero one not in use.
    #[must_use]
    pub fn new_callback_id(&self, channel_id: u32) -> Option<u32> {
        let d = self.inner.try_borrow().ok()?;
        let c = d.chans.get(&channel_id)?;
        (1..=u32::MAX).find(|i| !c.callbacks.contains_key(i))
    }

    /// Queue a request (a function the server sends on the channel's interface) and return its `MessageId`.
    /// The response arrives as an [`XpsServerEvent::Response`].
    ///
    /// # Errors
    /// [`XpsServerError::NoSuchChannel`], [`XpsServerError::NotAServerRequest`] for a request that belongs to the
    /// other interface, to the client, or is an interface query (3.1.5.2.1.1), [`XpsServerError::NotInitialized`]
    /// and [`XpsServerError::AlreadyInitialized`] for the order rules, [`XpsServerError::BadCallback`],
    /// [`XpsServerError::LimitExceeded`], or [`XpsServerError::Codec`] for a request that cannot be encoded. Nothing
    /// is queued on error.
    #[allow(clippy::too_many_lines)] // the order rules and the dialog registration, one match
    pub fn call(&self, channel_id: u32, request: Request) -> Result<u32, XpsServerError> {
        let mut d = self
            .inner
            .try_borrow_mut()
            .map_err(|_| XpsServerError::LimitExceeded("driver busy"))?;
        let strict = d.limits.strict_order;
        let max_pending = d.limits.max_pending;
        let max_callbacks = d.limits.max_callbacks;
        let c = d
            .chans
            .get_mut(&channel_id)
            .ok_or(XpsServerError::NoSuchChannel)?;
        if c.failed {
            return Err(XpsServerError::NoSuchChannel);
        }
        let ticket = c.kind == XpsChannelKind::Ticket;
        let is_init = matches!(
            (&request, ticket),
            (Request::BindPrinter { .. }, true) | (Request::InitPrinter { .. }, false)
        );
        let on_ticket = matches!(
            request,
            Request::GetSupportedVersions { .. }
                | Request::BindPrinter { .. }
                | Request::QueryDevNs
                | Request::PrintTicketToDevmode { .. }
                | Request::DevmodeToPrintTicket { .. }
                | Request::PrintCaps
                | Request::PrintCapsFromPrintTicket { .. }
                | Request::ValidatePrintTicket { .. }
        );
        let on_driver = matches!(
            request,
            Request::InitPrinter { .. }
                | Request::GetAllDevCaps
                | Request::ConvertDevmode { .. }
                | Request::GetDeviceCap { .. }
                | Request::DocProperties { .. }
                | Request::AsyncPrinterProps { .. }
                | Request::CancelAsyncPrinterProps
                | Request::AsyncDocProps { .. }
                | Request::CancelAsyncDocProps
                | Request::MoveDocProperties { .. }
                | Request::GetDeviceAdjustment { .. }
        );
        // Only the requests of this channel's interface; no interface query (3.1.5.2.1.1), no callback request.
        if !(ticket && on_ticket || !ticket && on_driver) {
            return Err(XpsServerError::NotAServerRequest);
        }
        if is_init && c.init_sent {
            return Err(XpsServerError::AlreadyInitialized);
        }
        let versions_probe = matches!(request, Request::GetSupportedVersions { .. });
        if strict && !is_init && !versions_probe && !c.ready {
            return Err(XpsServerError::NotInitialized);
        }
        if strict && c.kind == XpsChannelKind::Driver && !is_init && !c.init_sent {
            return Err(XpsServerError::NotInitialized);
        }
        if c.pending.len() >= max_pending {
            return Err(XpsServerError::LimitExceeded("outstanding requests"));
        }
        let callback = match &request {
            Request::AsyncPrinterProps { callback, .. } => {
                Some((*callback, Interface::PrinterPropsCallback))
            }
            Request::AsyncDocProps { callback, .. } => {
                Some((*callback, Interface::DocPropsCallback))
            }
            _ => None,
        };
        if let Some((id, _)) = callback {
            if id == 0 || c.callbacks.contains_key(&id) {
                return Err(XpsServerError::BadCallback);
            }
            if c.callbacks.len() >= max_callbacks {
                return Err(XpsServerError::LimitExceeded("callback interfaces"));
            }
        }
        let kind = request
            .response_kind()
            .ok_or(XpsServerError::NotAServerRequest)?;
        let id = (0..=u32::MAX)
            .find(|i| !c.pending.contains_key(&(0, *i)))
            .unwrap_or(0);
        let bytes = request.encode(0, id)?;
        if let Some((cb, iface)) = callback {
            c.callbacks.insert(cb, iface);
        }
        if is_init {
            c.init_sent = true;
        }
        c.pending.insert((0, id), Outstanding { request, kind });
        c.outgoing.push_back(bytes);
        Ok(id)
    }

    /// Queue an Interface Release (2.2.2.2, 3.1.5.2.2.1) for a callback interface this server issued, once its
    /// requests have been answered. It is one way.
    ///
    /// # Errors
    /// [`XpsServerError::NoSuchChannel`], [`XpsServerError::NoSuchInterface`] for interface 0 or one not issued.
    pub fn release(&self, channel_id: u32, interface_id: u32) -> Result<(), XpsServerError> {
        let mut d = self
            .inner
            .try_borrow_mut()
            .map_err(|_| XpsServerError::LimitExceeded("driver busy"))?;
        let c = d
            .chans
            .get_mut(&channel_id)
            .ok_or(XpsServerError::NoSuchChannel)?;
        if interface_id == 0 || c.callbacks.remove(&interface_id).is_none() {
            return Err(XpsServerError::NoSuchInterface);
        }
        let bytes = Request::Release.encode(interface_id, 0)?;
        c.outgoing.push_back(bytes);
        Ok(())
    }

    /// Ask for the channel to be closed: the manager closes it at the next poll.
    ///
    /// # Errors
    /// [`XpsServerError::NoSuchChannel`].
    pub fn close_channel(&self, channel_id: u32) -> Result<(), XpsServerError> {
        let mut d = self
            .inner
            .try_borrow_mut()
            .map_err(|_| XpsServerError::LimitExceeded("driver busy"))?;
        let c = d
            .chans
            .get_mut(&channel_id)
            .ok_or(XpsServerError::NoSuchChannel)?;
        c.failed = true;
        Ok(())
    }

    /// What happened since the last call.
    #[must_use]
    pub fn take_events(&self) -> Vec<XpsServerEvent> {
        self.inner
            .try_borrow_mut()
            .map(|mut d| d.events.drain(..).collect())
            .unwrap_or_default()
    }

    /// The printer the channel is for.
    #[must_use]
    pub fn printer_of(&self, channel_id: u32) -> Option<u32> {
        self.inner
            .try_borrow()
            .ok()
            .and_then(|d| d.chans.get(&channel_id).map(|c| c.printer_id))
    }

    /// The set of channel ids open.
    #[must_use]
    pub fn channel_ids(&self) -> BTreeSet<u32> {
        self.inner
            .try_borrow()
            .map(|d| d.chans.keys().copied().collect())
            .unwrap_or_default()
    }
}
