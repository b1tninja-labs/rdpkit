//! Virtual channel echo (MS-RDPEECO): the `ECHO` dynamic channel and a sans-I/O client driver over
//! [`crate::dvc_manager`].
//!
//! The protocol has two messages and no header (2.2): the server sends an `ECHO_REQUEST_PDU`, a
//! variable-length array of octets, and the client answers with an `ECHO_RESPONSE_PDU` carrying
//! the same octets (3.2.5.1 saves them in the Echo Byte Stream store, 3.2.5.2 sends them). The
//! channel name is `ECHO` (2.1); the client accepts the server's create request and there is
//! nothing to negotiate (3.2.3 "None"). The client sends nothing on its own.
//!
//! [`EchoClient`] answers every request with its octets and keeps counts and the length of the
//! last one; it never keeps the octets themselves beyond the reply, so a `Debug` print cannot show
//! them. The specification states no bound; a request longer than [`EchoLimits::max_request`] is
//! not echoed (an [`Event::Rejected`]) and the channel is closed after
//! [`EchoLimits::max_rejections`] of them. Those bounds are chosen.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;

use crate::dvc_manager::DvcHandler;

/// Name of the dynamic channel (2.1), without its NUL.
pub const CHANNEL_NAME: &[u8] = b"ECHO";

/// Bounds on the driver. The specification states none; all are chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EchoLimits {
    /// Longest request echoed, in octets.
    pub max_request: usize,
    /// Most events held (the oldest is dropped).
    pub max_events: usize,
    /// Requests that may be refused before the channel is closed.
    pub max_rejections: u32,
}

impl Default for EchoLimits {
    fn default() -> Self {
        Self {
            max_request: 1 << 20,
            max_events: 256,
            max_rejections: 16,
        }
    }
}

/// Something the driver did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// A request of this many octets was echoed.
    Echoed(usize),
    /// A request longer than the limit was not echoed.
    Rejected(usize),
}

struct Store {
    limits: EchoLimits,
    channel: Option<u32>,
    echoed: u64,
    echoed_octets: u64,
    last_len: Option<usize>,
    rejections: u32,
    events: VecDeque<Event>,
}

impl Store {
    fn push(&mut self, e: Event) {
        if self.events.len() >= self.limits.max_events {
            self.events.pop_front();
        }
        self.events.push_back(e);
    }
}

struct Handler {
    inner: Rc<RefCell<Store>>,
}

impl DvcHandler for Handler {
    fn open(&mut self, channel_id: u32, _priority: u8) -> bool {
        let Ok(mut s) = self.inner.try_borrow_mut() else {
            return false;
        };
        if s.channel.is_some() {
            return false;
        }
        s.channel = Some(channel_id);
        s.rejections = 0;
        true
    }

    fn message(&mut self, _channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        let Ok(mut s) = self.inner.try_borrow_mut() else {
            return Vec::new();
        };
        if data.len() > s.limits.max_request {
            s.rejections = s.rejections.saturating_add(1);
            s.push(Event::Rejected(data.len()));
            return Vec::new();
        }
        s.echoed += 1;
        s.echoed_octets += data.len() as u64;
        s.last_len = Some(data.len());
        s.push(Event::Echoed(data.len()));
        alloc::vec![data.to_vec()]
    }

    fn closed(&mut self, _channel_id: u32) {
        if let Ok(mut s) = self.inner.try_borrow_mut() {
            s.channel = None;
        }
    }

    fn close_requested(&mut self, _channel_id: u32) -> bool {
        self.inner
            .try_borrow()
            .is_ok_and(|s| s.rejections >= s.limits.max_rejections)
    }
}

/// The client end of the echo channel.
pub struct EchoClient {
    inner: Rc<RefCell<Store>>,
}

impl core::fmt::Debug for EchoClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EchoClient")
            .field("echoed", &self.echoed())
            .finish_non_exhaustive()
    }
}

impl Default for EchoClient {
    fn default() -> Self {
        Self::new()
    }
}

impl EchoClient {
    /// A client with the default limits.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(EchoLimits::default())
    }

    /// A client with explicit limits.
    #[must_use]
    pub fn with_limits(limits: EchoLimits) -> Self {
        Self {
            inner: Rc::new(RefCell::new(Store {
                limits,
                channel: None,
                echoed: 0,
                echoed_octets: 0,
                last_len: None,
                rejections: 0,
                events: VecDeque::new(),
            })),
        }
    }

    /// The handler to register under [`CHANNEL_NAME`].
    #[must_use]
    pub fn handler(&self) -> Box<dyn DvcHandler> {
        Box::new(Handler {
            inner: Rc::clone(&self.inner),
        })
    }

    /// The id of the open channel.
    #[must_use]
    pub fn channel_id(&self) -> Option<u32> {
        self.inner.try_borrow().ok()?.channel
    }

    /// Requests echoed so far.
    #[must_use]
    pub fn echoed(&self) -> u64 {
        self.inner.try_borrow().map_or(0, |s| s.echoed)
    }

    /// Octets echoed so far.
    #[must_use]
    pub fn echoed_octets(&self) -> u64 {
        self.inner.try_borrow().map_or(0, |s| s.echoed_octets)
    }

    /// The length of the most recent request echoed.
    #[must_use]
    pub fn last_len(&self) -> Option<usize> {
        self.inner.try_borrow().ok()?.last_len
    }

    /// Drain the event queue.
    #[must_use]
    pub fn take_events(&self) -> Vec<Event> {
        self.inner
            .try_borrow_mut()
            .map(|mut s| s.events.drain(..).collect())
            .unwrap_or_default()
    }
}
