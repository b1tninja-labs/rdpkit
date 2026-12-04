//! Audio input redirection, server side (MS-RDPEAI 3.3): a sans-I/O driver that is the counterpart of
//! [`crate::rdpeai::AudioInputClient`], as a [`DvcServerHandler`] over
//! [`crate::dvc_server::DvcServerManager`], for lab servers and test peers.
//!
//! The PDUs are those of [`crate::rdpeai`]. The server speaks first: when the channel opens the driver sends
//! the Version PDU (3.1.5.1, 3.3.5.1.1); the client's Version PDU is stored (3.3.5.1.2) and the Sound Formats PDU
//! goes out in answer (3.3.5.1.3); the client's Incoming Data and Sound Formats PDUs follow, and its list is the
//! final one (3.3.5.1.5). The caller then asks the client to open its capture device
//! ([`AudioInputServer::open_capture`], the Open PDU of 3.3.5.1.6) and may change the format
//! ([`AudioInputServer::change_format`], 3.3.5.3.1). Captured audio arrives as Data PDUs and goes to a
//! caller-supplied [`AudioInputConsumer`], tagged with the index and format it is encoded in (3.3.5.2.2): the
//! old format until the client's confirming Format Change PDU (3.3.5.3.1, 3.3.5.3.2).
//!
//! # Use
//!
//! Create the channel under [`crate::rdpeai::CHANNEL_NAME`] on the server manager with
//! [`AudioInputServer::handler`]; requests queue messages that
//! [`crate::dvc_server::DvcServerManager::poll`] collects, and the answers return through the handler as
//! [`Event`]s. A client that breaks the sequence, or sends something undecodable, is a violation: the driver
//! asks the manager to close the channel. Audio is private: neither `Debug` nor an event shows an octet of it.
//!
//! Choices the text does not make are in `docs/notes/rdpeai-server.md`; nothing was run against a live Windows
//! client. The driver is single-threaded (`Rc`); a method that finds the driver borrowed returns an error.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::any::Any;
use core::cell::RefCell;

use crate::Error;
use crate::dvc_server::DvcServerHandler;
use crate::rdpeai::{Formats, MAX_DATA, MAX_FORMATS, MAX_VERSION, Open, Pdu, Samples};
use crate::rdpsnd::AudioFormat;

/// The application that receives the audio the client captured. The crate decodes no codec: `data` is the opaque
/// octets of `format`.
pub trait AudioInputConsumer {
    /// A Data PDU arrived while the capture device is open; `format_index` is an index into
    /// [`AudioInputServer::agreed_formats`] and `format` the entry it names.
    fn audio(&mut self, format_index: u32, format: &AudioFormat, data: &[u8]);
}

/// Bounds for an [`AudioInputServer`]; the specification states none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioInputServerLimits {
    /// Most formats on either list.
    pub max_formats: usize,
    /// Largest Data PDU accepted, in audio octets.
    pub max_data: usize,
    /// Most queued messages.
    pub max_outgoing: usize,
    /// Most queued events (the oldest are dropped).
    pub max_events: usize,
}

impl Default for AudioInputServerLimits {
    fn default() -> Self {
        Self {
            max_formats: 256,
            max_data: MAX_DATA,
            max_outgoing: 64,
            max_events: 256,
        }
    }
}

/// Something the driver saw. No variant carries audio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The client's Version PDU arrived (stored, 3.3.5.1.2).
    ClientVersion(u32),
    /// The client's Sound Formats PDU arrived; the value is the number of formats in the final list.
    FormatsAgreed(usize),
    /// The client opened its capture device; the value is the index of the initial format.
    Opened(u32),
    /// The client replied to an Open PDU with this error `HRESULT`; it sends no audio, and the server MAY send
    /// another Open PDU (3.3.5.1.8).
    OpenFailed(u32),
    /// The client confirmed a format change (3.3.5.3.2); the value is the new current index.
    FormatChanged(u32),
    /// A Format Change PDU the server did not ask for, ignored.
    FormatChangeIgnored(u32),
    /// A Data PDU arrived without a preceding Incoming Data PDU (it is delivered all the same).
    DataWithoutIncoming,
    /// A Data PDU arrived while the capture device was not open, and was dropped.
    DataDropped,
    /// The channel closed; the state is reset.
    Closed,
    /// The client broke the sequence or sent something undecodable; the channel is to be closed.
    Violation(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// The channel is not open.
    Closed,
    /// The server's Version PDU went out; the client's is awaited.
    AwaitVersion,
    /// The server's Sound Formats PDU went out; the client's is awaited.
    AwaitFormats,
    Ready,
}

struct Core {
    max_version: u32,
    formats: Vec<AudioFormat>,
    limits: AudioInputServerLimits,
    consumer: Box<dyn AudioInputConsumer>,
    phase: Phase,
    client_version: Option<u32>,
    agreed: Vec<AudioFormat>,
    /// The `initialFormat` of an Open PDU awaiting its reply.
    opening: Option<u32>,
    opened: bool,
    current: Option<u32>,
    /// A Format Change PDU the server sent and the client has not confirmed.
    pending_change: Option<u32>,
    incoming: bool,
    failed: bool,
    channel: Option<u32>,
    out: VecDeque<Vec<u8>>,
    events: VecDeque<Event>,
}

fn enc(pdu: &Pdu) -> Vec<u8> {
    pdu.encode().unwrap_or_default()
}

/// Whether an `HRESULT` is a success code (the severity bit is clear, MS-ERREF 2.1.1; the table was not read
/// here).
fn hresult_ok(r: u32) -> bool {
    r & 0x8000_0000 == 0
}

impl Core {
    fn event(&mut self, e: Event) {
        if self.events.len() >= self.limits.max_events {
            self.events.pop_front();
        }
        self.events.push_back(e);
    }

    fn violation(&mut self, why: &'static str) {
        self.event(Event::Violation(why));
        self.failed = true;
        self.opened = false;
        self.opening = None;
    }

    fn reset(&mut self) {
        self.phase = Phase::Closed;
        self.client_version = None;
        self.agreed.clear();
        self.opening = None;
        self.opened = false;
        self.current = None;
        self.pending_change = None;
        self.incoming = false;
        self.failed = false;
        self.channel = None;
        self.out.clear();
    }

    fn message(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        if self.failed {
            return Vec::new();
        }
        let Ok(pdu) = Pdu::decode(data) else {
            self.violation("undecodable PDU");
            return Vec::new();
        };
        match (self.phase, pdu) {
            (Phase::AwaitVersion, Pdu::Version(v)) => {
                if v == 0 {
                    self.violation("version 0");
                    return Vec::new();
                }
                self.client_version = Some(v);
                self.event(Event::ClientVersion(v));
                self.phase = Phase::AwaitFormats;
                // 3.3.5.1.3: the Sound Formats PDU follows the client's Version PDU.
                alloc::vec![enc(&Pdu::Formats(Formats::for_server(
                    self.formats.clone()
                )))]
            }
            // 3.3.5.1.4: the Incoming Data PDU announces the Sound Formats PDU; diagnostic only.
            (Phase::AwaitFormats, Pdu::DataIncoming) => Vec::new(),
            (Phase::AwaitFormats, Pdu::Formats(f)) => {
                if f.formats.len() > self.limits.max_formats {
                    self.violation("too many formats");
                    return Vec::new();
                }
                // 3.3.5.1.5: the client's list is the final list.
                self.event(Event::FormatsAgreed(f.formats.len()));
                self.agreed = f.formats;
                self.phase = Phase::Ready;
                Vec::new()
            }
            (Phase::Ready, Pdu::DataIncoming) => {
                self.incoming = true;
                Vec::new()
            }
            (Phase::Ready, Pdu::Data(d)) => {
                self.data(&d);
                Vec::new()
            }
            (Phase::Ready, Pdu::FormatChange(n)) => {
                self.format_change(n);
                Vec::new()
            }
            (Phase::Ready, Pdu::OpenReply(r)) => {
                self.open_reply(r);
                Vec::new()
            }
            _ => {
                self.violation("a PDU out of sequence, or one the client does not send");
                Vec::new()
            }
        }
    }

    fn data(&mut self, d: &Samples) {
        let was_incoming = core::mem::take(&mut self.incoming);
        let (true, Some(index)) = (self.opened, self.current) else {
            self.event(Event::DataDropped);
            return;
        };
        let Some(format) = usize::try_from(index)
            .ok()
            .and_then(|i| self.agreed.get(i))
            .cloned()
        else {
            self.event(Event::DataDropped);
            return;
        };
        if d.0.len() > self.limits.max_data {
            self.event(Event::DataDropped);
            return;
        }
        if !was_incoming {
            self.event(Event::DataWithoutIncoming);
        }
        self.consumer.audio(index, &format, &d.0);
    }

    fn format_change(&mut self, n: u32) {
        // The confirmation of a change the server sent (3.3.5.3.2), or of the initial format an Open PDU named
        // (3.3.5.1.7).
        if self.pending_change == Some(n) {
            self.pending_change = None;
        } else if self.opening != Some(n) {
            self.event(Event::FormatChangeIgnored(n));
            return;
        }
        self.current = Some(n);
        self.event(Event::FormatChanged(n));
    }

    fn open_reply(&mut self, r: u32) {
        let Some(initial) = self.opening.take() else {
            self.violation("an Open Reply with no Open PDU outstanding");
            return;
        };
        if hresult_ok(r) {
            // The client confirms the initial format before the reply (3.3.5.1.7); if it did not, the
            // initial format of the Open PDU is the current one.
            self.current.get_or_insert(initial);
            self.opened = true;
            self.event(Event::Opened(initial));
        } else {
            self.opened = false;
            self.current = None;
            self.event(Event::OpenFailed(r));
        }
    }
}

struct Handler {
    inner: Rc<RefCell<Core>>,
}

impl DvcServerHandler for Handler {
    fn open(&mut self, channel_id: u32) -> Vec<Vec<u8>> {
        let Ok(mut c) = self.inner.try_borrow_mut() else {
            return Vec::new();
        };
        c.reset();
        c.channel = Some(channel_id);
        c.phase = Phase::AwaitVersion;
        // 3.1.5.1: the first PDU is always the Version PDU.
        alloc::vec![enc(&Pdu::Version(c.max_version))]
    }

    fn message(&mut self, _channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        self.inner
            .try_borrow_mut()
            .map(|mut c| c.message(data))
            .unwrap_or_default()
    }

    fn close(&mut self, _channel_id: u32) {
        if let Ok(mut c) = self.inner.try_borrow_mut() {
            c.reset();
            c.event(Event::Closed);
        }
    }

    fn outgoing(&mut self, _channel_id: u32) -> Vec<Vec<u8>> {
        self.inner
            .try_borrow_mut()
            .map(|mut c| c.out.drain(..).collect())
            .unwrap_or_default()
    }

    fn close_requested(&mut self, _channel_id: u32) -> bool {
        self.inner.try_borrow().is_ok_and(|c| c.failed)
    }

    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn Any> {
        Some(self)
    }
}

/// The audio input server: the handler for the `AUDIO_INPUT` channel and the requests.
///
/// Clones share one driver.
#[derive(Clone)]
pub struct AudioInputServer {
    inner: Rc<RefCell<Core>>,
}

impl core::fmt::Debug for AudioInputServer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.inner.try_borrow() {
            Ok(c) => f
                .debug_struct("AudioInputServer")
                .field("phase", &c.phase)
                .field("opened", &c.opened)
                .finish_non_exhaustive(),
            Err(_) => f.write_str("AudioInputServer { busy }"),
        }
    }
}

impl AudioInputServer {
    /// A server that advertises `max_version` (1 or [`MAX_VERSION`]) and offers `formats` (in its order of
    /// preference), handing audio to `consumer`, with default limits.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a version outside 1 to [`MAX_VERSION`]; [`Error::TooLong`] for a list the
    /// Sound Formats PDU cannot carry.
    pub fn new(
        max_version: u32,
        formats: Vec<AudioFormat>,
        consumer: Box<dyn AudioInputConsumer>,
    ) -> Result<Self, Error> {
        Self::with_limits(
            max_version,
            formats,
            consumer,
            AudioInputServerLimits::default(),
        )
    }

    /// As [`Self::new`] with explicit limits.
    ///
    /// # Errors
    /// As [`Self::new`], and [`Error::TooLong`] for a list above [`AudioInputServerLimits::max_formats`].
    pub fn with_limits(
        max_version: u32,
        formats: Vec<AudioFormat>,
        consumer: Box<dyn AudioInputConsumer>,
        limits: AudioInputServerLimits,
    ) -> Result<Self, Error> {
        if !(1..=MAX_VERSION).contains(&max_version) {
            return Err(Error::Invalid("version"));
        }
        if formats.len() > limits.max_formats.min(MAX_FORMATS) {
            return Err(Error::TooLong("formats"));
        }
        Pdu::Formats(Formats::for_server(formats.clone())).encode()?;
        Ok(Self {
            inner: Rc::new(RefCell::new(Core {
                max_version,
                formats,
                limits,
                consumer,
                phase: Phase::Closed,
                client_version: None,
                agreed: Vec::new(),
                opening: None,
                opened: false,
                current: None,
                pending_change: None,
                incoming: false,
                failed: false,
                channel: None,
                out: VecDeque::new(),
                events: VecDeque::new(),
            })),
        })
    }

    /// The handler for [`crate::dvc_server::DvcServerManager::create_channel`], under
    /// [`crate::rdpeai::CHANNEL_NAME`]. Opening the channel sends the Version PDU.
    #[must_use]
    pub fn handler(&self) -> Box<dyn DvcServerHandler> {
        Box::new(Handler {
            inner: Rc::clone(&self.inner),
        })
    }

    /// Queue an Open PDU (3.3.5.1.6): the client is to open its capture device, encode the audio in
    /// `initial_format` (an index into [`Self::agreed_formats`]) and send `frames_per_packet` frames in each
    /// Data PDU; `capture_format` is the format it SHOULD capture in (3.2.5.1.6). Another Open PDU is allowed
    /// after an error reply (3.3.5.1.8) and, as a restart, while the device is open.
    ///
    /// # Errors
    /// [`Error::Invalid`] before the format exchange ended, while an Open PDU awaits its reply, for an index
    /// outside the agreed list, zero frames, an invalid `WAVE_FORMAT_EXTENSIBLE` capture format, or a busy
    /// driver; [`Error::TooLong`] when the queue is full.
    pub fn open_capture(
        &self,
        frames_per_packet: u32,
        initial_format: u32,
        capture_format: AudioFormat,
    ) -> Result<(), Error> {
        let mut c = self
            .inner
            .try_borrow_mut()
            .map_err(|_| Error::Invalid("driver busy"))?;
        if c.phase != Phase::Ready || c.failed {
            return Err(Error::Invalid("format exchange not finished"));
        }
        if c.opening.is_some() {
            return Err(Error::Invalid("an Open PDU awaits its reply"));
        }
        let in_list = usize::try_from(initial_format).is_ok_and(|i| i < c.agreed.len());
        if !in_list || frames_per_packet == 0 {
            return Err(Error::Invalid("initial format or frames per packet"));
        }
        let open = Open {
            frames_per_packet,
            initial_format,
            capture_format,
        };
        open.extensible()?;
        if c.out.len() >= c.limits.max_outgoing {
            return Err(Error::TooLong("outgoing queue"));
        }
        let bytes = Pdu::Open(open).encode()?;
        c.opening = Some(initial_format);
        // A restart: the client releases the device before it opens it again.
        c.opened = false;
        c.current = None;
        c.pending_change = None;
        c.incoming = false;
        c.out.push_back(bytes);
        Ok(())
    }

    /// Queue a Format Change PDU (3.3.5.3.1) naming an index of the agreed list. Audio keeps being decoded in
    /// the old format until the client confirms.
    ///
    /// Whether the original format was AAC, which the text treats specially for a client that advertised
    /// version 1, is not checked (the format tags were not read).
    ///
    /// # Errors
    /// [`Error::Invalid`] unless the capture device is open and no change awaits its confirmation, or for an
    /// index outside the agreed list; [`Error::TooLong`] when the queue is full.
    pub fn change_format(&self, new_format: u32) -> Result<(), Error> {
        let mut c = self
            .inner
            .try_borrow_mut()
            .map_err(|_| Error::Invalid("driver busy"))?;
        if !c.opened || c.failed {
            return Err(Error::Invalid("capture device not open"));
        }
        if c.pending_change.is_some() {
            return Err(Error::Invalid("a format change awaits its confirmation"));
        }
        if usize::try_from(new_format).map_or(true, |i| i >= c.agreed.len()) {
            return Err(Error::Invalid("format index"));
        }
        if c.out.len() >= c.limits.max_outgoing {
            return Err(Error::TooLong("outgoing queue"));
        }
        let bytes = enc(&Pdu::FormatChange(new_format));
        c.pending_change = Some(new_format);
        c.out.push_back(bytes);
        Ok(())
    }

    /// The final format list: the client's, empty before the exchange.
    #[must_use]
    pub fn agreed_formats(&self) -> Vec<AudioFormat> {
        self.inner
            .try_borrow()
            .map(|c| c.agreed.clone())
            .unwrap_or_default()
    }

    /// The version the client advertised.
    #[must_use]
    pub fn client_version(&self) -> Option<u32> {
        self.inner.try_borrow().ok()?.client_version
    }

    /// The index of the format audio is currently encoded in.
    #[must_use]
    pub fn current_format(&self) -> Option<u32> {
        self.inner.try_borrow().ok()?.current
    }

    /// Whether the client's capture device is open (a successful Open Reply).
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.inner.try_borrow().is_ok_and(|c| c.opened)
    }

    /// Whether the format exchange ended and Open PDUs may be sent.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.inner
            .try_borrow()
            .is_ok_and(|c| c.phase == Phase::Ready && !c.failed)
    }

    /// Whether the client broke the sequence and the channel is to be closed.
    #[must_use]
    pub fn is_failed(&self) -> bool {
        self.inner.try_borrow().is_ok_and(|c| c.failed)
    }

    /// The id of the open channel.
    #[must_use]
    pub fn channel_id(&self) -> Option<u32> {
        self.inner.try_borrow().ok()?.channel
    }

    /// Drain the event queue.
    #[must_use]
    pub fn take_events(&self) -> Vec<Event> {
        self.inner
            .try_borrow_mut()
            .map(|mut c| c.events.drain(..).collect())
            .unwrap_or_default()
    }
}
