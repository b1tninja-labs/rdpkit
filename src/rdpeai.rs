//! Audio input redirection (MS-RDPEAI): the `SNDIN_PDU` messages of the `AUDIO_INPUT` dynamic
//! channel, and a sans-I/O client driver over [`crate::dvc_manager`].
//!
//! Layouts: 2.2.1 (`SNDIN_PDU` header), 2.2.2.1 (Version), 2.2.2.2 (Sound Formats, whose
//! `AUDIO_FORMAT` elements are those of MS-RDPEA 2.2.2.1.1 and are the [`AudioFormat`] of
//! [`crate::rdpsnd`]), 2.2.2.3 and 2.2.2.3.1 (Open and `WAVEFORMAT_EXTENSIBLE`), 2.2.2.4 (Open
//! Reply), 2.2.3.1 and 2.2.3.2 (Incoming Data and Data) and 2.2.4.1 (Format Change). The
//! annotated dumps of section 4 are the test vectors. All integers are little-endian.
//!
//! Audio octets are opaque: the crate captures nothing and decodes no codec. A decoder reads the
//! message exactly, with two exceptions the text states: the `ExtraData` after the formats of a
//! Sound Formats PDU is carried and ignored, and the `Data` of a Data PDU is whatever follows the
//! header.
//!
//! # The driver
//!
//! [`AudioInputClient`] serves the client end. The server opens the channel and sends the Version
//! PDU first (3.1.5.1); the driver answers each PDU as 3.2.5 asks: its own Version PDU, an
//! Incoming Data PDU and then its Sound Formats PDU (a subset of the server's list, in the
//! caller's order), a Format Change PDU and then the Open Reply for an Open PDU (the backend
//! decides the `HRESULT`), and a confirming Format Change PDU for a Format Change. Audio the
//! caller captures goes out as an Incoming Data PDU immediately followed by a Data PDU
//! ([`AudioInputClient::push_audio`]); the pairs wait in [`AudioInputClient::take_outgoing`].
//!
//! A [`DvcHandler`] cannot return an error, so a failure is an [`Event`], and a protocol
//! violation asks the manager to close the channel. Every size is bounded by
//! [`AudioInputLimits`]. Microphone audio is private: the `Debug` output of a Data PDU shows its
//! length and never its octets, and no event carries audio.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::fmt;

use crate::Error;
use crate::dvc_manager::DvcHandler;
use crate::rdpsnd::AudioFormat;

/// Name of the dynamic channel (2.1), without its NUL.
pub const CHANNEL_NAME: &[u8] = b"AUDIO_INPUT";
/// Highest protocol version this module advertises (2.2.2.1 lists versions 1 and 2).
pub const MAX_VERSION: u32 = 2;
/// `wFormatTag` that makes `ExtraFormatData` a `WAVEFORMAT_EXTENSIBLE` (2.2.2.3).
pub const WAVE_FORMAT_EXTENSIBLE: u16 = 0xFFFE;
/// `cbSize` of an extensible format (2.2.2.3).
pub const WAVEFORMAT_EXTENSIBLE_CB_SIZE: usize = 22;
/// `KSDATAFORMAT_SUBTYPE_PCM`, `{00000001-0000-0010-8000-00aa00389b71}`, in wire order
/// (2.2.2.3.1, 4.1.6).
pub const KSDATAFORMAT_SUBTYPE_PCM: [u8; 16] = [
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
];
/// The union of the speaker position flags of `dwChannelMask` (2.2.2.3.1).
pub const CHANNEL_MASK_ALL: u32 = 0x0003_FFFF;
/// `S_OK`, the Open Reply `Result` of a capture device that opened (4.1.8).
pub const S_OK: u32 = 0;
/// `E_FAIL`, sent when the backend refuses with a code that is not an error `HRESULT`
/// (MS-ERREF 2.1.1; the value is the one `dvc_manager` uses, the table was not read here).
pub const E_FAIL: u32 = 0x8000_4005;
/// `E_INVALIDARG`, sent when an Open PDU names a format that is not in the agreed list or asks
/// for more than the limits allow (value from MS-ERREF 2.1.1, unverified: the table was not read).
pub const E_INVALIDARG: u32 = 0x8007_0057;

/// `MessageId` values (2.2.1).
pub mod message_id {
    /// Version PDU.
    pub const VERSION: u8 = 0x01;
    /// Sound Formats PDU.
    pub const FORMATS: u8 = 0x02;
    /// Open PDU.
    pub const OPEN: u8 = 0x03;
    /// Open Reply PDU.
    pub const OPEN_REPLY: u8 = 0x04;
    /// Incoming Data PDU.
    pub const DATA_INCOMING: u8 = 0x05;
    /// Data PDU.
    pub const DATA: u8 = 0x06;
    /// Format Change PDU.
    pub const FORMAT_CHANGE: u8 = 0x07;
}

/// Most formats a Sound Formats PDU may hold on decode or encode (chosen; the specification
/// states no bound).
pub const MAX_FORMATS: usize = 1024;
/// Most audio octets a Data PDU may carry on decode or encode (chosen).
pub const MAX_DATA: usize = 1 << 20;

/// Audio octets, opaque. `Debug` prints the length only.
#[derive(Clone, PartialEq, Eq)]
pub struct Samples(pub Vec<u8>);

impl fmt::Debug for Samples {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Samples({} octets)", self.0.len())
    }
}

/// The `WAVEFORMAT_EXTENSIBLE` structure of 2.2.2.3.1, 22 octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaveFormatExtensible {
    /// `wValidBitsPerSample` or `wSamplesPerBlock`, depending on the format.
    pub valid_bits_or_samples_per_block: u16,
    /// `dwChannelMask`, a combination of the speaker position flags.
    pub channel_mask: u32,
    /// `SubFormat`, a GUID in wire order.
    pub sub_format: [u8; 16],
}

impl WaveFormatExtensible {
    /// Decode the 22 octets.
    ///
    /// # Errors
    /// [`Error::Invalid`] when the length is not 22, `dwChannelMask` holds a bit that is not a
    /// speaker position, or `SubFormat` is not `KSDATAFORMAT_SUBTYPE_PCM`.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        if buf.len() != WAVEFORMAT_EXTENSIBLE_CB_SIZE {
            return Err(Error::Invalid("WAVEFORMAT_EXTENSIBLE length"));
        }
        let mut sub_format = [0u8; 16];
        sub_format.copy_from_slice(&buf[6..22]);
        let channel_mask = u32::from_le_bytes([buf[2], buf[3], buf[4], buf[5]]);
        if channel_mask & !CHANNEL_MASK_ALL != 0 {
            return Err(Error::Invalid("dwChannelMask"));
        }
        if sub_format != KSDATAFORMAT_SUBTYPE_PCM {
            return Err(Error::Invalid("SubFormat"));
        }
        Ok(Self {
            valid_bits_or_samples_per_block: u16::from_le_bytes([buf[0], buf[1]]),
            channel_mask,
            sub_format,
        })
    }

    /// The 22 octets.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(WAVEFORMAT_EXTENSIBLE_CB_SIZE);
        out.extend_from_slice(&self.valid_bits_or_samples_per_block.to_le_bytes());
        out.extend_from_slice(&self.channel_mask.to_le_bytes());
        out.extend_from_slice(&self.sub_format);
        out
    }
}

/// The Open PDU (2.2.2.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Open {
    /// `FramesPerPacket`: audio frames the client sends in each Data PDU.
    pub frames_per_packet: u32,
    /// `initialFormat`: an index into the agreed format list.
    pub initial_format: u32,
    /// The format to capture from the device: `wFormatTag` to `ExtraFormatData`.
    pub capture_format: AudioFormat,
}

impl Open {
    /// The extensible structure inside `capture_format`, when `wFormatTag` is
    /// `WAVE_FORMAT_EXTENSIBLE`; `Ok(None)` for any other tag.
    ///
    /// # Errors
    /// As [`WaveFormatExtensible::decode`], and [`Error::Invalid`] when `wValidBitsPerSample` of
    /// a PCM-like format exceeds `wBitsPerSample` (2.2.2.3.1).
    pub fn extensible(&self) -> Result<Option<WaveFormatExtensible>, Error> {
        if self.capture_format.format_tag != WAVE_FORMAT_EXTENSIBLE {
            return Ok(None);
        }
        let w = WaveFormatExtensible::decode(&self.capture_format.extra)?;
        if w.valid_bits_or_samples_per_block > self.capture_format.bits_per_sample {
            return Err(Error::Invalid("wValidBitsPerSample"));
        }
        Ok(Some(w))
    }

    /// The size of audio data in a Data PDU: `nChannels` times 2 times `FramesPerPacket`
    /// (2.2.2.3), or `None` on overflow. Whether a client must hold to it for a format that is
    /// not 16-bit PCM is unverified; the driver does not enforce it.
    #[must_use]
    pub fn expected_packet_len(&self) -> Option<usize> {
        usize::from(self.capture_format.channels)
            .checked_mul(2)?
            .checked_mul(usize::try_from(self.frames_per_packet).ok()?)
    }
}

/// The Sound Formats PDU (2.2.2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Formats {
    /// `cbSizeFormatsPacket`: arbitrary from the server (4.1.3 shows 0x80000000); from the
    /// client the size of the whole PDU without `ExtraData`.
    pub cb_size_formats_packet: u32,
    /// `SoundFormats`; `NumFormats` is its length.
    pub formats: Vec<AudioFormat>,
    /// `ExtraData`, ignored by the recipient.
    pub extra_data: Vec<u8>,
}

impl Formats {
    /// A PDU as the client sends it: `cbSizeFormatsPacket` computed, no `ExtraData`.
    ///
    /// # Errors
    /// [`Error::TooLong`] for more than [`MAX_FORMATS`] formats or a format whose extra data does
    /// not fit `cbSize`.
    pub fn for_client(formats: Vec<AudioFormat>) -> Result<Self, Error> {
        let mut f = Self {
            cb_size_formats_packet: 0,
            formats,
            extra_data: Vec::new(),
        };
        let len = f.encoded_len()?;
        f.cb_size_formats_packet = u32::try_from(len).map_err(|_| Error::TooLong("formats"))?;
        Ok(f)
    }

    /// A PDU as the server sends it: `cbSizeFormatsPacket` is arbitrary, zero here.
    #[must_use]
    pub fn for_server(formats: Vec<AudioFormat>) -> Self {
        Self {
            cb_size_formats_packet: 0,
            formats,
            extra_data: Vec::new(),
        }
    }

    fn encoded_len(&self) -> Result<usize, Error> {
        if self.formats.len() > MAX_FORMATS {
            return Err(Error::TooLong("formats"));
        }
        let mut n = 9usize;
        for f in &self.formats {
            if f.extra.len() > usize::from(u16::MAX) {
                return Err(Error::TooLong("cbSize"));
            }
            n += AudioFormat::FIXED_LEN + f.extra.len();
        }
        Ok(n)
    }
}

/// One message of the channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pdu {
    /// Version PDU (2.2.2.1): the version the sender supports.
    Version(u32),
    /// Sound Formats PDU (2.2.2.2).
    Formats(Formats),
    /// Open PDU (2.2.2.3).
    Open(Open),
    /// Open Reply PDU (2.2.2.4): an `HRESULT`.
    OpenReply(u32),
    /// Incoming Data PDU (2.2.3.1): header only.
    DataIncoming,
    /// Data PDU (2.2.3.2): audio octets in the current format.
    Data(Samples),
    /// Format Change PDU (2.2.4.1): an index into the agreed list.
    FormatChange(u32),
}

fn rd_u32(b: &[u8], o: usize) -> Result<u32, Error> {
    b.get(o..o + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or(Error::Truncated)
}

fn exact(buf: &[u8], len: usize) -> Result<(), Error> {
    match buf.len().cmp(&len) {
        core::cmp::Ordering::Less => Err(Error::Truncated),
        core::cmp::Ordering::Equal => Ok(()),
        core::cmp::Ordering::Greater => Err(Error::Invalid("octets after the last field")),
    }
}

impl Pdu {
    /// Decode one message (one reassembled dynamic channel message).
    ///
    /// # Errors
    /// [`Error::Truncated`] or [`Error::Invalid`] for a message the layout does not allow: an
    /// unknown `MessageId`, a fixed-size message with octets after its last field, more than
    /// [`MAX_FORMATS`] formats, an extensible format whose `cbSize` is not 22, more than
    /// [`MAX_DATA`] audio octets.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let (&id, body) = buf.split_first().ok_or(Error::Truncated)?;
        match id {
            message_id::VERSION => {
                exact(body, 4)?;
                Ok(Self::Version(rd_u32(body, 0)?))
            }
            message_id::FORMATS => Self::decode_formats(body),
            message_id::OPEN => {
                let frames_per_packet = rd_u32(body, 0)?;
                let initial_format = rd_u32(body, 4)?;
                let (capture_format, rest) = AudioFormat::decode(&body[8..])?;
                if !rest.is_empty() {
                    return Err(Error::Invalid("octets after the last field"));
                }
                if capture_format.format_tag == WAVE_FORMAT_EXTENSIBLE
                    && capture_format.extra.len() != WAVEFORMAT_EXTENSIBLE_CB_SIZE
                {
                    return Err(Error::Invalid("cbSize of an extensible format"));
                }
                Ok(Self::Open(Open {
                    frames_per_packet,
                    initial_format,
                    capture_format,
                }))
            }
            message_id::OPEN_REPLY => {
                exact(body, 4)?;
                Ok(Self::OpenReply(rd_u32(body, 0)?))
            }
            message_id::DATA_INCOMING => {
                exact(body, 0)?;
                Ok(Self::DataIncoming)
            }
            message_id::DATA => {
                if body.len() > MAX_DATA {
                    return Err(Error::TooLong("audio data"));
                }
                Ok(Self::Data(Samples(body.to_vec())))
            }
            message_id::FORMAT_CHANGE => {
                exact(body, 4)?;
                Ok(Self::FormatChange(rd_u32(body, 0)?))
            }
            _ => Err(Error::Invalid("MessageId")),
        }
    }

    fn decode_formats(body: &[u8]) -> Result<Self, Error> {
        let num = usize::try_from(rd_u32(body, 0)?).map_err(|_| Error::TooLong("NumFormats"))?;
        if num > MAX_FORMATS {
            return Err(Error::TooLong("NumFormats"));
        }
        let cb_size_formats_packet = rd_u32(body, 4)?;
        let mut rest = &body[8..];
        let mut formats = Vec::new();
        for _ in 0..num {
            let (f, r) = AudioFormat::decode(rest)?;
            formats.push(f);
            rest = r;
        }
        Ok(Self::Formats(Formats {
            cb_size_formats_packet,
            formats,
            extra_data: rest.to_vec(),
        }))
    }

    /// Encode the message.
    ///
    /// # Errors
    /// [`Error::TooLong`] for more than [`MAX_FORMATS`] formats, a format whose extra data does
    /// not fit `cbSize`, or more than [`MAX_DATA`] audio octets; [`Error::Invalid`] for an
    /// extensible capture format whose extra data is not 22 octets.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        match self {
            Self::Version(v) => {
                out.push(message_id::VERSION);
                out.extend_from_slice(&v.to_le_bytes());
            }
            Self::Formats(f) => {
                f.encoded_len()?;
                out.push(message_id::FORMATS);
                let n = u32::try_from(f.formats.len()).map_err(|_| Error::TooLong("formats"))?;
                out.extend_from_slice(&n.to_le_bytes());
                out.extend_from_slice(&f.cb_size_formats_packet.to_le_bytes());
                for fmt in &f.formats {
                    fmt.encode_into(&mut out)?;
                }
                out.extend_from_slice(&f.extra_data);
            }
            Self::Open(o) => {
                if o.capture_format.format_tag == WAVE_FORMAT_EXTENSIBLE
                    && o.capture_format.extra.len() != WAVEFORMAT_EXTENSIBLE_CB_SIZE
                {
                    return Err(Error::Invalid("cbSize of an extensible format"));
                }
                out.push(message_id::OPEN);
                out.extend_from_slice(&o.frames_per_packet.to_le_bytes());
                out.extend_from_slice(&o.initial_format.to_le_bytes());
                o.capture_format.encode_into(&mut out)?;
            }
            Self::OpenReply(r) => {
                out.push(message_id::OPEN_REPLY);
                out.extend_from_slice(&r.to_le_bytes());
            }
            Self::DataIncoming => out.push(message_id::DATA_INCOMING),
            Self::Data(d) => {
                if d.0.len() > MAX_DATA {
                    return Err(Error::TooLong("audio data"));
                }
                out.push(message_id::DATA);
                out.extend_from_slice(&d.0);
            }
            Self::FormatChange(n) => {
                out.push(message_id::FORMAT_CHANGE);
                out.extend_from_slice(&n.to_le_bytes());
            }
        }
        Ok(out)
    }
}

/// What the server asked the capture device to do (the Open PDU, with the agreed format it
/// selected).
#[derive(Debug, Clone, Copy)]
pub struct OpenRequest<'a> {
    /// `FramesPerPacket`.
    pub frames_per_packet: u32,
    /// `initialFormat`, an index into [`AudioInputClient::agreed_formats`].
    pub initial_format: u32,
    /// The agreed format at that index: how the audio is to be encoded.
    pub encode_format: &'a AudioFormat,
    /// The format the server asks the device to capture in (`SHOULD`, 3.2.5.1.6).
    pub capture_format: &'a AudioFormat,
}

/// The audio capture device behind the channel. The crate captures nothing; the caller does,
/// and delivers the encoded packets with [`AudioInputClient::push_audio`].
pub trait AudioInputBackend {
    /// Start recording. Return `Err(hresult)` to refuse; a code that is not an error `HRESULT`
    /// (first bit clear) is sent as [`E_FAIL`].
    ///
    /// # Errors
    /// The `HRESULT` for the Open Reply.
    fn open(&mut self, request: &OpenRequest<'_>) -> Result<(), u32>;
    /// Stop recording and release the device: the channel closed, the server opened again, or the
    /// driver failed.
    fn close(&mut self);
    /// The current format changed (a confirmed Format Change PDU).
    fn format_changed(&mut self, index: u32, format: &AudioFormat) {
        let _ = (index, format);
    }
}

/// Bounds on what the driver accepts and queues. The specification states none; all are chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioInputLimits {
    /// Most formats on either list.
    pub max_formats: usize,
    /// Largest `FramesPerPacket` an Open PDU may ask for (an Open above it is answered with
    /// [`E_INVALIDARG`]).
    pub max_frames_per_packet: u32,
    /// Largest audio packet [`AudioInputClient::push_audio`] accepts.
    pub max_packet: usize,
    /// Most queued messages (a packet is two).
    pub max_outgoing: usize,
    /// Most queued events (the oldest are dropped).
    pub max_events: usize,
}

impl Default for AudioInputLimits {
    fn default() -> Self {
        Self {
            max_formats: 256,
            max_frames_per_packet: 192_000,
            max_packet: MAX_DATA,
            max_outgoing: 64,
            max_events: 256,
        }
    }
}

/// Something the driver saw that the caller may want to know. No variant carries audio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The server's Version PDU arrived; the value is the version the server advertised.
    ServerVersion(u32),
    /// The format lists were exchanged; the value is the agreed count.
    FormatsAgreed(usize),
    /// The capture device opened; the value is the initial format index.
    Opened(u32),
    /// An Open PDU was answered with this error `HRESULT` without the device opening.
    OpenRefused(u32),
    /// The current format changed to this index.
    FormatChanged(u32),
    /// A Format Change PDU named an index outside the agreed list and was ignored.
    FormatChangeIgnored(u32),
    /// The capture device was closed (the channel closed, or a violation).
    Closed,
    /// The server broke the sequence or sent something undecodable; the channel is to be closed.
    Violation(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    AwaitVersion,
    AwaitFormats,
    Ready,
}

struct Driver {
    max_version: u32,
    supported: Vec<AudioFormat>,
    limits: AudioInputLimits,
    backend: Box<dyn AudioInputBackend>,
    phase: Phase,
    server_version: Option<u32>,
    agreed: Vec<AudioFormat>,
    current: Option<u32>,
    open: Option<Open>,
    channel: Option<u32>,
    failed: bool,
    outgoing: VecDeque<Vec<u8>>,
    events: VecDeque<Event>,
}

fn enc(pdu: &Pdu) -> Vec<u8> {
    // Every message built here is within the bounds `encode` checks.
    pdu.encode().unwrap_or_default()
}

impl Driver {
    fn push_event(&mut self, e: Event) {
        if self.events.len() >= self.limits.max_events {
            self.events.pop_front();
        }
        self.events.push_back(e);
    }

    fn violation(&mut self, what: &'static str) {
        self.push_event(Event::Violation(what));
        self.failed = true;
        self.stop_device();
    }

    fn stop_device(&mut self) {
        if self.open.take().is_some() {
            self.backend.close();
            self.push_event(Event::Closed);
        }
        self.current = None;
    }

    fn reset(&mut self) {
        self.stop_device();
        self.phase = Phase::AwaitVersion;
        self.server_version = None;
        self.agreed.clear();
        self.channel = None;
        self.failed = false;
        self.outgoing.clear();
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
            (Phase::AwaitVersion, Pdu::Version(v)) => self.on_version(v),
            (Phase::AwaitVersion, _) => {
                self.violation("the Version PDU must come first");
                Vec::new()
            }
            (Phase::AwaitFormats, Pdu::Formats(f)) => self.on_formats(&f),
            (Phase::AwaitFormats, _) => {
                self.violation("the Sound Formats PDU must follow the Version PDU");
                Vec::new()
            }
            (Phase::Ready, Pdu::Open(o)) => self.on_open(o),
            (Phase::Ready, Pdu::FormatChange(n)) => self.on_format_change(n),
            (Phase::Ready, _) => {
                self.violation("a PDU the server does not send, or sent twice");
                Vec::new()
            }
        }
    }

    fn on_version(&mut self, v: u32) -> Vec<Vec<u8>> {
        if v == 0 {
            self.violation("version 0");
            return Vec::new();
        }
        self.server_version = Some(v);
        self.phase = Phase::AwaitFormats;
        self.push_event(Event::ServerVersion(v));
        alloc::vec![enc(&Pdu::Version(self.max_version))]
    }

    fn on_formats(&mut self, f: &Formats) -> Vec<Vec<u8>> {
        if f.formats.len() > self.limits.max_formats {
            self.violation("too many formats");
            return Vec::new();
        }
        let agreed: Vec<AudioFormat> = self
            .supported
            .iter()
            .filter(|s| f.formats.contains(s))
            .cloned()
            .collect();
        if agreed.is_empty() {
            self.violation("no common audio format");
            return Vec::new();
        }
        let Ok(reply) = Formats::for_client(agreed.clone()) else {
            self.violation("formats do not fit the reply");
            return Vec::new();
        };
        self.push_event(Event::FormatsAgreed(agreed.len()));
        self.agreed = agreed;
        self.phase = Phase::Ready;
        alloc::vec![enc(&Pdu::DataIncoming), enc(&Pdu::Formats(reply))]
    }

    fn on_open(&mut self, o: Open) -> Vec<Vec<u8>> {
        // A second Open while recording starts over: the device is released first.
        self.stop_device();
        let refuse = |d: &mut Self, code: u32| {
            d.push_event(Event::OpenRefused(code));
            alloc::vec![enc(&Pdu::OpenReply(code))]
        };
        let index = usize::try_from(o.initial_format).unwrap_or(usize::MAX);
        let Some(encode_format) = self.agreed.get(index).cloned() else {
            return refuse(self, E_INVALIDARG);
        };
        if o.frames_per_packet == 0 || o.frames_per_packet > self.limits.max_frames_per_packet {
            return refuse(self, E_INVALIDARG);
        }
        if o.extensible().is_err() {
            return refuse(self, E_INVALIDARG);
        }
        let request = OpenRequest {
            frames_per_packet: o.frames_per_packet,
            initial_format: o.initial_format,
            encode_format: &encode_format,
            capture_format: &o.capture_format,
        };
        if let Err(code) = self.backend.open(&request) {
            let code = if code & 0x8000_0000 == 0 {
                E_FAIL
            } else {
                code
            };
            return refuse(self, code);
        }
        let initial = o.initial_format;
        self.open = Some(o);
        self.current = Some(initial);
        self.push_event(Event::Opened(initial));
        // 3.2.5.1.7: the Format Change confirming the initial format precedes the Open Reply.
        alloc::vec![enc(&Pdu::FormatChange(initial)), enc(&Pdu::OpenReply(S_OK))]
    }

    fn on_format_change(&mut self, n: u32) -> Vec<Vec<u8>> {
        let index = usize::try_from(n).unwrap_or(usize::MAX);
        let Some(format) = self.agreed.get(index).cloned() else {
            self.push_event(Event::FormatChangeIgnored(n));
            return Vec::new();
        };
        self.current = Some(n);
        self.backend.format_changed(n, &format);
        self.push_event(Event::FormatChanged(n));
        alloc::vec![enc(&Pdu::FormatChange(n))]
    }
}

struct Handler {
    inner: Rc<RefCell<Driver>>,
}

impl DvcHandler for Handler {
    fn open(&mut self, channel_id: u32, _priority: u8) -> bool {
        let Ok(mut d) = self.inner.try_borrow_mut() else {
            return false;
        };
        // A channel that is still open is not opened a second time.
        if d.channel.is_some() {
            return false;
        }
        d.reset();
        d.channel = Some(channel_id);
        true
    }

    fn message(&mut self, _channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        match self.inner.try_borrow_mut() {
            Ok(mut d) => d.message(data),
            Err(_) => Vec::new(),
        }
    }

    fn closed(&mut self, _channel_id: u32) {
        if let Ok(mut d) = self.inner.try_borrow_mut() {
            d.reset();
        }
    }

    fn close_requested(&mut self, _channel_id: u32) -> bool {
        self.inner.try_borrow().is_ok_and(|d| d.failed)
    }
}

/// The client end of the `AUDIO_INPUT` channel.
pub struct AudioInputClient {
    inner: Rc<RefCell<Driver>>,
}

impl fmt::Debug for AudioInputClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AudioInputClient").finish_non_exhaustive()
    }
}

impl AudioInputClient {
    /// A client that supports `supported` (in its order of preference), advertises
    /// `max_version` (1 or [`MAX_VERSION`]) and records through `backend`, with default limits.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a version outside 1 to [`MAX_VERSION`], an empty list or a list
    /// without `WAVE_FORMAT_PCM` (3.2.5.1: implementations support it at a minimum); see
    /// [`Self::with_limits`].
    pub fn new(
        max_version: u32,
        supported: Vec<AudioFormat>,
        backend: Box<dyn AudioInputBackend>,
    ) -> Result<Self, Error> {
        Self::with_limits(max_version, supported, backend, AudioInputLimits::default())
    }

    /// As [`Self::new`] with explicit limits.
    ///
    /// # Errors
    /// [`Error::Invalid`] as for [`Self::new`]; [`Error::TooLong`] for a list longer than
    /// [`AudioInputLimits::max_formats`] or one that cannot be encoded.
    pub fn with_limits(
        max_version: u32,
        supported: Vec<AudioFormat>,
        backend: Box<dyn AudioInputBackend>,
        limits: AudioInputLimits,
    ) -> Result<Self, Error> {
        if !(1..=MAX_VERSION).contains(&max_version) {
            return Err(Error::Invalid("version"));
        }
        if !supported.iter().any(AudioFormat::is_pcm) {
            return Err(Error::Invalid("WAVE_FORMAT_PCM is required"));
        }
        if supported.len() > limits.max_formats {
            return Err(Error::TooLong("formats"));
        }
        Formats::for_client(supported.clone())?;
        Ok(Self {
            inner: Rc::new(RefCell::new(Driver {
                max_version,
                supported,
                limits,
                backend,
                phase: Phase::AwaitVersion,
                server_version: None,
                agreed: Vec::new(),
                current: None,
                open: None,
                channel: None,
                failed: false,
                outgoing: VecDeque::new(),
                events: VecDeque::new(),
            })),
        })
    }

    /// The handler to register under [`CHANNEL_NAME`]. The server speaks first, so the handler
    /// sends nothing when the channel opens.
    #[must_use]
    pub fn handler(&self) -> Box<dyn DvcHandler> {
        Box::new(Handler {
            inner: Rc::clone(&self.inner),
        })
    }

    /// Queue captured audio, already encoded in the current format, as an Incoming Data PDU
    /// followed by a Data PDU (3.2.5.2.1, 3.2.5.2.2).
    ///
    /// # Errors
    /// [`Error::Invalid`] when the device is not open or the driver is busy;
    /// [`Error::TooLong`] for a packet above [`AudioInputLimits::max_packet`] or when the
    /// outgoing queue is full (the caller drains it with [`Self::take_outgoing`]).
    pub fn push_audio(&self, packet: Vec<u8>) -> Result<(), Error> {
        let mut d = self
            .inner
            .try_borrow_mut()
            .map_err(|_| Error::Invalid("driver busy"))?;
        if d.open.is_none() || d.failed {
            return Err(Error::Invalid("capture device not open"));
        }
        if packet.len() > d.limits.max_packet {
            return Err(Error::TooLong("audio packet"));
        }
        if d.outgoing.len() + 2 > d.limits.max_outgoing {
            return Err(Error::TooLong("outgoing queue"));
        }
        let data = Pdu::Data(Samples(packet)).encode()?;
        d.outgoing.push_back(enc(&Pdu::DataIncoming));
        d.outgoing.push_back(data);
        Ok(())
    }

    /// Messages to send on the channel unprompted (the audio queued by [`Self::push_audio`]).
    #[must_use]
    pub fn take_outgoing(&self) -> Vec<Vec<u8>> {
        self.inner
            .try_borrow_mut()
            .map(|mut d| d.outgoing.drain(..).collect())
            .unwrap_or_default()
    }

    /// The id of the open channel.
    #[must_use]
    pub fn channel_id(&self) -> Option<u32> {
        self.inner.try_borrow().ok()?.channel
    }

    /// The version the server advertised, once its Version PDU arrived.
    #[must_use]
    pub fn server_version(&self) -> Option<u32> {
        self.inner.try_borrow().ok()?.server_version
    }

    /// The agreed format list (the client's subset), empty before the exchange.
    #[must_use]
    pub fn agreed_formats(&self) -> Vec<AudioFormat> {
        self.inner
            .try_borrow()
            .map(|d| d.agreed.clone())
            .unwrap_or_default()
    }

    /// The index of the current format, while the device is open.
    #[must_use]
    pub fn current_format(&self) -> Option<u32> {
        self.inner.try_borrow().ok()?.current
    }

    /// The Open PDU in effect, while the device is open.
    #[must_use]
    pub fn open_request(&self) -> Option<Open> {
        self.inner.try_borrow().ok()?.open.clone()
    }

    /// Whether the capture device is open.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.inner.try_borrow().is_ok_and(|d| d.open.is_some())
    }

    /// Whether the server broke the protocol and the channel is to be closed.
    #[must_use]
    pub fn is_failed(&self) -> bool {
        self.inner.try_borrow().is_ok_and(|d| d.failed)
    }

    /// Drain the event queue.
    #[must_use]
    pub fn take_events(&self) -> Vec<Event> {
        self.inner
            .try_borrow_mut()
            .map(|mut d| d.events.drain(..).collect())
            .unwrap_or_default()
    }
}
