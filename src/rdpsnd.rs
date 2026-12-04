//! The audio output virtual channel, MS-RDPEA: the PDUs of the `RDPSND` static channel and of its
//! two dynamic forms, and a sans-I/O client state machine over them.
//!
//! Every layout was read through `openspecs_read` (sections 2.2.1 to 2.2.4.2, 3.1 to 3.3 and the
//! 4.x dumps); `docs/notes/rdpsnd.md` records what was read, what is this crate's choice and what
//! is unverified. No specification text is held here.
//!
//! # PDUs
//!
//! [`SndPdu`] is every PDU of the protocol. Most carry the 4-octet header of 2.2.1 and are decoded
//! by [`SndPdu::decode`]; two are not headered the same way: the [`Wave`] PDU that follows a
//! [`WaveInfo`] has no header at all ([`Wave::decode`]), and the two UDP PDUs begin with a bare
//! type octet. The Training Confirm PDU has the layout of a Training PDU without data, so one
//! variant, [`SndPdu::Training`], carries both; [`Training::confirm`] builds the answer. The Server
//! and the Client Audio Formats and Version PDUs share [`Formats`].
//!
//! Codec payloads are opaque octets. The only format this crate looks inside is PCM
//! ([`decode_pcm`]); a lossy codec's data is handed up untouched.
//!
//! # The client
//!
//! [`SndClient`] takes one whole channel message at a time ([`SndClient::receive`], with a
//! caller-supplied millisecond clock) and returns an [`Output`]: PDUs to send and [`Event`]s. It
//! negotiates the format list and version, answers training, pairs `WaveInfo` with `Wave`,
//! surfaces every sample, and produces the Wave Confirm for a block when the caller says the
//! sample was played ([`SndClient::confirm`]). The UDP data path is a transport outside the core:
//! the client always advertises port 0, so a server must use the channel, and refuses the UDP
//! PDUs if one arrives on it. [`UdpWaveAssembler`] reassembles fragments for a caller that owns a
//! UDP socket.
//!
//! # Untrusted data
//!
//! Audio octets are the peer's. Errors carry static text; `Debug` of every PDU that carries audio
//! prints only a length, and the crypt key is redacted.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::fmt;

use crate::Error;
use crate::dvc_manager::{DvcHandler, DvcManager};

/// The static virtual channel name.
pub const CHANNEL_NAME: &str = "RDPSND";
/// The dynamic virtual channel name over a reliable transport.
pub const DVC_NAME: &str = "AUDIO_PLAYBACK_DVC";
/// The dynamic virtual channel name over an unreliable UDP transport.
pub const DVC_LOSSY_NAME: &str = "AUDIO_PLAYBACK_LOSSY_DVC";

/// `msgType` Close PDU.
pub const SNDC_CLOSE: u8 = 0x01;
/// `msgType` `WaveInfo` PDU.
pub const SNDC_WAVE: u8 = 0x02;
/// `msgType` Volume PDU.
pub const SNDC_SETVOLUME: u8 = 0x03;
/// `msgType` Pitch PDU.
pub const SNDC_SETPITCH: u8 = 0x04;
/// `msgType` Wave Confirm PDU.
pub const SNDC_WAVECONFIRM: u8 = 0x05;
/// `msgType` Training PDU and Training Confirm PDU.
pub const SNDC_TRAINING: u8 = 0x06;
/// `msgType` Server and Client Audio Formats and Version PDUs.
pub const SNDC_FORMATS: u8 = 0x07;
/// `msgType` Crypt Key PDU.
pub const SNDC_CRYPTKEY: u8 = 0x08;
/// `msgType` Wave Encrypt PDU.
pub const SNDC_WAVEENCRYPT: u8 = 0x09;
/// `Type` of the UDP Wave PDU.
pub const SNDC_UDPWAVE: u8 = 0x0A;
/// `Type` of the UDP Wave Last PDU.
pub const SNDC_UDPWAVELAST: u8 = 0x0B;
/// `msgType` Quality Mode PDU.
pub const SNDC_QUALITYMODE: u8 = 0x0C;
/// `msgType` Wave2 PDU.
pub const SNDC_WAVE2: u8 = 0x0D;

/// Client capability flag: the client can consume audio. Must be set for audio to flow.
pub const TSSNDCAPS_ALIVE: u32 = 0x0000_0001;
/// Client capability flag: the client can apply a volume change.
pub const TSSNDCAPS_VOLUME: u32 = 0x0000_0002;
/// Client capability flag: the client can apply a pitch change.
pub const TSSNDCAPS_PITCH: u32 = 0x0000_0004;

/// `wFormatTag` values named by the specification (2.2.2.1.1 and its product notes; DVI ADPCM is
/// named by the 4.1.1 dump only).
pub mod format_tag {
    /// `WAVE_FORMAT_PCM`.
    pub const PCM: u16 = 0x0001;
    /// `WAVE_FORMAT_ADPCM`.
    pub const ADPCM: u16 = 0x0002;
    /// `WAVE_FORMAT_ALAW`.
    pub const ALAW: u16 = 0x0006;
    /// `WAVE_FORMAT_MULAW`.
    pub const MULAW: u16 = 0x0007;
    /// `WAVE_FORMAT_DVI_ADPCM` (the 4.1.1 dump).
    pub const DVI_ADPCM: u16 = 0x0011;
    /// `WAVE_FORMAT_DSPGROUP_TRUESPEECH`.
    pub const DSPGROUP_TRUESPEECH: u16 = 0x0022;
    /// `WAVE_FORMAT_GSM610`.
    pub const GSM610: u16 = 0x0031;
    /// `WAVE_FORMAT_MSG723`.
    pub const MSG723: u16 = 0x0042;
    /// `WAVE_FORMAT_MPEGLAYER3`.
    pub const MPEGLAYER3: u16 = 0x0055;
    /// `WAVE_FORMAT_VOXWARE_AC8`.
    pub const VOXWARE_AC8: u16 = 0x0070;
    /// `WAVE_FORMAT_VOXWARE_AC10`.
    pub const VOXWARE_AC10: u16 = 0x0071;
    /// `WAVE_FORMAT_VOXWARE_AC16`.
    pub const VOXWARE_AC16: u16 = 0x0072;
    /// `WAVE_FORMAT_VOXWARE_AC20`.
    pub const VOXWARE_AC20: u16 = 0x0073;
    /// `WAVE_FORMAT_AAC`.
    pub const AAC: u16 = 0xA106;
}

const HEADER_LEN: usize = 4;
const WAVEINFO_BODY_LEN: usize = 12;

fn u16_at(b: &[u8], o: usize) -> Result<u16, Error> {
    b.get(o..o + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or(Error::Truncated)
}

fn u32_at(b: &[u8], o: usize) -> Result<u32, Error> {
    b.get(o..o + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or(Error::Truncated)
}

fn header(out: &mut Vec<u8>, ty: u8, body: usize) -> Result<(), Error> {
    let size = u16::try_from(body).map_err(|_| Error::TooLong("BodySize"))?;
    out.push(ty);
    out.push(0);
    out.extend_from_slice(&size.to_le_bytes());
    Ok(())
}

/// One `AUDIO_FORMAT` (2.2.2.1.1): the `WAVEFORMATEX` of the sound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioFormat {
    /// `wFormatTag`, a WAVE form registration number; see [`format_tag`].
    pub format_tag: u16,
    /// `nChannels`.
    pub channels: u16,
    /// `nSamplesPerSec`.
    pub samples_per_sec: u32,
    /// `nAvgBytesPerSec`.
    pub avg_bytes_per_sec: u32,
    /// `nBlockAlign`.
    pub block_align: u16,
    /// `wBitsPerSample`.
    pub bits_per_sample: u16,
    /// The `data` field (`cbSize` octets of format-specific extra data), opaque.
    pub extra: Vec<u8>,
}

impl AudioFormat {
    /// The fixed part of the structure, before `data`.
    pub const FIXED_LEN: usize = 18;

    /// A PCM format with `nBlockAlign` and `nAvgBytesPerSec` derived from the other fields.
    ///
    /// # Errors
    /// [`Error::TooLong`] when a derived field does not fit, [`Error::Invalid`] for zero channels,
    /// rate or a bit depth that is not a multiple of 8 or is zero.
    pub fn pcm(channels: u16, samples_per_sec: u32, bits_per_sample: u16) -> Result<Self, Error> {
        if channels == 0 || samples_per_sec == 0 || bits_per_sample == 0 || bits_per_sample % 8 != 0
        {
            return Err(Error::Invalid("PCM format"));
        }
        let block_align = channels
            .checked_mul(bits_per_sample / 8)
            .ok_or(Error::TooLong("nBlockAlign"))?;
        let avg_bytes_per_sec = samples_per_sec
            .checked_mul(u32::from(block_align))
            .ok_or(Error::TooLong("nAvgBytesPerSec"))?;
        Ok(Self {
            format_tag: format_tag::PCM,
            channels,
            samples_per_sec,
            avg_bytes_per_sec,
            block_align,
            bits_per_sample,
            extra: Vec::new(),
        })
    }

    /// Whether `wFormatTag` is `WAVE_FORMAT_PCM`.
    #[must_use]
    pub fn is_pcm(&self) -> bool {
        self.format_tag == format_tag::PCM
    }

    /// Append the encoding.
    ///
    /// # Errors
    /// [`Error::TooLong`] when `extra` does not fit `cbSize`.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        let cb = u16::try_from(self.extra.len()).map_err(|_| Error::TooLong("cbSize"))?;
        out.extend_from_slice(&self.format_tag.to_le_bytes());
        out.extend_from_slice(&self.channels.to_le_bytes());
        out.extend_from_slice(&self.samples_per_sec.to_le_bytes());
        out.extend_from_slice(&self.avg_bytes_per_sec.to_le_bytes());
        out.extend_from_slice(&self.block_align.to_le_bytes());
        out.extend_from_slice(&self.bits_per_sample.to_le_bytes());
        out.extend_from_slice(&cb.to_le_bytes());
        out.extend_from_slice(&self.extra);
        Ok(())
    }

    /// Decode one structure and return the octets after it.
    ///
    /// # Errors
    /// [`Error::Truncated`] when the buffer ends inside the structure.
    pub fn decode(buf: &[u8]) -> Result<(Self, &[u8]), Error> {
        let cb = usize::from(u16_at(buf, 16)?);
        let extra = buf
            .get(Self::FIXED_LEN..Self::FIXED_LEN + cb)
            .ok_or(Error::Truncated)?;
        Ok((
            Self {
                format_tag: u16_at(buf, 0)?,
                channels: u16_at(buf, 2)?,
                samples_per_sec: u32_at(buf, 4)?,
                avg_bytes_per_sec: u32_at(buf, 8)?,
                block_align: u16_at(buf, 12)?,
                bits_per_sample: u16_at(buf, 14)?,
                extra: extra.to_vec(),
            },
            &buf[Self::FIXED_LEN + cb..],
        ))
    }
}

/// The Server Audio Formats and Version PDU (2.2.2.1) and the Client Audio Formats and Version PDU
/// (2.2.2.2): one layout, `msgType` `SNDC_FORMATS`. Which fields mean something depends on the
/// sender; the unused ones are kept as read and written as given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Formats {
    /// `dwFlags`: client capability flags (`TSSNDCAPS_*`); unused from the server.
    pub flags: u32,
    /// `dwVolume`: the client's initial volume when `TSSNDCAPS_VOLUME` is set (left in the low
    /// word, right in the high word); unused from the server.
    pub volume: u32,
    /// `dwPitch`: the client's initial pitch when `TSSNDCAPS_PITCH` is set; unused from the server.
    pub pitch: u32,
    /// `wDGramPort`, read and written **big-endian** as 2.2.2.2 states for the client; zero means
    /// no UDP.
    pub dgram_port: u16,
    /// `cLastBlockConfirmed`: from the server, the value the first `cBlockNo` follows; unused from
    /// the client.
    pub last_block_confirmed: u8,
    /// `wVersion`.
    pub version: u16,
    /// `sndFormats`.
    pub formats: Vec<AudioFormat>,
}

impl Formats {
    const FIXED_BODY: usize = 20;

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        let n =
            u16::try_from(self.formats.len()).map_err(|_| Error::TooLong("wNumberOfFormats"))?;
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.volume.to_le_bytes());
        out.extend_from_slice(&self.pitch.to_le_bytes());
        out.extend_from_slice(&self.dgram_port.to_be_bytes());
        out.extend_from_slice(&n.to_le_bytes());
        out.push(self.last_block_confirmed);
        out.extend_from_slice(&self.version.to_le_bytes());
        out.push(0);
        for f in &self.formats {
            f.encode_into(out)?;
        }
        Ok(())
    }

    fn decode_body(body: &[u8]) -> Result<Self, Error> {
        if body.len() < Self::FIXED_BODY {
            return Err(Error::Truncated);
        }
        let n = usize::from(u16_at(body, 14)?);
        let mut rest = &body[Self::FIXED_BODY..];
        let mut formats = Vec::with_capacity(n.min(rest.len() / AudioFormat::FIXED_LEN));
        for _ in 0..n {
            let (f, r) = AudioFormat::decode(rest)?;
            formats.push(f);
            rest = r;
        }
        if !rest.is_empty() {
            return Err(Error::Invalid("trailing octets after sndFormats"));
        }
        Ok(Self {
            flags: u32_at(body, 0)?,
            volume: u32_at(body, 4)?,
            pitch: u32_at(body, 8)?,
            dgram_port: u16::from_be_bytes([body[12], body[13]]),
            last_block_confirmed: body[16],
            version: u16_at(body, 17)?,
            formats,
        })
    }
}

/// The Quality Mode PDU's `wQualityMode` (2.2.2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QualityMode {
    /// `DYNAMIC_QUALITY` (0).
    Dynamic,
    /// `MEDIUM_QUALITY` (1).
    Medium,
    /// `HIGH_QUALITY` (2).
    High,
}

impl QualityMode {
    fn code(self) -> u16 {
        match self {
            Self::Dynamic => 0,
            Self::Medium => 1,
            Self::High => 2,
        }
    }
}

/// The Crypt Key PDU (2.2.2.4): the 32-octet seed. `Debug` redacts it.
#[derive(Clone, PartialEq, Eq)]
pub struct CryptKey {
    /// `Seed`.
    pub seed: [u8; 32],
}

impl fmt::Debug for CryptKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CryptKey(<redacted>)")
    }
}

/// The Training PDU (2.2.3.1) and, with no data, the Training Confirm PDU (2.2.3.2).
#[derive(Clone, PartialEq, Eq)]
pub struct Training {
    /// `wTimeStamp`. Arbitrary in a Training PDU; echoed in the confirm.
    pub timestamp: u16,
    /// `wPackSize`: the size of the entire PDU when `data` is not empty, else 0.
    pub pack_size: u16,
    /// `data`: arbitrary, ignored on receipt.
    pub data: Vec<u8>,
}

impl fmt::Debug for Training {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Training")
            .field("timestamp", &self.timestamp)
            .field("pack_size", &self.pack_size)
            .field("data_len", &self.data.len())
            .finish()
    }
}

impl Training {
    /// A Training PDU with `data`, `wPackSize` set to the PDU size (or 0 for no data).
    ///
    /// # Errors
    /// [`Error::TooLong`] when the PDU does not fit.
    pub fn new(timestamp: u16, data: Vec<u8>) -> Result<Self, Error> {
        let pack_size = if data.is_empty() {
            0
        } else {
            u16::try_from(HEADER_LEN + 4 + data.len()).map_err(|_| Error::TooLong("wPackSize"))?
        };
        Ok(Self {
            timestamp,
            pack_size,
            data,
        })
    }

    /// The Training Confirm for this PDU: same `wTimeStamp` and `wPackSize`, no data.
    #[must_use]
    pub fn confirm(&self) -> Self {
        Self {
            timestamp: self.timestamp,
            pack_size: self.pack_size,
            data: Vec::new(),
        }
    }
}

/// The `WaveInfo` PDU (2.2.3.3): the first of two PDUs that carry a sample on a virtual channel.
#[derive(Clone, PartialEq, Eq)]
pub struct WaveInfo {
    /// `wTimeStamp`.
    pub timestamp: u16,
    /// `wFormatNo`: an index into the client's format list.
    pub format_no: u16,
    /// `cBlockNo`.
    pub block_no: u8,
    /// `Data`: the first four octets of the sample.
    pub head: [u8; 4],
    /// The header's `BodySize`: the sample length plus 8 (3.3.5.2.1.1). At least 12.
    pub body_size: u16,
}

impl fmt::Debug for WaveInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WaveInfo")
            .field("timestamp", &self.timestamp)
            .field("format_no", &self.format_no)
            .field("block_no", &self.block_no)
            .field("body_size", &self.body_size)
            .finish_non_exhaustive()
    }
}

impl WaveInfo {
    /// The length of the whole sample (the head plus the following [`Wave`]'s data).
    #[must_use]
    pub fn sample_len(&self) -> usize {
        usize::from(self.body_size).saturating_sub(8)
    }

    /// The length of the data field of the [`Wave`] that must follow.
    #[must_use]
    pub fn wave_len(&self) -> usize {
        usize::from(self.body_size).saturating_sub(WAVEINFO_BODY_LEN)
    }
}

/// The Wave PDU (2.2.3.4): the rest of a sample, with no RDPSND header. Only the 4 zero octets and
/// the data are on the wire.
#[derive(Clone, PartialEq, Eq)]
pub struct Wave {
    /// `data`.
    pub data: Vec<u8>,
}

impl fmt::Debug for Wave {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Wave({} octets)", self.data.len())
    }
}

impl Wave {
    /// Encode: four zero octets, then the data.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = alloc::vec![0u8; 4];
        out.extend_from_slice(&self.data);
        out
    }

    /// Decode. The leading `bPad` is not checked here (2.2.3.4 says the sender MUST set it to
    /// zero; [`SndClient`] recognises a Wave by those four zero octets, **unverified**).
    ///
    /// # Errors
    /// [`Error::Truncated`] when fewer than 4 octets are given.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        let data = buf.get(4..).ok_or(Error::Truncated)?;
        Ok(Self {
            data: data.to_vec(),
        })
    }
}

/// The Wave Confirm PDU (2.2.3.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaveConfirm {
    /// `wTimeStamp`.
    pub timestamp: u16,
    /// `cConfirmedBlockNo`.
    pub block_no: u8,
}

/// The Wave2 PDU (2.2.3.10).
#[derive(Clone, PartialEq, Eq)]
pub struct Wave2 {
    /// `wTimeStamp`.
    pub timestamp: u16,
    /// `wFormatNo`.
    pub format_no: u16,
    /// `cBlockNo`.
    pub block_no: u8,
    /// `dwAudioTimeStamp`: milliseconds since the server started, for synchronisation with video.
    pub audio_timestamp: u32,
    /// The sample.
    pub data: Vec<u8>,
}

impl fmt::Debug for Wave2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Wave2")
            .field("timestamp", &self.timestamp)
            .field("format_no", &self.format_no)
            .field("block_no", &self.block_no)
            .field("audio_timestamp", &self.audio_timestamp)
            .field("data_len", &self.data.len())
            .finish()
    }
}

/// The Wave Encrypt PDU (2.2.3.5), sent over UDP. The data is as it is on the wire: this crate does
/// not decrypt it (`docs/notes/rdpsnd.md`).
#[derive(Clone, PartialEq, Eq)]
pub struct WaveEncrypt {
    /// `wTimeStamp`.
    pub timestamp: u16,
    /// `wFormatNo`.
    pub format_no: u16,
    /// `cBlockNo`.
    pub block_no: u8,
    /// `signature`: present only when both versions are at least 5.
    pub signature: Option<[u8; 8]>,
    /// The (encrypted) audio data.
    pub data: Vec<u8>,
}

impl fmt::Debug for WaveEncrypt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WaveEncrypt")
            .field("timestamp", &self.timestamp)
            .field("format_no", &self.format_no)
            .field("block_no", &self.block_no)
            .field("data_len", &self.data.len())
            .finish_non_exhaustive()
    }
}

/// The UDP Wave PDU (2.2.3.6): one fragment, `Type` octet first, no RDPSND header.
#[derive(Clone, PartialEq, Eq)]
pub struct UdpWave {
    /// `cBlockNo`.
    pub block_no: u8,
    /// `cFragNo`, 0 to 0x7FFF; encoded in one octet below 0x80, else two.
    pub frag_no: u16,
    /// A portion of an Audio `FragData`.
    pub data: Vec<u8>,
}

impl fmt::Debug for UdpWave {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "UdpWave(block {}, frag {}, {} octets)",
            self.block_no,
            self.frag_no,
            self.data.len()
        )
    }
}

/// The UDP Wave Last PDU (2.2.3.7): the final fragment, `Type` octet first, no RDPSND header.
#[derive(Clone, PartialEq, Eq)]
pub struct UdpWaveLast {
    /// `wTotalSize`: the total length of the Audio `FragData` across all fragments.
    pub total_size: u16,
    /// `wTimeStamp`.
    pub timestamp: u16,
    /// `wFormatNo`.
    pub format_no: u16,
    /// `cBlockNo`.
    pub block_no: u8,
    /// The last portion of the Audio `FragData`.
    pub data: Vec<u8>,
}

impl fmt::Debug for UdpWaveLast {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "UdpWaveLast(block {}, total {}, {} octets)",
            self.block_no,
            self.total_size,
            self.data.len()
        )
    }
}

/// Every PDU of the protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SndPdu {
    /// Close PDU (2.2.3.9).
    Close,
    /// Server or Client Audio Formats and Version PDU.
    Formats(Formats),
    /// Quality Mode PDU (2.2.2.3).
    QualityMode(QualityMode),
    /// Crypt Key PDU (2.2.2.4).
    CryptKey(CryptKey),
    /// Training PDU or Training Confirm PDU.
    Training(Training),
    /// `WaveInfo` PDU.
    WaveInfo(WaveInfo),
    /// Wave Confirm PDU.
    WaveConfirm(WaveConfirm),
    /// Wave2 PDU.
    Wave2(Wave2),
    /// Wave Encrypt PDU.
    WaveEncrypt(WaveEncrypt),
    /// UDP Wave PDU.
    UdpWave(UdpWave),
    /// UDP Wave Last PDU.
    UdpWaveLast(UdpWaveLast),
    /// Volume PDU (2.2.4.1): `Volume`.
    Volume(u32),
    /// Pitch PDU (2.2.4.2): `Pitch`.
    Pitch(u32),
}

fn encode_frag_no(out: &mut Vec<u8>, n: u16) -> Result<(), Error> {
    if n < 0x80 {
        out.push(u8::try_from(n).map_err(|_| Error::TooLong("cFragNo"))?);
    } else if n <= 0x7FFF {
        out.extend_from_slice(&(n | 0x8000).to_be_bytes());
    } else {
        return Err(Error::TooLong("cFragNo"));
    }
    Ok(())
}

impl SndPdu {
    /// Encode one PDU, ready to send as one channel message.
    ///
    /// # Errors
    /// [`Error::TooLong`] when a size does not fit its field; [`Error::Invalid`] for a
    /// [`WaveInfo`] whose `body_size` is under 12.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        match self {
            Self::Close => header(&mut out, SNDC_CLOSE, 0)?,
            Self::Formats(f) => {
                let mut body = Vec::new();
                f.encode_body(&mut body)?;
                header(&mut out, SNDC_FORMATS, body.len())?;
                out.extend_from_slice(&body);
            }
            Self::QualityMode(q) => {
                header(&mut out, SNDC_QUALITYMODE, 4)?;
                out.extend_from_slice(&q.code().to_le_bytes());
                out.extend_from_slice(&[0, 0]);
            }
            Self::CryptKey(k) => {
                header(&mut out, SNDC_CRYPTKEY, 36)?;
                out.extend_from_slice(&[0; 4]);
                out.extend_from_slice(&k.seed);
            }
            Self::Training(t) => {
                header(&mut out, SNDC_TRAINING, 4 + t.data.len())?;
                out.extend_from_slice(&t.timestamp.to_le_bytes());
                out.extend_from_slice(&t.pack_size.to_le_bytes());
                out.extend_from_slice(&t.data);
            }
            Self::WaveInfo(w) => {
                if usize::from(w.body_size) < WAVEINFO_BODY_LEN {
                    return Err(Error::Invalid("WaveInfo BodySize"));
                }
                // The header's BodySize covers the Wave PDU that follows, not only this PDU.
                out.extend_from_slice(&[SNDC_WAVE, 0]);
                out.extend_from_slice(&w.body_size.to_le_bytes());
                out.extend_from_slice(&w.timestamp.to_le_bytes());
                out.extend_from_slice(&w.format_no.to_le_bytes());
                out.extend_from_slice(&[w.block_no, 0, 0, 0]);
                out.extend_from_slice(&w.head);
            }
            Self::WaveConfirm(c) => {
                header(&mut out, SNDC_WAVECONFIRM, 4)?;
                out.extend_from_slice(&c.timestamp.to_le_bytes());
                out.extend_from_slice(&[c.block_no, 0]);
            }
            Self::Wave2(w) => {
                header(&mut out, SNDC_WAVE2, 12 + w.data.len())?;
                out.extend_from_slice(&w.timestamp.to_le_bytes());
                out.extend_from_slice(&w.format_no.to_le_bytes());
                out.extend_from_slice(&[w.block_no, 0, 0, 0]);
                out.extend_from_slice(&w.audio_timestamp.to_le_bytes());
                out.extend_from_slice(&w.data);
            }
            Self::WaveEncrypt(w) => {
                let sig = if w.signature.is_some() { 8 } else { 0 };
                header(&mut out, SNDC_WAVEENCRYPT, 8 + sig + w.data.len())?;
                out.extend_from_slice(&w.timestamp.to_le_bytes());
                out.extend_from_slice(&w.format_no.to_le_bytes());
                out.extend_from_slice(&[w.block_no, 0, 0, 0]);
                if let Some(s) = &w.signature {
                    out.extend_from_slice(s);
                }
                out.extend_from_slice(&w.data);
            }
            Self::UdpWave(w) => {
                out.extend_from_slice(&[SNDC_UDPWAVE, w.block_no]);
                encode_frag_no(&mut out, w.frag_no)?;
                out.extend_from_slice(&w.data);
            }
            Self::UdpWaveLast(w) => {
                out.push(SNDC_UDPWAVELAST);
                out.extend_from_slice(&w.total_size.to_le_bytes());
                out.extend_from_slice(&w.timestamp.to_le_bytes());
                out.extend_from_slice(&w.format_no.to_le_bytes());
                out.extend_from_slice(&[w.block_no, 0, 0, 0]);
                out.extend_from_slice(&w.data);
            }
            Self::Volume(v) => {
                header(&mut out, SNDC_SETVOLUME, 4)?;
                out.extend_from_slice(&v.to_le_bytes());
            }
            Self::Pitch(v) => {
                header(&mut out, SNDC_SETPITCH, 4)?;
                out.extend_from_slice(&v.to_le_bytes());
            }
        }
        Ok(out)
    }

    /// Decode one PDU, expecting the Wave Encrypt PDU to carry its `signature` (both versions at
    /// least 5). See [`Self::decode_with`].
    ///
    /// # Errors
    /// As [`Self::decode_with`].
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        Self::decode_with(buf, true)
    }

    /// Decode one PDU from exactly one channel message (or one datagram for the two UDP types).
    /// `signed` says whether a Wave Encrypt PDU carries the 8-octet signature (2.2.3.5: it does
    /// when both versions are at least 5).
    ///
    /// The header's `BodySize` must equal the octets that follow it, except for a `WaveInfo` PDU
    /// whose `BodySize` also counts the Wave PDU that comes next (2.2.3.3). The unused `bPad`
    /// octets and reserved fields are ignored. An unknown `msgType` is [`Error::Unsupported`].
    ///
    /// # Errors
    /// [`Error::Truncated`], [`Error::Invalid`] for a size or value the layout does not permit,
    /// [`Error::Unsupported`] for an unknown type.
    pub fn decode_with(buf: &[u8], signed: bool) -> Result<Self, Error> {
        let ty = *buf.first().ok_or(Error::Truncated)?;
        match ty {
            SNDC_UDPWAVE => return Self::decode_udp_wave(buf),
            SNDC_UDPWAVELAST => return Self::decode_udp_last(buf),
            _ => {}
        }
        let body_size = usize::from(u16_at(buf, 2)?);
        if ty == SNDC_WAVE {
            if buf.len() < HEADER_LEN + 12 {
                return Err(Error::Truncated);
            }
            if buf.len() != HEADER_LEN + 12 {
                return Err(Error::Invalid("trailing octets after WaveInfo"));
            }
            if body_size < WAVEINFO_BODY_LEN {
                return Err(Error::Invalid("WaveInfo BodySize"));
            }
            return Ok(Self::WaveInfo(WaveInfo {
                timestamp: u16_at(buf, 4)?,
                format_no: u16_at(buf, 6)?,
                block_no: buf[8],
                head: [buf[12], buf[13], buf[14], buf[15]],
                body_size: u16_at(buf, 2)?,
            }));
        }
        let body = buf
            .get(HEADER_LEN..HEADER_LEN + body_size)
            .ok_or(Error::Truncated)?;
        if buf.len() != HEADER_LEN + body_size {
            return Err(Error::Invalid("BodySize"));
        }
        Self::decode_headered(ty, body, signed)
    }

    fn decode_headered(ty: u8, body: &[u8], signed: bool) -> Result<Self, Error> {
        let want = |n: usize| {
            if body.len() == n {
                Ok(())
            } else {
                Err(Error::Invalid("BodySize"))
            }
        };
        match ty {
            SNDC_CLOSE => {
                want(0)?;
                Ok(Self::Close)
            }
            SNDC_FORMATS => Ok(Self::Formats(Formats::decode_body(body)?)),
            SNDC_QUALITYMODE => {
                want(4)?;
                Ok(Self::QualityMode(match u16_at(body, 0)? {
                    0 => QualityMode::Dynamic,
                    1 => QualityMode::Medium,
                    2 => QualityMode::High,
                    _ => return Err(Error::Invalid("wQualityMode")),
                }))
            }
            SNDC_CRYPTKEY => {
                want(36)?;
                let mut seed = [0u8; 32];
                seed.copy_from_slice(&body[4..36]);
                Ok(Self::CryptKey(CryptKey { seed }))
            }
            SNDC_TRAINING => {
                if body.len() < 4 {
                    return Err(Error::Truncated);
                }
                Ok(Self::Training(Training {
                    timestamp: u16_at(body, 0)?,
                    pack_size: u16_at(body, 2)?,
                    data: body[4..].to_vec(),
                }))
            }
            SNDC_WAVECONFIRM => {
                want(4)?;
                Ok(Self::WaveConfirm(WaveConfirm {
                    timestamp: u16_at(body, 0)?,
                    block_no: body[2],
                }))
            }
            SNDC_WAVE2 => {
                if body.len() < 12 {
                    return Err(Error::Truncated);
                }
                Ok(Self::Wave2(Wave2 {
                    timestamp: u16_at(body, 0)?,
                    format_no: u16_at(body, 2)?,
                    block_no: body[4],
                    audio_timestamp: u32_at(body, 8)?,
                    data: body[12..].to_vec(),
                }))
            }
            SNDC_WAVEENCRYPT => {
                let fixed = if signed { 16 } else { 8 };
                if body.len() < fixed {
                    return Err(Error::Truncated);
                }
                let signature = if signed {
                    let mut s = [0u8; 8];
                    s.copy_from_slice(&body[8..16]);
                    Some(s)
                } else {
                    None
                };
                Ok(Self::WaveEncrypt(WaveEncrypt {
                    timestamp: u16_at(body, 0)?,
                    format_no: u16_at(body, 2)?,
                    block_no: body[4],
                    signature,
                    data: body[fixed..].to_vec(),
                }))
            }
            SNDC_SETVOLUME => {
                want(4)?;
                Ok(Self::Volume(u32_at(body, 0)?))
            }
            SNDC_SETPITCH => {
                want(4)?;
                Ok(Self::Pitch(u32_at(body, 0)?))
            }
            _ => Err(Error::Unsupported("RDPSND msgType")),
        }
    }

    fn decode_udp_wave(buf: &[u8]) -> Result<Self, Error> {
        let block_no = *buf.get(1).ok_or(Error::Truncated)?;
        let first = *buf.get(2).ok_or(Error::Truncated)?;
        let (frag_no, at) = if first < 0x80 {
            (u16::from(first), 3)
        } else {
            let second = *buf.get(3).ok_or(Error::Truncated)?;
            ((u16::from(first & 0x7F) << 8) | u16::from(second), 4)
        };
        Ok(Self::UdpWave(UdpWave {
            block_no,
            frag_no,
            data: buf[at..].to_vec(),
        }))
    }

    fn decode_udp_last(buf: &[u8]) -> Result<Self, Error> {
        if buf.len() < 11 {
            return Err(Error::Truncated);
        }
        Ok(Self::UdpWaveLast(UdpWaveLast {
            total_size: u16_at(buf, 1)?,
            timestamp: u16_at(buf, 3)?,
            format_no: u16_at(buf, 5)?,
            block_no: buf[7],
            data: buf[11..].to_vec(),
        }))
    }
}

/// Build the `WaveInfo` and Wave PDUs (both encoded) that carry `sample` (3.3.5.2.1.1): the sample
/// must be longer than 4 octets, and `BodySize` is the sample length plus 8. A server-side helper,
/// used by tests and by callers that play the server.
///
/// # Errors
/// [`Error::Invalid`] for a sample of 4 octets or fewer, [`Error::TooLong`] when it does not fit.
pub fn encode_wave_pair(
    timestamp: u16,
    format_no: u16,
    block_no: u8,
    sample: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    if sample.len() <= 4 {
        return Err(Error::Invalid("sample length"));
    }
    let body_size = u16::try_from(sample.len() + 8).map_err(|_| Error::TooLong("BodySize"))?;
    let info = SndPdu::WaveInfo(WaveInfo {
        timestamp,
        format_no,
        block_no,
        head: [sample[0], sample[1], sample[2], sample[3]],
        body_size,
    })
    .encode()?;
    let wave = Wave {
        data: sample[4..].to_vec(),
    }
    .encode();
    Ok((info, wave))
}

/// Decode PCM audio to signed 16-bit samples, interleaved by channel.
///
/// 16-bit PCM is little-endian signed; 8-bit PCM is unsigned and is widened by `(b - 128) << 8`.
/// That the layout is the Windows `WAVEFORMAT` one is an assumption: the specification defers to
/// `[MSDN-AUDIOFORMAT]`, which is not in the spine (**unverified**). Other bit depths are
/// [`Error::Unsupported`].
///
/// # Errors
/// [`Error::Invalid`] for a format that is not PCM, has no channels, or a `data` length that is not
/// a whole number of frames; [`Error::Unsupported`] for a depth other than 8 or 16.
pub fn decode_pcm(format: &AudioFormat, data: &[u8]) -> Result<Vec<i16>, Error> {
    if !format.is_pcm() || format.channels == 0 {
        return Err(Error::Invalid("PCM format"));
    }
    let width = match format.bits_per_sample {
        8 => 1usize,
        16 => 2,
        _ => return Err(Error::Unsupported("PCM bit depth")),
    };
    if data.len() % (width * usize::from(format.channels)) != 0 {
        return Err(Error::Invalid("PCM data length"));
    }
    Ok(if width == 1 {
        data.iter()
            .map(|b| (i16::from(*b) - 128).wrapping_shl(8))
            .collect()
    } else {
        data.chunks_exact(2)
            .map(|c| i16::from_le_bytes([c[0], c[1]]))
            .collect()
    })
}

/// A sample reassembled from UDP fragments.
#[derive(Clone, PartialEq, Eq)]
pub struct UdpSample {
    /// `cBlockNo`.
    pub block_no: u8,
    /// `wTimeStamp` of the Last PDU.
    pub timestamp: u16,
    /// `wFormatNo` of the Last PDU.
    pub format_no: u16,
    /// The 8-octet signature at the start of the Audio `FragData`. **Not verified** (see notes).
    pub signature: [u8; 8],
    /// The audio data after the signature, as on the wire.
    pub data: Vec<u8>,
}

impl fmt::Debug for UdpSample {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "UdpSample(block {}, {} octets)",
            self.block_no,
            self.data.len()
        )
    }
}

/// Reassembles the Audio `FragData` of 2.2.3.6.1 from [`UdpWave`] fragments and a [`UdpWaveLast`]
/// (3.2.5.2.1.5). One block is held at a time: a fragment of another block discards the held one
/// (3.2.5.2.1.4 says pending fragments of earlier blocks are disregarded once a sample was
/// consumed; discarding on any change of block is this crate's reading, **unverified**).
#[derive(Debug, Clone)]
pub struct UdpWaveAssembler {
    max_fragments: usize,
    max_bytes: usize,
    block: Option<u8>,
    frags: BTreeMap<u16, Vec<u8>>,
    held: usize,
}

impl UdpWaveAssembler {
    /// An assembler that holds at most `max_fragments` fragments and `max_bytes` octets of one
    /// block.
    #[must_use]
    pub fn new(max_fragments: usize, max_bytes: usize) -> Self {
        Self {
            max_fragments,
            max_bytes,
            block: None,
            frags: BTreeMap::new(),
            held: 0,
        }
    }

    fn switch_to(&mut self, block_no: u8) {
        if self.block != Some(block_no) {
            self.frags.clear();
            self.held = 0;
            self.block = Some(block_no);
        }
    }

    /// Hold one fragment.
    ///
    /// # Errors
    /// [`SndError::LimitExceeded`] over either cap.
    pub fn push_fragment(&mut self, w: &UdpWave) -> Result<(), SndError> {
        self.switch_to(w.block_no);
        let old = self.frags.get(&w.frag_no).map_or(0, Vec::len);
        let held = self.held - old + w.data.len();
        if held > self.max_bytes || (old == 0 && self.frags.len() >= self.max_fragments) {
            return Err(SndError::LimitExceeded("UDP fragments"));
        }
        self.held = held;
        self.frags.insert(w.frag_no, w.data.clone());
        Ok(())
    }

    /// Complete the block with its Last PDU. The held fragments are consumed either way.
    ///
    /// # Errors
    /// [`SndError::NotAvailable`] when a fragment number below the last held one is missing,
    /// [`SndError::Invalid`] when the octets do not add up to `wTotalSize` or are too few to hold
    /// the signature, [`SndError::LimitExceeded`] over the byte cap.
    pub fn push_last(&mut self, w: &UdpWaveLast) -> Result<UdpSample, SndError> {
        self.switch_to(w.block_no);
        let frags = core::mem::take(&mut self.frags);
        self.held = 0;
        self.block = None;
        let mut all = Vec::new();
        for (expected, (no, data)) in frags.into_iter().enumerate() {
            if usize::from(no) != expected {
                return Err(SndError::NotAvailable("missing UDP fragment"));
            }
            all.extend_from_slice(&data);
        }
        if all.len() + w.data.len() > self.max_bytes {
            return Err(SndError::LimitExceeded("UDP sample"));
        }
        all.extend_from_slice(&w.data);
        if all.len() != usize::from(w.total_size) {
            return Err(SndError::Invalid("wTotalSize"));
        }
        if all.len() < 8 {
            return Err(SndError::Invalid("Audio FragData"));
        }
        let mut signature = [0u8; 8];
        signature.copy_from_slice(&all[..8]);
        Ok(UdpSample {
            block_no: w.block_no,
            timestamp: w.timestamp,
            format_no: w.format_no,
            signature,
            data: all.split_off(8),
        })
    }
}

/// Where the channel runs; it changes whether Wave Confirms are owed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// The `RDPSND` static channel.
    Static,
    /// `AUDIO_PLAYBACK_DVC`, reliable.
    DynamicReliable,
    /// `AUDIO_PLAYBACK_LOSSY_DVC`: 3.2.5.2.1.6 exempts an unreliable transport from confirming, so
    /// no confirm is owed and [`SndClient::confirm`] has nothing to pair.
    DynamicLossy,
}

/// The caller's configuration and limits. Every limit is enforced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// The channel the session runs on.
    pub transport: Transport,
    /// `wVersion` to advertise (2, 5, 6 and 8 are the values the product notes name).
    pub version: u16,
    /// The formats this client can play, in preference order. The reply lists those the server
    /// also offered.
    pub formats: Vec<AudioFormat>,
    /// `dwFlags` to advertise: `TSSNDCAPS_ALIVE` must be set for audio to flow.
    pub flags: u32,
    /// `dwVolume` to advertise (used by the server only when `TSSNDCAPS_VOLUME` is set).
    pub volume: u32,
    /// `dwPitch` to advertise.
    pub pitch: u32,
    /// The quality mode sent when both versions are at least 6.
    pub quality: QualityMode,
    /// The most formats accepted in the server's list.
    pub max_formats: usize,
    /// The most samples delivered and not yet confirmed.
    pub max_unconfirmed: usize,
    /// The largest sample accepted, in octets.
    pub max_sample: usize,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            transport: Transport::Static,
            version: 8,
            formats: Vec::new(),
            flags: TSSNDCAPS_ALIVE | TSSNDCAPS_VOLUME,
            volume: 0xFFFF_FFFF,
            pitch: 0x0001_0000,
            quality: QualityMode::Dynamic,
            max_formats: 256,
            max_unconfirmed: 64,
            max_sample: 1 << 20,
        }
    }
}

/// Why the client refused an input. Carries no audio.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SndError {
    /// The bytes did not decode.
    Codec(Error),
    /// A PDU that is not legal in this state or on this transport; state unchanged.
    Unexpected(&'static str),
    /// A [`Policy`] cap was reached.
    LimitExceeded(&'static str),
    /// The client's capabilities do not allow it.
    NotAllowed(&'static str),
    /// The referenced format, block or fragment does not exist.
    NotAvailable(&'static str),
    /// A block number already awaiting its confirm.
    Duplicate(&'static str),
    /// A field that does not fit what it must agree with.
    Invalid(&'static str),
}

impl fmt::Display for SndError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec(e) => write!(f, "audio codec: {e}"),
            Self::Unexpected(w) => write!(f, "unexpected audio PDU: {w}"),
            Self::LimitExceeded(w) => write!(f, "audio limit exceeded: {w}"),
            Self::NotAllowed(w) => write!(f, "audio operation not allowed: {w}"),
            Self::NotAvailable(w) => write!(f, "audio item not available: {w}"),
            Self::Duplicate(w) => write!(f, "duplicate audio block: {w}"),
            Self::Invalid(w) => write!(f, "invalid audio PDU: {w}"),
        }
    }
}

impl core::error::Error for SndError {}

impl From<Error> for SndError {
    fn from(e: Error) -> Self {
        Self::Codec(e)
    }
}

/// A sample for the caller to play. The audio is the peer's and untrusted.
#[derive(Clone, PartialEq, Eq)]
pub struct Sample {
    /// `cBlockNo`; pass it to [`SndClient::confirm`] once the sample was played.
    pub block_no: u8,
    /// The `wTimeStamp` the server set.
    pub timestamp: u16,
    /// The index into the negotiated format list.
    pub format_no: u16,
    /// `dwAudioTimeStamp`, for a Wave2 PDU only.
    pub audio_timestamp: Option<u32>,
    /// The audio, in the format at `format_no`; opaque unless that format is PCM.
    pub data: Vec<u8>,
}

impl fmt::Debug for Sample {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sample")
            .field("block_no", &self.block_no)
            .field("format_no", &self.format_no)
            .field("data_len", &self.data.len())
            .finish_non_exhaustive()
    }
}

/// What happened, for the caller to act on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The formats and version were negotiated; the reply is queued. Sample `format_no` values
    /// index `formats`.
    Negotiated {
        /// The server's `wVersion`.
        server_version: u16,
        /// The list sent back: the formats both ends support.
        formats: Vec<AudioFormat>,
    },
    /// The server's Training PDU was answered.
    Trained,
    /// A sample to play.
    Sample(Sample),
    /// A half-received `WaveInfo` was dropped because a newer one (or a restart) arrived
    /// (3.2.5.2.1.1).
    Abandoned {
        /// The `cBlockNo` that was dropped.
        block_no: u8,
    },
    /// The server closed audio: nothing after this is rendered (3.2.5.2.1.7).
    Closed,
    /// The server set the volume.
    Volume {
        /// The left channel (low word).
        left: u16,
        /// The right channel (high word).
        right: u16,
    },
}

/// The result of one received message.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Output {
    /// PDUs to send to the server, in order.
    pub send: Vec<SndPdu>,
    /// Things for the caller to act on.
    pub events: Vec<Event>,
}

#[derive(Debug, Clone)]
enum State {
    /// Before the first Server Audio Formats and Version PDU.
    AwaitFormats,
    Active,
    /// A `WaveInfo` arrived; the next message is its Wave PDU.
    AwaitWave {
        info: WaveInfo,
        at: u32,
    },
    /// A Close PDU arrived.
    Closed,
}

#[derive(Debug, Clone, Copy)]
struct Pending {
    block_no: u8,
    timestamp: u16,
    at: u32,
}

/// The audio output client for one channel. See the module documentation.
#[derive(Debug, Clone)]
pub struct SndClient {
    policy: Policy,
    state: State,
    server_version: u16,
    negotiated: Vec<AudioFormat>,
    pending: Vec<Pending>,
}

impl SndClient {
    /// Create a client.
    ///
    /// # Errors
    /// [`SndError::LimitExceeded`] when `policy.formats` is over `max_formats`.
    pub fn new(policy: Policy) -> Result<Self, SndError> {
        if policy.formats.len() > policy.max_formats {
            return Err(SndError::LimitExceeded("client format list"));
        }
        Ok(Self {
            policy,
            state: State::AwaitFormats,
            server_version: 0,
            negotiated: Vec::new(),
            pending: Vec::new(),
        })
    }

    /// The formats sent to the server; `wFormatNo` indexes this list.
    #[must_use]
    pub fn negotiated_formats(&self) -> &[AudioFormat] {
        &self.negotiated
    }

    /// Samples delivered whose confirm is still owed.
    #[must_use]
    pub fn unconfirmed(&self) -> usize {
        self.pending.len()
    }

    /// Whether the server closed audio and has not restarted it.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        matches!(self.state, State::Closed)
    }

    /// Process one received channel message. `now_ms` is the caller's millisecond clock; only
    /// differences of it are used (modulo 2^32).
    ///
    /// # Errors
    /// See [`SndError`]. The state is unchanged on error, except that a malformed Wave consumes
    /// the `WaveInfo` it answered, and a PDU that arrives instead of a Wave drops the half sample
    /// even if the PDU itself is then refused.
    pub fn receive(&mut self, msg: &[u8], now_ms: u32) -> Result<Output, SndError> {
        if let State::AwaitWave { info, at } = &self.state {
            let (info, at) = (info.clone(), *at);
            // A new `WaveInfo` or any headered PDU instead of the Wave abandons the half sample;
            // a Wave PDU has no header, so only the first octet tells them apart and a Wave
            // begins with four zero octets, which is no msgType.
            if msg.first() != Some(&0) || msg.len() < 4 || msg[..4] != [0, 0, 0, 0] {
                self.state = State::Active;
                let mut out = self.receive(msg, now_ms)?;
                out.events.insert(
                    0,
                    Event::Abandoned {
                        block_no: info.block_no,
                    },
                );
                return Ok(out);
            }
            return self.on_wave(msg, &info, at);
        }
        self.on_pdu(SndPdu::decode(msg)?, now_ms)
    }

    fn on_pdu(&mut self, pdu: SndPdu, now: u32) -> Result<Output, SndError> {
        match pdu {
            SndPdu::Formats(f) => self.on_formats(&f),
            SndPdu::Training(t) => self.on_training(&t),
            _ if matches!(self.state, State::AwaitFormats) => {
                Err(SndError::Unexpected("PDU before the formats"))
            }
            SndPdu::WaveInfo(w) => self.on_wave_info(w, now),
            SndPdu::Wave2(w) => self.on_wave2(w, now),
            SndPdu::Close => {
                self.state = State::Closed;
                Ok(Output {
                    send: Vec::new(),
                    events: alloc::vec![Event::Closed],
                })
            }
            SndPdu::Volume(v) => {
                if self.policy.flags & TSSNDCAPS_VOLUME == 0 {
                    return Err(SndError::NotAllowed("volume not advertised"));
                }
                Ok(Output {
                    send: Vec::new(),
                    events: alloc::vec![Event::Volume {
                        left: u16::try_from(v & 0xFFFF).unwrap_or(0),
                        right: u16::try_from(v >> 16).unwrap_or(0),
                    }],
                })
            }
            // 3.2.5.3.1.2: the client does nothing; 2.2.2.4: the key is for the UDP path, which
            // this client never advertises.
            SndPdu::Pitch(_) | SndPdu::CryptKey(_) => Ok(Output::default()),
            SndPdu::WaveEncrypt(_) | SndPdu::UdpWave(_) | SndPdu::UdpWaveLast(_) => Err(
                SndError::Unexpected("UDP PDU on a channel; the client advertises no port"),
            ),
            SndPdu::WaveConfirm(_) | SndPdu::QualityMode(_) => {
                Err(SndError::Unexpected("a client-to-server PDU"))
            }
        }
    }

    fn on_formats(&mut self, f: &Formats) -> Result<Output, SndError> {
        if f.formats.len() > self.policy.max_formats {
            return Err(SndError::LimitExceeded("server format list"));
        }
        let common: Vec<AudioFormat> = self
            .policy
            .formats
            .iter()
            .filter(|c| f.formats.contains(c))
            .cloned()
            .collect();
        if common.is_empty() {
            return Err(SndError::NotAvailable("no common audio format"));
        }
        let mut out = Output::default();
        // A Formats PDU restarts the protocol, also after Close (3.2.5.2.1.7).
        if let State::AwaitWave { info, .. } = &self.state {
            out.events.push(Event::Abandoned {
                block_no: info.block_no,
            });
        }
        self.pending.clear();
        self.state = State::Active;
        self.server_version = f.version;
        self.negotiated = common;
        let volume_on = self.policy.flags & TSSNDCAPS_VOLUME != 0;
        let pitch_on = self.policy.flags & TSSNDCAPS_PITCH != 0;
        out.send.push(SndPdu::Formats(Formats {
            flags: self.policy.flags,
            volume: if volume_on { self.policy.volume } else { 0 },
            pitch: if pitch_on { self.policy.pitch } else { 0 },
            dgram_port: 0,
            last_block_confirmed: 0,
            version: self.policy.version,
            formats: self.negotiated.clone(),
        }));
        if self.policy.version >= 6 && f.version >= 6 {
            out.send.push(SndPdu::QualityMode(self.policy.quality));
        }
        out.events.push(Event::Negotiated {
            server_version: f.version,
            formats: self.negotiated.clone(),
        });
        Ok(out)
    }

    fn on_training(&self, t: &Training) -> Result<Output, SndError> {
        if matches!(self.state, State::AwaitFormats) {
            return Err(SndError::Unexpected("Training before version exchange"));
        }
        Ok(Output {
            send: alloc::vec![SndPdu::Training(t.confirm())],
            events: alloc::vec![Event::Trained],
        })
    }

    fn check_sample(&self, format_no: u16, len: usize) -> Result<(), SndError> {
        if matches!(self.state, State::Closed) {
            return Err(SndError::Unexpected("audio after Close"));
        }
        if usize::from(format_no) >= self.negotiated.len() {
            return Err(SndError::NotAvailable("wFormatNo"));
        }
        if len > self.policy.max_sample {
            return Err(SndError::LimitExceeded("sample size"));
        }
        Ok(())
    }

    fn on_wave_info(&mut self, info: WaveInfo, now: u32) -> Result<Output, SndError> {
        self.check_sample(info.format_no, info.sample_len())?;
        self.state = State::AwaitWave { info, at: now };
        Ok(Output::default())
    }

    fn on_wave(&mut self, msg: &[u8], info: &WaveInfo, at: u32) -> Result<Output, SndError> {
        self.state = State::Active;
        let wave = Wave::decode(msg)?;
        if wave.data.len() != info.wave_len() {
            return Err(SndError::Invalid("Wave length against BodySize"));
        }
        let mut data = Vec::with_capacity(4 + wave.data.len());
        data.extend_from_slice(&info.head);
        data.extend_from_slice(&wave.data);
        self.deliver(
            Sample {
                block_no: info.block_no,
                timestamp: info.timestamp,
                format_no: info.format_no,
                audio_timestamp: None,
                data,
            },
            at,
        )
    }

    fn on_wave2(&mut self, w: Wave2, now: u32) -> Result<Output, SndError> {
        self.check_sample(w.format_no, w.data.len())?;
        self.deliver(
            Sample {
                block_no: w.block_no,
                timestamp: w.timestamp,
                format_no: w.format_no,
                audio_timestamp: Some(w.audio_timestamp),
                data: w.data,
            },
            now,
        )
    }

    fn deliver(&mut self, s: Sample, at: u32) -> Result<Output, SndError> {
        if self.policy.transport != Transport::DynamicLossy {
            if self.pending.iter().any(|p| p.block_no == s.block_no) {
                return Err(SndError::Duplicate("cBlockNo awaiting its confirm"));
            }
            if self.pending.len() >= self.policy.max_unconfirmed {
                return Err(SndError::LimitExceeded("unconfirmed samples"));
            }
            self.pending.push(Pending {
                block_no: s.block_no,
                timestamp: s.timestamp,
                at,
            });
        }
        Ok(Output {
            send: Vec::new(),
            events: alloc::vec![Event::Sample(s)],
        })
    }

    /// The sample of `block_no` was played: the Wave Confirm to send (3.2.5.2.1.6). Its timestamp
    /// is the sample's plus the milliseconds from receipt to `now_ms`, modulo 2^16.
    ///
    /// # Errors
    /// [`SndError::NotAvailable`] when no sample of that block awaits a confirm (including every
    /// block on a lossy transport).
    pub fn confirm(&mut self, block_no: u8, now_ms: u32) -> Result<SndPdu, SndError> {
        let i = self
            .pending
            .iter()
            .position(|p| p.block_no == block_no)
            .ok_or(SndError::NotAvailable("block awaiting confirm"))?;
        let p = self.pending.remove(i);
        let elapsed = now_ms.wrapping_sub(p.at);
        Ok(SndPdu::WaveConfirm(WaveConfirm {
            timestamp: p
                .timestamp
                .wrapping_add(u16::try_from(elapsed & 0xFFFF).unwrap_or(0)),
            block_no,
        }))
    }
}

// ---------------------------------------------------------------------------------------------
// The client on the dynamic channels (MS-RDPEA 2.1)
// ---------------------------------------------------------------------------------------------

/// Bounds of a [`SndDvc`]. The specification states none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DvcLimits {
    /// The most events held; the oldest is dropped beyond it ([`SndDvc::events_dropped`]).
    pub max_events: usize,
    /// The most unprompted messages (Wave Confirms) held for [`SndDvc::take_outgoing`].
    pub max_outgoing: usize,
}

impl Default for DvcLimits {
    fn default() -> Self {
        Self {
            max_events: 256,
            max_outgoing: 256,
        }
    }
}

#[derive(Debug)]
struct DvcState {
    policy: Policy,
    limits: DvcLimits,
    client: Option<SndClient>,
    /// The open channel and which of the two names it is.
    channel: Option<(u32, Transport)>,
    now_ms: u32,
    events: VecDeque<Event>,
    events_dropped: u64,
    outgoing: VecDeque<Vec<u8>>,
    ignored: u64,
    last_error: Option<SndError>,
}

impl DvcState {
    fn push_event(&mut self, e: Event) {
        if self.events.len() >= self.limits.max_events.max(1) {
            self.events.pop_front();
            self.events_dropped = self.events_dropped.saturating_add(1);
        }
        self.events.push_back(e);
    }

    fn ignore(&mut self, e: SndError) {
        self.ignored = self.ignored.saturating_add(1);
        self.last_error = Some(e);
    }
}

/// The audio output client on the two dynamic channels of MS-RDPEA 2.1, [`DVC_NAME`] (reliable) and
/// [`DVC_LOSSY_NAME`] (the lossy channel the specification pairs with UDP), as a
/// [`DvcHandler`] pair for [`DvcManager::register`].
///
/// The handlers run [`SndClient`] on whichever channel the server opens: the client is made when the
/// channel opens (so a new channel starts the protocol afresh), with [`Policy::transport`] set to
/// [`Transport::DynamicReliable`] or [`Transport::DynamicLossy`] to match the name, which is what makes
/// the lossy channel owe no Wave Confirm. A second channel is refused while one is open.
///
/// A [`DvcHandler`] has no clock and cannot return an error: the caller feeds the clock with
/// [`Self::set_time_ms`] before the manager handles a message, reads [`Event`]s with
/// [`Self::take_events`], and sends a Wave Confirm by calling [`Self::confirm`] and then sending
/// [`Self::take_outgoing`] on [`Self::channel_id`] (for example with
/// [`DvcManager::queue_message`]). A PDU the client refuses is ignored, as 3.1.5 says malformed,
/// unrecognized and out-of-sequence packets MUST be: it is counted ([`Self::ignored`],
/// [`Self::last_error`]) and nothing is sent for it.
///
/// Clones share one client. It is single-threaded (`Rc`); a call made while another holds the state
/// returns its default.
#[derive(Debug, Clone)]
pub struct SndDvc {
    inner: Rc<RefCell<DvcState>>,
}

struct DvcSide {
    inner: Rc<RefCell<DvcState>>,
    transport: Transport,
}

impl DvcHandler for DvcSide {
    fn open(&mut self, channel_id: u32, _priority: u8) -> bool {
        let Ok(mut s) = self.inner.try_borrow_mut() else {
            return false;
        };
        if s.channel.is_some() {
            return false;
        }
        let mut policy = s.policy.clone();
        policy.transport = self.transport;
        let Ok(client) = SndClient::new(policy) else {
            return false;
        };
        s.client = Some(client);
        s.channel = Some((channel_id, self.transport));
        true
    }

    fn message(&mut self, channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        let Ok(mut s) = self.inner.try_borrow_mut() else {
            return Vec::new();
        };
        if s.channel.map(|c| c.0) != Some(channel_id) {
            return Vec::new();
        }
        let now = s.now_ms;
        let Some(client) = s.client.as_mut() else {
            return Vec::new();
        };
        match client.receive(data, now) {
            Ok(out) => {
                let mut sent = Vec::new();
                for pdu in &out.send {
                    match pdu.encode() {
                        Ok(b) => sent.push(b),
                        Err(e) => s.ignore(SndError::Codec(e)),
                    }
                }
                for e in out.events {
                    s.push_event(e);
                }
                sent
            }
            Err(e) => {
                s.ignore(e);
                Vec::new()
            }
        }
    }

    fn closed(&mut self, channel_id: u32) {
        if let Ok(mut s) = self.inner.try_borrow_mut() {
            if s.channel.map(|c| c.0) == Some(channel_id) {
                s.channel = None;
                s.client = None;
                s.outgoing.clear();
            }
        }
    }
}

impl SndDvc {
    /// A client with `policy` (its `transport` is replaced by the channel's) and default limits.
    ///
    /// # Errors
    /// As [`SndClient::new`].
    pub fn new(policy: Policy) -> Result<Self, SndError> {
        Self::with_limits(policy, DvcLimits::default())
    }

    /// As [`Self::new`] with explicit limits.
    ///
    /// # Errors
    /// As [`SndClient::new`].
    pub fn with_limits(policy: Policy, limits: DvcLimits) -> Result<Self, SndError> {
        SndClient::new(policy.clone())?;
        Ok(Self {
            inner: Rc::new(RefCell::new(DvcState {
                policy,
                limits,
                client: None,
                channel: None,
                now_ms: 0,
                events: VecDeque::new(),
                events_dropped: 0,
                outgoing: VecDeque::new(),
                ignored: 0,
                last_error: None,
            })),
        })
    }

    /// The handler to register under [`DVC_NAME`].
    #[must_use]
    pub fn reliable_handler(&self) -> Box<dyn DvcHandler> {
        Box::new(DvcSide {
            inner: Rc::clone(&self.inner),
            transport: Transport::DynamicReliable,
        })
    }

    /// The handler to register under [`DVC_LOSSY_NAME`].
    #[must_use]
    pub fn lossy_handler(&self) -> Box<dyn DvcHandler> {
        Box::new(DvcSide {
            inner: Rc::clone(&self.inner),
            transport: Transport::DynamicLossy,
        })
    }

    /// Register both handlers with `manager` under their names.
    ///
    /// # Errors
    /// [`Error::Invalid`] when a name is already registered.
    pub fn register(&self, manager: &mut DvcManager) -> Result<(), Error> {
        manager.register(DVC_NAME.as_bytes(), self.reliable_handler())?;
        manager.register(DVC_LOSSY_NAME.as_bytes(), self.lossy_handler())
    }

    /// The caller's millisecond clock, read when the next message arrives and when a confirm is made.
    pub fn set_time_ms(&self, now_ms: u32) {
        if let Ok(mut s) = self.inner.try_borrow_mut() {
            s.now_ms = now_ms;
        }
    }

    /// The channel id of the open channel, for sending [`Self::take_outgoing`].
    #[must_use]
    pub fn channel_id(&self) -> Option<u32> {
        self.inner.try_borrow().ok()?.channel.map(|c| c.0)
    }

    /// The transport the open channel runs ([`Transport::DynamicReliable`] or
    /// [`Transport::DynamicLossy`]).
    #[must_use]
    pub fn transport(&self) -> Option<Transport> {
        self.inner.try_borrow().ok()?.channel.map(|c| c.1)
    }

    /// Drain the events.
    #[must_use]
    pub fn take_events(&self) -> Vec<Event> {
        self.inner
            .try_borrow_mut()
            .map(|mut s| s.events.drain(..).collect())
            .unwrap_or_default()
    }

    /// Events dropped because the queue was full.
    #[must_use]
    pub fn events_dropped(&self) -> u64 {
        self.inner.try_borrow().map_or(0, |s| s.events_dropped)
    }

    /// The sample of `block_no` was played: queue its Wave Confirm (3.2.5.2.1.6), timestamped from the
    /// clock of [`Self::set_time_ms`]. Send it with [`Self::take_outgoing`].
    ///
    /// # Errors
    /// [`SndError::NotAvailable`] with no open channel, no sample of that block awaiting a confirm, or on
    /// the lossy channel; [`SndError::LimitExceeded`] when too many messages are held.
    pub fn confirm(&self, block_no: u8) -> Result<(), SndError> {
        let mut s = self
            .inner
            .try_borrow_mut()
            .map_err(|_| SndError::Unexpected("client busy"))?;
        let now = s.now_ms;
        if s.outgoing.len() >= s.limits.max_outgoing {
            return Err(SndError::LimitExceeded("outgoing messages"));
        }
        let pdu = s
            .client
            .as_mut()
            .ok_or(SndError::NotAvailable("open channel"))?
            .confirm(block_no, now)?;
        let bytes = pdu.encode()?;
        s.outgoing.push_back(bytes);
        Ok(())
    }

    /// The messages to send on [`Self::channel_id`] unprompted (the Wave Confirms), taken.
    #[must_use]
    pub fn take_outgoing(&self) -> Vec<Vec<u8>> {
        self.inner
            .try_borrow_mut()
            .map(|mut s| s.outgoing.drain(..).collect())
            .unwrap_or_default()
    }

    /// Samples delivered whose confirm is still owed.
    #[must_use]
    pub fn unconfirmed(&self) -> usize {
        self.inner
            .try_borrow()
            .ok()
            .and_then(|s| s.client.as_ref().map(SndClient::unconfirmed))
            .unwrap_or(0)
    }

    /// PDUs ignored because the client refused them (3.1.5), since the start.
    #[must_use]
    pub fn ignored(&self) -> u64 {
        self.inner.try_borrow().map_or(0, |s| s.ignored)
    }

    /// The last refusal (no audio in it).
    #[must_use]
    pub fn last_error(&self) -> Option<SndError> {
        self.inner.try_borrow().ok()?.last_error
    }
}

// ---------------------------------------------------------------------------------------------
// The server over a virtual channel (MS-RDPEA 3.1.5, 3.3)
// ---------------------------------------------------------------------------------------------

/// The server's configuration and limits. Every limit is enforced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerPolicy {
    /// `wVersion` of the Server Audio Formats and Version PDU.
    pub version: u16,
    /// The formats offered, in order.
    pub formats: Vec<AudioFormat>,
    /// `cLastBlockConfirmed` of that PDU; the first sample's `cBlockNo` is one more (3.3.5.2.1.1).
    pub last_block_confirmed: u8,
    /// The data of the Training PDU (arbitrary, ignored by the client); empty sends none.
    pub training_data: Vec<u8>,
    /// How long to wait for the Client Audio Formats and Version PDU (arrow 3 ends the protocol);
    /// `None` for no timer (the specification names the event, not the duration; the product notes
    /// give Windows' own).
    pub formats_timeout_ms: Option<u32>,
    /// How long to wait for the Quality Mode PDU (arrow 6 goes on without it).
    pub quality_timeout_ms: Option<u32>,
    /// How long to wait for the Training Confirm PDU (arrow 19 ends the protocol).
    pub training_timeout_ms: Option<u32>,
    /// The most formats offered or accepted from the client.
    pub max_formats: usize,
    /// The most samples sent and not yet confirmed.
    pub max_unconfirmed: usize,
    /// `Some` to attempt UDP when the client advertises a valid port (3.1.5 arrow 7); `None`
    /// never attempts it (arrow 8).
    pub udp: Option<UdpServerPolicy>,
}

/// What the server needs to attempt the UDP path (3.1.5 arrows 7 and 9 to 16). The core has no
/// RNG and no timer, so the seed and the durations come from the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpServerPolicy {
    /// The Crypt Key PDU's seed (2.2.2.4), sent over the virtual channel once the UDP Training
    /// round trip succeeded. `Debug` redacts it.
    pub crypt_key: CryptKey,
    /// How long to wait for the Training Confirm PDU over UDP before sending another Training PDU
    /// (3.3.5.1.1.5 says "a certain amount of time"; Windows' own is in the product notes, not read
    /// for this change). `None` for no timer.
    pub training_timeout_ms: Option<u32>,
    /// Training PDUs sent again after the first before falling back to the virtual channel
    /// ("several retries", 3.3.5.1.1.5; the number is the caller's).
    pub training_retries: u32,
    /// The most octets of `Audio FragData` in one UDP Wave PDU or UDP Wave Last PDU. At least 1.
    pub fragment_size: usize,
}

impl UdpServerPolicy {
    /// A policy with `seed`, no timer, no retry and 1,200-octet fragments (this crate's choice, so
    /// a datagram stays under a common path MTU; the text states no size).
    #[must_use]
    pub fn new(seed: [u8; 32]) -> Self {
        Self {
            crypt_key: CryptKey { seed },
            training_timeout_ms: None,
            training_retries: 0,
            fragment_size: 1200,
        }
    }
}

/// The encryption of a Wave Encrypt PDU (3.3.5.2.1.3), supplied by the caller.
///
/// The text keys RC4 with a SHA-1 hash that includes "the field data", which is the data being
/// encrypted, so it cannot be followed as written (`docs/notes/rdpsnd.md`; an owner question). The
/// server therefore does not choose a keying: it hands the seed, the block number and the audio to
/// the implementor and sends what comes back.
pub trait WaveCipher {
    /// The encrypted data (the same length as `audio`) and the 8-octet signature for `audio` under
    /// `seed` and `block_no`. The signature is sent only when both versions are at least 5.
    ///
    /// # Errors
    /// Whatever the implementor refuses; the sample is not sent and no block number is used.
    fn seal(&mut self, seed: &[u8; 32], block_no: u8, audio: &[u8])
    -> Result<SealedWave, SndError>;
}

/// The result of [`WaveCipher::seal`].
#[derive(Clone, PartialEq, Eq)]
pub struct SealedWave {
    /// The encrypted audio, as it goes in the `data` field.
    pub data: Vec<u8>,
    /// The 8-octet `signature`.
    pub signature: [u8; 8],
}

impl fmt::Debug for SealedWave {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SealedWave({} octets)", self.data.len())
    }
}

/// The 8-octet signature of an `Audio FragData` (2.2.3.6.1, "the same as" 3.3.5.2.1.3): the first
/// eight octets of SHA-1 over the 32-octet seed, `cBlockNo` and three zero octets, then the audio
/// data. **Chosen reading, unverified**: for a UDP Wave the "field data" is read as the audio data
/// (which is not encrypted there), so the text is not circular as it is for Wave Encrypt.
#[must_use]
pub fn frag_signature(seed: &[u8; 32], block_no: u8, audio: &[u8]) -> [u8; 8] {
    let mut m = Vec::with_capacity(36 + audio.len());
    m.extend_from_slice(seed);
    m.extend_from_slice(&[block_no, 0, 0, 0]);
    m.extend_from_slice(audio);
    let h = crate::security::sha1(&m);
    [h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]
}

impl Default for ServerPolicy {
    fn default() -> Self {
        Self {
            version: 8,
            formats: Vec::new(),
            last_block_confirmed: 0,
            training_data: Vec::new(),
            formats_timeout_ms: None,
            quality_timeout_ms: None,
            training_timeout_ms: None,
            max_formats: 256,
            max_unconfirmed: 64,
            udp: None,
        }
    }
}

/// Where the server is, after the state diagram of 3.1.5.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerState {
    /// Before [`SndServer::start`].
    Idle,
    /// The Server Audio Formats and Version PDU is out; waiting for the client's (arrows 1 to 3).
    AwaitClientFormats,
    /// Both versions are at least 6: waiting for the Quality Mode PDU (arrow 5).
    AwaitQuality,
    /// The Training PDU is out; waiting for the confirm (arrows 17 to 19).
    AwaitTrainingConfirm,
    /// "Ready to Send Data through Virtual Channel".
    Ready,
    /// The Training PDU is out over UDP; waiting for the confirm over UDP (arrows 9 to 11).
    AwaitUdpTrainingConfirm,
    /// "Ready to Send Data through UDP" (arrows 12 to 15).
    ReadyUdp,
    /// The protocol ended (a timeout, or a Close PDU was sent).
    Terminated,
}

/// What happened to the server, for the caller to act on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerEvent {
    /// The client's formats arrived; `formats` is its list (sample `wFormatNo` indexes it).
    ClientFormats {
        /// The client's `wVersion`.
        version: u16,
        /// The client's `dwFlags` (`TSSNDCAPS_*`).
        flags: u32,
        /// The client's list.
        formats: Vec<AudioFormat>,
    },
    /// The client's Quality Mode.
    Quality(QualityMode),
    /// The Training Confirm arrived: data may be sent.
    Trained,
    /// A Wave Confirm for a sample sent.
    Confirmed {
        /// `cConfirmedBlockNo`.
        block_no: u8,
        /// `wTimeStamp` of the confirm.
        timestamp: u16,
    },
    /// The protocol ended (arrow 3 or 19).
    Terminated(&'static str),
    /// The UDP Training round trip succeeded and the Crypt Key PDU is in [`ServerOutput::send`]
    /// (arrows 10 and 12): samples go over UDP once the caller has sent it
    /// ([`SndServer::crypt_key_failed`] reports that it could not be).
    UdpReady,
    /// The UDP path was given up for the virtual channel (arrows 11 and 13).
    UdpFallback(&'static str),
}

/// The result of one input of the server.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServerOutput {
    /// PDUs to send over the virtual channel, in order.
    pub send: Vec<SndPdu>,
    /// PDUs to send as datagrams to the client's advertised port ([`SndServer::client_udp_port`]).
    pub udp: Vec<SndPdu>,
    /// Things for the caller to act on.
    pub events: Vec<ServerEvent>,
}

/// The audio output server over a virtual channel (the `RDPSND` static channel or a dynamic
/// channel): it sends the formats, trains, sends samples and closes, following the state diagram of
/// 3.1.5 without the UDP states. No I/O, no clock of its own (`now_ms` comes from the caller); a
/// refused input leaves the state as it was, which is the 3.1.5 rule that out-of-sequence and
/// malformed packets are ignored.
#[derive(Debug, Clone)]
pub struct SndServer {
    policy: ServerPolicy,
    state: ServerState,
    since_ms: u32,
    client_version: u16,
    client_flags: u32,
    client_formats: Vec<AudioFormat>,
    training: Option<(u16, u16)>,
    next_block: u8,
    unconfirmed: Vec<u8>,
    client_port: u16,
    udp_retries_left: u32,
}

impl SndServer {
    /// A server in [`ServerState::Idle`].
    ///
    /// # Errors
    /// [`SndError::LimitExceeded`] when `policy.formats` is over `max_formats`;
    /// [`SndError::Invalid`] when it is empty.
    pub fn new(policy: ServerPolicy) -> Result<Self, SndError> {
        if policy.formats.len() > policy.max_formats {
            return Err(SndError::LimitExceeded("server format list"));
        }
        if policy.formats.is_empty() {
            return Err(SndError::Invalid("no formats to offer"));
        }
        let next_block = policy.last_block_confirmed.wrapping_add(1);
        Ok(Self {
            policy,
            state: ServerState::Idle,
            since_ms: 0,
            client_version: 0,
            client_flags: 0,
            client_formats: Vec::new(),
            training: None,
            next_block,
            unconfirmed: Vec::new(),
            client_port: 0,
            udp_retries_left: 0,
        })
    }

    /// Where the server is.
    #[must_use]
    pub fn state(&self) -> ServerState {
        self.state
    }
    /// The client's list once it arrived; `wFormatNo` indexes it.
    #[must_use]
    pub fn client_formats(&self) -> &[AudioFormat] {
        &self.client_formats
    }
    /// The client's `wVersion` once its formats arrived.
    #[must_use]
    pub fn client_version(&self) -> u16 {
        self.client_version
    }
    /// Samples sent whose Wave Confirm has not arrived.
    #[must_use]
    pub fn unconfirmed(&self) -> usize {
        self.unconfirmed.len()
    }
    /// The `cBlockNo` the next sample will carry.
    #[must_use]
    pub fn next_block_no(&self) -> u8 {
        self.next_block
    }
    /// The `wDGramPort` the client advertised (0 before its formats arrive or when it wants the
    /// channel). Datagrams in [`ServerOutput::udp`] and the samples of
    /// [`Self::send_sample_udp`] go to this port.
    #[must_use]
    pub fn client_udp_port(&self) -> u16 {
        self.client_port
    }

    /// The connection is up (arrow 1): the Server Audio Formats and Version PDU to send first
    /// (3.3.5.1.1.1). `wDGramPort` is 0, the flags, volume and pitch are unused.
    ///
    /// # Errors
    /// [`SndError::Unexpected`] when already started.
    pub fn start(&mut self, now_ms: u32) -> Result<SndPdu, SndError> {
        if self.state != ServerState::Idle {
            return Err(SndError::Unexpected("already started"));
        }
        self.state = ServerState::AwaitClientFormats;
        self.since_ms = now_ms;
        Ok(SndPdu::Formats(Formats {
            flags: 0,
            volume: 0,
            pitch: 0,
            dgram_port: 0,
            last_block_confirmed: self.policy.last_block_confirmed,
            version: self.policy.version,
            formats: self.policy.formats.clone(),
        }))
    }

    fn training_pdu(&mut self, now_ms: u32) -> Result<SndPdu, SndError> {
        let stamp = u16::try_from(now_ms & 0xFFFF).unwrap_or(0);
        let t = Training::new(stamp, self.policy.training_data.clone())?;
        self.training = Some((t.timestamp, t.pack_size));
        self.state = ServerState::AwaitTrainingConfirm;
        self.since_ms = now_ms;
        Ok(SndPdu::Training(t))
    }

    /// Arrows 4 to 8: the Training PDU, over UDP when the client advertised a valid port (nonzero;
    /// the text does not define "valid" further, **unverified**) and the policy attempts UDP,
    /// else over the virtual channel.
    fn begin_training(&mut self, now_ms: u32, out: &mut ServerOutput) -> Result<(), SndError> {
        let retries = self.policy.udp.as_ref().map(|u| u.training_retries);
        match retries {
            Some(n) if self.client_port != 0 => {
                let pdu = self.training_pdu(now_ms)?;
                self.state = ServerState::AwaitUdpTrainingConfirm;
                self.udp_retries_left = n;
                out.udp.push(pdu);
            }
            _ => out.send.push(self.training_pdu(now_ms)?),
        }
        Ok(())
    }

    /// Arrows 11 and 13: give the UDP path up and train over the virtual channel.
    fn fall_back(&mut self, now_ms: u32, why: &'static str, out: &mut ServerOutput) {
        out.events.push(ServerEvent::UdpFallback(why));
        if let Ok(t) = self.training_pdu(now_ms) {
            out.send.push(t);
        }
    }

    /// Arrow 13: the Crypt Key PDU could not be sent. The server trains over the virtual channel.
    ///
    /// # Errors
    /// [`SndError::Unexpected`] unless [`ServerState::ReadyUdp`] with no sample sent yet.
    pub fn crypt_key_failed(&mut self, now_ms: u32) -> Result<ServerOutput, SndError> {
        if self.state != ServerState::ReadyUdp || !self.unconfirmed.is_empty() {
            return Err(SndError::Unexpected("no Crypt Key in flight"));
        }
        let mut out = ServerOutput::default();
        self.fall_back(now_ms, "crypt key", &mut out);
        Ok(out)
    }

    /// Timers (arrows 3, 6, 11 and 19). Call whenever the caller's clock moves.
    pub fn poll(&mut self, now_ms: u32) -> ServerOutput {
        let mut out = ServerOutput::default();
        let waited = now_ms.wrapping_sub(self.since_ms);
        match self.state {
            ServerState::AwaitClientFormats
                if self.policy.formats_timeout_ms.is_some_and(|t| waited >= t) =>
            {
                self.state = ServerState::Terminated;
                out.events.push(ServerEvent::Terminated("client formats"));
            }
            ServerState::AwaitQuality
                if self.policy.quality_timeout_ms.is_some_and(|t| waited >= t) =>
            {
                // Cannot fail: the same Training PDU was built from the same data once already.
                let _ = self.begin_training(now_ms, &mut out);
            }
            ServerState::AwaitUdpTrainingConfirm
                if self
                    .policy
                    .udp
                    .as_ref()
                    .and_then(|u| u.training_timeout_ms)
                    .is_some_and(|t| waited >= t) =>
            {
                if self.udp_retries_left > 0 {
                    // 3.3.5.1.1.5: send additional Training PDUs over UDP (the same one, so a
                    // confirm of any attempt echoes it).
                    self.udp_retries_left -= 1;
                    self.since_ms = now_ms;
                    if let Some((stamp, _)) = self.training {
                        if let Ok(t) = Training::new(stamp, self.policy.training_data.clone()) {
                            out.udp.push(SndPdu::Training(t));
                        }
                    }
                } else {
                    self.fall_back(now_ms, "training confirm", &mut out);
                }
            }
            ServerState::AwaitTrainingConfirm
                if self.policy.training_timeout_ms.is_some_and(|t| waited >= t) =>
            {
                self.state = ServerState::Terminated;
                out.events.push(ServerEvent::Terminated("training confirm"));
            }
            _ => {}
        }
        out
    }

    /// Process one message from the client.
    ///
    /// # Errors
    /// [`SndError::Unexpected`] for a PDU the state does not take (including any after the protocol
    /// ended), [`SndError::NotAvailable`] for an empty client list or a Wave Confirm for no sample
    /// sent, [`SndError::Invalid`] for a client format the server did not offer, a list over the
    /// bound or a Training Confirm that does not echo the Training PDU; the state is unchanged.
    pub fn receive(&mut self, msg: &[u8], now_ms: u32) -> Result<ServerOutput, SndError> {
        let pdu = SndPdu::decode(msg)?;
        let mut out = ServerOutput::default();
        match (self.state, pdu) {
            (ServerState::AwaitClientFormats, SndPdu::Formats(f)) => {
                if f.formats.is_empty() {
                    return Err(SndError::NotAvailable("client formats"));
                }
                if f.formats.len() > self.policy.max_formats {
                    return Err(SndError::Invalid("client format list size"));
                }
                if f.formats.iter().any(|c| !self.policy.formats.contains(c)) {
                    return Err(SndError::Invalid("client format not offered"));
                }
                self.client_version = f.version;
                self.client_flags = f.flags;
                self.client_port = f.dgram_port;
                self.client_formats.clone_from(&f.formats);
                out.events.push(ServerEvent::ClientFormats {
                    version: f.version,
                    flags: f.flags,
                    formats: f.formats,
                });
                if self.client_version >= 6 && self.policy.version >= 6 {
                    self.state = ServerState::AwaitQuality;
                    self.since_ms = now_ms;
                } else {
                    self.begin_training(now_ms, &mut out)?;
                }
            }
            (ServerState::AwaitQuality, SndPdu::QualityMode(q)) => {
                out.events.push(ServerEvent::Quality(q));
                self.begin_training(now_ms, &mut out)?;
            }
            (ServerState::AwaitTrainingConfirm, SndPdu::Training(t)) => {
                if self.training != Some((t.timestamp, t.pack_size)) || !t.data.is_empty() {
                    return Err(SndError::Invalid("training confirm"));
                }
                self.state = ServerState::Ready;
                out.events.push(ServerEvent::Trained);
            }
            (ServerState::Ready | ServerState::ReadyUdp, SndPdu::WaveConfirm(c)) => {
                self.confirm_block(c, &mut out)?;
            }
            (ServerState::Terminated, _) => return Err(SndError::Unexpected("protocol ended")),
            _ => return Err(SndError::Unexpected("PDU out of sequence")),
        }
        Ok(out)
    }

    fn confirm_block(&mut self, c: WaveConfirm, out: &mut ServerOutput) -> Result<(), SndError> {
        let i = self
            .unconfirmed
            .iter()
            .position(|b| *b == c.block_no)
            .ok_or(SndError::NotAvailable("sample awaiting confirm"))?;
        self.unconfirmed.remove(i);
        out.events.push(ServerEvent::Confirmed {
            block_no: c.block_no,
            timestamp: c.timestamp,
        });
        Ok(())
    }

    /// Process one datagram from the client's port (arrows 10 and 15). Only the Training Confirm PDU
    /// in [`ServerState::AwaitUdpTrainingConfirm`] and the Wave Confirm PDU in
    /// [`ServerState::ReadyUdp`] are taken. That a Wave Confirm may come over UDP is this crate's
    /// reading (3.2.5.2.1.6 says the same channel; **unverified**): it is also taken from
    /// [`Self::receive`].
    ///
    /// On the Training Confirm the Crypt Key PDU is queued in [`ServerOutput::send`]: it MUST go over
    /// a virtual channel (3.3.5.1.1.6) and is sent only after this round trip.
    ///
    /// # Errors
    /// As [`Self::receive`]; the state is unchanged.
    pub fn receive_udp(&mut self, datagram: &[u8], now_ms: u32) -> Result<ServerOutput, SndError> {
        let _ = now_ms;
        let pdu = SndPdu::decode(datagram)?;
        let mut out = ServerOutput::default();
        match (self.state, pdu) {
            (ServerState::AwaitUdpTrainingConfirm, SndPdu::Training(t)) => {
                if self.training != Some((t.timestamp, t.pack_size)) || !t.data.is_empty() {
                    return Err(SndError::Invalid("training confirm"));
                }
                let key = self
                    .policy
                    .udp
                    .as_ref()
                    .ok_or(SndError::Unexpected("UDP not attempted"))?
                    .crypt_key
                    .clone();
                self.state = ServerState::ReadyUdp;
                out.send.push(SndPdu::CryptKey(key));
                out.events.push(ServerEvent::UdpReady);
            }
            (ServerState::ReadyUdp, SndPdu::WaveConfirm(c)) => {
                self.confirm_block(c, &mut out)?;
            }
            (ServerState::Terminated, _) => return Err(SndError::Unexpected("protocol ended")),
            _ => return Err(SndError::Unexpected("datagram out of sequence")),
        }
        Ok(out)
    }

    fn udp_ready(&self, format_no: u16) -> Result<&UdpServerPolicy, SndError> {
        if self.state != ServerState::ReadyUdp {
            return Err(SndError::Unexpected("not ready to send data over UDP"));
        }
        if usize::from(format_no) >= self.client_formats.len() {
            return Err(SndError::NotAvailable("client format number"));
        }
        if self.unconfirmed.len() >= self.policy.max_unconfirmed {
            return Err(SndError::LimitExceeded("unconfirmed samples"));
        }
        self.policy
            .udp
            .as_ref()
            .ok_or(SndError::Unexpected("UDP not attempted"))
    }

    fn both_at_least_5(&self) -> bool {
        self.client_version >= 5 && self.policy.version >= 5
    }

    /// Send one sample as UDP Wave PDUs and a final UDP Wave Last PDU (arrow 14, 3.3.5.2.1.4 and
    /// 3.3.5.2.1.5): the datagrams, in order, for the client's port. The `Audio FragData` is the
    /// signature ([`frag_signature`]) then `sample`, cut into pieces of at most
    /// `UdpServerPolicy::fragment_size`; `cFragNo` counts from 0 and `wTotalSize` is the length of the
    /// whole `Audio FragData` (the reading of `docs/notes/rdpsnd.md`). The data is signed, not
    /// encrypted. `cBlockNo` is as for [`Self::send_sample`].
    ///
    /// # Errors
    /// [`SndError::Unexpected`] unless [`ServerState::ReadyUdp`]; [`SndError::NotAllowed`] unless both
    /// versions are at least 5; [`SndError::NotAvailable`] for a format number outside the client's
    /// list; [`SndError::LimitExceeded`] at `max_unconfirmed` or for a sample needing more than
    /// 0x8000 fragments; [`SndError::Invalid`] for an empty sample or a zero fragment size;
    /// [`SndError::Codec`] when `wTotalSize` does not fit. A failed send does not use the block number.
    pub fn send_sample_udp(
        &mut self,
        now_ms: u32,
        format_no: u16,
        sample: &[u8],
    ) -> Result<Vec<Vec<u8>>, SndError> {
        let policy = self.udp_ready(format_no)?;
        if !self.both_at_least_5() {
            return Err(SndError::NotAllowed(
                "UDP Wave needs versions of at least 5",
            ));
        }
        let size = policy.fragment_size;
        if sample.is_empty() || size == 0 {
            return Err(SndError::Invalid("UDP sample or fragment size"));
        }
        let block_no = self.next_block;
        let mut frag_data = Vec::with_capacity(8 + sample.len());
        frag_data.extend_from_slice(&frag_signature(&policy.crypt_key.seed, block_no, sample));
        frag_data.extend_from_slice(sample);
        let total_size =
            u16::try_from(frag_data.len()).map_err(|_| Error::TooLong("wTotalSize"))?;
        let pieces: Vec<&[u8]> = frag_data.chunks(size).collect();
        if pieces.len() > 0x8000 {
            return Err(SndError::LimitExceeded("UDP fragments"));
        }
        let stamp = u16::try_from(now_ms & 0xFFFF).unwrap_or(0);
        let mut out = Vec::with_capacity(pieces.len());
        for (i, piece) in pieces.iter().enumerate() {
            let pdu = if i + 1 == pieces.len() {
                SndPdu::UdpWaveLast(UdpWaveLast {
                    total_size,
                    timestamp: stamp,
                    format_no,
                    block_no,
                    data: piece.to_vec(),
                })
            } else {
                SndPdu::UdpWave(UdpWave {
                    block_no,
                    frag_no: u16::try_from(i)
                        .map_err(|_| SndError::LimitExceeded("UDP fragments"))?,
                    data: piece.to_vec(),
                })
            };
            out.push(pdu.encode()?);
        }
        self.unconfirmed.push(block_no);
        self.next_block = block_no.wrapping_add(1);
        Ok(out)
    }

    /// Send one sample as a Wave Encrypt PDU (arrow 14, 3.3.5.2.1.3): the datagram for the client's
    /// port. The encryption and the signature are `cipher`'s: the specification's keying cannot be
    /// followed as written (see [`WaveCipher`]), so this crate does not choose one. The signature
    /// goes on the wire only when both versions are at least 5.
    ///
    /// # Errors
    /// As [`Self::send_sample_udp`] without the version rule; [`SndError::Invalid`] when the cipher
    /// returns data of another length than the sample, and whatever the cipher returns.
    pub fn send_sample_encrypted(
        &mut self,
        now_ms: u32,
        format_no: u16,
        sample: &[u8],
        cipher: &mut dyn WaveCipher,
    ) -> Result<Vec<u8>, SndError> {
        let policy = self.udp_ready(format_no)?;
        if sample.is_empty() {
            return Err(SndError::Invalid("UDP sample"));
        }
        let block_no = self.next_block;
        let sealed = cipher.seal(&policy.crypt_key.seed, block_no, sample)?;
        if sealed.data.len() != sample.len() {
            return Err(SndError::Invalid("encrypted data length"));
        }
        let pdu = SndPdu::WaveEncrypt(WaveEncrypt {
            timestamp: u16::try_from(now_ms & 0xFFFF).unwrap_or(0),
            format_no,
            block_no,
            signature: self.both_at_least_5().then_some(sealed.signature),
            data: sealed.data,
        })
        .encode()?;
        self.unconfirmed.push(block_no);
        self.next_block = block_no.wrapping_add(1);
        Ok(pdu)
    }

    /// Send one sample (arrow 20, 3.3.5.2.1.1): the `WaveInfo` and Wave messages, in that order, each
    /// one channel message. `format_no` indexes the client's list; the sample is longer than four
    /// octets; `cBlockNo` is one more than the last sample's (255 then 0).
    ///
    /// # Errors
    /// [`SndError::Unexpected`] unless [`ServerState::Ready`]; [`SndError::NotAvailable`] for a format
    /// number outside the client's list; [`SndError::LimitExceeded`] at `max_unconfirmed`;
    /// [`SndError::Codec`] for a sample of four octets or fewer or one that does not fit `BodySize`.
    /// A failed send does not use the block number.
    pub fn send_sample(
        &mut self,
        now_ms: u32,
        format_no: u16,
        sample: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), SndError> {
        if self.state != ServerState::Ready {
            return Err(SndError::Unexpected("not ready to send data"));
        }
        if usize::from(format_no) >= self.client_formats.len() {
            return Err(SndError::NotAvailable("client format number"));
        }
        if self.unconfirmed.len() >= self.policy.max_unconfirmed {
            return Err(SndError::LimitExceeded("unconfirmed samples"));
        }
        let stamp = u16::try_from(now_ms & 0xFFFF).unwrap_or(0);
        let pair = encode_wave_pair(stamp, format_no, self.next_block, sample)?;
        self.unconfirmed.push(self.next_block);
        self.next_block = self.next_block.wrapping_add(1);
        Ok(pair)
    }

    /// End the protocol with a Close PDU (arrows 16 and 22 do this on a failure to send): the PDU to
    /// send. Afterwards only a new server (a new Server Audio Formats and Version PDU) restarts audio.
    ///
    /// # Errors
    /// [`SndError::Unexpected`] before the start or after the end.
    pub fn close(&mut self) -> Result<SndPdu, SndError> {
        if matches!(self.state, ServerState::Idle | ServerState::Terminated) {
            return Err(SndError::Unexpected("nothing to close"));
        }
        self.state = ServerState::Terminated;
        Ok(SndPdu::Close)
    }
}
