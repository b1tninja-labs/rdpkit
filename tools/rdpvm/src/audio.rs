//! Audio playback from the console (MS-RDPEA), opt-in through [`crate::console::Options::audio`].
//!
//! Three static channels are requested: `RDPSND`, `drdynvc` (for `AUDIO_PLAYBACK_DVC`) and `RDPDR` with no device in
//! it, without which a Hyper-V console was seen not to create the audio dynamic channel (`docs/notes/live-rdpvm.md`).
//! The lossy dynamic channel is not accepted, and no microphone channel is.
//!
//! PCM is negotiated: every PCM format the server lists, and no other. Only when it lists no PCM at all is its own
//! list accepted, and the data handed out is then what [`AudioFormatInfo::format_tag`] says.
//!
//! Blocks wait in a queue of at most [`AUDIO_QUEUE_BYTES`] octets and [`AUDIO_QUEUE_BLOCKS`] blocks. A block is
//! confirmed to the server (2.2.3.8) when it leaves the queue: copied out whole by the caller, or dropped, oldest
//! first, to make room. Audio is held nowhere else and is not logged.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::convert::Infallible;
use std::rc::Rc;

use rdpkit::channel_host::{
    ChannelEndpoint, ChannelHost, DriveChannel, DvcChannel, EndpointError, HostError,
};
use rdpkit::dvc_manager::{DvcHandler, DvcLimits, DvcManager};
use rdpkit::rdpdr::{self, DriveBackend, NtStatus, OpenRequest, WriteOffset};
use rdpkit::rdpsnd::{self, Policy, SndClient, SndPdu, Transport};
use rdpkit::session::{Event, Session};

/// The most audio held for the caller, in octets: about three seconds of 44.1 kHz 16-bit stereo.
pub const AUDIO_QUEUE_BYTES: usize = 512 * 1024;

/// The most blocks held: under the 64 unconfirmed blocks the channel client allows.
pub const AUDIO_QUEUE_BLOCKS: usize = 60;

const _: () = assert!(AUDIO_QUEUE_BLOCKS < 64);

/// The shape of the audio handed out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioFormatInfo {
    /// `wFormatTag`; 1 is PCM.
    pub format_tag: u16,
    /// Interleaved channels.
    pub channels: u16,
    /// Samples per second of one channel.
    pub samples_per_sec: u32,
    /// Bits of one sample of one channel.
    pub bits_per_sample: u16,
    /// Octets of one frame (PCM) or one codec block.
    pub block_align: u16,
}

/// What one [`crate::console::Console::take_audio`] brought.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AudioRead {
    /// Octets written.
    pub len: usize,
    /// The format of what was written; with nothing written, of what waits, `None` when nothing does.
    pub format: Option<AudioFormatInfo>,
    /// Octets still queued, of any format.
    pub queued: usize,
    /// Octets dropped since the connection because the caller fell behind.
    pub dropped: u64,
    /// The server has opened an audio channel.
    pub channel: bool,
    /// A format list has been agreed with the server.
    pub negotiated: bool,
}

/// Which of the two transports a block came on, and so where its confirm goes.
const STATIC: usize = 0;
const DYNAMIC: usize = 1;

struct Block {
    origin: usize,
    /// The channel client that delivered it; a newer one must not confirm it.
    epoch: u32,
    number: u8,
    format: AudioFormatInfo,
    /// The index in the negotiated list: two entries can look alike in `format` and still differ (`cbSize` data).
    format_no: u16,
    data: Vec<u8>,
    taken: usize,
}

impl Block {
    fn remaining(&self) -> usize {
        self.data.len() - self.taken
    }
}

struct Departed {
    origin: usize,
    epoch: u32,
    block_no: u8,
}

/// The bounded queue and the blocks that left it and are owed a confirm.
#[derive(Default)]
struct Queue {
    blocks: VecDeque<Block>,
    octets: usize,
    dropped: u64,
    departed: Vec<Departed>,
}

impl Queue {
    fn pop(&mut self) -> Option<Block> {
        let block = self.blocks.pop_front()?;
        self.octets -= block.remaining();
        self.departed.push(Departed {
            origin: block.origin,
            epoch: block.epoch,
            block_no: block.number,
        });
        Some(block)
    }

    fn drop_oldest(&mut self) {
        if let Some(block) = self.pop() {
            self.dropped = self.dropped.saturating_add(block.remaining() as u64);
        }
    }

    fn push(&mut self, block: Block) {
        while !self.blocks.is_empty()
            && (self.blocks.len() >= AUDIO_QUEUE_BLOCKS
                || self.octets + block.data.len() > AUDIO_QUEUE_BYTES)
        {
            self.drop_oldest();
        }
        self.octets += block.data.len();
        self.blocks.push_back(block);
        // One block larger than the whole queue is dropped too; the channel client refuses it first.
        if self.octets > AUDIO_QUEUE_BYTES {
            self.drop_oldest();
        }
    }

    /// Copies whole frames of one format into `out`. `Err` names the format whose frame does not fit.
    fn take(
        &mut self,
        out: &mut [u8],
    ) -> Result<(usize, Option<AudioFormatInfo>), AudioFormatInfo> {
        let Some(front) = self.blocks.front() else {
            return Ok((0, None));
        };
        let (format, format_no, epoch) = (front.format, front.format_no, front.epoch);
        // No room at all is a question (what waits?), not a copy that is too small.
        if out.is_empty() {
            return Ok((0, Some(format)));
        }
        let unit = unit(format);
        if out.len() < unit {
            return Err(format);
        }
        let room = out.len() - out.len() % unit;
        let mut written = 0;
        while written < room {
            let Some(block) = self.blocks.front_mut() else {
                break;
            };
            if (block.format, block.format_no, block.epoch) != (format, format_no, epoch) {
                break;
            }
            let n = block.remaining().min(room - written);
            out[written..written + n].copy_from_slice(&block.data[block.taken..block.taken + n]);
            block.taken += n;
            written += n;
            self.octets -= n;
            if block.remaining() == 0 {
                self.pop();
            }
        }
        // With nothing written (only empty blocks were waiting), the format is that of what still waits.
        let shown = if written > 0 {
            Some(format)
        } else {
            self.blocks.front().map(|b| b.format)
        };
        Ok((written, shown))
    }
}

/// A PCM format worth offering: a frame is every channel's sample, so `block_align` must say so, or a caller that
/// computes frames from the other fields splits them differently from [`Queue::take`].
fn usable_pcm(f: &rdpsnd::AudioFormat) -> bool {
    f.is_pcm()
        && f.channels > 0
        && f.samples_per_sec > 0
        && f.bits_per_sample > 0
        && f.bits_per_sample % 8 == 0
        && u32::from(f.block_align) == u32::from(f.channels) * u32::from(f.bits_per_sample) / 8
}

/// What is not split between two reads: a PCM frame; anything else is a stream of octets here.
fn unit(format: AudioFormatInfo) -> usize {
    if format.format_tag == rdpsnd::format_tag::PCM {
        usize::from(format.block_align).max(1)
    } else {
        1
    }
}

/// The channel client of one transport.
#[derive(Default)]
struct Player {
    client: Option<SndClient>,
    epoch: u32,
    /// The dynamic channel's id while it is open.
    channel: Option<u32>,
    negotiated: bool,
}

#[derive(Default)]
struct Shared {
    now_ms: u32,
    queue: Queue,
    players: [Player; 2],
    /// Confirms for the static channel.
    static_out: Vec<Vec<u8>>,
    /// Confirms already made (the client has forgotten the block) that a full send queue refused: still owed.
    retry: Vec<(usize, Option<u32>, Vec<u8>)>,
}

impl Shared {
    fn restart(&mut self, origin: usize) {
        let player = &mut self.players[origin];
        player.client = None;
        player.negotiated = false;
        player.epoch = player.epoch.wrapping_add(1);
        // A confirm for the old session's block means nothing to the new one.
        self.retry.retain(|(o, ..)| *o != origin);
    }

    /// One whole channel message; the replies. A PDU the client refuses is ignored, as MS-RDPEA 3.1.5 asks.
    fn message(&mut self, origin: usize, message: &[u8]) -> Vec<Vec<u8>> {
        // A Formats PDU starts the protocol afresh, and its list is what the client may choose from. (A Wave PDU,
        // which has no header, begins with zero.)
        if message.first() == Some(&rdpsnd::SNDC_FORMATS) {
            if let Ok(SndPdu::Formats(offer)) = SndPdu::decode(message) {
                self.restart(origin);
                let mut formats: Vec<_> = offer
                    .formats
                    .iter()
                    .filter(|f| usable_pcm(f))
                    .cloned()
                    .collect();
                if formats.is_empty() {
                    // No PCM the caller could rely on: the server's other formats, never a PCM entry that lies.
                    formats = offer.formats.into_iter().filter(|f| !f.is_pcm()).collect();
                }
                let policy = Policy {
                    transport: if origin == STATIC {
                        Transport::Static
                    } else {
                        Transport::DynamicReliable
                    },
                    formats,
                    // Volume is not applied here, so it is not claimed.
                    flags: rdpsnd::TSSNDCAPS_ALIVE,
                    max_sample: AUDIO_QUEUE_BYTES,
                    ..Policy::default()
                };
                // With nothing the caller can use there is no player, and the server hears nothing back.
                self.players[origin].client = if policy.formats.is_empty() {
                    None
                } else {
                    SndClient::new(policy).ok()
                };
            }
        }
        let now = self.now_ms;
        let player = &mut self.players[origin];
        let Some(client) = player.client.as_mut() else {
            return Vec::new();
        };
        let Ok(output) = client.receive(message, now) else {
            return Vec::new();
        };
        for event in output.events {
            match event {
                rdpsnd::Event::Negotiated { .. } => player.negotiated = true,
                rdpsnd::Event::Sample(sample) => {
                    let Some(f) = client
                        .negotiated_formats()
                        .get(usize::from(sample.format_no))
                    else {
                        continue;
                    };
                    let format = AudioFormatInfo {
                        format_tag: f.format_tag,
                        channels: f.channels,
                        samples_per_sec: f.samples_per_sec,
                        bits_per_sample: f.bits_per_sample,
                        block_align: f.block_align,
                    };
                    let mut data = sample.data;
                    data.truncate(data.len() - data.len() % unit(format));
                    self.queue.push(Block {
                        origin,
                        epoch: player.epoch,
                        number: sample.block_no,
                        format,
                        format_no: sample.format_no,
                        data,
                        taken: 0,
                    });
                }
                _ => {}
            }
        }
        output
            .send
            .iter()
            .filter_map(|pdu| pdu.encode().ok())
            .collect()
    }

    /// The confirms of the blocks that left the queue, with where each goes.
    fn confirms(&mut self) -> Vec<(usize, Option<u32>, Vec<u8>)> {
        let now = self.now_ms;
        let mut out = std::mem::take(&mut self.retry);
        for gone in std::mem::take(&mut self.queue.departed) {
            let player = &mut self.players[gone.origin];
            if player.epoch != gone.epoch {
                continue;
            }
            let confirm = player
                .client
                .as_mut()
                .and_then(|c| c.confirm(gone.block_no, now).ok())
                .and_then(|pdu| pdu.encode().ok());
            if let Some(bytes) = confirm {
                out.push((gone.origin, player.channel, bytes));
            }
        }
        out
    }

    /// Hands every owed confirm to its channel. `queue` files one on the dynamic channel; a refusal because the
    /// send queue is full keeps the confirm owed for the next call, any other refusal (the channel is closed or on
    /// its way out, so the server is not waiting) drops it.
    fn deliver(&mut self, mut queue: impl FnMut(u32, &[u8]) -> Result<(), rdpkit::Error>) {
        for (origin, channel, bytes) in self.confirms() {
            if origin == STATIC {
                self.static_out.push(bytes);
            } else if let Some(id) = channel {
                if let Err(rdpkit::Error::TooLong(_)) = queue(id, &bytes) {
                    self.retry.push((origin, channel, bytes));
                }
            }
        }
    }
}

/// The `RDPSND` static channel.
struct StaticSide(Rc<RefCell<Shared>>);

impl ChannelEndpoint for StaticSide {
    fn receive(&mut self, _now_ms: u64, message: &[u8]) -> Result<Vec<Vec<u8>>, EndpointError> {
        Ok(self.0.borrow_mut().message(STATIC, message))
    }

    fn drain(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.0.borrow_mut().static_out)
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }
}

/// `AUDIO_PLAYBACK_DVC`.
struct DynamicSide(Rc<RefCell<Shared>>);

impl DvcHandler for DynamicSide {
    fn open(&mut self, channel_id: u32, _priority: u8) -> bool {
        let mut shared = self.0.borrow_mut();
        if shared.players[DYNAMIC].channel.is_some() {
            return false;
        }
        shared.restart(DYNAMIC);
        shared.players[DYNAMIC].channel = Some(channel_id);
        true
    }

    fn message(&mut self, channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        let mut shared = self.0.borrow_mut();
        if shared.players[DYNAMIC].channel != Some(channel_id) {
            return Vec::new();
        }
        shared.message(DYNAMIC, data)
    }

    fn closed(&mut self, channel_id: u32) {
        let mut shared = self.0.borrow_mut();
        if shared.players[DYNAMIC].channel == Some(channel_id) {
            shared.restart(DYNAMIC);
            shared.players[DYNAMIC].channel = None;
        }
    }
}

/// The device channel carries no device; no request can reach a file.
struct NoDrives;

impl DriveBackend for NoDrives {
    type Handle = Infallible;

    fn open(&mut self, _request: &OpenRequest) -> Result<Infallible, NtStatus> {
        Err(NtStatus::NOT_SUPPORTED)
    }

    fn close(&mut self, handle: Infallible, _delete: bool) -> Result<(), NtStatus> {
        match handle {}
    }

    fn read(
        &mut self,
        handle: &mut Infallible,
        _offset: u64,
        _length: u32,
    ) -> Result<Vec<u8>, NtStatus> {
        match *handle {}
    }

    fn write(
        &mut self,
        handle: &mut Infallible,
        _offset: WriteOffset,
        _data: &[u8],
    ) -> Result<u32, NtStatus> {
        match *handle {}
    }
}

/// The playback side of one console.
pub(crate) struct Audio {
    host: ChannelHost,
    shared: Rc<RefCell<Shared>>,
}

impl Audio {
    /// Requests the channels in `session`'s Connect Initial.
    pub(crate) fn new(session: &mut Session) -> Result<Self, String> {
        let shared = Rc::new(RefCell::new(Shared::default()));
        let mut host = ChannelHost::new();
        let drives = rdpdr::Session::new(NoDrives, rdpdr::Policy::default(), Vec::new())
            .map_err(|e| format!("device channel: {e}"))?;
        let mut manager = DvcManager::new(DvcLimits::default());
        manager
            .register(
                rdpsnd::DVC_NAME.as_bytes(),
                Box::new(DynamicSide(Rc::clone(&shared))),
            )
            .map_err(|e| format!("dynamic channel: {e}"))?;
        host.attach(
            rdpsnd::CHANNEL_NAME,
            Box::new(StaticSide(Rc::clone(&shared))),
        )
        .and_then(|()| {
            host.attach(
                DriveChannel::<NoDrives>::NAME,
                Box::new(DriveChannel::new(drives)),
            )
        })
        .and_then(|()| host.attach(DvcChannel::NAME, Box::new(DvcChannel::new(manager))))
        .map_err(|e| format!("channels: {e}"))?;
        host.configure(session)
            .map_err(|e| format!("channels: {e}"))?;
        Ok(Self { host, shared })
    }

    /// A message a channel driver refuses is dropped and the console goes on; a session that refuses a send does not.
    fn keep_going(result: Result<(), HostError>) -> Result<(), String> {
        match result {
            Ok(()) | Err(HostError::Endpoint { .. }) => Ok(()),
            Err(e) => Err(format!("channels: {e}")),
        }
    }

    fn set_time(&self, now_ms: u64) {
        self.shared.borrow_mut().now_ms = u32::try_from(now_ms & 0xFFFF_FFFF).unwrap_or(0);
    }

    /// One session event.
    pub(crate) fn on_event(
        &mut self,
        session: &mut Session,
        now_ms: u64,
        event: &Event,
    ) -> Result<(), String> {
        self.set_time(now_ms);
        Self::keep_going(
            self.host
                .handle_event(session, now_ms, event)
                .map(|_consumed| ()),
        )?;
        // The device driver's events are of no use here; they must not pile up.
        if let Some(drives) = self
            .host
            .endpoint_mut::<DriveChannel<NoDrives>>(DriveChannel::<NoDrives>::NAME)
        {
            drop(drives.take_events());
        }
        self.send_confirms(session)
    }

    fn send_confirms(&mut self, session: &mut Session) -> Result<(), String> {
        let mut dvc = self.host.endpoint_mut::<DvcChannel>(DvcChannel::NAME);
        self.shared.borrow_mut().deliver(|id, bytes| {
            dvc.as_mut()
                .map_or(Err(rdpkit::Error::Invalid("DVC channel absent")), |d| {
                    d.manager_mut().queue_message(id, bytes)
                })
        });
        Self::keep_going(self.host.pump(session))
    }

    /// Copies queued audio into `out`. `Err` is the format whose frame does not fit; nothing was taken.
    pub(crate) fn take(&mut self, out: &mut [u8]) -> Result<AudioRead, AudioFormatInfo> {
        let mut shared = self.shared.borrow_mut();
        let (len, format) = shared.queue.take(out)?;
        Ok(AudioRead {
            len,
            format,
            queued: shared.queue.octets,
            dropped: shared.queue.dropped,
            channel: shared.players[DYNAMIC].channel.is_some()
                || shared.players[STATIC].client.is_some(),
            negotiated: shared.players.iter().any(|p| p.negotiated),
        })
    }

    /// Confirms what [`Self::take`] used up.
    pub(crate) fn confirm_taken(
        &mut self,
        session: &mut Session,
        now_ms: u64,
    ) -> Result<(), String> {
        self.set_time(now_ms);
        self.send_confirms(session)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rdpkit::rdpsnd::{AudioFormat, Formats, Wave2};

    fn formats(list: Vec<AudioFormat>) -> Vec<u8> {
        SndPdu::Formats(Formats {
            flags: 0,
            volume: 0,
            pitch: 0,
            dgram_port: 0,
            last_block_confirmed: 0,
            version: 8,
            formats: list,
        })
        .encode()
        .unwrap()
    }

    fn wave(block_no: u8, format_no: u16, data: Vec<u8>) -> Vec<u8> {
        SndPdu::Wave2(Wave2 {
            timestamp: 100,
            format_no,
            block_no,
            audio_timestamp: 0,
            data,
        })
        .encode()
        .unwrap()
    }

    fn pcm(channels: u16, rate: u32) -> AudioFormat {
        AudioFormat::pcm(channels, rate, 16).unwrap()
    }

    fn a_law() -> AudioFormat {
        AudioFormat {
            format_tag: rdpsnd::format_tag::ALAW,
            bits_per_sample: 8,
            block_align: 2,
            avg_bytes_per_sec: 16_000,
            ..pcm(2, 8_000)
        }
    }

    fn accepted(replies: &[Vec<u8>]) -> Vec<AudioFormat> {
        match SndPdu::decode(&replies[0]).unwrap() {
            SndPdu::Formats(f) => f.formats,
            other => panic!("{other:?}"),
        }
    }

    fn confirmed(shared: &mut Shared) -> Vec<u8> {
        shared
            .confirms()
            .into_iter()
            .map(|(_, _, b)| match SndPdu::decode(&b).unwrap() {
                SndPdu::WaveConfirm(c) => c.block_no,
                other => panic!("{other:?}"),
            })
            .collect()
    }

    fn ready() -> Shared {
        let mut shared = Shared::default();
        shared.message(STATIC, &formats(vec![pcm(2, 48_000), pcm(1, 8_000)]));
        shared
    }

    #[test]
    fn only_the_servers_pcm_is_accepted_and_everything_only_when_it_has_none() {
        let mut shared = Shared::default();
        let replies = shared.message(
            STATIC,
            &formats(vec![a_law(), pcm(2, 48_000), pcm(1, 7_350)]),
        );
        assert_eq!(accepted(&replies), [pcm(2, 48_000), pcm(1, 7_350)]);
        let replies = shared.message(STATIC, &formats(vec![a_law()]));
        assert_eq!(accepted(&replies), [a_law()]);
    }

    #[test]
    fn a_block_is_confirmed_when_the_last_of_it_is_copied_out() {
        let mut shared = ready();
        shared.message(STATIC, &wave(1, 0, (0..16).collect()));
        shared.message(STATIC, &wave(2, 0, (16..24).collect()));
        assert_eq!(confirmed(&mut shared), [0_u8; 0]);
        // Ten octets hold two four-octet frames.
        let mut out = [0xEE; 10];
        assert_eq!(shared.queue.take(&mut out).unwrap().0, 8);
        assert_eq!(out, [0, 1, 2, 3, 4, 5, 6, 7, 0xEE, 0xEE]);
        assert_eq!(confirmed(&mut shared), [0_u8; 0]);
        let mut out = [0; 64];
        let (n, format) = shared.queue.take(&mut out).unwrap();
        assert_eq!((n, format.unwrap().samples_per_sec), (16, 48_000));
        assert_eq!(out[..16], (8..24).collect::<Vec<u8>>());
        assert_eq!(confirmed(&mut shared), [1, 2]);
        assert_eq!(shared.queue.octets, 0);
    }

    #[test]
    fn a_buffer_under_one_frame_takes_nothing() {
        let mut shared = ready();
        shared.message(STATIC, &wave(1, 0, vec![1; 8]));
        let format = shared.queue.take(&mut [0; 3]).unwrap_err();
        assert_eq!(format.block_align, 4);
        assert_eq!(shared.queue.octets, 8);
    }

    #[test]
    fn a_read_stops_where_the_format_changes() {
        let mut shared = ready();
        shared.message(STATIC, &wave(1, 0, vec![1; 8]));
        shared.message(STATIC, &wave(2, 1, vec![2; 8]));
        let mut out = [0; 64];
        let (n, first) = shared.queue.take(&mut out).unwrap();
        assert_eq!((n, first.unwrap().channels), (8, 2));
        let (n, second) = shared.queue.take(&mut out).unwrap();
        assert_eq!((n, second.unwrap().channels), (8, 1));
    }

    #[test]
    fn the_oldest_is_dropped_confirmed_and_counted() {
        let mut shared = ready();
        let blocks = u8::try_from(AUDIO_QUEUE_BLOCKS).unwrap();
        for n in 1..=blocks + 2 {
            shared.message(STATIC, &wave(n, 0, vec![n; 8]));
            let gone = confirmed(&mut shared);
            assert_eq!(gone, if n > blocks { vec![n - blocks] } else { vec![] });
        }
        assert_eq!(shared.queue.dropped, 16);
        let mut out = [0; 4];
        shared.queue.take(&mut out).unwrap();
        assert_eq!(out, [3; 4]);
    }

    #[test]
    fn the_octets_are_bounded_too() {
        let mut shared = ready();
        // A Wave2 body holds at most 65535 octets; each block here is 60000.
        let fit = AUDIO_QUEUE_BYTES / 60_000;
        for n in 1..=u8::try_from(fit + 1).unwrap() {
            shared.message(STATIC, &wave(n, 0, vec![0; 60_000]));
        }
        assert_eq!(shared.queue.blocks.len(), fit);
        assert_eq!(shared.queue.dropped, 60_000);
        assert!(shared.queue.octets <= AUDIO_QUEUE_BYTES);
    }

    #[test]
    fn a_restart_does_not_confirm_the_old_blocks() {
        let mut shared = ready();
        shared.message(STATIC, &wave(1, 0, vec![1; 8]));
        shared.message(STATIC, &formats(vec![pcm(2, 48_000)]));
        shared.message(STATIC, &wave(1, 0, vec![2; 8]));
        shared.queue.take(&mut [0; 8]).unwrap();
        assert_eq!(confirmed(&mut shared), [0_u8; 0], "the old block");
        shared.queue.take(&mut [0; 8]).unwrap();
        assert_eq!(confirmed(&mut shared), [1]);
    }

    #[test]
    fn a_pcm_format_that_misdescribes_its_frames_is_not_offered() {
        let mut shared = Shared::default();
        let mut torn = pcm(2, 44_100);
        torn.block_align = 1;
        let mut huge = pcm(2, 44_100);
        huge.block_align = 65_535;
        let mut no_rate = pcm(2, 44_100);
        no_rate.samples_per_sec = 0;
        let mut no_channels = pcm(2, 44_100);
        no_channels.channels = 0;
        let mut odd_depth = pcm(2, 44_100);
        odd_depth.bits_per_sample = 12;
        let replies = shared.message(
            STATIC,
            &formats(vec![
                torn,
                huge,
                no_rate,
                no_channels,
                odd_depth,
                pcm(1, 8_000),
            ]),
        );
        assert_eq!(accepted(&replies), [pcm(1, 8_000)]);
        // With nothing else to offer there is no player at all, and no reply.
        let mut shared = Shared::default();
        let mut torn = pcm(2, 44_100);
        torn.block_align = 1;
        let replies = shared.message(STATIC, &formats(vec![torn]));
        assert_eq!(replies.len(), 0);
        assert!(shared.players[STATIC].client.is_none());
    }

    #[test]
    fn no_room_asks_what_waits_and_takes_nothing() {
        let mut shared = ready();
        assert_eq!(shared.queue.take(&mut []).unwrap(), (0, None));
        shared.message(STATIC, &wave(1, 0, vec![1; 8]));
        let (n, format) = shared.queue.take(&mut []).unwrap();
        assert_eq!((n, format.unwrap().channels), (0, 2));
        assert_eq!(shared.queue.octets, 8);
        assert_eq!(confirmed(&mut shared), [0_u8; 0]);
    }

    #[test]
    fn empty_blocks_leave_the_format_of_what_still_waits() {
        let mut shared = ready();
        // Three octets are under one four-octet frame: the block is empty.
        shared.message(STATIC, &wave(1, 0, vec![1; 3]));
        shared.message(STATIC, &wave(2, 1, vec![2; 8]));
        let mut out = [0; 64];
        let (n, format) = shared.queue.take(&mut out).unwrap();
        assert_eq!((n, format.unwrap().channels), (0, 1));
        assert_eq!(confirmed(&mut shared), [1]);
        let (n, format) = shared.queue.take(&mut out).unwrap();
        assert_eq!((n, format.unwrap().channels), (8, 1));
        assert_eq!(shared.queue.take(&mut out).unwrap(), (0, None));
    }

    #[test]
    fn two_entries_that_look_alike_are_not_joined() {
        let mut shared = Shared::default();
        shared.message(STATIC, &formats(vec![pcm(2, 48_000), pcm(2, 48_000)]));
        shared.message(STATIC, &wave(1, 0, vec![1; 8]));
        shared.message(STATIC, &wave(2, 1, vec![2; 8]));
        let mut out = [0; 64];
        assert_eq!(shared.queue.take(&mut out).unwrap().0, 8);
        assert_eq!(out[..8], [1; 8]);
        assert_eq!(shared.queue.take(&mut out).unwrap().0, 8);
        assert_eq!(out[..8], [2; 8]);
    }

    /// Takes the block-number list of what `deliver` filed or was refused.
    fn delivered(shared: &mut Shared, refuse: Option<rdpkit::Error>) -> Vec<u8> {
        let mut filed = Vec::new();
        shared.deliver(|_, bytes| {
            if let Some(e) = refuse {
                return Err(e);
            }
            match SndPdu::decode(bytes).unwrap() {
                SndPdu::WaveConfirm(c) => filed.push(c.block_no),
                other => panic!("{other:?}"),
            }
            Ok(())
        });
        filed
    }

    fn on_the_dynamic_channel() -> Shared {
        let mut shared = Shared::default();
        shared.players[DYNAMIC].channel = Some(7);
        shared.message(DYNAMIC, &formats(vec![pcm(2, 48_000)]));
        shared.message(DYNAMIC, &wave(1, 0, vec![1; 8]));
        shared.message(DYNAMIC, &wave(2, 0, vec![2; 8]));
        shared.queue.take(&mut [0; 16]).unwrap();
        shared
    }

    #[test]
    fn a_confirm_the_full_send_queue_refused_is_owed_once() {
        let mut shared = on_the_dynamic_channel();
        let full = Some(rdpkit::Error::TooLong("DVC send queue"));
        assert_eq!(delivered(&mut shared, full), [0_u8; 0]);
        assert_eq!(shared.retry.len(), 2);
        assert_eq!(delivered(&mut shared, None), [1, 2]);
        assert_eq!(delivered(&mut shared, None), [0_u8; 0], "not twice");
    }

    #[test]
    fn a_confirm_for_a_closed_channel_is_dropped_and_so_is_one_a_restart_outdates() {
        let mut shared = on_the_dynamic_channel();
        let closed = Some(rdpkit::Error::Invalid("DVC channel not open"));
        assert_eq!(delivered(&mut shared, closed), [0_u8; 0]);
        assert_eq!(shared.retry.len(), 0);
        let mut shared = on_the_dynamic_channel();
        let full = Some(rdpkit::Error::TooLong("DVC send queue"));
        delivered(&mut shared, full);
        shared.restart(DYNAMIC);
        assert_eq!(shared.retry.len(), 0);
    }
}
