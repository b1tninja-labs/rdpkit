//! The pieces `rdpserve` adds to `rdpkit::server_channel_host::ServerChannelHost`: the clipboard echo as an endpoint, the
//! audio tone, and the drive probe (`--share`, `--share-read`).
//!
//! * [`ClipboardEndpoint`] wraps [`crate::clipboard::Clipboard`] (the echo policy) as a `ServerChannelEndpoint`, so the host
//!   routes the `CLIPRDR` channel to it exactly as it routes the library's own adapters.
//! * [`tone_block`] generates 16-bit stereo PCM at 44.1 kHz: a sine of [`TONE_HZ`]. [`ToneState`] sends [`TONE_BLOCKS`]
//!   blocks once the client's formats are known and counts the confirms.
//! * [`ShareProbe`] reads what the client's drive announcements say (names only) and, when asked, opens one file on the
//!   first drive, reads it to the end and closes it, keeping only the length and a checksum. File contents are never kept
//!   whole, logged or printed.
//!
//! Nothing here has met a Windows client; `docs/unverified.md`.

use std::any::Any;

use rdpkit::channel_host::EndpointError;
use rdpkit::rdpdr::{self, CompletionBody, CreateRequest, NtStatus, RequestBody};
use rdpkit::rdpdr_server::ServerEvent as DriveEvent;
use rdpkit::rdpsnd::{self, AudioFormat};
use rdpkit::server_channel_host::{DriveServerChannel, ServerChannelEndpoint, SndServerChannel};

use crate::clipboard::Clipboard;

/// The pitch of the tone.
pub const TONE_HZ: u32 = 440;
/// The sample rate of the tone.
pub const TONE_RATE: u32 = 44_100;
/// Frames in one block (100 ms).
pub const TONE_BLOCK_FRAMES: u32 = TONE_RATE / 10;
/// Blocks sent per connection.
pub const TONE_BLOCKS: u32 = 5;
/// Octets in one block: stereo, 16 bits.
pub const TONE_BLOCK_BYTES: usize = TONE_BLOCK_FRAMES as usize * 4;
/// The most octets of a file read through `--share-read`.
pub const MAX_SHARE_READ: u64 = 16 << 20;
/// Octets asked for by one read request.
pub const READ_CHUNK: u32 = 64 << 10;
/// `FILE_READ_DATA | FILE_READ_ATTRIBUTES` (the MS-SMB2 2.2.13.1.1 access bits as this tool reads them: unverified, the
/// specification tool was unavailable when this was written; `docs/unverified.md`).
pub const ACCESS_READ: u32 = 0x0000_0001 | 0x0000_0080;
/// `FILE_OPEN` (`CreateDisposition`).
pub const DISPOSITION_OPEN: u32 = 1;

/// The audio format of the tone.
///
/// # Panics
/// Never: the parameters are valid.
#[must_use]
pub fn tone_format() -> AudioFormat {
    AudioFormat::pcm(2, TONE_RATE, 16).expect("a valid PCM format")
}

/// Block `index` of the tone: 16-bit little-endian stereo, the same sample in both channels, phase continuing across
/// blocks.
#[must_use]
#[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
pub fn tone_block(index: u32) -> Vec<u8> {
    let mut v = Vec::with_capacity(TONE_BLOCK_BYTES);
    let first = u64::from(index) * u64::from(TONE_BLOCK_FRAMES);
    for n in 0..u64::from(TONE_BLOCK_FRAMES) {
        let t = ((first + n) % u64::from(TONE_RATE)) as f64 / f64::from(TONE_RATE);
        let s = ((t * f64::from(TONE_HZ) * std::f64::consts::TAU).sin() * 8000.0) as i16;
        v.extend_from_slice(&s.to_le_bytes());
        v.extend_from_slice(&s.to_le_bytes());
    }
    v
}

/// FNV-1a over 64 bits: a short, dependency-free checksum for comparing a file read with a local one. Not a security
/// measure.
#[must_use]
pub fn fnv1a(state: u64, data: &[u8]) -> u64 {
    data.iter().fold(state, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// The FNV-1a offset basis.
pub const FNV_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

// ---- the clipboard endpoint -------------------------------------------------------------------------------------

/// The echo clipboard as a channel endpoint.
#[derive(Debug, Default)]
pub struct ClipboardEndpoint {
    clip: Clipboard,
}

impl ClipboardEndpoint {
    /// A fresh clipboard session in the server role.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The counters.
    #[must_use]
    pub fn stats(&self) -> crate::clipboard::ClipStats {
        self.clip.stats()
    }
}

impl ServerChannelEndpoint for ClipboardEndpoint {
    fn start(&mut self, _now_ms: u64) -> Result<Vec<Vec<u8>>, EndpointError> {
        self.clip.start().map_err(EndpointError)
    }

    fn receive(&mut self, _now_ms: u64, message: &[u8]) -> Result<Vec<Vec<u8>>, EndpointError> {
        self.clip.on_message(message).map_err(EndpointError)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

// ---- audio ------------------------------------------------------------------------------------------------------

/// What the tone did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AudioStats {
    /// The client's list had the tone's format.
    pub format_agreed: bool,
    /// The training round trip finished.
    pub trained: bool,
    /// Blocks sent.
    pub samples_sent: u32,
    /// Octets of audio sent.
    pub bytes_sent: u64,
    /// Blocks the client confirmed.
    pub confirmed: u32,
}

/// Sends the tone through an [`SndServerChannel`].
#[derive(Debug, Default)]
pub struct ToneState {
    format_no: Option<u16>,
    /// The counters.
    pub stats: AudioStats,
    /// A send failed for a reason other than the window being full.
    pub failed: Option<String>,
}

impl ToneState {
    /// Reads the channel's events and sends the blocks that are due. Returns lines for the log.
    pub fn service(&mut self, snd: &mut SndServerChannel, now_ms: u64) -> Vec<String> {
        let mut lines = Vec::new();
        let want = tone_format();
        for ev in snd.take_events() {
            match ev {
                rdpsnd::ServerEvent::ClientFormats { formats, .. } => {
                    self.format_no = formats
                        .iter()
                        .position(|f| *f == want)
                        .and_then(|i| u16::try_from(i).ok());
                    self.stats.format_agreed = self.format_no.is_some();
                    lines.push(if self.format_no.is_some() {
                        "audio: the client plays 44.1 kHz stereo PCM".into()
                    } else {
                        "audio: the client lists no 44.1 kHz stereo PCM format, no tone is sent"
                            .into()
                    });
                }
                rdpsnd::ServerEvent::Trained => self.stats.trained = true,
                rdpsnd::ServerEvent::Confirmed { .. } => self.stats.confirmed += 1,
                rdpsnd::ServerEvent::Terminated(why) => {
                    lines.push(format!("audio ended: {why}"));
                }
                _ => {}
            }
        }
        let Some(format_no) = self.format_no else {
            return lines;
        };
        while self.stats.samples_sent < TONE_BLOCKS
            && self.failed.is_none()
            && snd.server().state() == rdpsnd::ServerState::Ready
        {
            let block = tone_block(self.stats.samples_sent);
            match snd.send_sample(now_ms, format_no, &block) {
                Ok(()) => {
                    self.stats.samples_sent += 1;
                    self.stats.bytes_sent += block.len() as u64;
                }
                Err(e) => {
                    // A full window of unconfirmed samples is back-pressure, not a failure.
                    if snd.server().unconfirmed() == 0 {
                        self.failed = Some(e.to_string());
                    }
                    break;
                }
            }
        }
        lines
    }

    /// Whether the tone is still on its way (blocks unsent or unconfirmed).
    #[must_use]
    pub fn pending(&self) -> bool {
        self.failed.is_none()
            && self.format_no.is_some()
            && (self.stats.samples_sent < TONE_BLOCKS
                || self.stats.confirmed < self.stats.samples_sent)
    }
}

// ---- the drive probe --------------------------------------------------------------------------------------------

/// The summary of one file read: its length and checksum, never its contents.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadSummary {
    /// Octets read.
    pub len: u64,
    /// FNV-1a of them.
    pub fnv1a: u64,
    /// The read reached the end of the file (and not the [`MAX_SHARE_READ`] cap or a failure).
    pub complete: bool,
    /// The status of the first request that failed, if one did.
    pub failed_status: Option<u32>,
}

/// What the probe saw.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShareReport {
    /// The names of the drives the client announced and the server accepted.
    pub drives: Vec<String>,
    /// The file read, when `--share-read` named one and a drive was announced.
    pub read: Option<ReadSummary>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Waiting,
    Creating,
    Reading { offset: u64 },
    Closing,
    Done,
}

/// Lists the client's drives and, when asked, reads one file of the first.
#[derive(Debug)]
pub struct ShareProbe {
    path: Option<String>,
    stage: Stage,
    device_id: Option<u32>,
    file_id: u32,
    want: Option<RequestBody>,
    summary: ReadSummary,
    /// What was seen.
    pub report: ShareReport,
}

/// A path as the client's drive takes it: backslashes, a leading one.
#[must_use]
pub fn drive_path(p: &str) -> String {
    let p = p.replace('/', "\\");
    if p.starts_with('\\') {
        p
    } else {
        format!("\\{p}")
    }
}

/// The drive's name: the full name of `DeviceData` (8-bit octets as a Windows Server 2025 reads them, or UTF-16 as MS-RDPEFS
/// 2.2.3.1 says; `DeviceAnnounce::full_name` reads both) or, without one, the DOS name.
fn drive_name(d: &rdpdr::DeviceAnnounce) -> String {
    if let Ok(Some(name)) = d.full_name() {
        if !name.is_empty() {
            return name;
        }
    }
    let end = d
        .preferred_dos_name
        .iter()
        .position(|b| *b == 0)
        .unwrap_or(d.preferred_dos_name.len());
    String::from_utf8_lossy(&d.preferred_dos_name[..end]).into_owned()
}

impl ShareProbe {
    /// A probe; `read` is the path on the first drive to read, if any.
    #[must_use]
    pub fn new(read: Option<&str>) -> Self {
        Self {
            path: read.map(drive_path),
            stage: Stage::Waiting,
            device_id: None,
            file_id: 0,
            want: None,
            summary: ReadSummary {
                fnv1a: FNV_BASIS,
                ..ReadSummary::default()
            },
            report: ShareReport::default(),
        }
    }

    /// Whether a requested read has not finished.
    #[must_use]
    pub fn pending(&self) -> bool {
        self.path.is_some() && self.stage != Stage::Done
    }

    fn finish(&mut self) {
        self.stage = Stage::Done;
        self.report.read = Some(self.summary);
    }

    fn fail(&mut self, status: NtStatus) {
        self.summary.failed_status = Some(status.0);
        self.finish();
    }

    /// Reads the channel's events and sends the next request when one is due. Returns lines for the log.
    pub fn service(&mut self, drive: &mut DriveServerChannel, now_ms: u64) -> Vec<String> {
        let mut lines = Vec::new();
        for ev in drive.take_events() {
            match ev {
                DriveEvent::DeviceAnnounced { device, status } => {
                    if status == NtStatus::SUCCESS
                        && device.device_type == rdpdr::code::RDPDR_DTYP_FILESYSTEM
                    {
                        self.report.drives.push(drive_name(&device));
                        self.device_id.get_or_insert(device.device_id);
                        lines.push(format!(
                            "drive announced ({} so far)",
                            self.report.drives.len()
                        ));
                    }
                }
                DriveEvent::Completion { completion, .. } => {
                    self.on_completion(&completion, &mut lines);
                }
                DriveEvent::Aborted { .. } | DriveEvent::TimedOut { .. }
                    if self.stage != Stage::Done && self.stage != Stage::Waiting =>
                {
                    self.fail(NtStatus::CANCELLED);
                }
                _ => {}
            }
        }
        if let (Stage::Waiting, Some(path), Some(device)) =
            (self.stage, self.path.clone(), self.device_id)
        {
            let mut create = CreateRequest {
                desired_access: ACCESS_READ,
                allocation_size: 0,
                file_attributes: 0,
                shared_access: 7,
                create_disposition: DISPOSITION_OPEN,
                create_options: rdpdr::code::FILE_NON_DIRECTORY_FILE,
                path: Vec::new(),
            };
            create.set_path(&path);
            match drive.send_request(now_ms, device, 0, RequestBody::Create(create)) {
                Ok(_) => self.stage = Stage::Creating,
                Err(e) => {
                    lines.push(format!("share read: {e}"));
                    self.fail(NtStatus::UNSUCCESSFUL);
                }
            }
        }
        if let (Some(request), Some(device)) = (self.next_request(), self.device_id) {
            if let Err(e) = drive.send_request(now_ms, device, self.file_id, request) {
                lines.push(format!("share read: {e}"));
                self.fail(NtStatus::UNSUCCESSFUL);
            }
        }
        lines
    }

    /// The request the stage calls for that has not been sent: set by `on_completion` through `want`.
    fn next_request(&mut self) -> Option<RequestBody> {
        self.want.take()
    }

    fn on_completion(&mut self, c: &rdpdr::IoCompletion, lines: &mut Vec<String>) {
        match (self.stage, &c.body) {
            (Stage::Creating, CompletionBody::Create { file_id, .. }) => {
                if c.io_status != NtStatus::SUCCESS {
                    self.fail(c.io_status);
                    lines.push("share read: the client refused to open the file".into());
                    return;
                }
                self.file_id = *file_id;
                self.stage = Stage::Reading { offset: 0 };
                self.want = Some(RequestBody::Read {
                    length: READ_CHUNK,
                    offset: 0,
                });
            }
            (Stage::Reading { offset }, CompletionBody::Read(data)) => {
                if c.io_status != NtStatus::SUCCESS && c.io_status != NtStatus::END_OF_FILE {
                    self.summary.failed_status = Some(c.io_status.0);
                    self.stage = Stage::Closing;
                    self.want = Some(RequestBody::Close);
                    return;
                }
                self.summary.len += data.len() as u64;
                self.summary.fnv1a = fnv1a(self.summary.fnv1a, data);
                let end = data.is_empty()
                    || c.io_status == NtStatus::END_OF_FILE
                    || u32::try_from(data.len()).is_ok_and(|n| n < READ_CHUNK);
                if end {
                    self.summary.complete = true;
                }
                if end || self.summary.len >= MAX_SHARE_READ {
                    self.stage = Stage::Closing;
                    self.want = Some(RequestBody::Close);
                } else {
                    let next = offset + data.len() as u64;
                    self.stage = Stage::Reading { offset: next };
                    self.want = Some(RequestBody::Read {
                        length: READ_CHUNK,
                        offset: next,
                    });
                }
            }
            (Stage::Closing, CompletionBody::Close) => {
                self.finish();
                lines.push(format!(
                    "share read: {} octet(s), {}",
                    self.summary.len,
                    if self.summary.complete {
                        "to the end"
                    } else {
                        "stopped early"
                    }
                ));
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tone_block_has_the_size_of_a_hundred_milliseconds_and_swings() {
        let b = tone_block(0);
        assert_eq!(b.len(), TONE_BLOCK_BYTES);
        let samples: Vec<i16> = b
            .chunks_exact(4)
            .map(|c| i16::from_le_bytes([c[0], c[1]]))
            .collect();
        assert_eq!(samples[0], 0);
        assert!(samples.iter().any(|s| *s > 7000));
        assert!(samples.iter().any(|s| *s < -7000));
        // Both channels carry the same sample.
        assert!(b.chunks_exact(4).all(|c| c[0..2] == c[2..4]));
    }

    #[test]
    fn the_phase_is_continuous_across_blocks() {
        // 440 Hz is 44 whole cycles in 100 ms, so a block ends where the next begins and the blocks are equal; a
        // phase that restarted at a wrong place would show as a jump at the join.
        let (a, b) = (tone_block(0), tone_block(1));
        assert_eq!(a, b);
        let last = i16::from_le_bytes([a[a.len() - 4], a[a.len() - 3]]);
        let first = i16::from_le_bytes([b[0], b[1]]);
        assert!(
            (i32::from(first) - i32::from(last)).abs() < 600,
            "{last} then {first}"
        );
    }

    #[test]
    fn paths_get_a_leading_backslash() {
        assert_eq!(drive_path("a/b.txt"), "\\a\\b.txt");
        assert_eq!(drive_path("\\a"), "\\a");
    }

    #[test]
    fn fnv_matches_the_known_vector() {
        assert_eq!(fnv1a(FNV_BASIS, b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a(FNV_BASIS, b"a"), 0xaf63_dc4c_8601_ec8c);
    }
}
