//! `rdpconnect` with its hosted channels against `rdpserve` with its, in one process over a real TCP socket: the
//! clipboard both ways, a drive read, the audio tone counted, and the graphics pipeline rendered to the client's screen
//! equal to the pattern. Each channel is an opt-in on each side; the tests that say "off" are the mutation checks of
//! that: a channel nobody enabled must not be requested, answered or counted.
//!
//! Every exchange is self-consistency: both ends are this portfolio's and share the library's readings. Nothing here
//! says a Windows peer agrees (`docs/unverified.md`).

#![allow(
    clippy::too_many_lines,
    clippy::clone_on_copy,
    clippy::semicolon_if_nothing_returned,
    clippy::assert_is_empty
)]

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rdpconnect::channels::ChannelOptions;
use rdpconnect::trust::Fingerprint;
use rdpconnect::{Credentials, Options, Outcome, SharedRng, TrustPolicy, monotonic_ms, run};
use rdpserve::cert::{self, GenerateParams};
use rdpserve::channels::{FNV_BASIS, TONE_BLOCK_BYTES, TONE_BLOCKS, fnv1a};
use rdpserve::{Account, Log, Report, Security, ServeOptions, pattern, serve_connection};
use tlskit_io::random::OsRandom;

const USER: &str = "lab-user-xyz";
const DOMAIN: &str = "LABDOM";
const PASSWORD: &str = "rdpserve-test-password-not-real";
const W: u16 = 192;
const H: u16 = 128;

struct Served {
    addr: SocketAddr,
    fingerprint: Fingerprint,
    handle: JoinHandle<(Report, Vec<String>)>,
}

impl Served {
    fn finish(self) -> (Report, Vec<String>) {
        self.handle.join().expect("the server thread did not panic")
    }
}

fn serve(frames: u32, tweak: impl FnOnce(&mut ServeOptions) + Send + 'static) -> Served {
    let g = cert::generate(
        &GenerateParams::now("rdpserve interop", vec![]),
        &mut OsRandom,
    )
    .unwrap();
    let fingerprint = Fingerprint(g.identity.fingerprint());
    let mut opts = ServeOptions::new(Security::Tls {
        identity: g.identity,
        versions: rdpserve::tlsserver::Versions::default(),
        account: Some(Account::new(USER, DOMAIN, PASSWORD)),
    });
    opts.width = W;
    opts.height = H;
    opts.fps = 30;
    opts.frames = frames;
    opts.egfx_wait = Duration::from_millis(600);
    opts.linger = Duration::from_secs(10);
    opts.connect_timeout = Duration::from_secs(40);
    tweak(&mut opts);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let log = Log::capturing();
        let report = serve_connection(stream, &opts, &log);
        (report, log.captured())
    });
    Served {
        addr,
        fingerprint,
        handle,
    }
}

fn client(s: &Served, channels: ChannelOptions) -> Outcome {
    let mut opts = Options::new(Credentials::new(DOMAIN, USER, PASSWORD));
    opts.hold = Duration::from_secs(20);
    opts.connect_timeout = Duration::from_secs(40);
    opts.trust = TrustPolicy::Pin(vec![s.fingerprint.clone()]);
    opts.channels = channels;
    let rng = SharedRng::os();
    let stream = TcpStream::connect(s.addr).unwrap();
    let mut now = monotonic_ms();
    run(stream, &opts, &rng, &mut now)
}

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("rdpserve-interop-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn assert_shows_frame(out: &Outcome, frame: u32) {
    assert_eq!(out.screen.size(), Some((usize::from(W), usize::from(H))));
    let got = out.screen.bgra().expect("a picture");
    let want = pattern::render(W, H, frame);
    assert!(
        got == &want[..],
        "the screen is not frame {frame} of the pattern"
    );
}

fn assert_log_has_none_of(log: &[String], needles: &[&str]) {
    for line in log {
        for n in needles {
            assert!(!line.contains(n), "a log line holds {n:?}: {line}");
        }
    }
}

const CLIP_TEXT: &str = "clipboard text \u{00e9}\u{1F600} to cross the wire twice";

/// The sample file: several read requests long, not a multiple of the chunk.
fn sample_file() -> Vec<u8> {
    (0..200_000u32).map(|i| (i % 251) as u8).collect()
}

#[test]
fn every_channel_at_once_clipboard_drive_audio_and_the_graphics_pipeline() {
    let dir = scratch("all");
    let share = dir.join("share");
    std::fs::create_dir_all(&share).unwrap();
    std::fs::write(share.join("hello.txt"), sample_file()).unwrap();
    std::fs::write(dir.join("secret.txt"), b"outside the share").unwrap();
    let clip_in = dir.join("in.txt");
    std::fs::write(&clip_in, CLIP_TEXT).unwrap();
    let clip_out = dir.join("out.txt");

    let s = serve(60, |o| {
        o.audio_tone = true;
        o.share_read = Some("hello.txt".into());
        o.share = true;
    });
    let out = client(
        &s,
        ChannelOptions {
            clipboard_out: Some(clip_out.clone()),
            clipboard_in: Some(clip_in),
            share_dir: Some(share),
            audio: true,
            egfx: true,
            ..ChannelOptions::default()
        },
    );
    let (report, log) = s.finish();
    assert_eq!(out.error, None, "client: {:?}", out.error);
    assert_eq!(report.error, None, "server: {:?}", report.error);
    assert_eq!(
        out.channels.requested,
        ["CLIPRDR", "RDPDR", "RDPSND", "drdynvc"]
    );
    assert!(out.channels.errors.is_empty(), "{:?}", out.channels.errors);

    // The clipboard, both ways: the client's text reached the server and came back into the client's file.
    assert_eq!(report.clip.received, 1);
    assert_eq!(report.clip.echoed, 1);
    assert_eq!(out.channels.clipboard.served, 1);
    assert_eq!(out.channels.clipboard.announced, 1);
    assert_eq!(out.channels.clipboard.received, 1);
    assert!(out.channels.clipboard.written);
    assert_eq!(std::fs::read_to_string(&clip_out).unwrap(), CLIP_TEXT);
    assert_eq!(out.channels.clipboard.received_len, CLIP_TEXT.len());

    // The drive: the server listed the client's drive and read the whole file, which the client's backend served.
    assert_eq!(report.share.drives, ["rdpshare"]);
    let read = report.share.read.expect("the file was read");
    assert!(read.complete && read.failed_status.is_none(), "{read:?}");
    assert_eq!(read.len, 200_000);
    assert_eq!(read.fnv1a, fnv1a(FNV_BASIS, &sample_file()));
    let d = out.channels.drive;
    assert!(d.announced && d.accepted);
    assert_eq!(d.stats.read_bytes, 200_000);
    assert!(d.stats.reads >= 4, "{d:?}");
    assert_eq!(d.stats.write_attempts, 0);

    // The audio: five blocks sent, confirmed, counted and dropped by the client.
    assert_eq!(report.audio.samples_sent, TONE_BLOCKS);
    assert_eq!(report.audio.confirmed, TONE_BLOCKS);
    assert!(report.audio.format_agreed && report.audio.trained);
    let a = out.channels.audio;
    assert!(a.negotiated && a.trained);
    assert_eq!(a.samples, TONE_BLOCKS);
    assert_eq!(a.bytes, u64::from(TONE_BLOCKS) * TONE_BLOCK_BYTES as u64);

    // The graphics pipeline: every frame went through it and the client's screen is the pattern.
    assert_eq!(report.frames, 60);
    assert_eq!(report.egfx_frames, 60);
    assert_eq!(report.egfx_acked, 60);
    assert_eq!(report.bitmap_updates, 0);
    assert!(out.channels.egfx.confirmed);
    assert_eq!(out.channels.egfx.frames_decoded, 60);
    assert_eq!(out.channels.egfx.output, Some((u32::from(W), u32::from(H))));
    assert_shows_frame(&out, 59);

    // Contents never reached the log.
    assert_log_has_none_of(&log, &[CLIP_TEXT, "hello.txt", "rdpshare", PASSWORD]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn nothing_is_requested_or_served_without_the_flags() {
    // Neither end enables a channel: no static channel is requested, nothing is counted, and the desktop is the
    // Bitmap Update path.
    let s = serve(3, |_| {});
    let out = client(&s, ChannelOptions::default());
    let (report, _) = s.finish();
    assert_eq!(out.error, None);
    assert!(out.channels.requested.is_empty());
    assert_eq!(out.channels, rdpconnect::channels::ChannelReport::default());
    assert_eq!(report.clip.format_lists + report.clip.received, 0);
    assert_eq!(report.audio.samples_sent, 0);
    assert!(report.share.drives.is_empty() && report.share.read.is_none());
    assert_eq!(report.egfx_frames, 0);
    assert!(report.bitmap_updates >= 3);
    assert_shows_frame(&out, 2);
}

#[test]
fn a_client_that_enables_audio_gets_no_tone_when_the_server_did_not() {
    let s = serve(3, |_| {});
    let out = client(
        &s,
        ChannelOptions {
            audio: true,
            ..ChannelOptions::default()
        },
    );
    let (report, _) = s.finish();
    assert_eq!(out.error, None);
    assert_eq!(out.channels.requested, ["RDPSND"]);
    assert_eq!(out.channels.audio.samples, 0);
    assert!(!out.channels.audio.negotiated);
    assert_eq!(report.audio.samples_sent, 0);
}

#[test]
fn a_server_that_enables_the_tone_sends_none_to_a_client_that_did_not_ask_for_audio() {
    let s = serve(3, |o| o.audio_tone = true);
    let out = client(&s, ChannelOptions::default());
    let (report, _) = s.finish();
    assert_eq!(out.error, None);
    assert!(out.channels.requested.is_empty());
    assert_eq!(report.audio.samples_sent, 0);
    assert!(!report.audio.format_agreed);
}

#[test]
fn a_drive_nobody_lists_is_never_read_and_a_share_the_server_did_not_enable_is_silent() {
    let dir = scratch("drive-off");
    std::fs::write(dir.join("hello.txt"), b"x").unwrap();
    // The client shares; the server has --share off: no announce, no request, the client's backend is never asked.
    let s = serve(3, |_| {});
    let out = client(
        &s,
        ChannelOptions {
            share_dir: Some(dir.clone()),
            ..ChannelOptions::default()
        },
    );
    let (report, _) = s.finish();
    assert_eq!(out.error, None);
    assert_eq!(out.channels.requested, ["RDPDR"]);
    assert!(!out.channels.drive.announced);
    assert_eq!(
        out.channels.drive.stats,
        rdpconnect::share::ShareStats::default()
    );
    assert!(report.share.drives.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_server_cannot_read_outside_the_share_and_a_missing_file_is_a_status() {
    let dir = scratch("traversal");
    let share = dir.join("share");
    std::fs::create_dir_all(&share).unwrap();
    std::fs::write(dir.join("secret.txt"), b"outside the share").unwrap();
    for (name, want_status) in [
        // `..` is refused by the library's path check before the backend sees it: STATUS_OBJECT_NAME_INVALID.
        ("..\\secret.txt", 0xC000_0033u32),
        // A name that does not exist: STATUS_OBJECT_NAME_NOT_FOUND from the backend.
        ("missing.txt", 0xC000_0034),
    ] {
        let s = serve(3, move |o| {
            o.share_read = Some(name.into());
            o.share = true;
        });
        let out = client(
            &s,
            ChannelOptions {
                share_dir: Some(share.clone()),
                ..ChannelOptions::default()
            },
        );
        let (report, _) = s.finish();
        assert_eq!(out.error, None, "{name}");
        let read = report.share.read.expect("the read ended");
        assert_eq!(read.failed_status, Some(want_status), "{name}");
        assert_eq!(read.len, 0, "{name}");
        assert_eq!(out.channels.drive.stats.read_bytes, 0, "{name}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_clipboard_out_file_is_never_overwritten_and_clipboard_text_is_only_written_when_asked() {
    let dir = scratch("clip");
    let clip_in = dir.join("in.txt");
    std::fs::write(&clip_in, CLIP_TEXT).unwrap();
    // `--clipboard-in` alone: the text goes to the server and the echo is ignored (no file was named).
    let s = serve(30, |_| {});
    let out = client(
        &s,
        ChannelOptions {
            clipboard_in: Some(clip_in.clone()),
            ..ChannelOptions::default()
        },
    );
    let (report, log) = s.finish();
    assert_eq!(out.error, None);
    assert_eq!(report.clip.received, 1);
    assert_eq!(
        out.channels.clipboard.received, 0,
        "nothing was requested back"
    );
    assert!(!out.channels.clipboard.written);
    assert_log_has_none_of(&log, &[CLIP_TEXT]);

    // An existing `--clipboard-out` file is refused, not overwritten.
    let existing = dir.join("existing.txt");
    std::fs::write(&existing, b"keep me").unwrap();
    let s = serve(30, |_| {});
    let out = client(
        &s,
        ChannelOptions {
            clipboard_in: Some(clip_in),
            clipboard_out: Some(existing.clone()),
            ..ChannelOptions::default()
        },
    );
    let _ = s.finish();
    assert_eq!(out.error, None);
    assert!(!out.channels.clipboard.written);
    assert!(
        out.channels
            .errors
            .iter()
            .any(|e| e.contains("--clipboard-out")),
        "{:?}",
        out.channels.errors
    );
    assert_eq!(std::fs::read(&existing).unwrap(), b"keep me");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_client_without_the_graphics_flag_gets_bitmap_updates_and_one_with_it_gets_the_pipeline() {
    // Off: the client has no drdynvc channel, so the server never offers the pipeline.
    let s = serve(3, |_| {});
    let out = client(&s, ChannelOptions::default());
    let (report, _) = s.finish();
    assert_eq!(report.egfx_frames, 0);
    assert_shows_frame(&out, 2);
    // On: the pipeline carries the frames and the screen is rendered from the driver's output surface.
    let s = serve(3, |_| {});
    let out = client(
        &s,
        ChannelOptions {
            egfx: true,
            ..ChannelOptions::default()
        },
    );
    let (report, _) = s.finish();
    assert_eq!(out.error, None);
    assert_eq!(report.egfx_frames, 3);
    assert_eq!(report.bitmap_updates, 0);
    assert_eq!(out.channels.egfx.frames_decoded, 3);
    assert_shows_frame(&out, 2);
}
