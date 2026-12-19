//! The whole console path against an in-process server on a loopback socket: pre-connection PDU, TLS (tlskit's server
//! test peer), `CredSSP` with SSPI `Negotiate` at **both** ends (the current user signing in to the current user), then
//! the Direct Approach against `rdpkit`'s `ServerSession`.
//!
//! What this does not prove: anything about a Hyper-V host. The `CredSSP` server here is a few lines of this file,
//! because `rdpkit`'s `CredSspServer` verifies NTLM from an account database (it would need the current user's
//! password hash), and it wants `pubKeyAuth` in the message that completes the mechanism, which an SSPI `Negotiate`
//! client does not send.

#![cfg(windows)]
#![allow(clippy::too_many_lines)]

use std::time::Duration;

use rdpconnect::Fingerprint;
use rdpkit::credssp::TsCredentials;
use rdpkit::input::{FastPathEvent, PointerEvent};
use rdpkit::preconnect::PreconnectionPdu;
use rdpvm::console::{AUDIO_QUEUE_BLOCKS, AudioError, Console, Options, Stage};

#[path = "support/server.rs"]
mod server;
use server::{BLOCK, GUID, Mode, Server, sound, spawn};

fn options(server: &Server, pin: Option<Fingerprint>) -> Options {
    let mut options = Options::new("127.0.0.1", GUID);
    options.port = server.port;
    options.pin = pin;
    options.enhanced = true;
    options.timeout = Duration::from_secs(40);
    options
}

fn connect(options: &Options) -> (Result<Console, String>, Vec<Stage>) {
    let mut stages = Vec::new();
    let console = Console::connect(options, &mut |stage| stages.push(stage.clone()))
        .map_err(|e| e.to_string());
    (console, stages)
}

#[test]
fn the_current_user_reaches_active_and_sends_input() {
    let server = spawn(Mode::Normal);
    let (console, stages) = connect(&options(&server, Some(server.fingerprint)));
    let mut console = console.unwrap();
    assert_eq!(stages.last(), Some(&Stage::Active));
    assert!(
        stages.iter().any(|s| matches!(
            s,
            Stage::CredSspComplete { package, version: 6 } if package == "NTLM" || package == "Kerberos"
        )),
        "{stages:?}"
    );
    let update = console.poll().unwrap();
    assert!(!update.ended);
    assert_eq!(console.screen().size(), Some((1024, 768)));
    let moved = FastPathEvent::Mouse(PointerEvent {
        flags: rdpkit::input::PTRFLAGS_MOVE,
        x: 7,
        y: 9,
    });
    console.send_input(std::slice::from_ref(&moved)).unwrap();
    console.disconnect().unwrap();

    let report = server.handle.join().unwrap();
    assert_eq!(
        report.preconnection,
        Some(PreconnectionPdu::hyperv(GUID, true).unwrap())
    );
    assert!(report.client_binding_verified);
    // Nothing of the user's is delegated.
    assert_eq!(
        report.delegated,
        Some(TsCredentials::empty_password().unwrap())
    );
    assert!(report.active);
    assert_eq!(report.input, [moved]);
}

#[test]
fn without_a_pin_the_fingerprint_is_reported_and_nothing_is_authenticated() {
    let server = spawn(Mode::Normal);
    let (console, stages) = connect(&options(&server, None));
    let error = console.map(|_| ()).unwrap_err();
    assert!(error.contains("refused"), "{error}");
    assert_eq!(stages.last(), Some(&Stage::Certificate(server.fingerprint)));
    let report = server.handle.join().unwrap();
    assert_eq!((report.ts_requests, report.delegated), (0, None));
}

#[test]
fn a_certificate_that_is_not_the_pinned_one_is_refused_before_credssp() {
    let server = spawn(Mode::Normal);
    let other = Fingerprint::of(b"some other certificate");
    let (console, stages) = connect(&options(&server, Some(other)));
    let error = console.map(|_| ()).unwrap_err();
    assert!(error.contains("pinned"), "{error}");
    assert!(!stages.iter().any(|s| matches!(s, Stage::CredSsp { .. })));
    let report = server.handle.join().unwrap();
    assert_eq!((report.ts_requests, report.delegated), (0, None));
}

#[test]
fn a_server_bound_to_another_key_gets_no_auth_info() {
    let server = spawn(Mode::WrongServerBinding);
    let (console, _) = connect(&options(&server, Some(server.fingerprint)));
    let error = console.map(|_| ()).unwrap_err();
    assert!(error.contains("binding"), "{error}");
    let report = server.handle.join().unwrap();
    assert!(report.client_binding_verified);
    assert_eq!(report.delegated, None);
}

/// A console with audio that has received everything the server played: the drawing comes after the blocks.
fn listening(dynamic: bool, blocks: u8) -> (Server, Console) {
    let server = spawn(Mode::Sound { dynamic, blocks });
    let mut options = options(&server, Some(server.fingerprint));
    options.audio = true;
    let (console, _) = connect(&options);
    let mut console = console.unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while console.poll().unwrap().drawing == 0 {
        assert!(std::time::Instant::now() < deadline, "nothing was played");
    }
    (server, console)
}

/// Takes everything queued, `size` octets at a time.
fn take_all(console: &mut Console, size: usize) -> (Vec<u8>, u64) {
    let mut all = Vec::new();
    let mut out = vec![0; size];
    loop {
        let read = console.take_audio(&mut out).unwrap();
        if read.len == 0 {
            assert_eq!(read.queued, 0);
            return (all, read.dropped);
        }
        assert!(read.channel && read.negotiated);
        let format = read.format.unwrap();
        assert_eq!(
            (
                format.format_tag,
                format.samples_per_sec,
                format.channels,
                format.bits_per_sample
            ),
            (1, 44_100, 2, 16)
        );
        all.extend_from_slice(&out[..read.len]);
    }
}

#[test]
fn audio_is_negotiated_as_pcm_handed_out_and_confirmed_on_both_transports() {
    for dynamic in [true, false] {
        let (server, mut console) = listening(dynamic, 3);
        match console.take_audio(&mut [0; 3]) {
            Err(AudioError::TooSmall(format)) => assert_eq!(format.block_align, 4),
            other => panic!("{other:?}"),
        }
        let (heard, dropped) = take_all(&mut console, 1001);
        assert_eq!(heard, [sound(1), sound(2), sound(3)].concat(), "{dynamic}");
        assert_eq!(dropped, 0);
        console.disconnect().unwrap();
        let report = server.handle.join().unwrap();
        assert_eq!(report.channels, ["RDPSND", "RDPDR", "drdynvc"]);
        assert_eq!(report.accepted.len(), 1);
        assert!(report.accepted[0].is_pcm());
        assert_eq!(report.confirmed, [1, 2, 3], "{dynamic}");
    }
}

#[test]
fn take_audio_sends_a_wave_confirm_with_the_blocks_number_and_its_timestamp_plus_the_wait() {
    // MS-RDPEA 2.2.3.8 and 3.2.5.2.1.6: cConfirmedBlockNo is the block's cBlockNo; wTimeStamp is the Wave2 PDU's
    // timestamp (the server sends the block number there, see `server::audio_message`) plus the milliseconds the
    // client held the block. The confirm leaves only through `Console::take_audio`, on the transport the block used.
    for dynamic in [true, false] {
        let (server, mut console) = listening(dynamic, 3);
        let mut out = vec![0; 4 * BLOCK];
        let read = console.take_audio(&mut out).unwrap();
        assert_eq!(read.len, 3 * BLOCK, "{dynamic}");
        assert_eq!(read.queued, 0);
        console.disconnect().unwrap();
        let report = server.handle.join().unwrap();
        let blocks: Vec<u8> = report.confirms.iter().map(|c| c.1).collect();
        assert_eq!(blocks, [1, 2, 3], "{dynamic}");
        for (stamp, block_no) in report.confirms {
            let waited = stamp.wrapping_sub(u16::from(block_no));
            // The wait is the time between the block's arrival and the take, bounded by the test's 20 s deadline.
            assert!(waited < 30_000, "{dynamic}: block {block_no} stamp {stamp}");
        }
    }
}

#[test]
fn a_caller_that_falls_behind_loses_the_oldest_blocks() {
    let kept = u8::try_from(AUDIO_QUEUE_BLOCKS).unwrap();
    let (server, mut console) = listening(true, kept + 5);
    let (heard, dropped) = take_all(&mut console, 64 * 1024);
    assert_eq!(dropped, 5 * BLOCK as u64);
    assert_eq!(heard.len(), AUDIO_QUEUE_BLOCKS * BLOCK);
    assert_eq!(heard[..BLOCK], sound(6));
    console.disconnect().unwrap();
    let confirmed = server.handle.join().unwrap().confirmed;
    assert_eq!(confirmed, (1..=kept + 5).collect::<Vec<_>>());
}

#[test]
fn without_the_option_no_channel_is_asked_for() {
    let server = spawn(Mode::Normal);
    let (console, _) = connect(&options(&server, Some(server.fingerprint)));
    let mut console = console.unwrap();
    assert_eq!(console.take_audio(&mut [0; 16]), Err(AudioError::Off));
    console.disconnect().unwrap();
    assert_eq!(server.handle.join().unwrap().channels, [] as [String; 0]);
}

/// Polls until something is drawn or the console reports a failure.
fn first_drawing(console: &mut Console) -> Result<(), String> {
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let update = console.poll().map_err(|e| e.to_string())?;
        if update.drawing > 0 {
            return Ok(());
        }
        assert!(!update.ended && std::time::Instant::now() < deadline);
    }
}

#[test]
fn error_info_none_does_not_end_the_session() {
    // MS-RDPBCGR 2.2.5.1.1: ERRINFO_NONE means no error and SHOULD be ignored.
    let server = spawn(Mode::ErrorInfo(0));
    let (console, _) = connect(&options(&server, Some(server.fingerprint)));
    let mut console = console.unwrap();
    first_drawing(&mut console).unwrap();
    console.disconnect().unwrap();
    server.handle.join().unwrap();
}

#[test]
fn any_other_error_info_ends_the_session() {
    let server = spawn(Mode::ErrorInfo(3));
    let (console, _) = connect(&options(&server, Some(server.fingerprint)));
    // The report may arrive with the last of the connection sequence, or in a later poll.
    let error = match console {
        Ok(mut console) => first_drawing(&mut console).unwrap_err(),
        Err(e) => e,
    };
    assert!(error.contains("error info"), "{error}");
}

#[test]
fn after_an_error_info_the_console_reports_that_it_ended() {
    let server = spawn(Mode::ErrorInfo(3));
    let (console, _) = connect(&options(&server, Some(server.fingerprint)));
    // The report may arrive with the last of the connection sequence, in which case there is no console.
    let Ok(mut console) = console else { return };
    let mut failed = false;
    for _ in 0..200 {
        match console.poll() {
            Err(_) => failed = true,
            Ok(update) => {
                assert!(failed, "a poll succeeded before the error was reported");
                assert!(update.ended, "the poll after the error must report the end");
                return;
            }
        }
    }
    panic!("no poll reported the error");
}
