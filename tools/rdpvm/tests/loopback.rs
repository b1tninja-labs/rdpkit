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
use rdpvm::console::{Console, Options, Stage};

#[path = "support/server.rs"]
mod server;
use server::{GUID, Mode, Server, spawn};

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
