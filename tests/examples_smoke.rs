//! The programs under `examples/` run and print what the documentation says they print.
//!
//! Each example is offline and deterministic, so its whole standard output is compared. A change
//! to the crate that breaks an example breaks this test; a change to an example's output means
//! updating the expectation here on purpose. The examples are the ones the README names.
//!
//! The built example is found next to the test executable (`cargo test` builds every example);
//! if it is not there, `cargo run --example` builds and runs it.

use std::path::PathBuf;
use std::process::Command;

fn run_example(name: &str) -> String {
    let exe = std::env::current_exe().expect("test executable path");
    let mut path: PathBuf = exe
        .parent()
        .and_then(|p| p.parent())
        .expect("target dir")
        .into();
    path.push("examples");
    path.push(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    let output = if path.exists() {
        Command::new(&path).output().expect("run example binary")
    } else {
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        Command::new(cargo)
            .args(["run", "--quiet", "--example", name])
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()
            .expect("cargo run --example")
    };
    assert!(
        output.status.success(),
        "example {name} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty(), "example {name} wrote to stderr");
    String::from_utf8(output.stdout).expect("utf-8 output")
}

#[test]
fn x224_negotiation_prints_the_exchange() {
    assert_eq!(
        run_example("x224_negotiation"),
        "request: 45 octets, first four [03, 00, 00, 2d]\n\
         request decoded: protocols 0x3\n\
         confirm: 19 octets\n\
         confirm decoded: selected protocol 0x2\n\
         truncated: Err(Truncated)\n"
    );
}

#[test]
fn session_loopback_reaches_active_on_both_ends() {
    assert_eq!(
        run_example("session_loopback"),
        "client state: Active\n\
         server state: Active\n\
         selected protocol: 0x1\n\
         user channel: 1004, I/O channel: 1003\n\
         server saw: connection-request, basic-settings, attach-user, channels-joined, \
         client-info, licensing, capabilities, active\n\
         client saw Active: true\n"
    );
}

#[test]
fn screen_fastpath_paints_the_update() {
    assert_eq!(
        run_example("screen_fastpath"),
        "canvas after connect: Some((1024, 768))\n\
         pixel (2, 1) BGRA: [0, 0, 255, 255]\n\
         pixel (2, 2) BGRA: [255, 0, 0, 255]\n\
         pixel (0, 0) BGRA: [0, 0, 0, 255]\n\
         dirty rectangle: Some(Rect { left: 2, top: 1, right: 6, bottom: 3 })\n\
         dirty after take: None\n"
    );
}

#[test]
fn clipboard_paste_delivers_the_text() {
    assert_eq!(
        run_example("clipboard_paste"),
        "server opens with 2 PDUs\n\
         active: client true, server true\n\
         client sees formats: [13]\n\
         server asked for format: Some(13)\n\
         pasted format 13: hello, world\n"
    );
}

#[test]
fn dvc_echo_returns_the_message() {
    assert_eq!(
        run_example("dvc_echo"),
        "negotiated version: Some(3)\n\
         client: channel 1 opened, priority 0\n\
         server: channel 1 accepted by the client\n\
         client: 4 octets in, echoing\n\
         server: channel 1 got \"ping\" back\n"
    );
}
