//! The exported functions, called as a C caller would, against the in-process server of `tools/rdpvm`'s loopback
//! tests. What it does not prove is what that server does not: anything about a Hyper-V host.

#![cfg(windows)]
#![allow(unsafe_code, clippy::too_many_lines)]

use std::ffi::{CStr, CString, c_char, c_void};
use std::net::TcpListener;
use std::ptr;
use std::sync::Mutex;
use std::sync::mpsc::{self, Sender};
use std::thread;
use std::time::{Duration, Instant};

use rdpconnect::Fingerprint;
use rdpkit::credssp::TsCredentials;
use rdpkit::input::{self, FastPathEvent, PointerEvent};
use rdpvm_ffi::ffi::*;

#[path = "../../rdpvm/tests/support/server.rs"]
mod server;
use server::{BLOCK, GUID, Mode, PAINT, sound, spawn};

/// The strings an `rdpvm_options` points into.
struct Target {
    host: CString,
    vm_id: CString,
    pin: Option<CString>,
    port: u16,
}

impl Target {
    fn new(port: u16, pin: Option<Fingerprint>) -> Self {
        Self {
            host: c"127.0.0.1".into(),
            vm_id: CString::new(GUID).unwrap(),
            pin: pin.map(|p| CString::new(p.hex()).unwrap()),
            port,
        }
    }

    fn options(&self) -> RdpvmOptions {
        RdpvmOptions {
            struct_size: u32::try_from(size_of::<RdpvmOptions>()).unwrap(),
            port: self.port,
            width: 0,
            height: 0,
            reserved: 0,
            flags: RDPVM_OPTION_ENHANCED,
            timeout_ms: 40_000,
            read_wait_ms: 0,
            host: self.host.as_ptr(),
            vm_id: self.vm_id.as_ptr(),
            pin_sha256: self.pin.as_ref().map_or(ptr::null(), |p| p.as_ptr()),
            spn_host: ptr::null(),
        }
    }
}

#[derive(Default)]
struct Stages {
    seen: Mutex<Vec<(u32, String)>>,
    /// Told when this stage arrives.
    tell: Option<(u32, Sender<()>)>,
    /// `rdpvm_disconnect` is called on this handle, from the callback, when this stage arrives.
    close_at: Option<(u32, u64)>,
}

impl Stages {
    fn codes(&self) -> Vec<u32> {
        self.seen.lock().unwrap().iter().map(|s| s.0).collect()
    }

    fn user(&self) -> *mut c_void {
        ptr::from_ref(self).cast_mut().cast()
    }
}

unsafe extern "C" fn record(user: *mut c_void, stage: u32, text: *const c_char) {
    // SAFETY: `user` is the `Stages` the caller passed, alive for the call; `text` is a C string.
    let (stages, text) = unsafe { (&*user.cast::<Stages>(), CStr::from_ptr(text)) };
    stages
        .seen
        .lock()
        .unwrap()
        .push((stage, text.to_string_lossy().into_owned()));
    if let Some((wanted, tell)) = &stages.tell {
        if *wanted == stage {
            let _ = tell.send(());
        }
    }
    if let Some((wanted, handle)) = stages.close_at {
        if wanted == stage {
            assert_eq!(rdpvm_disconnect(handle), Status::Ok);
        }
    }
}

fn connect(handle: u64, target: &Target, stages: &Stages) -> Status {
    // SAFETY: the options and their strings outlive the call, and `record` matches `stages`.
    unsafe { rdpvm_connect(handle, &target.options(), Some(record), stages.user()) }
}

fn last_error() -> String {
    let mut text = [0u8; 512];
    // SAFETY: the buffer and its length.
    let needed = unsafe { rdpvm_last_error(text.as_mut_ptr().cast(), text.len()) };
    assert!(needed >= 1);
    CStr::from_bytes_until_nul(&text)
        .unwrap()
        .to_string_lossy()
        .into_owned()
}

fn poll(handle: u64) -> (Status, RdpvmUpdate) {
    let mut update = RdpvmUpdate::default();
    // SAFETY: a writable structure.
    let status = unsafe { rdpvm_poll(handle, &raw mut update) };
    (status, update)
}

fn copy(
    handle: u64,
    size: (u32, u32),
    rect: Option<RdpvmRect>,
    out: &mut [u8],
    stride: u32,
) -> Status {
    let rect = rect.as_ref().map_or(ptr::null(), ptr::from_ref);
    // SAFETY: `out` and its length; `rect` is null or lives through the call.
    unsafe {
        rdpvm_copy_frame(
            handle,
            size.0,
            size.1,
            rect,
            out.as_mut_ptr(),
            out.len(),
            stride,
        )
    }
}

/// Polls until the server's rectangle has arrived; returns the last update and whether a resize was reported.
fn poll_until_painted(handle: u64) -> (RdpvmUpdate, bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut resized = false;
    loop {
        let (status, update) = poll(handle);
        assert_eq!(status, Status::Ok, "{}", last_error());
        assert_eq!(update.flags & RDPVM_UPDATE_ENDED, 0);
        resized |= update.flags & RDPVM_UPDATE_RESIZED != 0;
        if update.drawing > 0 {
            return (update, resized);
        }
        assert!(Instant::now() < deadline, "nothing was drawn");
    }
}

#[test]
fn connect_poll_copy_input_and_disconnect() {
    let server = spawn(Mode::Paint);
    let target = Target::new(server.port, Some(server.fingerprint));
    let handle = rdpvm_new();
    assert_ne!(handle, 0);
    let stages = Stages::default();
    assert_eq!(
        connect(handle, &target, &stages),
        Status::Ok,
        "{}",
        last_error()
    );
    let codes = stages.codes();
    assert_eq!(codes.first(), Some(&stage::TCP_CONNECTED));
    assert_eq!(codes.last(), Some(&stage::ACTIVE));
    assert!(codes.contains(&stage::CREDSSP_COMPLETE), "{codes:?}");
    assert_eq!(connect(handle, &target, &stages), Status::State);

    let (update, resized) = poll_until_painted(handle);
    assert!(resized);
    assert_eq!(
        (update.width, update.height, update.stride),
        (1024, 768, 4096)
    );
    let (left, top, width, height) = PAINT;
    let painted = RdpvmRect {
        x: left.into(),
        y: top.into(),
        width: width.into(),
        height: height.into(),
    };
    // The first drawing poll may still hold the whole-canvas damage of the resize.
    let dirty = update.dirty;
    assert!(
        dirty.x <= painted.x
            && dirty.y <= painted.y
            && dirty.x + dirty.width >= painted.x + painted.width
            && dirty.y + dirty.height >= painted.y + painted.height,
        "{dirty:?}"
    );
    // Once it has been reported, damage is not reported again.
    let (status, quiet) = poll(handle);
    assert_eq!(status, Status::Ok);
    assert_eq!((quiet.dirty, quiet.flags), (RdpvmRect::default(), 0));

    // A destination with a padded stride: only the rectangle is written.
    let size = (update.width, update.height);
    let stride = 4096 + 32;
    let mut frame = vec![0x5a_u8; stride as usize * 768];
    assert_eq!(
        copy(handle, size, Some(painted), &mut frame, stride),
        Status::Ok,
        "{}",
        last_error()
    );
    let pixel = |frame: &[u8], x: u32, y: u32| -> [u8; 4] {
        let at = (y * stride + x * 4) as usize;
        frame[at..at + 4].try_into().unwrap()
    };
    let (blue, red, untouched) = ([0xff, 0, 0, 0xff], [0, 0, 0xff, 0xff], [0x5a; 4]);
    let bottom = painted.y + painted.height - 1;
    assert_eq!(pixel(&frame, painted.x, painted.y), blue);
    assert_eq!(pixel(&frame, painted.x + painted.width - 1, bottom), red);
    assert_eq!(pixel(&frame, painted.x - 1, painted.y), untouched);
    assert_eq!(pixel(&frame, painted.x + painted.width, bottom), untouched);
    assert_eq!(pixel(&frame, painted.x, bottom + 1), untouched);
    assert_eq!(pixel(&frame, 1023, 767), untouched);
    // The whole frame: black around the rectangle, the padding still not written.
    assert_eq!(copy(handle, size, None, &mut frame, stride), Status::Ok);
    assert_eq!(pixel(&frame, 1023, 767), [0, 0, 0, 0xff]);
    assert_eq!(pixel(&frame, painted.x, painted.y), blue);
    assert_eq!(frame[4096..stride as usize], [0x5a; 32]);
    // Exactly long enough, and one octet short.
    let needed = 767 * stride as usize + 4096;
    assert_eq!(
        copy(handle, size, None, &mut frame[..needed], stride),
        Status::Ok
    );
    assert_eq!(
        copy(handle, size, None, &mut frame[..needed - 1], stride),
        Status::Size
    );
    assert_eq!(copy(handle, size, None, &mut frame, 4095), Status::Size);
    assert_eq!(
        copy(handle, (800, 600), None, &mut frame, stride),
        Status::Size
    );
    assert!(last_error().contains("800 by 600"), "{}", last_error());
    let outside = RdpvmRect {
        x: 1020,
        width: 5,
        ..painted
    };
    assert_eq!(
        copy(handle, size, Some(outside), &mut frame, stride),
        Status::Argument
    );
    let wrapping = RdpvmRect {
        x: u32::MAX,
        width: 2,
        ..painted
    };
    assert_eq!(
        copy(handle, size, Some(wrapping), &mut frame, stride),
        Status::Argument
    );
    // SAFETY: a null destination is refused before it is used.
    let null =
        unsafe { rdpvm_copy_frame(handle, 1024, 768, ptr::null(), ptr::null_mut(), 0, 4096) };
    assert_eq!(null, Status::Argument);

    // Every kind of input, as the server decodes it.
    for status in [
        rdpvm_send_scancode(handle, 0x1c, 0),
        rdpvm_send_scancode(handle, 0x4b, RDPVM_KEY_RELEASE | RDPVM_KEY_EXTENDED),
        rdpvm_send_unicode(handle, 0x20ac, RDPVM_KEY_RELEASE),
        rdpvm_send_mouse_move(handle, 7, 9),
        rdpvm_send_mouse_button(handle, RDPVM_BUTTON_RIGHT, 1, 3, 4),
        rdpvm_send_mouse_button(handle, RDPVM_BUTTON_MIDDLE, 0, 3, 4),
        rdpvm_send_mouse_button(handle, RDPVM_BUTTON_X2, 1, 5, 6),
        rdpvm_send_mouse_wheel(handle, -120, 0, 1, 2),
        rdpvm_send_mouse_wheel(handle, 0, 0, 1, 2),
    ] {
        assert_eq!(status, Status::Ok, "{}", last_error());
    }
    assert_eq!(rdpvm_send_scancode(handle, 1, 0x80), Status::Argument);
    assert_eq!(
        rdpvm_send_unicode(handle, 1, RDPVM_KEY_EXTENDED),
        Status::Argument
    );
    assert_eq!(
        rdpvm_send_mouse_button(handle, 6, 1, 0, 0),
        Status::Argument
    );
    assert_eq!(
        rdpvm_send_mouse_wheel(handle, 40_000, 0, 0, 0),
        Status::Argument
    );

    assert_eq!(rdpvm_disconnect(handle), Status::Ok, "{}", last_error());
    assert_eq!(rdpvm_disconnect(handle), Status::Ok);
    assert_eq!(poll(handle).0, Status::State);
    assert_eq!(rdpvm_send_mouse_move(handle, 0, 0), Status::State);
    assert_eq!(connect(handle, &target, &stages), Status::State);
    assert_eq!(rdpvm_free(handle), Status::Ok);
    assert_eq!(rdpvm_free(handle), Status::Handle);
    assert_eq!(poll(handle).0, Status::Handle);

    let report = server.handle.join().unwrap();
    assert!(report.disconnected);
    assert_eq!(
        report.delegated,
        Some(TsCredentials::empty_password().unwrap())
    );
    let mouse = |flags, x, y| FastPathEvent::Mouse(PointerEvent { flags, x, y });
    assert_eq!(
        report.input,
        [
            FastPathEvent::Scancode {
                flags: 0,
                key_code: 0x1c
            },
            FastPathEvent::Scancode {
                flags: input::FASTPATH_INPUT_KBDFLAGS_RELEASE
                    | input::FASTPATH_INPUT_KBDFLAGS_EXTENDED,
                key_code: 0x4b
            },
            FastPathEvent::Unicode {
                flags: input::FASTPATH_INPUT_KBDFLAGS_RELEASE,
                unicode_code: 0x20ac
            },
            mouse(input::PTRFLAGS_MOVE, 7, 9),
            mouse(input::PTRFLAGS_BUTTON2 | input::PTRFLAGS_DOWN, 3, 4),
            mouse(input::PTRFLAGS_BUTTON3, 3, 4),
            FastPathEvent::MouseX(PointerEvent {
                flags: input::PTRXFLAGS_BUTTON2 | input::PTRXFLAGS_DOWN,
                x: 5,
                y: 6
            }),
            mouse(0x0200 | 0x188, 1, 2),
        ]
    );
}

#[test]
fn the_probe_gives_the_fingerprint_without_authenticating() {
    let server = spawn(Mode::Normal);
    // A pin the server does not match: the probe ignores it.
    let target = Target::new(server.port, Some(Fingerprint::of(b"ignored")));
    let handle = rdpvm_new();
    let stages = Stages::default();
    let mut text = [0u8; 65];
    // SAFETY: the options and strings outlive the call; the buffer has 65 octets.
    let status = unsafe {
        rdpvm_probe_certificate(
            handle,
            &target.options(),
            Some(record),
            stages.user(),
            text.as_mut_ptr().cast(),
            text.len(),
        )
    };
    assert_eq!(status, Status::Ok, "{}", last_error());
    let hex = CStr::from_bytes_with_nul(&text).unwrap().to_str().unwrap();
    assert_eq!(hex, server.fingerprint.hex());
    assert_eq!(stages.codes().last(), Some(&stage::CERTIFICATE));
    // SAFETY: a short buffer is refused before anything is written.
    let short = unsafe {
        rdpvm_probe_certificate(
            handle,
            &target.options(),
            None,
            ptr::null_mut(),
            text.as_mut_ptr().cast(),
            64,
        )
    };
    assert_eq!(short, Status::Size);
    assert_eq!(poll(handle).0, Status::State);
    assert_eq!(rdpvm_free(handle), Status::Ok);
    let report = server.handle.join().unwrap();
    assert_eq!((report.ts_requests, report.delegated), (0, None));
}

#[test]
fn another_certificate_is_its_own_status_and_nothing_is_authenticated() {
    let server = spawn(Mode::Normal);
    let target = Target::new(server.port, Some(Fingerprint::of(b"another")));
    let handle = rdpvm_new();
    let stages = Stages::default();
    assert_eq!(connect(handle, &target, &stages), Status::Certificate);
    assert!(last_error().contains("pinned"), "{}", last_error());
    assert!(!stages.codes().contains(&stage::CREDSSP));
    assert_eq!(poll(handle).0, Status::State);
    assert_eq!(rdpvm_free(handle), Status::Ok);
    let report = server.handle.join().unwrap();
    assert_eq!((report.ts_requests, report.delegated), (0, None));
}

#[test]
fn a_server_bound_to_another_key_is_a_failure() {
    let server = spawn(Mode::WrongServerBinding);
    let target = Target::new(server.port, Some(server.fingerprint));
    let handle = rdpvm_new();
    assert_eq!(connect(handle, &target, &Stages::default()), Status::Failed);
    assert!(last_error().contains("binding"), "{}", last_error());
    assert_eq!(rdpvm_free(handle), Status::Ok);
    assert_eq!(server.handle.join().unwrap().delegated, None);
}

#[test]
fn misuse_is_a_status() {
    // Nothing listens on the port: no connection gets as far as needing one.
    let pin = Fingerprint::of(b"x");
    let target = Target::new(9, Some(pin));
    let handle = rdpvm_new();
    let try_options = |options: &RdpvmOptions| {
        // SAFETY: the structure and the strings it points at live through the call.
        unsafe { rdpvm_connect(handle, options, None, ptr::null_mut()) }
    };
    // SAFETY: null pointers are refused before they are used.
    unsafe {
        assert_eq!(
            rdpvm_connect(handle, ptr::null(), None, ptr::null_mut()),
            Status::Argument
        );
        assert_eq!(rdpvm_poll(handle, ptr::null_mut()), Status::Argument);
        assert_eq!(rdpvm_poll(0, ptr::null_mut()), Status::Argument);
    }
    let good = target.options();
    let long = CString::new("h".repeat(600)).unwrap();
    for bad in [
        RdpvmOptions {
            struct_size: 8,
            ..good
        },
        RdpvmOptions { flags: 4, ..good },
        RdpvmOptions {
            reserved: 1,
            ..good
        },
        RdpvmOptions {
            host: ptr::null(),
            ..good
        },
        RdpvmOptions {
            host: long.as_ptr(),
            ..good
        },
        RdpvmOptions {
            host: c"\xff".as_ptr(),
            ..good
        },
        RdpvmOptions {
            vm_id: c"".as_ptr(),
            ..good
        },
        RdpvmOptions {
            pin_sha256: ptr::null(),
            ..good
        },
        RdpvmOptions {
            pin_sha256: c"abcd".as_ptr(),
            ..good
        },
    ] {
        assert_eq!(try_options(&bad), Status::Argument, "{}", last_error());
    }
    // A refused argument leaves the handle unused. A VM id that is no GUID is found by the connect, which uses it.
    assert_eq!(poll(handle).0, Status::State);
    assert_eq!(
        try_options(&RdpvmOptions {
            vm_id: c"not-a-guid".as_ptr(),
            ..good
        }),
        Status::Failed
    );
    assert_eq!(try_options(&good), Status::State);
    assert_eq!(poll(0).0, Status::Handle);
    assert_eq!(rdpvm_interrupt(0), Status::Handle);
    assert_eq!(rdpvm_disconnect(u64::MAX), Status::Handle);
    assert_eq!(rdpvm_free(handle), Status::Ok);
    assert_eq!(rdpvm_send_mouse_wheel(handle, 0, 0, 0, 0), Status::Handle);
    // SAFETY: null with no capacity asks for the length.
    let needed = unsafe { rdpvm_last_error(ptr::null_mut(), 0) };
    assert_eq!(needed, "no such handle".len() + 1);
    let mut short = [0x7f_u8; 4];
    // SAFETY: the buffer and its length.
    unsafe { rdpvm_last_error(short.as_mut_ptr().cast(), 3) };
    assert_eq!(short, [b'n', b'o', 0, 0x7f]);
    assert_eq!(rdpvm_abi_version(), RDPVM_ABI_VERSION);
}

#[test]
fn interrupt_before_connect() {
    let handle = rdpvm_new();
    assert_eq!(rdpvm_interrupt(handle), Status::Ok);
    let target = Target::new(9, Some(Fingerprint::of(b"x")));
    assert_eq!(
        connect(handle, &target, &Stages::default()),
        Status::Cancelled
    );
    assert_eq!(rdpvm_free(handle), Status::Ok);
}

#[test]
fn a_connect_that_finishes_after_a_disconnect_is_not_ok() {
    let server = spawn(Mode::Normal);
    let target = Target::new(server.port, Some(server.fingerprint));
    let handle = rdpvm_new();
    // The callback runs on the connecting thread once the console is active, and the disconnect it makes closes the
    // handle at the last moment of the connect, with no race about when.
    let stages = Stages {
        close_at: Some((stage::ACTIVE, handle)),
        ..Stages::default()
    };
    let status = connect(handle, &target, &stages);
    assert!(stages.codes().contains(&stage::ACTIVE));
    assert!(
        matches!(status, Status::Cancelled | Status::State),
        "{status:?}"
    );
    // The handle is closed: nothing can be polled on it.
    let (polled, _) = poll(handle);
    assert!(matches!(polled, Status::Cancelled | Status::State));
    assert_eq!(rdpvm_free(handle), Status::Ok);
}

#[test]
fn the_first_poll_counts_drawing_seen_while_connecting() {
    // The server sends its drawing ahead of the packet that makes the session active, so the connect reads it.
    let server = spawn(Mode::PaintEarly);
    let target = Target::new(server.port, Some(server.fingerprint));
    let handle = rdpvm_new();
    assert_eq!(
        connect(handle, &target, &Stages::default()),
        Status::Ok,
        "{}",
        last_error()
    );
    let (status, update) = poll(handle);
    assert_eq!(status, Status::Ok, "{}", last_error());
    assert!(update.drawing > 0, "{update:?}");
    assert_ne!(update.dirty, RdpvmRect::default());
    assert_eq!(rdpvm_free(handle), Status::Ok);
}

/// Connects in this thread; another one calls `stop` shortly after `stage` arrives.
fn stopped_at(wanted: u32, target: &Target, stop: extern "C" fn(u64) -> Status) {
    let handle = rdpvm_new();
    let (tell, told) = mpsc::channel();
    let stages = Stages {
        tell: Some((wanted, tell)),
        ..Stages::default()
    };
    let other = thread::spawn(move || {
        told.recv_timeout(Duration::from_secs(30)).unwrap();
        // Long enough to be waiting for the server.
        thread::sleep(Duration::from_millis(300));
        assert_eq!(stop(handle), Status::Ok);
        Instant::now()
    });
    let status = connect(handle, target, &stages);
    let returned = Instant::now();
    let stopped = other.join().unwrap();
    assert_eq!(status, Status::Cancelled, "{}", last_error());
    assert!(returned.duration_since(stopped) < Duration::from_secs(5));
    assert!(!stages.codes().contains(&stage::ACTIVE));
    assert_eq!(rdpvm_free(handle), Status::Ok);
}

#[test]
fn a_connect_waiting_for_tls_is_cancelled_from_another_thread() {
    // The listener accepts into its backlog and never answers.
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = silent.local_addr().unwrap().port();
    let target = Target::new(port, Some(Fingerprint::of(b"x")));
    stopped_at(stage::PRECONNECTION_SENT, &target, rdpvm_interrupt);
}

#[test]
fn a_connect_waiting_for_the_server_after_credssp_is_cancelled() {
    for stop in [rdpvm_interrupt, rdpvm_disconnect] {
        let server = spawn(Mode::Stall);
        let target = Target::new(server.port, Some(server.fingerprint));
        stopped_at(stage::CREDSSP_COMPLETE, &target, stop);
        // The socket was closed, not left open behind a second handle: the server's read ends.
        let started = Instant::now();
        server.handle.join().unwrap();
        assert!(started.elapsed() < Duration::from_secs(10));
    }
}

/// Connects, polls on a second thread until a poll fails, and calls `stop` from this one meanwhile.
fn stop_a_poll_loop(stop: extern "C" fn(u64) -> Status) -> (Status, bool) {
    let server = spawn(Mode::Normal);
    let target = Target::new(server.port, Some(server.fingerprint));
    let handle = rdpvm_new();
    assert_eq!(
        connect(handle, &target, &Stages::default()),
        Status::Ok,
        "{}",
        last_error()
    );
    let (tell, told) = mpsc::channel();
    let poller = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let (status, update) = poll(handle);
            if status != Status::Ok {
                return status;
            }
            assert_eq!(update.flags & RDPVM_UPDATE_ENDED, 0);
            assert!(Instant::now() < deadline, "the poll loop was not stopped");
            let _ = tell.send(());
        }
    });
    told.recv_timeout(Duration::from_secs(20)).unwrap();
    thread::sleep(Duration::from_millis(100));
    let started = Instant::now();
    assert_eq!(stop(handle), Status::Ok);
    let status = poller.join().unwrap();
    assert!(started.elapsed() < Duration::from_secs(5));
    // The socket is closed before the handle is freed.
    let report = server.handle.join().unwrap();
    assert!(started.elapsed() < Duration::from_secs(10));
    let _ = rdpvm_free(handle);
    (status, report.disconnected)
}

#[test]
fn disconnect_from_another_thread_ends_the_poll_loop_and_tells_the_server() {
    assert_eq!(stop_a_poll_loop(rdpvm_disconnect), (Status::State, true));
}

#[test]
fn interrupt_from_another_thread_ends_the_poll_loop() {
    assert_eq!(
        stop_a_poll_loop(rdpvm_interrupt),
        (Status::Cancelled, false)
    );
}

#[test]
fn free_from_another_thread_ends_the_poll_loop() {
    let (status, disconnected) = stop_a_poll_loop(rdpvm_free);
    assert!(
        matches!(status, Status::Handle | Status::State | Status::Cancelled),
        "{status:?}"
    );
    assert!(disconnected);
}

fn copy_audio(handle: u64, out: &mut [u8]) -> (Status, RdpvmAudio) {
    let mut audio = RdpvmAudio {
        length: 77,
        ..RdpvmAudio::default()
    };
    // SAFETY: `out` and its length, and a writable structure.
    let status = unsafe { rdpvm_copy_audio(handle, out.as_mut_ptr(), out.len(), &raw mut audio) };
    (status, audio)
}

#[test]
fn audio_is_copied_into_the_callers_buffer() {
    let server = spawn(Mode::Sound {
        dynamic: true,
        blocks: 2,
    });
    let target = Target::new(server.port, Some(server.fingerprint));
    let mut options = target.options();
    options.flags |= RDPVM_OPTION_AUDIO;
    let handle = rdpvm_new();
    // SAFETY: the options and their strings outlive the call; there is no callback.
    let status = unsafe { rdpvm_connect(handle, &raw const options, None, ptr::null_mut()) };
    assert_eq!(status, Status::Ok, "{}", last_error());
    poll_until_painted(handle);

    // Under one frame: nothing is taken, and the frame's size is told.
    let mut out = [0xEE_u8; 3];
    let (status, audio) = copy_audio(handle, &mut out);
    assert_eq!((status, out), (Status::Size, [0xEE; 3]), "{}", last_error());
    assert_eq!((audio.block_align, audio.length), (4, 0));

    // A frame and a half takes a frame.
    let mut out = [0xEE_u8; 6];
    let (status, audio) = copy_audio(handle, &mut out);
    assert_eq!(status, Status::Ok, "{}", last_error());
    assert_eq!(out[..4], sound(1)[..4]);
    assert_eq!(out[4..], [0xEE; 2]);
    assert_eq!(
        audio,
        RdpvmAudio {
            flags: RDPVM_AUDIO_CHANNEL | RDPVM_AUDIO_NEGOTIATED,
            length: 4,
            sample_rate: 44_100,
            channels: 2,
            bits_per_sample: 16,
            format_tag: 1,
            block_align: 4,
            queued: u32::try_from(2 * BLOCK - 4).unwrap(),
            dropped: 0,
        }
    );

    let mut out = vec![0_u8; 4 * BLOCK];
    let (status, audio) = copy_audio(handle, &mut out);
    assert_eq!(status, Status::Ok);
    assert_eq!((audio.length as usize, audio.queued), (2 * BLOCK - 4, 0));
    assert_eq!(out[..2 * BLOCK - 4], [sound(1), sound(2)].concat()[4..]);
    let (status, audio) = copy_audio(handle, &mut out);
    assert_eq!(
        (status, audio.length, audio.sample_rate),
        (Status::Ok, 0, 0)
    );

    // SAFETY: a null buffer of no length is allowed, a null one with a length and a null structure are not.
    unsafe {
        let mut audio = RdpvmAudio::default();
        assert_eq!(
            rdpvm_copy_audio(handle, ptr::null_mut(), 0, &raw mut audio),
            Status::Ok
        );
        assert_eq!(
            rdpvm_copy_audio(handle, ptr::null_mut(), 4, &raw mut audio),
            Status::Argument
        );
        assert_eq!(
            rdpvm_copy_audio(handle, out.as_mut_ptr(), out.len(), ptr::null_mut()),
            Status::Argument
        );
    }
    assert_eq!(rdpvm_disconnect(handle), Status::Ok);
    assert_eq!(rdpvm_free(handle), Status::Ok);
    assert_eq!(copy_audio(handle, &mut out).0, Status::Handle);
    assert_eq!(server.handle.join().unwrap().confirmed, [1, 2]);
}

#[test]
fn audio_is_off_unless_asked_for() {
    let server = spawn(Mode::Normal);
    let target = Target::new(server.port, Some(server.fingerprint));
    let handle = rdpvm_new();
    assert_eq!(connect(handle, &target, &Stages::default()), Status::Ok);
    let (status, audio) = copy_audio(handle, &mut [0; 16]);
    assert_eq!((status, audio), (Status::State, RdpvmAudio::default()));
    assert_eq!(rdpvm_free(handle), Status::Ok);
    assert_eq!(server.handle.join().unwrap().channels, [] as [String; 0]);
}
