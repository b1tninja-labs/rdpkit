//! The whole path without a browser: the module's [`App`] (natively), a WebSocket to the real host, the host's TCP to
//! the lab server `rdpserve`. A probe gives the server's fingerprint, the sign-in draws the server's picture, input
//! arrives; a wrong password does not; the password crosses the WebSocket only inside TLS.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rdpserve::cert::{self, GenerateParams};
use rdpserve::tlsserver::Versions;
use rdpserve::{Account, Log, Report, Security, ServeOptions, pattern, serve_connection};
use rdpweb_client::app::App;
use rdpweb_client::rdp::Clock;
use rdpweb_client::trust::Fingerprint;
use tlskit_io::random::OsRandom;
use wasihost::ws;

const USER: &str = "lab-user-xyz";
const DOMAIN: &str = "LABDOM";
const PASSWORD: &str = "rdpserve-test-password-not-real";
const W: u16 = 320;
const H: u16 = 240;
const FROZEN: u32 = 2;

/// The browser's part: the module and the socket.
struct Browser {
    app: App,
    socket: TcpStream,
    buffer: Vec<u8>,
    sent: Vec<u8>,
    canvas: Vec<u8>,
    start: Instant,
}

impl Browser {
    fn open(addr: std::net::SocketAddr, token: &str) -> Self {
        let mut socket = TcpStream::connect(addr).unwrap();
        write!(
            socket,
            "GET /{token}/ws HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
        .unwrap();
        let mut head = Vec::new();
        let mut one = [0u8];
        while !head.ends_with(b"\r\n\r\n") {
            socket.read_exact(&mut one).unwrap();
            head.push(one[0]);
        }
        assert!(head.starts_with(b"HTTP/1.1 101"));
        socket
            .set_read_timeout(Some(Duration::from_millis(5)))
            .unwrap();
        let mut app = App::default();
        app.start();
        Self {
            app,
            socket,
            buffer: Vec::new(),
            sent: Vec::new(),
            canvas: Vec::new(),
            start: Instant::now(),
        }
    }

    /// One turn of the glue's loop.
    fn turn(&mut self) {
        let mut random = vec![0u8; self.app.pool().wanted()];
        tlskit_io::os::fill_random(&mut random).unwrap();
        self.app.pool().add(&random);
        let unix = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        self.app.tick(Clock {
            now_ms: u64::try_from(self.start.elapsed().as_millis()).unwrap(),
            unix_ms: u64::try_from(unix.as_millis()).unwrap(),
        });
        while let Some(m) = self.app.next_message() {
            self.sent.extend_from_slice(&m);
            let frame = ws::client_frame(true, ws::BINARY, [3, 1, 4, 1], &m);
            self.socket.write_all(&frame).unwrap();
        }
        let mut chunk = vec![0u8; 32 * 1024];
        match self.socket.read(&mut chunk) {
            Ok(0) => panic!("the host closed the socket"),
            Ok(n) => self.buffer.extend_from_slice(&chunk[..n]),
            Err(_) => {}
        }
        loop {
            let b = &self.buffer;
            let (header, length) = match b.get(1) {
                Some(126) if b.len() >= 4 => (4, usize::from(u16::from_be_bytes([b[2], b[3]]))),
                Some(&n) if n < 126 => (2, usize::from(n)),
                Some(&127) if b.len() >= 10 => (
                    10,
                    usize::try_from(u64::from_be_bytes(b[2..10].try_into().unwrap())).unwrap(),
                ),
                _ => break,
            };
            if b.len() < header + length {
                break;
            }
            let payload = b[header..header + length].to_vec();
            self.buffer.drain(..header + length);
            self.app.receive(&payload);
        }
        while let Some(f) = self.app.frame() {
            let at = |i: usize| usize::from(u16::from_le_bytes([f[i], f[i + 1]]));
            let (width, height, x, y, w, h) = (at(0), at(2), at(4), at(6), at(8), at(10));
            if self.canvas.len() != width * height * 4 {
                self.canvas = vec![0; width * height * 4];
            }
            for row in 0..h {
                let to = ((y + row) * width + x) * 4;
                let from = 12 + row * w * 4;
                self.canvas[to..to + w * 4].copy_from_slice(&f[from..from + w * 4]);
            }
        }
    }

    fn until(&mut self, what: &str, done: impl Fn(&Self) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while !done(self) {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {what}: {}",
                self.app.status()
            );
            self.turn();
        }
    }

    fn value(&self, name: &str) -> String {
        self.app
            .status()
            .lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix('=').map(str::to_string))
            .unwrap_or_default()
    }
}

/// `rdpserve` on loopback, serving connections one after another and reporting each.
fn server() -> (String, Fingerprint, mpsc::Receiver<(Report, Vec<String>)>) {
    server_with(false)
}

/// [`server`], with Display Control when `disp` says so.
fn server_with(disp: bool) -> (String, Fingerprint, mpsc::Receiver<(Report, Vec<String>)>) {
    let generated =
        cert::generate(&GenerateParams::now("rdpweb test", vec![]), &mut OsRandom).unwrap();
    let fingerprint = Fingerprint(generated.identity.fingerprint());
    let mut serve = ServeOptions::new(Security::Tls {
        identity: generated.identity,
        versions: Versions::default(),
        account: Some(Account::new(USER, DOMAIN, PASSWORD)),
    });
    serve.width = W;
    serve.height = H;
    serve.fps = 30;
    serve.freeze_at = Some(FROZEN);
    serve.disp = disp;
    serve.connect_timeout = Duration::from_secs(40);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let log = Log::capturing();
            let report = serve_connection(stream.unwrap(), &serve, &log);
            if tx.send((report, log.captured())).is_err() {
                break;
            }
        }
    });
    (addr, fingerprint, rx)
}

fn contains(haystack: &[u8], text: &str) -> bool {
    let wide: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    [text.as_bytes(), &wide]
        .iter()
        .any(|n| haystack.windows(n.len()).any(|w| w == *n))
}

fn sign_in(browser: &mut Browser, target: &str, password: &str) {
    sign_in_with(browser, target, password, false);
}

fn sign_in_with(browser: &mut Browser, target: &str, password: &str, resize: bool) {
    let fingerprint = browser.value("fingerprint");
    let request = [
        target,
        &fingerprint,
        &W.to_string(),
        &H.to_string(),
        if resize { "1" } else { "0" },
        DOMAIN,
        USER,
        password,
    ]
    .join("\0");
    browser.app.connect(&request);
}

#[test]
fn probe_accept_sign_in_draw_type_and_leave() {
    let (target, fingerprint, reports) = server();
    let running = rdpweb_host::host([5; 16], vec![target.clone()], Vec::new())
        .start(0)
        .unwrap();
    let mut browser = Browser::open(running.addr(), running.token());
    browser.until("the offers", |b| b.value("target") == target);

    browser.app.probe(&target);
    browser.until("the fingerprint", |b| b.value("phase") == "probed");
    assert_eq!(browser.value("fingerprint"), fingerprint.colon_hex());
    assert_eq!(browser.value("error"), "");
    let (probe, _) = reports.recv_timeout(Duration::from_secs(60)).unwrap();
    assert!(!probe.active);

    // A wrong password gets no desktop.
    sign_in(&mut browser, &target, "not-the-password-at-all");
    browser.until("the refusal", |b| !b.value("error").is_empty());
    assert_eq!(browser.canvas.len(), 0, "no picture");
    let (wrong, _) = reports.recv_timeout(Duration::from_secs(60)).unwrap();
    assert!(!wrong.active);

    // The refusal left the probe's result in place.
    sign_in(&mut browser, &target, PASSWORD);
    let mut want = pattern::render(W, H, FROZEN);
    rdpkit::screen::bgra_to_rgba8888(&mut want);
    for px in want.chunks_exact_mut(4) {
        px[3] = 0xFF;
    }
    browser.until("the frozen picture", |b| b.canvas == want);
    assert_eq!(browser.value("phase"), "active");

    browser
        .app
        .input("m 10 10\nb d 0 10 10\nb u 0 10 10\nk d KeyA\nk u KeyA\ncad");
    for _ in 0..40 {
        browser.turn();
    }
    browser.app.disconnect();
    for _ in 0..20 {
        browser.turn();
    }
    let (report, log) = reports.recv_timeout(Duration::from_secs(60)).unwrap();
    assert!(report.active, "{log:?}");
    assert!(
        report.input.keys >= 8 && report.input.mouse >= 3,
        "{:?}",
        report.input
    );

    // What crossed the WebSocket holds neither the password nor the account names.
    for secret in [PASSWORD, "not-the-password-at-all", USER, DOMAIN] {
        assert!(!contains(&browser.sent, secret), "{secret} left in clear");
    }
}

#[test]
fn a_certificate_that_changed_after_the_probe_is_refused() {
    let (first, _, _reports) = server();
    let (second, other_fingerprint, reports) = server();
    // The module is told both; the first one's fingerprint is accepted, then the second server answers for it.
    let relay = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = relay.local_addr().unwrap().to_string();
    let backends = [first, second];
    thread::spawn(move || {
        for (stream, backend) in relay.incoming().zip(backends) {
            let mut a = stream.unwrap();
            let mut b = TcpStream::connect(backend).unwrap();
            let (mut a2, mut b2) = (a.try_clone().unwrap(), b.try_clone().unwrap());
            thread::spawn(move || {
                let _ = std::io::copy(&mut a, &mut b);
                let _ = b.shutdown(std::net::Shutdown::Both);
            });
            thread::spawn(move || {
                let _ = std::io::copy(&mut b2, &mut a2);
                let _ = a2.shutdown(std::net::Shutdown::Both);
            });
        }
    });
    let running = rdpweb_host::host([6; 16], vec![target.clone()], Vec::new())
        .start(0)
        .unwrap();
    let mut browser = Browser::open(running.addr(), running.token());
    browser.until("the offers", |b| b.value("target") == target);
    browser.app.probe(&target);
    browser.until("the fingerprint", |b| b.value("phase") == "probed");
    assert_ne!(browser.value("fingerprint"), other_fingerprint.colon_hex());
    sign_in(&mut browser, &target, PASSWORD);
    browser.until("the refusal", |b| !b.value("error").is_empty());
    assert!(
        browser.value("error").contains("certificate was refused"),
        "{}",
        browser.value("error")
    );
    let (report, _) = reports.recv_timeout(Duration::from_secs(60)).unwrap();
    assert!(!report.active);
}

/// A browser signed in to a server that offers Display Control, with the desktop drawn.
fn signed_in(
    token: u8,
    resize: bool,
) -> (
    wasihost::Running,
    Browser,
    mpsc::Receiver<(Report, Vec<String>)>,
) {
    let (target, _, reports) = server_with(true);
    let running = rdpweb_host::host([token; 16], vec![target.clone()], Vec::new())
        .start(0)
        .unwrap();
    let mut browser = Browser::open(running.addr(), running.token());
    browser.until("the offers", |b| b.value("target") == target);
    browser.app.probe(&target);
    browser.until("the fingerprint", |b| b.value("phase") == "probed");
    let _ = reports.recv_timeout(Duration::from_secs(60)).unwrap();
    sign_in_with(&mut browser, &target, PASSWORD, resize);
    browser.until("the desktop", |b| b.canvas.len() == size(W, H));
    (running, browser, reports)
}

fn size(width: u16, height: u16) -> usize {
    usize::from(width) * usize::from(height) * 4
}

#[test]
fn a_window_size_resizes_the_desktop_once_and_the_session_stays_live() {
    let (_running, mut browser, reports) = signed_in(7, true);
    // The channel is open and the server's capabilities are in: a request is now held only by the debounce.
    let open = Instant::now() + Duration::from_secs(1);
    while Instant::now() < open {
        browser.turn();
    }
    // A drag: only the last size is sent. The width is made even.
    for width in [360, 380, 401] {
        browser.app.resize(&format!("{width}x300"));
        for _ in 0..4 {
            browser.turn();
        }
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    while browser.canvas.len() != size(400, 300) {
        assert!(Instant::now() < deadline, "{}", browser.app.status());
        browser.turn();
        // The deactivation in between must not take the page back to the form, and input then must not end it.
        assert_eq!(browser.value("phase"), "active", "{}", browser.app.status());
        browser.app.input("m 10 10\nk d KeyA\nk u KeyA");
    }
    for _ in 0..100 {
        browser.turn();
    }
    assert_eq!(browser.value("phase"), "active");
    assert_eq!(browser.value("error"), "");
    assert_eq!(browser.value("notice"), "");
    browser.app.disconnect();
    for _ in 0..20 {
        browser.turn();
    }
    let (report, log) = reports.recv_timeout(Duration::from_secs(60)).unwrap();
    assert_eq!(
        (report.disp_layouts, report.disp_rejected, report.resizes),
        (1, 0, 1),
        "{log:?}"
    );
}

#[test]
fn without_opting_in_there_is_no_display_control() {
    let (_running, mut browser, reports) = signed_in(8, false);
    browser.app.resize("400x300");
    // Well past the quiet time.
    let until = Instant::now() + Duration::from_millis(1500);
    while Instant::now() < until {
        browser.turn();
    }
    assert_eq!(browser.canvas.len(), size(W, H));
    browser.app.disconnect();
    for _ in 0..20 {
        browser.turn();
    }
    let (report, log) = reports.recv_timeout(Duration::from_secs(60)).unwrap();
    assert_eq!((report.disp_layouts, report.resizes), (0, 0), "{log:?}");
    assert!(
        !log.iter()
            .any(|l| l.contains("display control: channel open")),
        "{log:?}"
    );
}
