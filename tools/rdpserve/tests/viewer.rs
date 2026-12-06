//! `rdpconnect --view` end to end, in one process over real sockets: this test is the browser. It fetches the page and
//! the picture over HTTP, posts keys, buttons and clipboard text, and disconnects; the lab server says what arrived.
//! Both ends of the RDP connection are this repository's, and no browser runs here.

#![allow(clippy::many_single_char_names)] // x, y, w, h of rectangles

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use rdpconnect::trust::Fingerprint;
use rdpconnect::view::{Hub, Server};
use rdpconnect::{Credentials, Options, SharedRng, TrustPolicy, monotonic_ms, run};
use rdpserve::cert::{self, GenerateParams};
use rdpserve::{Account, Log, Security, ServeOptions, pattern, serve_connection};
use tlskit_io::random::OsRandom;

const USER: &str = "lab-user-xyz";
const DOMAIN: &str = "LABDOM";
const PASSWORD: &str = "rdpserve-test-password-not-real";
const W: u16 = 192;
const H: u16 = 128;
const FROZEN: u32 = 2;

/// The browser's part.
struct Page {
    addr: SocketAddr,
    token: String,
    canvas: Vec<u8>,
    seq: u32,
    pointer: u32,
    clip: u32,
    state: u8,
    flags: u8,
}

impl Page {
    fn of(server: &Server) -> Self {
        Self {
            addr: server.addr(),
            token: server.token().to_string(),
            canvas: Vec::new(),
            seq: 0,
            pointer: 0,
            clip: 0,
            state: 0,
            flags: 0,
        }
    }

    fn http(&self, method: &str, resource: &str, body: &str) -> (u16, Vec<u8>) {
        let mut s = TcpStream::connect(self.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        let origin = if method == "POST" {
            format!("Origin: http://{}\r\n", self.addr)
        } else {
            String::new()
        };
        write!(
            s,
            "{method} /{}/{resource} HTTP/1.1\r\nHost: {}\r\n{origin}Content-Length: {}\r\n\r\n{body}",
            self.token,
            self.addr,
            body.len()
        )
        .unwrap();
        let mut all = Vec::new();
        s.read_to_end(&mut all).unwrap();
        let end = all.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let status = String::from_utf8_lossy(&all[9..12]).parse().unwrap();
        (status, all[end + 4..].to_vec())
    }

    /// One frame request, drawn as `page.html` draws it.
    fn frame(&mut self) {
        let query = format!(
            "frame?since={}&ptr={}&clip={}&state={}",
            self.seq, self.pointer, self.clip, self.state
        );
        let (status, m) = self.http("GET", &query, "");
        assert_eq!(status, 200);
        assert_eq!(&m[..4], b"RDV1");
        let u16_at = |i: usize| usize::from(u16::from_le_bytes([m[i], m[i + 1]]));
        let u32_at = |i: usize| u32::from_le_bytes([m[i], m[i + 1], m[i + 2], m[i + 3]]);
        let (w, h) = (u16_at(8), u16_at(10));
        if w > 0 && self.canvas.len() != w * h * 4 {
            self.canvas = vec![0; w * h * 4];
        }
        let mut at = 24;
        for _ in 0..u16_at(14) {
            let (x, y, rw, rh) = (u16_at(at), u16_at(at + 2), u16_at(at + 4), u16_at(at + 6));
            at += 8;
            for row in 0..rh {
                let to = ((y + row) * w + x) * 4;
                self.canvas[to..to + rw * 4].copy_from_slice(&m[at..at + rw * 4]);
                at += rw * 4;
            }
        }
        assert_eq!(at, m.len(), "the rectangles fill the message exactly");
        self.seq = u32_at(4);
        self.state = m[12];
        self.flags = m[13];
        self.pointer = u32_at(16);
        self.clip = u32_at(20);
    }

    fn until(&mut self, what: &str, done: impl Fn(&Self) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while !done(self) {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            self.frame();
        }
    }
}

/// The picture the server froze, as R, G, B, A.
fn expected() -> Vec<u8> {
    let mut p = pattern::render(W, H, FROZEN);
    rdpkit::screen::bgra_to_rgba8888(&mut p);
    for px in p.chunks_exact_mut(4) {
        px[3] = 0xFF;
    }
    p
}

struct Rig {
    server: thread::JoinHandle<(rdpserve::Report, Vec<String>)>,
    client: thread::JoinHandle<rdpconnect::Outcome>,
    view: Server,
}

fn rig(view_only: bool) -> Rig {
    let generated = cert::generate(
        &GenerateParams::now("rdpserve viewer test", vec![]),
        &mut OsRandom,
    )
    .unwrap();
    let fingerprint = Fingerprint(generated.identity.fingerprint());
    let mut serve = ServeOptions::new(Security::Tls {
        identity: generated.identity,
        versions: rdpserve::tlsserver::Versions::default(),
        account: Some(Account::new(USER, DOMAIN, PASSWORD)),
    });
    serve.width = W;
    serve.height = H;
    serve.fps = 30;
    serve.freeze_at = Some(FROZEN);
    serve.connect_timeout = Duration::from_secs(40);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let log = Log::capturing();
        let report = serve_connection(stream, &serve, &log);
        (report, log.captured())
    });

    let hub = Hub::new(view_only, true);
    let view = Server::start(0, Arc::clone(&hub)).unwrap();
    let mut opts = Options::new(Credentials::new(DOMAIN, USER, PASSWORD));
    opts.trust = TrustPolicy::Pin(vec![fingerprint]);
    opts.connect_timeout = Duration::from_secs(40);
    // Far shorter than the test: a viewer run does not end with the hold.
    opts.hold = Duration::from_millis(100);
    opts.width = W;
    opts.height = H;
    opts.channels.view_clipboard = true;
    opts.view = Some(hub);
    let client = thread::spawn(move || {
        let stream = TcpStream::connect(addr).unwrap();
        let mut now = monotonic_ms();
        run(stream, &opts, &SharedRng::os(), &mut now)
    });
    Rig {
        server,
        client,
        view,
    }
}

#[test]
fn the_picture_arrives_over_http_and_input_reaches_the_server() {
    let r = rig(false);
    let mut page = Page::of(&r.view);
    let (status, html) = page.http("GET", "", "");
    assert_eq!(status, 200);
    let html = String::from_utf8(html).unwrap();
    for secret in [USER, PASSWORD, DOMAIN] {
        assert!(!html.contains(secret), "the page holds a secret");
    }
    let want = expected();
    page.until("the frozen picture", |p| p.canvas == want);
    assert_eq!(page.state, 1);
    assert_eq!(page.flags, 2, "clipboard, not view only");

    let (status, _) = page.http(
        "POST",
        "input",
        "k d KeyA\nk u KeyA\nm 10 10\nb d 0 10 10\nb u 0 10 10",
    );
    assert_eq!(status, 204);
    assert_eq!(page.http("POST", "input", "cad").0, 204);

    // The lab server asks for the text this side copies and announces it back.
    let text = "viewer clipboard round trip \u{e9}";
    // The clipboard channel finishes its start a moment after the session is active.
    thread::sleep(Duration::from_millis(500));
    assert_eq!(page.http("POST", "clipboard", text).0, 204);
    page.until("the echoed clipboard", |p| p.clip != 0);
    let (status, echoed) = page.http("GET", "clipboard", "");
    assert_eq!(
        (status, String::from_utf8(echoed).unwrap()),
        (200, text.into())
    );

    // Time for the paced input to be read before the connection goes.
    thread::sleep(Duration::from_millis(700));
    assert_eq!(page.http("POST", "disconnect", "").0, 204);
    page.until("the end", |p| p.state == 2);

    let out = r.client.join().unwrap();
    let (report, log) = r.server.join().unwrap();
    r.view.finish(Duration::from_secs(1));
    assert_eq!(out.error, None, "client: {:?}", out.error);
    assert!(out.reached_active && !out.closed_by_peer);
    // A and A up, then Ctrl, Alt, Del down and up.
    assert_eq!(report.input.keys, 2 + 6, "{:?}", report.input);
    // The move, the press and the release.
    assert_eq!(report.input.mouse, 3, "{:?}", report.input);
    for line in log.iter().chain(&out.events) {
        assert!(!line.contains(PASSWORD) && !line.contains("clipboard round trip"));
    }
}

#[test]
fn a_view_only_viewer_sends_the_server_nothing() {
    let r = rig(true);
    let mut page = Page::of(&r.view);
    let want = expected();
    page.until("the frozen picture", |p| p.canvas == want);
    assert_eq!(page.flags & 1, 1);
    assert_eq!(page.http("POST", "input", "cad").0, 403);
    assert_eq!(page.http("POST", "clipboard", "no").0, 403);
    thread::sleep(Duration::from_millis(300));
    assert_eq!(page.http("POST", "disconnect", "").0, 204);
    page.until("the end", |p| p.state == 2);
    let out = r.client.join().unwrap();
    let (report, _) = r.server.join().unwrap();
    assert_eq!(out.error, None, "client: {:?}", out.error);
    assert_eq!((report.input.keys, report.input.mouse), (0, 0));
}
