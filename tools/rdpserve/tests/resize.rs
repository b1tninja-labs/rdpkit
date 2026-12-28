//! Resizing the remote desktop from the viewer, end to end in one process over real sockets: `rdpserve --disp` (the
//! Display Control server end, bitmap pipeline) and the `rdpconnect` driver with a `Hub` and no window. The test is
//! the browser, as in `viewer.rs`. Both ends are this repository's: nothing here says what a Windows server does with a
//! layout (MS-RDPEDISP), only that the two halves of this portfolio agree.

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
    size: (usize, usize),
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
            size: (0, 0),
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
        if w > 0 {
            self.size = (w, h);
        }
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

/// The frozen picture at `w` by `h`, as R, G, B, A.
fn expected(w: u16, h: u16) -> Vec<u8> {
    let mut p = pattern::render(w, h, FROZEN);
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
    hub: Arc<Hub>,
}

/// A server that serves Display Control (or not) and a viewer whose client hosts the endpoint.
fn rig(server_disp: bool) -> Rig {
    let generated = cert::generate(
        &GenerateParams::now("rdpserve resize test", vec![]),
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
    serve.egfx = false;
    serve.disp = server_disp;
    serve.connect_timeout = Duration::from_secs(40);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let log = Log::capturing();
        let report = serve_connection(stream, &serve, &log);
        (report, log.captured())
    });

    let hub = Hub::new(false, false);
    hub.set_resize_offered(true);
    let view = Server::start(0, Arc::clone(&hub)).unwrap();
    let mut opts = Options::new(Credentials::new(DOMAIN, USER, PASSWORD));
    opts.trust = TrustPolicy::Pin(vec![fingerprint]);
    opts.connect_timeout = Duration::from_secs(40);
    opts.hold = Duration::from_millis(100);
    opts.width = W;
    opts.height = H;
    // What `--resize` asks for.
    opts.channels.disp = true;
    opts.view = Some(Arc::clone(&hub));
    let client = thread::spawn(move || {
        let stream = TcpStream::connect(addr).unwrap();
        let mut now = monotonic_ms();
        run(stream, &opts, &SharedRng::os(), &mut now)
    });
    Rig {
        server,
        client,
        view,
        hub,
    }
}

fn layouts(log: &[String]) -> usize {
    log.iter()
        .filter(|l| l.starts_with("display control: layout") && l.ends_with("accepted"))
        .count()
}

fn finish(r: Rig, page: &mut Page) -> (rdpserve::Report, Vec<String>, rdpconnect::Outcome) {
    assert_eq!(page.http("POST", "disconnect", "").0, 204);
    page.until("the end", |p| p.state == 2);
    let out = r.client.join().unwrap();
    let (report, log) = r.server.join().unwrap();
    r.view.finish(Duration::from_secs(1));
    assert_eq!(out.error, None, "client: {:?}", out.error);
    for line in log.iter().chain(&out.events) {
        assert!(!line.contains(PASSWORD), "a log line holds the password");
    }
    (report, log, out)
}

#[test]
fn a_burst_of_requests_becomes_one_layout_and_the_picture_follows() {
    let r = rig(true);
    let mut page = Page::of(&r.view);
    let first = expected(W, H);
    page.until("the first picture", |p| p.canvas == first);
    assert_eq!(page.size, (usize::from(W), usize::from(H)));

    // A drag: many sizes in quick succession, then quiet. Only the last may reach the server.
    for w in (300..=1280).step_by(98) {
        r.hub.request_resize(w, 500).unwrap();
        thread::sleep(Duration::from_millis(5));
    }
    r.hub.request_resize(1281, 720).unwrap();
    let want = expected(1280, 720);
    page.until("the picture at the new size", |p| {
        p.size == (1280, 720) && p.canvas == want
    });
    // Time for a second layout to show up if one were going to.
    thread::sleep(Duration::from_millis(800));
    let (report, log, out) = finish(r, &mut page);
    assert_eq!(layouts(&log), 1, "{log:?}");
    assert_eq!(
        (report.disp_layouts, report.disp_rejected, report.resizes),
        (1, 0, 1)
    );
    assert!(
        out.events
            .iter()
            .any(|e| e.contains("resize 1280x720: layout queued")),
        "{:?}",
        out.events
    );
}

#[test]
fn posts_from_the_page_resize_twice_and_an_identical_size_is_not_sent_again() {
    let r = rig(true);
    let mut page = Page::of(&r.view);
    let first = expected(W, H);
    page.until("the first picture", |p| p.canvas == first);
    assert_eq!(page.http("POST", "resize", "800x600").0, 204);
    let a = expected(800, 600);
    page.until("800x600", |p| p.size == (800, 600) && p.canvas == a);
    assert_eq!(page.http("POST", "resize", "1000x700").0, 204);
    let b = expected(1000, 700);
    page.until("1000x700", |p| p.size == (1000, 700) && p.canvas == b);
    // The same size again, after the quiet time: nothing goes to the server.
    assert_eq!(page.http("POST", "resize", "1000x700").0, 204);
    thread::sleep(Duration::from_millis(900));
    let (report, log, _) = finish(r, &mut page);
    assert_eq!(layouts(&log), 2, "{log:?}");
    assert_eq!(report.resizes, 2);
}

#[test]
fn a_layout_over_the_server_limit_is_shown_to_the_page_until_a_later_one_goes() {
    let r = rig(true);
    let mut page = Page::of(&r.view);
    let first = expected(W, H);
    page.until("the first picture", |p| p.canvas == first);
    assert_eq!(page.flags >> 3, 0);
    // One monitor of 4096 by 4096 is what `rdpserve --disp` offers; this is four times that.
    assert_eq!(page.http("POST", "resize", "8192x8192").0, 204);
    page.until("the refusal", |p| p.flags >> 3 != 0);
    let (status, why) = page.http("GET", "refusal", "");
    let why = String::from_utf8(why).unwrap();
    assert_eq!(status, 200);
    assert!(
        why.starts_with("resize 8192x8192 refused locally against the server limits"),
        "{why}"
    );
    assert_eq!(page.http("POST", "resize", "800x600").0, 204);
    page.until("800x600", |p| p.size == (800, 600) && p.flags >> 3 == 0);
    assert_eq!(page.http("GET", "refusal", "").1, b"");
    let (report, log, _) = finish(r, &mut page);
    assert_eq!((layouts(&log), report.disp_rejected), (1, 0), "{log:?}");
}

#[test]
fn a_request_with_no_display_control_on_the_server_changes_nothing() {
    // The server does not open the channel: the request is held, the picture stays, nothing breaks.
    let r = rig(false);
    let mut page = Page::of(&r.view);
    let first = expected(W, H);
    page.until("the first picture", |p| p.canvas == first);
    r.hub.request_resize(1280, 720).unwrap();
    thread::sleep(Duration::from_millis(1200));
    page.frame();
    assert_eq!(page.size, (usize::from(W), usize::from(H)));
    let (report, log, _) = finish(r, &mut page);
    assert_eq!((layouts(&log), report.resizes), (0, 0));
}
