//! The host over real sockets: the refusals, the protocol, the two capabilities.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use wasmbridge::host::ws;
use wasmbridge::host::{FsRead, Host, LIST, READ, Running, TcpConnect};
use wasmbridge::proto::{Code, MAX_CHANNELS, MAX_DATA, MAX_MESSAGE, Message, VERSION, WINDOW};

const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const LONG: Duration = Duration::from_secs(20);

/// A scratch directory outside the repository, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("wasmbridge-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn http(addr: SocketAddr, request: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(LONG)).unwrap();
    s.write_all(request.as_bytes()).unwrap();
    let mut all = Vec::new();
    let _ = s.read_to_end(&mut all);
    let text = String::from_utf8_lossy(&all).into_owned();
    let status = text.get(9..12).and_then(|c| c.parse().ok()).unwrap_or(0);
    (status, text)
}

fn upgrade_request(path: &str, host: &str, origin: Option<&str>) -> String {
    let origin = origin.map_or(String::new(), |o| format!("Origin: {o}\r\n"));
    format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\n{origin}Upgrade: websocket\r\nConnection: keep-alive, Upgrade\r\n\
         Sec-WebSocket-Key: {KEY}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    )
}

struct Client {
    stream: TcpStream,
    buffer: Vec<u8>,
}

impl Client {
    fn connect(host: &Running) -> Self {
        let addr = host.addr();
        let mut stream = TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(LONG)).unwrap();
        let path = format!("/{}/ws", host.token());
        let origin = format!("http://{addr}");
        let request = upgrade_request(&path, &addr.to_string(), Some(&origin));
        stream.write_all(request.as_bytes()).unwrap();
        let mut head = Vec::new();
        let mut one = [0u8];
        while !head.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut one).unwrap();
            head.push(one[0]);
        }
        let head = String::from_utf8(head).unwrap();
        assert!(head.starts_with("HTTP/1.1 101"), "{head}");
        assert!(head.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
        Self {
            stream,
            buffer: Vec::new(),
        }
    }

    fn greeted(host: &Running) -> Self {
        let mut c = Self::connect(host);
        c.send(&Message::Hello { version: VERSION });
        assert!(matches!(c.message(), Message::Welcome { .. }));
        c
    }

    fn send_raw(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).unwrap();
    }

    fn send(&mut self, m: &Message) {
        let f = ws::client_frame(true, ws::BINARY, [9, 8, 7, 6], &m.encode().unwrap());
        self.send_raw(&f);
    }

    /// The next frame from the server: opcode and payload.
    fn frame(&mut self) -> Option<(u8, Vec<u8>)> {
        loop {
            let b = &self.buffer;
            if b.len() >= 2 {
                assert_eq!(b[1] & 0x80, 0, "a server frame is not masked");
                let (header, n) = match b[1] {
                    126 if b.len() >= 4 => (4, usize::from(u16::from_be_bytes([b[2], b[3]]))),
                    126 | 127 => (usize::MAX / 2, 0),
                    n => (2, usize::from(n)),
                };
                if b.len() >= header.saturating_add(n) {
                    let opcode = b[0] & 0x0F;
                    let payload = b[header..header + n].to_vec();
                    self.buffer.drain(..header + n);
                    return Some((opcode, payload));
                }
            }
            let mut chunk = [0u8; 8192];
            match self.stream.read(&mut chunk) {
                Ok(0) | Err(_) => return None,
                Ok(n) => self.buffer.extend_from_slice(&chunk[..n]),
            }
        }
    }

    fn message(&mut self) -> Message {
        let (opcode, payload) = self.frame().expect("a message");
        assert_eq!(opcode, ws::BINARY);
        Message::decode(&payload).unwrap()
    }

    /// The status of the close frame that follows, other frames before it skipped.
    fn closed_with(&mut self) -> u16 {
        loop {
            match self.frame() {
                Some((ws::CLOSE, p)) => return u16::from_be_bytes([p[0], p[1]]),
                Some(_) => {}
                None => panic!("no close frame"),
            }
        }
    }

    fn open(&mut self, channel: u32, capability: &str, params: &[u8]) -> Message {
        self.send(&open_message(channel, capability, 1, params));
        self.message()
    }

    fn refused(&mut self, channel: u32, capability: &str, params: &[u8]) -> Code {
        let Message::Error { code, id: 0, .. } = self.open(channel, capability, params) else {
            panic!("not refused");
        };
        assert_eq!(self.message(), Message::Close { channel });
        code
    }

    fn request(&mut self, method: u16, payload: &[u8]) -> Result<Vec<u8>, Code> {
        self.send(&Message::Request {
            channel: 1,
            id: 77,
            method,
            payload: payload.to_vec(),
        });
        match self.message() {
            Message::Response {
                id: 77, payload, ..
            } => Ok(payload),
            Message::Error { id: 77, code, .. } => Err(code),
            m => panic!("{m:?}"),
        }
    }
}

fn open_message(channel: u32, capability: &str, version: u16, params: &[u8]) -> Message {
    Message::Open {
        channel,
        capability: capability.into(),
        version,
        params: params.to_vec(),
    }
}

fn host() -> Host {
    Host::new([0xAB; 16])
}

#[test]
fn only_this_host_this_origin_and_this_token_are_served() {
    let dir = Dir::new("static");
    std::fs::write(dir.0.join("index.html"), "<p>app</p>").unwrap();
    let running = host()
        .static_dir(&dir.0)
        .file("mem.wasm", "application/wasm", vec![0, 97])
        .start(0)
        .unwrap();
    let addr = running.addr();
    assert!(addr.ip().is_loopback());
    let t = running.token().to_string();
    assert_eq!(t, "ab".repeat(16));
    let get = |path: &str, host: &str, extra: &str| {
        let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n{extra}\r\n");
        http(addr, &request)
    };
    let here = addr.to_string();
    let (status, page) = get(&format!("/{t}/"), &here, "");
    assert_eq!(status, 200);
    assert!(page.ends_with("<p>app</p>"));
    assert!(page.contains("script-src 'self' 'wasm-unsafe-eval'"));
    assert!(page.contains("frame-ancestors 'none'"));
    assert_eq!(get(&format!("/{t}/mem.wasm"), &here, "").0, 200);
    assert_eq!(get(&format!("/{t}/wasmbridge.js"), &here, "").0, 200);
    let localhost = format!("localhost:{}", addr.port());
    assert_eq!(get(&format!("/{t}/"), &localhost, "").0, 200);
    for bad_host in ["evil.example", "127.0.0.1", "127.0.0.1:1"] {
        assert_eq!(get(&format!("/{t}/"), bad_host, "").0, 403, "{bad_host}");
    }
    let near = format!("/{}ac/", "ab".repeat(15));
    for path in ["/", "/index.html", &near, &format!("/{t}")] {
        assert_eq!(get(path, &here, "").0, 404, "{path}");
    }
    let foreign = "Origin: http://evil.example\r\n";
    assert_eq!(get(&format!("/{t}/"), &here, foreign).0, 403);
    assert_eq!(get(&format!("/{t}/../secret"), &here, "").0, 404);
    let post = format!("POST /{t}/ HTTP/1.1\r\nHost: {here}\r\nContent-Length: 0\r\n\r\n");
    assert_eq!(http(addr, &post).0, 400);
    // The WebSocket: the Origin is required and must be this one.
    let ws_path = format!("/{t}/ws");
    let origin = format!("http://{here}");
    let good = upgrade_request(&ws_path, &here, Some(&origin));
    for (request, status) in [
        (upgrade_request(&ws_path, &here, None), 403),
        (upgrade_request(&ws_path, &here, Some("null")), 403),
        (
            upgrade_request(&ws_path, &here, Some("http://localhost:1")),
            403,
        ),
        (
            upgrade_request(&ws_path, "evil.example", Some(&origin)),
            403,
        ),
        (upgrade_request("/x/ws", &here, Some(&origin)), 404),
        (good.replace("Version: 13", "Version: 8"), 426),
        (good.replace(KEY, "c2hvcnQ="), 400),
        (good.replace("Upgrade: websocket\r\n", ""), 400),
    ] {
        assert_eq!(http(addr, &request).0, status, "{request}");
    }
    let long = "a".repeat(9000);
    assert_ne!(
        get(&format!("/{t}/"), &here, &format!("X: {long}\r\n")).0,
        200
    );
}

/// A TCP server that echoes every connection and reports each one.
fn echo() -> (SocketAddr, mpsc::Receiver<()>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let _ = tx.send(());
            thread::spawn(move || {
                let mut r = s.try_clone().unwrap();
                let _ = std::io::copy(&mut r, &mut s);
            });
        }
    });
    (addr, rx)
}

#[test]
fn tcp_connect_reaches_only_what_was_granted() {
    let (granted, accepted) = echo();
    let (other, other_accepted) = echo();
    let target = granted.to_string();
    let running = host()
        .capability(TcpConnect::new(vec![target.clone()]))
        .start(0)
        .unwrap();
    let mut c = Client::connect(&running);
    c.send(&Message::Hello { version: VERSION });
    let Message::Welcome { offers, .. } = c.message() else {
        panic!("no welcome");
    };
    assert_eq!(offers.len(), 1);
    assert_eq!(offers[0].grants, std::slice::from_ref(&target));

    // The other server, a different spelling of the granted one, and an empty target are all refused.
    let alias = format!("localhost:{}", granted.port());
    for (channel, bad) in (1..).zip([other.to_string(), alias, String::new()]) {
        assert_eq!(
            c.refused(channel, "tcp.connect", bad.as_bytes()),
            Code::NotGranted
        );
    }
    assert_eq!(c.refused(4, "fs.read", b""), Code::UnknownCapability);
    c.send(&open_message(5, "tcp.connect", 2, target.as_bytes()));
    assert!(matches!(
        c.message(),
        Message::Error {
            code: Code::Version,
            ..
        }
    ));
    assert_eq!(c.message(), Message::Close { channel: 5 });
    assert!(
        other_accepted
            .recv_timeout(Duration::from_millis(200))
            .is_err()
    );
    assert!(accepted.try_recv().is_err(), "nothing was connected yet");

    let opened = c.open(6, "tcp.connect", target.as_bytes());
    assert_eq!(
        opened,
        Message::Opened {
            channel: 6,
            credit: WINDOW
        }
    );
    c.send(&Message::Data {
        channel: 6,
        data: b"ping".to_vec(),
    });
    let (mut echoed, mut credit) = (Vec::new(), 0);
    while echoed.len() < 4 || credit < 4 {
        match c.message() {
            Message::Data { channel: 6, data } => echoed.extend(data),
            Message::Credit {
                channel: 6,
                credit: n,
            } => credit += n,
            m => panic!("{m:?}"),
        }
    }
    assert_eq!((echoed.as_slice(), credit), (&b"ping"[..], 4));
    // After the close, late data for the channel is dropped and the connection lives on.
    c.send(&Message::Close { channel: 6 });
    c.send(&Message::Data {
        channel: 6,
        data: b"late".to_vec(),
    });
    assert!(matches!(
        c.open(7, "tcp.connect", target.as_bytes()),
        Message::Opened { channel: 7, .. }
    ));
}

#[test]
fn what_was_sent_before_a_close_still_arrives_and_the_socket_ends() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut all = Vec::new();
        let _ = s.read_to_end(&mut all);
        let _ = tx.send(all.len());
    });
    let running = host()
        .capability(TcpConnect::new(vec![addr.clone()]))
        .start(0)
        .unwrap();
    let mut c = Client::greeted(&running);
    c.open(1, "tcp.connect", addr.as_bytes());
    for _ in 0..4 {
        c.send(&Message::Data {
            channel: 1,
            data: vec![1; MAX_DATA],
        });
    }
    c.send(&Message::Close { channel: 1 });
    assert_eq!(rx.recv_timeout(LONG).unwrap(), 4 * MAX_DATA);
}

#[test]
fn the_host_stops_sending_without_credit() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let _ = s.write_all(&vec![7u8; 3 * WINDOW as usize]);
        thread::sleep(LONG);
    });
    let running = host()
        .capability(TcpConnect::new(vec![addr.clone()]))
        .start(0)
        .unwrap();
    let mut c = Client::greeted(&running);
    c.open(1, "tcp.connect", addr.as_bytes());
    let mut got = 0;
    while got < WINDOW as usize {
        let Message::Data { data, .. } = c.message() else {
            panic!("only data");
        };
        got += data.len();
    }
    assert_eq!(got, WINDOW as usize);
    c.stream
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    assert_eq!(c.frame(), None, "nothing beyond the window");
    c.stream.set_read_timeout(Some(LONG)).unwrap();
    c.send(&Message::Credit {
        channel: 1,
        credit: 100,
    });
    assert!(matches!(c.message(), Message::Data { data, .. } if data.len() == 100));
}

#[test]
fn a_client_that_breaks_the_rules_is_dropped() {
    let (granted, _rx) = echo();
    let target = granted.to_string();
    let running = host()
        .capability(TcpConnect::new(vec![target.clone()]))
        .start(0)
        .unwrap();
    let open = open_message(1, "tcp.connect", 1, target.as_bytes());
    // Open before hello, and a protocol version that is not spoken.
    let mut c = Client::connect(&running);
    c.send(&open);
    assert_eq!(c.closed_with(), ws::POLICY);
    let mut c = Client::connect(&running);
    c.send(&Message::Hello { version: 99 });
    assert!(matches!(
        c.message(),
        Message::Error {
            code: Code::Version,
            ..
        }
    ));
    assert_eq!(c.closed_with(), ws::POLICY);
    // A reused channel, a channel never opened, a message only a host sends.
    let response = Message::Response {
        channel: 1,
        id: 1,
        payload: vec![],
    };
    for bad in [open, Message::Close { channel: 9 }, response] {
        let mut c = Client::greeted(&running);
        c.open(1, "tcp.connect", target.as_bytes());
        c.send(&bad);
        assert_eq!(c.closed_with(), ws::POLICY, "{bad:?}");
    }
    // Hostile framing: an unmasked frame, text, an enormous length, garbage the size of the bound.
    for (bytes, status) in [
        (ws::frame(ws::BINARY, b"x"), ws::PROTOCOL_ERROR),
        (
            ws::client_frame(true, 1, [0; 4], b"x"),
            ws::UNSUPPORTED_DATA,
        ),
        (vec![0x82, 0xFF, 0, 0, 0, 1, 0, 0, 0, 0], ws::TOO_BIG),
        (
            ws::client_frame(true, ws::BINARY, [0; 4], &vec![0; MAX_MESSAGE]),
            ws::POLICY,
        ),
    ] {
        let mut c = Client::greeted(&running);
        c.send_raw(&bytes);
        assert_eq!(c.closed_with(), status);
    }
    let mut c = Client::greeted(&running);
    c.send_raw(&ws::client_frame(true, ws::PING, [1; 4], b"hi"));
    assert_eq!(c.frame(), Some((ws::PONG, b"hi".to_vec())));
}

#[test]
fn channels_are_bounded() {
    let dir = Dir::new("bound");
    let running = host()
        .capability(FsRead::new("s", &dir.0).unwrap())
        .start(0)
        .unwrap();
    let mut c = Client::greeted(&running);
    for n in 1..=u32::try_from(MAX_CHANNELS).unwrap() {
        assert!(matches!(c.open(n, "fs.read", b""), Message::Opened { .. }));
    }
    assert_eq!(c.refused(100, "fs.read", b""), Code::Limit);
}

fn list(path: &str) -> Vec<u8> {
    let mut p = 0u32.to_le_bytes().to_vec();
    p.extend_from_slice(path.as_bytes());
    p
}

fn read(offset: u64, length: u32, path: &str) -> Vec<u8> {
    let mut p = offset.to_le_bytes().to_vec();
    p.extend_from_slice(&length.to_le_bytes());
    p.extend_from_slice(path.as_bytes());
    p
}

/// A link to a directory: a junction on Windows (no privilege needed), a symbolic link elsewhere.
fn link_dir(target: &Path, link: &Path) {
    #[cfg(windows)]
    {
        let ok = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap()
            .success();
        assert!(ok, "mklink /J failed");
    }
    #[cfg(not(windows))]
    std::os::unix::fs::symlink(target, link).unwrap();
}

#[test]
fn fs_read_stays_inside_its_directory() {
    let dir = Dir::new("share");
    let share = dir.0.join("share");
    let outside = dir.0.join("outside");
    std::fs::create_dir_all(share.join("sub")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("secret.txt"), "not yours").unwrap();
    std::fs::write(share.join("sub").join("a.txt"), "0123456789").unwrap();
    std::fs::write(share.join("big"), vec![1u8; MAX_DATA + 5]).unwrap();
    link_dir(&outside, &share.join("out"));
    let running = host()
        .capability(FsRead::new("docs", &share).unwrap())
        .start(0)
        .unwrap();
    let mut c = Client::greeted(&running);
    assert!(matches!(c.open(1, "fs.read", b""), Message::Opened { .. }));

    assert_eq!(c.request(READ, &read(2, 4, "sub/a.txt")).unwrap(), b"2345");
    assert_eq!(
        c.request(READ, &read(0, u32::MAX, "big")).unwrap().len(),
        MAX_DATA
    );
    let listing = c.request(LIST, &list("")).unwrap();
    let text = String::from_utf8_lossy(&listing);
    assert!(text.contains("big") && text.contains("sub"));
    assert!(!text.contains("out"), "a link is not listed");

    for path in [
        "../outside/secret.txt",
        "sub/../../outside/secret.txt",
        "..\\outside",
        "C:/x",
    ] {
        assert_eq!(
            c.request(READ, &read(0, 100, path)),
            Err(Code::BadRequest),
            "{path}"
        );
    }
    for path in ["out/secret.txt", "out"] {
        assert_eq!(
            c.request(READ, &read(0, 100, path)),
            Err(Code::NotGranted),
            "{path}"
        );
    }
    assert_eq!(c.request(LIST, &list("out")), Err(Code::NotGranted));
    assert_eq!(c.request(READ, &read(0, 1, "nope")), Err(Code::NotFound));
    assert_eq!(c.request(READ, &[1, 2]), Err(Code::BadRequest));
    assert_eq!(c.request(9, b""), Err(Code::Unsupported));
    // A stream message to a request capability ends the channel.
    c.send(&Message::Data {
        channel: 1,
        data: b"x".to_vec(),
    });
    assert!(matches!(
        c.message(),
        Message::Error {
            code: Code::Unsupported,
            ..
        }
    ));
    assert_eq!(c.message(), Message::Close { channel: 1 });
}
