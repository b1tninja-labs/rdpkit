//! The viewer's web server: just enough HTTP/1.1 for one page and its requests, on loopback only.
//!
//! One request per connection. What is refused, before anything is read from the hub or written to it:
//!
//! * a `Host` that is not `127.0.0.1:PORT` or `localhost:PORT` (a name that resolves to loopback, DNS rebinding);
//! * an `Origin` that is not `http://` followed by that `Host` (another site's page), and a `POST` without one;
//! * a path that does not start with the run's token, 128 bits from the operating system's generator;
//! * a head over [`MAX_HEAD`] octets, a body over [`MAX_BODY`], a chunked body, a request that takes more than five
//!   seconds to arrive, and more than [`MAX_CONNECTIONS`] connections at once.
//!
//! The token is in the URL the tool prints; whoever has that URL on this machine has the session, so the URL is as
//! private as the desktop. No request line, path or body is ever logged. There is no TLS: the octets do not leave this
//! machine, and another local account that can read loopback traffic is outside what this guards against.

use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::{Hub, Refused, Seen, input};
use crate::rng::SharedRng;

/// The most octets of request line and headers.
pub const MAX_HEAD: usize = 8 * 1024;
/// The most octets of a request body (input lines, or clipboard text from the page).
pub const MAX_BODY: usize = 64 * 1024;
/// The most connections served at once.
pub const MAX_CONNECTIONS: usize = 16;
/// The time a whole request may take to arrive.
const READ_BUDGET: Duration = Duration::from_secs(5);
/// The longest a frame request waits for news.
const LONG_POLL: Duration = Duration::from_secs(10);
const PAGE: &str = include_str!("page.html");

/// A request head, as far as this server reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head {
    /// `GET` or `POST`.
    pub post: bool,
    /// The path before any `?`.
    pub path: String,
    /// What followed the `?`.
    pub query: String,
    /// The `Host` header.
    pub host: String,
    /// The `Origin` header.
    pub origin: Option<String>,
    /// The `Content-Length`, 0 when there is none.
    pub length: usize,
}

/// Parses a request line and headers (without the final empty line).
///
/// # Errors
/// The status code to answer with.
pub fn parse_head(text: &str) -> Result<Head, u16> {
    let mut lines = text.split("\r\n");
    let mut first = lines.next().unwrap_or_default().split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (first.next(), first.next(), first.next(), first.next())
    else {
        return Err(400);
    };
    let post = match method {
        "GET" => false,
        "POST" => true,
        _ => return Err(405),
    };
    if !version.starts_with("HTTP/1.") || !target.starts_with('/') {
        return Err(400);
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let (mut host, mut origin, mut length) = (None, None, None);
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err(400);
        };
        if name.is_empty() || name.contains([' ', '\t']) {
            return Err(400);
        }
        let value = value.trim_matches([' ', '\t']);
        // A second copy of any of these is refused: two readers might pick different ones.
        let twice = if name.eq_ignore_ascii_case("host") {
            host.replace(value.to_string()).is_some()
        } else if name.eq_ignore_ascii_case("origin") {
            origin.replace(value.to_string()).is_some()
        } else if name.eq_ignore_ascii_case("content-length") {
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(400);
            }
            length.replace(value.parse().map_err(|_| 413u16)?).is_some()
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(400);
        } else {
            false
        };
        if twice {
            return Err(400);
        }
    }
    Ok(Head {
        post,
        path: path.to_string(),
        query: query.to_string(),
        host: host.ok_or(403u16)?,
        origin,
        length: length.unwrap_or(0),
    })
}

/// Compares without stopping at the first difference.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0, |d, (x, y)| d | (x ^ y)) == 0
}

/// Whether `head` may be served by a viewer on `port` with `token`; the resource below the token when it may.
///
/// # Errors
/// 403 for a foreign `Host` or `Origin` (or a `POST` with none), 404 for a path without the token.
pub fn authorize<'a>(head: &'a Head, port: u16, token: &str) -> Result<&'a str, u16> {
    let loopback = [format!("127.0.0.1:{port}"), format!("localhost:{port}")];
    if !loopback.iter().any(|h| head.host.eq_ignore_ascii_case(h)) {
        return Err(403);
    }
    match &head.origin {
        Some(o) => {
            if !o
                .strip_prefix("http://")
                .is_some_and(|rest| rest.eq_ignore_ascii_case(&head.host))
            {
                return Err(403);
            }
        }
        None if head.post => return Err(403),
        None => {}
    }
    let rest = head.path.strip_prefix('/').ok_or(404u16)?;
    let (given, resource) = rest.split_once('/').ok_or(404u16)?;
    if !same(given.as_bytes(), token.as_bytes()) {
        return Err(404);
    }
    Ok(resource)
}

fn seen_of(query: &str) -> Seen {
    let mut s = Seen::default();
    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        let n: u32 = v.parse().unwrap_or(0);
        match k {
            "since" => s.frame = n,
            "ptr" => s.pointer = n,
            "clip" => s.clip = n,
            "state" => s.state = u8::try_from(n).unwrap_or(0),
            _ => {}
        }
    }
    s
}

/// The refused-resize code the page says it shows (`note=`), when it says.
fn note_of(query: &str) -> Option<u8> {
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix("note="))
        .and_then(|v| v.parse().ok())
}

struct Reply {
    status: u16,
    kind: &'static str,
    nonce: Option<String>,
    body: Vec<u8>,
}

impl Reply {
    fn status(status: u16) -> Self {
        Self {
            status,
            kind: "text/plain; charset=utf-8",
            nonce: None,
            body: Vec::new(),
        }
    }

    fn data(kind: &'static str, body: Vec<u8>) -> Self {
        Self {
            status: 200,
            kind,
            nonce: None,
            body,
        }
    }

    fn head(&self) -> String {
        let reason = match self.status {
            200 => "OK",
            204 => "No Content",
            400 => "Bad Request",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            413 => "Content Too Large",
            431 => "Request Header Fields Too Large",
            _ => "Service Unavailable",
        };
        let mut h = format!(
            "HTTP/1.1 {} {reason}\r\n\
             Connection: close\r\n\
             Cache-Control: no-store\r\n\
             X-Content-Type-Options: nosniff\r\n\
             X-Frame-Options: DENY\r\n\
             Referrer-Policy: same-origin\r\n\
             Cross-Origin-Resource-Policy: same-origin\r\n",
            self.status
        );
        // RFC 9110 8.6: no Content-Length on a 204.
        if self.status != 204 {
            let _ = write!(h, "Content-Length: {}\r\n", self.body.len());
        }
        if !self.body.is_empty() {
            let _ = write!(h, "Content-Type: {}\r\n", self.kind);
        }
        if let Some(n) = &self.nonce {
            let _ = write!(
                h,
                "Content-Security-Policy: default-src 'none'; script-src 'nonce-{n}'; style-src 'nonce-{n}'; \
                 connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n"
            );
        }
        h.push_str("\r\n");
        h
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn page() -> Reply {
    let Ok(nonce) = SharedRng::os().array::<16>() else {
        return Reply::status(503);
    };
    let nonce = hex(&nonce);
    let mut r = Reply::data(
        "text/html; charset=utf-8",
        PAGE.replace("__NONCE__", &nonce).into_bytes(),
    );
    r.nonce = Some(nonce);
    r
}

fn acted(r: Result<(), Refused>) -> Reply {
    Reply::status(match r {
        Ok(()) => 204,
        Err(Refused::NotAllowed) => 403,
        Err(Refused::Busy) => 503,
    })
}

fn route(hub: &Hub, head: &Head, resource: &str, body: Vec<u8>) -> Reply {
    const BINARY: &str = "application/octet-stream";
    match (head.post, resource) {
        (false, "") => page(),
        (false, "frame") => Reply::data(
            BINARY,
            hub.frame_noting(seen_of(&head.query), note_of(&head.query), LONG_POLL),
        ),
        (false, "refusal") => Reply::data(
            "text/plain; charset=utf-8",
            hub.resize_refusal().unwrap_or_default().into_bytes(),
        ),
        (false, "pointer") => Reply::data(BINARY, hub.pointer()),
        (false, "clipboard") => Reply::data(
            "text/plain; charset=utf-8",
            hub.clipboard_text().into_bytes(),
        ),
        (true, "input") => match std::str::from_utf8(&body)
            .ok()
            .and_then(|t| input::parse(t).ok())
        {
            Some(commands) => acted(hub.push_input(commands)),
            None => Reply::status(400),
        },
        (true, "clipboard") => match String::from_utf8(body) {
            Ok(text) => acted(hub.push_clipboard(text)),
            Err(_) => Reply::status(400),
        },
        (true, "resize") => match std::str::from_utf8(&body)
            .ok()
            .and_then(|t| input::parse_resize(t).ok())
        {
            Some((w, h)) => acted(hub.request_resize(w, h)),
            None => Reply::status(400),
        },
        (true, "disconnect") => {
            hub.request_disconnect();
            Reply::status(204)
        }
        (_, "" | "frame" | "pointer" | "refusal" | "input" | "resize" | "disconnect") => {
            Reply::status(405)
        }
        _ => Reply::status(404),
    }
}

/// Reads more of the request before `deadline` into `buf`.
fn fill(stream: &mut TcpStream, buf: &mut Vec<u8>, deadline: Instant) -> Option<()> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return None;
    }
    stream.set_read_timeout(Some(left)).ok()?;
    let mut chunk = [0u8; 4096];
    match stream.read(&mut chunk) {
        Ok(0) | Err(_) => None,
        Ok(n) => {
            buf.extend_from_slice(&chunk[..n]);
            Some(())
        }
    }
}

/// Reads one request and decides the answer. `None` when the peer sent no whole request in time.
fn answer(stream: &mut TcpStream, hub: &Hub, port: u16, token: &str) -> Option<Reply> {
    let deadline = Instant::now() + READ_BUDGET;
    let mut buf = Vec::new();
    let end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if buf.len() > MAX_HEAD {
            return Some(Reply::status(431));
        }
        fill(stream, &mut buf, deadline)?;
    };
    if end > MAX_HEAD {
        return Some(Reply::status(431));
    }
    let head = match std::str::from_utf8(&buf[..end])
        .map_err(|_| 400)
        .and_then(parse_head)
    {
        Ok(h) => h,
        Err(status) => return Some(Reply::status(status)),
    };
    // Authorization comes before the body is read: a stranger gets no buffer.
    let resource = match authorize(&head, port, token) {
        Ok(r) => r,
        Err(status) => return Some(Reply::status(status)),
    };
    if head.length > MAX_BODY {
        return Some(Reply::status(413));
    }
    let mut body = buf.split_off(end + 4);
    while body.len() < head.length {
        fill(stream, &mut body, deadline)?;
    }
    body.truncate(head.length);
    Some(route(hub, &head, resource, body))
}

fn send(stream: &mut TcpStream, reply: &Reply) -> io::Result<()> {
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    stream.write_all(reply.head().as_bytes())?;
    stream.write_all(&reply.body)?;
    stream.flush()
}

/// Closes so that the answer survives unread request octets (closing over them would reset the connection).
fn finish(stream: &mut TcpStream) {
    let _ = stream.shutdown(Shutdown::Write);
    let deadline = Instant::now() + Duration::from_millis(500);
    let mut sink = Vec::new();
    while sink.len() < 2 * MAX_BODY && fill(stream, &mut sink, deadline).is_some() {}
}

fn serve(mut stream: TcpStream, hub: &Hub, port: u16, token: &str) {
    let _ = stream.set_nodelay(true);
    if let Some(reply) = answer(&mut stream, hub, port, token) {
        if send(&mut stream, &reply).is_ok() {
            finish(&mut stream);
        }
    }
}

/// One of the [`MAX_CONNECTIONS`] places.
struct Place(Arc<AtomicUsize>);

impl Drop for Place {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A running viewer server.
pub struct Server {
    addr: SocketAddr,
    token: String,
    hub: Arc<Hub>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Server({}, token redacted)", self.addr)
    }
}

impl Server {
    /// Listens on `127.0.0.1:port` (0 for any free port) with a fresh token.
    ///
    /// # Errors
    /// When the port cannot be bound or the operating system gives no randomness.
    pub fn start(port: u16, hub: Arc<Hub>) -> io::Result<Self> {
        let token = hex(&SharedRng::os().array::<16>()?);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let (hub, stop, token) = (Arc::clone(&hub), Arc::clone(&stop), token.clone());
            thread::Builder::new()
                .name("view-accept".into())
                .spawn(move || accept(&listener, &hub, &stop, addr.port(), &token))?
        };
        Ok(Self {
            addr,
            token,
            hub,
            stop,
            thread: Some(thread),
        })
    }

    /// The address listened on.
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The run's token.
    #[must_use]
    pub fn token(&self) -> &str {
        &self.token
    }

    /// The URL to open. It carries the token: it is a key to the session while this run lasts.
    #[must_use]
    pub fn url(&self) -> String {
        format!("http://{}/{}/", self.addr, self.token)
    }

    /// Waits up to `grace` for an open page to hear that the connection ended, then stops listening.
    pub fn finish(mut self, grace: Duration) {
        let deadline = Instant::now() + grace;
        while !self.hub.end_delivered() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(50));
        }
        // Let the answer leave before the process may exit.
        thread::sleep(Duration::from_millis(200));
        self.stop();
    }

    fn stop(&mut self) {
        let Some(t) = self.thread.take() else {
            return;
        };
        self.stop.store(true, Ordering::SeqCst);
        self.hub.close();
        // Wakes the blocking accept.
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_secs(1));
        let _ = t.join();
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}

fn accept(listener: &TcpListener, hub: &Arc<Hub>, stop: &AtomicBool, port: u16, token: &str) {
    let busy = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        let Ok(mut stream) = stream else {
            thread::sleep(Duration::from_millis(20));
            continue;
        };
        if busy.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            let place = Place(Arc::clone(&busy));
            // A short answer into a fresh socket does not block; nothing is read.
            let _ = send(&mut stream, &Reply::status(503));
            drop(place);
            continue;
        }
        let place = Place(Arc::clone(&busy));
        let (hub, token) = (Arc::clone(hub), token.to_string());
        let spawned = thread::Builder::new()
            .name("view-request".into())
            .spawn(move || {
                let _place = place;
                serve(stream, &hub, port, &token);
            });
        if spawned.is_err() {
            thread::sleep(Duration::from_millis(20));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(text: &str) -> Result<Head, u16> {
        parse_head(text)
    }

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";

    fn get(host: &str, origin: Option<&str>, path: &str, post: bool) -> Result<String, u16> {
        let h = Head {
            post,
            path: path.into(),
            query: String::new(),
            host: host.into(),
            origin: origin.map(Into::into),
            length: 0,
        };
        authorize(&h, 5000, TOKEN).map(str::to_string)
    }

    #[test]
    fn only_the_loopback_host_and_origin_with_the_token_are_authorized() {
        let path = format!("/{TOKEN}/frame");
        let ok = "127.0.0.1:5000";
        assert_eq!(get(ok, None, &path, false), Ok("frame".into()));
        assert_eq!(
            get("localhost:5000", Some("http://localhost:5000"), &path, true),
            Ok("frame".into())
        );
        for host in [
            "evil.example:5000",
            "127.0.0.1",
            "127.0.0.1:5001",
            "127.0.0.1.evil.example:5000",
            "[::1]:5000",
            "",
        ] {
            assert_eq!(get(host, None, &path, false), Err(403), "{host}");
        }
        for origin in [
            "http://evil.example",
            "https://127.0.0.1:5000",
            "http://127.0.0.1:5001",
            "http://localhost:5000",
            "null",
        ] {
            assert_eq!(get(ok, Some(origin), &path, false), Err(403), "{origin}");
            assert_eq!(get(ok, Some(origin), &path, true), Err(403), "{origin}");
        }
        assert_eq!(get(ok, None, &path, true), Err(403), "POST without Origin");
        for path in [
            "/".to_string(),
            "/frame".to_string(),
            format!("/{TOKEN}"),
            format!("/{}0/frame", &TOKEN[1..]),
            format!("/{}/frame", TOKEN.to_uppercase()),
            format!("/x/{TOKEN}/frame"),
        ] {
            assert_eq!(get(ok, None, &path, false), Err(404), "{path}");
        }
    }

    #[test]
    fn the_head_parser_refuses_what_could_be_read_two_ways() {
        let h = head("GET /a/b?since=3 HTTP/1.1\r\nHost: 127.0.0.1:1\r\nX: y").unwrap();
        assert_eq!((h.path.as_str(), h.query.as_str()), ("/a/b", "since=3"));
        assert_eq!(head("GET / HTTP/1.1"), Err(403), "no Host");
        assert_eq!(head("PUT / HTTP/1.1\r\nHost: a"), Err(405));
        assert_eq!(head("GET http://a/ HTTP/1.1\r\nHost: a"), Err(400));
        assert_eq!(head("GET / HTTP/1.1\r\nHost: a\r\nhost: b"), Err(400));
        assert_eq!(
            head("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 2"),
            Err(400)
        );
        assert_eq!(
            head("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +1"),
            Err(400)
        );
        assert_eq!(
            head("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked"),
            Err(400)
        );
        assert_eq!(head("GET / HTTP/1.1\r\nHost : a"), Err(400));
    }

    #[test]
    fn the_query_of_a_frame_request() {
        assert_eq!(
            seen_of("since=4&ptr=2&clip=1&state=1&other=x"),
            Seen {
                frame: 4,
                pointer: 2,
                clip: 1,
                state: 1
            }
        );
        assert_eq!(seen_of("since=-1"), Seen::default());
    }

    #[test]
    fn the_page_has_a_fresh_nonce_in_every_place_and_loads_nothing_from_elsewhere() {
        let (a, b) = (page(), page());
        let nonce = a.nonce.clone().unwrap();
        assert_ne!(a.nonce, b.nonce);
        let text = String::from_utf8(a.body.clone()).unwrap();
        assert!(!text.contains("__NONCE__"));
        assert_eq!(text.matches(&nonce).count(), 2, "style and script");
        assert!(a.head().contains(&format!("script-src 'nonce-{nonce}'")));
        for outside in [
            "http://",
            "https://",
            "//cdn",
            "type=\"password\"",
            "@import",
        ] {
            assert!(!text.contains(outside), "{outside}");
        }
    }
}
