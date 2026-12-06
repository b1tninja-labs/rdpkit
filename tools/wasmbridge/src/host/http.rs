//! Just enough HTTP/1.1: static files and the WebSocket opening handshake (RFC 6455 section 4.2).
//!
//! Refused before anything else happens:
//!
//! * a `Host` that is not `127.0.0.1:PORT` or `localhost:PORT` (a name that resolves to loopback: DNS rebinding);
//! * an `Origin` that is not `http://` followed by that `Host`, and a WebSocket request without one;
//! * a path that does not start with the run's token;
//! * any method but `GET`, a request body, a head over [`MAX_HEAD`] octets or one that takes over five seconds.
//!
//! No request line, path or header is logged.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::string::String;
use std::time::{Duration, Instant};
use std::vec::Vec;

use super::{GLUE, Shared, safepath, session, sha1};

/// The most octets of request line and headers.
pub(crate) const MAX_HEAD: usize = 8 * 1024;
/// The largest static file served.
const MAX_FILE: u64 = 64 << 20;
const READ_BUDGET: Duration = Duration::from_secs(5);

struct Request {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
}

impl Request {
    fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// The value of a header that appears exactly once.
    fn header<'a>(&'a self, name: &'a str) -> Option<&'a str> {
        let mut found = self.values(name);
        match (found.next(), found.next()) {
            (Some(v), None) => Some(v),
            _ => None,
        }
    }

    fn has<'a>(&'a self, name: &'a str) -> bool {
        self.values(name).next().is_some()
    }

    fn lists<'a>(&'a self, name: &'a str, token: &str) -> bool {
        self.values(name)
            .flat_map(|v| v.split(','))
            .any(|v| v.trim().eq_ignore_ascii_case(token))
    }
}

fn parse(head: &str) -> Option<Request> {
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let (method, path, version) = (first.next()?, first.next()?, first.next()?);
    if first.next().is_some() || version != "HTTP/1.1" || !path.starts_with('/') {
        return None;
    }
    let mut headers = Vec::new();
    for line in lines.filter(|l| !l.is_empty()) {
        let (name, value) = line.split_once(':')?;
        if name.is_empty() || name.bytes().any(|b| !b.is_ascii_graphic()) {
            return None;
        }
        headers.push((name.into(), value.trim().into()));
    }
    Some(Request {
        method: method.into(),
        path: path.into(),
        headers,
    })
}

/// The head and whatever followed it.
fn read_head(stream: &mut TcpStream) -> Option<(String, Vec<u8>)> {
    let deadline = Instant::now() + READ_BUDGET;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(end + 4);
            return Some((String::from_utf8(buf).ok()?, rest));
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if buf.len() >= MAX_HEAD || left.is_zero() {
            return None;
        }
        stream.set_read_timeout(Some(left)).ok()?;
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// Equality that does not stop at the first difference.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0, |d, (x, y)| d | (x ^ y)) == 0
}

struct Reply {
    status: &'static str,
    content_type: &'static str,
    body: Vec<u8>,
    extra: &'static str,
}

fn ok(content_type: &'static str, body: Vec<u8>) -> Reply {
    Reply {
        status: "200 OK",
        content_type,
        body,
        extra: "",
    }
}

fn refusal(status: &'static str) -> Reply {
    Reply {
        status,
        content_type: "text/plain; charset=utf-8",
        body: Vec::new(),
        extra: "",
    }
}

fn send(stream: &mut TcpStream, port: u16, r: &Reply) -> io::Result<()> {
    // `wasm-unsafe-eval` is what lets a page compile WebAssembly; nothing inline and nothing from elsewhere runs.
    write!(
        stream,
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{}Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nCross-Origin-Resource-Policy: same-origin\r\n\
         Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; \
         img-src 'self' data: blob:; connect-src 'self' ws://127.0.0.1:{port} ws://localhost:{port}; \
         base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\nConnection: close\r\n\r\n",
        r.status,
        r.content_type,
        r.body.len(),
        r.extra,
    )?;
    stream.write_all(&r.body)?;
    stream.flush()
}

fn content_type(name: &str) -> &'static str {
    match name.rsplit_once('.').map(|(_, e)| e) {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("wasm") => "application/wasm",
        Some("png") => "image/png",
        Some("svg") => "image/svg+xml",
        _ => "application/octet-stream",
    }
}

fn asset(shared: &Shared, name: &str) -> Reply {
    let name = if name.is_empty() { "index.html" } else { name };
    if name == "wasmbridge.js" {
        return ok(content_type(name), GLUE.as_bytes().to_vec());
    }
    if let Some(f) = shared.files.iter().find(|f| f.name == name) {
        return ok(f.content_type, f.body.clone());
    }
    let found = shared
        .static_dir
        .as_deref()
        .and_then(|root| safepath::resolve(root, name).ok())
        .filter(|p| {
            p.metadata()
                .is_ok_and(|m| m.is_file() && m.len() <= MAX_FILE)
        })
        .and_then(|p| std::fs::read(p).ok());
    match found {
        Some(body) => ok(content_type(name), body),
        None => refusal("404 Not Found"),
    }
}

enum Decision {
    Reply(Reply),
    Upgrade(String),
}

fn websocket(r: &Request) -> Decision {
    // A 16-octet value in base64 is 22 characters and two pad characters.
    let key = r.header("sec-websocket-key").filter(|k| {
        k.len() == 24
            && k.ends_with("==")
            && k.bytes()
                .take(22)
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    });
    let upgrade = r.lists("upgrade", "websocket") && r.lists("connection", "upgrade");
    let Some(key) = key.filter(|_| upgrade) else {
        return Decision::Reply(refusal("400 Bad Request"));
    };
    if r.header("sec-websocket-version") != Some("13") {
        return Decision::Reply(Reply {
            extra: "Sec-WebSocket-Version: 13\r\n",
            ..refusal("426 Upgrade Required")
        });
    }
    Decision::Upgrade(sha1::accept_value(key))
}

fn decide(shared: &Shared, r: &Request) -> Decision {
    let port = shared.port;
    let host = r.header("host").filter(|h| {
        h.eq_ignore_ascii_case(&std::format!("127.0.0.1:{port}"))
            || h.eq_ignore_ascii_case(&std::format!("localhost:{port}"))
    });
    let Some(host) = host else {
        return Decision::Reply(refusal("403 Forbidden"));
    };
    let same_origin = r
        .header("origin")
        .is_some_and(|o| o.eq_ignore_ascii_case(&std::format!("http://{host}")));
    if r.has("origin") && !same_origin {
        return Decision::Reply(refusal("403 Forbidden"));
    }
    let rest = r.path[1..]
        .split_once('/')
        .filter(|(t, _)| same(t.as_bytes(), shared.token.as_bytes()))
        .map(|(_, rest)| rest);
    let Some(rest) = rest else {
        return Decision::Reply(refusal("404 Not Found"));
    };
    if r.method != "GET"
        || r.has("transfer-encoding")
        || (r.has("content-length") && r.header("content-length") != Some("0"))
    {
        return Decision::Reply(refusal("400 Bad Request"));
    }
    if rest != "ws" {
        return Decision::Reply(asset(shared, rest));
    }
    if !same_origin {
        return Decision::Reply(refusal("403 Forbidden"));
    }
    websocket(r)
}

pub(crate) fn serve(mut stream: TcpStream, shared: &Shared) {
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let Some((head, early)) = read_head(&mut stream) else {
        return;
    };
    let decision = match parse(&head) {
        Some(r) => decide(shared, &r),
        None => Decision::Reply(refusal("400 Bad Request")),
    };
    match decision {
        Decision::Reply(reply) => {
            let _ = send(&mut stream, shared.port, &reply);
            let _ = stream.shutdown(Shutdown::Write);
            // So that unread input does not turn the close into a reset that loses the reply.
            let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
            let mut sink = [0u8; 1024];
            for _ in 0..16 {
                if !stream.read(&mut sink).is_ok_and(|n| n > 0) {
                    break;
                }
            }
        }
        Decision::Upgrade(accept) => {
            let sent = write!(
                stream,
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            if sent.is_ok() && stream.set_read_timeout(None).is_ok() {
                session::run(stream, &early, shared);
            }
        }
    }
}
