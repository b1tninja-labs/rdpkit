//! The viewer's web server over real loopback sockets, with no RDP connection behind it: who is refused, and the
//! size and connection bounds. The path to a server and back is `tools/rdpserve/tests/viewer.rs`.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use rdpconnect::cli;
use rdpconnect::view::{Connection, Hub, Server, http};

struct Answer {
    status: u16,
    head: String,
    body: Vec<u8>,
}

fn raw(server: &Server, request: &[u8]) -> Answer {
    let mut s = TcpStream::connect(server.addr()).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    // A refusal may arrive before the whole request is written.
    let _ = s.write_all(request);
    let mut all = Vec::new();
    let _ = s.read_to_end(&mut all);
    let end = all
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("an answer");
    let head = String::from_utf8(all[..end].to_vec()).unwrap();
    Answer {
        status: head.split(' ').nth(1).unwrap().parse().unwrap(),
        head,
        body: all[end + 4..].to_vec(),
    }
}

/// A request as the page makes it, with `host` and `origin` overridable.
fn request(
    server: &Server,
    method: &str,
    path: &str,
    host: Option<&str>,
    origin: Option<&str>,
    body: &str,
) -> Answer {
    let own = server.addr().to_string();
    // `Some("")` sends no Origin at all; `None` sends what a browser would.
    let origin = match origin {
        Some("") => String::new(),
        Some(o) => format!("Origin: {o}\r\n"),
        None if method == "POST" => format!("Origin: http://{own}\r\n"),
        None => String::new(),
    };
    let r = format!(
        "{method} {path} HTTP/1.1\r\nHost: {}\r\n{origin}Content-Length: {}\r\n\r\n{body}",
        host.unwrap_or(&own),
        body.len()
    );
    raw(server, r.as_bytes())
}

fn server(view_only: bool) -> (Server, Arc<Hub>) {
    let hub = Hub::new(view_only, false);
    (Server::start(0, Arc::clone(&hub)).unwrap(), hub)
}

#[test]
fn it_listens_on_loopback_with_a_fresh_token_and_serves_the_page() {
    let (a, _) = server(false);
    let (b, _) = server(false);
    assert!(a.addr().ip().is_loopback() && a.addr().is_ipv4());
    assert_eq!(a.token().len(), 32);
    assert_ne!(a.token(), b.token());
    assert_eq!(a.url(), format!("http://{}/{}/", a.addr(), a.token()));
    assert!(!format!("{a:?}").contains(a.token()));
    let page = request(&a, "GET", &format!("/{}/", a.token()), None, None, "");
    assert_eq!(page.status, 200);
    assert!(
        page.head
            .contains("Content-Security-Policy: default-src 'none'")
    );
    assert!(page.head.contains("Cache-Control: no-store"));
    assert!(String::from_utf8(page.body).unwrap().contains("<canvas"));
}

#[test]
fn a_missing_or_wrong_token_and_a_foreign_host_or_origin_are_refused_on_every_resource() {
    let (s, hub) = server(false);
    hub.set_connection(Connection::Active);
    let wrong = "0".repeat(32);
    let (other, _) = server(false);
    for (method, resource) in [
        ("GET", ""),
        ("GET", "frame"),
        ("GET", "pointer"),
        ("GET", "clipboard"),
        ("POST", "input"),
        ("POST", "clipboard"),
        ("POST", "disconnect"),
    ] {
        let good = format!("/{}/{resource}", s.token());
        for path in [
            format!("/{resource}"),
            format!("/{wrong}/{resource}"),
            format!("/{}/{resource}", other.token()),
        ] {
            let a = request(&s, method, &path, None, None, "cad");
            assert_eq!((a.status, a.body.len()), (404, 0), "{method} {resource}");
        }
        let a = request(&s, method, &good, Some("rebound.example:80"), None, "cad");
        assert_eq!(a.status, 403, "Host: {method} {resource}");
        let rebound = format!("rebound.example:{}", s.addr().port());
        let a = request(&s, method, &good, Some(&rebound), None, "cad");
        assert_eq!(a.status, 403, "Host on our port: {method} {resource}");
        let a = request(&s, method, &good, None, Some("http://evil.example"), "cad");
        assert_eq!(a.status, 403, "Origin: {method} {resource}");
        if method == "POST" {
            let a = request(&s, method, &good, None, Some(""), "cad");
            assert_eq!(a.status, 403, "POST without Origin: {resource}");
        }
    }
    assert!(!hub.disconnect_requested(), "nothing refused had an effect");
    let ok = request(
        &s,
        "POST",
        &format!("/{}/disconnect", s.token()),
        None,
        None,
        "",
    );
    assert_eq!(ok.status, 204);
    assert!(hub.disconnect_requested());
}

#[test]
fn view_only_refuses_input_and_clipboard_but_can_disconnect() {
    let (s, hub) = server(true);
    let at = |r: &str| format!("/{}/{r}", s.token());
    assert_eq!(
        request(&s, "POST", &at("input"), None, None, "cad").status,
        403
    );
    assert_eq!(
        request(&s, "POST", &at("clipboard"), None, None, "x").status,
        403
    );
    assert_eq!(
        request(&s, "POST", &at("disconnect"), None, None, "").status,
        204
    );
    assert!(hub.disconnect_requested());
}

#[test]
fn request_sizes_and_shapes_are_bounded() {
    let (s, _) = server(false);
    let input = format!("/{}/input", s.token());
    assert_eq!(request(&s, "POST", &input, None, None, "cad").status, 204);
    assert_eq!(
        request(&s, "POST", &input, None, None, "nonsense").status,
        400
    );
    let big = "r\n".repeat(http::MAX_BODY);
    assert_eq!(request(&s, "POST", &input, None, None, &big).status, 413);
    let long = format!(
        "GET /{}/ HTTP/1.1\r\nHost: {}\r\nX: {}\r\n\r\n",
        s.token(),
        s.addr(),
        "a".repeat(http::MAX_HEAD)
    );
    assert_eq!(raw(&s, long.as_bytes()).status, 431);
    let chunked = format!(
        "POST {input} HTTP/1.1\r\nHost: {0}\r\nOrigin: http://{0}\r\nTransfer-Encoding: chunked\r\n\r\n",
        s.addr()
    );
    assert_eq!(raw(&s, chunked.as_bytes()).status, 400);
    assert_eq!(request(&s, "DELETE", &input, None, None, "").status, 405);
}

#[test]
fn only_so_many_connections_are_served_at_once() {
    let (s, _) = server(false);
    // Connections that send nothing hold their places until the read budget runs out.
    let idle: Vec<TcpStream> = (0..http::MAX_CONNECTIONS)
        .map(|_| TcpStream::connect(s.addr()).unwrap())
        .collect();
    std::thread::sleep(Duration::from_millis(300));
    let mut over = TcpStream::connect(s.addr()).unwrap();
    over.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut text = [0u8; 12];
    over.read_exact(&mut text).unwrap();
    assert_eq!(&text, b"HTTP/1.1 503");
    drop(idle);
    std::thread::sleep(Duration::from_millis(300));
    let page = request(&s, "GET", &format!("/{}/", s.token()), None, None, "");
    assert_eq!(page.status, 200, "the places come back");
}

#[test]
fn stopping_releases_a_waiting_frame_request() {
    let (s, hub) = server(false);
    let addr = s.addr();
    let text = format!(
        "GET /{}/frame?since=0&ptr=0&clip=0&state=0 HTTP/1.1\r\nHost: {addr}\r\n\r\n",
        s.token()
    );
    let waiter = std::thread::spawn(move || {
        let mut c = TcpStream::connect(addr).unwrap();
        c.write_all(text.as_bytes()).unwrap();
        let mut all = Vec::new();
        c.read_to_end(&mut all).unwrap();
        all
    });
    std::thread::sleep(Duration::from_millis(300));
    let t = std::time::Instant::now();
    hub.set_connection(Connection::Ended);
    s.finish(Duration::from_secs(2));
    let got = waiter.join().unwrap();
    assert!(got.starts_with(b"HTTP/1.1 200"));
    assert!(t.elapsed() < Duration::from_secs(5));
    assert!(TcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_err());
}

fn parse(args: &str) -> Result<cli::Cli, String> {
    cli::parse(args.split_whitespace().map(str::to_string))
}

#[test]
fn the_command_line_of_the_viewer() {
    let c = parse("--host h --view").unwrap();
    assert_eq!(c.view.unwrap().port, 0);
    assert!(c.out.as_os_str().is_empty() && !c.channels.view_clipboard);
    let c = parse("--view 8080 --view-only --view-clipboard --host h --out d").unwrap();
    let v = c.view.unwrap();
    assert_eq!((v.port, v.view_only), (8080, true));
    assert!(c.channels.view_clipboard && c.channels.any());
    let c = parse("--view --host h").unwrap();
    assert_eq!((c.view.unwrap().port, c.host.as_str()), (0, "h"));
    for bad in [
        "--host h",
        "--host h --view nine",
        "--host h --view 70000",
        "--host h --out d --view-only",
        "--host h --out d --view-clipboard",
        "--host h --view --reconnect",
        "--host h --view --script f",
        "--host h --view --screen png",
    ] {
        assert!(parse(bad).is_err(), "{bad}");
    }
}
