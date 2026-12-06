//! `rpcprobe`: bind to the endpoint mapper of a Windows host over `ncacn_ip_tcp` (port 135, no security provider) with
//! [`rdpkit::rpce::Client`], make one `ept_lookup` call and print every PDU as octets. It settles the unauthenticated
//! half of the connection-oriented PDU layouts against a real peer (`docs/notes/live-gateway.md`); it makes no claim
//! about the security trailer, which an unauthenticated bind does not carry.
//!
//! Usage: `rpcprobe HOST[:PORT] [features]` (the bind-time feature bits to offer, default 0).

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::ExitCode;
use std::time::Duration;

use rdpkit::rpce::{CallKind, Client, ClientConfig, Event, SyntaxId, Uuid};

fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::new();
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

fn real_main() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let host = args
        .next()
        .ok_or("usage: rpcprobe HOST[:PORT] [features]")?;
    let features: u8 = args
        .next()
        .map_or(Ok(0), |s| s.parse().map_err(|_| "features is a number"))?;
    let target = if host.contains(':') {
        host
    } else {
        format!("{host}:135")
    };
    let addr = target
        .to_socket_addrs()
        .map_err(|e| format!("resolve: {}", e.kind()))?
        .next()
        .ok_or("no address")?;
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(10))
        .map_err(|e| format!("connect: {}", e.kind()))?;
    s.set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| format!("socket: {}", e.kind()))?;
    // The endpoint mapper interface: e1af8308-5d1f-11c9-91a4-08002b14a0fa version 3.0.
    let epm = SyntaxId::new(
        Uuid::from_fields(
            0xe1af_8308,
            0x5d1f,
            0x11c9,
            [0x91, 0xa4, 0x08, 0x00, 0x2b, 0x14, 0xa0, 0xfa],
        ),
        3,
        0,
    );
    let mut cfg = ClientConfig::new(epm);
    cfg.bind_time_features = features;
    let mut c = Client::new(cfg, None).map_err(|e| format!("client: {e}"))?;
    let bind = c.start().map_err(|e| format!("client: {e}"))?;
    println!("bind     -> {}", hex(&bind));
    s.write_all(&bind)
        .map_err(|e| format!("write: {}", e.kind()))?;
    let mut buf = vec![0u8; 8192];
    let mut called = false;
    loop {
        let n = s
            .read(&mut buf)
            .map_err(|e| format!("read: {}", e.kind()))?;
        if n == 0 {
            println!("peer closed");
            return Ok(());
        }
        println!("received <- {} octets: {}", n, hex(&buf[..n.min(256)]));
        let out = c.feed(&buf[..n]).map_err(|e| format!("feed: {e}"))?;
        for ev in &out.events {
            match ev {
                Event::Bound { .. } => println!("event {ev:?}"),
                Event::Response { call_id, stub } => {
                    println!(
                        "event Response call {call_id}, stub of {} octets",
                        stub.len()
                    );
                    return Ok(());
                }
                other => {
                    println!("event {other:?}");
                    return Ok(());
                }
            }
        }
        if !out.send.is_empty() {
            s.write_all(&out.send)
                .map_err(|e| format!("write: {}", e.kind()))?;
        }
        if !called && out.events.iter().any(|e| matches!(e, Event::Bound { .. })) {
            called = true;
            // ept_lookup (opnum 2): inquiry_type 0, object NULL, interface_id NULL, vers_option 1, a zero entry_handle,
            // max_ents 1; written octet by octet from the IDL the author remembers (unverified; the reply decides).
            let mut stub = Vec::new();
            for v in [0u32, 0, 0, 1, 0, 0, 0, 0, 0, 1] {
                stub.extend_from_slice(&v.to_le_bytes());
            }
            let (id, req) = c
                .call(2, &stub, CallKind::Normal)
                .map_err(|e| format!("call: {e}"))?;
            println!("request {id} -> {}", hex(&req));
            s.write_all(&req)
                .map_err(|e| format!("write: {}", e.kind()))?;
        }
    }
}

fn main() -> ExitCode {
    match real_main() {
        Ok(()) => ExitCode::SUCCESS,
        Err(m) => {
            eprintln!("rpcprobe: {m}");
            ExitCode::from(1)
        }
    }
}
