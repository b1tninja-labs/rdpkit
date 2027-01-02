//! A lab client for the RD Gateway HTTP transport (MS-TSGU 3.3.5.1, 3.7.5): TLS to the gateway, `RDG_OUT_DATA` and
//! `RDG_IN_DATA` over two connections with NTLM at the HTTP layer, then [`rdpkit::tsgu::Client`] over the two entity
//! bodies up to a created channel, a first RDP exchange through it and a close.
//!
//! The point is to *observe* a real gateway: every RDGHTTP packet that crossed is written to the trace as octets
//! (the only exception is the blob of an NTLM extended-authentication packet and the pluggable-authentication
//! cookie, which print as lengths), together with the HTTP request and status lines, the header names and the
//! non-secret header values. The `Authorization` values print as the scheme and a length.
//!
//! Std only; the NTLM exchange is [`rdpkit::credssp::NtlmClient`] and the TLS is `tlskit`. Credentials come from the
//! caller ([`crate::nla::Credentials`]).

// A lab probe: one long observation routine per experiment, option structs of independent switches, and wire octets
// narrowed from lengths the caller has already bounded. The same allowances the other lab modules carry.
#![allow(
    clippy::many_single_char_names,
    clippy::struct_excessive_bools,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::field_reassign_with_default,
    clippy::too_many_lines,
    clippy::let_and_return
)]

use std::fmt::Write as _;
use std::net::{TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

use rdpkit::credssp::{
    AuthInputs, Credentials as NtlmCredentials, NtlmClient, NtlmPolicy, gss_channel_bindings,
};
use rdpkit::rdgudp;
use rdpkit::tsgu::{
    Client, ClientConfig, Event, HTTP_CAPABILITY_IDLE_TIMEOUT,
    HTTP_CAPABILITY_MESSAGING_CONSENT_SIGN, HTTP_CAPABILITY_MESSAGING_SERVICE_MSG,
    HTTP_CAPABILITY_REAUTH, HTTP_CAPABILITY_TYPE_QUAR_SOH, HTTP_EXTENDED_AUTH_NONE,
    HTTP_EXTENDED_AUTH_SSPI_NTLM, Packet,
};
use rdpkit::x224::{ConnectionRequest, NegReq};
use tlskit::dtls;
use tlskit::tls::{ConfigBuilder, ProtocolVersion};
use tlskit::tls12;

use crate::nla::{Credentials, filetime_now};
use crate::rng::SharedRng;
use crate::tlschan::{Step, TlsChannel};
use crate::trust::{Fingerprint, PinAuthenticator, TrustPolicy};

/// What to connect to and how.
#[derive(Debug, Clone)]
pub struct GatewayOptions {
    /// The gateway's host name or address.
    pub host: String,
    /// The gateway's TCP port (443).
    pub port: u16,
    /// The URL path (`/remoteDesktopGateway/`, MS-TSGU 1.9.2).
    pub path: String,
    /// The target server the gateway is to reach (`resources[0]`).
    pub target: String,
    /// The target's RDP port.
    pub target_port: u16,
    /// Run the NTLM extended-authentication phase of the RDGHTTP protocol instead of authenticating at the HTTP layer.
    pub ntlm_extended: bool,
    /// Send the first RDP Connection Request through the channel and read the answer.
    pub rdp_probe: bool,
    /// How the gateway's certificate is judged.
    pub trust: TrustPolicy,
    /// An overall limit.
    pub timeout: Duration,
    /// `capsFlags` to offer.
    pub caps_flags: u32,
    /// The `RDG_IN_DATA` content length of the final request.
    pub in_content_length: u64,
    /// The client name sent in the tunnel authorization, as given (a trailing `\0` is part of it).
    pub client_name: String,
    /// `ExtendedAuth` to offer in the handshake, overriding the NTLM choice (an experiment).
    pub extended_auth: Option<u16>,
    /// A pluggable-authentication cookie to send in the tunnel creation (an experiment; never printed).
    pub paa_cookie: Option<Vec<u8>>,
    /// `reauthTunnelContext` to send in the tunnel creation (an experiment).
    pub reauth_context: Option<u64>,
    /// With `ntlm_extended`, name the scheme only in the URL query (`AuthS`), not in an `Authorization` header.
    pub query_only: bool,
    /// After the channel exists, connect the RDGUDP side channel (DTLS and `CONNECT_PKT`) and log what comes back.
    pub udp: bool,
    /// `uUpStreamMtu` and `uDownStreamMtu` to propose on the side channel.
    pub udp_mtu: u16,
    /// `fLossy` to propose.
    pub udp_lossy: bool,
}

impl GatewayOptions {
    /// Defaults for `host` and `target`: port 443, the standard path, HTTP-layer NTLM.
    #[must_use]
    pub fn new(host: &str, target: &str) -> Self {
        Self {
            host: host.into(),
            port: 443,
            path: "/remoteDesktopGateway/".into(),
            target: target.into(),
            target_port: 3389,
            ntlm_extended: false,
            rdp_probe: true,
            trust: TrustPolicy::Refuse,
            timeout: Duration::from_secs(60),
            caps_flags: HTTP_CAPABILITY_TYPE_QUAR_SOH
                | HTTP_CAPABILITY_IDLE_TIMEOUT
                | HTTP_CAPABILITY_MESSAGING_CONSENT_SIGN
                | HTTP_CAPABILITY_MESSAGING_SERVICE_MSG
                | HTTP_CAPABILITY_REAUTH,
            in_content_length: 1_073_741_824,
            client_name: "RDGPROBE".into(),
            extended_auth: None,
            paa_cookie: None,
            reauth_context: None,
            query_only: false,
            udp: false,
            udp_mtu: 1232,
            udp_lossy: true,
        }
    }
}

/// What a run saw.
#[derive(Debug, Default)]
pub struct GatewayReport {
    /// The trace, one line per fact.
    pub lines: Vec<String>,
    /// The leaf certificate fingerprint when the handshake reached the certificate.
    pub fingerprint: Option<String>,
    /// The error that ended the run, if any.
    pub error: Option<String>,
    /// Whether the channel to the target was created.
    pub channel_created: bool,
}

/// Lower-case hex of `b`.
#[must_use]
pub fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding.
#[must_use]
pub fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 {
            B64[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            B64[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Standard base64 decoding; `None` for a character outside the alphabet.
#[must_use]
pub fn b64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0u32;
    for ch in text.trim().bytes() {
        if ch == b'=' {
            break;
        }
        let v = B64.iter().position(|&c| c == ch)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// What the gateway sends first on the OUT channel, ahead of the first packet (observed: ten octets, `ab cd` five times;
/// 3.3.5.1 step 4 says 100 octets of random data).
const PREAMBLE: [u8; 10] = [0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd];

/// A parsed response head.
#[derive(Debug, Clone)]
pub struct Head {
    /// The status line.
    pub status_line: String,
    /// The numeric status.
    pub status: u16,
    /// Header names and values in order.
    pub headers: Vec<(String, String)>,
}

impl Head {
    /// The first header named `name`, case-insensitively.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Every header named `name`.
    #[must_use]
    pub fn all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

/// Parses the response head at the start of `buf`: the head and the octets it used, `None` until the blank line.
#[must_use]
pub fn parse_head(buf: &[u8]) -> Option<(Head, usize)> {
    let end = buf.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let text = String::from_utf8_lossy(&buf[..end - 4]).into_owned();
    let mut lines = text.split("\r\n");
    let status_line = lines.next()?.to_string();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_string(), v.trim().to_string()))
        .collect();
    Some((
        Head {
            status_line,
            status,
            headers,
        },
        end,
    ))
}

/// A header value for the trace: the authentication headers print as the scheme and a length.
fn trace_header(name: &str, value: &str) -> String {
    if name.eq_ignore_ascii_case("authorization") || name.eq_ignore_ascii_case("cookie") {
        let (scheme, rest) = value.split_once(' ').unwrap_or((value, ""));
        format!("{name}: {scheme} <{} chars>", rest.len())
    } else if name.eq_ignore_ascii_case("www-authenticate") {
        let (scheme, rest) = value.split_once(' ').unwrap_or((value, ""));
        if rest.is_empty() {
            format!("{name}: {scheme}")
        } else {
            format!("{name}: {scheme} <{} chars>", rest.len())
        }
    } else {
        format!("{name}: {value}")
    }
}

struct Conn {
    chan: TlsChannel<TcpStream>,
    label: &'static str,
}

fn tls_config() -> Result<tlskit::tls::Config, String> {
    let mut b = ConfigBuilder::default();
    b.floor = ProtocolVersion::Tls12;
    b.build().map_err(|e| format!("TLS configuration: {e:?}"))
}

struct Run<'a> {
    opts: &'a GatewayOptions,
    creds: &'a Credentials,
    rng: SharedRng,
    report: GatewayReport,
    started: Instant,
}

impl Run<'_> {
    fn note(&mut self, line: impl Into<String>) {
        self.report.lines.push(line.into());
    }

    fn expired(&self) -> bool {
        self.started.elapsed() > self.opts.timeout
    }

    fn connect(&mut self, label: &'static str) -> Result<Conn, String> {
        let target = format!("{}:{}", self.opts.host, self.opts.port);
        let addr = target
            .to_socket_addrs()
            .map_err(|e| format!("resolve: {}", e.kind()))?
            .next()
            .ok_or("the host did not resolve")?;
        let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(15))
            .map_err(|e| format!("connect: {}", e.kind()))?;
        stream
            .set_read_timeout(Some(Duration::from_millis(100)))
            .map_err(|e| format!("socket: {}", e.kind()))?;
        let (auth, observed) = PinAuthenticator::new(self.opts.trust.clone());
        let mut chan = TlsChannel::start(stream, tls_config()?, Box::new(self.rng.clone()), auth)?;
        let started = self.started;
        let limit = self.opts.timeout;
        let r = chan.establish(&mut || started.elapsed() > limit);
        if let Some(leaf) = observed.borrow().leaf() {
            self.report.fingerprint = Some(leaf.colon_hex());
        }
        if let Err(e) = r {
            return Err(match observed.borrow().refusal {
                Some(why) => format!("the gateway certificate was refused: {why}"),
                None => e,
            });
        }
        let info = chan.info();
        self.note(format!(
            "{label}: TLS established, version {:?}, suite {:?}",
            info.version, info.cipher_suite
        ));
        Ok(Conn { chan, label })
    }

    fn pump(&mut self, c: &mut Conn) -> Result<Step, String> {
        if self.expired() {
            return Err("timed out".into());
        }
        c.chan.step()
    }

    /// The RDGUDP side channel (MS-TSGU 3.8): DTLS 1.2 to the port the channel response named, then `CONNECT_PKT`
    /// carrying the authentication cookie, and whatever comes back, for up to fifteen seconds. The datagrams are logged as
    /// octets, except that the authentication cookie in the request is cut off after the header.
    #[allow(clippy::too_many_lines)] // one loop over the DTLS engine and the RDGUDP client
    fn udp_probe(&mut self, port: u16, cookie: &[u8]) -> Result<(), String> {
        let target = format!("{}:{port}", self.opts.host);
        let addr = target
            .to_socket_addrs()
            .map_err(|e| format!("resolve: {}", e.kind()))?
            .next()
            .ok_or("the host did not resolve")?;
        let sock = UdpSocket::bind(if addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })
        .map_err(|e| format!("bind: {}", e.kind()))?;
        sock.connect(addr)
            .map_err(|e| format!("connect: {}", e.kind()))?;
        sock.set_read_timeout(Some(Duration::from_millis(50)))
            .map_err(|e| format!("socket: {}", e.kind()))?;
        self.note(format!(
            "UDP: socket to port {port}, cookie of {} octets",
            cookie.len()
        ));
        let (auth, observed) = PinAuthenticator::new(self.opts.trust.clone());
        let mut cfg = dtls::Config::default();
        cfg.tls = tls12::Config::default();
        cfg.pmtu = 1200;
        cfg.min_pmtu = 1200;
        let t0 = Instant::now();
        let ms = |t0: Instant| u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
        let mut d = dtls::Client::new(cfg, Box::new(self.rng.clone()), auth, 0)
            .map_err(|e| format!("DTLS start: {e}"))?;
        let mut rg = rdgudp::Client::new(rdgudp::ClientConfig {
            port: self.opts.target_port,
            authn_cookie: cookie.to_vec(),
            syn: rdgudp::AasynData {
                up_stream_mtu: self.opts.udp_mtu,
                down_stream_mtu: self.opts.udp_mtu,
                lossy: self.opts.udp_lossy,
                send_isn: -1,
            },
            max_attempts: 3,
        })
        .map_err(|e| format!("rdgudp: {e}"))?;
        let mut buf = vec![0u8; 2048];
        let mut established = false;
        let mut connect_sent_at: Option<Instant> = None;
        let mut finished = false;
        while !finished && t0.elapsed() < Duration::from_secs(15) {
            for dg in d.take_datagrams() {
                self.note(format!(
                    "UDP: DTLS datagram out, {} octets, first {}",
                    dg.len(),
                    hex(&dg[..dg.len().min(13)])
                ));
                sock.send(&dg).map_err(|e| format!("send: {}", e.kind()))?;
            }
            if d.next_deadline().is_some_and(|x| x <= ms(t0)) {
                d.handle_timeout(ms(t0))
                    .map_err(|e| format!("DTLS timer: {e}"))?;
                continue;
            }
            match sock.recv(&mut buf) {
                Ok(n) => {
                    self.note(format!(
                        "UDP: DTLS datagram in, {n} octets, first {}",
                        hex(&buf[..n.min(13)])
                    ));
                    d.handle_datagram(ms(t0), &buf[..n])
                        .map_err(|e| format!("DTLS: {e}"))?;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(e) => return Err(format!("recv: {}", e.kind())),
            }
            while let Some(ev) = d.poll_event() {
                match ev {
                    dtls::Event::HandshakeComplete => {
                        established = true;
                        if let Some(leaf) = observed.borrow().leaf() {
                            self.note(format!(
                                "UDP: DTLS established, server certificate sha256 {}",
                                leaf.colon_hex()
                            ));
                        }
                        let first = rg.start().map_err(|e| format!("rdgudp: {e}"))?;
                        connect_sent_at = Some(Instant::now());
                        for p in first {
                            // The datagram holds the cookie after its fixed fields: print the header only.
                            self.note(format!(
                                "UDP: RDGUDP out, {} octets, first 40 {}",
                                p.len(),
                                hex(&p[..p.len().min(40)])
                            ));
                            d.send_application_data(&p)
                                .map_err(|e| format!("DTLS send: {e}"))?;
                        }
                    }
                    dtls::Event::ApplicationData(a) => {
                        self.note(format!(
                            "UDP: RDGUDP in, {} octets {}",
                            a.len(),
                            hex(&a[..a.len().min(64)])
                        ));
                        match rg.feed(&a) {
                            Ok(Some(e)) => {
                                self.note(format!("UDP: RDGUDP event {e:?}"));
                                if let rdgudp::Event::Connected { .. }
                                | rdgudp::Event::Refused { .. } = e
                                {
                                    finished = true;
                                }
                            }
                            Ok(None) => {}
                            Err(e) => {
                                self.note(format!("UDP: RDGUDP error {e}"));
                                finished = true;
                            }
                        }
                    }
                    dtls::Event::Alert(a) => {
                        self.note(format!("UDP: DTLS alert {a:?}"));
                        finished = true;
                    }
                    dtls::Event::Closed => {
                        self.note("UDP: DTLS closed by the peer");
                        finished = true;
                    }
                    // A newer `tlskit` may report more; what this tool does not know ends the probe.
                    _ => {
                        return Err(
                            "the DTLS engine reported an event this tool does not know".into()
                        );
                    }
                }
            }
            if let Some(t) = connect_sent_at {
                if t.elapsed() > Duration::from_secs(3) && !finished {
                    match rg.on_timeout() {
                        Ok(more) => {
                            self.note("UDP: no answer in 3 s, request sent again");
                            connect_sent_at = Some(Instant::now());
                            for p in more {
                                d.send_application_data(&p)
                                    .map_err(|e| format!("DTLS send: {e}"))?;
                            }
                        }
                        Err(e) => {
                            self.note(format!("UDP: {e}"));
                            finished = true;
                        }
                    }
                }
            }
        }
        if !established {
            self.note("UDP: the DTLS handshake did not complete");
        }
        Ok(())
    }

    fn send_request(
        &mut self,
        c: &mut Conn,
        method: &str,
        conn_id: &str,
        auth: Option<&str>,
        content_length: u64,
    ) -> Result<(), String> {
        let mut req = format!("{method} {} HTTP/1.1\r\n", self.opts.path);
        let host = format!("{}:{}", self.opts.host, self.opts.port);
        let _ = write!(
            req,
            "Host: {host}\r\nAccept: */*\r\nCache-Control: no-cache\r\nPragma: no-cache\r\nUser-Agent: MS-RDGateway/1.0\r\nRDG-Connection-Id: {conn_id}\r\n"
        );
        if let Some(a) = auth {
            let _ = write!(req, "Authorization: {a}\r\n");
        }
        if self.opts.ntlm_extended && auth.is_none() && !self.opts.query_only {
            // 3.3.5.3.1: the authentication scheme named in the request.
            req.push_str("Authorization: SSPI_NTLM\r\n");
        }
        let _ = write!(req, "Content-Length: {content_length}\r\n\r\n");
        let mut lines = req.split("\r\n").filter(|l| !l.is_empty());
        if let Some(first) = lines.next() {
            self.note(format!("{} -> {first}", c.label));
        }
        for l in lines {
            if let Some((n, v)) = l.split_once(": ") {
                self.note(format!("{} -> {}", c.label, trace_header(n, v)));
            }
        }
        c.chan.send(req.as_bytes())
    }

    fn read_head(&mut self, c: &mut Conn) -> Result<Head, String> {
        loop {
            if let Some((head, used)) = parse_head(c.chan.plain()) {
                c.chan.consume(used);
                self.note(format!("{} <- {}", c.label, head.status_line));
                for (n, v) in &head.headers {
                    self.note(format!("{} <- {}", c.label, trace_header(n, v)));
                }
                return Ok(head);
            }
            if self.pump(c)? == Step::Ended && parse_head(c.chan.plain()).is_none() {
                return Err(format!("{}: the gateway closed the connection", c.label));
            }
        }
    }

    fn skip_body(&mut self, c: &mut Conn, head: &Head) -> Result<(), String> {
        let n: usize = head
            .header("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        while c.chan.plain().len() < n {
            if self.pump(c)? == Step::Ended {
                break;
            }
        }
        let body = c.chan.consume(n);
        if !body.is_empty() {
            self.note(format!(
                "{} <- body of {} octets skipped",
                c.label,
                body.len()
            ));
        }
        Ok(())
    }

    /// `tls-server-end-point` channel bindings (RFC 5929 4.1) for the connection's certificate. The gateway's HTTP
    /// layer refused the exchange without them (`STATUS_BAD_BINDINGS`, 0xC000035B, in its Security log).
    fn cbt_policy(&mut self, c: &Conn) -> Result<NtlmPolicy, String> {
        let leaf = c
            .chan
            .peer_certificates()
            .first()
            .ok_or("no server certificate for the channel bindings")?;
        let mut app = b"tls-server-end-point:".to_vec();
        app.extend_from_slice(&Fingerprint::of(leaf).0);
        let packed =
            gss_channel_bindings(0, &[], 0, &[], &app).map_err(|e| format!("bindings: {e}"))?;
        self.note(format!(
            "{}: channel bindings tls-server-end-point, {} octets packed",
            c.label,
            packed.len()
        ));
        Ok(NtlmPolicy {
            channel_bindings: Some(packed),
            ..NtlmPolicy::default()
        })
    }

    /// The HTTP-layer authentication of one channel, up to the final 200.
    fn http_auth(&mut self, c: &mut Conn, method: &str, conn_id: &str) -> Result<Head, String> {
        let is_in = method == "RDG_IN_DATA";
        if self.opts.ntlm_extended && self.opts.query_only {
            // The scheme is named in the URL only: one request, no HTTP-layer exchange (3.3.5.3.1).
            let len = if is_in {
                self.opts.in_content_length
            } else {
                0
            };
            self.send_request(c, method, conn_id, None, len)?;
            if is_in {
                return Ok(Head {
                    status_line: String::new(),
                    status: 0,
                    headers: Vec::new(),
                });
            }
            return self.read_head(c);
        }
        // The first request carries no credentials; the 401 names the schemes.
        self.send_request(c, method, conn_id, None, 0)?;
        let head = self.read_head(c)?;
        if head.status == 200 {
            return Ok(head);
        }
        if head.status != 401 {
            return Err(format!("{}: unexpected status {}", c.label, head.status));
        }
        self.skip_body(c, &head)?;
        if self.opts.ntlm_extended {
            // The scheme is named in the request; resend it with the scheme and see the status.
            let last = if is_in {
                self.opts.in_content_length
            } else {
                0
            };
            self.send_request(c, method, conn_id, Some("SSPI_NTLM"), last)?;
            if is_in {
                return Ok(Head {
                    status_line: String::new(),
                    status: 0,
                    headers: Vec::new(),
                });
            }
            return self.read_head(c);
        }
        let schemes = head.all("www-authenticate");
        if !schemes
            .iter()
            .any(|s| s.to_ascii_lowercase().starts_with("ntlm"))
        {
            return Err(format!("{}: the gateway offers no NTLM scheme", c.label));
        }
        let mut ntlm = NtlmClient::new(
            NtlmCredentials::new(
                self.creds.domain(),
                self.creds.user(),
                self.creds.expose_password(),
            ),
            "RDGPROBE",
            None,
        )
        .with_policy(self.cbt_policy(c)?);
        let neg = ntlm.negotiate().map_err(|e| format!("NTLM: {e}"))?;
        self.send_request(
            c,
            method,
            conn_id,
            Some(&format!("NTLM {}", b64_encode(&neg))),
            0,
        )?;
        let head = self.read_head(c)?;
        if head.status != 401 {
            return Err(format!(
                "{}: status {} after the NTLM negotiate",
                c.label, head.status
            ));
        }
        self.skip_body(c, &head)?;
        let challenge = head
            .all("www-authenticate")
            .into_iter()
            .find_map(|v| v.strip_prefix("NTLM ").or_else(|| v.strip_prefix("ntlm ")))
            .and_then(b64_decode)
            .ok_or("no NTLM challenge in the 401")?;
        let inputs = AuthInputs {
            client_challenge: self
                .rng
                .array::<8>()
                .map_err(|e| format!("rng: {}", e.kind()))?,
            random_session_key: self
                .rng
                .array::<16>()
                .map_err(|e| format!("rng: {}", e.kind()))?,
            current_time: filetime_now(),
            flags: None,
            with_mic: false,
        };
        let out = ntlm
            .authenticate(&challenge, &inputs)
            .map_err(|e| format!("NTLM: {e}"))?;
        let last = if is_in {
            self.opts.in_content_length
        } else {
            0
        };
        self.send_request(
            c,
            method,
            conn_id,
            Some(&format!("NTLM {}", b64_encode(&out.message))),
            last,
        )?;
        if is_in {
            // The IN request has a body of the announced length; the gateway answers it only when the channel ends.
            return Ok(Head {
                status_line: String::new(),
                status: 0,
                headers: Vec::new(),
            });
        }
        self.read_head(c)
    }
}

/// Wraps `b` for the trace: octets in hex, except the blob of an extended-authentication packet.
fn packet_line(dir: &str, bytes: &[u8]) -> String {
    let shown = match Packet::decode(bytes) {
        Ok((Packet::ExtendedAuth { .. }, _)) => {
            format!(
                "{dir} ExtendedAuth packet of {} octets (header {})",
                bytes.len(),
                hex(&bytes[..bytes.len().min(12)])
            )
        }
        Ok((Packet::TunnelCreate(t), _)) if t.paa_cookie.is_some() => {
            format!(
                "{dir} TunnelCreate with a cookie, {} octets, not printed",
                bytes.len()
            )
        }
        Ok((Packet::ChannelResponse(c), _)) if c.authn_cookie.is_some() => {
            // The UDP authentication cookie names the user and authorises the side channel: print up to its length field.
            let keep = bytes.len().min(24);
            format!(
                "{dir} {} then the cookie, {} octets in all, not printed",
                hex(&bytes[..keep]),
                bytes.len()
            )
        }
        _ => format!("{dir} {}", hex(bytes)),
    };
    shown
}

/// Splits `stream` into complete RDGHTTP packets, each with its own octets, leaving a partial one in place.
fn split_packets(stream: &mut Vec<u8>) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while let Ok(n) = Packet::peek_len(stream) {
        if stream.len() < n {
            break;
        }
        out.push(stream.drain(..n).collect());
    }
    out
}

/// Runs the whole sequence. The report holds what was seen even when the run fails part way.
#[must_use]
#[allow(clippy::too_many_lines)] // one pass over the 3.7.5 sequence
pub fn run(opts: &GatewayOptions, creds: &Credentials, rng: &SharedRng) -> GatewayReport {
    let mut r = Run {
        opts,
        creds,
        rng: rng.clone(),
        report: GatewayReport::default(),
        started: Instant::now(),
    };
    if let Err(e) = run_inner(&mut r) {
        r.report.error = Some(e);
    }
    r.report
}

fn run_inner(r: &mut Run<'_>) -> Result<(), String> {
    let g = r
        .rng
        .array::<16>()
        .map_err(|e| format!("rng: {}", e.kind()))?;
    let conn_id = format!(
        "{{{}-{}-{}-{}-{}}}",
        hex(&g[0..4]).to_uppercase(),
        hex(&g[4..6]).to_uppercase(),
        hex(&g[6..8]).to_uppercase(),
        hex(&g[8..10]).to_uppercase(),
        hex(&g[10..16]).to_uppercase()
    );
    r.note(format!("RDG-Connection-Id {conn_id}"));
    // 3.3.5.1: the OUT channel first.
    let mut out = r.connect("OUT")?;
    let head = r.http_auth(&mut out, "RDG_OUT_DATA", &conn_id)?;
    if head.status != 200 {
        return Err(format!("OUT channel: status {}", head.status));
    }
    let mut inn = r.connect("IN")?;
    let head_in = r.http_auth(&mut inn, "RDG_IN_DATA", &conn_id)?;
    r.note(format!("IN final status {}", head_in.status));
    if head_in.status != 200 && head_in.status != 0 {
        // The server may hold the IN response open until data arrives; a 200 is not required to proceed.
        r.note("IN: the final response is not a 200; going on to send the handshake");
    }
    // The 100 octet preamble (3.3.5.1 step 4) is the start of the OUT body.
    let mut body_out: Vec<u8> = Vec::new();
    let chunked = head
        .header("transfer-encoding")
        .is_some_and(|v| v.eq_ignore_ascii_case("chunked"));
    r.note(format!("OUT body is chunked: {chunked}"));
    let preamble = head
        .header("content-length")
        .and_then(|v| v.parse::<usize>().ok());
    r.note(format!("OUT Content-Length {preamble:?}"));

    let mut cfg = ClientConfig {
        version: (1, 0),
        extended_auth: if let Some(e) = r.opts.extended_auth {
            e
        } else if opts_ntlm(r) {
            HTTP_EXTENDED_AUTH_SSPI_NTLM
        } else {
            HTTP_EXTENDED_AUTH_NONE
        },
        caps_flags: r.opts.caps_flags,
        paa_cookie: r.opts.paa_cookie.clone(),
        reauth_tunnel_context: r.opts.reauth_context,
        client_name: r.opts.client_name.clone(),
        resources: vec![r.opts.target.clone()],
        alt_resources: Vec::new(),
        port: r.opts.target_port,
    };
    cfg.version = (1, 0);
    let mut client = Client::new(cfg).map_err(|e| format!("client: {e}"))?;
    let hs = client.start().map_err(|e| format!("client: {e}"))?;
    r.note(packet_line("IN  ->", &hs));
    inn.chan.send(&hs)?;

    let mut ntlm = opts_ntlm(r).then(|| {
        NtlmClient::new(
            NtlmCredentials::new(r.creds.domain(), r.creds.user(), r.creds.expose_password()),
            "RDGPROBE",
            None,
        )
    });
    let mut pending: Vec<u8> = Vec::new();
    let mut probe_sent = false;
    let mut closing = false;
    let mut idle_since = Instant::now();
    let mut chunk_left: usize = 0;
    let mut chunk_state = 0u8; // 0 size line, 1 data, 2 CRLF after data
    let mut first_out = true;
    let mut preamble_done = false;
    loop {
        if r.expired() {
            return Err("timed out".into());
        }
        // Take what arrived on the OUT connection.
        let step = r.pump(&mut out)?;
        let plain = out.chan.take_plain();
        if !plain.is_empty() {
            idle_since = Instant::now();
            if chunked {
                let mut b = plain;
                body_out.append(&mut b);
                decode_chunks(
                    &mut body_out,
                    &mut pending,
                    &mut chunk_left,
                    &mut chunk_state,
                );
            } else {
                pending.extend_from_slice(&plain);
            }
        }
        if step == Step::Ended && pending.is_empty() {
            r.note("OUT: the gateway closed the connection");
            break;
        }
        if first_out && !pending.is_empty() {
            first_out = false;
            let n = pending.len().min(160);
            r.note(format!(
                "OUT first body octets ({} of {} so far): {}",
                n,
                pending.len(),
                hex(&pending[..n])
            ));
        }
        if !preamble_done && pending.len() >= PREAMBLE.len() {
            preamble_done = true;
            if pending[..PREAMBLE.len()] == PREAMBLE {
                pending.drain(..PREAMBLE.len());
                r.note(format!(
                    "OUT preamble of {} octets (ab cd repeated) dropped",
                    PREAMBLE.len()
                ));
            }
        }
        if !preamble_done {
            continue;
        }
        for pkt in split_packets(&mut pending) {
            r.note(packet_line("OUT <-", &pkt));
            let o = client.feed(&pkt).map_err(|e| format!("client: {e}"))?;
            if !o.send.is_empty() {
                for p in split_packets(&mut o.send.clone()) {
                    r.note(packet_line("IN  ->", &p));
                }
                inn.chan.send(&o.send)?;
            }
            for ev in o.events {
                r.note(format!("event {}", event_line(&ev)));
                match ev {
                    Event::ExtendedAuth(blob) => {
                        let Some(n) = ntlm.as_mut() else {
                            return Err(
                                "the gateway sent an extended-authentication blob unasked".into()
                            );
                        };
                        let reply = if blob.0.starts_with(b"NTLMSSP\0\x02") {
                            let inputs = AuthInputs {
                                client_challenge: r
                                    .rng
                                    .array::<8>()
                                    .map_err(|e| format!("rng: {}", e.kind()))?,
                                random_session_key: r
                                    .rng
                                    .array::<16>()
                                    .map_err(|e| format!("rng: {}", e.kind()))?,
                                current_time: filetime_now(),
                                flags: None,
                                with_mic: false,
                            };
                            n.authenticate(&blob.0, &inputs)
                                .map_err(|e| format!("NTLM: {e}"))?
                                .message
                        } else {
                            return Err("unexpected extended-authentication blob".into());
                        };
                        let p = client
                            .send_extended_auth(&reply)
                            .map_err(|e| format!("client: {e}"))?;
                        r.note(packet_line("IN  ->", &p));
                        inn.chan.send(&p)?;
                    }
                    Event::Handshake { extended_auth, .. }
                        if opts_ntlm(r) && extended_auth & HTTP_EXTENDED_AUTH_SSPI_NTLM != 0 =>
                    {
                        if let Some(n) = ntlm.as_mut() {
                            let neg = n.negotiate().map_err(|e| format!("NTLM: {e}"))?;
                            let p = client
                                .send_extended_auth(&neg)
                                .map_err(|e| format!("client: {e}"))?;
                            r.note(packet_line("IN  ->", &p));
                            inn.chan.send(&p)?;
                        }
                    }
                    Event::TunnelCreated(_) => {
                        let p = client
                            .authorize_tunnel(None)
                            .map_err(|e| format!("client: {e}"))?;
                        r.note(packet_line("IN  ->", &p));
                        inn.chan.send(&p)?;
                    }
                    Event::ChannelCreated(info) => {
                        r.report.channel_created = true;
                        if r.opts.udp {
                            match (info.udp_port, info.authn_cookie) {
                                (Some(port), Some(cookie)) => {
                                    if let Err(e) = r.udp_probe(port, &cookie.0) {
                                        r.note(format!("UDP side channel: {e}"));
                                    }
                                }
                                _ => r.note("UDP side channel: the channel response named no port or cookie"),
                            }
                        }
                    }
                    Event::Failed(code) => {
                        return Err(format!("the gateway refused: {code:#010x}"));
                    }
                    Event::Data(d) => {
                        r.note(format!(
                            "RDP octets from the target: {} octets, first {}",
                            d.0.len(),
                            hex(&d.0[..d.0.len().min(24)])
                        ));
                        if !closing {
                            let p = client.close().map_err(|e| format!("client: {e}"))?;
                            r.note(packet_line("IN  ->", &p));
                            inn.chan.send(&p)?;
                            closing = true;
                        }
                    }
                    Event::Closed(_) | Event::ServerClosed(_) => return Ok(()),
                    _ => {}
                }
            }
        }
        if r.report.channel_created && !probe_sent {
            probe_sent = true;
            if r.opts.rdp_probe {
                let cr = ConnectionRequest {
                    src_ref: 0,
                    routing: Vec::new(),
                    neg_req: Some(NegReq {
                        flags: 0,
                        requested_protocols: 3,
                    }),
                    correlation_id: None,
                }
                .encode()
                .map_err(|e| format!("x224: {e}"))?;
                let p = client.send_data(&cr).map_err(|e| format!("client: {e}"))?;
                r.note(packet_line("IN  ->", &p));
                inn.chan.send(&p)?;
            } else {
                let p = client.close().map_err(|e| format!("client: {e}"))?;
                r.note(packet_line("IN  ->", &p));
                inn.chan.send(&p)?;
                closing = true;
            }
        }
        if idle_since.elapsed() > Duration::from_secs(20) {
            return Err("no octets from the gateway for 20 seconds".into());
        }
    }
    Ok(())
}

fn opts_ntlm(r: &Run<'_>) -> bool {
    r.opts.ntlm_extended
        || r.opts
            .extended_auth
            .is_some_and(|e| e & HTTP_EXTENDED_AUTH_SSPI_NTLM != 0)
}

/// Decodes HTTP chunked framing from `raw` into `out`, leaving an incomplete chunk in `raw`.
fn decode_chunks(raw: &mut Vec<u8>, out: &mut Vec<u8>, left: &mut usize, state: &mut u8) {
    loop {
        match *state {
            0 => {
                let Some(pos) = raw.windows(2).position(|w| w == b"\r\n") else {
                    return;
                };
                let line = String::from_utf8_lossy(&raw[..pos]).into_owned();
                raw.drain(..pos + 2);
                *left = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
                    .unwrap_or(0);
                *state = if *left == 0 { 2 } else { 1 };
            }
            1 => {
                let n = (*left).min(raw.len());
                out.extend(raw.drain(..n));
                *left -= n;
                if *left > 0 {
                    return;
                }
                *state = 2;
            }
            _ => {
                if raw.len() < 2 {
                    return;
                }
                raw.drain(..2);
                *state = 0;
            }
        }
    }
}

/// One line for an event, with secrets as lengths.
#[must_use]
pub fn event_line(ev: &Event) -> String {
    format!("{ev:?}")
}

/// Serialises `GatewayReport.lines` for a file.
#[must_use]
pub fn render(report: &GatewayReport) -> String {
    let mut s = report.lines.join("\n");
    s.push('\n');
    if let Some(f) = &report.fingerprint {
        let _ = writeln!(s, "gateway certificate SHA-256 {f}");
    }
    if let Some(e) = &report.error {
        let _ = writeln!(s, "stopped: {e}");
    }
    let _ = writeln!(s, "channel created: {}", report.channel_created);
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trips() {
        for n in 0..20 {
            let v: Vec<u8> = (0..n).map(|i| (i * 7 + 1) as u8).collect();
            assert_eq!(b64_decode(&b64_encode(&v)).unwrap(), v);
        }
        assert_eq!(b64_encode(b"Man"), "TWFu");
        assert_eq!(b64_encode(b"Ma"), "TWE=");
    }

    #[test]
    fn a_response_head_is_parsed_and_the_secrets_are_not_traced() {
        let raw = b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM abcd\r\nContent-Length: 0\r\n\r\nrest";
        let (h, used) = parse_head(raw).unwrap();
        assert_eq!(h.status, 401);
        assert_eq!(&raw[used..], b"rest");
        assert_eq!(h.header("content-length"), Some("0"));
        assert_eq!(
            trace_header("WWW-Authenticate", "NTLM abcd"),
            "WWW-Authenticate: NTLM <4 chars>"
        );
        assert_eq!(
            trace_header("Authorization", "NTLM abcdef"),
            "Authorization: NTLM <6 chars>"
        );
    }

    #[test]
    fn the_udp_cookie_of_a_channel_response_is_not_traced() {
        use rdpkit::tsgu::{ChannelResponse, Opaque};
        let bytes = Packet::ChannelResponse(ChannelResponse {
            error_code: 0,
            channel_id: Some(1),
            udp_port: Some(3391),
            authn_cookie: Some(Opaque(vec![0xAB, 0xCD, 0xEF, 0x12, 0x34, 0x56, 0x78, 0x9A])),
        })
        .encode()
        .unwrap();
        let line = packet_line("OUT <-", &bytes);
        assert!(!line.contains("abcdef123456789a"), "{line}");
        assert!(line.contains("not printed"));
        // Other packets print whole.
        let hs = Packet::Keepalive.encode().unwrap();
        assert_eq!(packet_line("IN  ->", &hs), format!("IN  -> {}", hex(&hs)));
    }

    #[test]
    fn chunked_framing_is_removed() {
        let mut raw = b"5\r\nhello\r\n3\r\nabc\r\n".to_vec();
        let (mut out, mut left, mut st) = (Vec::new(), 0, 0u8);
        decode_chunks(&mut raw, &mut out, &mut left, &mut st);
        assert_eq!(out, b"helloabc");
    }
}
