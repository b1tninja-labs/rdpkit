//! `--multitransport`: the RDP-UDP side channels of a real server, driven by the library's state machines.
//!
//! The server's Initiate Multitransport Request arrives on the main connection after the session is active
//! (`Event::Multitransport`). For each request this module opens a UDP socket to the server's port, runs the
//! RDP-UDP handshake with [`rdpkit::udp::Connection`] (versions 1 and 2) and, when version 3 is negotiated, hands
//! the data transfer to [`rdpkit::udp2::Connection`]; secures the stream with `tlskit` (TLS over the reliable
//! transport, DTLS 1.2 over the best-effort one); sends the Tunnel Create Request of
//! [`rdpkit::tunnel::TunnelClient`]; and reports the outcome to the session
//! ([`rdpkit::session::Session::finish_multitransport`]). The server's auto-detect traffic that arrives in the tunnel
//! is answered by the session's stores (`Session::handle_tunnel_datagram`).
//!
//! The report (`multitransport.txt`) holds lengths, flags, header words, states and the negotiated parameters. It never
//! holds a security cookie, a key, a DTLS or TLS secret or a payload octet of the tunnel.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::net::{SocketAddr, UdpSocket};
use std::time::Instant;

use rdpkit::channel_host::DvcChannel;
use rdpkit::dvc_manager::Route;
use rdpkit::session::Session;
use rdpkit::tunnel::{TunnelClient, TunnelEvent, TunnelKind};
use rdpkit::udp::{self, Mode, PROTOCOL_VERSION_3};
use rdpkit::udp2;
use tlskit::dtls;

use crate::rng::SharedRng;
use crate::trust::{Observed, PinAuthenticator, TrustPolicy};

/// `TRANSPORTTYPE_UDPFECR` in the Client Multitransport Channel Data (MS-RDPBCGR 2.2.1.3.8).
pub const FLAG_UDPFECR: u32 = 0x01;
/// `TRANSPORTTYPE_UDPFECL` in the Client Multitransport Channel Data.
pub const FLAG_UDPFECL: u32 = 0x04;
/// `TRANSPORTTYPE_UDP_PREFERRED`.
pub const FLAG_UDP_PREFERRED: u32 = 0x100;
/// `SOFTSYNC_TCP_TO_UDP`.
pub const FLAG_SOFTSYNC: u32 = 0x200;

/// What `--multitransport` asks for.
#[derive(Clone, Debug)]
pub struct MtOptions {
    /// The `flags` of the Client Multitransport Channel Data (`CS_MULTITRANSPORT`).
    pub flags: u32,
    /// The highest RDP-UDP version offered: 1, 2 or 3 (`PROTOCOL_VERSION_3` is 0x0101).
    pub version: u16,
    /// The correlation identifier of the Connection Request and of the SYN datagrams.
    pub correlation_id: [u8; 16],
    /// Accept the Initiate Multitransport Request but stop after the RDP-UDP handshake (no TLS or DTLS).
    pub udp_only: bool,
    /// Offer only TLS 1.2 on the reliable tunnel.
    pub tls12_only: bool,
    /// Datagrams to discard on arrival, counted from 1 per transport (`--mt-drop-rx`): loss, made on purpose, to see
    /// what the peer does with the acknowledgments.
    pub drop_rx: Vec<u32>,
}

impl MtOptions {
    /// Options with a fresh correlation identifier.
    ///
    /// # Errors
    /// The operating system's randomness failed.
    pub fn new(flags: u32, version: u16, rng: &SharedRng) -> Result<Self, String> {
        loop {
            let id = rng
                .array::<16>()
                .map_err(|e| format!("correlation id: {}", e.kind()))?;
            if udp::correlation_id_is_valid(&id) {
                return Ok(Self {
                    flags,
                    version,
                    correlation_id: id,
                    udp_only: false,
                    tls12_only: false,
                    drop_rx: Vec::new(),
                });
            }
        }
    }
}

/// The secure channel above the datagrams.
enum Secure {
    Tls(Box<tlskit::tls::Client<PinAuthenticator>>),
    Dtls(Box<dtls::Client<PinAuthenticator>>),
}

enum Stage {
    /// The UDP handshake is running.
    Udp,
    /// (D)TLS is running.
    Handshake,
    /// The create request is out.
    Created,
    /// The server answered the create request successfully.
    Open,
    /// Ended, with the reason in the log.
    Done,
}

struct Transport {
    request_id: u32,
    kind: TunnelKind,
    sock: UdpSocket,
    udp: udp::Connection,
    u2: Option<udp2::Connection>,
    secure: Option<Secure>,
    observed: Option<std::rc::Rc<std::cell::RefCell<Observed>>>,
    tunnel: TunnelClient,
    create: Vec<u8>,
    stage: Stage,
    /// Reliable tunnel: the plaintext stream, cut into tunnel PDUs by their header.
    stream: Vec<u8>,
    /// Tunnel PDUs seen, by kind.
    tunnel_pdus: usize,
    /// Datagram sizes the DTLS engine gets, for the report.
    dtls_pmtu: usize,
    /// Datagrams received so far.
    rx_count: u32,
    /// Tunnel data PDUs handed to the dynamic channel manager and sent from it.
    dvc_rx: usize,
    dvc_tx: usize,
}

/// The multitransport driver.
pub struct Mt {
    opts: MtOptions,
    trust: TrustPolicy,
    server_name: Option<String>,
    peer: SocketAddr,
    start: Instant,
    transports: Vec<Transport>,
    /// The lines of `multitransport.txt`.
    pub report: Vec<String>,
    rng: SharedRng,
    seen_requests: Vec<u32>,
}

fn mtu_lines(n: &udp::Negotiated) -> String {
    format!(
        "version {:#06x} up_mtu {} down_mtu {} lossy {} correlation_id_echoed {}",
        n.version,
        n.up_mtu,
        n.down_mtu,
        n.lossy,
        n.correlation_id.is_some()
    )
}

/// `kind` (0 to 3 for the tunnel PDU action) and sizes of the tunnel PDU header, no content.
fn pdu_shape(pdu: &[u8]) -> String {
    if pdu.len() < 4 {
        return format!("short pdu {} octets", pdu.len());
    }
    format!(
        "action {} flags {} payload_len {} header_len {}",
        pdu[0] & 0x0f,
        pdu[0] >> 4,
        u16::from_le_bytes([pdu[1], pdu[2]]),
        pdu[3]
    )
}

/// The RDP-UDP header words of one datagram, for the report: the sequence number, the window and the flags.
fn udp_shape(d: &[u8]) -> String {
    match udp::Datagram::decode(d) {
        Ok(dg) => {
            // The octets before the payload: the headers, the ACK vector, the ACK of ACKs and, on a SYN, the
            // correlation identifier and the extension's flags and version (never the cookie hash).
            let head = match &dg.payload {
                udp::Payload::Source { data, .. } | udp::Payload::Fec { data, .. } => {
                    d.len() - data.len()
                }
                udp::Payload::None if dg.syn.is_some() => 52.min(d.len()),
                udp::Payload::None => d.len(),
            };
            let hex = hex(&d[..head.min(d.len())]);
            let data_len = match &dg.payload {
                udp::Payload::Source { data, .. } | udp::Payload::Fec { data, .. } => data.len(),
                udp::Payload::None => 0,
            };
            format!(
                "len {} snSourceAck {:#x} window {} flags {:#06x} data_len {data_len} head {hex}",
                d.len(),
                dg.header.sn_source_ack,
                dg.header.receive_window,
                dg.header.flags
            )
        }
        Err(e) => format!("len {} (not a version 1/2 datagram: {e})", d.len()),
    }
}

impl Mt {
    /// A driver that will open transports to `peer` (the server's UDP address).
    #[must_use]
    pub fn new(
        opts: MtOptions,
        trust: TrustPolicy,
        server_name: Option<String>,
        peer: SocketAddr,
        rng: SharedRng,
    ) -> Self {
        Self {
            opts,
            trust,
            server_name,
            peer,
            start: Instant::now(),
            transports: Vec::new(),
            report: Vec::new(),
            rng,
            seen_requests: Vec::new(),
        }
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn now_us(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_micros()).unwrap_or(u64::MAX)
    }

    fn note(&mut self, text: &str) {
        let t = self.now_ms();
        self.report.push(format!("t={t} {text}"));
    }

    /// Whether any transport still has work (so the caller keeps its short poll).
    #[must_use]
    pub fn busy(&self) -> bool {
        self.transports
            .iter()
            .any(|t| !matches!(t.stage, Stage::Done))
    }

    /// A one-line summary per transport for the console and `summary.txt`.
    #[must_use]
    pub fn summary(&self) -> Vec<String> {
        self.transports
            .iter()
            .map(|t| {
                format!(
                    "multitransport: request {} {:?} stage {} tunnel_open {} pdus {} dvc_pdus_in {} dvc_pdus_out {}",
                    t.request_id,
                    t.kind,
                    match t.stage {
                        Stage::Udp => "udp",
                        Stage::Handshake => "secure-handshake",
                        Stage::Created => "create-sent",
                        Stage::Open => "open",
                        Stage::Done => "done",
                    },
                    t.tunnel.is_open(),
                    t.tunnel_pdus,
                    t.dvc_rx,
                    t.dvc_tx
                )
            })
            .collect()
    }

    /// Accept a request the session reported and open its UDP socket.
    pub fn open(&mut self, session: &mut Session, request_id: u32) {
        if self.seen_requests.contains(&request_id) {
            return;
        }
        self.seen_requests.push(request_id);
        let Some(req) = session.multitransport_request(request_id) else {
            self.note(&format!("request {request_id}: not pending"));
            return;
        };
        let cookie = req.security_cookie;
        let protocol = req.requested_protocol;
        self.note(&format!(
            "initiate multitransport request: id {request_id} protocol {protocol:?}"
        ));
        let (tunnel, create) = match session.accept_multitransport(request_id) {
            Ok(x) => x,
            Err(e) => {
                self.note(&format!("accept: {e}"));
                return;
            }
        };
        let kind = tunnel.kind();
        match self.connect(kind, request_id, cookie.0) {
            Ok((sock, conn)) => {
                self.transports.push(Transport {
                    request_id,
                    kind,
                    sock,
                    udp: conn,
                    u2: None,
                    secure: None,
                    observed: None,
                    tunnel,
                    create,
                    stage: Stage::Udp,
                    stream: Vec::new(),
                    tunnel_pdus: 0,
                    dtls_pmtu: 0,
                    rx_count: 0,
                    dvc_rx: 0,
                    dvc_tx: 0,
                });
            }
            Err(e) => {
                self.note(&format!("udp socket: {e}"));
                let _ = session.finish_multitransport(request_id, false);
            }
        }
    }

    fn connect(
        &mut self,
        kind: TunnelKind,
        request_id: u32,
        cookie: [u8; 16],
    ) -> Result<(UdpSocket, udp::Connection), String> {
        let bind: SocketAddr = if self.peer.is_ipv4() {
            "0.0.0.0:0"
                .parse()
                .map_err(|_| "bind address".to_string())?
        } else {
            "[::]:0".parse().map_err(|_| "bind address".to_string())?
        };
        let sock = UdpSocket::bind(bind).map_err(|e| format!("bind: {}", e.kind()))?;
        sock.connect(self.peer)
            .map_err(|e| format!("connect: {}", e.kind()))?;
        sock.set_nonblocking(true)
            .map_err(|e| format!("nonblocking: {}", e.kind()))?;
        let sn = u32::from_be_bytes(self.rng.array::<4>().map_err(|e| e.kind().to_string())?);
        let mut cfg = udp::Config::client(sn & 0x7fff_ffff);
        cfg.mode = match kind {
            TunnelKind::Reliable => Mode::Reliable,
            TunnelKind::Lossy => Mode::Lossy,
        };
        cfg.max_version = self.opts.version;
        cfg.correlation_id = Some(self.opts.correlation_id);
        if self.opts.version == PROTOCOL_VERSION_3 {
            // MS-RDPEUDP 2.2.2.9: the SHA-256 of the security cookie of the Initiate Multitransport Request.
            cfg.cookie_hash = Some(udp::cookie_hash(&cookie));
        }
        let conn = udp::Connection::new(cfg).map_err(|e| format!("rdp-udp config: {e}"))?;
        self.note(&format!(
            "request {request_id}: udp socket to the server, mode {:?}, offered version {:#06x}",
            cfg_mode(kind),
            self.opts.version
        ));
        Ok((sock, conn))
    }

    /// One pass: receive, run timers, move events, send. Never blocks.
    pub fn service(&mut self, session: &mut Session, mut dvc: Option<&mut DvcChannel>) {
        let mut all = std::mem::take(&mut self.transports);
        for t in &mut all {
            self.pass(t, session, dvc.as_deref_mut());
        }
        self.transports = all;
    }

    #[allow(clippy::too_many_lines, clippy::similar_names)] // one pass in the order the data flows
    fn pass(&mut self, t: &mut Transport, session: &mut Session, mut dvc: Option<&mut DvcChannel>) {
        if matches!(t.stage, Stage::Done) {
            return;
        }
        let now_ms = self.now_ms();
        let now_us = self.now_us();
        // 1. datagrams in
        let mut buf = [0u8; 2048];
        for _ in 0..64 {
            match t.sock.recv(&mut buf) {
                Ok(n) => {
                    let d = &buf[..n];
                    let shape = if t.u2.is_some() {
                        format!("len {n}")
                    } else {
                        udp_shape(d)
                    };
                    self.note(&format!("request {} rx datagram {shape}", t.request_id));
                    t.rx_count += 1;
                    if self.opts.drop_rx.contains(&t.rx_count) {
                        self.note(&format!(
                            "request {} (--mt-drop-rx) datagram dropped",
                            t.request_id
                        ));
                        continue;
                    }
                    let r = if let Some(u2) = t.u2.as_mut() {
                        u2.handle_datagram(now_us, d)
                    } else {
                        t.udp.handle_datagram(now_ms, d)
                    };
                    if let Err(e) = r {
                        self.note(&format!("request {} datagram refused: {e}", t.request_id));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => {
                    self.note(&format!(
                        "request {} socket error: {}",
                        t.request_id,
                        e.kind()
                    ));
                    // Windows answers a datagram sent to a closed port with an ICMP error; keep going once.
                    break;
                }
            }
        }
        // 2. timers
        if t.udp.next_timeout().is_some_and(|d| d <= now_ms) {
            t.udp.handle_timeout(now_ms);
        }
        if let Some(u2) = t.u2.as_mut() {
            if u2.next_timeout().is_some_and(|d| d <= now_us) {
                u2.handle_timeout(now_us);
            }
        }
        if let Some(Secure::Dtls(c)) = t.secure.as_mut() {
            if c.next_deadline().is_some_and(|d| d <= now_ms) {
                if let Err(e) = c.handle_timeout(now_ms) {
                    self.note(&format!("request {} dtls timer: {e}", t.request_id));
                    t.stage = Stage::Done;
                }
            }
        }
        // 3. events from the transport
        let mut cipher_in: VecDeque<Vec<u8>> = VecDeque::new();
        loop {
            let ev = if let Some(u2) = t.u2.as_mut() {
                match u2.poll_event() {
                    Some(udp2::Event::Data(d)) => Some(udp::Event::Data(d)),
                    Some(udp2::Event::Closed(r)) => {
                        self.note(&format!("request {} udp2 closed: {r:?}", t.request_id));
                        t.stage = Stage::Done;
                        None
                    }
                    None => None,
                }
            } else {
                None
            };
            let ev = ev.or_else(|| t.udp.poll_event());
            let Some(ev) = ev else { break };
            match ev {
                udp::Event::Connected(n) => {
                    self.note(&format!(
                        "request {} rdp-udp connected: {}",
                        t.request_id,
                        mtu_lines(&n)
                    ));
                    self.on_connected(t, &n, session);
                }
                udp::Event::Data(d) => cipher_in.push_back(d),
                udp::Event::Closed(r) => {
                    self.note(&format!("request {} rdp-udp closed: {r:?}", t.request_id));
                    if !matches!(t.stage, Stage::Done) {
                        t.stage = Stage::Done;
                        let _ = session.finish_multitransport(t.request_id, t.tunnel.is_open());
                    }
                }
            }
        }
        // 4. secure channel
        while let Some(d) = cipher_in.pop_front() {
            self.secure_in(t, &d, session, now_ms, dvc.as_deref_mut());
        }
        // What the dynamic channel manager routed to this tunnel since the last pass.
        if let Some(dvc) = dvc {
            if t.tunnel.is_open() {
                let tt = t.tunnel.kind().tunnel_type();
                for o in dvc.take_tunnel_outbound() {
                    if o.route == Route::Tunnel(tt) {
                        match t.tunnel.encode_data(&o.pdu) {
                            Ok(pdu) => {
                                t.dvc_tx += 1;
                                self.send_plain(t, &pdu);
                            }
                            Err(e) => self.note(&format!("tunnel data refused: {e}")),
                        }
                    }
                }
            }
        }
        self.secure_out(t);
        // 5. datagrams out
        while let Some(d) = t.udp.poll_transmit(now_ms) {
            let shape = udp_shape(&d);
            self.note(&format!("request {} tx datagram {shape}", t.request_id));
            self.send_datagram(t, &d);
        }
        if let Some(u2) = t.u2.as_mut() {
            let mut out = Vec::new();
            while let Some(d) = u2.poll_transmit(now_us) {
                out.push(d);
            }
            for d in out {
                self.note(&format!(
                    "request {} tx udp2 datagram len {}",
                    t.request_id,
                    d.len()
                ));
                self.send_datagram(t, &d);
            }
        }
    }

    fn send_datagram(&mut self, t: &Transport, d: &[u8]) {
        if let Err(e) = t.sock.send(d) {
            if e.kind() != std::io::ErrorKind::WouldBlock {
                self.note(&format!("request {} send: {}", t.request_id, e.kind()));
            }
        }
    }

    fn on_connected(&mut self, t: &mut Transport, n: &udp::Negotiated, session: &mut Session) {
        if n.version == PROTOCOL_VERSION_3 {
            let mtu = n.up_mtu.min(n.down_mtu);
            match udp2::Connection::new(udp2::Config::new(mtu)) {
                Ok(c) => t.u2 = Some(c),
                Err(e) => {
                    self.note(&format!("udp2 start: {e}"));
                    t.stage = Stage::Done;
                    let _ = session.finish_multitransport(t.request_id, false);
                    return;
                }
            }
        }
        if self.opts.udp_only {
            self.note(&format!(
                "request {} stopping after the RDP-UDP handshake (--mt-udp-only)",
                t.request_id
            ));
            t.stage = Stage::Done;
            let _ = session.finish_multitransport(t.request_id, false);
            return;
        }
        t.stage = Stage::Handshake;
        let (auth, observed) = PinAuthenticator::new(self.trust.clone());
        t.observed = Some(observed);
        let rng: Box<dyn tlskit::tls::Random + Send> = Box::new(self.rng.clone());
        let started: Result<Secure, String> = match t.kind {
            TunnelKind::Reliable => {
                let mut b = tlskit::tls::ConfigBuilder::default();
                b.server_name.clone_from(&self.server_name);
                b.floor = tlskit::tls::ProtocolVersion::Tls12;
                if self.opts.tls12_only {
                    b.ceiling = tlskit::tls::ProtocolVersion::Tls12;
                    b.cipher_suites.retain(|c| c >> 8 != 0x13);
                }
                b.build()
                    .map_err(|e| format!("TLS configuration: {e:?}"))
                    .and_then(|cfg| {
                        tlskit::tls::Client::new_at(cfg, rng, auth, 0)
                            .map_err(|e| format!("TLS start: {e}"))
                    })
                    .map(|c| Secure::Tls(Box::new(c)))
            }
            TunnelKind::Lossy => {
                let pmtu = match t.u2.as_ref() {
                    Some(u2) => u2.max_data_len(),
                    None => t.udp.max_payload(),
                };
                t.dtls_pmtu = pmtu;
                let mut cfg = dtls::Config::default();
                cfg.tls.server_name.clone_from(&self.server_name);
                cfg.pmtu = pmtu;
                // A fixed size: the RDP-UDP payload is what it is, and the engine's back-off would only shrink it.
                cfg.min_pmtu = pmtu;
                dtls::Client::new(cfg, Box::new(self.rng.clone()), auth, self.now_ms())
                    .map_err(|e| format!("DTLS start: {e}"))
                    .map(|c| Secure::Dtls(Box::new(c)))
            }
        };
        match started {
            Ok(s) => {
                self.note(&format!(
                    "request {} {} handshake started (datagram size {})",
                    t.request_id,
                    match t.kind {
                        TunnelKind::Reliable => "TLS",
                        TunnelKind::Lossy => "DTLS 1.2",
                    },
                    t.dtls_pmtu
                ));
                t.secure = Some(s);
            }
            Err(e) => {
                self.note(&format!("request {}: {e}", t.request_id));
                t.stage = Stage::Done;
                let _ = session.finish_multitransport(t.request_id, false);
            }
        }
    }

    /// Ciphertext that arrived through RDP-UDP.
    #[allow(clippy::too_many_lines)] // the two engines and the tunnel framing, in the order the data flows
    fn secure_in(
        &mut self,
        t: &mut Transport,
        d: &[u8],
        session: &mut Session,
        now_ms: u64,
        mut dvc: Option<&mut DvcChannel>,
    ) {
        let mut plain: Vec<Vec<u8>> = Vec::new();
        let mut failed: Option<String> = None;
        let mut established = false;
        match t.secure.as_mut() {
            Some(Secure::Tls(c)) => {
                self.report.push(format!(
                    "t={now_ms} request {} tls rx {} octets {}",
                    t.request_id,
                    d.len(),
                    record_shape(d)
                ));
                if let Err(e) = c.handle_input(d) {
                    failed = Some(format!("TLS: {e}"));
                }
                while let Some(ev) = c.poll_event() {
                    match ev {
                        tlskit::tls::Event::HandshakeComplete => established = true,
                        tlskit::tls::Event::ApplicationData(a) => plain.push(a),
                        tlskit::tls::Event::AlertReceived(a) => {
                            failed = Some(format!("the server sent the TLS alert {a:?}"));
                        }
                        _ => {}
                    }
                }
            }
            Some(Secure::Dtls(c)) => {
                self.report.push(format!(
                    "t={now_ms} request {} dtls rx datagram {}",
                    t.request_id,
                    record_shape(d)
                ));
                if let Err(e) = c.handle_datagram(now_ms, d) {
                    failed = Some(format!("DTLS: {e}"));
                }
                while let Some(ev) = c.poll_event() {
                    match ev {
                        dtls::Event::HandshakeComplete => established = true,
                        dtls::Event::ApplicationData(a) => plain.push(a),
                        dtls::Event::Alert(a) => {
                            failed = Some(format!("the server sent the DTLS alert {a:?}"));
                        }
                        dtls::Event::Closed => failed = Some("DTLS closed by the peer".into()),
                        // A newer `tlskit` may report more; what this tool does not know ends the tunnel.
                        _ => {
                            failed = Some(
                                "the DTLS engine reported an event this tool does not know".into(),
                            );
                        }
                    }
                }
            }
            None => {}
        }
        if let Some(obs) = t.observed.as_ref() {
            let o = obs.borrow();
            if let (Some(leaf), true) = (o.leaf(), established) {
                self.report.push(format!(
                    "t={now_ms} request {} secure-channel server certificate sha256 {}",
                    t.request_id,
                    leaf.colon_hex()
                ));
            }
            if let Some(r) = o.refusal {
                failed.get_or_insert_with(|| format!("the server certificate was refused: {r}"));
                if let Some(leaf) = o.leaf() {
                    self.report.push(format!(
                        "t={now_ms} request {} secure-channel server certificate sha256 {}",
                        t.request_id,
                        leaf.colon_hex()
                    ));
                }
            }
        }
        if established {
            let what = match t.secure.as_ref() {
                Some(Secure::Tls(c)) => format!(
                    "TLS version {:?} suite {:#06x}",
                    c.version(),
                    c.cipher_suite().unwrap_or(0)
                ),
                Some(Secure::Dtls(c)) => format!("DTLS suite {:?}", c.cipher_suite()),
                None => String::new(),
            };
            self.note(&format!(
                "request {} handshake complete: {what}",
                t.request_id
            ));
            self.send_plain(t, &t.create.clone());
            self.note(&format!(
                "request {} tunnel create request sent ({})",
                t.request_id,
                pdu_shape(&t.create)
            ));
            t.stage = Stage::Created;
        }
        for p in plain {
            match t.kind {
                TunnelKind::Lossy => self.tunnel_in(t, &p, session, now_ms, dvc.as_deref_mut()),
                TunnelKind::Reliable => {
                    t.stream.extend_from_slice(&p);
                    while t.stream.len() >= 4 {
                        let total = usize::from(t.stream[3])
                            + usize::from(u16::from_le_bytes([t.stream[1], t.stream[2]]));
                        if total < 4 || t.stream.len() < total {
                            break;
                        }
                        let pdu: Vec<u8> = t.stream.drain(..total).collect();
                        self.tunnel_in(t, &pdu, session, now_ms, dvc.as_deref_mut());
                    }
                }
            }
        }
        if let Some(e) = failed {
            self.note(&format!("request {}: {e}", t.request_id));
            t.stage = Stage::Done;
            let _ = session.finish_multitransport(t.request_id, false);
        }
    }

    #[allow(clippy::too_many_lines)] // one arm per tunnel event
    fn tunnel_in(
        &mut self,
        t: &mut Transport,
        pdu: &[u8],
        session: &mut Session,
        now_ms: u64,
        mut dvc: Option<&mut DvcChannel>,
    ) {
        t.tunnel_pdus += 1;
        self.report.push(format!(
            "t={now_ms} request {} tunnel rx {}",
            t.request_id,
            pdu_shape(pdu)
        ));
        match session.handle_tunnel_datagram(&mut t.tunnel, pdu) {
            Ok(out) => {
                for ev in out.events {
                    match ev {
                        TunnelEvent::Opened => {
                            self.note(&format!("request {} tunnel opened", t.request_id));
                            t.stage = Stage::Open;
                            if let Some(dvc) = dvc.as_deref_mut() {
                                let r = dvc
                                    .manager_mut()
                                    .tunnel_ready(t.tunnel.kind().tunnel_type());
                                self.note(&format!(
                                    "request {} dynamic channel manager told the tunnel is ready: {}",
                                    t.request_id,
                                    r.map_or_else(|e| format!("refused ({e})"), |()| "ok".into())
                                ));
                            }
                            if let Err(e) = session.finish_multitransport(t.request_id, true) {
                                self.note(&format!("finish: {e}"));
                            }
                        }
                        TunnelEvent::Rejected { hr_response } => {
                            self.note(&format!(
                                "request {} tunnel rejected: HrResponse {hr_response:#010x}",
                                t.request_id
                            ));
                            t.stage = Stage::Done;
                            let _ = session.finish_multitransport(t.request_id, false);
                        }
                        TunnelEvent::Data(d) => {
                            let header = d.first().map_or(0, |b| *b);
                            // A create request carries a channel name, which is no secret; data carries payload,
                            // which is not shown.
                            if header >> 4 == 1 {
                                let width = [1usize, 2, 4, 4][usize::from(header & 3)];
                                let name: String = d
                                    .get(1 + width..)
                                    .unwrap_or(&[])
                                    .iter()
                                    .take_while(|b| **b != 0)
                                    .map(|b| char::from(*b))
                                    .collect();
                                self.note(&format!(
                                    "request {} dynamic channel create request on the tunnel: priority {} name {name}",
                                    t.request_id,
                                    (header >> 2) & 3
                                ));
                            }
                            let mut handled = String::from("no dynamic channel manager");
                            if let Some(dvc) = dvc.as_deref_mut() {
                                let tt = t.tunnel.kind().tunnel_type();
                                handled = match dvc
                                    .manager_mut()
                                    .handle_routed(Route::Tunnel(tt), &d)
                                {
                                    Ok(out) => {
                                        let (mut tun, mut stat) = (0, 0);
                                        for o in out {
                                            match o.route {
                                                Route::Tunnel(_) => {
                                                    if let Ok(w) = t.tunnel.encode_data(&o.pdu) {
                                                        self.send_plain(t, &w);
                                                        tun += 1;
                                                    }
                                                }
                                                Route::Static => stat += 1,
                                            }
                                        }
                                        format!(
                                            "handled, {tun} replies on the tunnel, {stat} for the static channel"
                                        )
                                    }
                                    Err(e) => format!("refused: {e}"),
                                };
                            }
                            t.dvc_rx += 1;
                            self.note(&format!(
                                "request {} tunnel data for the dynamic channels: {} octets, first octet {header:#04x}: {handled}",
                                t.request_id,
                                d.len()
                            ));
                        }
                        TunnelEvent::NetworkCharacteristics(f) => {
                            self.note(&format!(
                                "request {} network characteristics result {f:?}",
                                t.request_id
                            ));
                        }
                    }
                }
                for r in out.replies {
                    self.note(&format!(
                        "request {} tunnel reply {}",
                        t.request_id,
                        pdu_shape(&r)
                    ));
                    self.send_plain(t, &r);
                }
            }
            Err(e) => self.note(&format!("request {} tunnel PDU refused: {e}", t.request_id)),
        }
    }

    fn send_plain(&mut self, t: &mut Transport, data: &[u8]) {
        let r = match t.secure.as_mut() {
            Some(Secure::Tls(c)) => c.send_application_data(data).map_err(|e| e.to_string()),
            Some(Secure::Dtls(c)) => c.send_application_data(data).map_err(|e| e.to_string()),
            None => Err("no secure channel".into()),
        };
        if let Err(e) = r {
            self.note(&format!("request {} secure send: {e}", t.request_id));
        }
        self.secure_out(t);
    }

    /// Ciphertext the secure channel produced goes into RDP-UDP.
    fn secure_out(&mut self, t: &mut Transport) {
        let mut chunks: Vec<Vec<u8>> = Vec::new();
        match t.secure.as_mut() {
            Some(Secure::Tls(c)) => {
                let o = c.take_output();
                if !o.is_empty() {
                    chunks.push(o);
                }
            }
            Some(Secure::Dtls(c)) => chunks = c.take_datagrams(),
            None => {}
        }
        for c in chunks {
            self.report.push(format!(
                "t={} request {} {} tx {} octets {}",
                self.now_ms(),
                t.request_id,
                if t.kind == TunnelKind::Lossy {
                    "dtls"
                } else {
                    "tls"
                },
                c.len(),
                record_shape(&c)
            ));
            let limit = match t.u2.as_ref() {
                Some(u2) => u2.max_data_len(),
                None => usize::MAX,
            };
            let r = if let Some(u2) = t.u2.as_mut() {
                // One datagram per send: the reliable tunnel's stream is cut to what fits.
                let mut res = Ok(());
                if t.kind == TunnelKind::Reliable {
                    for piece in c.chunks(limit) {
                        res = u2.send(piece);
                        if res.is_err() {
                            break;
                        }
                    }
                } else {
                    res = u2.send(&c);
                }
                res
            } else {
                t.udp.send(&c)
            };
            if let Err(e) = r {
                self.note(&format!(
                    "request {} rdp-udp send refused: {e}",
                    t.request_id
                ));
            }
        }
    }

    /// Close the transports.
    pub fn close(&mut self) {
        for t in &mut self.transports {
            t.udp.close();
            if let Some(u2) = t.u2.as_mut() {
                u2.close();
            }
        }
    }
}

fn cfg_mode(kind: TunnelKind) -> Mode {
    match kind {
        TunnelKind::Reliable => Mode::Reliable,
        TunnelKind::Lossy => Mode::Lossy,
    }
}

/// Lower-case hexadecimal of `bytes`.
fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// TLS and DTLS record headers in `d`, for the report: content type, version word and length of each record,
/// never a body octet. A DTLS record has 13 header octets, a TLS record 5.
fn record_shape(d: &[u8]) -> String {
    let mut out = String::new();
    let dtls_like = d.len() >= 13 && (d[1] == 0xfe || d[1] == 0xff) && d[0] >= 20 && d[0] <= 25;
    let mut i = 0;
    let mut n = 0;
    while i + 5 <= d.len() && n < 6 {
        let (hdr, len, ver) = if dtls_like {
            if i + 13 > d.len() {
                break;
            }
            (
                13,
                usize::from(u16::from_be_bytes([d[i + 11], d[i + 12]])),
                u16::from_be_bytes([d[i + 1], d[i + 2]]),
            )
        } else {
            (
                5,
                usize::from(u16::from_be_bytes([d[i + 3], d[i + 4]])),
                u16::from_be_bytes([d[i + 1], d[i + 2]]),
            )
        };
        let _ = write!(out, "[type {} ver {ver:#06x} len {len}]", d[i]);
        i += hdr + len;
        n += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tls_record_header_is_summarised_without_its_body() {
        // application_data, TLS 1.2, 3 octets of body.
        let d = [23, 3, 3, 0, 3, 0xaa, 0xbb, 0xcc];
        assert_eq!(record_shape(&d), "[type 23 ver 0x0303 len 3]");
    }

    #[test]
    fn a_dtls_record_header_is_summarised_with_its_13_octets() {
        // handshake, DTLS 1.2 (0xfefd), epoch 0, sequence 1, length 2.
        let mut d = vec![22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2];
        d.extend_from_slice(&[9, 9]);
        assert_eq!(record_shape(&d), "[type 22 ver 0xfefd len 2]");
    }

    #[test]
    fn a_tunnel_header_is_read_as_action_flags_and_lengths() {
        // The shape of MS-RDPEMT 4.1's create request header: action 0, PayloadLength 24, HeaderLength 4.
        let d = [0x00, 0x18, 0x00, 0x04];
        assert_eq!(
            pdu_shape(&d),
            "action 0 flags 0 payload_len 24 header_len 4"
        );
        assert_eq!(pdu_shape(&d[..2]), "short pdu 2 octets");
    }

    #[test]
    fn the_correlation_identifier_is_valid_for_the_syn() {
        let rng = SharedRng::os();
        let o = MtOptions::new(FLAG_UDPFECR, 3, &rng).unwrap();
        assert!(udp::correlation_id_is_valid(&o.correlation_id));
    }
}
