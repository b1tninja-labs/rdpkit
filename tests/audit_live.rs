//! Tests written for the mutants of the live-run changes (`docs/notes/robustness-7.md`) that the existing suites and
//! `tests/robustness_7.rs` let survive; each names the mutant it was written for. The tunnel rig of
//! `tests/server_channel_host.rs` is copied into `mod tun`.

#![allow(
    clippy::too_many_lines,
    clippy::doc_markdown,
    clippy::similar_names,
    unused_imports,
    dead_code,
    clippy::many_single_char_names,
    clippy::useless_vec
)]

use rdpkit::dvc::{
    CapsRequest, DvcPdu, Sender, SoftSyncChannelList, TUNNELTYPE_UDPFECL, TUNNELTYPE_UDPFECR,
};
use rdpkit::dvc_manager::{DvcHandler, DvcLimits, DvcManager, StaticChunk};
use rdpkit::dvc_server::{DvcServerHandler, DvcServerLimits, DvcServerManager};

struct Quiet;

impl DvcServerHandler for Quiet {
    fn message(&mut self, _channel_id: u32, _data: &[u8]) -> Vec<Vec<u8>> {
        Vec::new()
    }
    fn chunk(&mut self, _channel_id: u32, _chunk: &StaticChunk<'_>) -> Vec<Vec<u8>> {
        Vec::new()
    }
    fn close(&mut self, _channel_id: u32) {}
}

struct ClientQuiet;

impl DvcHandler for ClientQuiet {
    fn open(&mut self, _channel_id: u32, _priority: u8) -> bool {
        true
    }
    fn message(&mut self, _channel_id: u32, _data: &[u8]) -> Vec<Vec<u8>> {
        Vec::new()
    }
    fn chunk(&mut self, _channel_id: u32, _chunk: &StaticChunk<'_>) -> Vec<Vec<u8>> {
        Vec::new()
    }
    fn closed(&mut self, _channel_id: u32) {}
}

fn shuttle(server: &mut DvcServerManager, client: &mut DvcManager, mut to_client: Vec<Vec<u8>>) {
    for _ in 0..32 {
        let mut to_server = Vec::new();
        for m in to_client.drain(..) {
            to_server.extend(client.handle(&m).expect("client"));
        }
        if to_server.is_empty() {
            return;
        }
        for m in to_server {
            to_client.extend(server.handle(&m).expect("server"));
        }
        if to_client.is_empty() {
            return;
        }
    }
}

/// Mutant `dvc_server.rs: .any(|c| c.tunnelled && ..)` -> `.all(..)`: the refusal of a soft-sync request that names
/// a tunnelled static channel on the lossy tunnel must hold when the manager also has an ordinary channel, and an
/// ordinary channel alone on the lossy tunnel stays allowed.
#[test]
fn the_lossy_tunnel_refusal_names_only_the_tunnelled_static_channels() {
    let mut server = DvcServerManager::new(DvcServerLimits::default());
    let mut client = DvcManager::new(DvcLimits::default());
    client.register(b"echo", Box::new(ClientQuiet)).unwrap();
    client
        .register_static_channel(b"rdpsnd", Box::new(ClientQuiet))
        .unwrap();
    client.enable_static_channel_tunnelling();
    server.enable_static_channel_tunnelling();
    let req = server.start().unwrap();
    shuttle(&mut server, &mut client, vec![req]);
    let (plain, out) = server.create_channel(b"echo", 0, Box::new(Quiet)).unwrap();
    shuttle(&mut server, &mut client, out);
    let (stat, out) = server
        .create_static_channel(b"rdpsnd", Box::new(Quiet))
        .unwrap();
    shuttle(&mut server, &mut client, out);
    server.tunnel_ready(TUNNELTYPE_UDPFECL).unwrap();
    server.tunnel_ready(TUNNELTYPE_UDPFECR).unwrap();
    let list = |t: u32, ids: Vec<u32>| SoftSyncChannelList {
        tunnel_type: t,
        dvc_ids: ids,
    };
    assert!(
        server
            .soft_sync_request(vec![list(TUNNELTYPE_UDPFECL, vec![stat, plain])])
            .is_err()
    );
    assert!(
        server
            .soft_sync_request(vec![list(TUNNELTYPE_UDPFECL, vec![stat])])
            .is_err()
    );
    assert!(!server.is_dead());
    assert!(
        server
            .soft_sync_request(vec![list(TUNNELTYPE_UDPFECL, vec![plain])])
            .is_ok()
    );
}

use rdpkit::bulk::Rdp6BitOrder;
use rdpkit::caps::CapabilitySet as Cap;
use rdpkit::gcc::{ClientBlock, ConferenceCreateRequest};
use rdpkit::info::{INFO_COMPRESSION, INFO_COMPRESSION_TYPE_SHIFT, Password};
use rdpkit::mcs::ConnectInitial;
use rdpkit::server_session::{
    MeasureKind, PROTOCOL_SSL, ServerConfig, ServerEvent, ServerSession, ServerState,
};
use rdpkit::session::{
    Config, Event as CliEvent, Session, State, client_info, default_capabilities,
};
use rdpkit::x224::{ConnectionRequest, NegReq};

fn hx(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).expect("hex")).expect("nibble"))
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

fn r7_initial_dump() -> Vec<u8> {
    hx("03 00 01 a0 02 f0 80 7f 65 82 01 94 04 01 01 04
         01 01 01 01 ff 30 19 02 01 22 02 01 02 02 01 00
         02 01 01 02 01 00 02 01 01 02 02 ff ff 02 01 02
         30 19 02 01 01 02 01 01 02 01 01 02 01 01 02 01
         00 02 01 01 02 02 04 20 02 01 02 30 1c 02 02 ff
         ff 02 02 fc 17 02 02 ff ff 02 01 01 02 01 00 02
         01 01 02 02 ff ff 02 01 02 04 82 01 33 00 05 00
         14 7c 00 01 81 2a 00 08 00 10 00 01 c0 00 44 75
         63 61 81 1c 01 c0 d8 00 04 00 08 00 00 05 00 04
         01 ca 03 aa 09 04 00 00 ce 0e 00 00 45 00 4c 00
         54 00 4f 00 4e 00 53 00 2d 00 44 00 45 00 56 00
         32 00 00 00 00 00 00 00 00 00 00 00 04 00 00 00
         00 00 00 00 0c 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 01 ca 01 00 00 00 00 00
         18 00 07 00 01 00 36 00 39 00 37 00 31 00 32 00
         2d 00 37 00 38 00 33 00 2d 00 30 00 33 00 35 00
         37 00 39 00 37 00 34 00 2d 00 34 00 32 00 37 00
         31 00 34 00 00 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 00 00 00 00 04 c0 0c 00
         0d 00 00 00 00 00 00 00 02 c0 0c 00 1b 00 00 00
         00 00 00 00 03 c0 2c 00 03 00 00 00 72 64 70 64
         72 00 00 00 00 00 80 80 63 6c 69 70 72 64 72 00
         00 00 a0 c0 72 64 70 73 6e 64 00 00 00 00 00 c0")
}

thread_local! { static STRIP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }

fn r7_caps(w: u16, h: u16, chunk: Option<u32>, flags: u32) -> Vec<Cap> {
    let mut caps = default_capabilities(w, h);
    if STRIP.with(std::cell::Cell::get) {
        caps.retain(|c| !matches!(c, Cap::Bitmap(_)));
    }
    for c in &mut caps {
        if let Cap::VirtualChannel(v) = c {
            v.flags = flags;
            v.vc_chunk_size = chunk;
        }
    }
    caps
}

/// A client `Session` against a `ServerSession`, TLS stub, three static channels (`rdpdr` without
/// `CHANNEL_OPTION_SHOW_PROTOCOL`, `cliprdr` with it, `rdpsnd` without).
struct Pair {
    client: Session,
    server: ServerSession,
    server_events: Vec<ServerEvent>,
    client_events: Vec<CliEvent>,
}

impl Pair {
    fn new_without_bitmap() -> Self {
        STRIP.with(|s| s.set(true));
        let p = Self::new(None, (1024, 768), Some(1600));
        STRIP.with(|s| s.set(false));
        p
    }

    fn new(compression: Option<u8>, desktop: (u16, u16), chunk: Option<u32>) -> Self {
        let initial = ConnectInitial::decode(&r7_initial_dump()).expect("initial");
        let mut config = Config {
            connection_request: ConnectionRequest {
                src_ref: 0,
                routing: b"Cookie: mstshash=eltons\r\n".to_vec(),
                neg_req: Some(NegReq {
                    flags: 0,
                    requested_protocols: PROTOCOL_SSL,
                }),
                correlation_id: None,
            },
            connect_initial: initial,
            capabilities: Vec::new(),
            source_descriptor: b"MSTSC\0".to_vec(),
        };
        let mut req =
            ConferenceCreateRequest::decode(&config.connect_initial.user_data).expect("gcc");
        for b in &mut req.blocks {
            if let ClientBlock::Core(c) = b {
                c.optional.early_capability_flags = Some(1);
            }
        }
        req.blocks.push(ClientBlock::MessageChannel);
        for b in &mut req.blocks {
            if let ClientBlock::Network(n) = b {
                for c in &mut n.channels {
                    if &c.name[..6] == b"rdpsnd" {
                        c.options |= 0x0040_0000;
                    }
                }
            }
        }
        config.connect_initial.user_data = req.encode().expect("gcc encode");
        let mut client = Session::new(config).expect("client");
        let mut info = client_info("DOM", "alice", Password::new("hunter2-DISTINCT"));
        if let Some(t) = compression {
            info.flags |= INFO_COMPRESSION | (u32::from(t) << INFO_COMPRESSION_TYPE_SHIFT);
        }
        client.set_client_info(info).expect("info");
        client.set_rdp6_bit_order(Rdp6BitOrder::MsbFirst);
        let mut server = ServerSession::new(ServerConfig {
            capabilities: r7_caps(
                desktop.0,
                desktop.1,
                chunk,
                if compression.is_some() { 2 } else { 0 },
            ),
            message_channel: true,
            ..ServerConfig::default()
        })
        .expect("server");
        server.set_compression(compression.is_some());
        server.set_rdp6_bit_order(Rdp6BitOrder::MsbFirst);
        Self {
            client,
            server,
            server_events: Vec::new(),
            client_events: Vec::new(),
        }
    }

    /// Octets both ways until quiet; the security upgrade is taken as done when both ends wait for it.
    fn settle(&mut self) {
        for _ in 0..400 {
            let mut moved = false;
            while let Some(p) = self.client.poll_transmit() {
                moved = true;
                let _ = self.server.feed(&p);
            }
            while let Some(p) = self.server.poll_transmit() {
                moved = true;
                let _ = self.client.feed(&p);
            }
            while let Some(e) = self.client.poll_event() {
                moved = true;
                self.client_events.push(e);
            }
            while let Some(e) = self.server.poll_event() {
                moved = true;
                self.server_events.push(e);
            }
            if moved {
                continue;
            }
            if self.client.state() == State::AwaitSecurityUpgrade
                && self.server.state() == ServerState::AwaitSecurityUpgrade
            {
                let _ = self.client.security_upgrade_done();
                let _ = self.server.security_upgrade_done();
                continue;
            }
            break;
        }
    }

    fn active(compression: Option<u8>, desktop: (u16, u16), chunk: Option<u32>) -> Self {
        let mut p = Self::new(compression, desktop, chunk);
        p.settle();
        p
    }
}

use std::cell::RefCell;
use std::rc::Rc;

use rdpkit::channel_host::{
    CLIPRDR_CHANNEL_OPTIONS, ChannelEndpoint, ChannelHost, DEFAULT_CHANNEL_OPTIONS, DvcChannel,
    EndpointError,
};
use rdpkit::egfx::{self, CAPS_FLAG_SMALL_CACHE, CapSet};
use rdpkit::egfx_client::{EgfxClient, EgfxConfig};
use rdpkit::fastpath::{MAX_PDU_LENGTH, OutputPdu};
use rdpkit::info::{Mac, SEC_ENCRYPT, SecurityHeader};
use rdpkit::security::{EncryptionMethod, EncryptionPolicy, Role, SecurityContext};

// ---- fastpath: OutputPdu::protect ----------------------------------------------------------------------------------

fn pair_of(m: EncryptionMethod) -> (SecurityContext, SecurityContext) {
    let (cr, sr) = ([5u8; 32], [6u8; 32]);
    (
        SecurityContext::new(Role::Server, m, &cr, &sr).unwrap(),
        SecurityContext::new(Role::Client, m, &cr, &sr).unwrap(),
    )
}

fn open(rx: &mut SecurityContext, pdu: &[u8], fips: bool) -> Vec<u8> {
    let (p, used) = OutputPdu::decode(pdu, fips).unwrap();
    assert_eq!(used, pdu.len());
    let sig = p.security.signature.unwrap();
    let mut wire = Vec::new();
    let mac = match p.security.fips {
        Some(f) => Mac::Fips {
            version: f.version,
            pad_len: f.pad_len,
            data_signature: sig,
        },
        None => Mac::NonFips(sig),
    };
    SecurityHeader {
        flags: SEC_ENCRYPT,
        flags_hi: 0,
        mac,
    }
    .encode_into(&mut wire);
    wire.extend_from_slice(&p.updates);
    rx.unprotect_expecting(&wire, EncryptionPolicy::Required)
        .unwrap()
        .1
}

/// Mutants of `OutputPdu::protect` / `protection_overhead` (`fastpath.rs`): the overhead is 8 octets of signature, and
/// for FIPS 4 more of `fipsInformation` and up to 7 of padding; the largest array that fits one PDU of
/// `MAX_PDU_LENGTH` octets is `MAX_PDU_LENGTH - 3 - overhead` (the header octet, two length octets); one more is
/// refused before the cipher moves.
#[test]
fn protect_fills_the_largest_pdu_exactly_and_refuses_one_octet_more_without_moving_the_cipher() {
    for (m, over) in [
        (EncryptionMethod::Bit40, 8usize),
        (EncryptionMethod::Bit56, 8),
        (EncryptionMethod::Bit128, 8),
        (EncryptionMethod::Fips, 19),
    ] {
        assert_eq!(OutputPdu::protection_overhead(m), over, "{m:?}");
        let fips = m == EncryptionMethod::Fips;
        let (mut tx, mut rx) = pair_of(m);
        let max = MAX_PDU_LENGTH - 3 - over;
        let big = vec![0x37u8; max];
        let pdu = OutputPdu::protect(&mut tx, &big).unwrap();
        assert_eq!(pdu.len(), MAX_PDU_LENGTH, "{m:?}");
        assert_eq!(open(&mut rx, &pdu, fips), big);
        // One octet more: refused, and the cipher has not moved (the next PDU opens at the peer).
        assert!(
            matches!(
                OutputPdu::protect(&mut tx, &vec![1u8; max + 1]),
                Err(rdpkit::Error::TooLong(_))
            ),
            "{m:?}"
        );
        let small = OutputPdu::protect(&mut tx, b"after the refusal").unwrap();
        assert_eq!(open(&mut rx, &small, fips), b"after the refusal".to_vec());
    }
}

// ---- channel_host ----------------------------------------------------------------------------------------------------

/// Mutant `CLIPRDR_CHANNEL_OPTIONS = DEFAULT | 0x0020_0000` -> `&`.
#[test]
fn the_clipboard_options_are_the_default_ones_plus_show_protocol() {
    assert_eq!(DEFAULT_CHANNEL_OPTIONS, 0xC000_0000);
    assert_eq!(CLIPRDR_CHANNEL_OPTIONS, 0xC020_0000);
}

struct Says(Vec<Vec<u8>>);

impl ChannelEndpoint for Says {
    fn start(&mut self, _now_ms: u64) -> Result<Vec<Vec<u8>>, EndpointError> {
        Ok(std::mem::take(&mut self.0))
    }
    fn receive(&mut self, _now_ms: u64, _m: &[u8]) -> Result<Vec<Vec<u8>>, EndpointError> {
        Ok(Vec::new())
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }
}

fn gfx_host() -> ChannelHost {
    let mut host = ChannelHost::new();
    let mut m = DvcManager::new(DvcLimits::default());
    let g = EgfxClient::new(EgfxConfig::new(vec![CapSet::V81(CAPS_FLAG_SMALL_CACHE)]).unwrap());
    m.register(egfx::CHANNEL_NAME, g.handler()).unwrap();
    host.attach("drdynvc", Box::new(DvcChannel::new(m)))
        .unwrap();
    host
}

/// Run a pair with `host` on the client until quiet, handing the client's events to the host.
fn run_with_host(p: &mut Pair, host: &mut ChannelHost) {
    for _ in 0..400 {
        let mut moved = false;
        while let Some(pk) = p.client.poll_transmit() {
            moved = true;
            let _ = p.server.feed(&pk);
        }
        while let Some(pk) = p.server.poll_transmit() {
            moved = true;
            let _ = p.client.feed(&pk);
        }
        while let Some(e) = p.client.poll_event() {
            moved = true;
            let _ = host.handle_event(&mut p.client, 0, &e);
        }
        while let Some(e) = p.server.poll_event() {
            moved = true;
            p.server_events.push(e);
        }
        if moved {
            continue;
        }
        if p.client.state() == State::AwaitSecurityUpgrade
            && p.server.state() == ServerState::AwaitSecurityUpgrade
        {
            let _ = p.client.security_upgrade_done();
            let _ = p.server.security_upgrade_done();
            continue;
        }
        break;
    }
}

/// Mutants of `ChannelHost::configure` / `early_capability_flags`: a host that holds the graphics handler answers the
/// server's network characteristics detection (it asked for it with 0x0080, which 0x0100 requires), and one that does
/// not leaves it unanswered.
#[test]
fn a_host_with_the_graphics_handler_answers_the_autodetect_requests_and_one_without_does_not() {
    for (with_gfx, answered) in [(true, true), (false, false)] {
        let mut p = Pair::new(None, (1024, 768), Some(1600));
        let mut host = if with_gfx {
            gfx_host()
        } else {
            let mut h = ChannelHost::new();
            h.attach(
                "drdynvc",
                Box::new(DvcChannel::new(DvcManager::new(DvcLimits::default()))),
            )
            .unwrap();
            h
        };
        host.configure(&mut p.client).unwrap();
        assert_eq!(
            host.early_capability_flags(),
            if with_gfx { 0x0180 } else { 0 }
        );
        run_with_host(&mut p, &mut host);
        assert_eq!(p.server.state(), ServerState::Active);
        p.server_events.clear();
        p.server.autodetect_rtt(MeasureKind::Continuous).unwrap();
        run_with_host(&mut p, &mut host);
        let got = p
            .server_events
            .iter()
            .filter(|e| matches!(e, ServerEvent::AutoDetectResponse(_)))
            .count();
        assert_eq!(got > 0, answered, "gfx {with_gfx}");
    }
}

/// Mutants of `ChannelHost::set_send_tap`, `Debug`: the tap sees each message with its channel name just before it is
/// sent, in order.
#[test]
fn the_send_tap_sees_every_message_in_order_with_its_channel() {
    let mut p = Pair::new(None, (1024, 768), Some(1600));
    let mut host = ChannelHost::new();
    host.attach(
        "rdpsnd",
        Box::new(Says(vec![b"a".to_vec(), vec![7; 3000], b"c".to_vec()])),
    )
    .unwrap();
    assert!(format!("{host:?}").contains("tap: false"));
    let seen: Rc<RefCell<Vec<(String, usize)>>> = Rc::default();
    let s2 = seen.clone();
    host.set_send_tap(move |name, m| s2.borrow_mut().push((name.to_string(), m.len())));
    assert!(format!("{host:?}").contains("tap: true"));
    host.configure(&mut p.client).unwrap();
    run_with_host(&mut p, &mut host);
    assert_eq!(
        *seen.borrow(),
        vec![
            ("rdpsnd".to_string(), 1),
            ("rdpsnd".to_string(), 3000),
            ("rdpsnd".to_string(), 1)
        ]
    );
}

// ---- update_server: build_sealed ---------------------------------------------------------------------------------

use rdpkit::bulk::{MppcCompressor, MppcDecompressor, MppcKind};
use rdpkit::fastpath::UpdateCode;
use rdpkit::update_server::{FastPathBuilder, OutputCompression};

/// Mutant `build_sealed`: `a.len() + 3 + overhead > max_pdu` -> `a.len() - 3 + ..`, and the defect it guards: a builder
/// that was not told of the protection (`with_protection`) packs arrays the sealed PDU cannot hold. The call is
/// refused, the cipher stays where it was and the compressor, which had already taken the update, starts a new
/// history so that the peer (who never saw it) can read the next one.
#[test]
fn a_sealed_build_above_the_bound_is_refused_and_leaves_cipher_and_compression_in_step() {
    let m = EncryptionMethod::Bit128;
    let (mut tx, mut rx) = pair_of(m);
    let mk = || {
        FastPathBuilder::new(100)
            .unwrap()
            .with_compression(OutputCompression::Mppc(MppcCompressor::new(MppcKind::Rdp5)))
    };
    let squash = vec![b'a'; 60];
    let fifty = vec![9u8; 50];
    // How long is the array of the first two updates? The third update brings it to 90 octets: the sealed PDU would
    // be 101 for a bound of 100.
    let arrays = mk()
        .build_arrays(&[
            (UpdateCode::Palette, &squash[..]),
            (UpdateCode::Palette, &fifty[..]),
        ])
        .unwrap();
    assert_eq!(arrays.len(), 1);
    let pad = vec![1u8; 87 - arrays[0].len()];
    let mut b = mk();
    let r = b.build_sealed(
        &mut tx,
        &[
            (UpdateCode::Palette, &squash[..]),
            (UpdateCode::Palette, &fifty[..]),
            (UpdateCode::Palette, &pad[..]),
        ],
    );
    assert!(matches!(r, Err(rdpkit::Error::TooLong(_))), "{r:?}");
    let mut b = b.with_protection(m);
    let pdus = b
        .build_sealed(&mut tx, &[(UpdateCode::Palette, &squash[..])])
        .unwrap();
    assert_eq!(pdus.len(), 1);
    let plain = open(&mut rx, &pdus[0], false);
    let ups = rdpkit::fastpath::parse_updates(&plain).unwrap();
    assert_eq!(ups.len(), 1);
    let flags = ups[0].compression_flags.expect("the update is compressed");
    let mut out = Vec::new();
    MppcDecompressor::new(MppcKind::Rdp5)
        .decompress(flags, ups[0].data, &mut out)
        .unwrap();
    assert_eq!(out, squash);
}

// ---- update_server: the sealed bound at the exact octet -----------------------------------------------------------

/// Mutants of the bound in `build_sealed` (`+ 3` -> `+ 2`, `a.len() - 3`): a builder that was not told of the
/// protection packs an update array of 53 octets (a 50 octet update, uncompressed) into a PDU that, sealed, is exactly
/// 64 octets, and refuses the array one octet longer.
#[test]
fn a_sealed_pdu_may_be_exactly_the_bound_and_not_one_octet_more() {
    let m = EncryptionMethod::Bit128;
    let (mut tx, mut rx) = pair_of(m);
    // Bound 200: an array of 189 octets (a 186 octet update, uncompressed) is a sealed PDU of exactly 200 with the
    // two-octet length form; one octet more is refused.
    let fits = vec![3u8; 186];
    let pdus = FastPathBuilder::new(200)
        .unwrap()
        .build_sealed(&mut tx, &[(UpdateCode::Palette, &fits[..])])
        .unwrap();
    assert_eq!(pdus.len(), 1);
    assert_eq!(pdus[0].len(), 200);
    assert_eq!(open(&mut rx, &pdus[0], false).len(), 189);
    let over = vec![3u8; 187];
    assert!(matches!(
        FastPathBuilder::new(200)
            .unwrap()
            .build_sealed(&mut tx, &[(UpdateCode::Palette, &over[..])]),
        Err(rdpkit::Error::TooLong(_))
    ));
}

// ---- rdpeeco, rdpegt: the limits and the refusal of a second channel --------------------------------------------

use rdpkit::rdpeeco::{self, EchoClient, EchoLimits, Event as EchoEvent};
use rdpkit::rdpegt::{self, GeometryClient, GeometryLimits};

/// Mutants of the default limits of `EchoLimits` and `GeometryLimits::max_channels`.
#[test]
fn the_default_limits_are_the_documented_ones() {
    let e = EchoLimits::default();
    assert_eq!(
        (e.max_request, e.max_events, e.max_rejections),
        (1 << 20, 256, 16)
    );
    let g = GeometryLimits::default();
    assert_eq!(
        (
            g.max_mappings,
            g.max_events,
            g.max_rejections,
            g.max_channels
        ),
        (1024, 256, 16, 16)
    );
}

fn caps(m: &mut DvcManager) {
    m.handle(&DvcPdu::CapsRequest(CapsRequest::V1).encode().unwrap())
        .unwrap();
}

fn caps_and_create(m: &mut DvcManager, name: &[u8], ch: u32) -> i32 {
    let out = m
        .handle(
            &DvcPdu::CreateRequest {
                channel_id: ch,
                priority: 0,
                name: name.to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    match DvcPdu::decode(&out[0], Sender::Client).unwrap() {
        DvcPdu::CreateResponse { status, .. } => status,
        o => panic!("{o:?}"),
    }
}

/// Mutant `rdpeeco::Handler::open`: `return false` -> `true` for a second channel.
#[test]
fn the_echo_channel_is_one_at_a_time() {
    let c = EchoClient::new();
    let mut m = DvcManager::new(DvcLimits::default());
    m.register(rdpeeco::CHANNEL_NAME, c.handler()).unwrap();
    caps(&mut m);
    assert!(caps_and_create(&mut m, rdpeeco::CHANNEL_NAME, 9) >= 0);
    assert!(caps_and_create(&mut m, rdpeeco::CHANNEL_NAME, 10) < 0);
    assert_eq!(c.channel_id(), Some(9));
}

/// Mutants of the event queue (`>=` -> `>`, defaults): at most `max_events` are held, the oldest dropped.
#[test]
fn the_echo_event_queue_holds_exactly_max_events() {
    let c = EchoClient::with_limits(EchoLimits {
        max_events: 3,
        ..EchoLimits::default()
    });
    let mut m = DvcManager::new(DvcLimits::default());
    m.register(rdpeeco::CHANNEL_NAME, c.handler()).unwrap();
    caps(&mut m);
    assert!(caps_and_create(&mut m, rdpeeco::CHANNEL_NAME, 9) >= 0);
    for n in 1..=5usize {
        m.handle(
            &DvcPdu::Data {
                channel_id: 9,
                data: vec![0; n],
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    }
    assert_eq!(
        c.take_events(),
        vec![
            EchoEvent::Echoed(3),
            EchoEvent::Echoed(4),
            EchoEvent::Echoed(5)
        ]
    );
}

/// Mutants of the 16 channel limit of the geometry client (`15`, `17`).
#[test]
fn the_geometry_client_takes_sixteen_channels_and_refuses_the_seventeenth() {
    let c = GeometryClient::new();
    let mut m = DvcManager::new(DvcLimits::default());
    m.register(rdpegt::CHANNEL_NAME, c.handler()).unwrap();
    caps(&mut m);
    for ch in 1..=16u32 {
        assert!(
            caps_and_create(&mut m, rdpegt::CHANNEL_NAME, ch) >= 0,
            "channel {ch}"
        );
    }
    assert!(caps_and_create(&mut m, rdpegt::CHANNEL_NAME, 17) < 0);
    assert_eq!(c.channel_ids().len(), 16);
}

// ---- session: bulk statistics ------------------------------------------------------------------------------------

/// Mutants of `BulkStats` (array lengths, counters, the compressed test on the flags octet, the source arms).
#[test]
fn the_bulk_statistics_count_each_unit_once_under_its_type_and_source() {
    let s = rdpkit::session::BulkStats::default();
    assert_eq!(
        (
            s.units.len(),
            s.compressed_units.len(),
            s.octets_in.len(),
            s.octets_out.len()
        ),
        (4, 4, 4, 4)
    );
    let mut p = Pair::new(Some(3), (1024, 768), Some(1600));
    p.settle();
    assert_eq!(p.client.state(), State::Active);
    let before = p.client.bulk_stats();
    let text: Vec<u8> = (0..3000).map(|i| b"the quick brown fox "[i % 20]).collect();
    p.server.send_slow_path_update(&text).unwrap();
    while let Some(pk) = p.server.poll_transmit() {
        let _ = p.client.feed(&pk);
    }
    let a = p.client.bulk_stats();
    assert_eq!(a.share_data_units - before.share_data_units, 1);
    assert_eq!(a.fast_path_units - before.fast_path_units, 0);
    assert_eq!(a.channel_units - before.channel_units, 0);
    assert_eq!(a.units[3] - before.units[3], 1);
    assert_eq!(
        a.compressed_units[3] - before.compressed_units[3],
        1,
        "repetitive text is sent compressed"
    );
    assert!(a.octets_in[3] - before.octets_in[3] < 3000);
    assert_eq!(a.octets_out[3] - before.octets_out[3], 3000);
    p.server
        .send_fast_path_update(UpdateCode::Palette, &text[..600])
        .unwrap();
    while let Some(pk) = p.server.poll_transmit() {
        let _ = p.client.feed(&pk);
    }
    let b = p.client.bulk_stats();
    assert_eq!(b.fast_path_units - a.fast_path_units, 1);
    assert_eq!(b.share_data_units - a.share_data_units, 0);
    p.server.send_channel("rdpsnd", &text[..1500]).unwrap();
    while let Some(pk) = p.server.poll_transmit() {
        let _ = p.client.feed(&pk);
    }
    let c = p.client.bulk_stats();
    // The server sends this channel's data uncompressed, so no bulk unit is counted for it.
    assert_eq!(c.channel_units, b.channel_units);
    for k in [0usize, 1, 2] {
        assert_eq!(c.units[k], 0);
    }
}

/// Mutants of the Confirm Active size (`unwrap_or((1024, 768))`): a Demand Active without a Bitmap capability set
/// leaves the desktop unknown and the client names 1024 x 768.
#[test]
fn a_demand_active_without_a_bitmap_set_is_answered_with_the_default_desktop() {
    let mut p = Pair::new_without_bitmap();
    p.settle();
    let caps = p
        .server_events
        .iter()
        .find_map(|e| match e {
            ServerEvent::ClientCapabilities { capabilities, .. } => Some(capabilities.clone()),
            _ => None,
        })
        .expect("the client answered");
    let bm = caps.iter().find_map(|c| match c {
        Cap::Bitmap(b) => Some((b.desktop_width, b.desktop_height)),
        _ => None,
    });
    assert_eq!(bm, Some((1024, 768)));
}

// ---- dvc_server: static channels ---------------------------------------------------------------------------------

/// Mutants of `create_static_channel` (priority 0) and of the lossy-tunnel refusal across several lists.
#[test]
fn a_static_channel_is_created_with_priority_zero_and_the_lossy_refusal_looks_at_every_list() {
    let mut server = DvcServerManager::new(DvcServerLimits::default());
    let mut client = DvcManager::new(DvcLimits::default());
    client.register(b"echo", Box::new(ClientQuiet)).unwrap();
    client
        .register_static_channel(b"rdpsnd", Box::new(ClientQuiet))
        .unwrap();
    client.enable_static_channel_tunnelling();
    server.enable_static_channel_tunnelling();
    let req = server.start().unwrap();
    shuttle(&mut server, &mut client, vec![req]);
    let (plain, out) = server.create_channel(b"echo", 2, Box::new(Quiet)).unwrap();
    shuttle(&mut server, &mut client, out);
    let (stat, out) = server
        .create_static_channel(b"rdpsnd", Box::new(Quiet))
        .unwrap();
    match DvcPdu::decode(&out[0], Sender::Server).unwrap() {
        DvcPdu::CreateRequest { priority, .. } => assert_eq!(priority, 0),
        o => panic!("{o:?}"),
    }
    shuttle(&mut server, &mut client, out);
    server.tunnel_ready(TUNNELTYPE_UDPFECL).unwrap();
    server.tunnel_ready(TUNNELTYPE_UDPFECR).unwrap();
    let list = |t: u32, ids: Vec<u32>| SoftSyncChannelList {
        tunnel_type: t,
        dvc_ids: ids,
    };
    // The reliable list first, the lossy one second: the second names the static channel.
    assert!(
        server
            .soft_sync_request(vec![
                list(TUNNELTYPE_UDPFECR, vec![plain]),
                list(TUNNELTYPE_UDPFECL, vec![stat])
            ])
            .is_err()
    );
}

mod tun {
    #![allow(dead_code, unused_imports, clippy::all, clippy::pedantic)]

    use std::any::Any;
    use std::collections::BTreeMap;

    use rdpkit::caps::{CAPSTYPE_RAIL, CAPSTYPE_WINDOW, CapabilitySet};
    use rdpkit::channel_host::{
        ChannelEndpoint, ChannelHost, ClipChannel, DriveChannel, DvcChannel, EndpointError,
        HostError, RailChannel, SndChannel,
    };
    use rdpkit::clip::{CB_USE_LONG_FORMAT_NAMES, ClipPdu, LongFormatName};
    use rdpkit::clip_session::{self, ClipSession, Role};
    use rdpkit::dvc_manager::{
        DvcHandler, DvcLimits, DvcManager, SOFTSYNC_TCP_TO_UDP, StaticChunk,
        TRANSPORTTYPE_UDP_PREFERRED,
    };
    use rdpkit::dvc_server::{DvcServerHandler, DvcServerLimits, DvcServerManager};
    use rdpkit::egfx::{self, CAPS_FLAG_SMALL_CACHE, CapSet, Color32, PixelFormat, Rect16};
    use rdpkit::egfx_client::{EgfxClient, EgfxConfig};
    use rdpkit::egfx_server::{EgfxServer, ServerConfig as EgfxServerConfig};
    use rdpkit::info::Password;
    use rdpkit::mcs::ConnectInitial;
    use rdpkit::rail::{
        self, ClientExec, ClientPdu as RailClientPdu, ExecResult, RailClient, RemoteProgramsCaps,
        ServerPdu as RailServerPdu, WString, WindowListCaps,
    };
    use rdpkit::rail_server::{self, RailServer};
    use rdpkit::rdpdr::{
        self, CompletionBody, DriveBackend, DriveSpec, NtStatus, OpenRequest, RequestBody,
        WriteOffset,
    };
    use rdpkit::rdpdr_server::{self, Server as DriveServer};
    use rdpkit::rdpsnd::{self, AudioFormat, SndClient, SndServer};
    use rdpkit::server_channel_host::{
        ClipServerChannel, DriveServerChannel, DvcServerChannel, EgfxServerHandler,
        RailServerChannel, ServerChannelEndpoint, ServerChannelHost, SndServerChannel,
        TunnelRefusal,
    };
    use rdpkit::server_session::{
        PROTOCOL_SSL, ServerConfig, ServerEvent, ServerSession, ServerState,
    };
    use rdpkit::session::{Config, Session, State, client_info, default_capabilities};
    use rdpkit::x224::{ConnectionRequest, NegReq};
    fn hex(s: &str) -> Vec<u8> {
        let digits: Vec<u8> = s
            .bytes()
            .filter(u8::is_ascii_hexdigit)
            .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
            .collect();
        digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
    }

    /// MS-RDPBCGR 4.1.3, 416 octets: the Connect Initial, with the channels rdpdr, cliprdr, rdpsnd.
    fn initial_dump() -> Vec<u8> {
        hex("03 00 01 a0 02 f0 80 7f 65 82 01 94 04 01 01 04
         01 01 01 01 ff 30 19 02 01 22 02 01 02 02 01 00
         02 01 01 02 01 00 02 01 01 02 02 ff ff 02 01 02
         30 19 02 01 01 02 01 01 02 01 01 02 01 01 02 01
         00 02 01 01 02 02 04 20 02 01 02 30 1c 02 02 ff
         ff 02 02 fc 17 02 02 ff ff 02 01 01 02 01 00 02
         01 01 02 02 ff ff 02 01 02 04 82 01 33 00 05 00
         14 7c 00 01 81 2a 00 08 00 10 00 01 c0 00 44 75
         63 61 81 1c 01 c0 d8 00 04 00 08 00 00 05 00 04
         01 ca 03 aa 09 04 00 00 ce 0e 00 00 45 00 4c 00
         54 00 4f 00 4e 00 53 00 2d 00 44 00 45 00 56 00
         32 00 00 00 00 00 00 00 00 00 00 00 04 00 00 00
         00 00 00 00 0c 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 01 ca 01 00 00 00 00 00
         18 00 07 00 01 00 36 00 39 00 37 00 31 00 32 00
         2d 00 37 00 38 00 33 00 2d 00 30 00 33 00 35 00
         37 00 39 00 37 00 34 00 2d 00 34 00 32 00 37 00
         31 00 34 00 00 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 00 00 00 00 04 c0 0c 00
         0d 00 00 00 00 00 00 00 02 c0 0c 00 1b 00 00 00
         00 00 00 00 03 c0 2c 00 03 00 00 00 72 64 70 64
         72 00 00 00 00 00 80 80 63 6c 69 70 72 64 72 00
         00 00 a0 c0 72 64 70 73 6e 64 00 00 00 00 00 c0")
    }

    // ---------------------------------------------------------------------------------------------
    // The rig: a client Session with a ChannelHost against a ServerSession with a ServerChannelHost
    // ---------------------------------------------------------------------------------------------
    fn client_session(host: &ChannelHost) -> Session {
        client_session_with(host, Vec::new())
    }

    fn client_session_with(host: &ChannelHost, capabilities: Vec<CapabilitySet>) -> Session {
        let initial = ConnectInitial::decode(&initial_dump()).unwrap();
        let config = Config {
            connection_request: ConnectionRequest {
                src_ref: 0,
                routing: b"Cookie: mstshash=eltons\r\n".to_vec(),
                neg_req: Some(NegReq {
                    flags: 0,
                    requested_protocols: PROTOCOL_SSL,
                }),
                correlation_id: None,
            },
            connect_initial: initial,
            capabilities,
            source_descriptor: b"MSTSC\0".to_vec(),
        };
        let mut s = Session::new(config).unwrap();
        s.set_client_info(client_info("DOM", "alice", Password::new("pw")))
            .unwrap();
        host.configure(&mut s).unwrap();
        s
    }

    struct Rig {
        client: Session,
        server: ServerSession,
        chost: ChannelHost,
        shost: ServerChannelHost,
        /// Events the hosts did not consume.
        server_rest: Vec<ServerEvent>,
        /// For each server event the host looked at: its tag and whether `RDPSND` was started after.
        started_log: Vec<(&'static str, bool)>,
    }

    fn tag(e: &ServerEvent) -> &'static str {
        match e {
            ServerEvent::ChannelsConnected => "joined",
            ServerEvent::ClientInfo(_) => "info",
            ServerEvent::ClientCapabilities { .. } => "caps",
            ServerEvent::Active => "active",
            _ => "other",
        }
    }
    impl Rig {
        fn new(chost: ChannelHost, shost: ServerChannelHost, config: ServerConfig) -> Self {
            let client = client_session(&chost);
            Self {
                client,
                server: ServerSession::new(config).unwrap(),
                chost,
                shost,
                server_rest: Vec::new(),
                started_log: Vec::new(),
            }
        }

        /// Move octets and events both ways until nothing is left; the errors the server host
        /// reported along the way are returned (the client host's errors fail the test).
        fn run_errs(&mut self) -> Vec<HostError> {
            let mut errs = Vec::new();
            for _ in 0..200 {
                let mut moved = false;
                while let Some(p) = self.client.poll_transmit() {
                    moved = true;
                    self.server.feed(&p).unwrap();
                }
                while let Some(p) = self.server.poll_transmit() {
                    moved = true;
                    self.client.feed(&p).unwrap();
                }
                while let Some(e) = self.server.poll_event() {
                    moved = true;
                    let t = tag(&e);
                    match self.shost.handle_event(&mut self.server, 0, &e) {
                        Ok(true) => {}
                        Ok(false) => self.server_rest.push(e),
                        Err(x) => errs.push(x),
                    }
                    self.started_log.push((t, self.shost.is_started("RDPSND")));
                }
                while let Some(e) = self.client.poll_event() {
                    moved = true;
                    self.chost.handle_event(&mut self.client, 0, &e).unwrap();
                }
                if !moved {
                    return errs;
                }
            }
            panic!("the exchange does not settle");
        }

        fn run(&mut self) {
            let errs = self.run_errs();
            assert!(errs.is_empty(), "{errs:?}");
        }

        fn connect(&mut self) {
            self.run();
            assert_eq!(self.client.state(), State::AwaitSecurityUpgrade);
            self.client.security_upgrade_done().unwrap();
            self.server.security_upgrade_done().unwrap();
            self.run();
            assert_eq!(self.client.state(), State::Active);
            assert_eq!(self.server.state(), ServerState::Active);
        }

        fn pump_server(&mut self) {
            self.shost.pump(&mut self.server).unwrap();
            self.run();
        }

        fn pump_client(&mut self) {
            self.chost.pump(&mut self.client).unwrap();
            self.run();
        }
    }
    fn pcm() -> AudioFormat {
        AudioFormat::pcm(2, 44100, 16).unwrap()
    }

    #[derive(Default)]
    struct Record {
        got: Vec<Vec<u8>>,
    }

    impl ChannelEndpoint for Record {
        fn receive(&mut self, _now_ms: u64, m: &[u8]) -> Result<Vec<Vec<u8>>, EndpointError> {
            self.got.push(m.to_vec());
            Ok(Vec::new())
        }
        fn as_any(&self) -> &dyn Any {
            self
        }
        fn as_any_mut(&mut self) -> &mut dyn Any {
            self
        }
    }

    fn snd_server(formats_timeout_ms: Option<u32>) -> SndServerChannel {
        SndServerChannel::new(
            SndServer::new(rdpsnd::ServerPolicy {
                formats: vec![pcm()],
                formats_timeout_ms,
                ..rdpsnd::ServerPolicy::default()
            })
            .unwrap(),
        )
    }

    // Static channels tunnelled over dynamic channels (MS-RDPEDYC 3.1.5.4)
    // ---------------------------------------------------------------------------------------------

    const BOTH: u32 = TRANSPORTTYPE_UDP_PREFERRED | SOFTSYNC_TCP_TO_UDP;

    /// The client end of a tunnelled static channel: records every block with its flags, reassembles
    /// the messages, and either feeds them to a real driver or does nothing with them.
    #[derive(Default)]
    struct TunnelEnd {
        blocks: Vec<(u32, u32, usize)>,
        partial: Vec<u8>,
        whole: Vec<Vec<u8>>,
        snd: Option<SndChannel>,
    }

    impl DvcHandler for TunnelEnd {
        fn open(&mut self, _channel_id: u32, _priority: u8) -> bool {
            true
        }
        fn message(&mut self, _channel_id: u32, _data: &[u8]) -> Vec<Vec<u8>> {
            panic!("a tunnelled static channel is never reassembled by the manager");
        }
        fn closed(&mut self, _channel_id: u32) {}
        fn chunk(&mut self, _channel_id: u32, chunk: &StaticChunk<'_>) -> Vec<Vec<u8>> {
            self.blocks
                .push((chunk.flags, chunk.total_length, chunk.data.len()));
            self.partial.extend_from_slice(chunk.data);
            if !chunk.last() {
                return Vec::new();
            }
            let m = std::mem::take(&mut self.partial);
            self.whole.push(m.clone());
            match &mut self.snd {
                Some(s) => s.receive(0, &m).unwrap(),
                None => Vec::new(),
            }
        }
        fn as_any(&self) -> Option<&dyn Any> {
            Some(self)
        }
        fn as_any_mut(&mut self) -> Option<&mut dyn Any> {
            Some(self)
        }
    }

    /// A server driver that keeps what it gets and sends what it was given with `out`.
    #[derive(Default)]
    struct Keep {
        got: Vec<Vec<u8>>,
        out: Vec<Vec<u8>>,
    }

    impl ServerChannelEndpoint for Keep {
        fn start(&mut self, _now_ms: u64) -> Result<Vec<Vec<u8>>, EndpointError> {
            Ok(vec![b"hi".to_vec()])
        }
        fn receive(&mut self, _now_ms: u64, m: &[u8]) -> Result<Vec<Vec<u8>>, EndpointError> {
            self.got.push(m.to_vec());
            Ok(Vec::new())
        }
        fn drain(&mut self) -> Result<Vec<Vec<u8>>, EndpointError> {
            Ok(std::mem::take(&mut self.out))
        }
        fn as_any(&self) -> &dyn Any {
            self
        }
        fn as_any_mut(&mut self) -> &mut dyn Any {
            self
        }
    }

    fn tunnel_client_host() -> ChannelHost {
        let mut host = ChannelHost::new();
        // The three static channels are requested (and joined) as the specification has it; whatever
        // arrives on them is kept, and with tunnelling nothing does.
        for n in ["RDPSND", "CLIPRDR", "RDPDR"] {
            host.attach(n, Box::new(Record::default())).unwrap();
        }
        let mut m = DvcManager::new(DvcLimits::default());
        m.register_static_channel(
            b"RDPSND",
            Box::new(TunnelEnd {
                snd: Some(SndChannel::new(
                    SndClient::new(rdpsnd::Policy {
                        formats: vec![pcm()],
                        ..rdpsnd::Policy::default()
                    })
                    .unwrap(),
                )),
                ..TunnelEnd::default()
            }),
        )
        .unwrap();
        m.register_static_channel(b"CLIPRDR", Box::new(TunnelEnd::default()))
            .unwrap();
        // RDPDR is requested by the client and attached on the server, but no handler is registered
        // here: the Create Request for it fails.
        m.enable_static_channel_tunnelling();
        host.attach("drdynvc", Box::new(DvcChannel::new(m)))
            .unwrap();
        host
    }

    fn tunnel_server_host() -> ServerChannelHost {
        let mut host = ServerChannelHost::new();
        host.attach("RDPSND", Box::new(snd_server(None))).unwrap();
        host.attach("CLIPRDR", Box::new(Keep::default())).unwrap();
        host.attach("RDPDR", Box::new(Keep::default())).unwrap();
        host.attach(
            "drdynvc",
            Box::new(DvcServerChannel::new(DvcServerManager::new(
                DvcServerLimits::default(),
            ))),
        )
        .unwrap();
        host
    }

    fn tunnel_rig(client_flags: Option<u32>, server_flags: Option<u32>) -> Rig {
        let mut shost = tunnel_server_host();
        shost.set_server_multitransport(server_flags);
        let mut r = Rig::new(
            tunnel_client_host(),
            shost,
            ServerConfig {
                multitransport: server_flags,
                ..ServerConfig::default()
            },
        );
        if let Some(f) = client_flags {
            r.client.set_multitransport_request(f).unwrap();
        }
        r.connect();
        r.run();
        r
    }

    fn tunnel_end<'a>(r: &'a mut Rig, name: &[u8]) -> &'a mut TunnelEnd {
        r.chost
            .endpoint_mut::<DvcChannel>("drdynvc")
            .unwrap()
            .manager_mut()
            .handler_as_mut::<TunnelEnd>(name)
            .unwrap()
    }

    // ---- tests (inside the module: the rig's private items are in reach) ----

    fn unrequested_rig() -> Rig {
        let mut shost = tunnel_server_host();
        shost.attach("NOPE", Box::new(Keep::default())).unwrap();
        shost.set_server_multitransport(Some(BOTH));
        let mut r = Rig::new(
            tunnel_client_host(),
            shost,
            ServerConfig {
                multitransport: Some(BOTH),
                ..ServerConfig::default()
            },
        );
        r.client.set_multitransport_request(BOTH).unwrap();
        r.connect();
        r.run();
        r
    }

    /// Mutant `server_channel_host.rs setup_tunnelling: !drdynvc && joined` -> `||`: a driver attached for a channel the
    /// client never asked for has no static channel to tunnel and is given no dynamic one.
    #[test]
    fn a_driver_for_a_channel_the_client_did_not_request_is_not_tunnelled() {
        let r = unrequested_rig();
        assert!(r.shost.is_tunnelled("CLIPRDR"));
        assert!(!r.shost.is_tunnelled("NOPE"));
        assert!(!r.shost.is_tunnelled("drdynvc"));
        let dvc = r.shost.endpoint::<DvcServerChannel>("drdynvc").unwrap();
        assert!(!dvc.manager().is_static_channel(4));
    }

    fn retained_by_a_dead_channel(r: &mut Rig, name: &str) -> usize {
        alloc_counter::reset();
        for _ in 0..60 {
            r.shost
                .endpoint_mut::<Keep>(name)
                .unwrap()
                .out
                .push(vec![0xAB; 100_000]);
            r.pump_server();
        }
        alloc_counter::peak()
    }

    /// Mutant `TunnelHandler::rejected`: `closed = true` -> `false`. A driver whose tunnel the client refused keeps
    /// talking; what it says must not pile up in the tunnel's outbox (6 MB here would be held).
    #[test]
    fn a_refused_tunnel_does_not_hoard_the_drivers_output() {
        let mut r = tunnel_rig(Some(BOTH), Some(BOTH));
        assert!(r.shost.tunnel_refused("RDPDR").is_some());
        let peak = retained_by_a_dead_channel(&mut r, "RDPDR");
        assert!(peak < 1_000_000, "{peak} octets held for a refused tunnel");
    }

    /// Mutant `TunnelHandler::close`: `closed = true` -> `false`: the same for a tunnel the client closed.
    #[test]
    fn a_closed_tunnel_does_not_hoard_the_drivers_output() {
        let mut r = tunnel_rig(Some(BOTH), Some(BOTH));
        let close = rdpkit::dvc::DvcPdu::Close { channel_id: 2 }
            .encode()
            .unwrap();
        r.client.send_channel("drdynvc", &close).unwrap();
        let _ = r.run_errs();
        let peak = retained_by_a_dead_channel(&mut r, "CLIPRDR");
        assert!(peak < 1_000_000, "{peak} octets held for a closed tunnel");
    }

    /// Mutant `setup_tunnelling`: `slot is named drdynvc && joined && is DvcServerChannel` -> `||`: a `drdynvc` slot that
    /// is not the dynamic channel server cannot carry tunnels, and attaching one is not an error.
    #[test]
    fn a_drdynvc_slot_that_is_not_the_dynamic_channel_server_tunnels_nothing() {
        let mut shost = ServerChannelHost::new();
        shost.attach("CLIPRDR", Box::new(Keep::default())).unwrap();
        shost
            .attach("drdynvc", Box::new(Ticker::default()))
            .unwrap();
        shost.set_server_multitransport(Some(BOTH));
        let mut r = Rig::new(
            tunnel_client_host(),
            shost,
            ServerConfig {
                multitransport: Some(BOTH),
                ..ServerConfig::default()
            },
        );
        r.client.set_multitransport_request(BOTH).unwrap();
        r.connect();
        r.run();
        assert!(!r.shost.is_tunnelled("CLIPRDR"));
    }

    #[derive(Clone, Default)]
    struct Ticker(std::rc::Rc<std::cell::Cell<u32>>);

    impl ServerChannelEndpoint for Ticker {
        fn receive(&mut self, _now_ms: u64, _m: &[u8]) -> Result<Vec<Vec<u8>>, EndpointError> {
            Ok(Vec::new())
        }
        fn poll(&mut self, _now_ms: u64) -> Result<Vec<Vec<u8>>, EndpointError> {
            self.0.set(self.0.get() + 1);
            Ok(Vec::new())
        }
        fn as_any(&self) -> &dyn Any {
            self
        }
        fn as_any_mut(&mut self) -> &mut dyn Any {
            self
        }
    }

    /// Mutant `ServerChannelHost::poll`: `ended || !started` -> `&&`: after the session ended the drivers are not polled.
    #[test]
    fn an_ended_host_polls_no_driver() {
        let ticker = Ticker::default();
        let mut shost = ServerChannelHost::new();
        shost.attach("CLIPRDR", Box::new(ticker.clone())).unwrap();
        let mut r = Rig::new(tunnel_client_host(), shost, ServerConfig::default());
        r.connect();
        r.run();
        r.shost.poll(&mut r.server, 1).unwrap();
        let n = ticker.0.get();
        assert!(n >= 1, "a started driver is polled");
        r.server.disconnect().unwrap();
        r.shost.poll(&mut r.server, 2).unwrap();
        assert!(r.shost.is_ended());
        r.shost.poll(&mut r.server, 3).unwrap();
        assert_eq!(ticker.0.get(), n, "an ended host does not poll its drivers");
    }
}

mod gfx {
    #![allow(dead_code, unused_imports, clippy::all, clippy::pedantic)]

    use rdpkit::dvc::{CapsRequest, DvcPdu, Sender, fragment};
    use rdpkit::dvc_manager;
    use rdpkit::dvc_manager::{DvcLimits, DvcManager};
    use rdpkit::egfx::{
        self, CAPS_FLAG_AVC_DISABLED, CAPS_FLAG_AVC420_ENABLED, CAPS_FLAG_SMALL_CACHE, CapSet,
        CodecId, Color32, Pdu, PixelFormat, Point16, Rect16, Segment, SegmentedData,
        WireToSurface1,
    };
    use rdpkit::egfx_client::{
        EgfxClient, EgfxConfig, EgfxLimits, Event, OutputRect, PersistentEntry, QueueDepthPolicy,
        WindowMapping,
    };

    const CHANNEL: u32 = 5;

    fn rect(left: u16, top: u16, right: u16, bottom: u16) -> Rect16 {
        Rect16 {
            left,
            top,
            right,
            bottom,
        }
    }

    fn config() -> EgfxConfig {
        EgfxConfig::new(vec![CapSet::V81(CAPS_FLAG_SMALL_CACHE), CapSet::V10(0)]).unwrap()
    }

    /// The server wrapper of 2.1: one uncompressed single segment holding the PDUs.
    fn wrap(pdus: &[Pdu]) -> Vec<u8> {
        let mut payload = Vec::new();
        for p in pdus {
            payload.extend_from_slice(&p.encode().unwrap());
        }
        SegmentedData::Single(Segment {
            compressed: false,
            data: payload,
        })
        .encode()
        .unwrap()
    }

    struct Rig {
        manager: DvcManager,
        client: EgfxClient,
    }

    /// A negotiated manager with the graphics channel open and the advertisement sent; returns the
    /// advertisement octets the client produced.
    fn rig(cfg: EgfxConfig) -> (Rig, Vec<u8>) {
        let client = EgfxClient::new(cfg);
        let mut manager = DvcManager::new(DvcLimits::default());
        manager
            .register(egfx::CHANNEL_NAME, client.handler())
            .unwrap();
        let caps = DvcPdu::CapsRequest(CapsRequest::V1).encode().unwrap();
        manager.handle(&caps).unwrap();
        let create = DvcPdu::CreateRequest {
            channel_id: CHANNEL,
            priority: 0,
            name: egfx::CHANNEL_NAME.to_vec(),
        }
        .encode()
        .unwrap();
        let rsp = manager.handle(&create).unwrap();
        assert_eq!(
            DvcPdu::decode(&rsp[0], Sender::Client).unwrap(),
            DvcPdu::CreateResponse {
                channel_id: CHANNEL,
                status: 0
            }
        );
        let out = client.take_outgoing();
        assert_eq!(out.len(), 1, "one advertisement");
        let sent = manager.send(CHANNEL, &out[0]).unwrap();
        let DvcPdu::Data { data, .. } = DvcPdu::decode(&sent[0], Sender::Client).unwrap() else {
            panic!("data PDU")
        };
        (Rig { manager, client }, data)
    }

    impl Rig {
        /// Deliver one channel message from the server; returns the graphics PDUs the client sent back.
        fn serve(&mut self, message: &[u8]) -> Vec<Vec<u8>> {
            let mut replies = Vec::new();
            for pdu in fragment(CHANNEL, message, 1600).unwrap() {
                for r in self.manager.handle(&pdu.encode().unwrap()).unwrap() {
                    let DvcPdu::Data { data, .. } = DvcPdu::decode(&r, Sender::Client).unwrap()
                    else {
                        panic!("reply is not a data PDU")
                    };
                    replies.push(data);
                }
            }
            replies
        }

        fn serve_pdus(&mut self, pdus: &[Pdu]) -> Vec<Vec<u8>> {
            self.serve(&wrap(pdus))
        }

        fn confirm(&mut self, set: CapSet) {
            let r = self.serve_pdus(&[Pdu::CapsConfirm { caps_set: set }]);
            assert_eq!(r.len(), 0);
        }
    }

    /// A rig with the confirmation accepted and a 64 x 64 output.
    fn ready(cfg: EgfxConfig) -> Rig {
        let (mut r, _) = rig(cfg);
        r.confirm(CapSet::V10(CAPS_FLAG_AVC_DISABLED));
        assert!(!r.client.is_failed());
        r.serve_pdus(&[Pdu::ResetGraphics {
            width: 64,
            height: 64,
            monitors: vec![],
        }]);
        let _ = r.client.take_events();
        r
    }

    fn create(id: u16, w: u16, h: u16) -> Pdu {
        Pdu::CreateSurface {
            surface_id: id,
            width: w,
            height: h,
            pixel_format: PixelFormat::Xrgb8888,
        }
    }

    /// DERIVED from 2.2.2.13: header (cmd 0x000D, flags 0, length 20), `queueDepth`, `frameId`,
    /// `totalFramesDecoded`, all little-endian (2.2).
    fn ack_bytes(queue_depth: u32, frame_id: u32, total: u32) -> Vec<u8> {
        let mut v = vec![0x0D, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00];
        v.extend_from_slice(&queue_depth.to_le_bytes());
        v.extend_from_slice(&frame_id.to_le_bytes());
        v.extend_from_slice(&total.to_le_bytes());
        v
    }

    fn pixel(r: &Rig, id: u16, x: usize, y: usize) -> [u8; 4] {
        r.client
            .with_surface(id, |s| {
                let i = (y * usize::from(s.width) + x) * 4;
                s.bgra[i..i + 4].try_into().unwrap()
            })
            .unwrap()
    }

    fn out_pixel(r: &Rig, x: usize, y: usize) -> [u8; 4] {
        r.client
            .with_output(|o| {
                let i = (y * o.width as usize + x) * 4;
                o.bgra[i..i + 4].try_into().unwrap()
            })
            .unwrap()
    }

    // ---- negotiation ----
    fn pblock(ty: u16, body: &[u8]) -> Vec<u8> {
        let mut v = ty.to_le_bytes().to_vec();
        v.extend_from_slice(&u32::try_from(body.len() + 6).unwrap().to_le_bytes());
        v.extend_from_slice(body);
        v
    }

    fn pframe_begin() -> Vec<u8> {
        let mut b = 0u32.to_le_bytes().to_vec();
        b.extend_from_slice(&1u16.to_le_bytes());
        pblock(0xCCC1, &b)
    }

    fn pframe_end() -> Vec<u8> {
        pblock(0xCCC2, &[])
    }

    fn plen(d: &[u8]) -> [u8; 2] {
        u16::try_from(d.len()).unwrap().to_le_bytes()
    }

    fn ptile_head(x: u16, y: u16) -> Vec<u8> {
        let mut v = vec![0, 0, 0];
        v.extend_from_slice(&x.to_le_bytes());
        v.extend_from_slice(&y.to_le_bytes());
        v
    }

    /// A first-pass tile of zero coefficients at progressive quality index `quality`.
    fn ptile_first(x: u16, y: u16, quality: u8) -> Vec<u8> {
        let d = [0u8; 64];
        let mut b = ptile_head(x, y);
        b.push(0);
        b.push(quality);
        for _ in 0..3 {
            b.extend_from_slice(&plen(&d));
        }
        b.extend_from_slice(&[0, 0]);
        for _ in 0..3 {
            b.extend_from_slice(&d);
        }
        pblock(0xCCC6, &b)
    }

    /// An upgrade tile: zero SRL data and 24 octets of raw bits (3 bits for each of 64 LL elements) per component.
    fn ptile_upgrade(x: u16, y: u16, quality: u8) -> Vec<u8> {
        let srl = [0u8; 64];
        let raw = [0xB6u8, 0xDB, 0x6D].repeat(8);
        let mut b = ptile_head(x, y);
        b.push(quality);
        for _ in 0..3 {
            b.extend_from_slice(&plen(&srl));
            b.extend_from_slice(&plen(&raw));
        }
        for _ in 0..3 {
            b.extend_from_slice(&srl);
            b.extend_from_slice(&raw);
        }
        pblock(0xCCC7, &b)
    }

    /// A region with one quantisation table, progressive tables for bit position 3 and 0, and `tiles`.
    fn pregion(rects: &[[u16; 4]], tiles: &[Vec<u8>]) -> Vec<u8> {
        let mut b = vec![0x40];
        b.extend_from_slice(&u16::try_from(rects.len()).unwrap().to_le_bytes());
        b.extend_from_slice(&[1, 2, 0]);
        b.extend_from_slice(&u16::try_from(tiles.len()).unwrap().to_le_bytes());
        let tb: Vec<u8> = tiles.concat();
        b.extend_from_slice(&u32::try_from(tb.len()).unwrap().to_le_bytes());
        for r in rects {
            for v in r {
                b.extend_from_slice(&v.to_le_bytes());
            }
        }
        b.extend_from_slice(&[0x66; 5]);
        for (q, n) in [(10u8, 3u8), (100, 0)] {
            b.push(q);
            b.extend_from_slice(&[n | (n << 4); 15]);
        }
        b.extend_from_slice(&tb);
        pblock(0xCCC4, &b)
    }

    /// A stream with one frame holding `regions`.
    fn pstream(regions: &[Vec<u8>]) -> Vec<u8> {
        let mut s = pframe_begin();
        for r in regions {
            s.extend_from_slice(r);
        }
        s.extend(pframe_end());
        s
    }

    fn wire2(surface: u16, ctx: u32, stream: Vec<u8>) -> Pdu {
        Pdu::WireToSurface2 {
            surface_id: surface,
            codec_context_id: ctx,
            pixel_format: PixelFormat::Xrgb8888,
            bitmap_data: stream,
        }
    }

    fn blue_fill(surface: u16, w: u16, h: u16) -> Pdu {
        Pdu::SolidFill {
            surface_id: surface,
            fill_pixel: Color32 {
                b: 0xFF,
                g: 0,
                r: 0,
                xa: 0xFF,
            },
            rects: vec![rect(0, 0, w, h)],
        }
    }
    const GREY: [u8; 4] = [0x80, 0x80, 0x80, 0xFF];
    const BLUE: [u8; 4] = [0xFF, 0, 0, 0xFF];

    use rdpkit::dvc::DvcPdu as P;

    fn first_stream() -> Vec<u8> {
        pstream(&[pregion(&[[0, 0, 64, 64]], &[ptile_first(0, 0, 0)])])
    }

    fn upgrade_stream() -> Vec<u8> {
        pstream(&[pregion(&[[0, 0, 64, 64]], &[ptile_upgrade(0, 0, 1)])])
    }

    fn refused(r: &mut Rig) -> bool {
        r.client
            .take_events()
            .contains(&Event::Dropped("progressive stream"))
    }

    /// Mutants of the bound on the state kept for deleted codec contexts (`prior`, `egfx_client.rs`): at most
    /// `max_codec_contexts` surfaces keep one (the lowest surface id goes first), and a new context takes the state it
    /// starts from instead of copying it.
    #[test]
    fn the_state_of_deleted_contexts_is_kept_for_at_most_max_codec_contexts_surfaces() {
        let limits = EgfxLimits {
            max_codec_contexts: 3,
            ..EgfxLimits::default()
        };
        let mut r = ready(config().with_limits(limits));
        r.serve_pdus(&[
            create(1, 64, 64),
            create(2, 64, 64),
            create(3, 64, 64),
            create(4, 64, 64),
        ]);
        for id in 1..=4u16 {
            r.serve_pdus(&[wire2(id, u32::from(id), first_stream())]);
            r.serve_pdus(&[Pdu::DeleteEncodingContext {
                surface_id: id,
                codec_context_id: u32::from(id),
            }]);
        }
        let _ = r.client.take_events();
        // Surface 1 was the oldest and lost its state; 2, 3 and 4 keep theirs.
        r.serve_pdus(&[wire2(1, 10, upgrade_stream())]);
        assert!(refused(&mut r), "surface 1 should have lost its state");
        for (s, c) in [(2u16, 11u32), (3, 12)] {
            r.serve_pdus(&[wire2(s, c, upgrade_stream())]);
            assert!(!refused(&mut r), "surface {s} keeps its state");
        }
    }

    /// Mutant `max(1)` -> `max(2)` of the same bound: with a limit of one context, one surface keeps its state.
    #[test]
    fn with_one_codec_context_allowed_one_surface_keeps_its_state() {
        let limits = EgfxLimits {
            max_codec_contexts: 1,
            ..EgfxLimits::default()
        };
        let mut r = ready(config().with_limits(limits));
        r.serve_pdus(&[create(1, 64, 64), create(2, 64, 64)]);
        for id in 1..=2u16 {
            r.serve_pdus(&[wire2(id, u32::from(id), first_stream())]);
            r.serve_pdus(&[Pdu::DeleteEncodingContext {
                surface_id: id,
                codec_context_id: u32::from(id),
            }]);
        }
        let _ = r.client.take_events();
        r.serve_pdus(&[wire2(1, 10, upgrade_stream())]);
        assert!(refused(&mut r), "surface 1 lost its state to surface 2");
        r.serve_pdus(&[wire2(2, 11, upgrade_stream())]);
        assert!(!refused(&mut r), "surface 2 keeps its state");
    }
}
