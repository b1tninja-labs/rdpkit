//! The server channel host (`ServerChannelHost`) against the client's `ChannelHost`, end to end:
//! a `ServerSession` with a `ServerChannelHost` (clipboard, audio server, drive server, a dynamic
//! channel and the graphics server, RAIL in its own test) talks to this crate's client `Session`
//! with a `ChannelHost` (clipboard client, `SndClient`, the `rdpdr` client with an in-memory
//! backend, a `DvcManager` with an echo channel and the graphics client) through the real
//! connection sequence, both directions.
//!
//! Every test is a self-consistency exchange: both ends share the crate's primitives and the
//! readings recorded in `docs/notes/server-channel-host.md`, so a misreading shared by both would
//! pass. Nothing was tried against a Windows client or server.

#![allow(
    clippy::too_many_lines,
    clippy::doc_markdown,
    clippy::similar_names,
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::assert_is_empty
)]

use std::any::Any;
use std::collections::BTreeMap;

use rdpkit::caps::{CAPSTYPE_RAIL, CAPSTYPE_WINDOW, CapabilitySet};
use rdpkit::channel_host::{
    ChannelEndpoint, ChannelHost, ClipChannel, DriveChannel, DvcChannel, EndpointError, HostError,
    RailChannel, SndChannel,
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
    self, CompletionBody, DriveBackend, DriveSpec, NtStatus, OpenRequest, RequestBody, WriteOffset,
};
use rdpkit::rdpdr_server::{self, Server as DriveServer};
use rdpkit::rdpsnd::{self, AudioFormat, SndClient, SndServer};
use rdpkit::server_channel_host::{
    ClipServerChannel, DriveServerChannel, DvcServerChannel, EgfxServerHandler, RailServerChannel,
    ServerChannelEndpoint, ServerChannelHost, SndServerChannel, TunnelRefusal,
};
use rdpkit::server_session::{PROTOCOL_SSL, ServerConfig, ServerEvent, ServerSession, ServerState};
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

/// The client's drive: `\hello.txt` holds 5000 octets.
#[derive(Default)]
struct Mem {
    files: BTreeMap<String, Vec<u8>>,
}

impl DriveBackend for Mem {
    type Handle = String;

    fn open(&mut self, r: &OpenRequest) -> Result<String, NtStatus> {
        let p = r.path.to_backslash_string();
        if !r.path.is_root() && !self.files.contains_key(&p) {
            return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
        }
        Ok(p)
    }
    fn close(&mut self, _h: String, _delete: bool) -> Result<(), NtStatus> {
        Ok(())
    }
    fn read(&mut self, h: &mut String, offset: u64, length: u32) -> Result<Vec<u8>, NtStatus> {
        let f = self.files.get(h.as_str()).ok_or(NtStatus::UNSUCCESSFUL)?;
        let at = usize::try_from(offset).unwrap().min(f.len());
        let end = (at + length as usize).min(f.len());
        Ok(f[at..end].to_vec())
    }
    fn write(&mut self, _h: &mut String, _at: WriteOffset, _d: &[u8]) -> Result<u32, NtStatus> {
        Err(NtStatus::NOT_SUPPORTED)
    }
}

fn file_contents() -> Vec<u8> {
    (0..5000u32).map(|i| (i % 251) as u8).collect()
}

/// The client's side of the dynamic channel "echo": replies with what it got.
struct ClientEcho;

impl DvcHandler for ClientEcho {
    fn open(&mut self, _channel_id: u32, _priority: u8) -> bool {
        true
    }
    fn message(&mut self, _channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        vec![data.to_vec()]
    }
    fn closed(&mut self, _channel_id: u32) {}
}

/// The server's side of "echo": greets when the channel opens and records what comes back;
/// `say` holds what it will send at the next `outgoing`.
#[derive(Default)]
struct ServerEcho {
    opened: Vec<u32>,
    got: Vec<Vec<u8>>,
    say: Vec<Vec<u8>>,
}

impl DvcServerHandler for ServerEcho {
    fn open(&mut self, channel_id: u32) -> Vec<Vec<u8>> {
        self.opened.push(channel_id);
        vec![b"hello".to_vec()]
    }
    fn message(&mut self, _channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        self.got.push(data.to_vec());
        Vec::new()
    }
    fn close(&mut self, _channel_id: u32) {}
    fn outgoing(&mut self, _channel_id: u32) -> Vec<Vec<u8>> {
        core::mem::take(&mut self.say)
    }
    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }
    fn as_any_mut(&mut self) -> Option<&mut dyn Any> {
        Some(self)
    }
}

fn client_host() -> ChannelHost {
    let mut host = ChannelHost::new();
    host.attach(
        "RDPSND",
        Box::new(SndChannel::new(
            SndClient::new(rdpsnd::Policy {
                formats: vec![pcm()],
                ..rdpsnd::Policy::default()
            })
            .unwrap(),
        )),
    )
    .unwrap();
    host.attach(
        "CLIPRDR",
        Box::new(ClipChannel::new(
            ClipSession::new(
                Role::Client,
                clip_session::Policy {
                    general_flags: CB_USE_LONG_FORMAT_NAMES,
                    ..clip_session::Policy::default()
                },
            )
            .unwrap(),
        )),
    )
    .unwrap();
    let mut mem = Mem::default();
    mem.files.insert("\\hello.txt".into(), file_contents());
    host.attach(
        "RDPDR",
        Box::new(DriveChannel::new(
            rdpdr::Session::new(
                mem,
                rdpdr::Policy::default(),
                vec![DriveSpec {
                    device_id: 3,
                    name: "Share".into(),
                    read_only: true,
                }],
            )
            .unwrap(),
        )),
    )
    .unwrap();
    let mut m = DvcManager::new(DvcLimits::default());
    m.register(b"echo", Box::new(ClientEcho)).unwrap();
    host.attach("drdynvc", Box::new(DvcChannel::new(m)))
        .unwrap();
    host
}

fn clip_server() -> ClipServerChannel {
    ClipServerChannel::new(
        ClipSession::new(
            Role::Server,
            clip_session::Policy {
                general_flags: CB_USE_LONG_FORMAT_NAMES,
                ..clip_session::Policy::default()
            },
        )
        .unwrap(),
    )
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

fn server_host() -> ServerChannelHost {
    let mut host = ServerChannelHost::new();
    host.attach("RDPSND", Box::new(snd_server(None))).unwrap();
    host.attach("CLIPRDR", Box::new(clip_server())).unwrap();
    host.attach(
        "RDPDR",
        Box::new(DriveServerChannel::new(
            DriveServer::new(rdpdr_server::ServerPolicy::default()).unwrap(),
        )),
    )
    .unwrap();
    let mut dvc = DvcServerChannel::new(DvcServerManager::new(DvcServerLimits::default()));
    // Asked for before the channel is even started: the Create Request waits for the capabilities.
    dvc.create_channel(b"echo", 0, Box::new(ServerEcho::default()))
        .unwrap();
    host.attach("drdynvc", Box::new(dvc)).unwrap();
    host
}

fn connected_rig() -> Rig {
    let mut r = Rig::new(client_host(), server_host(), ServerConfig::default());
    r.connect();
    r.run();
    r
}

fn echo_mut(r: &mut Rig, id: u32) -> &mut ServerEcho {
    r.shost
        .endpoint_mut::<DvcServerChannel>("drdynvc")
        .unwrap()
        .manager_mut()
        .handler_as_mut::<ServerEcho>(id)
        .unwrap()
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[test]
fn endpoints_start_only_when_the_channels_are_connected_and_the_session_is_active() {
    let r = connected_rig();
    // RDPSND: not started at the join, the Client Info or the capability sets; started at Active.
    let log: Vec<_> = r
        .started_log
        .iter()
        .filter(|(t, _)| *t != "other")
        .copied()
        .collect();
    assert_eq!(
        log,
        vec![
            ("joined", false),
            ("info", false),
            ("caps", false),
            ("active", true)
        ]
    );
    for n in ["RDPSND", "CLIPRDR", "RDPDR", "drdynvc"] {
        assert!(r.shost.is_started(n), "{n}");
    }
    assert!(r.shost.ungranted(&r.server).is_empty());
    assert_eq!(r.shost.queued(), 0);
}

#[test]
fn audio_server_negotiates_trains_and_streams_to_the_client() {
    let mut r = connected_rig();
    {
        let snd = r.shost.endpoint_mut::<SndServerChannel>("RDPSND").unwrap();
        assert_eq!(snd.server().state(), rdpsnd::ServerState::Ready);
        let ev = snd.take_events();
        assert!(ev.iter().any(|e| matches!(
            e,
            rdpsnd::ServerEvent::ClientFormats { formats, .. } if *formats == vec![pcm()]
        )));
        assert!(ev.contains(&rdpsnd::ServerEvent::Trained));
    }
    // The server streams a sample longer than a chunk; the client plays and confirms it.
    let sample: Vec<u8> = (0..3000u32).map(|i| (i % 97) as u8).collect();
    r.shost
        .endpoint_mut::<SndServerChannel>("RDPSND")
        .unwrap()
        .send_sample(10, 0, &sample)
        .unwrap();
    r.pump_server();
    let snd = r.chost.endpoint_mut::<SndChannel>("RDPSND").unwrap();
    let got = snd
        .take_events()
        .into_iter()
        .find_map(|e| match e {
            rdpsnd::Event::Sample(s) => Some(s),
            _ => None,
        })
        .expect("the client received the sample");
    assert_eq!(got.data, sample);
    let confirm = snd.client_mut().confirm(got.block_no, 20).unwrap();
    r.client
        .send_channel("RDPSND", &confirm.encode().unwrap())
        .unwrap();
    r.run();
    let snd = r.shost.endpoint_mut::<SndServerChannel>("RDPSND").unwrap();
    assert!(snd.take_events().iter().any(|e| matches!(
        e,
        rdpsnd::ServerEvent::Confirmed { block_no, .. } if *block_no == got.block_no
    )));
    assert_eq!(snd.server().unconfirmed(), 0);
    // And the server can end audio: the client sees the close.
    snd.close().unwrap();
    r.pump_server();
    assert!(
        r.chost
            .endpoint::<SndChannel>("RDPSND")
            .unwrap()
            .client()
            .is_closed()
    );
}

fn text(s: &str) -> LongFormatName {
    LongFormatName {
        format_id: 13,
        name: s.into(),
    }
}

#[test]
fn clipboard_runs_both_directions_through_the_two_hosts() {
    let mut r = connected_rig();
    {
        let clip = r
            .shost
            .endpoint_mut::<ClipServerChannel>("CLIPRDR")
            .unwrap();
        assert!(clip.session().is_active());
        assert!(
            clip.take_events()
                .iter()
                .any(|e| matches!(e, clip_session::Event::PeerCapabilities { .. }))
        );
    }
    // Client to server: a Format List, the server asks for the data, the client answers it.
    let clip = r.chost.endpoint_mut::<ClipChannel>("CLIPRDR").unwrap();
    let pdu = clip.session_mut().local_copy(&[text("")]).unwrap();
    clip.send(&pdu).unwrap();
    r.pump_client();
    let clip = r
        .shost
        .endpoint_mut::<ClipServerChannel>("CLIPRDR")
        .unwrap();
    assert!(
        clip.take_events()
            .iter()
            .any(|e| matches!(e, clip_session::Event::RemoteFormats(f) if f[0].id == 13))
    );
    let req = clip.session_mut().request_data(13).unwrap();
    clip.send(&req).unwrap();
    r.pump_server();
    let big: Vec<u8> = (0..4000u32).map(|i| (i % 7) as u8).collect();
    let clip = r.chost.endpoint_mut::<ClipChannel>("CLIPRDR").unwrap();
    assert!(
        clip.take_events()
            .iter()
            .any(|e| matches!(e, clip_session::Event::DataRequested { format_id: 13 }))
    );
    let rsp = clip
        .session_mut()
        .respond_data(13, Some(big.clone()))
        .unwrap();
    clip.send(&rsp).unwrap();
    r.pump_client();
    let clip = r
        .shost
        .endpoint_mut::<ClipServerChannel>("CLIPRDR")
        .unwrap();
    assert!(clip.take_events().iter().any(|e| matches!(
        e,
        clip_session::Event::Data { format_id: 13, data } if data.as_bytes() == big.as_slice()
    )));
    // Server to client: the server copies, the client sees the list.
    let pdu = clip.session_mut().local_copy(&[text("")]).unwrap();
    clip.send(&pdu).unwrap();
    r.pump_server();
    let clip = r.chost.endpoint_mut::<ClipChannel>("CLIPRDR").unwrap();
    assert!(
        clip.take_events()
            .iter()
            .any(|e| matches!(e, clip_session::Event::RemoteFormats(f) if f[0].id == 13))
    );
}

fn completion_body(r: &mut Rig) -> CompletionBody {
    r.shost
        .endpoint_mut::<DriveServerChannel>("RDPDR")
        .unwrap()
        .take_events()
        .into_iter()
        .find_map(|e| match e {
            rdpdr_server::ServerEvent::Completion { completion, .. } => Some(completion.body),
            _ => None,
        })
        .expect("a completion arrived")
}

#[test]
fn drive_server_announces_and_reads_the_clients_file_through_the_two_hosts() {
    let mut r = connected_rig();
    {
        let d = r.shost.endpoint_mut::<DriveServerChannel>("RDPDR").unwrap();
        assert_eq!(d.server().state(), rdpdr_server::ServerState::Ready);
        assert!(d.server().has_device(3), "the client's drive was announced");
        let ev = d.take_events();
        assert!(ev.contains(&rdpdr_server::ServerEvent::Ready));
        assert!(ev.contains(&rdpdr_server::ServerEvent::UserLoggedOnSent));
    }
    // Open and read the 5000 octets (the answer crosses four chunks) through the client's backend.
    let mut create = rdpdr::CreateRequest {
        desired_access: 0x80,
        allocation_size: 0,
        file_attributes: 0,
        shared_access: 7,
        create_disposition: 1,
        create_options: 0,
        path: vec![0, 0],
    };
    create.set_path("\\hello.txt");
    r.shost
        .endpoint_mut::<DriveServerChannel>("RDPDR")
        .unwrap()
        .send_request(0, 3, 0, RequestBody::Create(create))
        .unwrap();
    r.pump_server();
    let CompletionBody::Create { file_id, .. } = completion_body(&mut r) else {
        panic!("not a create completion")
    };
    r.shost
        .endpoint_mut::<DriveServerChannel>("RDPDR")
        .unwrap()
        .send_request(
            0,
            3,
            file_id,
            RequestBody::Read {
                length: 5000,
                offset: 0,
            },
        )
        .unwrap();
    r.pump_server();
    let CompletionBody::Read(data) = completion_body(&mut r) else {
        panic!("not a read completion")
    };
    assert_eq!(data, file_contents());
}

#[test]
fn dynamic_channel_is_created_by_the_server_and_carries_data_both_ways() {
    let mut r = connected_rig();
    // The Create Request waited for the capabilities response, then the client accepted: the
    // handler opened, greeted, and the client's echo of the greeting came back.
    let e = echo_mut(&mut r, 1);
    assert_eq!(e.opened, vec![1]);
    assert_eq!(e.got, vec![b"hello".to_vec()]);
    let dvc = r.shost.endpoint::<DvcServerChannel>("drdynvc").unwrap();
    assert!(dvc.manager().is_open(1));
    assert_eq!(dvc.manager().version(), Some(3));
    // A message sent later, longer than a PDU, comes back whole.
    let big: Vec<u8> = (0..9000u32).map(|i| (i % 253) as u8).collect();
    r.shost
        .endpoint_mut::<DvcServerChannel>("drdynvc")
        .unwrap()
        .send(1, &big)
        .unwrap();
    r.pump_server();
    let e = echo_mut(&mut r, 1);
    assert_eq!(e.got.len(), 2);
    assert_eq!(e.got[1], big);
}

#[test]
fn a_handlers_own_output_is_collected_at_the_next_pump() {
    let mut r = connected_rig();
    echo_mut(&mut r, 1).say.push(b"spontaneous".to_vec());
    // Nothing was filed with `send`: only the manager's poll of the handler can send it.
    r.pump_server();
    let e = echo_mut(&mut r, 1);
    assert_eq!(e.got.last().unwrap(), b"spontaneous");
}

#[test]
fn the_graphics_server_is_hosted_on_a_dynamic_channel_and_draws_to_the_client() {
    let client = EgfxClient::new(
        EgfxConfig::new(vec![CapSet::V81(CAPS_FLAG_SMALL_CACHE), CapSet::V10(0)]).unwrap(),
    );
    let mut host = ChannelHost::new();
    let mut m = DvcManager::new(DvcLimits::default());
    m.register(egfx::CHANNEL_NAME, client.handler_with_initial_messages())
        .unwrap();
    host.attach("drdynvc", Box::new(DvcChannel::new(m)))
        .unwrap();
    let mut shost = ServerChannelHost::new();
    let mut dvc = DvcServerChannel::new(DvcServerManager::new(DvcServerLimits::default()));
    let id = dvc
        .create_channel(
            egfx::CHANNEL_NAME,
            0,
            Box::new(EgfxServerHandler::new(EgfxServer::new(
                EgfxServerConfig::new(),
            ))),
        )
        .unwrap();
    shost.attach("drdynvc", Box::new(dvc)).unwrap();
    let mut r = Rig::new(host, shost, ServerConfig::default());
    r.connect();
    r.run();
    let g = r
        .shost
        .endpoint_mut::<DvcServerChannel>("drdynvc")
        .unwrap()
        .manager_mut()
        .handler_as_mut::<EgfxServerHandler>(id)
        .unwrap();
    // The client advertised and the server confirmed, both through the hosted channel.
    assert!(g.server().confirmed().is_some());
    {
        let s = g.server_mut();
        s.reset_graphics(64, 64, vec![]).unwrap();
        s.create_surface(1, 64, 64, PixelFormat::Xrgb8888).unwrap();
        s.begin_frame(None).unwrap();
        s.solid_fill(
            1,
            Color32 {
                b: 1,
                g: 2,
                r: 3,
                xa: 0xFF,
            },
            vec![Rect16 {
                left: 0,
                top: 0,
                right: 64,
                bottom: 64,
            }],
        )
        .unwrap();
        s.end_frame().unwrap();
    }
    r.pump_server();
    assert_eq!(client.surface_ids(), vec![1]);
    let px = client.with_surface(1, |s| s.bgra[0..4].to_vec()).unwrap();
    assert_eq!(px, vec![1, 2, 3, 0xFF]);
    // The client acknowledged the frame: through the channel and back into the hosted driver.
    let g = r
        .shost
        .endpoint::<DvcServerChannel>("drdynvc")
        .unwrap()
        .manager()
        .handler_as::<EgfxServerHandler>(id)
        .unwrap();
    assert!(g.server().unacked_frames().is_empty());
    assert_eq!(g.server().total_frames_decoded(), 1);
}

#[test]
fn a_channel_the_client_did_not_request_is_never_started_and_nothing_is_sent_on_it() {
    // The client asks for the clipboard only; the server host also has audio, drives and DVC.
    let mut chost = ChannelHost::new();
    chost
        .attach(
            "CLIPRDR",
            Box::new(ClipChannel::new(
                ClipSession::new(Role::Client, clip_session::Policy::default()).unwrap(),
            )),
        )
        .unwrap();
    let mut r = Rig::new(chost, server_host(), ServerConfig::default());
    r.connect();
    r.run();
    let mut un = r.shost.ungranted(&r.server);
    un.sort();
    assert_eq!(un, vec!["RDPDR", "RDPSND", "drdynvc"]);
    assert!(r.shost.is_started("CLIPRDR"));
    for n in ["RDPDR", "RDPSND", "drdynvc"] {
        assert!(!r.shost.is_started(n), "{n}");
    }
    assert_eq!(r.shost.queued(), 0);
    assert!(
        r.chost
            .endpoint::<ClipChannel>("CLIPRDR")
            .unwrap()
            .session()
            .is_active()
    );
}

#[test]
fn data_on_a_channel_nobody_attached_is_left_to_the_caller() {
    let mut chost = client_host();
    chost
        .attach(
            "OTHER",
            Box::new(ClipChannel::new(
                ClipSession::new(Role::Client, clip_session::Policy::default()).unwrap(),
            )),
        )
        .unwrap();
    let mut r = Rig::new(chost, server_host(), ServerConfig::default());
    r.connect();
    r.run();
    r.client.send_channel("OTHER", b"stray").unwrap();
    r.run();
    assert!(r.server_rest.iter().any(|e| matches!(
        e,
        ServerEvent::ChannelData { name, data, .. } if name == "OTHER" && data == b"stray"
    )));
    // Whereas the attached channels' data never shows up among the unconsumed events.
    assert!(
        !r.server_rest
            .iter()
            .any(|e| matches!(e, ServerEvent::ChannelData { name, .. } if name != "OTHER"))
    );
}

#[test]
fn a_driver_error_is_reported_with_its_channel_and_the_others_keep_working() {
    let mut r = connected_rig();
    // Garbage on the clipboard channel.
    r.client.send_channel("CLIPRDR", &[0xFF; 12]).unwrap();
    let errs = r.run_errs();
    assert!(
        matches!(errs.as_slice(), [HostError::Endpoint { channel, .. }] if channel == "CLIPRDR"),
        "{errs:?}"
    );
    // The dynamic channel still carries data.
    r.shost
        .endpoint_mut::<DvcServerChannel>("drdynvc")
        .unwrap()
        .send(1, b"still here")
        .unwrap();
    r.pump_server();
    assert_eq!(echo_mut(&mut r, 1).got.last().unwrap(), b"still here");
}

#[test]
fn output_queued_before_the_session_is_active_waits_and_is_not_an_error() {
    let mut host = ServerChannelHost::new();
    host.attach("CLIPRDR", Box::new(clip_server())).unwrap();
    let mut server = ServerSession::new(ServerConfig::default()).unwrap();
    host.endpoint_mut::<ClipServerChannel>("CLIPRDR")
        .unwrap()
        .send(&ClipPdu::MonitorReady)
        .unwrap();
    host.pump(&mut server).unwrap();
    assert_eq!(host.queued(), 1);
    // A session that is not active does not make the poll fail either.
    host.poll(&mut server, 1000).unwrap();
    assert_eq!(host.queued(), 1);
}

#[test]
fn attach_validates_names_like_the_client_host() {
    let mk = || -> Box<dyn ServerChannelEndpoint> { Box::new(clip_server()) };
    let mut host = ServerChannelHost::new();
    for bad in ["", "toolong8", "sp ace", "tab\t"] {
        assert!(
            matches!(host.attach(bad, mk()), Err(HostError::Attach(_))),
            "{bad:?}"
        );
    }
    host.attach("CLIPRDR", mk()).unwrap();
    assert!(matches!(
        host.attach("CLIPRDR", mk()),
        Err(HostError::Attach("channel attached twice"))
    ));
    let mut full = ServerChannelHost::new();
    for i in 0..31 {
        full.attach(&format!("c{i}"), mk()).unwrap();
    }
    assert!(matches!(
        full.attach("c31", mk()),
        Err(HostError::Attach("more than 31 channels"))
    ));
    assert_eq!(host.names(), vec!["CLIPRDR".to_string()]);
}

/// A client endpoint that never answers.
struct Mute;

impl ChannelEndpoint for Mute {
    fn receive(&mut self, _now_ms: u64, _m: &[u8]) -> Result<Vec<Vec<u8>>, EndpointError> {
        Ok(Vec::new())
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

#[test]
fn poll_runs_the_drivers_timers() {
    let mut chost = ChannelHost::new();
    chost.attach("RDPSND", Box::new(Mute)).unwrap();
    let mut shost = ServerChannelHost::new();
    shost
        .attach("RDPSND", Box::new(snd_server(Some(1000))))
        .unwrap();
    let mut r = Rig::new(chost, shost, ServerConfig::default());
    r.connect();
    r.run();
    let state = |r: &Rig| {
        r.shost
            .endpoint::<SndServerChannel>("RDPSND")
            .unwrap()
            .server()
            .state()
    };
    assert_eq!(state(&r), rdpsnd::ServerState::AwaitClientFormats);
    r.shost.poll(&mut r.server, 500).unwrap();
    assert_eq!(state(&r), rdpsnd::ServerState::AwaitClientFormats);
    r.shost.poll(&mut r.server, 5000).unwrap();
    assert_eq!(state(&r), rdpsnd::ServerState::Terminated);
    assert!(
        r.shost
            .endpoint_mut::<SndServerChannel>("RDPSND")
            .unwrap()
            .take_events()
            .contains(&rdpsnd::ServerEvent::Terminated("client formats"))
    );
}

// ---- RAIL -------------------------------------------------------------------------------------

fn rail_pair(client_asks_for_remote_programs: bool, hidef: bool) -> Rig {
    let rp = RemoteProgramsCaps {
        rail_support_level: rail::level::SUPPORTED | rail::level::HANDSHAKE_EX_SUPPORTED,
    };
    let wl = WindowListCaps {
        wnd_support_level: rail::window_level::SUPPORTED_EX,
        num_icon_caches: 3,
        num_icon_cache_entries: 12,
    };
    let mut chost = ChannelHost::new();
    chost
        .attach(
            "RAIL",
            Box::new(RailChannel::new(RailClient::new(rail::Policy {
                build_number: 7601,
                ..rail::Policy::default()
            }))),
        )
        .unwrap();
    let server = RailServer::new(rail_server::ServerPolicy {
        build_number: 9600,
        enhanced_remote_app: true,
        ..rail_server::ServerPolicy::default()
    });
    let (srp, swl) = server.demand_active_caps();
    let mut caps = default_capabilities(1024, 768);
    for (t, e) in [
        (CAPSTYPE_RAIL, srp.encode().unwrap()),
        (CAPSTYPE_WINDOW, swl.encode().unwrap()),
    ] {
        caps.push(CapabilitySet::Unknown {
            cap_type: t,
            data: e[4..].to_vec(),
        });
    }
    let mut shost = ServerChannelHost::new();
    shost
        .attach("RAIL", Box::new(RailServerChannel::new(server)))
        .unwrap();
    let mut r = Rig::new(
        chost,
        shost,
        ServerConfig {
            capabilities: caps,
            ..ServerConfig::default()
        },
    );
    if client_asks_for_remote_programs {
        r.client.set_remote_programs(rp, wl, hidef).unwrap();
    }
    r
}

#[test]
fn remote_programs_handshake_and_execute_run_through_the_two_hosts() {
    let mut r = rail_pair(true, false);
    r.connect();
    r.run();
    {
        let rail = r.shost.endpoint_mut::<RailServerChannel>("RAIL").unwrap();
        let ev = rail.take_events();
        assert!(ev.iter().any(|e| matches!(
            e,
            rail_server::ServerEvent::Handshake { build_number: 7601 }
        )));
        assert!(
            ev.iter()
                .any(|e| matches!(e, rail_server::ServerEvent::ClientInformation { .. }))
        );
        assert_ne!(
            rail.server().state(),
            rail_server::ServerState::Uninitialized
        );
    }
    // The client launches a program; the server's host reports it and answers.
    let exec = RailClientPdu::Exec(ClientExec {
        flags: 0,
        exe_or_file: WString::from_text("calc.exe"),
        working_dir: WString::from_text(""),
        arguments: WString::from_text(""),
    });
    r.chost
        .endpoint_mut::<RailChannel>("RAIL")
        .unwrap()
        .send(0, &exec)
        .unwrap();
    r.pump_client();
    let rail = r.shost.endpoint_mut::<RailServerChannel>("RAIL").unwrap();
    assert!(rail.take_events().iter().any(|e| matches!(
        e,
        rail_server::ServerEvent::Execute(x) if x.exe_or_file == WString::from_text("calc.exe")
    )));
    rail.send(&RailServerPdu::ExecResult(ExecResult {
        flags: 0,
        exec_result: rail::exec_result::S_OK,
        raw_result: 0,
        exe_or_file: WString::from_text("calc.exe"),
    }))
    .unwrap();
    r.pump_server();
    let ev = r
        .chost
        .endpoint_mut::<RailChannel>("RAIL")
        .unwrap()
        .take_events();
    assert!(ev.iter().any(|e| matches!(
        e,
        rail::Event::ExecResult {
            status: rail::ExecStatus::Ok,
            ..
        }
    )));
}

#[test]
fn a_client_without_the_remote_programs_sets_fails_the_rail_endpoint_at_start() {
    // The client requests the RAIL channel but never sets the capability sets.
    let mut r = rail_pair(false, false);
    r.run();
    r.client.security_upgrade_done().unwrap();
    r.server.security_upgrade_done().unwrap();
    let errs = r.run_errs();
    assert!(
        matches!(errs.as_slice(), [HostError::Endpoint { channel, error }]
            if channel == "RAIL" && error.0.contains("capability sets")),
        "{errs:?}"
    );
}

#[test]
fn enhanced_remote_app_follows_the_client_infos_hidef_flag() {
    for hidef in [false, true] {
        let mut r = rail_pair(true, hidef);
        r.connect();
        r.run();
        let rail = r.shost.endpoint::<RailServerChannel>("RAIL").unwrap();
        assert_eq!(rail.server().enhanced_remote_app(), hidef, "hidef {hidef}");
    }
}

// ---- the end of the session ------------------------------------------------------------------

/// How the session ends in `drivers_are_terminated_when_the_session_ends`.
#[derive(Clone, Copy, Debug)]
enum End {
    /// The client sends its Disconnect Provider Ultimatum: a `ServerEvent::Disconnected`.
    ClientUltimatum,
    /// The server disconnects itself: no event, the state changes.
    ServerDisconnect,
    /// The server session fails on octets it cannot read: no event, the state is `Failed`.
    Failure,
}

fn make_the_session_end(r: &mut Rig, how: End) {
    match how {
        End::ClientUltimatum => {
            r.client.disconnect().unwrap();
            // The packets reach the session; its events go to the host.
            r.run();
        }
        End::ServerDisconnect => r.server.disconnect().unwrap(),
        End::Failure => {
            assert!(r.server.feed(&[0xff; 64]).is_err());
            assert_eq!(r.server.state(), ServerState::Failed);
        }
    }
}

#[test]
fn drivers_are_terminated_when_the_session_ends() {
    for how in [End::ClientUltimatum, End::ServerDisconnect, End::Failure] {
        let mut r = connected_rig();
        // A request the client has not answered: it is outstanding when the session ends.
        let mut create = rdpdr::CreateRequest {
            desired_access: 0x80,
            allocation_size: 0,
            file_attributes: 0,
            shared_access: 7,
            create_disposition: 1,
            create_options: 0,
            path: vec![0, 0],
        };
        create.set_path("\\hello.txt");
        let drive = r.shost.endpoint_mut::<DriveServerChannel>("RDPDR").unwrap();
        drive.take_events();
        let id = drive
            .send_request(0, 3, 0, RequestBody::Create(create))
            .unwrap();
        assert_eq!(drive.server().state(), rdpdr_server::ServerState::Ready);
        assert_ne!(
            r.shost
                .endpoint::<SndServerChannel>("RDPSND")
                .unwrap()
                .server()
                .state(),
            rdpsnd::ServerState::Terminated
        );
        assert!(!r.shost.is_ended());

        make_the_session_end(&mut r, how);
        // Whatever ended it, the host learns of it at its next call.
        r.shost.pump(&mut r.server).unwrap();
        assert!(r.shost.is_ended(), "{how:?}");

        let drive = r.shost.endpoint_mut::<DriveServerChannel>("RDPDR").unwrap();
        assert_eq!(
            drive.server().state(),
            rdpdr_server::ServerState::Terminated,
            "{how:?}"
        );
        assert!(
            drive
                .take_events()
                .contains(&rdpdr_server::ServerEvent::Aborted {
                    device_id: 3,
                    completion_id: id,
                    reason: rdpdr_server::AbortReason::ChannelClosed,
                }),
            "{how:?}: the outstanding request is aborted"
        );
        assert_eq!(
            r.shost
                .endpoint::<SndServerChannel>("RDPSND")
                .unwrap()
                .server()
                .state(),
            rdpsnd::ServerState::Terminated,
            "{how:?}"
        );
        // The Close PDU and the queued request are not sent: nothing is waiting, a later call
        // does not end the drivers a second time and refuses nothing.
        assert_eq!(r.shost.queued(), 0, "{how:?}");
        r.shost.poll(&mut r.server, 10_000).unwrap();
        r.shost.pump(&mut r.server).unwrap();
        assert!(
            r.shost
                .endpoint_mut::<DriveServerChannel>("RDPDR")
                .unwrap()
                .take_events()
                .is_empty(),
            "{how:?}: the drivers are ended once"
        );
    }
}

#[test]
fn the_remote_programs_driver_refuses_work_after_the_session_ends() {
    let mut r = rail_pair(true, false);
    r.connect();
    r.run();
    let pdu = RailServerPdu::ExecResult(ExecResult {
        flags: 0,
        exec_result: rail::exec_result::S_OK,
        raw_result: 0,
        exe_or_file: WString::from_text("calc.exe"),
    });
    let rail = r.shost.endpoint_mut::<RailServerChannel>("RAIL").unwrap();
    assert!(!rail.has_ended());
    // Refused for its own reason while the session lives (no request to answer).
    assert!(rail.send(&pdu).unwrap_err().0.contains("unsolicited"));
    r.server.disconnect().unwrap();
    r.shost.pump(&mut r.server).unwrap();
    let rail = r.shost.endpoint_mut::<RailServerChannel>("RAIL").unwrap();
    assert!(rail.has_ended());
    assert!(rail.send(&pdu).unwrap_err().0.contains("session ended"));
    assert!(
        rail.receive(0, b"x")
            .unwrap_err()
            .0
            .contains("session ended")
    );
    assert_eq!(r.shost.queued(), 0);
}

// ---- VCChunkSize ------------------------------------------------------------------------------

/// A client endpoint that keeps every message it is given.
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

fn caps_with_chunk(chunk: Option<u32>) -> Vec<CapabilitySet> {
    let mut caps = default_capabilities(1024, 768);
    for c in &mut caps {
        if let CapabilitySet::VirtualChannel(v) = c {
            v.vc_chunk_size = chunk;
        }
    }
    caps
}

#[test]
fn server_output_uses_the_servers_chunk_size_when_the_client_sent_one_too() {
    // MS-RDPBCGR 2.2.7.1.10 and 3.1.5.2.1: the server's VCChunkSize governs when the client's set
    // carries the field too; the client's value is ignored, so a larger client value does not
    // raise it and a smaller one does not lower it. (server, client, chunk size on the wire)
    for (server, client, want) in [
        (None, None, 1600usize),
        (Some(8000), None, 1600),
        (None, Some(8000), 1600),
        (Some(8000), Some(4000), 8000),
        (Some(4000), Some(16256), 4000),
        (Some(16256), Some(1600), 16256),
    ] {
        let mut chost = ChannelHost::new();
        chost.attach("RDPSND", Box::new(Record::default())).unwrap();
        let mut shost = ServerChannelHost::new();
        shost.attach("RDPSND", Box::new(snd_server(None))).unwrap();
        let mut r = Rig::new(
            chost,
            shost,
            ServerConfig {
                capabilities: caps_with_chunk(server),
                ..ServerConfig::default()
            },
        );
        r.client = client_session_with(&r.chost, caps_with_chunk(client));
        r.connect();
        r.run();
        assert_eq!(
            r.server.send_chunk_size(),
            want,
            "server {server:?} client {client:?}"
        );
        // The driver's own message is the Server Audio Formats PDU, already delivered; this one is
        // 20000 octets that the client's Record keeps whole.
        let before = r.chost.endpoint::<Record>("RDPSND").unwrap().got.len();
        let message: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
        r.shost
            .endpoint_mut::<SndServerChannel>("RDPSND")
            .unwrap()
            .queue_raw(message.clone());
        r.shost.pump(&mut r.server).unwrap();
        let mut packets = Vec::new();
        while let Some(p) = r.server.poll_transmit() {
            packets.push(p);
        }
        // Every chunk carries at most `want` octets of data: the packets are the length over the
        // chunk size (each adds headers, so a full chunk is longer than `want` on the wire).
        assert_eq!(
            packets.len(),
            message.len().div_ceil(want),
            "server {server:?} client {client:?}"
        );
        for p in &packets {
            r.client.feed(p).unwrap();
        }
        r.run();
        let rec = r.chost.endpoint::<Record>("RDPSND").unwrap();
        assert_eq!(rec.got.len(), before + 1);
        assert_eq!(rec.got.last().unwrap(), &message);
    }
}

#[test]
fn closing_a_dynamic_channel_from_the_server_reaches_the_client() {
    // Mutation audit (server_channel_host.rs 1026): the Close PDU the manager returns is sent.
    let mut r = connected_rig();
    assert!(
        r.chost
            .endpoint::<DvcChannel>("drdynvc")
            .unwrap()
            .manager()
            .is_open(1)
    );
    r.shost
        .endpoint_mut::<DvcServerChannel>("drdynvc")
        .unwrap()
        .close(1)
        .unwrap();
    r.pump_server();
    assert!(
        !r.chost
            .endpoint::<DvcChannel>("drdynvc")
            .unwrap()
            .manager()
            .is_open(1)
    );
}

// ---------------------------------------------------------------------------------------------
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

#[test]
fn a_tunnelled_channel_is_created_under_the_name_the_client_requested() {
    // The server attaches under other spellings than the client's `RDPSND` and `CLIPRDR`.
    let mut shost = ServerChannelHost::new();
    shost.attach("rdpsnd", Box::new(snd_server(None))).unwrap();
    shost.attach("cliprdr", Box::new(Keep::default())).unwrap();
    shost
        .attach(
            "drdynvc",
            Box::new(DvcServerChannel::new(DvcServerManager::new(
                DvcServerLimits::default(),
            ))),
        )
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
    for n in ["RDPSND", "cliprdr"] {
        assert!(r.shost.is_started(n), "{n}");
        assert!(r.shost.is_tunnelled(n), "{n}");
    }
    let dvc = r.shost.endpoint::<DvcServerChannel>("drdynvc").unwrap();
    // MS-RDPEDYC 3.1.5.4.2: the name in the client's Network Data, not the server's spelling.
    assert_eq!(dvc.manager().channel_name(1), Some(&b"RDPSND"[..]));
    assert_eq!(dvc.manager().channel_name(2), Some(&b"CLIPRDR"[..]));
}

#[test]
fn granted_channels_are_tunnelled_when_both_sides_set_udp_preferred_and_carry_data_both_ways() {
    let mut r = tunnel_rig(Some(BOTH), Some(BOTH));
    assert!(r.client.multitransport_sent());
    for n in ["RDPSND", "CLIPRDR", "RDPDR"] {
        assert!(r.shost.is_tunnelled(n), "{n}");
    }
    assert!(!r.shost.is_tunnelled("drdynvc"));
    let dvc = r.shost.endpoint::<DvcServerChannel>("drdynvc").unwrap();
    assert!(dvc.manager().is_static_channel(1));
    assert!(dvc.manager().is_static_channel(2));
    // The real audio driver negotiated through the dynamic channel: the Server Audio Formats went
    // out at start, the client answered, the training round ran.
    {
        let snd = r.shost.endpoint_mut::<SndServerChannel>("RDPSND").unwrap();
        assert_eq!(snd.server().state(), rdpsnd::ServerState::Ready);
        let ev = snd.take_events();
        assert!(ev.iter().any(|e| matches!(
            e,
            rdpsnd::ServerEvent::ClientFormats { formats, .. } if *formats == vec![pcm()]
        )));
        assert!(ev.contains(&rdpsnd::ServerEvent::Trained));
    }
    // The driver that the client has no handler for: refused, and nothing queued for it.
    assert!(matches!(
        r.shost.tunnel_refused("RDPDR"),
        Some(TunnelRefusal::Status(st)) if st < 0
    ));
    assert_eq!(r.shost.tunnel_refused("CLIPRDR"), None);
    // The start message of CLIPRDR ("hi") came through the tunnel, flagged FIRST and LAST.
    let clip = tunnel_end(&mut r, b"CLIPRDR");
    assert_eq!(clip.whole, vec![b"hi".to_vec()]);
    assert_eq!(clip.blocks, vec![(3, 2, 2)]);
    // A message of 100,000 octets from the client reaches the driver whole.
    let up: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    r.chost
        .endpoint_mut::<DvcChannel>("drdynvc")
        .unwrap()
        .queue_message(2, &up)
        .unwrap();
    r.pump_client();
    assert_eq!(r.shost.endpoint::<Keep>("CLIPRDR").unwrap().got, vec![up]);
    // And 70,000 octets from the driver reach the client in blocks that carry the flags and the
    // total.
    let down: Vec<u8> = (0..70_000u32).map(|i| (i % 249) as u8).collect();
    r.shost
        .endpoint_mut::<Keep>("CLIPRDR")
        .unwrap()
        .out
        .push(down.clone());
    r.pump_server();
    let clip = tunnel_end(&mut r, b"CLIPRDR");
    assert_eq!(clip.whole.len(), 2);
    assert_eq!(clip.whole[1], down);
    let blocks = &clip.blocks[1..];
    assert!(blocks.len() > 1);
    assert_eq!(blocks[0].0 & 3, 1);
    assert_eq!(blocks.last().unwrap().0 & 3, 2);
    assert!(blocks.iter().all(|b| b.1 == 70_000));
    assert_eq!(blocks.iter().map(|b| b.2).sum::<usize>(), 70_000);
    // An audio sample longer than a block, from the real driver to the real client driver.
    let sample: Vec<u8> = (0..3000u32).map(|i| (i % 97) as u8).collect();
    r.shost
        .endpoint_mut::<SndServerChannel>("RDPSND")
        .unwrap()
        .send_sample(10, 0, &sample)
        .unwrap();
    r.pump_server();
    let snd = tunnel_end(&mut r, b"RDPSND").snd.as_mut().unwrap();
    let got = snd
        .take_events()
        .into_iter()
        .find_map(|e| match e {
            rdpsnd::Event::Sample(s) => Some(s),
            _ => None,
        })
        .expect("the sample crossed the tunnel");
    assert_eq!(got.data, sample);
}

#[test]
fn data_on_a_tunnelled_static_channel_is_dropped_and_nothing_is_sent_on_it() {
    let mut r = tunnel_rig(Some(BOTH), Some(BOTH));
    r.server_rest.clear();
    // MS-RDPEDYC 3.1.5.4.1: no data on the static channel. A message that would be an error for
    // the driver (an unknown `rdpsnd` message type) is consumed and ignored.
    r.client
        .send_channel("RDPSND", &[0xEE, 0x00, 0x04, 0x00, 1, 2, 3, 4])
        .unwrap();
    r.client.send_channel("CLIPRDR", b"stray").unwrap();
    let errs = r.run_errs();
    assert!(errs.is_empty(), "{errs:?}");
    assert!(r.server_rest.is_empty());
    assert!(r.shost.endpoint::<Keep>("CLIPRDR").unwrap().got.is_empty());
    // And the client's static channels received nothing either, from the start on.
    for n in ["RDPSND", "CLIPRDR", "RDPDR"] {
        assert!(r.chost.endpoint::<Record>(n).unwrap().got.is_empty(), "{n}");
    }
    // The driver's later output still goes only by the dynamic channel.
    r.shost
        .endpoint_mut::<Keep>("RDPDR")
        .unwrap()
        .out
        .push(b"x".to_vec());
    r.pump_server();
    assert_eq!(r.shost.queued(), 0);
}

#[test]
fn tunnelling_needs_the_flag_on_both_sides() {
    for (client, server) in [
        (Some(SOFTSYNC_TCP_TO_UDP), Some(BOTH)),
        (Some(BOTH), Some(SOFTSYNC_TCP_TO_UDP)),
        (None, Some(BOTH)),
        (Some(BOTH), None),
    ] {
        let r = tunnel_rig(client, server);
        for n in ["RDPSND", "CLIPRDR", "RDPDR", "drdynvc"] {
            assert!(!r.shost.is_tunnelled(n), "{n} {client:?} {server:?}");
        }
        // The static channels work as before: the driver's first message is on the static channel
        // and no dynamic channel was created.
        assert!(
            !r.chost.endpoint::<Record>("RDPSND").unwrap().got.is_empty(),
            "{client:?} {server:?}"
        );
        let dvc = r.shost.endpoint::<DvcServerChannel>("drdynvc").unwrap();
        assert!(!dvc.manager().is_static_channel(1));
        assert!(!dvc.manager().is_open(1));
    }
}
