//! The channels and the rest of the Active state, against a richer client than `rdpconnect::run`: this crate's `Session`
//! with `ChannelHost`, the dynamic channel manager and the graphics pipeline client driver, and the clipboard client.
//! The client is test code in this file; it reuses `rdpconnect`'s TLS channel, trust policy and `CredSSP` step.
//!
//! What this proves: the server's EGFX frames (`ClearCodec` and uncompressed), clipboard echo, input counting, Refresh Rect,
//! Suppress Output, Shutdown Request and the plain no-TLS path work against this repository's own client. It does not prove
//! anything about a Windows client: both ends are this portfolio's.

#![allow(
    clippy::too_many_lines,
    clippy::struct_excessive_bools,
    clippy::field_reassign_with_default,
    clippy::clone_on_copy
)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rdpconnect::nla::{NlaParams, run_credssp};
use rdpconnect::tlschan::{Step, TlsChannel};
use rdpconnect::trust::{Fingerprint, PinAuthenticator};
use rdpconnect::{Credentials, Options, SharedRng, TrustPolicy};
use rdpkit::channel_host::{ChannelHost, ClipChannel, DvcChannel};
use rdpkit::clip::LongFormatName;
use rdpkit::clip_session::{self, ClipSession, Policy, Role};
use rdpkit::dvc_manager::{DvcLimits, DvcManager};
use rdpkit::egfx::{self, CapSet};
use rdpkit::egfx_client::{EgfxClient, EgfxConfig};
use rdpkit::info::Password;
use rdpkit::input::{
    FastPathEvent, InputEvent, InputPduData, KeyboardEvent, PointerEvent, SlowPathEvent,
};
use rdpkit::screen::Screen;
use rdpkit::session::{Event, McsPdu, SecurityPolicy, Session, State, client_info};
use rdpkit::share::{DataBody, DataPdu, STREAM_LOW};
use rdpkit::update::{
    InclusiveRect, PDUTYPE2_REFRESH_RECT, PDUTYPE2_SUPPRESS_OUTPUT, RefreshRect, SuppressOutput,
};
use rdpserve::cert::{self, GenerateParams};
use rdpserve::display::EgfxCodec;
use rdpserve::tlsserver::Versions;
use rdpserve::{Account, Log, Report, Security, ServeOptions, pattern, serve_connection};
use tlskit::tls::ConfigBuilder;
use tlskit_io::random::OsRandom;

const USER: &str = "lab-user-xyz";
const DOMAIN: &str = "LABDOM";
const PASSWORD: &str = "rdpserve-test-password-not-real";
const W: u16 = 192;
const H: u16 = 128;

struct Served {
    addr: SocketAddr,
    fingerprint: Fingerprint,
    handle: JoinHandle<(Report, Vec<String>)>,
}

fn serve(frames: u32, tweak: impl FnOnce(&mut ServeOptions) + Send + 'static) -> Served {
    let g = cert::generate(
        &GenerateParams::now("rdpserve channels", vec![]),
        &mut OsRandom,
    )
    .unwrap();
    let fingerprint = Fingerprint(g.identity.fingerprint());
    let mut opts = ServeOptions::new(Security::Tls {
        identity: g.identity,
        versions: Versions::default(),
        account: Some(Account::new(USER, DOMAIN, PASSWORD)),
    });
    opts.width = W;
    opts.height = H;
    opts.fps = 30;
    opts.frames = frames;
    opts.egfx_wait = Duration::from_secs(10);
    opts.connect_timeout = Duration::from_secs(40);
    tweak(&mut opts);
    spawn(opts, fingerprint)
}

fn spawn(opts: ServeOptions, fingerprint: Fingerprint) -> Served {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let log = Log::capturing();
        let report = serve_connection(stream, &opts, &log);
        (report, log.captured())
    });
    Served {
        addr,
        fingerprint,
        handle,
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The client
// ---------------------------------------------------------------------------------------------------------------

struct Lab {
    session: Session,
    host: ChannelHost,
    chan: TlsChannel<TcpStream>,
    screen: Screen,
    egfx: EgfxClient,
    now: Instant,
    user_id: u16,
    io_id: u16,
    /// What the clipboard "user" has on the local clipboard.
    clip_text: Vec<u8>,
    clip_received: Vec<Vec<u8>>,
    disconnected: bool,
    ended: bool,
    shutdown_denied: bool,
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

impl Lab {
    fn connect(s: &Served, with_dvc: bool, with_clip: bool) -> Self {
        let creds = Credentials::new(DOMAIN, USER, PASSWORD);
        let mut opts = Options::new(Credentials::new(DOMAIN, USER, PASSWORD));
        opts.width = 1024;
        opts.height = 768;
        let mut session = Session::new(rdpconnect::driver::config(&opts)).unwrap();
        session
            .set_security_policy(SecurityPolicy {
                require_encryption: true,
                allow_weak_keys: false,
                require_requested_protocol: true,
            })
            .unwrap();
        session
            .set_client_info(client_info(
                DOMAIN,
                USER,
                Password::new(PASSWORD.to_string()),
            ))
            .unwrap();

        let egfx = EgfxClient::new(EgfxConfig::new(vec![CapSet::V10(0)]).unwrap());
        let mut host = ChannelHost::new();
        if with_dvc {
            let mut manager = DvcManager::new(DvcLimits::default());
            manager
                .register(egfx::CHANNEL_NAME, egfx.handler_with_initial_messages())
                .unwrap();
            host.attach("drdynvc", Box::new(DvcChannel::new(manager)))
                .unwrap();
        }
        if with_clip {
            let clip = ClipSession::new(Role::Client, Policy::default()).unwrap();
            host.attach("CLIPRDR", Box::new(ClipChannel::new(clip)))
                .unwrap();
        }
        host.configure(&mut session).unwrap();

        let mut stream = TcpStream::connect(s.addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        stream.set_nodelay(true).unwrap();
        // The X.224 exchange in the clear.
        let mut buf = vec![0u8; 16 * 1024];
        while session.state() != State::AwaitSecurityUpgrade {
            while let Some(p) = session.poll_transmit() {
                stream.write_all(&p).unwrap();
            }
            while session.poll_event().is_some() {}
            if session.state() == State::AwaitSecurityUpgrade {
                break;
            }
            match stream.read(&mut buf) {
                Ok(0) => panic!("the server closed during the X.224 exchange"),
                Ok(n) => session.feed(&buf[..n]).unwrap(),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(e) => panic!("read: {e}"),
            }
        }
        let rng = SharedRng::os();
        let (auth, observed) = PinAuthenticator::new(TrustPolicy::Pin(vec![s.fingerprint.clone()]));
        let mut b = ConfigBuilder::default();
        b.floor = tlskit::tls::ProtocolVersion::Tls12;
        let mut chan =
            TlsChannel::start(stream, b.build().unwrap(), Box::new(rng.clone()), auth).unwrap();
        let t0 = Instant::now();
        let mut expired = || t0.elapsed() > Duration::from_secs(40);
        chan.establish(&mut expired).expect("TLS handshake");
        let public_key = observed.borrow().leaf_public_key.clone();
        let params = NlaParams {
            credentials: &creds,
            version: 6,
            spnego: true,
            strict_ntlm: true,
            server_public_key: public_key,
            workstation: "LABCLIENT",
            kerberos: None,
        };
        run_credssp(&mut chan, &params, &rng, &mut expired).expect("CredSSP");
        session.security_upgrade_done().unwrap();
        let early = chan.take_plain();
        let mut lab = Self {
            session,
            host,
            chan,
            screen: Screen::new(),
            egfx,
            now: Instant::now(),
            user_id: 0,
            io_id: 0,
            clip_text: Vec::new(),
            clip_received: Vec::new(),
            disconnected: false,
            ended: false,
            shutdown_denied: false,
        };
        if !early.is_empty() {
            lab.session.feed(&early).unwrap();
        }
        lab.settle();
        lab
    }

    fn ms(&self) -> u64 {
        u64::try_from(self.now.elapsed().as_millis()).unwrap()
    }

    fn settle(&mut self) {
        while let Some(e) = self.session.poll_event() {
            match &e {
                Event::UserAttached { user_id } => self.user_id = *user_id,
                Event::BasicSettingsExchanged { io_channel_id, .. } => self.io_id = *io_channel_id,
                Event::Disconnected { .. } => self.disconnected = true,
                Event::ShutdownDenied => self.shutdown_denied = true,
                _ => {}
            }
            let now = self.ms();
            let consumed = self
                .host
                .handle_event(&mut self.session, now, &e)
                .unwrap_or_else(|err| panic!("host: {err}"));
            if !consumed {
                let _ = self.screen.on_event(&e);
            }
        }
        self.pump_clip();
        self.host.pump(&mut self.session).unwrap();
        // Graphics pipeline output onto the canvas.
        if self.egfx.frames_decoded() > 0 || self.egfx.with_output(|_| ()).is_some() {
            self.screen.apply_egfx_client(&self.egfx).unwrap();
        }
        while let Some(p) = self.session.poll_transmit() {
            self.chan.send(&p).unwrap();
        }
    }

    /// The clipboard "user": announce nothing by itself, answer requests, fetch what the server announces.
    fn pump_clip(&mut self) {
        let text = self.clip_text.clone();
        let Some(ch) = self.host.endpoint_mut::<ClipChannel>("CLIPRDR") else {
            return;
        };
        for ev in ch.take_events() {
            match ev {
                clip_session::Event::DataRequested { format_id } => {
                    let pdu = ch
                        .session_mut()
                        .respond_data(format_id, Some(text.clone()))
                        .unwrap();
                    ch.send(&pdu).unwrap();
                }
                clip_session::Event::RemoteFormats(list) => {
                    if list.iter().any(|f| f.id == 13) {
                        let pdu = ch.session_mut().request_data(13).unwrap();
                        ch.send(&pdu).unwrap();
                    }
                }
                clip_session::Event::Data { data, .. } => self.clip_received.push(data.into_vec()),
                _ => {}
            }
        }
    }

    fn step(&mut self) {
        match self.chan.step() {
            Ok(Step::Ended) => self.ended = true,
            Ok(_) => {}
            Err(e) => {
                // A server that went away mid-record is the end of the connection, not a test failure here.
                let _ = e;
                self.ended = true;
            }
        }
        let plain = self.chan.take_plain();
        if !plain.is_empty() {
            self.session
                .feed(&plain)
                .expect("the session accepts what the server sends");
        }
        self.settle();
    }

    fn pump_until(&mut self, what: &str, limit: Duration, mut done: impl FnMut(&Lab) -> bool) {
        let t = Instant::now();
        while !done(self) {
            assert!(t.elapsed() < limit, "timed out waiting for: {what}");
            assert!(
                !self.ended,
                "the connection ended while waiting for: {what}"
            );
            self.step();
        }
    }

    fn pump_for(&mut self, d: Duration) {
        let t = Instant::now();
        while t.elapsed() < d && !self.ended {
            self.step();
        }
    }

    fn send_share_data(&mut self, pdu_type2: u8, body: Vec<u8>) {
        let pdu = DataPdu {
            pdu_source: self.user_id,
            share_id: 0x0001_03EA,
            pad1: 0,
            stream_id: STREAM_LOW,
            uncompressed_length: None,
            body: DataBody::Other {
                pdu_type2,
                data: body,
            },
        };
        let packet = McsPdu::SendData {
            indication: false,
            initiator: self.user_id,
            channel_id: self.io_id,
            data_priority: 1,
            segmentation: 3,
            user_data: pdu.encode().unwrap(),
        }
        .to_packet()
        .unwrap();
        self.chan.send(&packet).unwrap();
    }

    fn assert_shows_frame(&self, frame: u32) {
        assert_eq!(self.screen.size(), Some((usize::from(W), usize::from(H))));
        let got = self.screen.bgra().expect("a picture");
        let want = pattern::render(W, H, frame);
        if got != &want[..] {
            let first = got.iter().zip(&want).position(|(a, b)| a != b).unwrap();
            panic!(
                "frame {frame} differs from the pattern, first at pixel {}",
                first / 4
            );
        }
    }

    /// The frame number the picture says it is (the counter strip), for pictures taken while frames are running.
    fn shown_frame(&self) -> u32 {
        let got = self.screen.bgra().unwrap();
        let (_, strip) = pattern::bands(H);
        let mut bits = 0u32;
        for cell in 0..16usize {
            let x = cell * usize::from(W) / 16 + 2;
            bits = (bits << 1) | u32::from(got[((strip + 2) * usize::from(W) + x) * 4] > 128);
        }
        bits
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn the_graphics_pipeline_carries_the_frames_with_clearcodec_and_uncompressed() {
    for codec in [EgfxCodec::Clear, EgfxCodec::Uncompressed] {
        let s = serve(6, move |o| o.egfx_codec = codec);
        let mut lab = Lab::connect(&s, true, false);
        lab.pump_until("the server to finish", Duration::from_secs(30), |l| {
            l.ended || l.disconnected
        });
        lab.pump_for(Duration::from_millis(100));
        let (report, log) = s.handle.join().unwrap();
        assert_eq!(report.error, None, "{codec:?}: {:?}", report.error);
        assert_eq!(report.frames, 6, "{codec:?}");
        assert_eq!(
            report.egfx_frames, 6,
            "{codec:?}: every frame went through the graphics pipeline"
        );
        assert_eq!(report.bitmap_updates, 0, "{codec:?}");
        assert_eq!(
            report.egfx_acked, 6,
            "{codec:?}: the client acknowledged every frame"
        );
        assert_eq!(lab.egfx.frames_decoded(), 6);
        assert!(!lab.egfx.is_failed());
        lab.assert_shows_frame(5);
        assert!(
            log.iter()
                .any(|l| l.contains("graphics pipeline surface created"))
        );
        for line in &log {
            assert!(!line.contains(PASSWORD) && !line.contains(USER));
        }
    }
}

#[test]
fn without_the_graphics_pipeline_the_same_client_gets_bitmap_updates() {
    let s = serve(4, |o| o.egfx = false);
    let mut lab = Lab::connect(&s, true, false);
    lab.pump_until("the server to finish", Duration::from_secs(30), |l| {
        l.ended || l.disconnected
    });
    let (report, _) = s.handle.join().unwrap();
    assert_eq!(report.error, None);
    assert_eq!(report.egfx_frames, 0);
    assert!(report.bitmap_updates >= 4);
    lab.assert_shows_frame(3);
}

#[test]
fn clipboard_input_refresh_suppress_and_shutdown_in_one_session() {
    let s = serve(0, |_| {});
    let mut lab = Lab::connect(&s, true, true);
    lab.pump_until("two graphics frames", Duration::from_secs(30), |l| {
        l.egfx.frames_decoded() >= 2
    });

    // Input: three keys by fast path, two pointer events and a key by the slow path. The server counts, never records.
    lab.session
        .send_fast_path_input(&[
            FastPathEvent::Scancode {
                flags: 0,
                key_code: 0x1e,
            },
            FastPathEvent::Scancode {
                flags: 1,
                key_code: 0x1e,
            },
            FastPathEvent::Unicode {
                flags: 0,
                unicode_code: 0x41,
            },
            FastPathEvent::Mouse(PointerEvent {
                flags: 0x0800,
                x: 10,
                y: 20,
            }),
        ])
        .unwrap();
    lab.session
        .send_input(InputPduData {
            events: vec![
                SlowPathEvent {
                    event_time: 0,
                    event: InputEvent::Mouse(PointerEvent {
                        flags: 0x9000,
                        x: 30,
                        y: 40,
                    }),
                },
                SlowPathEvent {
                    event_time: 0,
                    event: InputEvent::Mouse(PointerEvent {
                        flags: 0x0800,
                        x: 31,
                        y: 41,
                    }),
                },
                SlowPathEvent {
                    event_time: 0,
                    event: InputEvent::Scancode(KeyboardEvent {
                        flags: 0,
                        key_code: 0x30,
                    }),
                },
            ],
        })
        .unwrap();
    lab.settle();

    // Clipboard: the client copies text; the server asks for it and announces it back; the client fetches it.
    let secret_text = "clipboard text that must never be logged";
    lab.clip_text = utf16(secret_text);
    {
        let ch = lab.host.endpoint_mut::<ClipChannel>("CLIPRDR").unwrap();
        let pdu = ch
            .session_mut()
            .local_copy(&[LongFormatName {
                format_id: 13,
                name: String::new(),
            }])
            .unwrap();
        ch.send(&pdu).unwrap();
    }
    lab.settle();
    lab.pump_until("the clipboard echo", Duration::from_secs(20), |l| {
        !l.clip_received.is_empty()
    });
    assert_eq!(
        lab.clip_received[0],
        utf16(secret_text),
        "the echo is what was copied"
    );

    // Refresh Rect: the server repaints those tiles.
    let before = lab.egfx.frames_decoded();
    lab.send_share_data(
        PDUTYPE2_REFRESH_RECT,
        RefreshRect {
            areas: vec![InclusiveRect {
                left: 0,
                top: 0,
                right: 10,
                bottom: 10,
            }],
        }
        .encode()
        .unwrap(),
    );
    lab.pump_until("a frame after the refresh", Duration::from_secs(20), |l| {
        l.egfx.frames_decoded() > before + 1
    });

    // Suppress Output: frames stop; Allow: they resume.
    lab.send_share_data(PDUTYPE2_SUPPRESS_OUTPUT, SuppressOutput::Suppress.encode());
    lab.pump_for(Duration::from_millis(300));
    let paused = lab.egfx.frames_decoded();
    lab.pump_for(Duration::from_millis(500));
    assert_eq!(
        lab.egfx.frames_decoded(),
        paused,
        "no frames while output is suppressed"
    );
    lab.send_share_data(
        PDUTYPE2_SUPPRESS_OUTPUT,
        SuppressOutput::Allow(InclusiveRect {
            left: 0,
            top: 0,
            right: W - 1,
            bottom: H - 1,
        })
        .encode(),
    );
    lab.pump_until("frames after Allow", Duration::from_secs(20), |l| {
        l.egfx.frames_decoded() > paused + 1
    });
    // The picture is the pattern at whatever frame it says it is.
    let n = lab.shown_frame();
    lab.assert_shows_frame(n);

    // Shutdown: the server disconnects.
    lab.session.request_shutdown().unwrap();
    lab.settle();
    lab.pump_until("the disconnect", Duration::from_secs(20), |l| {
        l.disconnected || l.ended
    });
    let (report, log) = s.handle.join().unwrap();
    assert_eq!(report.error, None, "{:?}", report.error);
    assert_eq!(
        report.input.keys, 4,
        "two scancodes, one Unicode and one slow-path scancode"
    );
    assert_eq!(report.input.mouse, 3);
    assert_eq!(report.refresh_rects, 1);
    assert_eq!(report.suppress_requests, 2);
    assert!(report.shutdown_requested);
    assert!(report.clip.format_lists >= 1 && report.clip.received == 1 && report.clip.echoed == 1);
    assert!(
        report.clip.served >= 1,
        "the client asked for the echoed text"
    );
    assert!(report.egfx_frames > 3);
    for line in &log {
        assert!(
            !line.contains("clipboard text"),
            "clipboard text in a log line: {line}"
        );
        assert!(!line.contains(PASSWORD) && !line.contains(USER));
    }
    // The server's own report has no contents either.
    assert!(!format!("{report:?}").contains("clipboard text"));
}

#[test]
fn the_no_tls_path_serves_the_pattern_to_a_plain_client() {
    let mut opts = ServeOptions::new(Security::NoTls);
    opts.width = W;
    opts.height = H;
    opts.fps = 30;
    opts.frames = 3;
    let s = spawn(opts, Fingerprint([0; 32]));
    let mut o = Options::new(Credentials::new("", "u", "p"));
    o.protocols = 0;
    let mut config = rdpconnect::driver::config(&o);
    config
        .connection_request
        .neg_req
        .as_mut()
        .unwrap()
        .requested_protocols = 0;
    let mut session = Session::new(config).unwrap();
    session
        .set_security_policy(SecurityPolicy {
            require_encryption: false,
            allow_weak_keys: true,
            require_requested_protocol: true,
        })
        .unwrap();
    session
        .set_client_info(client_info("", "u", Password::new("p".to_string())))
        .unwrap();
    let mut stream = TcpStream::connect(s.addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let mut screen = Screen::new();
    let mut buf = vec![0u8; 16 * 1024];
    let t = Instant::now();
    let mut done = false;
    while !done && t.elapsed() < Duration::from_secs(30) {
        while let Some(p) = session.poll_transmit() {
            stream.write_all(&p).unwrap();
        }
        while let Some(e) = session.poll_event() {
            if matches!(e, Event::Disconnected { .. }) {
                done = true;
            }
            let _ = screen.on_event(&e);
        }
        match stream.read(&mut buf) {
            Ok(0) => done = true,
            Ok(n) => session.feed(&buf[..n]).unwrap(),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(_) => done = true,
        }
    }
    let (report, _) = s.handle.join().unwrap();
    assert_eq!(report.error, None, "{:?}", report.error);
    assert_eq!(report.selected_protocol, Some(0));
    assert_eq!(report.tls_version, None);
    assert_eq!(report.frames, 3);
    assert_eq!(screen.size(), Some((usize::from(W), usize::from(H))));
    assert_eq!(screen.bgra().unwrap(), &pattern::render(W, H, 2)[..]);
}
