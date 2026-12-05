//! Rows `rdp.rail.*` (server side): the Remote Programs server machine of MS-RDPERP 3.3, `RailServer`.
//!
//! The client in these tests is this crate's own `RailClient`, so they show that the two follow the text the same
//! way, not that Windows agrees; the octets typed by hand are the dumps of MS-RDPERP section 4 (SPEC) or built from
//! the field tables of 2.2 (DERIVED), the same vectors `tests/rail.rs` uses. Every rule is read from MS-RDPERP 3.3
//! through `openspecs_read` on 2026-12-04; see `docs/notes/rail.md`.

#![allow(clippy::too_many_lines)]
#![allow(clippy::assert_is_empty)] // the checks read as emptiness
#![allow(clippy::many_single_char_names)]

use rdpkit::rail::*;
use rdpkit::rail_server::*;

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn ws(s: &str) -> WString {
    WString::from_text(s)
}

fn rp(rail_support_level: u32) -> RemoteProgramsCaps {
    RemoteProgramsCaps { rail_support_level }
}

fn wl(wnd_support_level: u32, caches: u8, entries: u16) -> WindowListCaps {
    WindowListCaps {
        wnd_support_level,
        num_icon_caches: caches,
        num_icon_cache_entries: entries,
    }
}

const BASE: u32 = level::SUPPORTED | level::HANDSHAKE_EX_SUPPORTED;
const ALL_LEVELS: u32 = 0xFF;

/// What a test varies about the connection.
struct Setup {
    server: ServerPolicy,
    client_level: u32,
    client_flags: u32,
    client_wl: WindowListCaps,
    hidef: bool,
}

impl Setup {
    fn new() -> Self {
        Self {
            server: ServerPolicy {
                build_number: 0x1771,
                ..ServerPolicy::default()
            },
            client_level: BASE,
            client_flags: 0,
            client_wl: wl(window_level::SUPPORTED_EX, 3, 12),
            hidef: false,
        }
    }

    fn levels(mut self, server: u32, client: u32) -> Self {
        self.server.rail_level = server;
        self.client_level = client;
        self
    }

    fn flags(mut self, f: u32) -> Self {
        self.client_flags = f;
        self
    }

    fn ex_flags(mut self, f: u32) -> Self {
        self.server.handshake_flags = f;
        self
    }

    /// Capabilities, handshake and Client Information done: `SyncDesktop`, with the client machine too.
    fn connect(self) -> (RailServer, RailClient) {
        let mut s = RailServer::new(self.server.clone());
        let mut c = RailClient::new(Policy {
            build_number: 0x4a61,
            client_status: self.client_flags,
            rail_level: self.client_level,
            server_rail_level: self.server.rail_level,
            ..Policy::default()
        });
        s.confirm_active(&rp(self.client_level), &self.client_wl, self.hidef)
            .unwrap();
        let hs = s.start(10).unwrap();
        c.start(10).unwrap();
        let out = c.receive_octets(11, &hs).unwrap();
        assert_eq!(out.send.len(), 2);
        for m in &out.send {
            s.receive_octets(12, m).unwrap();
        }
        assert_eq!(s.state(), ServerState::SyncDesktop);
        (s, c)
    }

    /// As `connect`, then the synchronisation of the desktop: `WaitForData`.
    fn ready(self) -> (RailServer, RailClient) {
        let (mut s, c) = self.connect();
        sync(&mut s);
        (s, c)
    }
}

fn sync(s: &mut RailServer) {
    s.window_order(&WindowOrder::Desktop(MonitoredDesktop {
        hooked: true,
        arc_began: true,
        ..MonitoredDesktop::default()
    }))
    .unwrap();
    s.window_order(&WindowOrder::Desktop(MonitoredDesktop {
        arc_completed: true,
        ..MonitoredDesktop::default()
    }))
    .unwrap();
    assert_eq!(s.state(), ServerState::WaitForData);
}

fn win(id: u32) -> WindowInfo {
    WindowInfo {
        window_id: id,
        is_new: true,
        show_state: Some(5),
        title: Some(ws("w")),
        window_offset: Some((10, 20)),
        window_size: Some((300, 200)),
        ..WindowInfo::default()
    }
}

fn add_window(s: &mut RailServer, id: u32) {
    s.window_order(&WindowOrder::Window(win(id))).unwrap();
    assert!(s.has_window(id));
}

fn icon(cache_id: u8, entry: u16, side: u16) -> IconInfo {
    IconInfo {
        cache_entry: entry,
        cache_id,
        bpp: 32,
        width: side,
        height: side,
        color_table: None,
        bits_mask: vec![0; 2],
        bits_color: vec![1; 16],
    }
}

fn exec(flags: u16, name: &str) -> ClientExec {
    ClientExec {
        flags,
        exe_or_file: ws(name),
        working_dir: WString::default(),
        arguments: WString::default(),
    }
}

fn result_pdu(flags: u16, name: &str, code: u16) -> ServerPdu {
    ServerPdu::ExecResult(ExecResult {
        flags,
        exec_result: code,
        raw_result: 0,
        exe_or_file: ws(name),
    })
}

/// Feed the server one client PDU, encoded directly (a client machine would refuse some of these).
fn feed(s: &mut RailServer, pdu: &ClientPdu) -> Result<ServerOutput, RailError> {
    s.receive(100, &pdu.encode().unwrap())
}

// ---------------------------------------------------------------------------------------------
// The state machine (3.1.1.1)
// ---------------------------------------------------------------------------------------------

#[test]
fn server_state_machine_is_modelled() {
    let mut s = RailServer::new(ServerPolicy {
        build_number: 0x1771,
        ..ServerPolicy::default()
    });
    assert_eq!(s.state(), ServerState::Uninitialized);
    // Nothing is processed before the capability sets.
    let hs = hex("05 00 08 00 71 17 00 00");
    assert_eq!(s.receive(0, &hs), Err(RailError::NotReady));
    assert_eq!(
        s.start(0),
        Err(RailError::Unexpected("not waiting to start"))
    );
    assert_eq!(
        s.window_order(&WindowOrder::NonMonitoredDesktop),
        Err(RailError::NotReady)
    );
    s.confirm_active(&rp(BASE), &wl(window_level::SUPPORTED_EX, 3, 12), false)
        .unwrap();
    assert_eq!(s.state(), ServerState::Initializing);
    assert_eq!(
        s.confirm_active(&rp(BASE), &wl(window_level::SUPPORTED_EX, 3, 12), false),
        Err(RailError::Unexpected("capability sets already processed"))
    );
    // The channel has not been started.
    assert_eq!(s.receive(0, &hs), Err(RailError::NotReady));
    // DERIVED from 2.2.2.2.1: both sides advertised HandshakeEx, so the first PDU is a HandshakeEx (2.2.2.2.3).
    let first = s.start(1).unwrap();
    assert_eq!(first, hex("13 00 0c 00 71 17 00 00 00 00 00 00"));
    assert_eq!(
        s.start(2),
        Err(RailError::Unexpected("not waiting to start"))
    );

    // Windowing orders and cloak changes wait for the Client Information too.
    assert_eq!(
        s.window_order(&WindowOrder::NonMonitoredDesktop),
        Err(RailError::NotReady)
    );
    assert_eq!(s.cloak_changed(1, true), Err(RailError::NotReady));
    // The Client Information before the Handshake is refused and changes nothing (3.1.5.2).
    let status = hex("0b 00 08 00 05 00 00 00");
    assert_eq!(
        s.receive(3, &status),
        Err(RailError::Unexpected("PDU before the handshake"))
    );
    assert_eq!(s.state(), ServerState::Initializing);
    assert_eq!(s.client_build_number(), None);
    // SPEC 4.2.1: the client's Handshake.
    let out = s.receive(4, &hs).unwrap();
    assert_eq!(
        out.events,
        vec![ServerEvent::Handshake {
            build_number: 0x1771
        }]
    );
    assert_eq!(s.client_build_number(), Some(0x1771));
    // A second Handshake, or anything but the Client Information, is refused.
    assert_eq!(
        s.receive(5, &hs),
        Err(RailError::Unexpected("PDU before the client information"))
    );
    assert_eq!(s.state(), ServerState::Initializing);
    // Not ready to send yet.
    assert_eq!(
        s.send(&ServerPdu::SysParam(ServerSysParam::ScreenSaveActive(true))),
        Err(RailError::NotReady)
    );
    // DERIVED from 2.2.2.2.2: ALLOWLOCALMOVESIZE | ZORDER_SYNC.
    let out = s.receive(6, &status).unwrap();
    assert_eq!(
        out.events,
        vec![
            ServerEvent::ClientInformation { flags: 5 },
            ServerEvent::MarkerWindowRequested
        ]
    );
    assert_eq!(s.state(), ServerState::SyncDesktop);
    assert_eq!(s.client_status(), 5);
    // Initialization PDUs do not come twice.
    assert_eq!(
        s.receive(7, &status),
        Err(RailError::Unexpected("repeated initialization PDU"))
    );
    assert_eq!(
        s.receive(7, &hs),
        Err(RailError::Unexpected("repeated initialization PDU"))
    );

    // SyncDesktop ends with the order that completes the synchronisation (3.3.5.1.8).
    let begin = WindowOrder::Desktop(MonitoredDesktop {
        hooked: true,
        arc_began: true,
        ..MonitoredDesktop::default()
    });
    // SPEC-derived octets: HOOKED | ARC_BEGAN is 0x0a (see tests/rail.rs, desktop_synchronisation_flags).
    assert_eq!(s.window_order(&begin).unwrap(), hex("2e 07 00 0a 00 00 04"));
    assert_eq!(s.state(), ServerState::SyncDesktop);
    assert!(s.desktop_hooked());
    assert_eq!(
        s.window_order(&WindowOrder::Desktop(MonitoredDesktop {
            arc_completed: true,
            ..MonitoredDesktop::default()
        }))
        .unwrap(),
        hex("2e 07 00 04 00 00 04")
    );
    assert_eq!(s.state(), ServerState::WaitForData);
    // Completing again, with nothing begun, is refused.
    assert_eq!(
        s.window_order(&WindowOrder::Desktop(MonitoredDesktop {
            arc_completed: true,
            ..MonitoredDesktop::default()
        })),
        Err(RailError::Unexpected("no synchronisation to complete"))
    );
    assert_eq!(s.state(), ServerState::WaitForData);
    // A desktop switch: the non-monitored order (SPEC 4.1.1.6) returns to SyncDesktop; the order that
    // monitors the new desktop ends it (3.3.5.1.8).
    assert_eq!(
        s.window_order(&WindowOrder::NonMonitoredDesktop).unwrap(),
        hex("2e 07 00 01 00 00 04")
    );
    assert_eq!(s.state(), ServerState::SyncDesktop);
    assert!(!s.desktop_hooked());
    s.window_order(&WindowOrder::Desktop(MonitoredDesktop {
        hooked: true,
        ..MonitoredDesktop::default()
    }))
    .unwrap();
    assert_eq!(s.state(), ServerState::WaitForData);
    // The synchronisation can begin again at any time.
    s.window_order(&begin).unwrap();
    assert_eq!(s.state(), ServerState::SyncDesktop);
}

#[test]
fn confirm_active_checks_the_clients_capability_sets() {
    let ok = wl(window_level::SUPPORTED, 3, 12);
    // 3.3.5.1.5: the Remote Programs level must have SUPPORTED, the window level must not be NOT_SUPPORTED,
    // and the icon caches must not exceed what the server offered; otherwise drop the connection.
    for (rail, window, why) in [
        (rp(0), ok, "client Remote Programs level lacks SUPPORTED"),
        (
            rp(level::DOCKED_LANGBAR_SUPPORTED),
            ok,
            "client Remote Programs level lacks SUPPORTED",
        ),
        (
            rp(BASE),
            wl(window_level::NOT_SUPPORTED, 3, 12),
            "client does not support windowing",
        ),
        (
            rp(BASE),
            wl(window_level::SUPPORTED, 4, 12),
            "client icon caches exceed the server's",
        ),
        (
            rp(BASE),
            wl(window_level::SUPPORTED, 3, 13),
            "client icon caches exceed the server's",
        ),
    ] {
        let mut s = RailServer::new(ServerPolicy::default());
        assert_eq!(
            s.confirm_active(&rail, &window, false),
            Err(RailError::NotAllowed(why))
        );
        assert_eq!(s.state(), ServerState::Failed);
        assert_eq!(
            s.receive(0, &hex("05 00 08 00 71 17 00 00")),
            Err(RailError::Unexpected("channel failed"))
        );
    }
    // The limits themselves are fine, as are smaller caches (the server updates to the client's).
    for caches in [
        wl(window_level::SUPPORTED, 3, 12),
        wl(window_level::SUPPORTED_EX, 0, 0),
    ] {
        let mut s = RailServer::new(ServerPolicy::default());
        s.confirm_active(&rp(BASE), &caches, false).unwrap();
        assert_eq!(s.client_window_caps(), caches);
    }
    // A server without Remote Programs refuses every client.
    let mut s = RailServer::new(ServerPolicy {
        rail_level: 0,
        ..ServerPolicy::default()
    });
    assert_eq!(
        s.confirm_active(&rp(BASE), &ok, false),
        Err(RailError::NotAllowed(
            "this server does not support Remote Programs"
        ))
    );
    // The caps for the Demand Active are the policy's.
    let s = RailServer::new(ServerPolicy::default());
    let (r, w) = s.demand_active_caps();
    assert_eq!(r.rail_support_level, BASE);
    assert_eq!(w, wl(window_level::SUPPORTED_EX, 3, 12));
    assert!(r.encode().is_ok() && w.encode().is_ok());
}

#[test]
fn handshake_choice_and_enhanced_remote_app() {
    // 3.3.5.2.1.2 and 2.2.2.2.3. Neither side advertised HandshakeEx: the plain Handshake (SPEC 4.2.1 octets).
    let mut s = RailServer::new(ServerPolicy {
        build_number: 0x1771,
        rail_level: level::SUPPORTED,
        handshake_flags: handshake_ex::SNAP_ARRANGE_SUPPORTED,
        ..ServerPolicy::default()
    });
    s.confirm_active(&rp(BASE), &wl(1, 1, 1), false).unwrap();
    assert_eq!(s.start(0).unwrap(), hex("05 00 08 00 71 17 00 00"));
    assert_eq!(s.advertised_handshake_flags(), 0);

    // Only one side advertised it: still the plain Handshake.
    let mut s = RailServer::new(ServerPolicy::default());
    s.confirm_active(&rp(level::SUPPORTED), &wl(1, 1, 1), false)
        .unwrap();
    assert_eq!(s.start(0).unwrap()[0..2], [0x05, 0x00]);

    // Both advertised it: HandshakeEx carrying the server's flags, never HIDEF without Enhanced RemoteApp.
    let mut s = RailServer::new(ServerPolicy {
        build_number: 0x1771,
        handshake_flags: handshake_ex::SNAP_ARRANGE_SUPPORTED | handshake_ex::HIDEF,
        ..ServerPolicy::default()
    });
    s.confirm_active(&rp(BASE), &wl(1, 1, 1), true).unwrap();
    assert!(!s.enhanced_remote_app(), "the policy does not support it");
    assert_eq!(
        s.start(0).unwrap(),
        hex("13 00 0c 00 71 17 00 00 04 00 00 00")
    );
    assert_eq!(
        s.advertised_handshake_flags(),
        handshake_ex::SNAP_ARRANGE_SUPPORTED
    );

    // Enhanced RemoteApp: only when the policy supports it and the Client Info asked (3.3.5.1.3).
    for (policy, asked, enhanced) in [
        (true, true, true),
        (true, false, false),
        (false, true, false),
    ] {
        let mut s = RailServer::new(ServerPolicy {
            build_number: 0x1771,
            enhanced_remote_app: policy,
            ..ServerPolicy::default()
        });
        s.confirm_active(&rp(BASE), &wl(1, 1, 1), asked).unwrap();
        assert_eq!(s.enhanced_remote_app(), enhanced);
        let first = s.start(0).unwrap();
        let flags = u32::from_le_bytes(first[8..12].try_into().unwrap());
        assert_eq!(flags & handshake_ex::HIDEF != 0, enhanced);
    }
    // MUST send the HandshakeEx with HIDEF in an Enhanced RemoteApp session even if the client did not
    // advertise the level bit.
    let mut s = RailServer::new(ServerPolicy {
        enhanced_remote_app: true,
        ..ServerPolicy::default()
    });
    s.confirm_active(&rp(level::SUPPORTED), &wl(1, 1, 1), true)
        .unwrap();
    assert_eq!(s.start(0).unwrap()[0..2], [0x13, 0x00]);
    assert_eq!(s.advertised_handshake_flags(), handshake_ex::HIDEF);

    // The client machine of this crate reads the server's HandshakeEx as Enhanced RemoteApp.
    let (s, c) = {
        let mut s = RailServer::new(ServerPolicy {
            enhanced_remote_app: true,
            ..ServerPolicy::default()
        });
        let mut c = RailClient::new(Policy::default());
        s.confirm_active(&rp(BASE), &wl(1, 1, 1), true).unwrap();
        c.start(0).unwrap();
        c.receive_octets(0, &s.start(0).unwrap()).unwrap();
        (s, c)
    };
    assert!(s.enhanced_remote_app() && c.enhanced_remote_app());
}

// ---------------------------------------------------------------------------------------------
// Client Information: marker window, local move/size ability, power display (3.3.1, 3.3.5.2.1.1, 3.3.5.2.8)
// ---------------------------------------------------------------------------------------------

#[test]
fn client_information_drives_the_marker_window_and_the_ability_store() {
    // Z-order sync requested: the machine asks for the marker window and sends its id when it exists
    // (SPEC 4.7.1 octets for the PDU).
    let (mut s, _c) = Setup::new()
        .flags(client_status::ZORDER_SYNC | client_status::ALLOWLOCALMOVESIZE)
        .connect();
    assert_eq!(s.marker_window_id(), None);
    assert_eq!(
        s.send(&ServerPdu::ZOrderSync {
            window_id_marker: 0x0040_0510
        })
        .unwrap(),
        hex("14 00 08 00 10 05 40 00")
    );
    assert_eq!(s.marker_window_id(), Some(0x0040_0510));
    assert!(s.local_move_size());

    // No flag: the PDU may not be sent, and the ability store is false.
    let (mut s, _c) = Setup::new().connect();
    assert_eq!(
        s.send(&ServerPdu::ZOrderSync {
            window_id_marker: 7
        }),
        Err(RailError::NotAllowed("Z-order sync not requested"))
    );
    assert_eq!(s.marker_window_id(), None);
    assert!(!s.local_move_size());

    // A marker window that exists (a reused session) is sent at once when the client asks for Z-order sync.
    let mut s = RailServer::new(ServerPolicy::default());
    s.confirm_active(&rp(BASE), &wl(1, 1, 1), false).unwrap();
    s.adopt_marker_window(0x77);
    s.start(0).unwrap();
    s.receive(0, &hex("05 00 08 00 71 17 00 00")).unwrap();
    let out = s.receive(0, &hex("0b 00 08 00 04 00 00 00")).unwrap();
    assert_eq!(
        out.send,
        vec![ServerPdu::ZOrderSync {
            window_id_marker: 0x77
        }]
    );
    assert!(!out.events.contains(&ServerEvent::MarkerWindowRequested));
    assert_eq!(s.marker_window_id(), Some(0x77));

    // ... and destroyed when the client does not (3.3.5.2.8.1 MUST).
    let mut s = RailServer::new(ServerPolicy::default());
    s.confirm_active(&rp(BASE), &wl(1, 1, 1), false).unwrap();
    s.adopt_marker_window(0x77);
    s.start(0).unwrap();
    s.receive(0, &hex("05 00 08 00 71 17 00 00")).unwrap();
    let out = s.receive(0, &hex("0b 00 08 00 00 00 00 00")).unwrap();
    assert!(out.send.is_empty());
    assert!(
        out.events
            .contains(&ServerEvent::MarkerWindowDestroy { window_id: 0x77 })
    );
    assert_eq!(s.marker_window_id(), None);

    // Local move/size needs both the client's flag and the server's support (3.3.5.2.1.1).
    let mut sp = Setup::new().flags(client_status::ALLOWLOCALMOVESIZE);
    sp.server.local_move_size = false;
    let (s, _c) = sp.connect();
    assert!(!s.local_move_size());

    // Power display requests need the client's flag (1.3.2.4, 3.3.5.2.1.1).
    let (mut s, _c) = Setup::new().ready();
    assert_eq!(
        s.send(&ServerPdu::PowerDisplayRequest { active: true }),
        Err(RailError::NotAllowed(
            "power display request not advertised"
        ))
    );
    let (mut s, _c) = Setup::new()
        .flags(client_status::POWER_DISPLAY_REQUEST_SUPPORTED)
        .ready();
    // SPEC 4.8.1.
    assert_eq!(
        s.send(&ServerPdu::PowerDisplayRequest { active: true })
            .unwrap(),
        hex("16 00 08 00 01 00 00 00")
    );
}

// ---------------------------------------------------------------------------------------------
// Program launching (3.3.5.2.2)
// ---------------------------------------------------------------------------------------------

#[test]
fn execute_requests_are_answered_in_order_and_bounded() {
    let (mut s, mut c) = Setup::new().ready();
    // The client sends two requests; the server's host answers them.
    let a = c.send(20, &ClientPdu::Exec(exec(0, "calc"))).unwrap();
    let b = c.send(21, &ClientPdu::Exec(exec(0, "calc"))).unwrap();
    let d = c.send(22, &ClientPdu::Exec(exec(4, "notepad"))).unwrap();
    for (m, t) in [(&a, 20), (&b, 21), (&d, 22)] {
        let out = s.receive_octets(t, m).unwrap();
        assert!(matches!(out.events[0], ServerEvent::Execute(_)));
        assert!(out.send.is_empty());
    }
    assert_eq!(s.pending_executions(), 3);
    // A result with no matching request (other name, other flags) is refused.
    assert_eq!(
        s.send(&result_pdu(0, "other", 0)),
        Err(RailError::Unsolicited("execute result"))
    );
    assert_eq!(
        s.send(&result_pdu(1, "calc", 0)),
        Err(RailError::Unsolicited("execute result"))
    );
    assert_eq!(s.pending_executions(), 3);
    // Answer the second kind first, then the two of the same kind; the client pairs each.
    for (flags, name, code) in [
        (4, "notepad", exec_result::E_FILE_NOT_FOUND),
        (0, "calc", exec_result::S_OK),
        (0, "calc", exec_result::E_FAIL),
    ] {
        let bytes = s.send(&result_pdu(flags, name, code)).unwrap();
        let ev = c.receive(30, &bytes).unwrap().events;
        assert!(matches!(&ev[0], Event::ExecResult { flags: f, .. } if *f == flags));
    }
    assert_eq!(s.pending_executions(), 0);
    assert_eq!(c.pending_executions(), 0);
    // Each request is answered once.
    assert_eq!(
        s.send(&result_pdu(0, "calc", 0)),
        Err(RailError::Unsolicited("execute result"))
    );
    // DERIVED from 2.2.2.3.2: header, Flags, ExecResult, RawResult, Padding, ExeOrFileLength, ExeOrFile.
    s.receive_octets(40, &c.send(40, &ClientPdu::Exec(exec(0, "a"))).unwrap())
        .unwrap();
    assert_eq!(
        s.send(&result_pdu(0, "a", 0)).unwrap(),
        hex("80 00 12 00 00 00 00 00 00 00 00 00 00 00 02 00 61 00")
    );
}

#[test]
fn execute_requests_beyond_the_cap_or_the_timeout_get_a_failure_result() {
    let mut sp = Setup::new();
    sp.server.max_pending_exec = 2;
    sp.server.exec_timeout_ms = Some(1_000);
    let (mut s, mut c) = sp.ready();
    let send =
        |c: &mut RailClient, t: u64, n: &str| c.send(t, &ClientPdu::Exec(exec(0, n))).unwrap();
    s.receive_octets(100, &send(&mut c, 100, "a")).unwrap();
    s.receive_octets(200, &send(&mut c, 200, "b")).unwrap();
    // The third is answered at once with RAIL_EXEC_E_FAIL and not queued.
    let out = s.receive_octets(300, &send(&mut c, 300, "c")).unwrap();
    assert_eq!(s.pending_executions(), 2);
    assert_eq!(
        out.events,
        vec![ServerEvent::ExecRejected {
            flags: 0,
            exe_or_file: ws("c")
        }]
    );
    assert_eq!(out.send.len(), 1);
    match c.receive(300, &out.send[0]).unwrap().events.as_slice() {
        [Event::ExecResult { status, .. }] => assert_eq!(*status, ExecStatus::Fail),
        other => panic!("{other:?}"),
    }
    // The first request timed out 1000 ms after it arrived; the clock going backwards expires nothing.
    assert!(s.poll(50).send.is_empty());
    assert!(s.poll(1_099).send.is_empty());
    let out = s.poll(1_100);
    assert_eq!(
        out.events,
        vec![ServerEvent::ExecTimedOut {
            flags: 0,
            exe_or_file: ws("a")
        }]
    );
    assert_eq!(out.send, vec![result_pdu(0, "a", exec_result::E_FAIL)]);
    assert_eq!(s.pending_executions(), 1);
    // The late answer from the host is now unsolicited.
    assert_eq!(
        s.send(&result_pdu(0, "a", 0)),
        Err(RailError::Unsolicited("execute result"))
    );
    let out = s.poll(1_200);
    assert_eq!(out.send.len(), 1);
    assert_eq!(s.pending_executions(), 0);
    // A malformed request is an error, not a state change.
    let mut bad = send(&mut c, 400, "x");
    bad.truncate(bad.len() - 2);
    let n = u16::try_from(bad.len()).unwrap();
    bad[2..4].copy_from_slice(&n.to_le_bytes());
    assert!(s.receive(400, &bad).is_err());
    assert_eq!(s.pending_executions(), 0);
}

// ---------------------------------------------------------------------------------------------
// Gating by what was advertised
// ---------------------------------------------------------------------------------------------

#[test]
fn server_pdus_are_gated_by_the_capabilities_both_sides_advertised() {
    let tb = ServerPdu::TaskbarInfo(TaskbarInfo {
        message: taskbar_msg::TAB_REGISTER,
        window_id_tab: 1,
        body: 0,
    });
    let comp = ServerPdu::Compartment(Compartment {
        ime_state: 1,
        ime_conv_mode: 0,
        ime_sentence_mode: 0,
        kana_mode: 0,
    });
    // Nothing negotiated beyond the base.
    let (mut s, _c) = Setup::new().ready();
    assert_eq!(
        s.send(&ServerPdu::LangBar { status: 1 }),
        Err(RailError::NotAllowed("language bar not negotiated"))
    );
    assert_eq!(
        s.send(&comp),
        Err(RailError::NotAllowed(
            "server to client IME sync not negotiated"
        ))
    );
    assert_eq!(
        s.send(&tb),
        Err(RailError::NotAllowed("shell integration not negotiated"))
    );
    // Everything on both sides.
    let (mut s, _c) = Setup::new().levels(ALL_LEVELS, ALL_LEVELS).ready();
    // SPEC 4.5.5 octets (language bar, status 1).
    assert_eq!(
        s.send(&ServerPdu::LangBar { status: 1 }).unwrap(),
        hex("0d 00 08 00 01 00 00 00")
    );
    assert!(s.send(&comp).is_ok());
    assert!(s.send(&tb).is_ok());
    // One side missing, one bit at a time.
    for (server, client, what) in [
        (
            ALL_LEVELS & !level::DOCKED_LANGBAR_SUPPORTED,
            ALL_LEVELS,
            ServerPdu::LangBar { status: 1 },
        ),
        (
            ALL_LEVELS,
            ALL_LEVELS & !level::DOCKED_LANGBAR_SUPPORTED,
            ServerPdu::LangBar { status: 1 },
        ),
        (
            ALL_LEVELS & !level::LANGUAGE_IME_SYNC_SUPPORTED,
            ALL_LEVELS,
            comp.clone(),
        ),
        (
            ALL_LEVELS,
            ALL_LEVELS & !level::LANGUAGE_IME_SYNC_SUPPORTED,
            comp.clone(),
        ),
        (
            ALL_LEVELS,
            ALL_LEVELS & !level::SERVER_TO_CLIENT_IME_SYNC_SUPPORTED,
            comp.clone(),
        ),
        (
            ALL_LEVELS & !level::SHELL_INTEGRATION_SUPPORTED,
            ALL_LEVELS,
            tb.clone(),
        ),
        (
            ALL_LEVELS,
            ALL_LEVELS & !level::SHELL_INTEGRATION_SUPPORTED,
            tb.clone(),
        ),
    ] {
        let (mut s, _c) = Setup::new().levels(server, client).ready();
        assert!(
            matches!(s.send(&what), Err(RailError::NotAllowed(_))),
            "{what:?}"
        );
    }
    // The handshake PDUs are the machine's own.
    assert_eq!(
        s.send(&ServerPdu::Handshake(Handshake { build_number: 1 })),
        Err(RailError::Unexpected("sent by the machine"))
    );
    // A server system parameters update needs nothing (3.3.5.2.4.1), SPEC-sized.
    assert!(
        s.send(&ServerPdu::SysParam(ServerSysParam::ScreenSaveSecure(true)))
            .is_ok()
    );
}

#[test]
fn client_pdus_the_server_did_not_advertise_are_refused_or_ignored() {
    // A plain Handshake advertises no extended features.
    let (mut s, _c) = Setup::new()
        .levels(level::SUPPORTED, level::SUPPORTED)
        .ready();
    let snap = ClientPdu::WindowSnap(WindowRect {
        window_id: 1,
        left: 0,
        top: 0,
        right: 1,
        bottom: 1,
    });
    assert_eq!(
        feed(&mut s, &snap),
        Err(RailError::NotAllowed("window snap not advertised"))
    );
    assert_eq!(
        feed(&mut s, &ClientPdu::TextScale { factor: 150 }),
        Err(RailError::NotAllowed("text scale not advertised"))
    );
    assert_eq!(
        feed(&mut s, &ClientPdu::CaretBlink { rate: 500 }),
        Err(RailError::NotAllowed("caret blink not advertised"))
    );
    assert_eq!(
        feed(&mut s, &ClientPdu::LangBar { status: 1 }),
        Err(RailError::NotAllowed("language bar not negotiated"))
    );
    let ime = LanguageImeInfo {
        profile_type: TF_PROFILETYPE_KEYBOARDLAYOUT,
        language_id: 0x409,
        language_profile_clsid: GUID_NULL,
        profile_guid: GUID_NULL,
        keyboard_layout: 0x409,
    };
    assert_eq!(
        feed(&mut s, &ClientPdu::LanguageImeInfo(ime)),
        Err(RailError::NotAllowed("language IME sync not negotiated"))
    );
    assert_eq!(
        feed(
            &mut s,
            &ClientPdu::Compartment(Compartment {
                ime_state: 0,
                ime_conv_mode: 0,
                ime_sentence_mode: 0,
                kana_mode: 0
            })
        ),
        Err(RailError::NotAllowed("language IME sync not negotiated"))
    );
    assert_eq!(
        feed(
            &mut s,
            &ClientPdu::Cloak {
                window_id: 1,
                cloaked: true
            }
        ),
        Err(RailError::NotAllowed("window cloaking not negotiated"))
    );
    // Extended system parameters the server did not advertise are ignored (the client SHOULD NOT send them).
    let out = feed(&mut s, &ClientPdu::SysParam(ClientSysParam::CaretWidth(2))).unwrap();
    assert_eq!(
        out.events,
        vec![ServerEvent::Ignored(
            "system parameter the server did not advertise"
        )]
    );
    // A parameter that needs no flag is applied.
    let out = feed(
        &mut s,
        &ClientPdu::SysParam(ClientSysParam::DragFullWindows(true)),
    )
    .unwrap();
    assert_eq!(
        out.events,
        vec![ServerEvent::SysParam(ClientSysParam::DragFullWindows(true))]
    );

    // With the flags advertised, the same PDUs are events.
    let (mut s, _c) = Setup::new()
        .levels(ALL_LEVELS, ALL_LEVELS)
        .ex_flags(
            handshake_ex::SNAP_ARRANGE_SUPPORTED
                | handshake_ex::TEXT_SCALE_SUPPORTED
                | handshake_ex::CARET_BLINK_SUPPORTED
                | handshake_ex::EXTENDED_SPI_SUPPORTED,
        )
        .ready();
    add_window(&mut s, 1);
    assert_eq!(
        feed(&mut s, &snap).unwrap().events,
        vec![ServerEvent::WindowSnap(WindowRect {
            window_id: 1,
            left: 0,
            top: 0,
            right: 1,
            bottom: 1
        })]
    );
    assert_eq!(
        feed(&mut s, &ClientPdu::TextScale { factor: 150 })
            .unwrap()
            .events,
        vec![ServerEvent::TextScale { factor: 150 }]
    );
    assert_eq!(
        feed(&mut s, &ClientPdu::CaretBlink { rate: 500 })
            .unwrap()
            .events,
        vec![ServerEvent::CaretBlink { rate: 500 }]
    );
    assert_eq!(
        feed(&mut s, &ClientPdu::LanguageImeInfo(ime))
            .unwrap()
            .events,
        vec![ServerEvent::LanguageImeInfo(ime)]
    );
    assert_eq!(
        feed(&mut s, &ClientPdu::SysParam(ClientSysParam::CaretWidth(2)))
            .unwrap()
            .events,
        vec![ServerEvent::SysParam(ClientSysParam::CaretWidth(2))]
    );
}

#[test]
fn client_events_for_windows_the_client_does_not_hold_are_ignored() {
    let (mut s, _c) = Setup::new().ready();
    let ghost: [ClientPdu; 5] = [
        ClientPdu::Activate {
            window_id: 9,
            enabled: true,
        },
        ClientPdu::SysMenu(SysMenu {
            window_id: 9,
            left: 1,
            top: 2,
        }),
        ClientPdu::SysCommand(SysCommand {
            window_id: 9,
            command: sys_command::SC_CLOSE,
        }),
        ClientPdu::GetAppId { window_id: 9 },
        ClientPdu::WindowMove(WindowRect {
            window_id: 9,
            left: 0,
            top: 0,
            right: 5,
            bottom: 5,
        }),
    ];
    for pdu in &ghost {
        assert_eq!(
            feed(&mut s, pdu).unwrap().events,
            vec![ServerEvent::Ignored("no such window")],
            "{pdu:?}"
        );
    }
    assert_eq!(
        feed(
            &mut s,
            &ClientPdu::NotifyEvent(NotifyEvent {
                window_id: 9,
                notify_icon_id: 1,
                message: 0x204
            })
        )
        .unwrap()
        .events,
        vec![ServerEvent::Ignored("no such notification icon")]
    );
    // Once the server told the client about them, the events come through (SPEC 4.5 octets).
    add_window(&mut s, 0x1014e);
    let out = s.receive(1, &hex("02 00 09 00 4e 01 01 00 01")).unwrap();
    assert_eq!(
        out.events,
        vec![ServerEvent::Activate {
            window_id: 0x1014e,
            enabled: true
        }]
    );
    add_window(&mut s, 0x20052);
    let out = s.receive(1, &hex("04 00 0a 00 52 00 02 00 20 f0")).unwrap();
    assert_eq!(
        out.events,
        vec![ServerEvent::SysCommand(SysCommand {
            window_id: 0x20052,
            command: sys_command::SC_MINIMIZE
        })]
    );
    let out = s.receive(1, &hex("0e 00 08 00 52 00 02 00")).unwrap();
    assert_eq!(
        out.events,
        vec![ServerEvent::GetAppId { window_id: 0x20052 }]
    );
    let out = s
        .receive(1, &hex("0c 00 0c 00 4e 01 01 00 a4 ff 4a 02"))
        .unwrap();
    assert_eq!(
        out.events,
        vec![ServerEvent::SysMenu(SysMenu {
            window_id: 0x1014e,
            left: -92,
            top: 0x024a
        })]
    );
    // SPEC 4.6.1 Window Move for a window the client now holds.
    add_window(&mut s, 0x20020);
    let out = s
        .receive(1, &hex("08 00 10 00 20 00 02 00 09 03 00 01 db 05 88 01"))
        .unwrap();
    assert_eq!(
        out.events,
        vec![ServerEvent::WindowMove(WindowRect {
            window_id: 0x20020,
            left: 0x0309,
            top: 0x0100,
            right: 0x05db,
            bottom: 0x0188
        })]
    );
    // A notification icon the server created.
    s.window_order(&WindowOrder::NotifyIcon(NotifyIconInfo {
        window_id: 0x201aa,
        notify_icon_id: 2,
        is_new: true,
        version: Some(3),
        tool_tip: None,
        info_tip: None,
        state: None,
        icon: Some(icon(0xFF, 0, 2)),
        cached_icon: None,
    }))
    .unwrap();
    let out = s
        .receive(1, &hex("06 00 10 00 aa 01 02 00 02 00 00 00 04 02 00 00"))
        .unwrap();
    assert_eq!(
        out.events,
        vec![ServerEvent::NotifyEvent(NotifyEvent {
            window_id: 0x201aa,
            notify_icon_id: 2,
            message: 0x204
        })]
    );
    // A deleted window is no longer addressed.
    s.window_order(&WindowOrder::DeletedWindow { window_id: 0x20052 })
        .unwrap();
    let out = s.receive(1, &hex("0e 00 08 00 52 00 02 00")).unwrap();
    assert_eq!(out.events, vec![ServerEvent::Ignored("no such window")]);
}

#[test]
fn application_id_responses_need_a_window_the_client_holds() {
    let (mut s, mut c) = Setup::new().ready();
    let resp = ServerPdu::AppId(AppIdResponse {
        window_id: 5,
        application_id: ws("app"),
    });
    let ex = ServerPdu::AppIdEx(AppIdResponseEx {
        window_id: 5,
        application_id: ws("app"),
        process_id: 9,
        process_image_name: ws("p.exe"),
    });
    assert_eq!(s.send(&resp), Err(RailError::Unexpected("no such window")));
    assert_eq!(s.send(&ex), Err(RailError::Unexpected("no such window")));
    add_window(&mut s, 5);
    let b = s.send(&resp).unwrap();
    assert!(matches!(
        c.receive(0, &b).unwrap().events.as_slice(),
        [Event::AppId(_)]
    ));
    let b = s.send(&ex).unwrap();
    assert!(matches!(
        c.receive(0, &b).unwrap().events.as_slice(),
        [Event::AppIdEx(_)]
    ));
}

// ---------------------------------------------------------------------------------------------
// Window orders
// ---------------------------------------------------------------------------------------------

#[test]
fn window_orders_follow_what_the_client_advertised_and_are_tracked() {
    // SPEC 4.1.1.2 octets for a deleted window.
    let (mut s, mut c) = Setup::new().ready();
    add_window(&mut s, 0x30024);
    assert_eq!(s.window_count(), 1);
    assert_eq!(
        s.window_order(&WindowOrder::DeletedWindow { window_id: 0x30024 })
            .unwrap(),
        hex("2e 0b 00 00 00 00 21 24 00 03 00")
    );
    assert!(!s.has_window(0x30024));
    assert_eq!(s.window_count(), 0);
    // An update or deletion for a window the client does not hold is the host's bug.
    let upd = WindowInfo {
        is_new: false,
        ..win(0x30024)
    };
    assert_eq!(
        s.window_order(&WindowOrder::Window(upd.clone())),
        Err(RailError::Unexpected("no such window"))
    );
    assert_eq!(
        s.window_order(&WindowOrder::DeletedWindow { window_id: 0x30024 }),
        Err(RailError::Unexpected("no such window"))
    );
    // A new order replaces (a window is held once); an update then applies, and the client's table follows
    // the same octets.
    let new = s.window_order(&WindowOrder::Window(win(3))).unwrap();
    assert_eq!(s.window_order(&WindowOrder::Window(win(3))).unwrap(), new);
    assert_eq!(s.window_count(), 1);
    let update = s
        .window_order(&WindowOrder::Window(WindowInfo {
            is_new: false,
            ..win(3)
        }))
        .unwrap();
    assert_eq!(
        c.window_orders(&new).unwrap(),
        vec![Event::WindowCreated { window_id: 3 }]
    );
    assert_eq!(
        c.window_orders(&update).unwrap(),
        vec![Event::WindowUpdated { window_id: 3 }]
    );
}

#[test]
fn window_fields_are_gated_by_level_margins_and_toolbars() {
    // TS_WINDOW_LEVEL_SUPPORTED needs no EX fields (3.3.1.2).
    let mut sp = Setup::new();
    sp.client_wl = wl(window_level::SUPPORTED, 3, 12);
    let (mut s, _c) = sp.ready();
    for ex in [
        WindowInfo {
            client_area_size: Some((1, 1)),
            ..win(1)
        },
        WindowInfo {
            rp_content: Some(1),
            ..win(1)
        },
        WindowInfo {
            root_parent_handle: Some(1),
            ..win(1)
        },
    ] {
        assert_eq!(
            s.window_order(&WindowOrder::Window(ex)),
            Err(RailError::NotAllowed(
                "window field needs TS_WINDOW_LEVEL_SUPPORTED_EX"
            ))
        );
    }
    assert_eq!(s.window_count(), 0);
    // At the EX level they are sent.
    let (mut s, _c) = Setup::new().ready();
    s.window_order(&WindowOrder::Window(WindowInfo {
        client_area_size: Some((1, 1)),
        rp_content: Some(1),
        root_parent_handle: Some(1),
        ..win(1)
    }))
    .unwrap();

    // Resize margins only when the client advertised them (1.3.2.4).
    let margins = |x: bool| WindowInfo {
        resize_margin_x: x.then_some((4, 4)),
        resize_margin_y: (!x).then_some((4, 4)),
        ..win(2)
    };
    for x in [true, false] {
        assert_eq!(
            s.window_order(&WindowOrder::Window(margins(x))),
            Err(RailError::NotAllowed("resize margins not advertised"))
        );
    }
    let (mut s, _c) = Setup::new()
        .flags(client_status::WINDOW_RESIZE_MARGIN_SUPPORTED)
        .ready();
    for x in [true, false] {
        s.window_order(&WindowOrder::Window(margins(x))).unwrap();
    }

    // Application desktop toolbar fields only when the client advertised them.
    let bar = |state: bool| WindowInfo {
        app_bar_state: state.then_some(1),
        app_bar_edge: (!state).then_some(2),
        ..win(2)
    };
    let (mut s, _c) = Setup::new().ready();
    for st in [true, false] {
        assert_eq!(
            s.window_order(&WindowOrder::Window(bar(st))),
            Err(RailError::NotAllowed(
                "application desktop toolbars not advertised"
            ))
        );
    }
    let (mut s, _c) = Setup::new()
        .flags(client_status::APPBAR_REMOTING_SUPPORTED)
        .ready();
    for st in [true, false] {
        s.window_order(&WindowOrder::Window(bar(st))).unwrap();
    }
}

#[test]
fn icon_orders_follow_suppression_size_limits_and_the_negotiated_caches() {
    let icon_order = |id: u32, i: IconInfo| {
        WindowOrder::Icon(WindowIcon {
            window_id: id,
            is_new: false,
            big: false,
            overlay: false,
            icon: i,
        })
    };
    let cached_order = |id: u32, cache_id: u8, entry: u16| {
        WindowOrder::CachedIcon(WindowCachedIcon {
            window_id: id,
            is_new: false,
            big: false,
            overlay: false,
            cached: CachedIconInfo {
                cache_entry: entry,
                cache_id,
            },
        })
    };
    // 3.3.5.1.6: SUPPRESS_ICON_ORDERS means no window icon orders; notification icons are unaffected.
    let (mut s, _c) = Setup::new()
        .flags(client_status::SUPPRESS_ICON_ORDERS)
        .ready();
    add_window(&mut s, 1);
    let suppressed = RailError::NotAllowed("icon orders suppressed by the client");
    assert_eq!(
        s.window_order(&icon_order(1, icon(0, 0, 2))),
        Err(suppressed)
    );
    assert_eq!(s.window_order(&cached_order(1, 0, 0)), Err(suppressed));
    s.window_order(&WindowOrder::NotifyIcon(NotifyIconInfo {
        window_id: 1,
        notify_icon_id: 1,
        is_new: true,
        version: None,
        tool_tip: None,
        info_tip: None,
        state: None,
        icon: Some(icon(0, 0, 2)),
        cached_icon: None,
    }))
    .unwrap();

    // 2.2.2.2.2: 32 by 32 without HIGH_DPI_ICONS_SUPPORTED, 96 by 96 with it.
    let (mut s, _c) = Setup::new().ready();
    add_window(&mut s, 1);
    s.window_order(&icon_order(1, icon(0xFF, 0, 32))).unwrap();
    let wide = IconInfo {
        height: 2,
        ..icon(0xFF, 0, 33)
    };
    let tall = IconInfo {
        width: 2,
        ..icon(0xFF, 0, 33)
    };
    for i in [wide, tall] {
        assert!(s.window_order(&icon_order(1, i)).is_err());
    }
    // 0xFF is never cached, so a Cached Icon cannot refer to it.
    s.window_order(&icon_order(1, icon(0xFF, 0, 2))).unwrap();
    assert_eq!(
        s.window_order(&cached_order(1, 0xFF, 0)),
        Err(RailError::Unexpected("cached icon never specified"))
    );
    for side in [33, 96] {
        assert_eq!(
            s.window_order(&icon_order(1, icon(0xFF, 0, side))),
            Err(RailError::NotAllowed("icon larger than the client accepts"))
        );
    }
    let (mut s, _c) = Setup::new()
        .flags(client_status::HIGH_DPI_ICONS_SUPPORTED)
        .ready();
    add_window(&mut s, 1);
    s.window_order(&icon_order(1, icon(0xFF, 0, 96))).unwrap();
    assert_eq!(
        s.window_order(&icon_order(1, icon(0xFF, 0, 97))),
        Err(RailError::NotAllowed("icon larger than the client accepts"))
    );

    // The cache location is within what the client confirmed (3 caches of 12 entries), and a cached icon
    // refers to one that was specified (2.2.1.2.4).
    let (mut s, mut c) = Setup::new().ready();
    add_window(&mut s, 1);
    for (id, entry) in [(3u8, 0u16), (0, 12), (2, 99)] {
        assert_eq!(
            s.window_order(&icon_order(1, icon(id, entry, 2))),
            Err(RailError::LimitExceeded("icon cache location"))
        );
    }
    assert_eq!(
        s.window_order(&cached_order(1, 2, 11)),
        Err(RailError::Unexpected("cached icon never specified"))
    );
    s.window_order(&icon_order(1, icon(2, 11, 2))).unwrap();
    s.window_order(&cached_order(1, 2, 11)).unwrap();
    assert_eq!(
        s.window_order(&cached_order(1, 2, 10)),
        Err(RailError::Unexpected("cached icon never specified"))
    );
    // An icon for a window the client does not hold.
    assert_eq!(
        s.window_order(&icon_order(7, icon(0xFF, 0, 2))),
        Err(RailError::Unexpected("no such window"))
    );
    // Mutation audit (rail_server.rs 940): the same for a Cached Icon of a cache entry that does exist.
    assert_eq!(
        s.window_order(&cached_order(7, 2, 11)),
        Err(RailError::Unexpected("no such window"))
    );
    // The client's table accepts what the server sent (its icon caches are the same size).
    c.set_window_caps(&wl(window_level::SUPPORTED_EX, 3, 12));
    for o in [
        WindowOrder::Window(win(1)),
        icon_order(1, icon(2, 11, 2)),
        cached_order(1, 2, 11),
    ] {
        c.window_orders(&o.encode().unwrap()).unwrap();
    }
    assert!(c.windows().window(1).unwrap().icon_small.is_some());
}

#[test]
fn notification_icons_are_tracked_and_cached_icons_must_have_been_specified() {
    let (mut s, _c) = Setup::new().ready();
    let n = |is_new: bool, icon: Option<IconInfo>, cached: Option<CachedIconInfo>| {
        WindowOrder::NotifyIcon(NotifyIconInfo {
            window_id: 4,
            notify_icon_id: 1,
            is_new,
            version: None,
            tool_tip: None,
            info_tip: None,
            state: None,
            icon,
            cached_icon: cached,
        })
    };
    assert_eq!(
        s.window_order(&n(false, None, None)),
        Err(RailError::Unexpected("no such notification icon"))
    );
    assert_eq!(
        s.window_order(&WindowOrder::DeletedNotifyIcon {
            window_id: 4,
            notify_icon_id: 1
        }),
        Err(RailError::Unexpected("no such notification icon"))
    );
    assert_eq!(
        s.window_order(&n(true, Some(icon(3, 0, 2)), None)),
        Err(RailError::LimitExceeded("icon cache location"))
    );
    assert_eq!(s.notify_icon_count(), 0);
    let cached = CachedIconInfo {
        cache_entry: 5,
        cache_id: 1,
    };
    assert_eq!(
        s.window_order(&n(true, None, Some(cached))),
        Err(RailError::Unexpected("cached icon never specified"))
    );
    s.window_order(&n(true, Some(icon(1, 5, 2)), None)).unwrap();
    assert_eq!(s.notify_icon_count(), 1);
    s.window_order(&n(false, None, None)).unwrap();
    // The cache entry the notification icon specified can be referenced by another one.
    s.window_order(&WindowOrder::NotifyIcon(NotifyIconInfo {
        notify_icon_id: 2,
        ..match n(true, None, Some(cached)) {
            WindowOrder::NotifyIcon(i) => i,
            _ => unreachable!(),
        }
    }))
    .unwrap();
    assert_eq!(s.notify_icon_count(), 2);
    // SPEC 4.1.1.4 octets: a deleted notification icon.
    assert_eq!(
        s.window_order(&WindowOrder::DeletedNotifyIcon {
            window_id: 0x301f4,
            notify_icon_id: 0
        }),
        Err(RailError::Unexpected("no such notification icon"))
    );
    s.window_order(&WindowOrder::DeletedNotifyIcon {
        window_id: 4,
        notify_icon_id: 1,
    })
    .unwrap();
    assert_eq!(s.notify_icon_count(), 1);
}

#[test]
fn a_desktop_reset_makes_the_client_forget_and_so_does_the_server() {
    let (mut s, _c) = Setup::new().ready();
    add_window(&mut s, 1);
    add_window(&mut s, 2);
    s.window_order(&WindowOrder::NotifyIcon(NotifyIconInfo {
        window_id: 1,
        notify_icon_id: 1,
        is_new: true,
        version: None,
        tool_tip: None,
        info_tip: None,
        state: None,
        icon: Some(icon(0xFF, 0, 2)),
        cached_icon: None,
    }))
    .unwrap();
    // The begin of a synchronisation discards the windows and notification icons on the client (3.2.5.1.8).
    s.window_order(&WindowOrder::Desktop(MonitoredDesktop {
        hooked: true,
        arc_began: true,
        ..MonitoredDesktop::default()
    }))
    .unwrap();
    assert_eq!((s.window_count(), s.notify_icon_count()), (0, 0));
    assert!(!s.has_window(1));
    add_window(&mut s, 1);
    // So does a desktop switch.
    s.window_order(&WindowOrder::NonMonitoredDesktop).unwrap();
    assert_eq!(s.window_count(), 0);
}

#[test]
fn windows_and_notification_icons_are_bounded() {
    let mut sp = Setup::new();
    sp.server.max_windows = 2;
    sp.server.max_notify_icons = 1;
    let (mut s, _c) = sp.ready();
    add_window(&mut s, 1);
    add_window(&mut s, 2);
    assert_eq!(
        s.window_order(&WindowOrder::Window(win(3))),
        Err(RailError::LimitExceeded("windows"))
    );
    // Replacing a held window is within the bound; so is a delete and a new one.
    add_window(&mut s, 2);
    s.window_order(&WindowOrder::DeletedWindow { window_id: 1 })
        .unwrap();
    add_window(&mut s, 3);
    let n = |id: u32| {
        WindowOrder::NotifyIcon(NotifyIconInfo {
            window_id: 2,
            notify_icon_id: id,
            is_new: true,
            version: None,
            tool_tip: None,
            info_tip: None,
            state: None,
            icon: Some(icon(0xFF, 0, 2)),
            cached_icon: None,
        })
    };
    s.window_order(&n(1)).unwrap();
    s.window_order(&n(1)).unwrap();
    assert_eq!(
        s.window_order(&n(2)),
        Err(RailError::LimitExceeded("notification icons"))
    );
    assert_eq!(s.window_count(), 2);
}

// ---------------------------------------------------------------------------------------------
// Cloak (3.3.5.2.9)
// ---------------------------------------------------------------------------------------------

#[test]
fn cloak_state_is_recorded_not_echoed_and_falls_back_to_orders() {
    // Both sides advertise cloaking and the client can process the server's PDU.
    let (mut s, mut c) = Setup::new()
        .levels(ALL_LEVELS, ALL_LEVELS)
        .flags(client_status::BIDIRECTIONAL_CLOAK_SUPPORTED)
        .ready();
    add_window(&mut s, 5);
    // The client's cloak is applied; the machine does not send it back (MUST NOT).
    let out = s.receive(1, &hex("15 00 09 00 05 00 00 00 01")).unwrap();
    assert_eq!(
        out.events,
        vec![ServerEvent::Cloak {
            window_id: 5,
            cloaked: true
        }]
    );
    assert!(out.send.is_empty());
    assert_eq!(s.cloak_changed(5, true), Ok(CloakAction::None));
    assert_eq!(
        s.send(&ServerPdu::Cloak {
            window_id: 5,
            cloaked: true
        }),
        Err(RailError::NotAllowed("window already in that cloak state"))
    );
    // The server uncloaks it itself: the PDU (octets as in tests/rail.rs, srv_round), which the client reads.
    let action = s.cloak_changed(5, false).unwrap();
    assert_eq!(action, CloakAction::Pdu(hex("15 00 09 00 05 00 00 00 00")));
    let CloakAction::Pdu(bytes) = action else {
        unreachable!()
    };
    assert_eq!(
        c.receive(2, &bytes).unwrap().events,
        vec![Event::Cloak {
            window_id: 5,
            cloaked: false
        }]
    );
    assert_eq!(s.cloak_changed(5, false), Ok(CloakAction::None));
    // Unknown window, and the client's cloak of one the server does not know is ignored.
    assert_eq!(
        s.cloak_changed(6, true),
        Err(RailError::Unexpected("no such window"))
    );
    let out = s.receive(1, &hex("15 00 09 00 06 00 00 00 01")).unwrap();
    assert_eq!(out.events, vec![ServerEvent::Ignored("no such window")]);

    // The client cannot process the PDU (no BIDIRECTIONAL flag): a Deleted Window order when the window is
    // cloaked, a new Window Information order when it is uncloaked (3.3.5.2.9.2).
    let (mut s, _c) = Setup::new().levels(ALL_LEVELS, ALL_LEVELS).ready();
    add_window(&mut s, 5);
    assert_eq!(
        s.send(&ServerPdu::Cloak {
            window_id: 5,
            cloaked: true
        }),
        Err(RailError::NotAllowed("window cloak PDU not negotiated"))
    );
    assert_eq!(
        s.cloak_changed(5, true),
        Ok(CloakAction::DeletedWindowOrder)
    );
    assert_eq!(s.cloak_changed(5, true), Ok(CloakAction::None));
    s.window_order(&WindowOrder::DeletedWindow { window_id: 5 })
        .unwrap();
    // The window is gone from the client but kept, cloaked, here: an update cannot address it.
    assert!(!s.has_window(5));
    assert_eq!(s.window_count(), 1);
    assert_eq!(
        s.window_order(&WindowOrder::Window(WindowInfo {
            is_new: false,
            ..win(5)
        })),
        Err(RailError::Unexpected("no such window"))
    );
    assert_eq!(
        s.cloak_changed(5, false),
        Ok(CloakAction::WindowInformationOrder)
    );
    add_window(&mut s, 5);
    assert_eq!(s.cloak_changed(5, false), Ok(CloakAction::None));

    // Without the level on both sides the client's cloak PDU is refused, and the fallback applies.
    let (mut s, _c) = Setup::new()
        .levels(BASE, BASE)
        .flags(client_status::BIDIRECTIONAL_CLOAK_SUPPORTED)
        .ready();
    add_window(&mut s, 5);
    assert_eq!(
        s.cloak_changed(5, true),
        Ok(CloakAction::DeletedWindowOrder)
    );
}

// ---------------------------------------------------------------------------------------------
// Local move/size (1.3.2.5, 3.3.5.2.6)
// ---------------------------------------------------------------------------------------------

#[test]
fn local_move_size_runs_min_max_start_move_end() {
    let mm = |id: u32| {
        ServerPdu::MinMaxInfo(MinMaxInfo {
            window_id: id,
            max_width: 1000,
            max_height: 800,
            max_pos_x: 0,
            max_pos_y: 0,
            min_track_width: 100,
            min_track_height: 30,
            max_track_width: 1100,
            max_track_height: 900,
        })
    };
    let ms = |id: u32, start: bool| {
        ServerPdu::LocalMoveSize(LocalMoveSize {
            window_id: id,
            start,
            move_size_type: wmsz::MOVE,
            x: 16,
            y: 32,
        })
    };
    // Without the ability both PDUs are refused (SHOULD be sent only if both support it).
    let (mut s, _c) = Setup::new().ready();
    add_window(&mut s, 0x10094);
    let no = RailError::NotAllowed("local move/size not negotiated");
    assert_eq!(s.send(&mm(0x10094)), Err(no));
    assert_eq!(s.send(&ms(0x10094, true)), Err(no));

    let (mut s, mut c) = Setup::new()
        .flags(client_status::ALLOWLOCALMOVESIZE)
        .ready();
    assert_eq!(s.send(&mm(1)), Err(RailError::Unexpected("no such window")));
    add_window(&mut s, 0x10094);
    // The Start follows a Min Max Info (3.3.5.2.6.2) and a move/size starts once.
    assert_eq!(
        s.send(&ms(0x10094, true)),
        Err(RailError::Unexpected(
            "move/size start without a min max info"
        ))
    );
    assert_eq!(
        s.send(&ms(0x10094, false)),
        Err(RailError::Unexpected("move/size end without a start"))
    );
    // SPEC 4.6.3 octets.
    let b = s.send(&mm(0x10094)).unwrap();
    assert_eq!(&b[..8], &hex("0a 00 18 00 94 00 01 00")[..]);
    assert!(matches!(
        c.receive(0, &b).unwrap().events.as_slice(),
        [Event::MinMaxInfo(_)]
    ));
    // The Min Max Info was used up by the Start.
    let b = s.send(&ms(0x10094, true)).unwrap();
    assert!(matches!(
        c.receive(0, &b).unwrap().events.as_slice(),
        [Event::LocalMoveSize(_)]
    ));
    assert_eq!(
        s.send(&ms(0x10094, true)),
        Err(RailError::Unexpected("move/size already started"))
    );
    // The client moves its window (3.3.5.2.6.3); the server ends the move/size (3.3.5.2.6.4).
    let out = s
        .receive(1, &hex("08 00 10 00 94 00 01 00 09 03 00 01 db 05 88 01"))
        .unwrap();
    assert!(matches!(
        out.events.as_slice(),
        [ServerEvent::WindowMove(_)]
    ));
    let b = s.send(&ms(0x10094, false)).unwrap();
    assert!(matches!(
        c.receive(0, &b).unwrap().events.as_slice(),
        [Event::LocalMoveSize(m)] if !m.start
    ));
    assert_eq!(
        s.send(&ms(0x10094, false)),
        Err(RailError::Unexpected("move/size end without a start"))
    );
    // A second cycle works, and a Start needs a fresh Min Max Info.
    assert_eq!(
        s.send(&ms(0x10094, true)),
        Err(RailError::Unexpected(
            "move/size start without a min max info"
        ))
    );
    s.send(&mm(0x10094)).unwrap();
    s.send(&ms(0x10094, true)).unwrap();
}

// ---------------------------------------------------------------------------------------------
// Language bar (3.3.5.2.5.5, 3.3.7.1)
// ---------------------------------------------------------------------------------------------

#[test]
fn language_bar_from_the_client_is_answered_with_the_servers_status_first() {
    let (mut s, mut c) = Setup::new()
        .levels(
            level::SUPPORTED | level::DOCKED_LANGBAR_SUPPORTED | level::HANDSHAKE_EX_SUPPORTED,
            level::SUPPORTED | level::DOCKED_LANGBAR_SUPPORTED | level::HANDSHAKE_EX_SUPPORTED,
        )
        .ready();
    // SPEC 4.5.5 octets: the client's language bar status is 1 (floating).
    let out = s.receive(1, &hex("0d 00 08 00 01 00 00 00")).unwrap();
    assert_eq!(out.send, vec![ServerPdu::LangBar { status: 0 }]);
    assert_eq!(out.events, vec![ServerEvent::LangBar { status: 1 }]);
    // The server's language bar changes (3.3.7.1): the new status is sent, and is what the next answer holds.
    let b = s.send(&ServerPdu::LangBar { status: 2 }).unwrap();
    assert_eq!(
        c.receive(2, &b).unwrap().events,
        vec![Event::LangBar { status: 2 }]
    );
    let out = s.receive(3, &hex("0d 00 08 00 08 00 00 00")).unwrap();
    assert_eq!(out.send, vec![ServerPdu::LangBar { status: 2 }]);
    assert_eq!(out.events, vec![ServerEvent::LangBar { status: 8 }]);
}

// ---------------------------------------------------------------------------------------------
// Timers
// ---------------------------------------------------------------------------------------------

#[test]
fn the_handshake_timer_runs_from_start_and_the_clock_may_go_backwards() {
    let mut s = RailServer::new(ServerPolicy {
        handshake_timeout_ms: Some(500),
        ..ServerPolicy::default()
    });
    // Not started: no timer.
    assert!(s.poll(10_000).events.is_empty());
    s.confirm_active(&rp(BASE), &wl(1, 1, 1), false).unwrap();
    assert!(s.poll(10_000).events.is_empty());
    s.start(1_000).unwrap();
    assert!(s.poll(1_499).events.is_empty());
    assert!(s.poll(10).events.is_empty());
    assert_eq!(s.state(), ServerState::Initializing);
    assert_eq!(s.poll(1_500).events, vec![ServerEvent::HandshakeTimedOut]);
    assert_eq!(s.state(), ServerState::Failed);
    assert!(s.poll(9_000).events.is_empty());
    assert_eq!(
        s.receive(1_600, &hex("05 00 08 00 71 17 00 00")),
        Err(RailError::Unexpected("channel failed"))
    );
    // Once the Handshake arrived the timer is done.
    let mut s = RailServer::new(ServerPolicy {
        handshake_timeout_ms: Some(500),
        ..ServerPolicy::default()
    });
    s.confirm_active(&rp(BASE), &wl(1, 1, 1), false).unwrap();
    s.start(0).unwrap();
    s.receive(100, &hex("05 00 08 00 71 17 00 00")).unwrap();
    assert!(s.poll(5_000).events.is_empty());
    assert_eq!(s.state(), ServerState::Initializing);
}

#[test]
fn a_message_longer_than_its_pdu_is_read_as_the_pdu() {
    // The 4.3.1 dump has two octets after orderLength; the server reads the PDU and ignores the tail, as the
    // client does.
    let (mut s, _c) = Setup::new().ready();
    add_window(&mut s, 0x20052);
    let mut m = hex("0e 00 08 00 52 00 02 00");
    m.extend_from_slice(&[0, 0]);
    assert_eq!(
        s.receive(1, &m).unwrap().events,
        vec![ServerEvent::GetAppId { window_id: 0x20052 }]
    );
    // A server PDU is not a client PDU: the direction decides how 0x0003 reads, and a server-only type fails.
    assert!(s.receive(1, &hex("14 00 08 00 01 00 00 00")).is_err());
    // A truncated message and one that disagrees with its length are errors.
    assert!(s.receive(1, &hex("0e 00 08 00 52")).is_err());
    assert!(s.receive(1, &hex("0e 00")).is_err());
}

// ---------------------------------------------------------------------------------------------
// Open rows
// ---------------------------------------------------------------------------------------------

#[test]
#[ignore = "not implemented: the server's gating readings (server to client compartment needs the C bit, a Start needs its Min Max Info, HOOKED ends a desktop switch) are unverified against a real client"]
fn server_gating_readings_are_confirmed_by_a_real_client() {
    unreachable!("no real-client capture");
}
