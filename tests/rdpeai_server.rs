//! Rows `rdp.rdpeai.server.*`: the audio input server (`src/rdpeai_server.rs`, MS-RDPEAI 3.3) against this crate's
//! own client driver, through the real `DvcServerManager` and `DvcManager` pair. Single PDUs are checked against
//! octets typed by hand: the Open PDU is the dump of 4.1.6, the Version and Format Change PDUs follow 2.2.2.1 and
//! 2.2.4.1 (the dumps 4.1.1, 4.1.2, 4.3.1 and 4.3.2 carry the same layouts). What the text leaves open (what an
//! unexpected PDU does, the Sound Formats PDU's size field from the server) is a CHOSEN reading marked in
//! `docs/notes/rdpeai-server.md`.

#![allow(
    clippy::assert_is_empty,
    clippy::too_many_lines,
    clippy::type_complexity
)]

use std::cell::RefCell;
use std::rc::Rc;

use rdpkit::dvc::{DvcPdu, Sender};
use rdpkit::dvc_manager::{DvcLimits, DvcManager};
use rdpkit::dvc_server::{DvcServerLimits, DvcServerManager};
use rdpkit::rdpeai::{
    AudioInputBackend, AudioInputClient, CHANNEL_NAME, E_FAIL, E_INVALIDARG, OpenRequest, Pdu,
};
use rdpkit::rdpeai_server::{AudioInputConsumer, AudioInputServer, AudioInputServerLimits, Event};
use rdpkit::rdpsnd::AudioFormat;

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

/// The Open PDU of 4.1.6.
const OPEN: &str = "03 9d 08 00 00 0b 00 00 00 fe ff 02 00 44 ac 00
00 10 b1 02 00 04 00 10 00 16 00 10 00 03 00 00
00 01 00 00 00 00 00 10 00 80 00 00 aa 00 38 9b
71";

fn pcm(channels: u16, rate: u32) -> AudioFormat {
    AudioFormat::pcm(channels, rate, 16).unwrap()
}

/// Twelve distinct formats, so the index 11 of the 4.1.6 dump exists.
fn twelve() -> Vec<AudioFormat> {
    (0..12).map(|i| pcm(2, 44100 - i * 100)).collect()
}

#[derive(Default)]
struct Log {
    opens: Vec<(u32, u32, u16)>,
    closes: u32,
    changes: Vec<u32>,
    refuse: Option<u32>,
}

struct Mock(Rc<RefCell<Log>>);

impl AudioInputBackend for Mock {
    fn open(&mut self, r: &OpenRequest<'_>) -> Result<(), u32> {
        let mut l = self.0.borrow_mut();
        l.opens.push((
            r.frames_per_packet,
            r.initial_format,
            r.capture_format.channels,
        ));
        l.refuse.map_or(Ok(()), Err)
    }
    fn close(&mut self) {
        self.0.borrow_mut().closes += 1;
    }
    fn format_changed(&mut self, index: u32, _f: &AudioFormat) {
        self.0.borrow_mut().changes.push(index);
    }
}

type Got = Rc<RefCell<Vec<(u32, AudioFormat, Vec<u8>)>>>;

struct Collect(Got);

impl AudioInputConsumer for Collect {
    fn audio(&mut self, format_index: u32, format: &AudioFormat, data: &[u8]) {
        self.0
            .borrow_mut()
            .push((format_index, format.clone(), data.to_vec()));
    }
}

fn data_of(pdu: &[u8]) -> Option<Vec<u8>> {
    match DvcPdu::decode(pdu, Sender::Server).unwrap() {
        DvcPdu::Data { data, .. } => Some(data),
        _ => None,
    }
}

struct Rig {
    server: DvcServerManager,
    client: DvcManager,
    cli: AudioInputClient,
    srv: AudioInputServer,
    log: Rc<RefCell<Log>>,
    got: Got,
    channel: u32,
}

impl Rig {
    fn new(server_version: u32, client_version: u32) -> Self {
        Self::build(
            server_version,
            client_version,
            vec![pcm(2, 44100), pcm(1, 22050), pcm(1, 8000)],
            vec![pcm(1, 8000), pcm(2, 44100)],
            AudioInputServerLimits::default(),
        )
    }

    fn build(
        server_version: u32,
        client_version: u32,
        offered: Vec<AudioFormat>,
        supported: Vec<AudioFormat>,
        limits: AudioInputServerLimits,
    ) -> Self {
        let log = Rc::new(RefCell::new(Log::default()));
        let cli =
            AudioInputClient::new(client_version, supported, Box::new(Mock(log.clone()))).unwrap();
        let mut client = DvcManager::new(DvcLimits::default());
        client.register(CHANNEL_NAME, cli.handler()).unwrap();
        let got = Got::default();
        let srv = AudioInputServer::with_limits(
            server_version,
            offered,
            Box::new(Collect(got.clone())),
            limits,
        )
        .unwrap();
        let mut server = DvcServerManager::new(DvcServerLimits::default());
        let caps = server.start().unwrap();
        let (channel, out) = server
            .create_channel(CHANNEL_NAME, 0, srv.handler())
            .unwrap();
        assert!(out.is_empty());
        let mut r = Self {
            server,
            client,
            cli,
            srv,
            log,
            got,
            channel,
        };
        r.pump(vec![caps]);
        r
    }

    fn pump(&mut self, mut to_client: Vec<Vec<u8>>) {
        for _ in 0..200 {
            for o in self.server.poll().unwrap() {
                to_client.push(o.pdu);
            }
            let mut to_server = Vec::new();
            for m in to_client.drain(..) {
                to_server.extend(self.client.handle(&m).unwrap());
            }
            if let Some(id) = self.cli.channel_id() {
                for d in self.cli.take_outgoing() {
                    to_server.extend(self.client.send(id, &d).unwrap());
                }
            }
            if to_server.is_empty() && self.server.poll().unwrap().is_empty() {
                return;
            }
            for m in to_server {
                to_client.extend(self.server.handle(&m).unwrap());
            }
        }
        panic!("the two ends never went quiet");
    }

    fn go(&mut self) {
        self.pump(Vec::new());
    }

    fn queued(&mut self) -> Vec<Vec<u8>> {
        self.server
            .poll()
            .unwrap()
            .iter()
            .map(|o| data_of(&o.pdu).unwrap())
            .collect()
    }

    fn opened(&mut self) {
        self.srv.open_capture(441, 0, pcm(1, 8000)).unwrap();
        self.go();
        assert!(self.srv.is_open());
    }
}

// ---------------------------------------------------------------------------------------------
// Initialization (3.3.5.1)
// ---------------------------------------------------------------------------------------------

#[test]
fn initialization_runs_end_to_end_and_the_clients_list_is_final() {
    for (server_version, client_version) in [(2u32, 2u32), (1, 2), (2, 1), (1, 1)] {
        let r = Rig::new(server_version, client_version);
        assert!(r.srv.is_ready(), "{server_version}/{client_version}");
        assert_eq!(r.srv.client_version(), Some(client_version));
        assert_eq!(r.cli.server_version(), Some(server_version));
        // The client's subset, in the client's order, is what the server keeps (3.3.5.1.5).
        assert_eq!(r.srv.agreed_formats(), vec![pcm(1, 8000), pcm(2, 44100)]);
        assert_eq!(r.srv.agreed_formats(), r.cli.agreed_formats());
        let events = { r.srv.take_events() };
        assert_eq!(
            events,
            vec![
                Event::ClientVersion(client_version),
                Event::FormatsAgreed(2)
            ]
        );
    }
}

#[test]
fn the_server_speaks_first_with_the_octets_of_the_layouts() {
    let srv =
        AudioInputServer::new(2, vec![pcm(2, 44100)], Box::new(Collect(Got::default()))).unwrap();
    let mut h = srv.handler();
    // 3.1.5.1: the first PDU is the Version PDU (2.2.2.1: 0x01 and a UINT32).
    assert_eq!(h.open(3), vec![hex("01 02000000")]);
    let v1 = AudioInputServer::new(1, vec![], Box::new(Collect(Got::default()))).unwrap();
    assert_eq!(v1.handler().open(3), vec![hex("01 01000000")]);
    // The client's Version PDU is answered with the Sound Formats PDU (3.3.5.1.3): MessageId 2, NumFormats,
    // cbSizeFormatsPacket (arbitrary from the server, zero here) and the formats (PCM stereo 44100, 16 bits).
    assert_eq!(
        h.message(3, &hex("01 01000000")),
        vec![hex(
            "02 01000000 00000000 0100 0200 44ac0000 10b10200 0400 1000 0000"
        )]
    );
    // The Incoming Data PDU and the client's list (a subset) end the exchange.
    assert!(h.message(3, &hex("05")).is_empty());
    assert!(
        h.message(
            3,
            &hex("02 01000000 28000000 0100 0200 44ac0000 10b10200 0400 1000 0000")
        )
        .is_empty()
    );
    assert!(srv.is_ready());
    assert_eq!(srv.agreed_formats(), vec![pcm(2, 44100)]);
    // The Format Change PDU of 2.2.4.1: 0x07 and the index.
    assert!(h.message(3, &hex("01 01000000")).is_empty(), "twice");
    assert!(srv.is_failed());
}

// ---------------------------------------------------------------------------------------------
// Open, audio and format changes (3.3.5.1.6 to 3.3.5.3)
// ---------------------------------------------------------------------------------------------

#[test]
fn open_octets_are_the_dump_and_the_reply_decides_the_state() {
    let mut r = Rig::build(2, 2, twelve(), twelve(), AudioInputServerLimits::default());
    assert_eq!(r.srv.agreed_formats().len(), 12);
    // The capture format of 4.1.6: a WAVEFORMAT_EXTENSIBLE, taken from the dump.
    let Pdu::Open(dump) = Pdu::decode(&hex(OPEN)).unwrap() else {
        panic!("not an Open PDU");
    };
    r.srv
        .open_capture(
            dump.frames_per_packet,
            dump.initial_format,
            dump.capture_format.clone(),
        )
        .unwrap();
    assert!(
        r.srv.open_capture(1, 0, pcm(1, 8000)).is_err(),
        "awaiting the reply"
    );
    assert_eq!(r.queued(), vec![hex(OPEN)]);
    // The client confirms the initial format with a Format Change PDU and replies S_OK (3.3.5.1.7, 3.3.5.1.8).
    let mut r = Rig::build(2, 2, twelve(), twelve(), AudioInputServerLimits::default());
    r.srv
        .open_capture(
            dump.frames_per_packet,
            dump.initial_format,
            dump.capture_format.clone(),
        )
        .unwrap();
    r.go();
    assert!(r.srv.is_open());
    assert_eq!(r.srv.current_format(), Some(11));
    assert_eq!(r.log.borrow().opens, vec![(2205, 11, 2)]);
    let events = r.srv.take_events();
    assert!(events.contains(&Event::FormatChanged(11)));
    assert_eq!(events.last(), Some(&Event::Opened(11)));
    // An error reply: no audio follows, the server may send another Open PDU (3.3.5.1.8).
    let mut r = Rig::new(2, 2);
    r.log.borrow_mut().refuse = Some(E_FAIL);
    let _ = r.srv.take_events();
    r.srv.open_capture(441, 1, pcm(1, 8000)).unwrap();
    r.go();
    assert!(!r.srv.is_open());
    assert_eq!(r.srv.take_events(), vec![Event::OpenFailed(E_FAIL)]);
    assert_eq!(r.srv.current_format(), None);
    r.log.borrow_mut().refuse = None;
    r.srv.open_capture(441, 1, pcm(1, 8000)).unwrap();
    r.go();
    assert!(r.srv.is_open());
    assert_eq!(r.srv.current_format(), Some(1));
    // An invalid argument is refused by the client with E_INVALIDARG: a frames-per-packet beyond its limit.
    let mut r = Rig::new(2, 2);
    let _ = r.srv.take_events();
    r.srv.open_capture(1_000_000, 0, pcm(1, 8000)).unwrap();
    r.go();
    assert_eq!(r.srv.take_events(), vec![Event::OpenFailed(E_INVALIDARG)]);
}

#[test]
fn audio_reaches_the_consumer_in_the_current_format_until_a_change_is_confirmed() {
    let mut r = Rig::new(2, 2);
    r.opened();
    assert_eq!(r.srv.current_format(), Some(0));
    r.cli.push_audio(vec![1, 2, 3, 4]).unwrap();
    r.cli.push_audio(vec![5, 6]).unwrap();
    r.go();
    assert_eq!(
        *r.got.borrow(),
        vec![
            (0, pcm(1, 8000), vec![1, 2, 3, 4]),
            (0, pcm(1, 8000), vec![5, 6])
        ]
    );
    // 3.3.5.3.1: the server asks for a change, and decodes in the old format until the confirmation.
    r.srv.change_format(1).unwrap();
    assert!(r.srv.change_format(0).is_err(), "one change at a time");
    assert_eq!(r.queued(), vec![hex("07 01000000")]);
    // The request went out of the queue above; the client has not seen it. Audio sent now is the old format.
    r.cli.push_audio(vec![7]).unwrap();
    r.go();
    assert_eq!(r.got.borrow().last().unwrap().0, 0);
    assert_eq!(r.srv.current_format(), Some(0));
    // The confirmation switches the current format (3.3.5.3.2): feed the request to the client.
    let change = DvcPdu::Data {
        channel_id: r.channel,
        data: hex("07 01000000"),
    }
    .encode()
    .unwrap();
    r.pump(vec![change]);
    assert_eq!(r.srv.current_format(), Some(1));
    assert_eq!(r.log.borrow().changes, vec![1]);
    r.cli.push_audio(vec![8, 9]).unwrap();
    r.go();
    assert_eq!(
        r.got.borrow().last().unwrap(),
        &(1, pcm(2, 44100), vec![8, 9])
    );
    // A change through the API end to end.
    r.srv.change_format(0).unwrap();
    r.go();
    assert_eq!(r.srv.current_format(), Some(0));
    assert_eq!(r.log.borrow().changes, vec![1, 0]);
    // Audio is never in Debug or an event.
    let events = r.srv.take_events();
    assert!(!format!("{events:?}{:?}", r.srv).contains("[8, 9]"));
}

#[test]
fn requests_before_their_time_are_refused() {
    let srv =
        AudioInputServer::new(2, vec![pcm(2, 44100)], Box::new(Collect(Got::default()))).unwrap();
    assert!(
        srv.open_capture(441, 0, pcm(1, 8000)).is_err(),
        "no channel"
    );
    assert!(srv.change_format(0).is_err());
    let mut r = Rig::new(2, 2);
    // An index outside the agreed list, zero frames, a bad extensible format.
    assert!(r.srv.open_capture(441, 2, pcm(1, 8000)).is_err());
    assert!(r.srv.open_capture(0, 0, pcm(1, 8000)).is_err());
    let mut bad = pcm(1, 8000);
    bad.format_tag = 0xFFFE;
    assert!(r.srv.open_capture(441, 0, bad).is_err());
    assert!(r.srv.change_format(0).is_err(), "device not open");
    assert!(r.queued().is_empty(), "a refusal sends nothing");
    r.opened();
    assert!(r.srv.change_format(2).is_err(), "outside the list");
    // A restart while open is allowed and the device is closed first on the client.
    r.srv.open_capture(441, 1, pcm(1, 8000)).unwrap();
    assert!(!r.srv.is_open());
    r.go();
    assert!(r.srv.is_open());
    assert_eq!(r.srv.current_format(), Some(1));
    assert_eq!(r.log.borrow().closes, 1);
}

// ---------------------------------------------------------------------------------------------
// The client breaking the rules, bounds, closing
// ---------------------------------------------------------------------------------------------

#[test]
fn a_client_that_breaks_the_sequence_has_its_channel_closed() {
    // Each case: the PDUs the "client" sends after the channel opened, and the violation they end in.
    let cases: Vec<(&str, Vec<&str>)> = vec![
        ("formats before version", vec!["02 00000000 00000000"]),
        ("version 0", vec!["01 00000000"]),
        ("undecodable", vec!["ff"]),
        ("empty", vec![""]),
        ("data before formats", vec!["01 01000000", "06 0102"]),
        (
            "a PDU only the server sends",
            vec!["01 01000000", "05", "02 00000000 00000000", "03 00"],
        ),
        (
            "open reply with no open",
            vec!["01 01000000", "05", "02 00000000 00000000", "04 00000000"],
        ),
        (
            "a second formats PDU",
            vec![
                "01 01000000",
                "05",
                "02 00000000 00000000",
                "02 00000000 00000000",
            ],
        ),
        (
            "a second version",
            vec!["01 01000000", "05", "02 00000000 00000000", "01 01000000"],
        ),
        ("trailing octets", vec!["01 01000000 00"]),
    ];
    for (name, pdus) in cases {
        let srv = AudioInputServer::new(2, vec![pcm(1, 8000)], Box::new(Collect(Got::default())))
            .unwrap();
        let mut h = srv.handler();
        h.open(1);
        for p in pdus {
            let _ = h.message(1, &hex(p));
        }
        assert!(srv.is_failed(), "{name}");
        assert!(h.close_requested(1), "{name}");
        assert!(
            srv.take_events()
                .iter()
                .any(|e| matches!(e, Event::Violation(_))),
            "{name}"
        );
        // After a violation nothing more is processed.
        assert!(h.message(1, &hex("01 01000000")).is_empty(), "{name}");
        assert!(srv.open_capture(441, 0, pcm(1, 8000)).is_err(), "{name}");
    }
    // Through the manager: the violation has the manager close the channel, and the real client follows.
    let mut r = Rig::new(2, 2);
    r.opened();
    let id = r.channel;
    let bogus = r
        .client
        .send(r.cli.channel_id().unwrap(), &hex("03 00"))
        .unwrap();
    let mut out = Vec::new();
    for m in bogus {
        out.extend(r.server.handle(&m).unwrap());
    }
    assert!(
        out.iter()
            .any(|m| matches!(DvcPdu::decode(m, Sender::Server), Ok(DvcPdu::Close { .. }))),
        "the manager closes a channel whose handler asks"
    );
    assert!(!r.server.is_open(id));
    assert!(
        r.srv
            .take_events()
            .iter()
            .any(|e| matches!(e, Event::Violation(_)))
    );
}

#[test]
fn bounds_hold_and_unexpected_data_is_dropped() {
    let limits = AudioInputServerLimits {
        max_formats: 3,
        max_data: 4,
        max_outgoing: 1,
        max_events: 2,
    };
    // More offered formats than the limit: refused at construction.
    assert!(
        AudioInputServer::with_limits(
            2,
            vec![pcm(1, 8000); 4],
            Box::new(Collect(Got::default())),
            limits
        )
        .is_err()
    );
    assert!(
        AudioInputServer::with_limits(0, vec![], Box::new(Collect(Got::default())), limits)
            .is_err()
    );
    assert!(
        AudioInputServer::with_limits(3, vec![], Box::new(Collect(Got::default())), limits)
            .is_err()
    );
    // A client list over the limit is a violation.
    let srv = AudioInputServer::with_limits(
        2,
        vec![pcm(1, 8000)],
        Box::new(Collect(Got::default())),
        limits,
    )
    .unwrap();
    let mut h = srv.handler();
    h.open(1);
    h.message(1, &hex("01 02000000"));
    let four = Pdu::Formats(rdpkit::rdpeai::Formats::for_client(vec![pcm(1, 8000); 4]).unwrap())
        .encode()
        .unwrap();
    h.message(1, &four);
    assert!(srv.is_failed());
    // Data over the bound or while not open is dropped; the queue bound holds.
    let mut r = Rig::build(2, 2, vec![pcm(1, 8000)], vec![pcm(1, 8000)], limits);
    r.srv.open_capture(441, 0, pcm(1, 8000)).unwrap();
    assert!(r.srv.open_capture(441, 0, pcm(1, 8000)).is_err());
    r.go();
    let _ = r.srv.take_events();
    r.cli.push_audio(vec![0; 5]).unwrap();
    r.cli.push_audio(vec![1; 4]).unwrap();
    r.go();
    assert_eq!(r.got.borrow().len(), 1);
    assert_eq!(r.got.borrow()[0].2, vec![1; 4]);
    assert!(r.srv.take_events().contains(&Event::DataDropped));
    let mut h2 = r.srv.handler();
    let _ = h2.open(9);
    let idle = AudioInputServer::new(2, vec![], Box::new(Collect(Got::default()))).unwrap();
    let mut ih = idle.handler();
    ih.open(1);
    ih.message(1, &hex("01 02000000"));
    ih.message(1, &hex("02 00000000 00000000"));
    ih.message(1, &hex("06 aa"));
    assert!(idle.take_events().contains(&Event::DataDropped));
}

#[test]
fn closing_resets_the_state_and_the_channel_may_open_again() {
    let mut r = Rig::new(2, 2);
    r.opened();
    let _ = r.srv.take_events();
    let close = r.server.close(r.channel).unwrap();
    r.pump(vec![close]);
    assert!(!r.srv.is_ready());
    assert!(!r.srv.is_open());
    assert_eq!(r.srv.agreed_formats(), vec![]);
    assert_eq!(r.srv.take_events(), vec![Event::Closed]);
    assert!(r.srv.open_capture(441, 0, pcm(1, 8000)).is_err());
    // A new channel with the same driver runs the exchange again from the Version PDU.
    let (id, out) = r
        .server
        .create_channel(CHANNEL_NAME, 0, r.srv.handler())
        .unwrap();
    r.channel = id;
    r.pump(out);
    assert!(r.srv.is_ready());
    r.opened();
}

#[test]
fn random_input_never_panics() {
    let srv =
        AudioInputServer::new(2, vec![pcm(1, 8000)], Box::new(Collect(Got::default()))).unwrap();
    let mut x = 0x9e37_79b9_u32;
    for round in 0..4000u32 {
        let mut h = srv.handler();
        h.open(1);
        let _ = h.message(1, &hex("01 02000000"));
        let _ = h.message(1, &hex("05"));
        let _ = h.message(
            1,
            &hex("02 01000000 00000000 0100 0100 401f0000 801f0000 0200 1000 0000"),
        );
        for _ in 0..3 {
            let len = (round % 30) as usize;
            let mut m: Vec<u8> = (0..len)
                .map(|_| {
                    x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    (x >> 24) as u8
                })
                .collect();
            if !m.is_empty() {
                m[0] = (round % 9) as u8;
            }
            let _ = h.message(1, &m);
            let _ = h.outgoing(1);
        }
        let _ = srv.open_capture(1, 0, pcm(1, 8000));
        let _ = srv.change_format(0);
        h.close(1);
        let _ = srv.take_events();
    }
}

#[test]
#[ignore = "not implemented: needs a capture of a real Windows client answering this server's PDUs"]
fn live_client_exchange() {}
