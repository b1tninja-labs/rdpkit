//! Rows `rdpexps_server.*`: the server side of the XPS print channels (MS-RDPEXPS 3.3) as two
//! `DvcServerHandler`s on `rdpkit::dvc_server::DvcServerManager`, against `rdpkit::dvc_manager::DvcManager`
//! with the client driver `rdpkit::rdpexps::XpsClient` over a scripted backend.
//!
//! The octets are the annotated sequences of MS-RDPEXPS 4. Every message of them has `MessageId` 0 (each is
//! answered before the next is sent), which the server's lowest-free-id allocation reproduces; where a dump is
//! cut in the specification the test checks the stated fields.

#![allow(
    clippy::too_many_lines,
    clippy::type_complexity,
    clippy::needless_pass_by_value,
    clippy::unreadable_literal,
    clippy::doc_markdown,
    clippy::similar_names,
    clippy::many_single_char_names,
    clippy::manual_let_else,
    clippy::assert_is_empty,
    clippy::struct_field_names,
    clippy::cast_possible_truncation
)]

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use rdpkit::dvc::{DvcPdu, Sender};
use rdpkit::dvc_manager::{DvcLimits, DvcManager};
use rdpkit::dvc_server::{DvcServerLimits, DvcServerManager};
use rdpkit::rdpexps::{
    DRIVER_CHANNEL_NAME, Outcome, Request, Response, ResponseKind, TICKET_CHANNEL_NAME, XpsBackend,
    XpsClient, XpsLimits, hresult,
};
use rdpkit::rdpexps_server::{
    XpsChannelKind, XpsServer, XpsServerError, XpsServerEvent, XpsServerLimits,
};

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

// MS-RDPEXPS 4 (the vectors of the client suite).
const INIT_REQ: &str = "00000000 00000000 00010000 0d000000";
const ALL_CAPS_REQ: &str = "00000000 00000000 01010000";
const DOC_REQ_2: &str = "00000000 00000000 05010000 02000000 0000000000000000 00000000 00000100";
const ASYNC_PRINTER_REQ: &str =
    "00000000 00000000 07010000 01000000 1601210000000000 01000000 01000000";
const PRINTER_CALLBACK_REQ: &str = "01000000 00000000 00010000 01000000 00000000";
const CALLBACK_ACK: &str = "01000000 00000000 00000000";
const RELEASE_1: &str = "01000000 00000000 01000000";
const CANCEL_PRINTER_REQ: &str = "00000000 00000000 0a010000";
const GET_VERSIONS_REQ: &str = "00000000 00000000 00010000 0d000000";
const BIND_REQ: &str = "00000000 00000000 01010000 0d000000 01000000";
const QUERY_NS_REQ: &str = "00000000 00000000 02010000";
const CAP_REQ: &str = "00000000 00000000 04010000 00000000 0b00 00000000";

const PRINTER: u32 = 13;

// ---------------------------------------------------------------------------------------------
// The client's driver.
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Log {
    calls: Vec<(u32, String)>,
    script: VecDeque<Outcome>,
}

type Shared = Rc<RefCell<Log>>;

struct Mock(Shared);

impl XpsBackend for Mock {
    fn handle(&mut self, printer_id: u32, request: &Request) -> Outcome {
        let mut l = self.0.borrow_mut();
        l.calls.push((printer_id, format!("{request:?}")));
        l.script.pop_front().unwrap_or(Outcome::Unsupported)
    }
}

// ---------------------------------------------------------------------------------------------
// The rig.
// ---------------------------------------------------------------------------------------------

struct Rig {
    srv: DvcServerManager,
    cli: DvcManager,
    client: XpsClient,
    server: XpsServer,
    log: Shared,
    /// Every Data message the server sent, `(channel, payload)`.
    to_client: Vec<(u32, Vec<u8>)>,
    /// Every Data message the client sent.
    to_server: Vec<(u32, Vec<u8>)>,
    channels: Vec<u32>,
}

impl Rig {
    fn new(limits: XpsServerLimits) -> Self {
        let log = Shared::default();
        let client = XpsClient::with_limits(Box::new(Mock(log.clone())), XpsLimits::default());
        client.add_printer(PRINTER).unwrap();
        let mut cli = DvcManager::new(DvcLimits::default());
        cli.register(DRIVER_CHANNEL_NAME, client.driver_handler())
            .unwrap();
        cli.register(TICKET_CHANNEL_NAME, client.ticket_handler())
            .unwrap();
        let mut rig = Self {
            srv: DvcServerManager::new(DvcServerLimits::default()),
            cli,
            client,
            server: XpsServer::with_limits(limits),
            log,
            to_client: Vec::new(),
            to_server: Vec::new(),
            channels: Vec::new(),
        };
        let start = rig.srv.start().unwrap();
        rig.pump(vec![start]);
        rig
    }

    fn pump(&mut self, mut to_client: Vec<Vec<u8>>) {
        for _ in 0..200 {
            let mut to_server = Vec::new();
            for m in to_client.drain(..) {
                if let DvcPdu::Data { channel_id, data } =
                    DvcPdu::decode(&m, Sender::Server).unwrap()
                {
                    self.to_client.push((channel_id, data));
                }
                to_server.extend(self.cli.handle(&m).unwrap());
            }
            let mut sends: Vec<(u32, Vec<u8>)> = Vec::new();
            for &ch in &self.channels {
                for m in self.client.take_outgoing(ch) {
                    sends.push((ch, m));
                }
            }
            for (ch, m) in sends {
                if self.cli.is_open(ch) {
                    to_server.extend(self.cli.send(ch, &m).unwrap());
                }
            }
            for m in to_server.drain(..) {
                // Reassemble nothing: the messages here fit one PDU.
                if let DvcPdu::Data { channel_id, data } =
                    DvcPdu::decode(&m, Sender::Client).unwrap()
                {
                    self.to_server.push((channel_id, data));
                }
                to_client.extend(self.srv.handle(&m).unwrap());
            }
            to_client.extend(self.srv.poll().unwrap().into_iter().map(|o| o.pdu));
            if to_client.is_empty() {
                return;
            }
        }
        panic!("the ends did not go quiet");
    }

    fn open(&mut self, name: &[u8], ticket: bool) -> u32 {
        let handler = if ticket {
            self.server.ticket_handler(PRINTER).unwrap()
        } else {
            self.server.driver_handler(PRINTER).unwrap()
        };
        let (id, out) = self.srv.create_channel(name, 0, handler).unwrap();
        self.channels.push(id);
        self.pump(out);
        id
    }

    fn driver(&mut self) -> u32 {
        self.open(DRIVER_CHANNEL_NAME, false)
    }

    fn ticket(&mut self) -> u32 {
        self.open(TICKET_CHANNEL_NAME, true)
    }

    fn script(&self, o: Outcome) {
        self.log.borrow_mut().script.push_back(o);
    }

    /// Send a request, script the client's answer, and return what crossed.
    fn call(&mut self, ch: u32, request: Request, answer: Outcome) -> u32 {
        self.script(answer);
        let id = self.server.call(ch, request).unwrap();
        self.pump(Vec::new());
        id
    }

    fn init(&mut self) -> u32 {
        let ch = self.driver();
        self.call(
            ch,
            Request::InitPrinter {
                client_printer_id: PRINTER,
            },
            Outcome::Response(Response::InitPrinter { result: 0 }),
        );
        ch
    }

    fn last_to_client(&self, ch: u32) -> Vec<u8> {
        self.to_client
            .iter()
            .rev()
            .find(|(c, _)| *c == ch)
            .unwrap()
            .1
            .clone()
    }

    /// Hand the server a raw message from the client and return what it answers, without giving the answer to
    /// the client driver (which never made the request and would reject the reply).
    fn raw_reply(&mut self, ch: u32, bytes: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for p in self.cli.send(ch, bytes).unwrap() {
            for back in self.srv.handle(&p).unwrap() {
                if let DvcPdu::Data { data, .. } = DvcPdu::decode(&back, Sender::Server).unwrap() {
                    out.push(data);
                }
            }
        }
        out
    }

    /// Hand the server a raw message from the client and let it answer.
    fn raw(&mut self, ch: u32, bytes: &[u8]) {
        for p in self.cli.send(ch, bytes).unwrap() {
            let back = self.srv.handle(&p).unwrap();
            self.pump(back);
        }
    }
}

fn rig() -> Rig {
    Rig::new(XpsServerLimits::default())
}

fn response_events(events: &[XpsServerEvent]) -> Vec<(Request, Response)> {
    events
        .iter()
        .filter_map(|e| match e {
            XpsServerEvent::Response {
                request, response, ..
            } => Some((request.clone(), response.clone())),
            _ => None,
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------

#[test]
fn the_ticket_channel_follows_the_sequence_of_section_4() {
    let mut r = rig();
    let ch = r.ticket();
    assert_eq!(
        r.server.take_events(),
        [XpsServerEvent::ChannelOpened {
            channel_id: ch,
            kind: XpsChannelKind::Ticket,
            printer_id: PRINTER
        }]
    );
    assert_eq!(r.server.printer_of(ch), Some(PRINTER));
    // Get Supported Versions needs no bind (3.3.5.1.1.1).
    let id = r.call(
        ch,
        Request::GetSupportedVersions {
            client_printer_id: PRINTER,
        },
        Outcome::Response(Response::GetSupportedVersions {
            versions: vec![1],
            result: 0,
        }),
    );
    assert_eq!(id, 0);
    assert_eq!(r.to_client.last().unwrap().1, hex(GET_VERSIONS_REQ));
    // Anything else waits for the bind.
    assert_eq!(
        r.server.call(ch, Request::QueryDevNs).unwrap_err(),
        XpsServerError::NotInitialized
    );
    assert!(!r.server.is_ready(ch));
    r.call(
        ch,
        Request::BindPrinter {
            client_printer_id: PRINTER,
            version: 1,
        },
        Outcome::Response(Response::BindPrinter {
            options: 0,
            devmode_flags: 0x0380_f60f,
            namespaces: vec![],
            result: 0,
        }),
    );
    assert_eq!(r.last_to_client(ch), hex(BIND_REQ));
    assert!(r.server.is_ready(ch));
    r.call(
        ch,
        Request::QueryDevNs,
        Outcome::Response(Response::QueryDevNs {
            default_namespace: Some("urn:ns".into()),
            result: 0,
        }),
    );
    assert_eq!(r.last_to_client(ch), hex(QUERY_NS_REQ));
    // The rest of the ticket requests, with documents the server does not read.
    let ticket = b"<PrintTicket/>".to_vec();
    r.call(
        ch,
        Request::PrintTicketToDevmode {
            print_ticket: ticket.clone(),
            devmode_in: vec![1, 2],
        },
        Outcome::Response(Response::PrintTicketToDevmode {
            devmode_out: vec![9, 9, 9],
            result: 0,
        }),
    );
    r.call(
        ch,
        Request::DevmodeToPrintTicket {
            devmode_in: vec![1],
            print_ticket: ticket.clone(),
        },
        Outcome::Response(Response::DevmodeToPrintTicket {
            print_ticket: None,
            result: 0,
        }),
    );
    r.call(
        ch,
        Request::PrintCaps,
        Outcome::Response(Response::PrintCaps {
            capabilities: Some(b"<caps/>".to_vec()),
            result: 0,
        }),
    );
    r.call(
        ch,
        Request::PrintCapsFromPrintTicket {
            print_ticket: ticket.clone(),
        },
        Outcome::Response(Response::PrintCapsFromPrintTicket {
            capabilities: None,
            result: 0,
        }),
    );
    r.call(
        ch,
        Request::ValidatePrintTicket {
            print_ticket: ticket,
        },
        Outcome::Response(Response::ValidatePrintTicket {
            print_ticket: Some(b"<ok/>".to_vec()),
            result: 0,
        }),
    );
    let got = response_events(&r.server.take_events());
    assert_eq!(got.len(), 8);
    assert_eq!(
        got[0].1,
        Response::GetSupportedVersions {
            versions: vec![1],
            result: 0
        }
    );
    assert_eq!(
        got[2],
        (
            Request::QueryDevNs,
            Response::QueryDevNs {
                default_namespace: Some("urn:ns".into()),
                result: 0
            }
        )
    );
    assert!(
        matches!(&got[5].1, Response::PrintCaps { capabilities: Some(c), .. } if c == b"<caps/>")
    );
    // Every request reached the backend with the printer it names or is bound to.
    let calls = r.log.borrow().calls.clone();
    assert_eq!(calls.len(), 8);
    assert!(calls.iter().all(|(p, _)| *p == PRINTER));
    assert_eq!(r.server.pending(ch), 0);
}

#[test]
fn the_driver_channel_follows_the_printer_setup_and_the_dialog_dumps() {
    let mut r = rig();
    let ch = r.init();
    assert_eq!(r.last_to_client(ch), hex(INIT_REQ));
    assert!(r.server.is_ready(ch));
    r.call(
        ch,
        Request::GetAllDevCaps,
        Outcome::Response(Response::GetAllDevCaps {
            caps: vec![],
            result: 0,
        }),
    );
    assert_eq!(r.last_to_client(ch), hex(ALL_CAPS_REQ));
    r.call(
        ch,
        Request::GetDeviceCap {
            devmode_in: vec![],
            device_cap: 0x0b,
            input_buffer_size: 0,
        },
        Outcome::Response(Response::GetDeviceCap {
            return_value: 1,
            output_buffer: vec![],
            result: 0,
        }),
    );
    assert_eq!(r.last_to_client(ch), hex(CAP_REQ));
    r.call(
        ch,
        Request::DocProperties {
            f_mode: 2,
            h_server_window: 0,
            devmode_in: vec![],
            output_devmode_size_provided: 0x0001_0000,
        },
        Outcome::Response(Response::DocProperties {
            return_value: 1,
            error_code: 0,
            out_devmode: vec![5; 16],
            result: 0,
        }),
    );
    assert_eq!(r.last_to_client(ch), hex(DOC_REQ_2));
    let _ = r.server.take_events();

    // The printer properties dialog: the request of 4, the callback of the client, the acknowledgement, the release.
    let callback = r.server.new_callback_id(ch).unwrap();
    assert_eq!(callback, 1);
    r.call(
        ch,
        Request::AsyncPrinterProps {
            flags: 1,
            h_server_window: 0x0021_0116,
            reserved: 1,
            callback,
        },
        Outcome::Response(Response::AsyncPrinterProps { result: 0 }),
    );
    assert_eq!(r.last_to_client(ch), hex(ASYNC_PRINTER_REQ));
    assert_eq!(r.server.callbacks(ch), [1]);
    assert_eq!(r.server.new_callback_id(ch), Some(2));
    r.client.finish_printer_props(ch, 1, 1, 0).unwrap();
    r.pump(Vec::new());
    // The client's callback request is the dump of 4; the server's acknowledgement is its CALLBACK_ACK.
    assert!(
        r.to_server
            .iter()
            .any(|(_, d)| *d == hex(PRINTER_CALLBACK_REQ))
    );
    assert!(r.to_client.iter().any(|(_, d)| *d == hex(CALLBACK_ACK)));
    // The client then released the interface (RELEASE_1), which the server saw.
    assert!(r.to_server.iter().any(|(_, d)| *d == hex(RELEASE_1)));
    assert!(r.server.callbacks(ch).is_empty());
    let ev = r.server.take_events();
    assert!(matches!(
        &ev[0],
        XpsServerEvent::Response {
            response: Response::AsyncPrinterProps { result: 0 },
            ..
        }
    ));
    assert_eq!(
        ev[1],
        XpsServerEvent::Callback {
            channel_id: ch,
            interface_id: 1,
            message_id: 0,
            request: Request::PrinterPropsCallback {
                return_value: 1,
                error_code: 0
            }
        }
    );
    assert_eq!(
        ev[2],
        XpsServerEvent::InterfaceReleased {
            channel_id: ch,
            interface_id: 1
        }
    );

    // The document properties dialog returns its devmode in the callback (3.3.5.2.3.2.3), and the cancel and
    // move requests are the dumps of 4.
    r.call(
        ch,
        Request::AsyncDocProps {
            f_mode: 2,
            h_server_window: 0,
            devmode_in: vec![],
            output_devmode_size: 16,
            reserved: 1,
            callback: 3,
        },
        Outcome::Response(Response::AsyncDocProps { result: 0 }),
    );
    r.client.finish_doc_props(ch, 3, 1, 0, vec![7; 8]).unwrap();
    r.pump(Vec::new());
    let ev = r.server.take_events();
    assert!(ev.iter().any(|e| matches!(
        e,
        XpsServerEvent::Callback { interface_id: 3, request: Request::DocPropsCallback { devmode, .. }, .. } if devmode == &vec![7u8; 8]
    )));
    r.call(
        ch,
        Request::CancelAsyncPrinterProps,
        Outcome::Response(Response::CancelAsyncPrinterProps { result: 0 }),
    );
    assert_eq!(r.last_to_client(ch), hex(CANCEL_PRINTER_REQ));
    r.call(
        ch,
        Request::MoveDocProperties {
            x_pos: 10,
            y_pos: 20,
        },
        Outcome::Response(Response::MoveDocProperties { result: 0 }),
    );
}

#[test]
fn the_order_rules_and_the_channel_of_each_request_are_enforced() {
    let mut r = rig();
    let ch = r.driver();
    // The first request on a driver channel is Initialize Printer (3.3.5.2.1.1).
    assert_eq!(
        r.server.call(ch, Request::GetAllDevCaps).unwrap_err(),
        XpsServerError::NotInitialized
    );
    let init = Request::InitPrinter {
        client_printer_id: PRINTER,
    };
    // A failed initialization does not make the channel ready.
    r.call(
        ch,
        init.clone(),
        Outcome::Response(Response::InitPrinter {
            result: hresult::E_FAIL,
        }),
    );
    assert!(!r.server.is_ready(ch));
    assert_eq!(
        r.server.call(ch, init).unwrap_err(),
        XpsServerError::AlreadyInitialized
    );
    assert_eq!(
        r.server.call(ch, Request::GetAllDevCaps).unwrap_err(),
        XpsServerError::NotInitialized
    );

    // A request of the other interface, a callback request and an interface query are not server requests.
    for bad in [
        Request::QueryDevNs,
        Request::GetSupportedVersions {
            client_printer_id: 1,
        },
        Request::PrinterPropsCallback {
            return_value: 0,
            error_code: 0,
        },
        Request::QueryInterface { guid: [0; 16] },
        Request::Release,
    ] {
        assert_eq!(
            r.server.call(ch, bad).unwrap_err(),
            XpsServerError::NotAServerRequest
        );
    }
    let t = r.ticket();
    assert_eq!(
        r.server.call(t, Request::GetAllDevCaps).unwrap_err(),
        XpsServerError::NotAServerRequest
    );
    assert_eq!(
        r.server
            .call(
                t,
                Request::InitPrinter {
                    client_printer_id: 1
                }
            )
            .unwrap_err(),
        XpsServerError::NotAServerRequest
    );
    assert_eq!(
        r.server.call(99, Request::PrintCaps).unwrap_err(),
        XpsServerError::NoSuchChannel
    );

    // The switch turns the order rule off, for a lab tool.
    let mut lax = Rig::new(XpsServerLimits {
        strict_order: false,
        ..XpsServerLimits::default()
    });
    let ch = lax.driver();
    lax.script(Outcome::Unsupported);
    assert!(lax.server.call(ch, Request::GetAllDevCaps).is_ok());
}

#[test]
fn message_ids_are_the_lowest_free_one() {
    let mut r = rig();
    let ch = r.ticket();
    r.script(Outcome::Unsupported);
    r.script(Outcome::Unsupported);
    let a = r
        .server
        .call(
            ch,
            Request::GetSupportedVersions {
                client_printer_id: PRINTER,
            },
        )
        .unwrap();
    let b = r
        .server
        .call(
            ch,
            Request::GetSupportedVersions {
                client_printer_id: PRINTER,
            },
        )
        .unwrap();
    assert_eq!((a, b), (0, 1));
    assert_eq!(r.server.pending(ch), 2);
    r.pump(Vec::new());
    assert_eq!(r.server.pending(ch), 0);
    // Both are answered with the header-only failure ("not supported", 3.1.5.1) and reported as such.
    let got = response_events(&r.server.take_events());
    assert_eq!(got.len(), 2);
    assert!(got.iter().all(|(_, resp)| *resp == Response::Unsupported));
    // Both ids are free again.
    r.script(Outcome::Unsupported);
    assert_eq!(
        r.server
            .call(
                ch,
                Request::GetSupportedVersions {
                    client_printer_id: PRINTER
                }
            )
            .unwrap(),
        0
    );
}

#[test]
fn what_the_client_sends_that_breaks_3_1_5_1_ends_the_channel_and_what_it_asks_is_refused() {
    // A response to nothing, a second response, an interface that was never issued, a payload that does not parse.
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("short", vec![1, 2, 3]),
        ("header only", hex("00000000 00000000")),
        (
            "unissued interface",
            hex("07000000 00000000 00010000 01000000 00000000"),
        ),
        (
            "release of the default interface",
            hex("00000000 00000000 01000000"),
        ),
        (
            "callback on the default interface",
            hex("00000000 00000000 00010000 00000000 00000000"),
        ),
        ("bad payload", hex("00000000 00000000 00010000 ff")),
    ];
    for (name, msg) in cases {
        let mut r = rig();
        let ch = r.init();
        let _ = r.server.take_events();
        r.raw(ch, &msg);
        assert!(!r.srv.is_open(ch), "{name}");
        assert!(
            r.server
                .take_events()
                .iter()
                .any(|e| matches!(e, XpsServerEvent::ProtocolError { channel_id, .. } if *channel_id == ch)),
            "{name}"
        );
        assert_eq!(
            r.server.call(ch, Request::GetAllDevCaps).unwrap_err(),
            XpsServerError::NoSuchChannel,
            "{name}"
        );
    }

    // A response whose payload does not parse for the request it answers.
    let mut r = rig();
    let ch = r.init();
    r.script(Outcome::Unsupported);
    let id = r.server.call(ch, Request::GetAllDevCaps).unwrap();
    assert_eq!(id, 0);
    // (Drop the real answer: deliver the request to the client's manager only.)
    for o in r.srv.poll().unwrap() {
        let _ = r.cli.handle(&o.pdu).unwrap();
    }
    let _ = r.client.take_events();
    r.raw(ch, &hex("00000000 00000000 ffffffff 01"));
    assert!(!r.srv.is_open(ch));

    // A response twice: the first is accepted, the second matches nothing.
    let mut r = rig();
    let ch = r.init();
    r.script(Outcome::Unsupported);
    r.server.call(ch, Request::GetAllDevCaps).unwrap();
    r.pump(Vec::new());
    assert!(r.srv.is_open(ch));
    r.raw(ch, &hex("00000000 00000000"));
    assert!(!r.srv.is_open(ch));

    // A query from the client is answered with the failure form (3.1.5.2.1.2); an unknown function with the
    // header-only failure (3.1.5.1); both leave the channel open and are reported.
    let mut r = rig();
    let ch = r.init();
    let _ = r.server.take_events();
    let q = Request::QueryInterface { guid: [1; 16] }
        .encode(0, 4)
        .unwrap();
    assert_eq!(r.raw_reply(ch, &q), vec![hex("00000000 04000000")]);
    let unknown = hex("00000000 09000000 00020000");
    assert_eq!(r.raw_reply(ch, &unknown), vec![hex("00000000 09000000")]);
    assert!(r.srv.is_open(ch));
    let ev = r.server.take_events();
    assert_eq!(
        ev,
        [
            XpsServerEvent::Refused {
                channel_id: ch,
                interface_id: 0,
                function_id: 2
            },
            XpsServerEvent::Refused {
                channel_id: ch,
                interface_id: 0,
                function_id: 0x200
            },
        ]
    );
}

#[test]
fn callback_interfaces_are_issued_bounded_and_released() {
    let mut r = Rig::new(XpsServerLimits {
        max_callbacks: 2,
        max_pending: 3,
        ..XpsServerLimits::default()
    });
    let ch = r.init();
    let dialog = |callback| Request::AsyncPrinterProps {
        flags: 0,
        h_server_window: 0,
        reserved: 1,
        callback,
    };
    // 0 is the default interface, and an id in use is refused.
    assert_eq!(
        r.server.call(ch, dialog(0)).unwrap_err(),
        XpsServerError::BadCallback
    );
    r.script(Outcome::Response(Response::AsyncPrinterProps { result: 0 }));
    r.server.call(ch, dialog(5)).unwrap();
    assert_eq!(
        r.server.call(ch, dialog(5)).unwrap_err(),
        XpsServerError::BadCallback
    );
    r.script(Outcome::Response(Response::AsyncPrinterProps { result: 0 }));
    r.server.call(ch, dialog(6)).unwrap();
    assert_eq!(
        r.server.call(ch, dialog(7)).unwrap_err(),
        XpsServerError::LimitExceeded("callback interfaces")
    );
    assert_eq!(r.server.callbacks(ch), [5, 6]);
    assert_eq!(r.server.new_callback_id(ch), Some(1));
    // Two requests are outstanding; a third fits (the bound is 3), a fourth does not.
    r.script(Outcome::Unsupported);
    r.server.call(ch, Request::GetAllDevCaps).unwrap();
    assert_eq!(
        r.server.call(ch, Request::GetAllDevCaps).unwrap_err(),
        XpsServerError::LimitExceeded("outstanding requests")
    );
    assert_eq!(r.server.pending(ch), 3);
    r.pump(Vec::new());

    // The server releases one itself (3.1.5.2.2.1); interface 0 and an unissued one cannot be.
    assert_eq!(
        r.server.release(ch, 0).unwrap_err(),
        XpsServerError::NoSuchInterface
    );
    assert_eq!(
        r.server.release(ch, 9).unwrap_err(),
        XpsServerError::NoSuchInterface
    );
    r.server.release(ch, 5).unwrap();
    r.pump(Vec::new());
    assert_eq!(r.last_to_client(ch), hex("05000000 00000000 01000000"));
    assert_eq!(r.server.callbacks(ch), [6]);
    // A message on a released interface drops the connection (3.1.5.2.2.2).
    r.raw(ch, &hex("05000000 00000000 00010000 00000000 00000000"));
    assert!(!r.srv.is_open(ch));

    // The channel cap, and a closed channel.
    let mut r = Rig::new(XpsServerLimits {
        max_channels: 1,
        ..XpsServerLimits::default()
    });
    let ch = r.driver();
    assert_eq!(
        r.server.driver_handler(PRINTER).err(),
        Some(XpsServerError::LimitExceeded("channels"))
    );
    assert!(r.server.ticket_handler(PRINTER).is_err());
    assert_eq!(r.server.channel_ids().len(), 1);
    r.server.close_channel(ch).unwrap();
    r.pump(Vec::new());
    assert!(!r.srv.is_open(ch));
    assert!(
        r.server
            .take_events()
            .contains(&XpsServerEvent::ChannelClosed { channel_id: ch })
    );
    assert_eq!(
        r.server.close_channel(ch).unwrap_err(),
        XpsServerError::NoSuchChannel
    );
    assert!(
        r.server.driver_handler(PRINTER).is_ok(),
        "the closed channel's place is free"
    );
}

#[test]
fn debug_output_names_no_document() {
    let mut r = rig();
    let ch = r.ticket();
    r.call(
        ch,
        Request::BindPrinter {
            client_printer_id: PRINTER,
            version: 1,
        },
        Outcome::Response(Response::BindPrinter {
            options: 0,
            devmode_flags: 0,
            namespaces: vec![],
            result: 0,
        }),
    );
    r.call(
        ch,
        Request::ValidatePrintTicket {
            print_ticket: b"SECRET-TICKET-CONTENT".to_vec(),
        },
        Outcome::Response(Response::ValidatePrintTicket {
            print_ticket: Some(b"SECRET-ANSWER".to_vec()),
            result: 0,
        }),
    );
    let text = format!("{:?} {:?}", r.server.take_events(), r.server);
    assert!(!text.contains("SECRET"), "{text}");
    assert!(!text.contains("83, 69, 67"), "{text}");
    let _ = ResponseKind::ValidatePrintTicket;
}

#[test]
fn random_input_to_the_handlers_never_panics() {
    let mut x: u32 = 0xC0FF_EE11;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        x
    };
    let server = XpsServer::new();
    for round in 0..600u32 {
        let mut h = if round % 2 == 0 {
            server.ticket_handler(PRINTER).unwrap()
        } else {
            server.driver_handler(PRINTER).unwrap()
        };
        let ch = 100 + round;
        let _ = h.open(ch);
        if next() % 2 == 0 {
            let _ = server.call(
                ch,
                if round % 2 == 0 {
                    Request::GetSupportedVersions {
                        client_printer_id: 1,
                    }
                } else {
                    Request::InitPrinter {
                        client_printer_id: 1,
                    }
                },
            );
        }
        for _ in 0..4 {
            let n = (next() % 60) as usize;
            let mut junk: Vec<u8> = (0..n).map(|_| next() as u8).collect();
            if next() % 2 == 0 && junk.len() >= 12 {
                // A plausible header on the default interface, any function.
                junk[0..4].copy_from_slice(&0u32.to_le_bytes());
            }
            let _ = h.message(ch, &junk);
            let _ = h.outgoing(ch);
            let _ = h.close_requested(ch);
        }
        h.close(ch);
    }
}

#[test]
#[ignore = "not implemented: needs a capture of a Windows XPS print redirection session to confirm the chosen readings"]
fn xps_server_against_a_real_client_confirms_the_readings() {}
