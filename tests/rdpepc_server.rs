//! Rows `rdpepc_server.*`: the server side of printer redirection (MS-RDPEPC 3.3) over
//! `rdpkit::rdpdr_server::Server`, against the client of this crate (`rdpkit::rdpdr::Session` with an
//! attached `rdpepc::PrinterClient`).
//!
//! Vectors are the dumps of MS-RDPEPC 4.1.2 to 4.1.9 (the XPS mode, the four cache PDUs, and the create,
//! close and write requests). The dumps carry a `CompletionId` and `FileId` of 0, which a live exchange does
//! not; the tests set those fields before comparing, and say so.

#![allow(
    clippy::too_many_lines,
    clippy::type_complexity,
    clippy::needless_pass_by_value,
    clippy::unreadable_literal,
    clippy::doc_markdown,
    clippy::similar_names,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    clippy::assert_is_empty,
    clippy::bool_assert_comparison,
    clippy::manual_let_else
)]

use std::cell::RefCell;
use std::rc::Rc;

use rdpkit::rdpdr::{Event, NoDrives, NtStatus, Pdu, Policy, PrnUsingXps, Session};
use rdpkit::rdpdr_server::{AbortReason, Server, ServerEvent, ServerPolicy};
use rdpkit::rdpepc::{self, CacheChange, PrinterAnnounce, PrinterBackend, PrinterClient};
use rdpkit::rdpepc_server::{
    JobId, PrinterEvent, PrinterOutput, PrinterServer, PrinterServerError, PrinterServerPolicy,
};

const PRN: u32 = 2;
const XPS_PRN: u32 = 3;

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

fn utf16z(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain(Some(0))
        .flat_map(u16::to_le_bytes)
        .collect()
}

// ---------------------------------------------------------------------------------------------
// The client's print queues.
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Queue {
    log: Vec<String>,
    data: Vec<u8>,
    open_status: Option<NtStatus>,
    /// Take at most this many octets of each write.
    take: Option<usize>,
    /// Take nothing.
    stall: bool,
    writes: Vec<usize>,
}

#[derive(Clone, Default)]
struct Mock(Rc<RefCell<Queue>>);

impl PrinterBackend for Mock {
    fn open(&mut self, printer_id: u32, file_id: u32, xps: bool) -> Result<(), NtStatus> {
        let mut q = self.0.borrow_mut();
        q.log.push(format!("open {printer_id} {file_id} xps={xps}"));
        q.open_status.map_or(Ok(()), Err)
    }
    fn write(
        &mut self,
        printer_id: u32,
        _file_id: u32,
        xps: bool,
        data: &[u8],
    ) -> Result<usize, NtStatus> {
        let mut q = self.0.borrow_mut();
        q.log.push(format!("write {printer_id} xps={xps}"));
        q.writes.push(data.len());
        let n = if q.stall {
            0
        } else {
            q.take.map_or(data.len(), |t| t.min(data.len()))
        };
        q.data.extend_from_slice(&data[..n]);
        Ok(n)
    }
    fn close(&mut self, printer_id: u32, file_id: u32) -> Result<(), NtStatus> {
        self.0
            .borrow_mut()
            .log
            .push(format!("close {printer_id} {file_id}"));
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// The rig.
// ---------------------------------------------------------------------------------------------

struct Rig {
    srv: Server,
    cli: Session<NoDrives>,
    ps: PrinterServer,
    queue: Rc<RefCell<Queue>>,
    now: u64,
    client_events: Vec<Event>,
    /// Every PDU the server sent, in order.
    wire: Vec<Vec<u8>>,
    announced: Vec<PrinterEvent>,
}

impl Rig {
    fn new(policy: PrinterServerPolicy) -> Self {
        Self::with(policy, ServerPolicy::default(), Mock::default())
    }

    fn with(policy: PrinterServerPolicy, sp: ServerPolicy, mock: Mock) -> Self {
        let queue = mock.0.clone();
        let mut client = PrinterClient::new(mock);
        let mut a = PrinterAnnounce::new(PRN, 1, "Generic / Text Only", "Office").unwrap();
        a.flags = rdpepc::flags::DEFAULTPRINTER;
        a.cached_config = vec![9, 8, 7];
        client.add_printer(a).unwrap();
        let mut b = PrinterAnnounce::new(XPS_PRN, 2, "Microsoft XPS", "Archive").unwrap();
        b.flags = rdpepc::flags::XPSFORMAT;
        client.add_printer(b).unwrap();
        let mut cli = Session::new(
            NoDrives,
            Policy {
                computer_name: "RDPKIT".into(),
                ..Policy::default()
            },
            vec![],
        )
        .unwrap();
        cli.attach_device(client).unwrap();
        let mut srv = Server::new(ServerPolicy {
            user_logged_on: true,
            ..sp
        })
        .unwrap();
        let first = srv.start().unwrap().send;
        let mut rig = Self {
            srv,
            cli,
            ps: PrinterServer::new(policy).unwrap(),
            queue,
            now: 0,
            client_events: Vec::new(),
            wire: Vec::new(),
            announced: Vec::new(),
        };
        let ev = rig.run(first, Vec::new());
        rig.announced = ev;
        rig
    }

    fn run(
        &mut self,
        mut to_client: Vec<Vec<u8>>,
        mut to_server: Vec<Vec<u8>>,
    ) -> Vec<PrinterEvent> {
        let mut events = Vec::new();
        for _ in 0..200 {
            if to_client.is_empty() && to_server.is_empty() {
                return events;
            }
            for p in to_client.drain(..) {
                self.wire.push(p.clone());
                let o = self.cli.receive(&p).unwrap();
                self.client_events.extend(o.events);
                to_server.extend(o.send);
            }
            for p in std::mem::take(&mut to_server) {
                let o = self.srv.receive(&p).unwrap();
                to_client.extend(o.send);
                for ev in &o.events {
                    let po = self.ps.on_event(&mut self.srv, self.now, ev);
                    events.extend(po.events);
                    to_client.extend(po.send);
                }
            }
        }
        panic!("the ends did not go quiet");
    }

    fn pump(&mut self, to_client: Vec<Vec<u8>>) -> Vec<PrinterEvent> {
        self.run(to_client, Vec::new())
    }

    fn open(&mut self, printer: u32, xps: bool) -> (JobId, Vec<PrinterEvent>) {
        let (job, o) = self
            .ps
            .open_job(&mut self.srv, self.now, printer, xps)
            .unwrap();
        let ev = self.pump(o.send);
        (job, ev)
    }

    fn write(&mut self, job: JobId, data: &[u8]) -> Vec<PrinterEvent> {
        let o = self.ps.write(&mut self.srv, self.now, job, data).unwrap();
        self.pump(o.send)
    }

    fn close(&mut self, job: JobId) -> Vec<PrinterEvent> {
        let o = self.ps.close_job(&mut self.srv, self.now, job).unwrap();
        self.pump(o.send)
    }
}

fn data(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 31 % 251) as u8).collect()
}

/// A request PDU's `DeviceId`, `FileId` and `CompletionId` zeroed except the device, as the dumps print them.
fn as_dumped(pdu: &[u8]) -> Vec<u8> {
    let mut v = pdu.to_vec();
    v[8..16].fill(0);
    v
}

// ---------------------------------------------------------------------------------------------

#[test]
fn printers_are_learned_from_their_announcements() {
    let rig = Rig::new(PrinterServerPolicy::default());
    // 3.3.5.1.1: a queue per announced printer, with the driver name, the flags and the cached configuration.
    assert_eq!(rig.ps.printers().count(), 2);
    let p = rig.ps.printer(PRN).unwrap();
    assert_eq!(p.driver_name, "Generic / Text Only");
    assert_eq!(p.printer_name, "Office");
    assert_eq!(p.cached_config, [9, 8, 7]);
    assert_eq!(p.flags, rdpepc::flags::DEFAULTPRINTER);
    assert_eq!(
        rig.ps.printer(XPS_PRN).unwrap().flags,
        rdpepc::flags::XPSFORMAT
    );
    let added: Vec<u32> = rig
        .announced
        .iter()
        .filter_map(|e| match e {
            PrinterEvent::PrinterAdded(p) => Some(p.device_id),
            _ => None,
        })
        .collect();
    assert_eq!(added, [PRN, XPS_PRN]);
    assert_eq!(rig.ps.jobs(), 0);

    // A device announced as a printer whose data is not printer data is reported and not tracked.
    let mut srv = Server::new(ServerPolicy::default()).unwrap();
    let mut ps = PrinterServer::new(PrinterServerPolicy::default()).unwrap();
    let bad = rdpkit::rdpdr::DeviceAnnounce {
        device_type: rdpkit::rdpdr::code::RDPDR_DTYP_PRINT,
        device_id: 9,
        preferred_dos_name: *b"PRN1\0\0\0\0",
        device_data: vec![1, 2, 3],
    };
    let o = ps.on_event(
        &mut srv,
        0,
        &ServerEvent::DeviceAnnounced {
            device: bad,
            status: NtStatus::SUCCESS,
        },
    );
    assert!(matches!(
        o.events.as_slice(),
        [PrinterEvent::PrinterInvalid { device_id: 9, .. }]
    ));
    assert!(ps.printer(9).is_none());
    // A refused announcement and a device of another type are not printers.
    let none = ps.on_event(
        &mut srv,
        0,
        &ServerEvent::DeviceAnnounced {
            device: PrinterAnnounce::new(5, 1, "d", "n")
                .unwrap()
                .to_device_announce()
                .unwrap(),
            status: NtStatus::NOT_SUPPORTED,
        },
    );
    assert_eq!(none, PrinterOutput::default());
}

#[test]
fn a_job_is_create_then_many_writes_then_close_with_the_client_queue_seeing_every_octet() {
    let mut rig = Rig::new(PrinterServerPolicy::default());
    let (job, ev) = rig.open(PRN, false);
    let file = match ev.as_slice() {
        [PrinterEvent::JobOpened { job: j, file_id }] => {
            assert_eq!(*j, job);
            *file_id
        }
        e => panic!("{e:?}"),
    };
    assert!(rig.ps.is_open(job));
    assert_eq!(rig.ps.file_id(job), Some(file));

    // The create request is the dump of 4.1.7 (the CompletionId set to 0 as the dump has it).
    assert!(rig.queue.borrow().log[0].starts_with("open 2 "));
    let want = hex("72 44 52 49 02 00 00 00 00 00 00 00 00 00 00 00 \
        00 00 00 00 00 00 00 00 9f 01 12 00 00 00 00 00 \
        00 00 00 00 00 00 00 00 03 00 00 00 01 00 00 00 \
        40 00 00 00 00 00 00 00");
    let create_pdu = rig
        .wire
        .iter()
        .find(|p| p.len() == 56 && p[4..8] == [2, 0, 0, 0] && p[16..20] == [0; 4])
        .unwrap();
    assert_eq!(as_dumped(create_pdu), want);

    // 150,000 octets are cut at 64 KiB: 65,536 + 65,536 + 18,928, one request at a time.
    let body = data(150_000);
    let ev = rig.write(job, &body);
    assert_eq!(rig.queue.borrow().writes, [65_536, 65_536, 18_928]);
    assert_eq!(rig.queue.borrow().data, body);
    let written: Vec<u32> = ev
        .iter()
        .filter_map(|e| match e {
            PrinterEvent::JobWritten { written, .. } => Some(*written),
            _ => None,
        })
        .collect();
    assert_eq!(written, [65_536, 65_536, 18_928]);
    assert!(matches!(
        ev.last(),
        Some(PrinterEvent::JobFlushed { job: j }) if *j == job
    ));
    assert_eq!(rig.ps.written(job), Some(150_000));
    assert!(!rig.ps.is_busy(job));

    // The first write request has the shape of the dump of 4.1.9: Length 0x10000, Offset 0.
    let first_write = rig
        .wire
        .iter()
        .find(|p| p.len() > 60 && p[16..20] == [4, 0, 0, 0])
        .unwrap();
    assert_eq!(first_write.len(), 65_592);
    assert_eq!(
        as_dumped(first_write)[..48].to_vec(),
        hex(
            "72 44 52 49 02 00 00 00 00 00 00 00 00 00 00 00 04 00 00 00 00 00 00 00 \
             00 00 01 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"
        )
    );

    // Close (3.3.5.1.8): the dump of 4.1.8 with the file id zeroed; the response is ignored (3.3.5.1.11).
    let ev = rig.close(job);
    assert_eq!(ev, [PrinterEvent::JobClosed { job }]);
    assert_eq!(rig.ps.jobs(), 0);
    let close_pdu = rig.wire.last().unwrap();
    let mut want = hex("72 44 52 49 02 00 00 00 00 00 00 00 00 00 00 00 02 00 00 00");
    want.extend([0; 36]);
    assert_eq!(as_dumped(close_pdu), want);
    assert!(
        rig.queue
            .borrow()
            .log
            .last()
            .unwrap()
            .starts_with("close 2 ")
    );
    assert_eq!(
        rig.ps.write(&mut rig.srv, 0, job, &[1]).unwrap_err(),
        PrinterServerError::UnknownJob
    );
}

#[test]
fn data_given_before_the_create_response_waits_for_it() {
    // 3.3.5.1.9: a write MUST be sent only after the create response arrived.
    let mut rig = Rig::new(PrinterServerPolicy::default());
    let (job, o) = rig.ps.open_job(&mut rig.srv, 0, PRN, false).unwrap();
    assert!(!rig.ps.is_open(job));
    let wrote = rig.ps.write(&mut rig.srv, 0, job, &data(100_000)).unwrap();
    assert!(
        wrote.send.is_empty(),
        "nothing goes out before the response"
    );
    assert_eq!(rig.srv.outstanding(), 1, "only the create is outstanding");
    assert!(rig.ps.is_busy(job));
    assert_eq!(
        rig.ps.close_job(&mut rig.srv, 0, job).unwrap_err(),
        PrinterServerError::NotOpen
    );

    let ev = rig.pump(o.send);
    assert!(matches!(ev[0], PrinterEvent::JobOpened { .. }));
    assert!(matches!(ev.last(), Some(PrinterEvent::JobFlushed { .. })));
    assert_eq!(rig.queue.borrow().data, data(100_000));
    // The log shows the order: the open, then the writes.
    let log = rig.queue.borrow().log.clone();
    assert!(log[0].starts_with("open"));
    assert!(log[1..].iter().all(|l| l.starts_with("write")));
    // A write while one is outstanding is queued, not sent (one request at a time).
    let (job, o) = rig.ps.open_job(&mut rig.srv, 0, PRN, false).unwrap();
    rig.pump(o.send);
    let a = rig.ps.write(&mut rig.srv, 0, job, &data(10)).unwrap();
    assert_eq!(a.send.len(), 1);
    let b = rig.ps.write(&mut rig.srv, 0, job, &data(10)).unwrap();
    assert!(b.send.is_empty());
    assert_eq!(rig.srv.outstanding(), 1);
    let ev = rig.pump(a.send);
    assert_eq!(
        ev.iter()
            .filter(|e| matches!(e, PrinterEvent::JobWritten { .. }))
            .count(),
        2
    );
}

#[test]
fn the_xps_mode_pdu_precedes_the_create_of_an_xps_job() {
    let mut rig = Rig::new(PrinterServerPolicy::default());
    // A printer that did not announce the XPS flag refuses it (3.3.5.1.2).
    assert_eq!(
        rig.ps.open_job(&mut rig.srv, 0, PRN, true).unwrap_err(),
        PrinterServerError::NotXps
    );
    assert_eq!(
        rig.ps.set_xps_mode(&mut rig.srv, PRN).unwrap_err(),
        PrinterServerError::NotXps
    );
    assert_eq!(rig.ps.jobs(), 0);
    assert!(!rig.ps.is_xps(PRN));

    let before = rig.wire.len();
    let (job, o) = rig.ps.open_job(&mut rig.srv, 0, XPS_PRN, true).unwrap();
    // Two PDUs, the mode first (4.1.2: PrinterId, Flags unused), then the create.
    assert_eq!(o.send.len(), 2);
    let Pdu::PrnUsingXps(PrnUsingXps { printer_id, .. }) = Pdu::decode(&o.send[0]).unwrap() else {
        panic!()
    };
    assert_eq!(printer_id, XPS_PRN);
    assert_eq!(o.send[0][..8], hex("52 50 43 55 03 00 00 00"));
    assert_eq!(o.send[1][..4], hex("72 44 52 49"));
    assert!(rig.ps.is_xps(XPS_PRN));
    rig.pump(o.send);
    assert!(rig.client_events.contains(&Event::PrinterXpsMode {
        printer_id: XPS_PRN
    }));
    assert!(rig.queue.borrow().log[0].ends_with("xps=true"));
    assert!(rig.wire.len() > before);

    // Data goes as XPS; the mode is not sent again for a second job.
    rig.write(job, b"<xps/>");
    assert!(rig.queue.borrow().log.last().unwrap().ends_with("xps=true"));
    let (_, o2) = rig.ps.open_job(&mut rig.srv, 0, XPS_PRN, true).unwrap();
    assert_eq!(o2.send.len(), 1);
    // The mode can also be sent by hand, before any job.
    let mut other = Rig::new(PrinterServerPolicy::default());
    let o = other.ps.set_xps_mode(&mut other.srv, XPS_PRN).unwrap();
    assert_eq!(o.send.len(), 1);
    other.pump(o.send);
    assert!(other.client_events.contains(&Event::PrinterXpsMode {
        printer_id: XPS_PRN
    }));
    assert_eq!(
        other.ps.set_xps_mode(&mut other.srv, 99).unwrap_err(),
        PrinterServerError::UnknownPrinter
    );
}

#[test]
fn a_failed_create_ends_the_job_and_drops_its_data() {
    let mock = Mock::default();
    mock.0.borrow_mut().open_status = Some(NtStatus::ACCESS_DENIED);
    let mut rig = Rig::with(
        PrinterServerPolicy::default(),
        ServerPolicy::default(),
        mock,
    );
    let (job, o) = rig.ps.open_job(&mut rig.srv, 0, PRN, false).unwrap();
    rig.ps.write(&mut rig.srv, 0, job, &data(10)).unwrap();
    let ev = rig.pump(o.send);
    // 3.3.5.1.10: the printer operation fails; nothing was written.
    assert_eq!(
        ev,
        [PrinterEvent::JobOpenFailed {
            job,
            status: NtStatus::ACCESS_DENIED
        }]
    );
    assert_eq!(rig.ps.jobs(), 0);
    assert!(rig.queue.borrow().data.is_empty());
    assert_eq!(
        rig.ps.write(&mut rig.srv, 0, job, &[1]).unwrap_err(),
        PrinterServerError::UnknownJob
    );
}

#[test]
fn a_short_write_sends_the_rest_and_a_write_of_nothing_ends_the_data() {
    // 3.3.5.1.12: the amount written is inspected and the next packet sent.
    let mock = Mock::default();
    mock.0.borrow_mut().take = Some(1000);
    let mut rig = Rig::with(
        PrinterServerPolicy::default(),
        ServerPolicy::default(),
        mock,
    );
    let (job, _) = rig.open(PRN, false);
    let body = data(2500);
    let ev = rig.write(job, &body);
    assert_eq!(rig.queue.borrow().writes, [2500, 1500, 500]);
    assert_eq!(rig.queue.borrow().data, body);
    assert_eq!(rig.ps.written(job), Some(2500));
    assert!(matches!(ev.last(), Some(PrinterEvent::JobFlushed { .. })));
    let totals: Vec<u64> = ev
        .iter()
        .filter_map(|e| match e {
            PrinterEvent::JobWritten { total, .. } => Some(*total),
            _ => None,
        })
        .collect();
    assert_eq!(totals, [1000, 2000, 2500]);

    // A client that takes nothing would loop: the job reports it and drops the queue.
    rig.queue.borrow_mut().stall = true;
    let ev = rig.write(job, &data(5000));
    assert_eq!(
        ev,
        [PrinterEvent::JobWriteFailed {
            job,
            status: NtStatus::SUCCESS
        }]
    );
    assert!(!rig.ps.is_busy(job));
    assert_eq!(rig.ps.written(job), Some(2500));
    // The job is still open and can be closed.
    assert_eq!(rig.close(job), [PrinterEvent::JobClosed { job }]);
}

#[test]
fn the_cache_pdus_are_the_dumps_of_4_1_3_to_4_1_6_and_the_client_applies_them() {
    const NAME: &str = "Brother DCP-1000 USB";
    // 4.1.3 Add: the 116-octet dump, the PortDosName octets as printed ("COM2", NUL, NUL, ':', NUL).
    let add = PrinterServer::cache_add(
        &[0x43, 0x4f, 0x4d, 0x32, 0, 0, 0x3a, 0],
        "",
        NAME,
        NAME,
        &[],
    )
    .unwrap();
    let want = hex("52 50 43 50 01 00 00 00 43 4f 4d 32 00 00 3a 00 \
        00 00 00 00 2a 00 00 00 2a 00 00 00 00 00 00 00");
    assert_eq!(add.len(), 116);
    assert_eq!(add[..32], want);
    assert_eq!(add[32..74], utf16z(NAME));
    assert_eq!(add[74..], utf16z(NAME));

    // 4.1.4 Update: 16,330 octets in the dump; the configuration is 0x3f90 octets, of which the dump shows 22.
    let mut config = vec![0u8; 0x3f90];
    config[..22].copy_from_slice(&hex(
        "48 00 00 00 00 00 00 00 94 20 00 00 00 00 00 00 37 00 00 00 00 00",
    ));
    let update = PrinterServer::cache_update(NAME, &config).unwrap();
    assert_eq!(update.len(), 16_330);
    assert_eq!(
        update[..16],
        hex("52 50 43 50 02 00 00 00 2a 00 00 00 90 3f 00 00")
    );
    assert_eq!(update[16..58], utf16z(NAME));
    assert_eq!(update[58..80], config[..22]);

    // 4.1.5 Delete: 54 octets.
    let delete = PrinterServer::cache_delete(NAME).unwrap();
    let mut want = hex("52 50 43 50 03 00 00 00 2a 00 00 00");
    want.extend(utf16z(NAME));
    assert_eq!(delete, want);
    assert_eq!(delete.len(), 54);

    // 4.1.6 Rename: 120 octets.
    let renamed = "Brother DCP-1000 USB (renamed)";
    let rename = PrinterServer::cache_rename(NAME, renamed).unwrap();
    let mut want = hex("52 50 43 50 04 00 00 00 2a 00 00 00 3e 00 00 00");
    want.extend(utf16z(NAME));
    want.extend(utf16z(renamed));
    assert_eq!(rename, want);
    assert_eq!(rename.len(), 120);

    // The client of this crate stores and applies them (3.2.5.1.3 to 3.2.5.1.6).
    let mut rig = Rig::new(PrinterServerPolicy::default());
    for pdu in [&add, &update, &rename, &delete] {
        rig.pump(vec![pdu.clone()]);
    }
    let changes = rig
        .cli
        .device_mut::<PrinterClient<Mock>>(PRN)
        .unwrap()
        .take_cache_changes();
    assert_eq!(
        changes,
        [
            CacheChange::Added {
                printer_name: NAME.into(),
                port_dos_name: [0x43, 0x4f, 0x4d, 0x32, 0, 0, 0x3a, 0]
            },
            CacheChange::Updated {
                printer_name: NAME.into()
            },
            CacheChange::Renamed {
                old_name: NAME.into(),
                new_name: renamed.into()
            },
            CacheChange::Deleted {
                printer_name: NAME.into()
            },
        ]
    );

    // A name the PDU cannot carry is refused, not truncated.
    for bad in ["", "a\0b"] {
        assert_eq!(
            PrinterServer::cache_delete(bad).unwrap_err(),
            PrinterServerError::Invalid("printer name")
        );
    }
    assert!(PrinterServer::cache_rename("a", "").is_err());
    assert!(PrinterServer::cache_update("", &[]).is_err());
}

#[test]
fn bounds_and_refusals_leave_the_state_unchanged() {
    let mut rig = Rig::new(PrinterServerPolicy {
        max_jobs: 2,
        max_queued: 100,
        max_write: 40,
        ..PrinterServerPolicy::default()
    });
    assert_eq!(
        rig.ps.open_job(&mut rig.srv, 0, 77, false).unwrap_err(),
        PrinterServerError::UnknownPrinter
    );
    assert_eq!(
        rig.ps.write(&mut rig.srv, 0, JobId(99), &[1]).unwrap_err(),
        PrinterServerError::UnknownJob
    );
    assert_eq!(
        rig.ps.close_job(&mut rig.srv, 0, JobId(99)).unwrap_err(),
        PrinterServerError::UnknownJob
    );
    let (a, oa) = rig.ps.open_job(&mut rig.srv, 0, PRN, false).unwrap();
    let (_b, _ob) = rig.ps.open_job(&mut rig.srv, 0, PRN, false).unwrap();
    let on_wire = rig.srv.outstanding();
    assert_eq!(
        rig.ps.open_job(&mut rig.srv, 0, PRN, false).unwrap_err(),
        PrinterServerError::LimitExceeded("jobs")
    );
    assert_eq!(rig.srv.outstanding(), on_wire);
    assert_eq!(rig.ps.jobs(), 2);

    // The queue bound: 100 octets, none dropped on refusal.
    assert_eq!(
        rig.ps.write(&mut rig.srv, 0, a, &[]).unwrap_err(),
        PrinterServerError::Invalid("no data")
    );
    rig.ps.write(&mut rig.srv, 0, a, &data(90)).unwrap();
    assert_eq!(
        rig.ps.write(&mut rig.srv, 0, a, &data(11)).unwrap_err(),
        PrinterServerError::LimitExceeded("queued data")
    );
    rig.ps.write(&mut rig.srv, 0, a, &data(10)).unwrap();
    rig.pump(oa.send);
    assert_eq!(rig.queue.borrow().data.len(), 100);
    assert_eq!(rig.queue.borrow().writes, [40, 40, 10, 10]);

    // A close with data in flight is refused; after the flush it goes.
    let ev = rig.close(a);
    assert_eq!(ev, [PrinterEvent::JobClosed { job: a }]);
    // After a close request a job takes no more data.
    for bad in [
        PrinterServerPolicy {
            max_printers: 0,
            ..PrinterServerPolicy::default()
        },
        PrinterServerPolicy {
            max_jobs: 0,
            ..PrinterServerPolicy::default()
        },
        PrinterServerPolicy {
            max_write: 0,
            ..PrinterServerPolicy::default()
        },
        PrinterServerPolicy {
            max_queued: 0,
            ..PrinterServerPolicy::default()
        },
    ] {
        assert!(PrinterServer::new(bad).is_err());
    }
}

#[test]
fn a_close_waits_for_the_data_and_a_closing_job_takes_no_more() {
    let mut rig = Rig::new(PrinterServerPolicy {
        max_write: 10,
        ..PrinterServerPolicy::default()
    });
    let (job, _) = rig.open(PRN, false);
    let o = rig.ps.write(&mut rig.srv, 0, job, &data(25)).unwrap();
    assert_eq!(
        rig.ps.close_job(&mut rig.srv, 0, job).unwrap_err(),
        PrinterServerError::JobBusy
    );
    rig.pump(o.send);
    let o = rig.ps.close_job(&mut rig.srv, 0, job).unwrap();
    assert_eq!(
        rig.ps.write(&mut rig.srv, 0, job, &[1]).unwrap_err(),
        PrinterServerError::NotOpen
    );
    assert_eq!(
        rig.ps.close_job(&mut rig.srv, 0, job).unwrap_err(),
        PrinterServerError::NotOpen
    );
    assert!(!rig.ps.is_open(job));
    assert_eq!(rig.ps.file_id(job).is_some(), true);
    let ev = rig.pump(o.send);
    assert_eq!(ev, [PrinterEvent::JobClosed { job }]);
    assert_eq!(rig.ps.file_id(job), None);
}

#[test]
fn a_removed_printer_and_a_closed_channel_abort_the_jobs() {
    // The client removes the printer with a job open.
    let mut rig = Rig::new(PrinterServerPolicy::default());
    let (job, _) = rig.open(PRN, false);
    let (job2, _) = rig.open(PRN, false);
    let o = rig.cli.remove_device(PRN).unwrap();
    let ev = rig.run(Vec::new(), o.send);
    assert_eq!(
        ev,
        [
            PrinterEvent::JobAborted {
                job,
                reason: AbortReason::DeviceRemoved
            },
            PrinterEvent::JobAborted {
                job: job2,
                reason: AbortReason::DeviceRemoved
            },
            PrinterEvent::PrinterRemoved { device_id: PRN },
        ]
    );
    assert!(rig.ps.printer(PRN).is_none());
    assert_eq!(rig.ps.jobs(), 0);
    assert!(rig.ps.printer(XPS_PRN).is_some());

    // A request in flight when the channel ends is aborted with the reason.
    let mut rig = Rig::new(PrinterServerPolicy::default());
    let (job, o) = rig.ps.open_job(&mut rig.srv, 0, PRN, false).unwrap();
    let _ = o;
    let t = rig.srv.terminate();
    let mut got = Vec::new();
    for e in &t.events {
        got.extend(rig.ps.on_event(&mut rig.srv, 0, e).events);
    }
    assert_eq!(
        got,
        [PrinterEvent::JobAborted {
            job,
            reason: AbortReason::ChannelClosed
        }]
    );
    assert_eq!(rig.ps.jobs(), 0);
    // And the server's own terminate forgets everything, reporting what was open.
    let mut rig = Rig::new(PrinterServerPolicy::default());
    let (job, _) = rig.open(PRN, false);
    let t = rig.ps.terminate();
    assert_eq!(
        t.events,
        [PrinterEvent::JobAborted {
            job,
            reason: AbortReason::ChannelClosed
        }]
    );
    assert_eq!(rig.ps.printers().count(), 0);
}

#[test]
fn a_timed_out_request_ends_its_job() {
    let mut rig = Rig::with(
        PrinterServerPolicy::default(),
        ServerPolicy {
            request_timeout: Some(5),
            ..ServerPolicy::default()
        },
        Mock::default(),
    );
    let (job, _o) = rig.ps.open_job(&mut rig.srv, 0, PRN, false).unwrap();
    let out = rig.srv.poll_timeouts(6);
    let mut got = Vec::new();
    for e in &out.events {
        got.extend(rig.ps.on_event(&mut rig.srv, 6, e).events);
    }
    assert_eq!(got, [PrinterEvent::JobTimedOut { job }]);
    assert_eq!(rig.ps.jobs(), 0);
}

#[test]
fn debug_output_names_no_print_data() {
    let mut rig = Rig::new(PrinterServerPolicy::default());
    let (job, _) = rig.open(PRN, false);
    rig.write(job, b"SECRET-PAYROLL-DATA");
    let all = format!("{:?} {:?}", rig.ps, rig.ps.printer(PRN));
    assert!(!all.contains("SECRET"));
    assert!(!all.contains("Office") || all.contains("PrinterAnnounce"));
    assert!(!all.contains("9, 8, 7"), "{all}");
}

#[test]
#[ignore = "not implemented: needs a capture of a Windows printer redirection session to confirm the chosen readings"]
fn printer_server_against_a_real_client_confirms_the_readings() {}
