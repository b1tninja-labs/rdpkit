//! Rows `rdp.rdpepc.*`: MS-RDPEPC. The device announce vector is the annotated dump of MS-RDPEPC
//! 4.1.1 (also MS-RDPESP 4.1); the create, close and write exchanges are built from the field tables
//! of 2.2.2.7 to 2.2.2.12 (section 4.1.7 to 4.1.12 dumps were not read) and the readings the
//! specification leaves open are CHOSEN, marked in `docs/notes/rdpepc.md`.
#![allow(clippy::assert_is_empty)] // `assert!(x.is_empty())` reads better than a comparison with a typed empty value
#![allow(clippy::too_many_lines)] // one assertion per annotated message or sequence
#![allow(clippy::many_single_char_names)] // r, m, c, k and v are the usual short names here
#![allow(clippy::doc_markdown)] // the specification's own names appear in prose

use rdpkit::Error;
use rdpkit::rdpdr::{
    CompletionBody, CompletionKind, CreateRequest, IoCompletion, IoRequest, NtStatus, Pdu,
    PrnCacheData, PrnUsingXps, RequestBody, code,
};
use rdpkit::rdpepc::{
    CacheChange, CachedPrinter, Handled, PrinterAnnounce, PrinterBackend, PrinterClient,
    PrinterLimits, flags, port_name_is_valid,
};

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

/// MS-RDPEPC 4.1.1: a Client Device List Announce Request with two printers and a parallel port.
const DUMP_4_1_1: &str = "
72 44 41 44 03 00 00 00 04 00 00 00 04 00 00 00
50 52 4e 34 00 00 00 00 50 00 00 00 10 00 00 00
00 00 00 00 00 00 00 00 1c 00 00 00 1c 00 00 00
00 00 00 00 41 00 70 00 6f 00 6c 00 6c 00 6f 00
20 00 50 00 2d 00 31 00 32 00 30 00 30 00 00 00
41 00 70 00 6f 00 6c 00 6c 00 6f 00 20 00 50 00
2d 00 31 00 32 00 30 00 30 00 00 00 04 00 00 00
03 00 00 00 50 52 4e 33 00 00 00 00 74 00 00 00
12 00 00 00 00 00 00 00 00 00 00 00 2e 00 00 00
2e 00 00 00 00 00 00 00 43 00 61 00 6e 00 6f 00
6e 00 20 00 42 00 75 00 62 00 62 00 6c 00 65 00
2d 00 4a 00 65 00 74 00 20 00 42 00 4a 00 2d 00
33 00 30 00 00 00 43 00 61 00 6e 00 6f 00 6e 00
20 00 42 00 75 00 62 00 62 00 6c 00 65 00 2d 00
4a 00 65 00 74 00 20 00 42 00 4a 00 2d 00 33 00
30 00 00 00 02 00 00 00 02 00 00 00 4c 50 54 31
00 00 00 00 00 00 00 00";

#[derive(Default)]
struct Log {
    opened: Vec<(u32, u32, bool)>,
    written: Vec<(u32, u32, bool, Vec<u8>)>,
    closed: Vec<(u32, u32)>,
    fail_open: Option<NtStatus>,
    fail_write: Option<NtStatus>,
    lie_about_write: bool,
}

struct Backend(std::rc::Rc<std::cell::RefCell<Log>>);

impl PrinterBackend for Backend {
    fn open(&mut self, printer_id: u32, file_id: u32, xps: bool) -> Result<(), NtStatus> {
        let mut l = self.0.borrow_mut();
        if let Some(s) = l.fail_open {
            return Err(s);
        }
        l.opened.push((printer_id, file_id, xps));
        Ok(())
    }

    fn write(
        &mut self,
        printer_id: u32,
        file_id: u32,
        xps: bool,
        data: &[u8],
    ) -> Result<usize, NtStatus> {
        let mut l = self.0.borrow_mut();
        if let Some(s) = l.fail_write {
            return Err(s);
        }
        l.written.push((printer_id, file_id, xps, data.to_vec()));
        Ok(if l.lie_about_write {
            data.len() + 1
        } else {
            data.len()
        })
    }

    fn close(&mut self, printer_id: u32, file_id: u32) -> Result<(), NtStatus> {
        self.0.borrow_mut().closed.push((printer_id, file_id));
        Ok(())
    }
}

type Shared = std::rc::Rc<std::cell::RefCell<Log>>;

fn client(limits: PrinterLimits) -> (PrinterClient<Backend>, Shared) {
    let log = Shared::default();
    let mut c = PrinterClient::with_limits(Backend(log.clone()), limits);
    let mut p = PrinterAnnounce::new(4, 4, "Apollo P-1200", "Apollo P-1200").unwrap();
    p.flags = flags::XPSFORMAT;
    c.add_printer(p).unwrap();
    let mut q = PrinterAnnounce::new(3, 3, "Canon", "Canon").unwrap();
    q.flags = flags::DEFAULTPRINTER; // no XPS
    c.add_printer(q).unwrap();
    (c, log)
}

fn create(device: u32, completion: u32) -> IoRequest {
    // The fields 2.2.2.7 calls unused carry values a server would send; PathLength is 0.
    IoRequest {
        device_id: device,
        file_id: 0,
        completion_id: completion,
        body: RequestBody::Create(CreateRequest {
            desired_access: 0x0012_0089,
            allocation_size: 0,
            file_attributes: 0,
            shared_access: 7,
            create_disposition: 1,
            create_options: 0x60,
            path: Vec::new(),
        }),
    }
}

fn write_req(device: u32, file: u32, completion: u32, data: &[u8]) -> IoRequest {
    IoRequest {
        device_id: device,
        file_id: file,
        completion_id: completion,
        body: RequestBody::Write {
            offset: 0xDEAD_BEEF, // unused: MUST be ignored (2.2.2.9)
            data: data.to_vec(),
        },
    }
}

fn close_req(device: u32, file: u32, completion: u32) -> IoRequest {
    IoRequest {
        device_id: device,
        file_id: file,
        completion_id: completion,
        body: RequestBody::Close,
    }
}

fn completion(h: Handled) -> IoCompletion {
    match h {
        Handled::Completion(c) => c,
        other => panic!("not a completion: {other:?}"),
    }
}

/// Send a request through its wire encoding, the way a server's octets arrive.
fn through_wire(c: &mut PrinterClient<Backend>, req: &IoRequest) -> IoCompletion {
    let pdu = Pdu::decode(&req.encode().unwrap()).unwrap();
    completion(c.handle_pdu(&pdu).unwrap())
}

#[test]
fn announce_dump_decodes_and_encodes_to_the_same_octets() {
    let dump = hex(DUMP_4_1_1);
    assert_eq!(dump.len(), 264);
    let Pdu::DeviceListAnnounce(list) = Pdu::decode(&dump).unwrap() else {
        panic!("not a device list announce");
    };
    assert_eq!(list.len(), 3);

    let p1 = PrinterAnnounce::from_device_announce(&list[0]).unwrap();
    assert_eq!(p1.device_id, 4);
    assert_eq!(&p1.preferred_dos_name, b"PRN4\0\0\0\0");
    assert_eq!(p1.flags, flags::XPSFORMAT);
    assert_eq!(p1.pnp_name, "");
    assert_eq!(p1.driver_name, "Apollo P-1200");
    assert_eq!(p1.printer_name, "Apollo P-1200");
    assert!(p1.cached_config.is_empty());
    assert_eq!(p1.to_device_announce().unwrap(), list[0]);

    let p2 = PrinterAnnounce::from_device_announce(&list[1]).unwrap();
    assert_eq!(p2.device_id, 3);
    assert_eq!(p2.flags, flags::DEFAULTPRINTER | flags::XPSFORMAT);
    assert_eq!(p2.driver_name, "Canon Bubble-Jet BJ-30");
    assert_eq!(p2.to_device_announce().unwrap(), list[1]);

    // The third device is the parallel port of MS-RDPESP: not a printer.
    assert_eq!(list[2].device_type, code::RDPDR_DTYP_PARALLEL);
    assert_eq!(
        PrinterAnnounce::from_device_announce(&list[2]),
        Err(Error::Invalid("not a printer device"))
    );

    let rebuilt = Pdu::DeviceListAnnounce(vec![
        p1.to_device_announce().unwrap(),
        p2.to_device_announce().unwrap(),
        list[2].clone(),
    ]);
    assert_eq!(rebuilt.encode().unwrap(), dump);
}

#[test]
fn announce_validation() {
    assert!(port_name_is_valid(b"PRN4\0\0\0\0"));
    assert!(port_name_is_valid(b"PRN1234\0"));
    assert!(!port_name_is_valid(b"PRN\0\0\0\0\0")); // no digit (this crate's reading)
    assert!(!port_name_is_valid(b"LPT1\0\0\0\0"));
    assert!(!port_name_is_valid(b"PRN4A\0\0\0"));
    assert!(!port_name_is_valid(b"PRN12345")); // no terminator

    let mut p = PrinterAnnounce::new(1, 2, "d", "n").unwrap();
    assert_eq!(&p.preferred_dos_name, b"PRN2\0\0\0\0");
    assert_eq!(
        PrinterAnnounce::new(1, 12_345_678, "d", "n"),
        Err(Error::Invalid("printer port number"))
    );
    p.preferred_dos_name = *b"LPT1\0\0\0\0";
    assert_eq!(
        p.to_device_announce(),
        Err(Error::Invalid("printer port name"))
    );
    p.preferred_dos_name = *b"PRN2\0\0\0\0";
    p.flags = 0x20;
    assert_eq!(p.to_device_announce(), Err(Error::Invalid("printer flags")));
    p.flags = 0;
    p.printer_name = "a\0b".into();
    assert!(p.to_device_announce().is_err());
    p.printer_name = "n".into();

    // ASCII driver name: one octet per character on the wire, NUL terminated.
    p.flags = flags::ASCII;
    p.driver_name = "Drv".into();
    p.pnp_name = "PnP".into();
    p.cached_config = vec![1, 2, 3];
    let d = p.to_device_announce().unwrap();
    assert_eq!(&d.device_data[12..16], &4u32.to_le_bytes()); // "Drv\0"
    assert_eq!(&d.device_data[8..12], &8u32.to_le_bytes()); // "PnP" in UTF-16 with its NUL
    assert_eq!(PrinterAnnounce::from_device_announce(&d).unwrap(), p);
    p.driver_name = "Dr\u{e9}".into();
    assert_eq!(
        p.to_device_announce(),
        Err(Error::Invalid("driver name is not ASCII"))
    );
}

#[test]
fn printer_data_lengths_must_account_for_the_data() {
    let mut p = PrinterAnnounce::new(1, 1, "d", "n").unwrap();
    p.cached_config = vec![9; 5];
    let good = p.to_device_announce().unwrap();
    assert_eq!(PrinterAnnounce::from_device_announce(&good).unwrap(), p);

    let mut longer = good.clone();
    longer.device_data.push(0);
    assert_eq!(
        PrinterAnnounce::from_device_announce(&longer),
        Err(Error::Invalid("printer data lengths"))
    );
    let mut shorter = good.clone();
    shorter.device_data.pop();
    assert_eq!(
        PrinterAnnounce::from_device_announce(&shorter),
        Err(Error::Invalid("printer data lengths"))
    );
    let mut huge = good.clone();
    huge.device_data[20..24].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        PrinterAnnounce::from_device_announce(&huge),
        Err(Error::Invalid("printer data lengths"))
    );
    let mut flagged = good.clone();
    flagged.device_data[0] = 0x80;
    assert_eq!(
        PrinterAnnounce::from_device_announce(&flagged),
        Err(Error::Invalid("printer flags"))
    );
    for n in 0..24 {
        let mut cut = good.clone();
        cut.device_data.truncate(n);
        assert_eq!(
            PrinterAnnounce::from_device_announce(&cut),
            Err(Error::Truncated)
        );
    }
}

#[test]
fn a_print_job_is_create_write_close_with_the_files_id_in_the_answers() {
    let (mut c, log) = client(PrinterLimits::default());

    let r = through_wire(&mut c, &create(4, 10));
    assert_eq!(r.device_id, 4);
    assert_eq!(r.completion_id, 10);
    assert_eq!(r.io_status, NtStatus::SUCCESS);
    let CompletionBody::Create {
        file_id,
        information,
    } = r.body
    else {
        panic!("not a create response");
    };
    assert_eq!(information, 0);
    assert_ne!(file_id, 0);
    assert_eq!(c.open_jobs(), 1);

    let r = through_wire(&mut c, &write_req(4, file_id, 11, b"%!PS data"));
    assert_eq!(r.io_status, NtStatus::SUCCESS);
    assert_eq!(r.body, CompletionBody::Write { length: 9 });
    let r = through_wire(&mut c, &write_req(4, file_id, 12, b"more"));
    assert_eq!(r.body, CompletionBody::Write { length: 4 });

    let r = through_wire(&mut c, &close_req(4, file_id, 13));
    assert_eq!(r.io_status, NtStatus::SUCCESS);
    assert_eq!(r.completion_id, 13);
    assert_eq!(r.body, CompletionBody::Close);
    assert_eq!(c.open_jobs(), 0);

    let l = log.borrow();
    assert_eq!(l.opened, vec![(4, file_id, false)]);
    assert_eq!(
        l.written,
        vec![
            (4, file_id, false, b"%!PS data".to_vec()),
            (4, file_id, false, b"more".to_vec())
        ]
    );
    assert_eq!(l.closed, vec![(4, file_id)]);

    // The completion encodes as the MS-RDPEFS completions do: a create response is 21 octets with
    // its FileId and Information, a write response 21 with the Length, a close response 20.
    let create_rsp = IoCompletion {
        device_id: 4,
        completion_id: 10,
        io_status: NtStatus::SUCCESS,
        body: CompletionBody::Create {
            file_id: 1,
            information: 0,
        },
    };
    assert_eq!(create_rsp.encode().unwrap().len(), 21);
    assert_eq!(
        IoCompletion::decode(&create_rsp.encode().unwrap(), CompletionKind::Create).unwrap(),
        create_rsp
    );
}

#[test]
fn xps_mode_changes_how_the_data_is_labelled() {
    let (mut c, log) = client(PrinterLimits::default());
    assert_eq!(c.is_xps(4), Some(false));
    let h = c
        .handle_pdu(&Pdu::PrnUsingXps(PrnUsingXps {
            printer_id: 4,
            flags: 0xFFFF_FFFF, // unused
        }))
        .unwrap();
    assert_eq!(h, Handled::XpsMode { printer_id: 4 });
    assert_eq!(c.is_xps(4), Some(true));

    let r = through_wire(&mut c, &create(4, 1));
    let CompletionBody::Create { file_id, .. } = r.body else {
        panic!()
    };
    through_wire(&mut c, &write_req(4, file_id, 2, b"<xps/>"));
    assert_eq!(log.borrow().opened, vec![(4, file_id, true)]);
    assert!(log.borrow().written[0].2);

    // A printer announced without XPSFORMAT cannot be put in XPS mode (3.2.5.1.2), and neither can
    // one the client does not have.
    assert_eq!(
        c.handle_pdu(&Pdu::PrnUsingXps(PrnUsingXps {
            printer_id: 3,
            flags: 0
        })),
        Err(Error::Invalid("XPS mode for a printer without XPS"))
    );
    assert_eq!(
        c.handle_pdu(&Pdu::PrnUsingXps(PrnUsingXps {
            printer_id: 99,
            flags: 0
        })),
        Err(Error::Invalid("XPS mode for an unknown printer"))
    );
    assert_eq!(c.is_xps(3), Some(false));
}

fn cache_add(name: &str, port: [u8; 8], config: &[u8]) -> Pdu {
    Pdu::PrnCacheData(PrnCacheData::Add {
        port_dos_name: port,
        pnp_name: utf16z("pnp"),
        driver_name: utf16z("drv"),
        printer_name: utf16z(name),
        config_data: config.to_vec(),
    })
}

#[test]
fn the_cache_follows_add_update_rename_delete() {
    let (mut c, _) = client(PrinterLimits::default());
    let h = c
        .handle_pdu(&cache_add("Queue A", *b"PRN7\0\0\0\0", &[1, 2, 3]))
        .unwrap();
    assert_eq!(
        h,
        Handled::Cache(CacheChange::Added {
            printer_name: "Queue A".into(),
            port_dos_name: *b"PRN7\0\0\0\0"
        })
    );
    assert_eq!(c.cache().get("Queue A").unwrap().config, vec![1, 2, 3]);

    let h = c
        .handle_pdu(&Pdu::PrnCacheData(PrnCacheData::Update {
            printer_name: utf16z("Queue A"),
            config_data: vec![9; 4],
        }))
        .unwrap();
    assert_eq!(
        h,
        Handled::Cache(CacheChange::Updated {
            printer_name: "Queue A".into()
        })
    );
    let rec = c.cache().get("Queue A").unwrap();
    assert_eq!(rec.config, vec![9; 4]);
    assert_eq!(rec.port_dos_name, Some(*b"PRN7\0\0\0\0")); // an update keeps the port

    let h = c
        .handle_pdu(&Pdu::PrnCacheData(PrnCacheData::Rename {
            old_name: utf16z("Queue A"),
            new_name: utf16z("Queue B"),
        }))
        .unwrap();
    assert_eq!(
        h,
        Handled::Cache(CacheChange::Renamed {
            old_name: "Queue A".into(),
            new_name: "Queue B".into()
        })
    );
    assert!(c.cache().get("Queue A").is_none());
    assert_eq!(c.cache().get("Queue B").unwrap().config, vec![9; 4]);

    // A rename of a printer the cache does not hold changes nothing.
    let h = c
        .handle_pdu(&Pdu::PrnCacheData(PrnCacheData::Rename {
            old_name: utf16z("Nope"),
            new_name: utf16z("Queue C"),
        }))
        .unwrap();
    assert_eq!(
        h,
        Handled::Cache(CacheChange::RenameOfUnknown {
            old_name: "Nope".into(),
            new_name: "Queue C".into()
        })
    );
    assert_eq!(c.cache().len(), 1);

    // An update of an unknown printer stores the record (3.2.5.1.4: "MUST store").
    c.handle_pdu(&Pdu::PrnCacheData(PrnCacheData::Update {
        printer_name: utf16z("New"),
        config_data: vec![5],
    }))
    .unwrap();
    assert_eq!(c.cache().get("New").unwrap().port_dos_name, None);

    let h = c
        .handle_pdu(&Pdu::PrnCacheData(PrnCacheData::Delete {
            printer_name: utf16z("Queue B"),
        }))
        .unwrap();
    assert_eq!(
        h,
        Handled::Cache(CacheChange::Deleted {
            printer_name: "Queue B".into()
        })
    );
    assert!(c.cache().get("Queue B").is_none());
    // Deleting what is not there is not an error.
    assert!(
        c.handle_pdu(&Pdu::PrnCacheData(PrnCacheData::Delete {
            printer_name: utf16z("Queue B"),
        }))
        .is_ok()
    );
}

#[test]
fn the_cache_has_bounds_and_the_caller_can_preload_it() {
    let (mut c, _) = client(PrinterLimits {
        max_cache_entries: 2,
        max_config: 8,
        ..PrinterLimits::default()
    });
    c.cache_mut().insert(
        "Saved",
        CachedPrinter {
            port_dos_name: None,
            config: vec![1],
        },
    );
    assert_eq!(c.cache().iter().count(), 1);
    c.handle_pdu(&cache_add("A", *b"PRN1\0\0\0\0", &[0; 8]))
        .unwrap();
    assert_eq!(
        c.handle_pdu(&cache_add("B", *b"PRN2\0\0\0\0", &[])),
        Err(Error::TooLong("printer cache"))
    );
    // Replacing an existing record is not growth.
    c.handle_pdu(&cache_add("A", *b"PRN1\0\0\0\0", &[1]))
        .unwrap();
    assert_eq!(
        c.handle_pdu(&cache_add("A", *b"PRN1\0\0\0\0", &[0; 9])),
        Err(Error::TooLong("cached printer configuration"))
    );
    assert_eq!(c.cache().len(), 2);
    // A name with an unpaired surrogate is not text.
    let bad = Pdu::PrnCacheData(PrnCacheData::Delete {
        printer_name: vec![0x00, 0xD8, 0, 0],
    });
    assert!(c.handle_pdu(&bad).is_err());
    assert_eq!(c.cache().len(), 2);
}

#[test]
fn other_devices_and_functions_are_routed_or_failed() {
    let (mut c, _) = client(PrinterLimits::default());
    assert!(c.serves(4) && !c.serves(1));
    // A drive's request is not for this client.
    assert_eq!(
        c.handle_pdu(&Pdu::IoRequest(create(1, 1))).unwrap(),
        Handled::NotMine
    );
    assert_eq!(c.handle_pdu(&Pdu::UserLoggedOn).unwrap(), Handled::NotMine);

    // A read, a device control or an unknown function on a printer: STATUS_UNSUCCESSFUL, with the
    // body shape of the function.
    let read = IoRequest {
        device_id: 4,
        file_id: 1,
        completion_id: 5,
        body: RequestBody::Read {
            length: 8,
            offset: 0,
        },
    };
    let r = completion(c.handle_pdu(&Pdu::IoRequest(read)).unwrap());
    assert_eq!(r.io_status, NtStatus::UNSUCCESSFUL);
    assert_eq!(r.body, CompletionBody::Read(Vec::new()));
    let ctl = IoRequest {
        device_id: 4,
        file_id: 1,
        completion_id: 6,
        body: RequestBody::DeviceControl {
            output_buffer_length: 4,
            io_control_code: 0x0009_0000,
            input: Vec::new(),
        },
    };
    let r = completion(c.handle_pdu(&Pdu::IoRequest(ctl)).unwrap());
    assert_eq!(r.io_status, NtStatus::UNSUCCESSFUL);
    assert_eq!(r.body, CompletionBody::DeviceControl(Vec::new()));
    let other = IoRequest {
        device_id: 4,
        file_id: 1,
        completion_id: 7,
        body: RequestBody::Other {
            major: 0x99,
            minor: 0,
            body: Vec::new(),
        },
    };
    let r = completion(c.handle_pdu(&Pdu::IoRequest(other)).unwrap());
    assert_eq!(r.io_status, NtStatus::UNSUCCESSFUL);

    // A write or close for a file that is not open, or open on another printer.
    let r = completion(
        c.handle_pdu(&Pdu::IoRequest(write_req(4, 77, 8, b"x")))
            .unwrap(),
    );
    assert_eq!(r.io_status, NtStatus::UNSUCCESSFUL);
    assert_eq!(r.body, CompletionBody::Write { length: 0 });
    let CompletionBody::Create { file_id, .. } =
        completion(c.handle_pdu(&Pdu::IoRequest(create(4, 9))).unwrap()).body
    else {
        panic!()
    };
    let r = completion(
        c.handle_pdu(&Pdu::IoRequest(close_req(3, file_id, 10)))
            .unwrap(),
    );
    assert_eq!(r.io_status, NtStatus::UNSUCCESSFUL);
    assert_eq!(c.open_jobs(), 1);
}

#[test]
fn backend_failures_and_limits_become_statuses() {
    let (mut c, log) = client(PrinterLimits {
        max_open_jobs: 2,
        max_write: 4,
        ..PrinterLimits::default()
    });
    log.borrow_mut().fail_open = Some(NtStatus::DEVICE_NOT_READY);
    let r = through_wire(&mut c, &create(4, 1));
    assert_eq!(r.io_status, NtStatus::DEVICE_NOT_READY);
    assert_eq!(
        r.body,
        CompletionBody::Create {
            file_id: 0,
            information: 0
        }
    );
    assert_eq!(c.open_jobs(), 0);
    log.borrow_mut().fail_open = None;

    let mut ids = Vec::new();
    for i in 0..2 {
        let CompletionBody::Create { file_id, .. } = through_wire(&mut c, &create(4, i)).body
        else {
            panic!()
        };
        ids.push(file_id);
    }
    assert_ne!(ids[0], ids[1]);
    let r = through_wire(&mut c, &create(4, 9));
    assert_eq!(r.io_status, NtStatus::INSUFFICIENT_RESOURCES);
    assert_eq!(c.open_jobs(), 2);

    let r = through_wire(&mut c, &write_req(4, ids[0], 1, b"12345"));
    assert_eq!(r.io_status, NtStatus::INSUFFICIENT_RESOURCES);
    assert!(log.borrow().written.is_empty());

    log.borrow_mut().fail_write = Some(NtStatus::DISK_FULL);
    let r = through_wire(&mut c, &write_req(4, ids[0], 2, b"1234"));
    assert_eq!(r.io_status, NtStatus::DISK_FULL);
    assert_eq!(r.body, CompletionBody::Write { length: 0 });
    log.borrow_mut().fail_write = None;

    // A backend that says it took more than it was given cannot make the response say so.
    log.borrow_mut().lie_about_write = true;
    let r = through_wire(&mut c, &write_req(4, ids[0], 3, b"1234"));
    assert_eq!(r.io_status, NtStatus::UNSUCCESSFUL);
    assert_eq!(r.body, CompletionBody::Write { length: 0 });

    // A closed file's id is reusable (2.2.2.10) and the second job of the same printer is separate.
    through_wire(&mut c, &close_req(4, ids[0], 4));
    let CompletionBody::Create { file_id, .. } = through_wire(&mut c, &create(4, 5)).body else {
        panic!()
    };
    assert_ne!(file_id, ids[1]);
}

#[test]
fn registering_printers_is_checked() {
    let mut c = PrinterClient::with_limits(
        Backend(Shared::default()),
        PrinterLimits {
            max_printers: 2,
            ..PrinterLimits::default()
        },
    );
    let mut a = PrinterAnnounce::new(1, 1, "d", "a").unwrap();
    a.flags = flags::DEFAULTPRINTER;
    assert!(c.add_printer(a.clone()).is_ok());
    assert_eq!(
        c.add_printer(a.clone()),
        Err(Error::Invalid("duplicate printer id"))
    );
    let mut b = PrinterAnnounce::new(2, 2, "d", "b").unwrap();
    b.flags = flags::DEFAULTPRINTER;
    assert_eq!(
        c.add_printer(b.clone()),
        Err(Error::Invalid("second default printer"))
    );
    b.flags = 0;
    assert!(c.add_printer(b).is_ok());
    let third = PrinterAnnounce::new(3, 3, "d", "c").unwrap();
    assert_eq!(c.add_printer(third), Err(Error::TooLong("printer list")));
    assert_eq!(c.printer(1).unwrap().printer_name, "a");

    // Removing a printer ends its open jobs through the backend.
    let CompletionBody::Create { file_id, .. } = through_wire(&mut c, &create(1, 1)).body else {
        panic!()
    };
    assert!(c.remove_printer(1));
    assert!(!c.remove_printer(1));
    assert_eq!(c.open_jobs(), 0);
    assert_eq!(c.backend().0.borrow().closed, vec![(1, file_id)]);
}

#[test]
fn debug_output_does_not_show_configuration_or_print_data() {
    let mut p = PrinterAnnounce::new(1, 1, "d", "n").unwrap();
    p.cached_config = vec![0xAB; 8];
    let text = format!("{p:?}");
    assert!(text.contains("cached_config_len"));
    assert!(!text.contains("171"), "{text}"); // 0xAB in decimal
    let rec = CachedPrinter {
        port_dos_name: None,
        config: vec![0xAB; 8],
    };
    assert!(!format!("{rec:?}").contains("171"));
    let (c, _) = client(PrinterLimits::default());
    assert!(format!("{c:?}").starts_with("PrinterClient"));
}

#[test]
fn corrupted_printer_data_never_panics() {
    let mut p = PrinterAnnounce::new(1, 1, "Driver", "Printer").unwrap();
    p.pnp_name = "pnp".into();
    p.cached_config = vec![1; 7];
    let d = p.to_device_announce().unwrap();
    for i in 0..d.device_data.len() {
        for v in [0x00, 0x01, 0x7F, 0xFF] {
            let mut m = d.clone();
            m.device_data[i] = v;
            let _ = PrinterAnnounce::from_device_announce(&m);
        }
    }
}

#[test]
#[ignore = "not implemented: needs a live Windows server; the answers chosen where the text is silent are unconfirmed"]
fn live_server_exchange() {}
