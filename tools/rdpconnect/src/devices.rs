//! Redirected devices other than drives, each an explicit opt-in (`--printer`, `--smartcard`, `--serial`,
//! `--parallel`, `--pnp`), for measuring what a real server asks of them.
//!
//! `--host-smartcard` is the one exception to "fake": it puts the backend of a [`crate::card::CardSource`] on the smart
//! card device in place of the fake one, and then no octet of that device's buffers is written to a trace (a `Transmit`
//! can carry a PIN).
//!
//! The library's drivers do the protocol: [`rdpkit::rdpepc::PrinterClient`] (MS-RDPEPC),
//! [`rdpkit::scard::ScardDevice`] (MS-RDPESC), [`rdpkit::rdpesp::PortDevice`] (MS-RDPESP) and
//! [`rdpkit::rdpepnp::PnpClient`] (MS-RDPEPNP). This file supplies the backends behind them: fakes that touch no
//! hardware, answer what a measuring run needs and write down what the server asked, in words that hold no content
//! (a call name, an `IoControlCode`, a length, the first octets of a control buffer; never print data and never an
//! octet of a write).
//!
//! * the printer takes the print data, counts it and drops it (the kind of document is noted from its first octets:
//!   zip for XPS, `%PDF`);
//! * the smart card device has one reader and no card, or one card with the ATR of `--smartcard-atr`;
//! * the ports answer every `IOCTL_SERIAL_*` and `IOCTL_PAR_*` with success and zero octets (a lab answer, the
//!   buffers behind the codes are in no source this crate holds);
//! * the Plug and Play device is a made-up one that accepts a create and answers every control with `E_NOTIMPL`.
//!
//! Every figure the run learns goes into [`DeviceReport`] and `summary.txt`; `--device-trace` also writes
//! `device-trace.txt` with the device control requests and replies of the `RDPDR` channel (octets of the control
//! buffers, which for the smart card calls are the NDR the specification describes).

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::rc::Rc;

use rdpkit::channel_host::DvcChannel;
use rdpkit::dvc_manager::DvcManager;
use rdpkit::rdpdr::{self, NtStatus};
use rdpkit::rdpepc::{PrinterAnnounce, PrinterBackend, PrinterClient, flags as prn_flags};
use rdpkit::rdpepnp::{
    self, CreateFile, DeviceDescription, PnpBackend, PnpClient, PnpDevice, custom_flag,
};
use rdpkit::rdpesp::{self, PortBackend, PortClient, PortDevice, PortKind, Reply as PortReply};
use rdpkit::scard::IoRequest as ScardIoRequest;
use rdpkit::scard::{
    Blocking, Bytes, CardState, CardStatus, ReaderStateCall, ReaderStateReturn, ScardClient,
    ScardCode, ScardContext, ScardDevice, ScardHandle, SmartCardBackend, TransmitResponse,
    reader_state, value,
};

use crate::card::{CardSource, DriveSession, Poll};

/// Why [`DeviceOptions::host_smartcard`] without a [`CardSource`] is refused.
pub const NO_CARD_SOURCE: &str = "--host-smartcard: this program cannot reach a smart card service; run rdpconnect-pcsc (tools/rdpconnect-pcsc)";

/// `DeviceId` of the printer. The drive keeps 1; the other numbers are this tool's choice.
pub const PRINTER_ID: u32 = 2;
/// `DeviceId` of the smart card device.
pub const SCARD_ID: u32 = 3;
/// `DeviceId` of the serial port.
pub const SERIAL_ID: u32 = 4;
/// `DeviceId` of the parallel port.
pub const PARALLEL_ID: u32 = 5;
/// The reader the fake smart card device lists.
pub const READER_NAME: &str = "rdpkit Fake Reader 0";
/// The driver the printer is announced with when `--printer-driver` is not given: one that Windows installs.
pub const DEFAULT_DRIVER: &str = "Microsoft Print To PDF";
/// The most lines `device-trace.txt` keeps.
const MAX_LINES: usize = 600;
/// The most control buffer octets a trace line shows.
const SHOW: usize = 96;

/// Which devices to redirect. The default redirects none.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // independent command line switches
pub struct DeviceOptions {
    /// Announce a printer with this queue name.
    pub printer: Option<String>,
    /// The printer's driver name (`--printer-driver`); [`DEFAULT_DRIVER`] when `None`.
    pub printer_driver: Option<String>,
    /// Announce the printer as taking XPS (`RDPDR_PRINTER_ANNOUNCE_FLAG_XPSFORMAT`).
    pub printer_xps: bool,
    /// Announce a smart card device with one reader.
    pub smartcard: bool,
    /// The ATR of the one card in the reader (`--smartcard-atr`); no card when `None`.
    pub smartcard_atr: Option<Vec<u8>>,
    /// Redirect this computer's own readers (`--host-smartcard`), through [`Self::card_source`]. Off by default, and
    /// not together with [`Self::smartcard`].
    pub host_smartcard: bool,
    /// The backend for [`Self::host_smartcard`], from the program that links this crate. Holding one redirects
    /// nothing.
    pub card_source: Option<CardSource>,
    /// Announce a serial port named `COM1`.
    pub serial: bool,
    /// Announce a parallel port named `LPT1`.
    pub parallel: bool,
    /// Redirect one made-up Plug and Play device over `PNPDR`.
    pub pnp: bool,
    /// Write `device-trace.txt`.
    pub trace: bool,
}

impl DeviceOptions {
    /// Whether any device is asked for.
    #[must_use]
    pub fn any(&self) -> bool {
        self.any_rdpdr() || self.pnp
    }

    /// Whether any device of `RDPDR` is asked for.
    #[must_use]
    pub fn any_rdpdr(&self) -> bool {
        self.printer.is_some()
            || self.smartcard
            || self.host_smartcard
            || self.serial
            || self.parallel
    }
}

/// What the devices did: counts, lengths and header words. No print data, no write data.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceReport {
    /// The announced devices: `DeviceId` to (kind, the server's answer when it came).
    pub devices: BTreeMap<u32, (String, Option<NtStatus>)>,
    /// Backend calls and requests by name, with how often.
    pub calls: BTreeMap<String, u32>,
    /// Print jobs opened.
    pub print_jobs: u32,
    /// Octets of print data taken.
    pub print_bytes: u64,
    /// The kinds of document seen by their first octets (`zip`, `pdf`, `other`).
    pub print_kinds: Vec<String>,
    /// Requests held pending, by device id.
    pub pending: BTreeMap<u32, u32>,
    /// What the Plug and Play client saw.
    pub pnp: Vec<String>,
    /// The device control requests and replies, `--device-trace` only.
    pub lines: Vec<String>,
}

type Shared = Rc<RefCell<DeviceReport>>;

fn hex(b: &[u8]) -> String {
    let mut s = String::new();
    for x in b.iter().take(SHOW) {
        let _ = write!(s, "{x:02x}");
    }
    if b.len() > SHOW {
        let _ = write!(s, "..(+{})", b.len() - SHOW);
    }
    s
}

fn note(shared: &Shared, name: &str) {
    *shared
        .borrow_mut()
        .calls
        .entry(name.to_string())
        .or_insert(0) += 1;
}

/// The handle the run keeps on the devices.
#[derive(Clone)]
pub struct DeviceRig {
    shared: Shared,
    trace: bool,
    /// Device control requests not yet answered: `CompletionId` to the `IoControlCode`.
    open: Rc<RefCell<BTreeMap<u32, u32>>>,
    /// A device whose control buffers are never written: the one that reaches real cards.
    withheld: Option<u32>,
    /// Collects the calls the real backend finished.
    cards: Option<Rc<RefCell<Poll>>>,
}

impl std::fmt::Debug for DeviceRig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DeviceRig(contents redacted)")
    }
}

fn u32_at(m: &[u8], i: usize) -> Option<u32> {
    m.get(i..i + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

macro_rules! scard_names {
    ($($n:ident),* $(,)?) => {
        &[$((stringify!($n), rdpkit::scard::ioctl::$n)),*]
    };
}

/// The smart card `IoControlCode` values by name (the library's constants).
const SCARD_NAMES: &[(&str, u32)] = scard_names!(
    SCARD_IOCTL_ACCESSSTARTEDEVENT,
    SCARD_IOCTL_ADDREADERTOGROUPA,
    SCARD_IOCTL_ADDREADERTOGROUPW,
    SCARD_IOCTL_BEGINTRANSACTION,
    SCARD_IOCTL_CANCEL,
    SCARD_IOCTL_CONNECTA,
    SCARD_IOCTL_CONNECTW,
    SCARD_IOCTL_CONTROL,
    SCARD_IOCTL_DISCONNECT,
    SCARD_IOCTL_ENDTRANSACTION,
    SCARD_IOCTL_ESTABLISHCONTEXT,
    SCARD_IOCTL_FORGETREADERA,
    SCARD_IOCTL_FORGETREADERGROUPA,
    SCARD_IOCTL_FORGETREADERGROUPW,
    SCARD_IOCTL_FORGETREADERW,
    SCARD_IOCTL_GETATTRIB,
    SCARD_IOCTL_GETDEVICETYPEID,
    SCARD_IOCTL_GETREADERICON,
    SCARD_IOCTL_GETSTATUSCHANGEA,
    SCARD_IOCTL_GETSTATUSCHANGEW,
    SCARD_IOCTL_GETTRANSMITCOUNT,
    SCARD_IOCTL_INTRODUCEREADERA,
    SCARD_IOCTL_INTRODUCEREADERGROUPA,
    SCARD_IOCTL_INTRODUCEREADERGROUPW,
    SCARD_IOCTL_INTRODUCEREADERW,
    SCARD_IOCTL_ISVALIDCONTEXT,
    SCARD_IOCTL_LISTREADERGROUPSA,
    SCARD_IOCTL_LISTREADERGROUPSW,
    SCARD_IOCTL_LISTREADERSA,
    SCARD_IOCTL_LISTREADERSW,
    SCARD_IOCTL_LOCATECARDSA,
    SCARD_IOCTL_LOCATECARDSBYATRA,
    SCARD_IOCTL_LOCATECARDSBYATRW,
    SCARD_IOCTL_LOCATECARDSW,
    SCARD_IOCTL_READCACHEA,
    SCARD_IOCTL_READCACHEW,
    SCARD_IOCTL_RECONNECT,
    SCARD_IOCTL_RELEASECONTEXT,
    SCARD_IOCTL_REMOVEREADERFROMGROUPA,
    SCARD_IOCTL_REMOVEREADERFROMGROUPW,
    SCARD_IOCTL_SETATTRIB,
    SCARD_IOCTL_STATE,
    SCARD_IOCTL_STATUSA,
    SCARD_IOCTL_STATUSW,
    SCARD_IOCTL_TRANSMIT,
    SCARD_IOCTL_WRITECACHEA,
    SCARD_IOCTL_WRITECACHEW,
);

/// The name of an `IoControlCode` of a smart card call or a port control, or `?`.
fn ioctl_name(code: u32) -> String {
    if let Some(i) = rdpesp::ioctl_info(code) {
        return i.name.to_string();
    }
    SCARD_NAMES
        .iter()
        .find(|(_, c)| *c == code)
        .map_or_else(|| "?".to_string(), |(n, _)| (*n).to_string())
}

impl DeviceRig {
    /// Attach the devices of `opts` to `session` (before the server's announce).
    ///
    /// # Errors
    /// A message when the library refuses a device.
    #[allow(clippy::too_many_lines)] // one flat list of the devices
    pub fn attach(session: &mut DriveSession, opts: &DeviceOptions) -> Result<Self, String> {
        let shared: Shared = Rc::default();
        let mut cards = None;
        if opts.host_smartcard {
            if opts.smartcard {
                return Err("--host-smartcard excludes --smartcard and --smartcard-atr".into());
            }
            let source = opts.card_source.as_ref().ok_or(NO_CARD_SOURCE)?;
            cards = Some(Rc::new(RefCell::new(source.attach(session)?)));
            shared
                .borrow_mut()
                .devices
                .insert(SCARD_ID, ("smartcard (host readers)".into(), None));
        }
        let refuse = |what: &str, e: &dyn std::fmt::Display| format!("{what}: {e}");
        if let Some(name) = &opts.printer {
            let driver = opts.printer_driver.as_deref().unwrap_or(DEFAULT_DRIVER);
            let mut p = PrinterAnnounce::new(PRINTER_ID, 1, driver, name)
                .map_err(|e| refuse("--printer", &e))?;
            if opts.printer_xps {
                p.flags |= prn_flags::XPSFORMAT;
            }
            let mut client = PrinterClient::new(FakePrinter {
                shared: Rc::clone(&shared),
            });
            client.add_printer(p).map_err(|e| refuse("--printer", &e))?;
            session
                .attach_device(client)
                .map_err(|e| refuse("--printer", &e))?;
            shared
                .borrow_mut()
                .devices
                .insert(PRINTER_ID, ("printer".into(), None));
        }
        if opts.smartcard {
            let backend = FakeScard {
                shared: Rc::clone(&shared),
                atr: opts.smartcard_atr.clone(),
                next_context: 1,
                next_handle: 1,
            };
            session
                .attach_device(ScardDevice::new(SCARD_ID, ScardClient::new(backend)))
                .map_err(|e| refuse("--smartcard", &e))?;
            shared
                .borrow_mut()
                .devices
                .insert(SCARD_ID, ("smartcard".into(), None));
        }
        for (on, kind, id, name, flag) in [
            (opts.serial, PortKind::Serial, SERIAL_ID, "COM1", "--serial"),
            (
                opts.parallel,
                PortKind::Parallel,
                PARALLEL_ID,
                "LPT1",
                "--parallel",
            ),
        ] {
            if !on {
                continue;
            }
            let backend = FakePort {
                shared: Rc::clone(&shared),
                kind,
                wrote: 0,
            };
            let device = PortDevice::new(PortClient::new(kind, id, backend), name)
                .map_err(|e| refuse(flag, &e))?;
            session
                .attach_device(device)
                .map_err(|e| refuse(flag, &e))?;
            shared.borrow_mut().devices.insert(
                id,
                (
                    match kind {
                        PortKind::Serial => "serial",
                        PortKind::Parallel => "parallel",
                    }
                    .into(),
                    None,
                ),
            );
        }
        Ok(Self {
            shared,
            trace: opts.trace,
            open: Rc::default(),
            withheld: opts.host_smartcard.then_some(SCARD_ID),
            cards,
        })
    }

    /// The completions of the smart card calls the backend finished since the last turn (none without
    /// `--host-smartcard`).
    pub(crate) fn finished_cards(
        &self,
        session: &mut DriveSession,
    ) -> Vec<Result<rdpdr::Output, String>> {
        self.cards
            .as_ref()
            .map_or_else(Vec::new, |poll| (poll.borrow_mut())(session))
    }

    /// A control buffer as a trace line shows it.
    fn buffer(&self, device: u32, octets: &[u8]) -> String {
        if self.withheld == Some(device) {
            "(withheld)".to_string()
        } else {
            hex(octets)
        }
    }

    /// What was recorded so far.
    #[must_use]
    pub fn report(&self) -> DeviceReport {
        self.shared.borrow().clone()
    }

    /// An event of the `RDPDR` session.
    pub fn event(&self, ev: &rdpdr::Event) {
        let mut r = self.shared.borrow_mut();
        match *ev {
            rdpdr::Event::DeviceReply { device_id, status } => {
                if let Some(d) = r.devices.get_mut(&device_id) {
                    d.1 = Some(status);
                }
            }
            rdpdr::Event::DevicePending { device_id, .. } => {
                *r.pending.entry(device_id).or_insert(0) += 1;
            }
            rdpdr::Event::DeviceNotSupported { device_id } => {
                *r.calls
                    .entry(format!(
                        "device {device_id} not announced: no capability set"
                    ))
                    .or_insert(0) += 1;
            }
            rdpdr::Event::PrinterXpsMode { .. } => {
                *r.calls.entry("printer set-xps-mode".into()).or_insert(0) += 1;
            }
            rdpdr::Event::PrinterCacheChanged => {
                *r.calls.entry("printer cache pdu".into()).or_insert(0) += 1;
            }
            _ => {}
        }
    }

    fn line(&self, l: String) {
        let mut r = self.shared.borrow_mut();
        if r.lines.len() < MAX_LINES {
            r.lines.push(l);
        }
    }

    /// A message the server sent on `RDPDR`: a device control request is described by its code, lengths and the first
    /// octets of its input buffer (Major 14, `IRP_MJ_DEVICE_CONTROL`: 2.2.1.4.5 of MS-RDPEFS).
    pub fn rx(&self, m: &[u8]) {
        if m.get(..4) != Some(&[0x72, 0x44, 0x52, 0x49][..])
            || u32_at(m, 16) != Some(rdpdr::code::IRP_MJ_DEVICE_CONTROL)
        {
            return;
        }
        let (Some(device), Some(completion), Some(out_len), Some(in_len), Some(code)) = (
            u32_at(m, 4),
            u32_at(m, 12),
            u32_at(m, 24),
            u32_at(m, 28),
            u32_at(m, 32),
        ) else {
            return;
        };
        let name = ioctl_name(code);
        *self
            .shared
            .borrow_mut()
            .calls
            .entry(format!("control {name}"))
            .or_insert(0) += 1;
        if !self.trace {
            return;
        }
        self.open.borrow_mut().insert(completion, code);
        let input = m.get(56..).unwrap_or(&[]);
        self.line(format!(
            "rx device={device} completion={completion} {name} code={code:#010x} out_len={out_len} in_len={in_len} input={}",
            self.buffer(device, input)
        ));
    }

    /// A message this end sent on `RDPDR`: the completion of a device control request, by its status and output.
    pub fn tx(&self, m: &[u8]) {
        if !self.trace || m.get(..4) != Some(&[0x72, 0x44, 0x43, 0x49][..]) {
            return;
        }
        let (Some(device), Some(completion), Some(status)) =
            (u32_at(m, 4), u32_at(m, 8), u32_at(m, 12))
        else {
            return;
        };
        let Some(code) = self.open.borrow_mut().remove(&completion) else {
            return;
        };
        let out_len = u32_at(m, 16).unwrap_or(0);
        let out = m.get(20..).unwrap_or(&[]);
        self.line(format!(
            "tx device={device} completion={completion} {} status={status:#010x} out_len={out_len} output={}",
            ioctl_name(code),
            self.buffer(device, out)
        ));
    }
}

// ---- printer ----------------------------------------------------------------------------------

struct FakePrinter {
    shared: Shared,
}

impl PrinterBackend for FakePrinter {
    fn open(&mut self, printer_id: u32, file_id: u32, xps: bool) -> Result<(), NtStatus> {
        note(&self.shared, "printer open");
        let mut r = self.shared.borrow_mut();
        r.print_jobs += 1;
        let n = r.print_jobs;
        if r.lines.len() < MAX_LINES {
            r.lines.push(format!(
                "printer open job={n} printer={printer_id} file={file_id} xps={xps}"
            ));
        }
        Ok(())
    }

    fn write(
        &mut self,
        _printer_id: u32,
        file_id: u32,
        _xps: bool,
        data: &[u8],
    ) -> Result<usize, NtStatus> {
        note(&self.shared, "printer write");
        let mut r = self.shared.borrow_mut();
        if r.print_bytes == 0 {
            let kind = if data.starts_with(b"PK") {
                "zip"
            } else if data.starts_with(b"%PDF") {
                "pdf"
            } else {
                "other"
            };
            r.print_kinds.push(kind.into());
        }
        r.print_bytes += data.len() as u64;
        let total = r.print_bytes;
        if r.lines.len() < MAX_LINES {
            r.lines.push(format!(
                "printer write file={file_id} len={} total={total}",
                data.len()
            ));
        }
        Ok(data.len())
    }

    fn close(&mut self, printer_id: u32, file_id: u32) -> Result<(), NtStatus> {
        note(&self.shared, "printer close");
        let mut r = self.shared.borrow_mut();
        if r.lines.len() < MAX_LINES {
            r.lines
                .push(format!("printer close printer={printer_id} file={file_id}"));
        }
        Ok(())
    }
}

// ---- smart card -------------------------------------------------------------------------------

struct FakeScard {
    shared: Shared,
    atr: Option<Vec<u8>>,
    next_context: u32,
    next_handle: u32,
}

impl FakeScard {
    fn bits(&self) -> u32 {
        if self.atr.is_some() {
            reader_state::SCARD_STATE_PRESENT
        } else {
            reader_state::SCARD_STATE_EMPTY
        }
    }

    fn states(&self, readers: &[ReaderStateCall]) -> (Vec<ReaderStateReturn>, bool) {
        let mut changed_any = false;
        let out = readers
            .iter()
            .map(|r| {
                if r.reader == READER_NAME {
                    let now = self.bits();
                    let changed = r.current_state
                        & (reader_state::SCARD_STATE_EMPTY | reader_state::SCARD_STATE_PRESENT)
                        != now;
                    changed_any |= changed;
                    ReaderStateReturn {
                        current_state: r.current_state,
                        event_state: now
                            | if changed {
                                reader_state::SCARD_STATE_CHANGED
                            } else {
                                0
                            },
                        atr: Bytes(self.atr.clone().unwrap_or_default()),
                    }
                } else if r.reader.starts_with("\\\\?PnP?") {
                    ReaderStateReturn {
                        current_state: r.current_state,
                        event_state: r.current_state & !reader_state::SCARD_STATE_CHANGED,
                        atr: Bytes::default(),
                    }
                } else {
                    changed_any = true;
                    ReaderStateReturn {
                        current_state: r.current_state,
                        event_state: reader_state::SCARD_STATE_UNKNOWN
                            | reader_state::SCARD_STATE_CHANGED
                            | reader_state::SCARD_STATE_IGNORE,
                        atr: Bytes::default(),
                    }
                }
            })
            .collect();
        (out, changed_any)
    }

    fn card(&self) -> Result<Vec<u8>, ScardCode> {
        self.atr.clone().ok_or(ScardCode::E_NO_SMARTCARD)
    }
}

impl SmartCardBackend for FakeScard {
    fn establish_context(&mut self, scope: u32) -> Result<ScardContext, ScardCode> {
        note(
            &self.shared,
            &format!("scard EstablishContext scope={scope}"),
        );
        let token = self.next_context.to_le_bytes();
        self.next_context += 1;
        ScardContext::new(&token).map_err(|_| ScardCode::E_NO_MEMORY)
    }

    fn release_context(&mut self, _c: &ScardContext) -> Result<(), ScardCode> {
        note(&self.shared, "scard ReleaseContext");
        Ok(())
    }

    fn cancel(&mut self, _c: &ScardContext) -> Result<(), ScardCode> {
        note(&self.shared, "scard Cancel");
        Ok(())
    }

    fn access_started_event(&mut self) -> Result<(), ScardCode> {
        note(&self.shared, "scard AccessStartedEvent");
        Ok(())
    }

    fn list_reader_groups(&mut self, _c: &ScardContext) -> Result<Vec<String>, ScardCode> {
        note(&self.shared, "scard ListReaderGroups");
        Ok(vec!["SCard$DefaultReaders".into()])
    }

    fn list_readers(
        &mut self,
        _c: &ScardContext,
        groups: &[String],
    ) -> Result<Vec<String>, ScardCode> {
        note(
            &self.shared,
            &format!("scard ListReaders groups={}", groups.len()),
        );
        Ok(vec![READER_NAME.into()])
    }

    fn get_status_change(
        &mut self,
        _c: &ScardContext,
        timeout: u32,
        readers: &[ReaderStateCall],
    ) -> Result<Vec<ReaderStateReturn>, ScardCode> {
        note(
            &self.shared,
            &format!(
                "scard GetStatusChange readers={} timeout={timeout}",
                readers.len()
            ),
        );
        let (out, changed) = self.states(readers);
        if changed || timeout == 0 {
            Ok(out)
        } else {
            Err(ScardCode::E_TIMEOUT)
        }
    }

    fn get_status_change_deferred(
        &mut self,
        c: &ScardContext,
        timeout: u32,
        readers: &[ReaderStateCall],
    ) -> Blocking<Vec<ReaderStateReturn>> {
        let (_, changed) = self.states(readers);
        if !changed && timeout == u32::MAX {
            note(&self.shared, "scard GetStatusChange held (infinite)");
            return Blocking::Pending;
        }
        Blocking::Ready(self.get_status_change(c, timeout, readers))
    }

    fn connect(
        &mut self,
        _c: &ScardContext,
        reader: &str,
        share_mode: u32,
        preferred_protocols: u32,
    ) -> Result<(ScardHandle, u32), ScardCode> {
        note(
            &self.shared,
            &format!("scard Connect share={share_mode} protocols={preferred_protocols:#x}"),
        );
        if reader != READER_NAME {
            return Err(ScardCode::E_UNKNOWN_READER);
        }
        self.card()?;
        let protocol = if preferred_protocols & 2 != 0 { 2 } else { 1 };
        let token = self.next_handle.to_le_bytes();
        self.next_handle += 1;
        // The context of the handle is the one the call came in on; the client checks it before the backend.
        let context = ScardContext::new(&[1, 0, 0, 0]).map_err(|_| ScardCode::E_NO_MEMORY)?;
        let handle = ScardHandle::new(context, &token).map_err(|_| ScardCode::E_NO_MEMORY)?;
        Ok((handle, protocol))
    }

    fn reconnect(&mut self, _h: &ScardHandle, _s: u32, p: u32, _i: u32) -> Result<u32, ScardCode> {
        note(&self.shared, "scard Reconnect");
        Ok(if p & 2 != 0 { 2 } else { 1 })
    }

    fn disconnect(&mut self, _h: &ScardHandle, _d: u32) -> Result<(), ScardCode> {
        note(&self.shared, "scard Disconnect");
        Ok(())
    }

    fn begin_transaction(&mut self, _h: &ScardHandle) -> Result<(), ScardCode> {
        note(&self.shared, "scard BeginTransaction");
        Ok(())
    }

    fn end_transaction(&mut self, _h: &ScardHandle, _d: u32) -> Result<(), ScardCode> {
        note(&self.shared, "scard EndTransaction");
        Ok(())
    }

    fn state(&mut self, _h: &ScardHandle) -> Result<CardState, ScardCode> {
        note(&self.shared, "scard State");
        Ok(CardState {
            state: value::SCARD_SPECIFICMODE,
            protocol: 1,
            atr: Bytes(self.card()?),
        })
    }

    fn status(&mut self, _h: &ScardHandle) -> Result<CardStatus, ScardCode> {
        note(&self.shared, "scard Status");
        Ok(CardStatus {
            reader_names: vec![READER_NAME.into()],
            state: value::SCARD_SPECIFICMODE,
            protocol: 1,
            atr: Bytes(self.card()?),
        })
    }

    fn transmit(
        &mut self,
        _h: &ScardHandle,
        _pci: &ScardIoRequest,
        send: &[u8],
        _recv_pci: Option<&ScardIoRequest>,
    ) -> Result<TransmitResponse, ScardCode> {
        note(
            &self.shared,
            &format!("scard Transmit send_len={}", send.len()),
        );
        // 6D 00: instruction code not supported.
        Ok(TransmitResponse {
            recv_pci: None,
            data: Bytes(vec![0x6D, 0x00]),
        })
    }

    fn control(&mut self, _h: &ScardHandle, code: u32, _i: &[u8]) -> Result<Vec<u8>, ScardCode> {
        note(&self.shared, &format!("scard Control code={code:#x}"));
        Err(ScardCode::E_UNSUPPORTED_FEATURE)
    }

    fn get_attrib(&mut self, _h: &ScardHandle, attr_id: u32) -> Result<Vec<u8>, ScardCode> {
        note(&self.shared, &format!("scard GetAttrib id={attr_id:#x}"));
        Err(ScardCode::E_UNSUPPORTED_FEATURE)
    }

    fn get_device_type_id(&mut self, _c: &ScardContext, reader: &str) -> Result<u32, ScardCode> {
        note(&self.shared, "scard GetDeviceTypeId");
        if reader == READER_NAME {
            Ok(0)
        } else {
            Err(ScardCode::E_UNKNOWN_READER)
        }
    }
}

// ---- ports ------------------------------------------------------------------------------------

struct FakePort {
    shared: Shared,
    kind: PortKind,
    wrote: u64,
}

impl PortBackend for FakePort {
    fn open(&mut self, file_id: u32) -> Result<(), NtStatus> {
        note(
            &self.shared,
            &format!("{:?} open file={file_id}", self.kind),
        );
        Ok(())
    }

    fn close(&mut self, file_id: u32) {
        note(
            &self.shared,
            &format!("{:?} close file={file_id}", self.kind),
        );
    }

    fn read(&mut self, _file_id: u32, max: usize) -> PortReply<Vec<u8>> {
        note(&self.shared, &format!("{:?} read max={max}", self.kind));
        PortReply::Pending
    }

    fn write(&mut self, _file_id: u32, data: &[u8]) -> Result<usize, NtStatus> {
        note(&self.shared, &format!("{:?} write", self.kind));
        self.wrote += data.len() as u64;
        Ok(data.len())
    }

    fn control(
        &mut self,
        _file_id: u32,
        ioctl: u32,
        input: &[u8],
        max_output: usize,
    ) -> PortReply<Vec<u8>> {
        let name = rdpesp::ioctl_info(ioctl).map_or("?", |i| i.name);
        note(&self.shared, &format!("{:?} {name}", self.kind));
        if name == "IOCTL_SERIAL_WAIT_ON_MASK" {
            return PortReply::Pending;
        }
        let out = match ioctl {
            rdpesp::ioctl::IOCTL_SERIAL_GET_BAUD_RATE => 9600u32.to_le_bytes().to_vec(),
            _ if name.contains("_GET_") || name.contains("QUERY") => {
                vec![0; max_output.min(64)]
            }
            _ => {
                let _ = input;
                Vec::new()
            }
        };
        PortReply::Ready(Ok(out))
    }
}

// ---- Plug and Play ----------------------------------------------------------------------------

/// The octets of `GUID` text `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` as the wire carries it (MS-DTYP 2.3.4: the first
/// three fields little-endian).
fn guid(text: &str) -> Option<[u8; 16]> {
    let h: Vec<u8> = text
        .bytes()
        .filter(|b| *b != b'-')
        .map(|b| match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => 0xFF,
        })
        .collect();
    if h.len() != 32 || h.contains(&0xFF) {
        return None;
    }
    let b: Vec<u8> = h.chunks(2).map(|p| p[0] << 4 | p[1]).collect();
    let mut o = [0u8; 16];
    o[0..4].copy_from_slice(&[b[3], b[2], b[1], b[0]]);
    o[4..6].copy_from_slice(&[b[5], b[4]]);
    o[6..8].copy_from_slice(&[b[7], b[6]]);
    o[8..].copy_from_slice(&b[8..]);
    Some(o)
}

struct FakePnp {
    shared: Shared,
}

impl PnpBackend for FakePnp {
    fn create(&mut self, channel_id: u32, r: &CreateFile) -> Result<(), u32> {
        let line = format!(
            "pnp create channel={channel_id} device={} access={:#x} share={:#x} disposition={} flags={:#x}",
            r.device_id,
            r.desired_access,
            r.share_mode,
            r.creation_disposition,
            r.flags_and_attributes
        );
        note(&self.shared, "pnp CreateFile");
        self.shared.borrow_mut().pnp.push(line);
        Ok(())
    }

    fn read(
        &mut self,
        channel_id: u32,
        request_id: u32,
        max: usize,
        offset: u64,
    ) -> rdpepnp::Reply<Vec<u8>> {
        note(&self.shared, "pnp Read");
        self.shared.borrow_mut().pnp.push(format!(
            "pnp read channel={channel_id} request={request_id} max={max} offset={offset}"
        ));
        rdpepnp::Reply::Pending
    }

    fn write(
        &mut self,
        channel_id: u32,
        request_id: u32,
        offset: u64,
        data: &[u8],
    ) -> Result<u32, u32> {
        note(&self.shared, "pnp Write");
        self.shared.borrow_mut().pnp.push(format!(
            "pnp write channel={channel_id} request={request_id} offset={offset} len={}",
            data.len()
        ));
        u32::try_from(data.len()).map_err(|_| 0x8007_0057)
    }

    fn io_control(
        &mut self,
        channel_id: u32,
        request_id: u32,
        io_code: u32,
        input: &[u8],
        max_output: usize,
    ) -> rdpepnp::Reply<Vec<u8>> {
        note(&self.shared, "pnp IOControl");
        self.shared.borrow_mut().pnp.push(format!(
            "pnp ioctl channel={channel_id} request={request_id} code={io_code:#010x} in_len={} out_max={max_output} input={}",
            input.len(),
            hex(input)
        ));
        // E_NOTIMPL
        rdpepnp::Reply::Ready(Err(0x8000_4001))
    }

    fn close(&mut self, channel_id: u32) {
        note(&self.shared, "pnp close");
        self.shared
            .borrow_mut()
            .pnp
            .push(format!("pnp close channel={channel_id}"));
    }
}

/// The Plug and Play client of a run, registered on `drdynvc`.
#[derive(Clone)]
pub struct PnpRig {
    client: PnpClient,
    shared: Shared,
    channels: Rc<RefCell<Vec<u32>>>,
}

impl PnpRig {
    /// Register `PNPDR` and `FileRedirectorChannel` on `manager` and add one made-up device.
    ///
    /// # Errors
    /// A message when the library refuses.
    pub fn register(manager: &mut DvcManager) -> Result<Self, String> {
        let shared: Shared = Rc::default();
        let client = PnpClient::new();
        manager
            .register(rdpepnp::INFO_CHANNEL_NAME, client.info_handler())
            .map_err(|e| format!("--pnp: {e}"))?;
        manager
            .register(rdpepnp::IO_CHANNEL_NAME, client.io_handler())
            .map_err(|e| format!("--pnp: {e}"))?;
        // A made-up device: a lab hardware id under the vendor id 0x1209 (the open "pid.codes" range), the
        // Windows Portable Devices interface class GUID as the interface (unverified: see docs/notes/live-devices.md).
        let wpd = guid("6ac27878-a6fa-4155-ba85-f98f491d4f33").ok_or("--pnp: guid")?;
        let description = DeviceDescription {
            client_device_id: 1,
            interface_guids: vec![wpd],
            hardware_id: rdpepnp::multisz_encode(&[
                "USB\\VID_1209&PID_0001&REV_0100",
                "USB\\VID_1209&PID_0001",
            ]),
            compatibility_id: rdpepnp::multisz_encode(&["USB\\Class_FF"]),
            device_description: "rdpkit lab device"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect(),
            custom_flag: custom_flag::REDIRECTABLE,
            container_id: None,
            device_caps: None,
        };
        client
            .add_device(
                PnpDevice { description },
                Box::new(FakePnp {
                    shared: Rc::clone(&shared),
                }),
            )
            .map_err(|e| format!("--pnp: {e}"))?;
        shared.borrow_mut().devices.insert(1, ("pnp".into(), None));
        Ok(Self {
            client,
            shared,
            channels: Rc::default(),
        })
    }

    /// The driver's events into the report, and the messages it holds onto the open channels.
    pub fn service(&self, dvc: &mut DvcChannel) {
        for ev in self.client.take_events() {
            let line = match ev {
                rdpepnp::Event::IoChannelReady {
                    channel_id,
                    version,
                } => {
                    self.channels.borrow_mut().push(channel_id);
                    format!("pnp io channel {channel_id} ready, version {version}")
                }
                other => format!("pnp event {other:?}"),
            };
            self.shared.borrow_mut().pnp.push(line);
        }
        if let Some(id) = self.client.info_channel_id() {
            for m in self.client.take_info_outgoing() {
                if dvc.queue_message(id, &m).is_err() {
                    break;
                }
            }
        }
        for id in self.channels.borrow().iter() {
            for m in self.client.take_outgoing(*id) {
                if dvc.queue_message(*id, &m).is_err() {
                    break;
                }
            }
        }
    }

    /// What was recorded so far.
    #[must_use]
    pub fn report(&self) -> DeviceReport {
        self.shared.borrow().clone()
    }
}

/// The lines of `summary.txt` for the devices.
#[must_use]
pub fn summary(r: &DeviceReport) -> String {
    let mut s = String::new();
    for (id, (kind, status)) in &r.devices {
        let _ = writeln!(
            s,
            "device: id {id} {kind} reply {}",
            status.map_or("none".to_string(), |v| format!("{:#010x}", v.0))
        );
    }
    for (k, n) in &r.calls {
        let _ = writeln!(s, "device_call: {k} x{n}");
    }
    for (d, n) in &r.pending {
        let _ = writeln!(s, "device_pending: id {d} x{n}");
    }
    if r.print_jobs > 0 {
        let _ = writeln!(
            s,
            "printer: jobs {} bytes {} kinds {}",
            r.print_jobs,
            r.print_bytes,
            r.print_kinds.join(",")
        );
    }
    for l in &r.pnp {
        let _ = writeln!(s, "pnp: {l}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_device_is_asked_for_by_default() {
        assert!(!DeviceOptions::default().any());
        assert!(
            DeviceOptions {
                pnp: true,
                ..DeviceOptions::default()
            }
            .any()
        );
        assert!(
            !DeviceOptions {
                pnp: true,
                ..DeviceOptions::default()
            }
            .any_rdpdr()
        );
    }

    #[test]
    fn a_guid_is_written_in_wire_order() {
        let g = guid("6ac27878-a6fa-4155-ba85-f98f491d4f33").unwrap();
        assert_eq!(&g[..4], &[0x78, 0x78, 0xC2, 0x6A]);
        assert_eq!(&g[4..8], &[0xFA, 0xA6, 0x55, 0x41]);
        assert_eq!(&g[8..], &[0xBA, 0x85, 0xF9, 0x8F, 0x49, 0x1D, 0x4F, 0x33]);
        assert!(guid("nonsense").is_none());
    }

    #[test]
    fn the_fake_reader_has_no_card_unless_an_atr_is_given() {
        let shared: Shared = Rc::default();
        let mut b = FakeScard {
            shared,
            atr: None,
            next_context: 1,
            next_handle: 1,
        };
        let c = b.establish_context(2).unwrap();
        assert_eq!(b.list_readers(&c, &[]).unwrap(), [READER_NAME]);
        let ask = |s: u32| ReaderStateCall {
            reader: READER_NAME.into(),
            current_state: s,
            event_state: 0,
            atr: Bytes::default(),
        };
        let out = b.get_status_change(&c, 0, &[ask(0)]).unwrap();
        assert_eq!(out[0].event_state, 0x10 | 0x2);
        assert_eq!(
            b.get_status_change(&c, 5, &[ask(0x10)]).unwrap_err(),
            ScardCode::E_TIMEOUT
        );
        assert_eq!(
            b.connect(&c, READER_NAME, 2, 3).unwrap_err(),
            ScardCode::E_NO_SMARTCARD
        );
        b.atr = Some(vec![0x3B, 0x00]);
        let (_, p) = b.connect(&c, READER_NAME, 2, 3).unwrap();
        assert_eq!(p, 2);
    }

    #[test]
    fn a_control_request_is_described_by_code_and_lengths_only() {
        let rig = DeviceRig {
            shared: Rc::default(),
            trace: true,
            open: Rc::default(),
            withheld: None,
            cards: None,
        };
        let mut m = Vec::new();
        m.extend_from_slice(&[0x72, 0x44, 0x52, 0x49]);
        m.extend_from_slice(&3u32.to_le_bytes());
        m.extend_from_slice(&1u32.to_le_bytes());
        m.extend_from_slice(&9u32.to_le_bytes());
        m.extend_from_slice(&rdpdr::code::IRP_MJ_DEVICE_CONTROL.to_le_bytes());
        m.extend_from_slice(&0u32.to_le_bytes());
        m.extend_from_slice(&256u32.to_le_bytes());
        m.extend_from_slice(&4u32.to_le_bytes());
        m.extend_from_slice(&0x0009_0014u32.to_le_bytes());
        m.extend_from_slice(&[0; 20]);
        m.extend_from_slice(&[1, 2, 3, 4]);
        rig.rx(&m);
        let r = rig.report();
        assert_eq!(r.lines.len(), 1);
        assert!(
            r.lines[0].contains("SCARD_IOCTL_ESTABLISHCONTEXT"),
            "{}",
            r.lines[0]
        );
        assert!(r.lines[0].ends_with("input=01020304"));
    }
}
