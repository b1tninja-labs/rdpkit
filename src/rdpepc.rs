//! Printer redirection (MS-RDPEPC): the printer device data of the device announce, and a sans-I/O
//! client that serves printer create, close and write requests and keeps the printer cache,
//! calling a caller-supplied [`PrinterBackend`]. The crate does no I/O and holds no print queue.
//!
//! MS-RDPEPC is an extension of the `RDPDR` channel ([`crate::rdpdr`]): its messages travel inside
//! the same header. What `rdpdr` already builds is reused, not duplicated:
//!
//! * the Server Printer Set XPS Mode PDU (2.2.2.2) and the four printer cache PDUs (2.2.2.3 to
//!   2.2.2.6) are [`crate::rdpdr::PrnUsingXps`] and [`crate::rdpdr::PrnCacheData`];
//! * the printer Create, Close and Write requests (2.2.2.7 to 2.2.2.9) are the ordinary Device
//!   I/O requests of MS-RDPEFS ([`crate::rdpdr::IoRequest`]) and their responses (2.2.2.10 to
//!   2.2.2.12) the ordinary completions ([`crate::rdpdr::IoCompletion`]), so there is no second
//!   layout for them here;
//! * the device announce of a printer (2.2.2.1) is a [`crate::rdpdr::DeviceAnnounce`] whose
//!   `DeviceData` this module reads and writes as a [`PrinterAnnounce`]. The first, derived layout
//!   of a printer is the first device of the 4.1.1 dump, used as a vector.
//!
//! # The client
//!
//! [`PrinterClient`] announces the printers the caller describes ([`PrinterAnnounce::to_device_announce`])
//! and answers, for a [`crate::rdpdr::Pdu`] it is given ([`PrinterClient::handle_pdu`]):
//!
//! * Create (3.2.5.1.7): the backend is asked to open the printer; the answer carries a fresh `FileId`
//!   and `Information` 0 (the field of 2.2.2.10 is the `FileId`; the `Information` octet is the one
//!   `rdpdr` writes for every create response, as MS-RDPEFS 2.2.1.5.1 describes it).
//! * Write (3.2.5.1.9, 3.2.5.1.12): the data goes to the backend with the printer's mode, XPS or
//!   driver-specific (PRN), and the answer carries the octets written. `Offset` is ignored (2.2.2.9).
//! * Close (3.2.5.1.8, 3.2.5.1.11): the backend ends the job.
//! * Set XPS Mode (3.2.5.1.2): the printer is marked, and only a printer announced with
//!   [`flags::XPSFORMAT`] may be; anything else is an [`Err`].
//! * The cache PDUs (3.2.5.1.3 to 3.2.5.1.6) update a bounded [`PrinterCache`] and report a
//!   [`CacheChange`] so the caller can persist it ("SHOULD store in persistent storage") and rename
//!   its local queue.
//!
//! A request for a device this client does not serve is [`Handled::NotMine`] (2.2.2.7: handled "only
//! if the `DeviceId` matches"). Any other function on a printer, or a bad `FileId`, is completed with
//! `STATUS_UNSUCCESSFUL` (MS-RDPEFS 3.1.5.2). Everything is bounded by [`PrinterLimits`]; hostile
//! input is an [`Err`], never a panic.
//!
//! See `docs/notes/rdpepc.md` for what was read and what is this crate's choice.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::any::Any;
use core::fmt;

use crate::Error;
use crate::rdpdr::{
    CompletionBody, DOS_NAME_LEN, DeviceAnnounce, DeviceHandler, DeviceOutput, Event, IoCompletion,
    IoRequest, NtStatus, Pdu, PrnCacheData, PrnUsingXps, RequestBody, code, path_string,
};

/// `Flags` of the printer device data (2.2.2.1).
#[allow(missing_docs)] // the names are the specification's own
pub mod flags {
    pub const ASCII: u32 = 0x0000_0001;
    pub const DEFAULTPRINTER: u32 = 0x0000_0002;
    pub const NETWORKPRINTER: u32 = 0x0000_0004;
    pub const TSPRINTER: u32 = 0x0000_0008;
    pub const XPSFORMAT: u32 = 0x0000_0010;
    /// Every bit above: "a valid combination of any of the following values".
    pub const ALL: u32 = ASCII | DEFAULTPRINTER | NETWORKPRINTER | TSPRINTER | XPSFORMAT;
}

/// Octets of the fixed part of `DeviceData` (2.2.2.1): `Flags`, `CodePage` and the four lengths.
const FIXED: usize = 24;

fn utf16z(s: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(s.len() * 2 + 2);
    for u in s.encode_utf16().chain(Some(0)) {
        v.extend_from_slice(&u.to_le_bytes());
    }
    v
}

fn u32_at(b: &[u8], at: usize) -> Result<u32, Error> {
    let s = b.get(at..at + 4).ok_or(Error::Truncated)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn len32(n: usize) -> Result<u32, Error> {
    u32::try_from(n).map_err(|_| Error::TooLong("printer data"))
}

/// Whether `name` is a `PreferredDosName` a printer may announce (2.2.2.1): `PRN` then digits, NUL
/// terminated within the eight octets, and at least one digit (the last is this crate's reading: the
/// text says "the remainder MUST be digits").
#[must_use]
pub fn port_name_is_valid(name: &[u8; DOS_NAME_LEN]) -> bool {
    if &name[..3] != b"PRN" {
        return false;
    }
    let Some(end) = name.iter().position(|&b| b == 0) else {
        return false;
    };
    end > 3 && name[3..end].iter().all(u8::is_ascii_digit)
}

/// The printer-specific `DeviceData` of a `DEVICE_ANNOUNCE` for a printer (2.2.2.1).
#[derive(Clone, PartialEq, Eq)]
pub struct PrinterAnnounce {
    /// `DeviceId`: unique among the client's devices.
    pub device_id: u32,
    /// `PreferredDosName`: the port the printer is installed on, `PRN` and digits.
    pub preferred_dos_name: [u8; DOS_NAME_LEN],
    /// `Flags` ([`flags`]).
    pub flags: u32,
    /// `PnPName`: any string, ignored on receipt; empty is sent as zero octets (the 4.1.1 dump).
    pub pnp_name: String,
    /// `DriverName`: ASCII on the wire when [`flags::ASCII`] is set, otherwise Unicode.
    pub driver_name: String,
    /// `PrinterName`: the user-assigned queue name; the server builds its queue from it.
    pub printer_name: String,
    /// `CachedPrinterConfigData`: an opaque BLOB (3.1.1.1).
    pub cached_config: Vec<u8>,
}

impl fmt::Debug for PrinterAnnounce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrinterAnnounce")
            .field("device_id", &self.device_id)
            .field("flags", &self.flags)
            .field("driver_name", &self.driver_name)
            .field("printer_name", &self.printer_name)
            .field("cached_config_len", &self.cached_config.len())
            .finish_non_exhaustive()
    }
}

impl PrinterAnnounce {
    /// A printer on port `PRN<port>` with no flags, no `PnPName` and no cached configuration.
    ///
    /// # Errors
    /// [`Error::Invalid`] when `PRN<port>` is longer than the seven characters the field holds.
    pub fn new(
        device_id: u32,
        port: u32,
        driver_name: &str,
        printer_name: &str,
    ) -> Result<Self, Error> {
        let digits = decimal(port);
        let mut dos = [0u8; DOS_NAME_LEN];
        dos[..3].copy_from_slice(b"PRN");
        if digits.len() > DOS_NAME_LEN - 4 {
            return Err(Error::Invalid("printer port number"));
        }
        dos[3..3 + digits.len()].copy_from_slice(&digits);
        Ok(Self {
            device_id,
            preferred_dos_name: dos,
            flags: 0,
            pnp_name: String::new(),
            driver_name: driver_name.into(),
            printer_name: printer_name.into(),
            cached_config: Vec::new(),
        })
    }

    /// The `DEVICE_ANNOUNCE` entry to put in a Client Device List Announce Request
    /// ([`crate::rdpdr::Pdu::DeviceListAnnounce`]).
    ///
    /// # Errors
    /// [`Error::Invalid`] for a `PreferredDosName` that is not `PRN` and digits, flag bits the
    /// specification does not define, a name holding NUL, or a driver name with a non-ASCII character
    /// while [`flags::ASCII`] is set; [`Error::TooLong`] when a length does not fit its field.
    pub fn to_device_announce(&self) -> Result<DeviceAnnounce, Error> {
        if !port_name_is_valid(&self.preferred_dos_name) {
            return Err(Error::Invalid("printer port name"));
        }
        if self.flags & !flags::ALL != 0 {
            return Err(Error::Invalid("printer flags"));
        }
        if [&self.pnp_name, &self.driver_name, &self.printer_name]
            .iter()
            .any(|s| s.contains('\0'))
        {
            return Err(Error::Invalid("printer name holds NUL"));
        }
        let pnp = if self.pnp_name.is_empty() {
            Vec::new()
        } else {
            utf16z(&self.pnp_name)
        };
        let driver = if self.flags & flags::ASCII != 0 {
            if !self.driver_name.is_ascii() {
                return Err(Error::Invalid("driver name is not ASCII"));
            }
            let mut d = self.driver_name.clone().into_bytes();
            d.push(0);
            d
        } else {
            utf16z(&self.driver_name)
        };
        let printer = utf16z(&self.printer_name);
        let mut data = Vec::with_capacity(
            FIXED + pnp.len() + driver.len() + printer.len() + self.cached_config.len(),
        );
        data.extend_from_slice(&self.flags.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes()); // CodePage: MUST be 0
        data.extend_from_slice(&len32(pnp.len())?.to_le_bytes());
        data.extend_from_slice(&len32(driver.len())?.to_le_bytes());
        data.extend_from_slice(&len32(printer.len())?.to_le_bytes());
        data.extend_from_slice(&len32(self.cached_config.len())?.to_le_bytes());
        data.extend_from_slice(&pnp);
        data.extend_from_slice(&driver);
        data.extend_from_slice(&printer);
        data.extend_from_slice(&self.cached_config);
        len32(data.len())?;
        Ok(DeviceAnnounce {
            device_type: code::RDPDR_DTYP_PRINT,
            device_id: self.device_id,
            preferred_dos_name: self.preferred_dos_name,
            device_data: data,
        })
    }

    /// Read the printer data of a received `DEVICE_ANNOUNCE`. The four lengths must account for
    /// `DeviceData` exactly. `CodePage` and the `PreferredDosName` are not checked on receipt
    /// ([`port_name_is_valid`] checks the latter).
    ///
    /// # Errors
    /// [`Error::Invalid`] for another device type, flag bits the specification does not define, a
    /// name that is not valid text, or lengths that do not add up to the data; [`Error::Truncated`]
    /// when the data is shorter than its fixed part.
    pub fn from_device_announce(d: &DeviceAnnounce) -> Result<Self, Error> {
        if d.device_type != code::RDPDR_DTYP_PRINT {
            return Err(Error::Invalid("not a printer device"));
        }
        let b = &d.device_data;
        let fl = u32_at(b, 0)?;
        if fl & !flags::ALL != 0 {
            return Err(Error::Invalid("printer flags"));
        }
        let pnp_len = u32_at(b, 8)? as usize;
        let drv_len = u32_at(b, 12)? as usize;
        let prn_len = u32_at(b, 16)? as usize;
        let cfg_len = u32_at(b, 20)? as usize;
        let total = FIXED
            .checked_add(pnp_len)
            .and_then(|n| n.checked_add(drv_len))
            .and_then(|n| n.checked_add(prn_len))
            .and_then(|n| n.checked_add(cfg_len))
            .ok_or(Error::Invalid("printer data lengths"))?;
        if total != b.len() {
            return Err(Error::Invalid("printer data lengths"));
        }
        let mut at = FIXED;
        let mut take = |n: usize| {
            let s = &b[at..at + n];
            at += n;
            s
        };
        let pnp = take(pnp_len);
        let drv = take(drv_len);
        let prn = take(prn_len);
        let cfg = take(cfg_len);
        let driver_name = if fl & flags::ASCII != 0 {
            let end = drv.iter().position(|&c| c == 0).unwrap_or(drv.len());
            if drv[end..].iter().any(|&c| c != 0) || !drv[..end].is_ascii() {
                return Err(Error::Invalid("driver name"));
            }
            String::from_utf8_lossy(&drv[..end]).into_owned()
        } else {
            path_string(drv)?
        };
        Ok(Self {
            device_id: d.device_id,
            preferred_dos_name: d.preferred_dos_name,
            flags: fl,
            pnp_name: path_string(pnp)?,
            driver_name,
            printer_name: path_string(prn)?,
            cached_config: cfg.to_vec(),
        })
    }
}

/// The decimal digits of `n`.
fn decimal(mut n: u32) -> Vec<u8> {
    let mut v = Vec::new();
    loop {
        v.push(b'0' + u8::try_from(n % 10).unwrap_or(0));
        n /= 10;
        if n == 0 {
            break;
        }
    }
    v.reverse();
    v
}

// ---------------------------------------------------------------------------------------------
// The printer cache (3.1.1.1).
// ---------------------------------------------------------------------------------------------

/// One record of the cache: the printer name's configuration BLOB and, for a printer installed by
/// hand on the server (3.2.5.1.3), the client port it was installed on.
#[derive(Clone, PartialEq, Eq)]
pub struct CachedPrinter {
    /// `PortDosName` of an Add, absent for a record created by an Update.
    pub port_dos_name: Option<[u8; DOS_NAME_LEN]>,
    /// `CachedPrinterConfigData`: opaque, driver-specific (3.1.1.1).
    pub config: Vec<u8>,
}

impl fmt::Debug for CachedPrinter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedPrinter")
            .field("port_dos_name", &self.port_dos_name)
            .field("config_len", &self.config.len())
            .finish()
    }
}

/// The printer name and BLOB records of 3.1.1.1: a bounded map the caller can load before the
/// announce and save after a [`CacheChange`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrinterCache {
    entries: BTreeMap<String, CachedPrinter>,
}

impl PrinterCache {
    /// An empty cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The record of `printer_name`.
    #[must_use]
    pub fn get(&self, printer_name: &str) -> Option<&CachedPrinter> {
        self.entries.get(printer_name)
    }

    /// Every record, by printer name.
    pub fn iter(&self) -> impl Iterator<Item = (&String, &CachedPrinter)> {
        self.entries.iter()
    }

    /// The number of records.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the cache holds no record.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Put a record (a caller loading what it persisted). No bound is applied here; the client
    /// applies [`PrinterLimits::max_cache_entries`] to what the server adds.
    pub fn insert(&mut self, printer_name: &str, record: CachedPrinter) {
        self.entries.insert(printer_name.into(), record);
    }

    /// Remove a record.
    pub fn remove(&mut self, printer_name: &str) -> Option<CachedPrinter> {
        self.entries.remove(printer_name)
    }
}

/// What a cache PDU did, for the caller to persist and, for a rename, to apply to its local queue
/// (3.2.5.1.6: "the client MUST rename the local printer queue").
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheChange {
    /// A printer queue was installed by hand on the client's port (3.2.5.1.3); the record was stored.
    Added {
        /// `PrinterName`.
        printer_name: String,
        /// `PortDosName`.
        port_dos_name: [u8; DOS_NAME_LEN],
    },
    /// The configuration of a printer changed (3.2.5.1.4); the record was stored.
    Updated {
        /// `PrinterName`.
        printer_name: String,
    },
    /// A printer was deleted (3.2.5.1.5); its record is gone (an absent record is not an error).
    Deleted {
        /// `PrinterName`.
        printer_name: String,
    },
    /// A printer was renamed (3.2.5.1.6); its record moved.
    Renamed {
        /// `OldPrinterName`.
        old_name: String,
        /// `NewPrinterName`.
        new_name: String,
    },
    /// A rename of a printer the cache does not hold: nothing changed (this crate's reading; the
    /// text does not say). The caller may still rename its local queue.
    RenameOfUnknown {
        /// `OldPrinterName`.
        old_name: String,
        /// `NewPrinterName`.
        new_name: String,
    },
}

// ---------------------------------------------------------------------------------------------
// The backend and the client.
// ---------------------------------------------------------------------------------------------

/// The client's print queues, supplied by the caller. Every call is one request the server made;
/// the crate sends nothing to a printer itself.
pub trait PrinterBackend {
    /// A print job starts on printer `printer_id` (3.2.5.1.7); `xps` is the printer's current mode.
    /// The status becomes the create response's `IoStatus`; on failure no job exists.
    ///
    /// # Errors
    /// The NTSTATUS to answer with.
    fn open(&mut self, printer_id: u32, file_id: u32, xps: bool) -> Result<(), NtStatus>;

    /// Print data arrived for the job (3.2.5.1.9): an XPS document or driver-specific (PRN) data
    /// as `xps` says. Return the number of octets taken; it is the `Length` of the response.
    ///
    /// # Errors
    /// The NTSTATUS to answer with (the response then carries length 0).
    fn write(
        &mut self,
        printer_id: u32,
        file_id: u32,
        xps: bool,
        data: &[u8],
    ) -> Result<usize, NtStatus>;

    /// The job ends (3.2.5.1.8). The job is forgotten whatever this returns.
    ///
    /// # Errors
    /// The NTSTATUS to answer with.
    fn close(&mut self, printer_id: u32, file_id: u32) -> Result<(), NtStatus>;
}

/// Bounds of a [`PrinterClient`] (this crate's: the specification states none).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrinterLimits {
    /// Most printers announced at once.
    pub max_printers: usize,
    /// Most print jobs (open files) at once.
    pub max_open_jobs: usize,
    /// Largest write accepted, in octets; a larger one is answered `STATUS_INSUFFICIENT_RESOURCES`.
    pub max_write: usize,
    /// Most records the server may add to the cache.
    pub max_cache_entries: usize,
    /// Largest configuration BLOB the cache keeps, in octets.
    pub max_config: usize,
}

impl Default for PrinterLimits {
    fn default() -> Self {
        Self {
            max_printers: 64,
            max_open_jobs: 16,
            max_write: 16 << 20,
            max_cache_entries: 256,
            max_config: 1 << 20,
        }
    }
}

struct Printer {
    announce: PrinterAnnounce,
    xps: bool,
}

/// What [`PrinterClient::handle_pdu`] did with a PDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Handled {
    /// Send this completion on the `RDPDR` channel.
    Completion(IoCompletion),
    /// The printer was put in XPS mode (3.2.5.1.2).
    XpsMode {
        /// `PrinterId`.
        printer_id: u32,
    },
    /// A cache PDU was applied.
    Cache(CacheChange),
    /// The PDU is not for a printer this client serves: route it elsewhere.
    NotMine,
}

/// The printer client: the announced printers, their modes, the open jobs and the cache.
pub struct PrinterClient<B: PrinterBackend> {
    backend: B,
    limits: PrinterLimits,
    printers: BTreeMap<u32, Printer>,
    jobs: BTreeMap<u32, u32>,
    next_file_id: u32,
    cache: PrinterCache,
    changes: Vec<CacheChange>,
}

impl<B: PrinterBackend> fmt::Debug for PrinterClient<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrinterClient")
            .field("printers", &self.printers.len())
            .field("jobs", &self.jobs.len())
            .field("cache", &self.cache.len())
            .finish_non_exhaustive()
    }
}

fn failure(body: &RequestBody) -> CompletionBody {
    match body {
        RequestBody::Create(_) => CompletionBody::Create {
            file_id: 0,
            information: 0,
        },
        RequestBody::Read { .. } => CompletionBody::Read(Vec::new()),
        RequestBody::Write { .. } => CompletionBody::Write { length: 0 },
        RequestBody::DeviceControl { .. } => CompletionBody::DeviceControl(Vec::new()),
        RequestBody::QueryVolumeInformation { .. } => {
            CompletionBody::QueryVolumeInformation(Vec::new())
        }
        RequestBody::SetVolumeInformation { buffer, .. } => CompletionBody::SetVolumeInformation {
            length: u32::try_from(buffer.len()).unwrap_or(u32::MAX),
        },
        RequestBody::QueryInformation { .. } => CompletionBody::QueryInformation(Vec::new()),
        RequestBody::SetInformation { buffer, .. } => CompletionBody::SetInformation {
            length: u32::try_from(buffer.len()).unwrap_or(u32::MAX),
        },
        RequestBody::QueryDirectory { .. } => CompletionBody::QueryDirectory(Vec::new()),
        RequestBody::NotifyChangeDirectory { .. } => {
            CompletionBody::NotifyChangeDirectory(Vec::new())
        }
        RequestBody::LockControl { .. } => CompletionBody::LockControl,
        RequestBody::Close | RequestBody::Other { .. } => CompletionBody::Close,
    }
}

fn reply(req: &IoRequest, status: NtStatus, body: CompletionBody) -> Handled {
    Handled::Completion(IoCompletion {
        device_id: req.device_id,
        completion_id: req.completion_id,
        io_status: status,
        body,
    })
}

impl<B: PrinterBackend> PrinterClient<B> {
    /// A client with no printer, the default limits and an empty cache.
    #[must_use]
    pub fn new(backend: B) -> Self {
        Self::with_limits(backend, PrinterLimits::default())
    }

    /// As [`Self::new`] with explicit limits.
    #[must_use]
    pub fn with_limits(backend: B, limits: PrinterLimits) -> Self {
        Self {
            backend,
            limits,
            printers: BTreeMap::new(),
            jobs: BTreeMap::new(),
            next_file_id: 1,
            cache: PrinterCache::new(),
            changes: Vec::new(),
        }
    }

    /// The cache changes applied through [`crate::rdpdr::Session`] since the last call, oldest first, for the caller to
    /// persist and (for a rename) to apply to its local queue. The log holds at most four times
    /// [`PrinterLimits::max_cache_entries`] changes; beyond that the oldest are dropped, so drain it after each
    /// [`crate::rdpdr::Event::PrinterCacheChanged`]. [`Self::handle_pdu`] returns its change directly and does not log.
    pub fn take_cache_changes(&mut self) -> Vec<CacheChange> {
        core::mem::take(&mut self.changes)
    }

    /// End every open job through the backend, answering nothing: the sequence restarted (a repeated Server Announce).
    pub fn end_all_jobs(&mut self) {
        for (f, d) in core::mem::take(&mut self.jobs) {
            let _ = self.backend.close(d, f);
        }
    }

    /// The backend.
    #[must_use]
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// The backend, mutably.
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// The cache, for persisting.
    #[must_use]
    pub fn cache(&self) -> &PrinterCache {
        &self.cache
    }

    /// The cache, mutably, to load what the caller persisted before the connection.
    pub fn cache_mut(&mut self) -> &mut PrinterCache {
        &mut self.cache
    }

    /// Whether `device_id` is a printer of this client.
    #[must_use]
    pub fn serves(&self, device_id: u32) -> bool {
        self.printers.contains_key(&device_id)
    }

    /// Whether the printer is in XPS mode (3.1.1.2); `None` for an unknown printer.
    #[must_use]
    pub fn is_xps(&self, device_id: u32) -> Option<bool> {
        self.printers.get(&device_id).map(|p| p.xps)
    }

    /// The number of open print jobs.
    #[must_use]
    pub fn open_jobs(&self) -> usize {
        self.jobs.len()
    }

    /// Register a printer and return the `DEVICE_ANNOUNCE` entry for it. Only one printer may carry
    /// [`flags::DEFAULTPRINTER`] (2.2.2.1).
    ///
    /// # Errors
    /// [`Error::Invalid`] for a duplicate `DeviceId`, a second default printer or what
    /// [`PrinterAnnounce::to_device_announce`] refuses; [`Error::TooLong`] beyond
    /// [`PrinterLimits::max_printers`].
    pub fn add_printer(&mut self, printer: PrinterAnnounce) -> Result<DeviceAnnounce, Error> {
        let announce = printer.to_device_announce()?;
        if self.printers.contains_key(&printer.device_id) {
            return Err(Error::Invalid("duplicate printer id"));
        }
        if self.printers.len() >= self.limits.max_printers {
            return Err(Error::TooLong("printer list"));
        }
        if printer.flags & flags::DEFAULTPRINTER != 0
            && self
                .printers
                .values()
                .any(|p| p.announce.flags & flags::DEFAULTPRINTER != 0)
        {
            return Err(Error::Invalid("second default printer"));
        }
        self.printers.insert(
            printer.device_id,
            Printer {
                announce: printer,
                xps: false,
            },
        );
        Ok(announce)
    }

    /// The announced printer.
    #[must_use]
    pub fn printer(&self, device_id: u32) -> Option<&PrinterAnnounce> {
        self.printers.get(&device_id).map(|p| &p.announce)
    }

    /// Forget a printer; its open jobs are ended through the backend. Returns whether it existed.
    pub fn remove_printer(&mut self, device_id: u32) -> bool {
        if self.printers.remove(&device_id).is_none() {
            return false;
        }
        let ids: Vec<u32> = self
            .jobs
            .iter()
            .filter(|&(_, &d)| d == device_id)
            .map(|(&f, _)| f)
            .collect();
        for f in ids {
            self.jobs.remove(&f);
            let _ = self.backend.close(device_id, f);
        }
        true
    }

    /// Handle one `RDPDR` PDU of the printer extension.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a Set XPS Mode for an unknown printer or one not announced with
    /// [`flags::XPSFORMAT`]; [`Error::TooLong`] when the cache bounds are exceeded; [`Error::Invalid`]
    /// for a cache name that is not valid text.
    pub fn handle_pdu(&mut self, pdu: &Pdu) -> Result<Handled, Error> {
        match pdu {
            Pdu::IoRequest(req) => Ok(self.handle_io(req)),
            Pdu::PrnUsingXps(x) => self.handle_xps(*x),
            Pdu::PrnCacheData(c) => self.handle_cache(c).map(Handled::Cache),
            _ => Ok(Handled::NotMine),
        }
    }

    fn handle_xps(&mut self, x: PrnUsingXps) -> Result<Handled, Error> {
        let p = self
            .printers
            .get_mut(&x.printer_id)
            .ok_or(Error::Invalid("XPS mode for an unknown printer"))?;
        if p.announce.flags & flags::XPSFORMAT == 0 {
            return Err(Error::Invalid("XPS mode for a printer without XPS"));
        }
        p.xps = true;
        Ok(Handled::XpsMode {
            printer_id: x.printer_id,
        })
    }

    fn handle_cache(&mut self, c: &PrnCacheData) -> Result<CacheChange, Error> {
        match c {
            PrnCacheData::Add {
                port_dos_name,
                printer_name,
                config_data,
                ..
            } => {
                let name = path_string(printer_name)?;
                self.check_config(&name, config_data.len())?;
                self.cache.entries.insert(
                    name.clone(),
                    CachedPrinter {
                        port_dos_name: Some(*port_dos_name),
                        config: config_data.clone(),
                    },
                );
                Ok(CacheChange::Added {
                    printer_name: name,
                    port_dos_name: *port_dos_name,
                })
            }
            PrnCacheData::Update {
                printer_name,
                config_data,
            } => {
                let name = path_string(printer_name)?;
                self.check_config(&name, config_data.len())?;
                let port = self.cache.entries.get(&name).and_then(|e| e.port_dos_name);
                self.cache.entries.insert(
                    name.clone(),
                    CachedPrinter {
                        port_dos_name: port,
                        config: config_data.clone(),
                    },
                );
                Ok(CacheChange::Updated { printer_name: name })
            }
            PrnCacheData::Delete { printer_name } => {
                let name = path_string(printer_name)?;
                self.cache.entries.remove(&name);
                Ok(CacheChange::Deleted { printer_name: name })
            }
            PrnCacheData::Rename { old_name, new_name } => {
                let old = path_string(old_name)?;
                let new = path_string(new_name)?;
                match self.cache.entries.remove(&old) {
                    Some(rec) => {
                        self.cache.entries.insert(new.clone(), rec);
                        Ok(CacheChange::Renamed {
                            old_name: old,
                            new_name: new,
                        })
                    }
                    None => Ok(CacheChange::RenameOfUnknown {
                        old_name: old,
                        new_name: new,
                    }),
                }
            }
        }
    }

    fn check_config(&self, name: &str, len: usize) -> Result<(), Error> {
        if len > self.limits.max_config {
            return Err(Error::TooLong("cached printer configuration"));
        }
        if !self.cache.entries.contains_key(name)
            && self.cache.entries.len() >= self.limits.max_cache_entries
        {
            return Err(Error::TooLong("printer cache"));
        }
        Ok(())
    }

    fn alloc_file_id(&mut self) -> Option<u32> {
        // `max_open_jobs` is far below `u32::MAX`, so a free id exists within the first sweep.
        for _ in 0..=self.jobs.len() {
            let id = self.next_file_id;
            self.next_file_id = self.next_file_id.checked_add(1).unwrap_or(1);
            if id != 0 && !self.jobs.contains_key(&id) {
                return Some(id);
            }
        }
        None
    }

    /// Serve one Device I/O Request. A request for another device is [`Handled::NotMine`].
    fn handle_io(&mut self, req: &IoRequest) -> Handled {
        let Some(p) = self.printers.get(&req.device_id) else {
            return Handled::NotMine;
        };
        let xps = p.xps;
        let unsuccessful = || reply(req, NtStatus::UNSUCCESSFUL, failure(&req.body));
        match &req.body {
            // DesiredAccess, AllocationSize, FileAttributes, SharedAccess, Disposition, CreateOptions
            // and PathLength are unused and MUST be ignored (2.2.2.7).
            RequestBody::Create(_) => {
                if self.jobs.len() >= self.limits.max_open_jobs {
                    return reply(req, NtStatus::INSUFFICIENT_RESOURCES, failure(&req.body));
                }
                let Some(file_id) = self.alloc_file_id() else {
                    return reply(req, NtStatus::INSUFFICIENT_RESOURCES, failure(&req.body));
                };
                match self.backend.open(req.device_id, file_id, xps) {
                    Ok(()) => {
                        self.jobs.insert(file_id, req.device_id);
                        reply(
                            req,
                            NtStatus::SUCCESS,
                            CompletionBody::Create {
                                file_id,
                                information: 0,
                            },
                        )
                    }
                    Err(s) => reply(req, s, failure(&req.body)),
                }
            }
            RequestBody::Close => {
                if self.jobs.get(&req.file_id) != Some(&req.device_id) {
                    return unsuccessful();
                }
                self.jobs.remove(&req.file_id);
                let status = match self.backend.close(req.device_id, req.file_id) {
                    Ok(()) => NtStatus::SUCCESS,
                    Err(s) => s,
                };
                reply(req, status, CompletionBody::Close)
            }
            // `Offset` is unused and MUST be ignored (2.2.2.9).
            RequestBody::Write { data, .. } => {
                if self.jobs.get(&req.file_id) != Some(&req.device_id) {
                    return unsuccessful();
                }
                if data.len() > self.limits.max_write {
                    return reply(req, NtStatus::INSUFFICIENT_RESOURCES, failure(&req.body));
                }
                match self.backend.write(req.device_id, req.file_id, xps, data) {
                    Ok(n) if n <= data.len() => reply(
                        req,
                        NtStatus::SUCCESS,
                        CompletionBody::Write {
                            length: u32::try_from(n).unwrap_or(u32::MAX),
                        },
                    ),
                    // A backend that claims more octets than it was given is a bug in the caller;
                    // the response never says more than was sent.
                    Ok(_) => reply(req, NtStatus::UNSUCCESSFUL, failure(&req.body)),
                    Err(s) => reply(req, s, failure(&req.body)),
                }
            }
            _ => unsuccessful(),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The printers of an `rdpdr::Session`.
// ---------------------------------------------------------------------------------------------

impl<B: PrinterBackend + 'static> DeviceHandler for PrinterClient<B> {
    fn announces(&self) -> Result<Vec<DeviceAnnounce>, Error> {
        self.printers
            .values()
            .map(|p| p.announce.to_device_announce())
            .collect()
    }

    fn serves(&self, device_id: u32) -> bool {
        PrinterClient::serves(self, device_id)
    }

    fn handle_io(&mut self, req: &IoRequest) -> Result<DeviceOutput, Error> {
        match PrinterClient::handle_io(self, req) {
            Handled::Completion(c) => Ok(DeviceOutput {
                completions: alloc::vec![c],
                ..DeviceOutput::default()
            }),
            _ => Err(Error::Invalid("request for another device")),
        }
    }

    fn keeps_printer_cache(&self) -> bool {
        true
    }

    fn handle_pdu(&mut self, pdu: &Pdu) -> Result<DeviceOutput, Error> {
        let mut out = DeviceOutput::default();
        match PrinterClient::handle_pdu(self, pdu)? {
            Handled::Completion(c) => out.completions.push(c),
            Handled::XpsMode { printer_id } => {
                out.events.push(Event::PrinterXpsMode { printer_id });
            }
            Handled::Cache(change) => {
                let cap = self.limits.max_cache_entries.saturating_mul(4).max(1);
                if self.changes.len() >= cap {
                    self.changes.remove(0);
                }
                self.changes.push(change);
                out.events.push(Event::PrinterCacheChanged);
            }
            Handled::NotMine => {}
        }
        Ok(out)
    }

    fn remove(&mut self, device_id: u32) {
        self.remove_printer(device_id);
    }

    fn release(&mut self) {
        self.end_all_jobs();
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}
