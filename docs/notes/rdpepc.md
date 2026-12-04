# Notes: printer redirection (`rdpepc`)

Read through `openspecs_read` on 2026-12-04; no specification text is held here. MS-RDPEPC is an extension of the
`RDPDR` channel: its create, close and write messages are ordinary MS-RDPEFS device I/O messages, so the module holds
the printer device data, the printer cache and a sans-I/O client over a caller-supplied `PrinterBackend`, and reuses
the `rdpdr` PDUs. The crate does no printing and keeps no queue.

Document check: MS-RDPEPC is in the store. Its only recorded change in the latest release (section 7) is the addition
of Windows Server 2025 to Appendix A; the store carries no version number.

## What was read

| Source | Status | Facts confirmed |
| --- | --- | --- |
| MS-RDPEPC 2.2.1.1, 2.2.2.2 to 2.2.2.6 | read (in the `rdpdr` pass) | `PrnUsingXps` and the four cache PDUs already in `rdpdr` |
| MS-RDPEPC 2.2.2.1 | read | The printer `DeviceData`: `Flags`, `CodePage` (0), four lengths, `PnPName`, `DriverName` (ASCII only when the flag is set), `PrinterName`, `CachedPrinterConfigData`; `PreferredDosName` is `PRN` and digits; the five flag values |
| MS-RDPEPC 2.2.2.7 to 2.2.2.12 | read | Create (every field but the header is unused, `PathLength` 0), Close, Write (`Offset` ignored; data is PRN or XPS), and the three responses: a create response is the `DR_DEVICE_IOCOMPLETION` header and a `FileId`, a close response the header and four octets of padding, a write response 21 octets with the `Length` |
| MS-RDPEPC 3.1.1, 3.1.1.1, 3.1.1.2 | read | The cache is name and opaque BLOB records; XPS mode is marked by the Set XPS Mode PDU, only for printers announced with the XPS flag |
| MS-RDPEPC 3.2.5.1.1 to 3.2.5.1.12 | read | Client rules: announce, XPS mode ("MUST be received only for the printers marked with the XPS flag"), the four cache updates (store, store, delete, rename the queue and the record), create, close, write, and the three responses |
| MS-RDPEPC 4.1.1 | read | The 264-octet announce dump with two printers and a parallel port: the vector for the device data |
| MS-RDPEPC 1.x, 3.1.2 to 3.1.7, 3.2.1 to 3.2.4, 3.2.6, 3.2.7, 4.1.2 to 4.1.12, 5 | not read | Overview text, trivial pages, the other dumps (the cache and I/O dumps) and security |
| MS-RDPEPC 3.3 (server) | not read | The server role is not built |

## What the text states and what it leaves unclear

- **The create response.** 2.2.2.10 lists the `DR_DEVICE_IOCOMPLETION` header and `FileId` only; the one `Information` octet
  after it is the one `rdpdr` writes for every create response (MS-RDPEFS dumps, `docs/notes/rdpdr.md`). It is sent as 0.
- **A `FileId` is reused after a close** (2.2.2.10): the client allocates from 1 and skips ids in use.
- **`PrinterName`, `DriverName` and `PnPName`.** The sizes count the terminator (2.2.2.1); the 4.1.1 dump has `PnPNameLen` 0,
  so an empty `PnPName` is sent as zero octets and not as a lone terminator.
- **One default printer** (`DEFAULTPRINTER`: "There MUST be only one printer with this flag set"): enforced at registration.

## What is this crate's choice (not stated) - unverified against a live server

- **Names.** `PrinterAnnounce`, `PrinterClient`, `PrinterBackend`; the PDUs are not wrapped again.
- **`PreferredDosName` validity.** `PRN` followed by at least one digit and a NUL within eight octets (the text: "the
  remainder MUST be digits"). Checked on encode, not on decode.
- **Flag bits.** Bits outside the five defined values are refused on encode and decode ("a valid combination of any of the
  following values").
- **Lengths on decode.** The four lengths must account for `DeviceData` exactly; the 4.1.1 dump does.
- **Several jobs per printer.** Each create gets its own `FileId` and its own backend `open`; the text describes one job
  but states no limit. Bounded by `PrinterLimits::max_open_jobs`.
- **A bad `FileId`, a read, a device control or any other function on a printer** is completed with `STATUS_UNSUCCESSFUL`
  (MS-RDPEFS 3.1.5.2, `docs/notes/rdpdr.md`), with the body shape of the function. `rdpdr` keeps its own helper for that
  private and `rdpdr.rs` is not edited here, so this module carries a copy of the small `failure` function.
- **A request for another `DeviceId`** is `Handled::NotMine` (2.2.2.7: handled only when the id matches a printer).
- **XPS mode.** Marked on the Set XPS Mode PDU; one for an unknown printer or one without the XPS flag is an `Err`.
  The mode is read when a create and each write reach the backend.
- **Cache.** Add stores name, port and BLOB (3.2.5.1.3 says the client SHOULD persist it: the caller does, from
  `CacheChange`); Update of an unknown name stores a record (3.2.5.1.4: "MUST store"); Delete of an unknown name is not an
  error; Rename moves the record, and a rename of an unknown name changes nothing and is reported as
  `RenameOfUnknown` so the caller can still rename its queue. A name that is not valid UTF-16 is an `Err`.
- **Bounds** (the specification states none): `PrinterLimits` - printers 64, open jobs 16, write 16 MiB, cache entries
  256, BLOB 1 MiB. A write over the bound is `STATUS_INSUFFICIENT_RESOURCES`.
- **A backend that says it took more octets than it was given** gets `STATUS_UNSUCCESSFUL` and length 0: the response
  never reports more than was sent.
- **Redaction.** `Debug` of the announce, the cache records and the client prints lengths, not the configuration.

## Not modelled (rows in `ROADMAP.md`, `#[ignore]` stub)

- A live Windows server: every behaviour marked above.
- The server role of MS-RDPEPC 3.3, and persistence of the cache (the caller's: `PrinterClient::cache`).
- The `ROADMAP.md` row `rdpdr::printer_device_data_and_io` (written before this module) is closed by the attach
  wiring of 2026-12-04: `PrinterClient` implements `rdpdr::DeviceHandler`, so `rdpdr::Session::attach_device` announces the
  printers, serves their requests and routes the XPS and cache PDUs to it (`docs/notes/rdpdr.md`, "Attached devices"). The
  announce entries come from the printers registered before the client is attached; a printer added afterwards is not
  announced. The cache changes applied through the session are queued in the client (`take_cache_changes`, bounded at four
  times `PrinterLimits::max_cache_entries`, the oldest dropped) because `rdpdr::Event` is `Copy`; `end_all_jobs` ends open jobs
  when the sequence restarts.
