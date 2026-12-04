# Notes: device redirection (`rdpdr`)

Read through `openspecs_read` on 2026-12-04; no specification text is held here. The module has two layers: the PDUs
of MS-RDPEFS (with the MS-FSCC information classes it names and the MS-RDPEPC printer PDUs that share the header) and
a sans-I/O drive client, `Session`, that calls a caller-supplied `DriveBackend`. The crate does no file I/O.

## What was read

| Source | Status | Facts confirmed |
| --- | --- | --- |
| MS-RDPEFS 2.1 | read | Static channel named "RDPDR" |
| MS-RDPEFS 2.2.1.1 to 2.2.1.6 | read | Shared header, capability header and set, DEVICE_ANNOUNCE, DR_DEVICE_IOREQUEST (24 octets with its header), the five create, close, read, write and control bodies, DR_DEVICE_IOCOMPLETION (16 octets) and its five bodies, RDP_LOCK_INFO |
| MS-RDPEFS 2.2.2.1 to 2.2.2.9 | read | Device reply, Server Announce, Client Announce Reply, Client Name, User Logged On, Client ID Confirm, Core Capability Request and Response, the five capability sets, Device List Announce |
| MS-RDPEFS 2.2.3.1 to 2.2.3.4.12 | read | Drive announce, remove, the twelve server requests, RDP_FILE_RENAME_INFORMATION, the twelve client responses |
| MS-RDPEFS 1.3.1, 3.1.1, 3.1.3, 3.1.4, 3.1.5.1, 3.1.5.2, 3.1.7 | read | Initialization order, the data model, error checking: unknown packets SHOULD end the channel, unknown functions are completed with `STATUS_UNSUCCESSFUL`, an unknown or removed device is ignored, an invalid `FileId` gets `STATUS_UNSUCCESSFUL`, no timeouts |
| MS-RDPEFS 3.2.5.1.1 to 3.2.5.1.9, 3.2.5.2.1 to 3.2.5.2.5, 3.2.5.2.7 to 3.2.5.2.25 (odd pages) | read | Client rules. Most drive pages only point at 3.1.5.1; 3.2.5.2.3 lists the reserved names, 3.2.5.2.5 the cancel on close |
| MS-RDPEFS 3.3.5.1.2, 3.3.5.1.5, 3.3.5.1.7, 3.3.5.1.8 | read | The server side of the User Logged On and Client ID Confirm timing |
| MS-RDPEFS 4.1 and 4.3 to 4.35 | read | The dumps used as vectors; 4.1's figures are images and were not seen |
| MS-RDPEFS 5.1 | read | No security considerations beyond the transport |
| MS-FSCC 2.2, 2.4.4, 2.4.6 to 2.4.8, 2.4.10, 2.4.11, 2.4.14, 2.4.15, 2.4.33, 2.4.42, 2.4.47, 2.5.1, 2.5.4, 2.5.5, 2.5.8 to 2.5.10, 2.6 | read | Layouts of the information classes. MS-RDPEFS cites older numbers (standard information as 2.4.45, rename as 2.4.41): in the revision read here those are the SFIO reserve and quota classes, and standard information is 2.4.47, rename 2.4.42, names 2.4.33, end of file 2.4.14, full directory 2.4.15 |
| MS-SMB2 2.2.13, 2.2.13.1.1, 2.2.13.1.2 | read | CreateDisposition, CreateOptions and access mask values the create request and the read-only check use |
| MS-ERREF 2.3.1 | searched | The values of `STATUS_NO_MORE_FILES`, `STATUS_OBJECT_NAME_NOT_FOUND`, `STATUS_INSUFFICIENT_RESOURCES`, `STATUS_END_OF_FILE`; other values come from the MS-RDPEFS and MS-FSCC pages above |
| MS-RDPEPC 2.2.1.1, 2.2.2.2 to 2.2.2.6 | read | XPS mode and the four printer cache data PDUs |
| MS-RDPEPC 2.2.2.1, 2.2.2.7 to 2.2.2.12, 3.x | not read | Printer device data and printer I/O |
| MS-RDPESP, MS-RDPESC, MS-FSCC 2.3 (FSCTLs), 2.7.1, MS-SMB2 2.2.35 and 2.2.36 | not read | Port, smart card, FSCTL and notification buffer layouts |

## What the text states and what it leaves unclear

- **Two PDUs share `PAKID_CORE_CLIENTID_CONFIRM` and one layout** (2.2.2.3 and 2.2.2.6): `Pdu::ClientIdConfirm` is both, and the direction tells them apart.
- **A completion has no self-describing body.** Its layout depends on the request it answers, so `Pdu::decode` returns `RawIoCompletion` and `IoCompletion::decode` takes a `CompletionKind`.
- **4.12's annotation is shifted by one field.** The octets read `SharedAccess` 7, `CreateDisposition` 1, `CreateOptions` 1, `PathLength` 0; the annotation shows `SharedAccess` 0 and `Disposition` 7 and a path of one octet. The test follows the octets. 4.26 and 4.30 name a file-system class and an information class under the wrong major function, and 4.17's data is not reproduced (a stand-in of the same size is used).
- **Padding is inconsistent between the tables and the dumps.** Create has one `Information` octet (21 octets); close has four of padding (20); write, set volume and set information have one octet after `Length` (21); the empty notify and the lock have 1 and 5; query volume, query information and a non-empty query directory have none. `CompletionBody::encode` follows the dumps; the decoder does not require any padding (the text calls it optional).
- **Query directory, notify and lock requests** carry 23, 27 and 20 octets of padding after their fields (2.2.3.3.10 to 2.2.3.3.12). The tables' bit rows are garbled; the sizes were checked against the 62, 56 and 72 octet dumps.
- **`FileBasicInformation`, `FileStandardInformation`, `FileFsVolumeInformation` and `FileBothDirectoryInformation` carry no `Reserved` field** (2.2.3.3.6, 2.2.3.3.8, 2.2.3.3.10): 36, 22, 17 + label and 93 + name octets. 4.27 (36 octets) and 4.31 (117 octets) confirm it.
- **The request's `Length` in the query requests is not an output size.** The dumps carry 0. The session ignores it.
- **Directory entries are returned one per request** (an `InitialQuery` of zero asks for "the next file"); `DirectoryEntry::encode_buffer` can build an aligned multi-entry buffer but the client sends one entry.
- **Sections 1.3.1 and 3.1.3 disagree** on whether the Core Capability Request or the Client ID Confirm comes first. The client accepts either order and waits for both.

## What is this crate's choice (not stated)

- **Names.** The module names `Pdu`, `Session` and `SessionError` rather than `Rdpdr*`, so they are not repeated by their module path.
- **When drives are announced** (3.1.4, 3.2.5.1.5, 3.2.5.1.9): after the Server Client ID Confirm and the Core Capability Request, and, if the client advertised `RDPDR_USER_LOGGEDON_PDU` (the default), after the User Logged On. A client that advertises it expects the server to send it. A client minor version below 5 skips the capability exchange (3.1.5.2) and announces after the confirm. If the capability request has no Drive set no drive is announced (`Event::DrivesNotSupported`). **Unverified** against a live server.
- **Drive capability version.** The client advertises drive version 2 and puts the full name in `DeviceData` when the server's Drive set is at least 2; against a version 1 set it sends only the `PreferredDosName`. The text says the full name MUST follow when the client supports version 2; it does not say what a version 1 server does with `DeviceData`. **Unverified.**
- **Client capability response.** General set version 2 with `ioCode1` 0x3FFF (the "unused, always set" bits; the example uses 0xFFFF, which also enables the security requests this client does not serve), `extendedPDU` remove | display name | (user logged on), `extraFlags1` 0 (so no `ENABLE_ASYNCIO`), no special-type devices, and a Drive set. A printer, port or smart card set (each version 1) is added only when a device of that type is attached and the server advertised the same set (see "Attached devices" below); with none attached none is claimed. `osType` and `osVersion` are 0 (the text says ignore).
- **Client id.** From server minor 12 the server's id is echoed (3.2.5.1.3); below that `Policy::client_id` is used, because 3.2.5.1.3 asks for a random value and the crate has no random source.
- **Which minor version is sent.** `Policy::protocol_minor` (2, 5, 10, 12 or 13), default 12, whatever the server announced: the text states no error checking of it and no downgrade rule.
- **Requests for a device before its reply** are served; requests for an unknown, removed or refused device are ignored (3.1.5.2) and reported as `Event::IgnoredRequest`.
- **Path rules** (the traversal refusal is this crate's; 3.2.5.2.3 states only the reserved names). A path is parsed into components on backslashes, empty components dropped. `.`, `..`, `/`, `:` and NUL are refused with `STATUS_OBJECT_NAME_INVALID`, so drive letters and alternate stream names never reach the backend. The reserved names are compared against the whole path with or without its leading backslash, case-insensitively, as 3.2.5.2.3 states it; a reserved name as the last component of a longer path is not refused. Query directory patterns may hold wildcards but pass the same checks on the directory part.
- **Create** answers `Information` from the disposition table of 2.2.1.5.1 (the table maps most dispositions to `FILE_SUPERSEDED`, `FILE_OPEN_IF` to `FILE_OPENED` and `FILE_OVERWRITE_IF` to `FILE_OVERWRITTEN`). A disposition above 5 is `STATUS_INVALID_PARAMETER`.
- **Read-only drives.** Refused with `STATUS_ACCESS_DENIED`: creates whose disposition is not `FILE_OPEN`, whose access carries any of the write-intent bits (`FILE_WRITE_DATA`, `FILE_APPEND_DATA`, `FILE_WRITE_EA`, `FILE_DELETE_CHILD`, `FILE_WRITE_ATTRIBUTES`, `DELETE`, `WRITE_DAC`, `WRITE_OWNER`, `GENERIC_ALL`, `GENERIC_WRITE`) or that set delete-on-close; writes, set information, set volume information and every device control (the FSCTL numbers are not in the text, so none can be proved harmless).
- **Read answers** are cut to `Policy::max_read`; an empty answer is success with length 0 (the text says 1 to `Length`; a backend that wants end-of-file reported returns `STATUS_END_OF_FILE`). **Unverified** against a Windows server.
- **Writes**: offset `0xFFFF_FFFF_FFFF_FFFF` is an append only when the client advertised minor 13; otherwise `STATUS_INVALID_PARAMETER`.
- **Delete.** `FileDispositionInformation` with an empty buffer marks the file (2.2.3.3.9); a non-empty buffer is read as one octet. The flag is passed to `DriveBackend::close`, together with `FILE_DELETE_ON_CLOSE`.
- **Volume label** is cut to 32 characters (MS-FSCC 2.5.9).
- **Pending requests.** On a drive only a change notification can stay pending (a request an attached device leaves pending is also counted here, see "Attached devices"). Close cancels each pending request on the file with `STATUS_CANCELLED` before answering the close (3.2.5.2.5). A repeated Server Announce and a drive removal drop pending requests without answers. A lock with the `F` bit is passed to the backend, which must block or fail; the session has no deferred lock.
- **Limits.** All of `Policy` is this crate's: PDU size, open files, pending requests, read size, path length, drives. A request over a limit is answered with a failure status where one can be, otherwise it is an `Err`.
- **Unrecognized input is an `Err`, not a channel teardown.** 3.1.5.2 says SHOULD terminate; the caller decides.
- **No clock, no random source, no I/O.** There is no timeout for a request (3.1.5.2: there are none).
- **Redaction.** `Debug` of request and completion bodies prints lengths, not data; errors carry static text.

## Attached devices (smart card, printer, port)

Written 2026-12-04, owner direction: native first-party libraries, no third-party dependency. The device modules
(`scard`, `rdpepc`, `rdpesp`) were built apart from this one; `Session::attach_device` joins them. No specification text is
held here.

Read through `openspecs_read` on 2026-12-04 for this wiring (the modules' own pages are in their notes):

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-RDPEFS 2.2.1.3 | read | The five `DeviceType` values; a smart card's `PreferredDosName` MUST be `SCARD` and its `DeviceDataLength` zero; `DeviceData` of printers and ports is the extension's |
| MS-RDPEFS 2.2.2.7 (outline), 2.2.2.7.3, 2.2.2.7.5 | read | The Server Core Capability Request "contains capabilities for every device type supported by this channel"; the port and smart card sets are the header only (types 3 and 5, version 1) |
| MS-RDPEFS 3.2.5.1.7 | read | The client MUST reply with its own set of capabilities |
| MS-RDPEFS 3.2.5.1.9, 3.2.5.2.2 | read | A later announce carries only devices not yet announced; the client MUST send the remove PDU for devices removed after connect, and the server can accept it for any device, "including file system and port devices" |
| MS-RDPESP 2.2.2.1 | read | A note says the Client Drive Device List Remove message "is not supported by the MS-RDPESP protocol" |

- **How.** `DeviceHandler` is the trait a device module implements (the announce entries, which `DeviceId`s it serves, one
  request, a deferred completion, removal, release). `Session` keeps the handlers boxed, routes each I/O request by
  `DeviceId` to the handler that serves it, and treats the handler's completions and held requests as its own. It is
  implemented by `scard::ScardDevice` (a `ScardClient` with a `DeviceId`, create and close of the device file), by
  `rdpepc::PrinterClient` (one client, many printers) and by `rdpesp::PortDevice` (a `PortClient` with the name it is announced
  under). `Session::device_ref` and `device_mut` give back the concrete type (its backend, the printer cache).
  `NoDrives` is the `DriveBackend` of a session with only attached devices. The existing API and every existing test are
  unchanged; `Output`, `Event` and `Policy` gained no field, `Event` gained four variants.
- **Announce gating (this crate's reading, unverified).** A drive is announced only when the server's capabilities hold a
  Drive set (existing rule); an attached device only when they hold the set of its type, and is otherwise held back and
  reported as `DeviceNotSupported`. The text says the request lists the types the channel supports; it does not say what a
  client must do with a type that is missing. A client below minor version 5 takes no part in the exchange and announces
  everything, as it does for drives. A device attached after the initial announcement is announced at once (3.2.5.1.9).
- **Client capability response.** One set, version 1, for each attached type the server also listed (2.2.2.7.3, 2.2.2.7.5 give
  version 1 for the port and smart card sets; the printer set is version 1 as in the 4.8 dump).
- **Pending requests of attached devices.** A handler reports a request it holds (`DeviceOutput::held`); the session records
  it with the drive's pending requests, raises `Event::DevicePending`, refuses a second request with the same `CompletionId`
  (`SessionError::Duplicate`) and forgets it when a completion for it is sent, whoever produced the completion (a close, a
  smart card `Cancel`). `Session::complete_request(device_id, completion_id, DeferredResult)` finishes it. The caps on pending
  requests are the handlers' own (`PortLimits::max_pending`, the smart card client's `set_max_pending`); `Policy::max_pending`
  bounds change notifications only.
- **Removal.** `remove_device` (and `remove_drive`, which calls it) queues the Remove PDU for any announced device, as
  MS-RDPEFS 3.2.5.2.2 asks. MS-RDPESP 2.2.2.1 says the PDU is not supported for ports. The two disagree; this crate follows
  MS-RDPEFS, which is the protocol that carries the PDU. **Unverified** against a server. The handler ends the device's
  open files, jobs and contexts through its backend, and its pending requests are dropped without answers, as a drive's are.
  A repeated Server Announce releases every handler the same way.
- **Printer PDUs.** Set XPS Mode goes to the handler that serves that printer, the cache PDUs to the first handler that keeps a
  printer cache. With no printer attached they are ignored as before; with one attached, XPS mode for an unknown printer is
  `SessionError::Invalid`. The cache change is queued in the client (`take_cache_changes`, at most four times the cache bound)
  and `Event::PrinterCacheChanged` tells the caller to drain it, because `Event` is `Copy` and cannot carry the names.
- **Channel host.** `DriveChannel` needed no change: `session_mut` reaches `attach_device` and `complete_request`, `queue`
  takes the `Output`. Recorded here because the task asked whether it would.
- **Not done.** Adding a printer to a `PrinterClient` after it is attached is not announced (attach a new client, or add the
  printers before attaching). A handler cannot be detached once attached (its devices can be removed). The timing of a
  server's retry after `STATUS_BUFFER_TOO_SMALL` on a call whose answer was produced later is not modelled: the retry is a new
  request.

## Not modelled (rows in `ROADMAP.md`, `#[ignore]` stubs)

- Typed FSCTL bodies, `FILE_NOTIFY_INFORMATION`, and the server role. Smart card, printer and port devices are attached now (below).
- Not checked against a live Windows server: every behaviour marked unverified above.
