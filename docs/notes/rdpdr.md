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
| MS-RDPESP, MS-RDPESC | not read here | Port and smart card layouts (their own notes) |
| MS-FSCC 2.3 structures of FSCTLs that MS-RDPEFS does not list, MS-FSA 2.1.5.11 | not read | Untyped codes; the notification algorithm MS-FSCC 2.7 names |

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
- **Read-only drives.** Refused with `STATUS_ACCESS_DENIED`: creates whose disposition is not `FILE_OPEN`, whose access carries any of the write-intent bits (`FILE_WRITE_DATA`, `FILE_APPEND_DATA`, `FILE_WRITE_EA`, `FILE_DELETE_CHILD`, `FILE_WRITE_ATTRIBUTES`, `DELETE`, `WRITE_DAC`, `WRITE_OWNER`, `GENERIC_ALL`, `GENERIC_WRITE`) or that set delete-on-close; writes, set information, set volume information and every device control except the four query FSCTLs of "Typed FSCTLs" below (an unknown code cannot be proved harmless).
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

- Smart card, printer and port devices are attached (above); typed FSCTLs, notifications and the server role are in the sections below. What stays open is listed at the end of "The server role".
- Not checked against a live Windows server: every behaviour marked unverified above.

## Typed FSCTLs and change notifications

Written 2026-12-04. Everything below was read through `openspecs_read`; no specification text is held here.

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-RDPEFS 2.2.3.3.5 | read | The device control request names 29 FSCTLs "a subset" of MS-FSCC 2.3, input as defined there |
| MS-FSCC 2.3 (table) | read | Function numbers of 27 of those 29; `FSCTL_LMR_GET_LINK_TRACKING_INFORMATION` and `FSCTL_SET_SHORT_NAME_BEHAVIOR` are not in the table |
| MS-FSCC 2.1.3, 2.1.3.1, 2.1.3.2 | read | `FILE_OBJECTID_BUFFER`, Type 1 (four GUIDs) and Type 2 (GUID plus 48 octets): both 64 octets |
| MS-FSCC 2.3.1 to 2.3.3, 2.3.17, 2.3.18, 2.3.25, 2.3.26, 2.3.63, 2.3.67, 2.3.77, 2.3.79, 2.3.83, 2.3.85, 2.3.87 | read | Object id, compression, sparse, zero data, zero on deallocation, recall |
| MS-FSCC 2.3.35, 2.3.36, 2.3.49, 2.3.51, 2.3.52 | read | Path name validity, pipe wait, allocated ranges |
| MS-FSCC 2.7, 2.7.1 | read | `FILE_NOTIFY_INFORMATION`; 2.7 only names MS-FSA 2.1.5.11 (not read) |
| MS-SMB2 2.2.35, 2.2.36 | read | The twelve `CompletionFilter` bits and `WATCH_TREE`; the response is an array of `FILE_NOTIFY_INFORMATION` |
| MS-RDPEFS 2.2.3.3.11, 2.2.3.4.11 | read | `WatchTree`, `CompletionFilter` "same meaning" as SMB2; the response `Buffer` MUST be empty after a close with no events |

- **The module.** `rdpdr::fsctl` (codes, `FsctlRequest`, `FsctlReply`, `FileObjectIdBuffer`, `AllocatedRange`) and
  `rdpdr::notify` (`filter`, `FileAction`, `FileNotifyInformation`), also re-exported from `rdpdr`. Typed: create or get, delete,
  get and set object id, set object id extended, get and set compression, set sparse, set zero data, set zero on
  deallocation, recall file, query allocated ranges, is pathname valid, pipe wait. The rest are in "The other structures" below.
- **Opaque octets stay.** `RequestBody::DeviceControl` is unchanged. `DriveBackend::fsctl` is a new method whose default hands
  the request's code and raw input to `device_control` and returns the answer as `FsctlReply::Raw`, so an existing backend
  sees what it saw before (an empty `FSCTL_SET_SPARSE` input is not rewritten to one octet).
- **Object id types cannot be told apart.** Both are 64 octets and 2.3.2 says the issuer cannot know the type, so
  `FileObjectIdBuffer` keeps the 48 octets after the object id whole and reads them as Type 1 or Type 2 on request.
- **Refusals (this crate's reading, unverified against a server).** A typed code whose input does not hold its structure
  (a compression state above 2, a negative offset, an odd-length name, a range whose end passes `i64::MAX`) is answered
  `STATUS_INVALID_PARAMETER` by the session before the backend runs; the text gives that status for some of these in the
  per-FSCTL error tables only. The reply decoder is stricter than the request decoder where the text is: a compression
  state is 0 or 2 (the request may also be 1), and a reply range has a length above 0.
- **Read-only drives** now serve `FSCTL_GET_OBJECT_ID`, `FSCTL_GET_COMPRESSION`, `FSCTL_QUERY_ALLOCATED_RANGES` and
  `FSCTL_IS_PATHNAME_VALID` (and the queries listed under "The other structures") and refuse every other code, typed or not, with `STATUS_ACCESS_DENIED` (this crate's
  classification of which codes cannot change the file; `FSCTL_CREATE_OR_GET_OBJECT_ID` can, because it creates the id).
- **Output size.** A reply longer than `OutputBufferLength` is `STATUS_BUFFER_TOO_SMALL` with an empty buffer, as before.
  2.3.52 describes `STATUS_BUFFER_OVERFLOW` with a partial list for allocated ranges; that is not modelled.
- **Notification filter.** `notify::filter_is_valid`: at least one of the twelve MS-SMB2 2.2.35 bits and none other. A notify
  request that fails it is answered `STATUS_INVALID_PARAMETER` without calling the backend (the text says the field "MUST be
  constructed using" those values and does not say what a peer does with another; **unverified**). The RDPEFS request has no
  `OutputBufferLength`, so none is applied.
- **Records.** `FileNotifyInformation::encode_buffer` writes `NextEntryOffset` as the padded record size (a multiple of 4), 0
  on the last, and pads every name, the last too ("MUST be padded to the next 4-byte boundary"). Names carry no terminator.
  `decode_buffer` requires an `Action` from the list (the text says it MUST be one of them), an even name length, a
  `NextEntryOffset` that is a multiple of 4 and covers its own record, a next record that exists, and at most `max` records;
  an unpadded last record is accepted. An empty buffer is no records (the close-cancel case).
- **Completing a notification.** `NotifyResult::Changes(records)` from the backend, and
  `Session::complete_notify_changes(device, completion, &records)`, encode the buffer; `complete_notify` still takes opaque
  octets and does not validate them. `CompletionBody::notify_changes(max)` reads a completion back.

### The other structures (2026-12-13)

Read through `openspecs_read`: MS-FSCC 2.1.1, 2.1.2.1 to 2.1.2.5, 2.1.7, 2.1.8, 2.3.5, 2.3.6, 2.3.11, 2.3.12,
2.3.12.1 to 2.3.12.4 (2.3.12.2.1 to 2.3.12.2.5 included), 2.3.15, 2.3.16, 2.3.21, 2.3.22, 2.3.27, 2.3.28, 2.3.31,
2.3.32, 2.3.32.1, 2.3.37 (with 2.3.37.1 to 2.3.37.3.2), 2.3.38, 2.3.47, 2.3.48, 2.3.61, 2.3.62 (with 2.3.62.1 to
2.3.62.3), 2.3.71, 2.3.72, 2.3.72.1, 2.3.81, 2.3.89, 2.3.90, 2.3.92, 2.3.93, product notes 25 and 56 to 61 in 6;
2.4.41.1 (SIDs are sent little-endian); MS-DTYP 2.4.2.2; MS-RDPEFS 2.2.1.4, 2.2.2.7.1, 2.2.3.3.5, 3.2.5.2.11.

- **Typed.** Reparse points (get, set, delete; symbolic link and mount point names), statistics, NTFS volume data,
  retrieval pointers, USN record V2 and V3 and close record, SIS copy, find files by SID, encryption, pipe
  transceive (the input has no structure). NFS and LX symlink reparse data stay octets: 2.1.2.1 says clients
  SHOULD treat them as opaque.
- **Link tracking stays `Other`.** 2.3.37 has an SMB and an SMB2 layout and nothing read says which a redirected
  device receives. `fsctl::RemoteLinkTracking` encodes and decodes both for a caller who knows.
- **Readings, unverified against a server.** `SizeOfCompleteStructure` is written as the total for all
  processors, as 2.3.12.1 says and works through, and is ignored when read. A USN reply is one record whose
  `RecordLength` is the buffer length. A zero `FileNameLength` in a find-by-SID reply is padding (product note
  25). Symbolic link and mount point names are written without terminators. An unpaired surrogate in a name is
  refused, though a file system can hold one.
- **Behaviour change.** A backend now gets `STATUS_INVALID_PARAMETER` answered for it when the input of one of
  these codes does not hold its structure; before, it saw the octets. Read-only drives now also pass get reparse
  point, statistics, NTFS volume data, retrieval pointers, read USN data and find files by SID to the backend.
- **Not defined by what was read.** MS-RDPEFS 2.2.1.4 gives no `MajorFunction` value and no layout for security,
  cleanup, flush or shutdown requests; only the `ioCode1` bits of 2.2.2.7.1 name them. They stay
  `RequestBody::Other`. `FSCTL_LMR_GET_LINK_TRACKING_INFORMATION` and `FSCTL_SET_SHORT_NAME_BEHAVIOR` have no
  number in MS-FSCC 2.3. MS-FSA 2.1.5.11 (which changes occur) is the backend's business.

## The server role

`rdpdr_server::Server` (sans-I/O; `src/rdpdr_server.rs`), written 2026-12-04 from MS-RDPEFS 3.1.1, 3.1.3, 3.1.4, 3.1.5.1,
3.1.5.2, 3.3.1 to 3.3.4, 3.3.5.1.1 to 3.3.5.1.9, 3.3.5.2.1, 3.3.5.2.2, 3.3.5.2.3, 3.3.5.2.6, 3.3.5.2.8, 3.3.5.2.9 and 2.2.2.2,
2.2.2.5, 2.2.2.6, 2.2.2.7.1 (the pages 3.3 and 3.3.5 have no text; 3.3.5.2.4 and the other request pages say only "processed
according to 3.1.5.1" and were not each read). The PDUs are the existing `rdpdr` ones; this adds the order and the data model.

- **State.** `Created`, then `start()` sends the Server Announce Request (`ServerPolicy::minor`, `client_id`), `AnnounceSent`,
  the Client Announce Reply, `AwaitName`, the Client Name Request, `AwaitCapabilities` (the capability request and the confirm
  are sent), the Client Core Capability Response, `Ready`. Any other PDU in a state is an `Err` and changes nothing.
- **Matching.** Outstanding requests are keyed by `(DeviceId, CompletionId)`, the pair 3.1.1 names. A completion that matches
  nothing is `Err(Invalid)` (3.1.5.2 "SHOULD terminate"); its body is read as the kind of request it answers.
- **What is checked on a completion** (this crate's reading of "malformed"; **unverified**): a read longer than asked, a control
  output longer than `OutputBufferLength`, a write count above the data sent, a set-information or set-volume length that
  differs from the request's (the client rule of 2.2.3.4.9 and 2.2.3.4.7 applied from the other side).
- **What is checked on a request.** A device that was announced and accepted; a `FileId` returned by a create (the server
  records it from the create completion, forgets it at the close completion whatever its status); the client's `ioCode1` bit
  for the function (2.2.2.7.1 calls the field "the supported I/O requests" and says the request is allowed if the bit is set);
  file system functions (volume, information, directory control, locks) only to file system devices (the text describes them
  "on a redirected file system device"; the choice is this crate's); no `RequestBody::Other`; no second read or second write on
  one file without the client's `ENABLE_ASYNCIO` (3.3.5.2.8, 3.3.5.2.9; the flag is read from the Client Core Capability
  Response, where 2.2.2.7.1 says it is present).
- **Ordering, unverified.** 3.1.3 sends the capability request and then the confirm after the Client Name Request; 3.3.5.1.6
  says the capability request goes out "immediately after" the Client Announce Reply. The two differ only if a client sends
  the reply alone first. This server follows 3.1.3. The capability exchange is started for a client with major version 1 and
  minor at least 5 (3.1.5.2); any other client gets the confirm only. The text says nothing for a client major below 1.
- **User Logged On, unverified.** 3.3.5.1.5 says it is sent only if the client set `RDPDR_USER_LOGGEDON_PDU` and right after
  the capability response; 3.3.5.1.7 says the bit must be not set and speaks of clients below minor 5. The server follows
  3.3.5.1.5: sent once, when the user has logged on and the exchange is complete, if the client allowed it. A client without
  the capability exchange is never sent it. `ServerPolicy::user_logged_on` says whether the user is already logged on;
  `Server::user_logged_on()` reports the event.
- **Devices.** One Server Device Announce Response per device (3.3.5.1.1, 3.3.5.1.9). A type outside the five of 2.2.1.3 gets
  `STATUS_NOT_SUPPORTED` (3.1.5.2); a type the policy does not accept the same (this crate's choice); a `PreferredDosName` that
  2.2.1.3 does not allow gets `STATUS_INVALID_PARAMETER` (this crate's choice). A `DeviceId` announced twice without a remove is
  `Err(Duplicate)` for the whole list, with nothing applied (3.3.5.2.1 says the protocol MUST be terminated, for file system
  devices; applied to every type here). A remove for an unknown id is ignored (3.3.5.2.2); a known one aborts its outstanding
  requests (`ServerEvent::Aborted`) and forgets its files. A remove is accepted without checking that the client set
  `RDPDR_DEVICE_REMOVE_PDUS`.
- **Capability request.** `ServerPolicy::capabilities`, by default the example of MS-RDPEFS 4.8 (the test checks the bytes against
  the dump). The confirm carries the server's minor version (2.2.2.6 lists the same five values as the announce) and the
  client's own id (3.3.5.1.3).
- **Time.** No clock. `send_request(now, ...)` stores the caller's tick; `poll_timeouts(now)` abandons requests older than
  `ServerPolicy::request_timeout` (default none: 3.1.5.2 says there are no timeouts) and remembers up to `max_abandoned` so a
  late completion is reported as `LateCompletion` (a late create still records the file, so the caller can close it) instead of
  an error. A clock that goes backwards expires nothing; the arithmetic saturates.
- **Bounds.** `ServerPolicy`: PDU size (both directions), devices, open files, outstanding requests, abandoned memory.
  Completion ids are drawn from a counter that skips ids in use or abandoned. Errors, not panics, for all peer input.
- **Printer PDUs.** `send_xps_mode` sends the Server Printer Set XPS Mode; cache PDUs arrive as `ServerEvent::PrinterCache`.
  No attempt is made to check that a printer was announced.
- **Not done.** Server-side builders for the smart card, printer and port device requests (the servers of MS-RDPESC, MS-RDPEPC
  and MS-RDPESP are other rows); the security requests (`IRP_MJ_QUERY_SECURITY`, `IRP_MJ_SET_SECURITY`) and the cleanup, flush
  and shutdown majors, which `RequestBody` does not model (no value or layout is published in MS-RDPEFS 2.2.1.4); a restart of the exchange on the same `Server` (make a new one);
  checking a client's `ClientId` for uniqueness (the caller supplies the server's); a live Windows client.
