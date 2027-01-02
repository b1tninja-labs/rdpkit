# Notes: smart card redirection (`scard`)

Read through `openspecs_read` on 2026-12-04; no specification text is held here. The module has four layers: the type
serialization headers of MS-RPCE, a small NDR reader and writer, the typed `Call` and `Return` enums for the IDL of
MS-RDPESC, and a sans-I/O `ScardClient` that hands each call to a caller-supplied `SmartCardBackend`. The crate does no
smart card I/O and links no PC/SC library.

## What was read

| Source | Status | Facts confirmed |
| --- | --- | --- |
| MS-RDPESC 1.3 | read | Each request is a call packet and a return packet; the call is an `IoControlCode` plus a structure encoded as MS-RPCE 2.2.6; the return is the encoded structure |
| MS-RDPESC 2.1, 2.2 | read | Carried over the device announcement of MS-RDPEFS; all structures encoded as MS-RPCE section 2, zero-initialised |
| MS-RDPESC 2.2.1.1 to 2.2.1.11 | read | `REDIR_SCARDCONTEXT` (`cbContext` 0 to 16 and a unique pointer), `REDIR_SCARDHANDLE`, `Connect_Common`, `LocateCards_ATRMask`, `ReaderState_Common_Call`, `ReaderStateA` and `W`, `SCardIO_Request` (extra bytes 0 to 1024), `ReadCache_Common`, `WriteCache_Common`, `ReaderState_Return` |
| MS-RDPESC 2.2.2.1 to 2.2.2.32 | read | Every call structure and its text. 2.2.2.6, 2.2.2.8, 2.2.2.10, 2.2.2.12, 2.2.2.14, 2.2.2.24, 2.2.2.26 and 2.2.2.28 (the `W` twins) were not opened: their layouts are the `A` page with `wchar_t` for `char`, which the IDL of Appendix A confirms |
| MS-RDPESC 2.2.3, 2.2.3.1 to 2.2.3.15 | read | Every return structure; with a non-zero `ReturnCode` every other field MUST be zero and is ignored on receipt |
| MS-RDPESC 2.2.4 to 2.2.8 | read | Card states, protocol identifier, access modes, reader state bits (`Count` and `State` halves), the `SCARD_*` return code table |
| MS-RDPESC 3.1.1, 3.1.3, 3.1.4 | read | The IOCTL table (function numbers 5 to 66, function 57 not used), the processing steps, drop of an invalid packet without reply, `IOStatus` on decode problems, `rgSCardContextList` |
| MS-RDPESC 3.1.4.1 to 3.1.4.5, 3.1.4.7, 3.1.4.9, 3.1.4.13, 3.1.4.21, 3.1.4.23, 3.1.4.27, 3.1.4.28, 3.1.4.30, 3.1.4.31, 3.1.4.33, 3.1.4.35, 3.1.4.37, 3.1.4.40 to 3.1.4.42, 3.1.4.46 to 3.1.4.48 | read | Each page is "perform the PC/SC call, put its result in the return"; they add no wire detail beyond 2.2. 3.1.4.4 (access started event waits for the resource manager), 3.1.4.31 (begin transaction blocks), 3.1.4.46 (release started event "not used") |
| MS-RDPESC 3.1.4.6, 3.1.4.8, 3.1.4.10 to 3.1.4.12, 3.1.4.14 to 3.1.4.20, 3.1.4.22, 3.1.4.24 to 3.1.4.26, 3.1.4.29, 3.1.4.32, 3.1.4.34, 3.1.4.36, 3.1.4.38, 3.1.4.39, 3.1.4.43 to 3.1.4.45 | not read | The `W` and sibling pages; the table in 3.1.4 gives their structures |
| MS-RDPESC 3.1.4.2, 3.1.4.23, 3.1.4.27, 3.1.4.31, 3.1.6, 2.2.2.11, 2.2.8 (SCARD_E_CANCELLED) | read again for the blocking calls | `GetStatusChange` waits "until an action occurs" for `INFINITE` (2.2.2.11) and 3.1.4.23 does not use the word "block"; `BeginTransaction` "MUST block until the request can be met" (3.1.4.31); `Cancel` "MUST instruct Smart Cards for Windows to cancel any outstanding calls by using the context" (3.1.4.27); `SCARD_E_CANCELLED` is "canceled by a Cancel request" (2.2.8); on termination `Cancel` is called on every context so the outstanding messages are processed, then each context is released (3.1.6) |
| MS-RDPESC 3.2.3, 3.2.5, 3.2.5.1, 3.2.5.2, 3.2.5.3.61 | read | Client (TS server) side: output buffer length SHOULD be 2048, `STATUS_BUFFER_TOO_SMALL` is retried with a doubled length, begin transaction ignores the disposition |
| MS-RDPESC 3.2.5.3.1 to 3.2.5.3.92 (other than .61) | not read | The sending and processing pages of the TS server side |
| MS-RDPESC 4.1 to 4.9, 4.11, 4.12, 4.15 | read | The examples. They are symbolic (field = value), not hex dumps |
| MS-RDPESC 4.10, 4.13, 4.14, 4.16 to 4.18 | not read | Begin and end transaction returns, disconnect return, release context call and return; their structures follow from the IOCTL table |
| MS-RDPESC 6 | read | The full IDL: `pointer_default(unique)`, every `range`, the `size_is` fields. The authority for the NDR layout |
| MS-RDPESC 5, 7, 8 | not read | Security, product behaviour, change tracking |
| MS-RPCE 2.2.6, 2.2.6.1 to 2.2.6.3 | read | Type serialization version 1: common header (`01`, `10`, length 8, filler `CC CC CC CC`), private header (`ObjectBufferLength` including padding, filler), 8-octet alignment, padding of the top-level constructed type to a multiple of 8 |
| MS-RPCE 2.2.4.9, 2.2.4.10, 2.2.4.14.2, 2.2.4.1.1, 3.1.1.5.3.3.1.2 | read | `unique` is the default pointer; `wchar_t` is an unsigned short and a wide string ends with two zero octets; a NULL unique pointer with a non-zero correlated count SHOULD be an invalid octet stream |
| MS-RPCE 2.2.5 (NDR64) and C706 chapter 14 (NDR 1.0 and 2.0) | not read | MS-RPCE 2.2.5 is NDR64, which this protocol does not use. C706 (alignment, conformant arrays, the deferral of pointees, referent ids) is not in any corpus the tools reach |
| MS-RDPEFS 2.2.1.4.5, 2.2.1.5.5, 2.2.2.9 | read | The device control request (`OutputBufferLength`, `InputBufferLength`, `IoControlCode`, 20 octets of padding, `InputBuffer`) and response (`OutputBufferLength`, `OutputBuffer`), and the device list announce |

## What the NDR layer does (derived from C706 14, not read from it)

The rules below are the author's knowledge of the NDR 2.0 transfer syntax applied to the IDL, written down so they can be
checked against a capture. They are **unverified** against a Windows peer; the hand-derived vectors in `tests/scard.rs`
agree with the encoder, which shows the code does what this list says, not that the list is what Windows does.

- Little-endian, 32-bit `unsigned long`, `long` as a 32-bit Boolean or code, structure alignment 4. The body starts at
  offset 0 after the 16 octets of headers, which is 8-aligned, so alignment is relative to the body.
- A `unique` pointer is a 32-bit referent id, zero for `NULL`. This crate writes `0x00020000`, `0x00020004`, ... in
  field order and accepts any non-zero id.
- **Deferral.** The pointees of every pointer in a top-level structure (nested structures included) follow the whole
  fixed part, in the order of the pointer fields. A pointee structure that has pointers of its own is followed by its
  own pointees before the next pointee (`pioRecvPci`).
- A conformant array behind a pointer is a 4-aligned 32-bit maximum count, then the elements. The maximum count MUST
  equal the field named by `size_is`; a difference is `Error::Invalid` (the strict consistency check of MS-RPCE 3.1.1.5.3).
- A `[string]` pointee is the maximum count, offset (zero) and actual count, then the characters with the terminating NUL.
  A string is cut at the first NUL on receipt.
- An array of `ReaderStateA` or `W` is the maximum count, then every element's fixed part (referent id, 48 octets), then
  every element's string.
- `pbAtr[32]`, `rgbAtr[36]` and `rgbMask[36]` are inline arrays with a separate used-length; unused octets are zero.
- `UUID` is a 16-octet structure of 4-octet alignment; the crate keeps the 16 octets as sent and does not interpret
  their byte order.

## What the text states and what it leaves unclear

- **Examples are symbolic.** 4.1 to 4.18 give field values, not octets, so no byte vector comes from the specification;
  `tests/scard.rs` lays them out by hand and says so.
- **4.4 prints `cReaders = 66`** for the field the structure calls `cBytes`. 66 octets is the 33 characters of the name,
  its NUL and the list terminator, so the test reads it as `cBytes`. **4.8** prints the handle's bytes twice; read once.
- **`GetStatusChange_Return` range.** The IDL gives `cReaders` `range(0,11)` in `GetStatusChange*_Call` and
  `range(0,10)` in the return (shared with `LocateCards_Return`). A call with eleven readers (the PnP notification entry
  of 2.2.7) would answer eleven. This crate accepts eleven in both directions. **Unverified.**
- **2.2.2.23 and 2.2.2.18 text.** 2.2.2.23 describes `cAtrs` as "the number of bytes in `rgAtrMasks`" and gives the context
  as "section 2.2.2.13"; the IDL and the range 0 to 1000 make it a count of masks and 2.2.1.1 the context. 2.2.2.18 says the
  `cbAtrLen` of the call is unused and the zero-length result puts the length in "`cbAtrLen`" and "`pbAtr`" of
  `Status_Return`, where the structure has `cBytes` and `mszReaderNames`; read as the multistring.
- **3.1.4.35 and 3.1.4.37** (`Transmit`, `Control`) say nothing about a zero `cbRecvLength` or `cbOutBufferSize`.
- **Function 57** (`SCARD_IOCTL_RELEASETARTEDEVENT`, 0x000900E4, the name has a typo in the specification) is "not used" and is
  refused like an unknown code.

## What is this crate's choice (not stated)

- **Names.** `Call`, `Return`, `ScardClient` and `SmartCardBackend`; one `Call` variant per structure, with the A and W
  forms joined by a `Charset` field, and the six single-string and three two-string calls joined by `StringOp` and
  `TwoStringOp`.
- **Character sets.** A strings are mapped octet to character (Latin-1) both ways; the text says only "ASCII" and a
  character above U+00FF cannot be sent in an A call. W strings are UTF-16LE and an unpaired surrogate is
  `Error::Invalid`. **Unverified** for octets above 0x7F.
- **Multistrings** end at the first empty string or at the end of the data; a missing final terminator is accepted. An empty
  list is two terminators. An empty string inside a list cannot be encoded.
- **Unknown, dropped and failed packets** (3.1.4). An `IoControlCode` outside the table, function 57 included, is
  `Err(Error::Unsupported)` from `handle_device_control`: "dropped without a reply", the caller sends no completion. An
  input that does not decode is `Ok((STATUS_UNSUCCESSFUL, empty))`, as step 4 and 5 ask. An input over `Policy::max_input`
  (1 MiB) is `STATUS_NO_MEMORY` (0xC0000017, which the text lists) and is not decoded.
- **Contexts.** Every call that carries a context or a handle is checked against `rgSCardContextList`; one that is not
  there is `SCARD_E_INVALID_HANDLE` and does not reach the backend. 3.1.4.2 and 3.1.4.3 say the context MUST exist for
  release and is-valid; applying it to every call, and the code, are this crate's reading. `Policy::max_contexts`
  (64) bounds the list; one more is `SCARD_E_NO_MEMORY`.
- **Buffer sizes.** The rules of 2.2.2.3, 2.2.2.4, 2.2.2.17, 2.2.2.18 and 2.2.2.21 (length only when the flag is TRUE or the
  length is zero, `SCARD_AUTOALLOCATE` is unbounded, a longer result is `SCARD_E_INSUFFICIENT_BUFFER`) are applied by the
  client, so the backend returns whole values. The same "may not exceed" rule is applied to `Transmit`, `Control` and
  `ReadCache` without the zero-length special case, and a `NULL` flag there returns the length only.
  `GetReaderIcon` has no length flag and is always returned whole.
- **Backend contract.** A backend that answers a different number of reader states than asked, an ATR over its range, a
  multistring over 65536 octets, a name with a NUL or an A name above U+00FF is answered `SCARD_F_INTERNAL_ERROR`.
- **Status ATR.** `Status_Return` holds 32 octets of ATR, `State_Return` 36.
- **Blocking calls (2026-12-04).** `handle_device_control` and `dispatch` stay synchronous and never ask the backend to defer.
  `handle_device_control_deferred` and `dispatch_deferred` call two new defaulted backend methods,
  `get_status_change_deferred` and `begin_transaction_deferred`, which answer `Blocking::Ready(result)` (the default, from
  the synchronous method) or `Blocking::Pending`. A pending call gets a `PendingToken`; `complete(token, Return)` encodes the
  caller's return structure (a structure of another call is `Error::Invalid` and the call stays pending; a status change
  with a number of readers other than asked is the client's own `SCARD_F_INTERNAL_ERROR`, as for a synchronous backend).
  The caller reports a timeout by completing with `SCARD_E_TIMEOUT`: the crate has no clock.
- **Cancel (reading, unverified).** The text states that `Cancel` instructs the resource manager to cancel outstanding calls
  and that `SCARD_E_CANCELLED` is the code for "canceled by a Cancel request". It does not state that the cancelled call is
  answered with that code in its own return structure; that is the reading here, and the cancelled call's response is the
  failure form of its structure (2.2.3) with `SCARD_E_CANCELLED`, sent with `STATUS_SUCCESS`. A `Cancel` whose backend call
  fails leaves the calls pending. A successful `ReleaseContext` ends the calls pending on its context the same way (this
  crate's choice: a call must not outlive its context). `terminate` is 3.1.6: `Cancel` on every context, the pending calls
  ended, every context released. `release_all` drops pending calls without an answer.
- **Bound.** `ScardClient::set_max_pending` (default 64, `DEFAULT_MAX_PENDING`): one more blocking call is
  `SCARD_E_NO_MEMORY` without reaching the backend. It is a setter, not a `Policy` field, so the existing struct literal of
  `Policy` still compiles.
- **Create, close and the device file (this crate's reading).** `ScardDevice` answers a create with a fresh `FileId` and
  `Information` 0 (the text gives the smart card no create rule; ports and printers use 0), caps open files at 16, and
  serves a device control whether or not a file is open: a Windows Server 2025 sends every call on `FileId` 1 and never
  creates a file on the device (`docs/notes/live-devices.md`; this used to be `STATUS_UNSUCCESSFUL`). A close completes the
  calls pending on the file with `STATUS_CANCELLED` first. A list call with the NULL-buffer flag is answered with the data,
  not the length only (same note).
- **Failure form.** A non-success `ReturnCode` is encoded with every other field zero whatever the `Return` holds
  (2.2.3), and decoded without reading past the code.
- **No clock, no random source, no I/O.** `AccessStartedEvent` sends four zero octets where the text says SHOULD be
  random; they are ignored on receipt.
- **Redaction.** `Bytes` prints a length. Context and handle tokens, ATRs, APDUs, attributes, cache data and the
  `CardIdentifier` are `Bytes`. Reader names and cache lookup names are shown.

## Wiring to `rdpdr` (for the owner of `src/rdpdr.rs`)

Done 2026-12-04: `scard::ScardDevice` implements `rdpdr::DeviceHandler`, and `rdpdr::Session::attach_device` serves it (see
`docs/notes/rdpdr.md`, "Attached devices"). A caller no longer writes the routing below; it is kept because it is the rule the
device applies. `rdpdr::DeviceAnnounce::smart_card` announces the device. For each `RequestBody::DeviceControl` on that device
id, the device calls `ScardClient::handle_device_control_deferred(io_control_code, &input)` (or `handle_device_control`):

- `Err(_)`: send nothing.
- `Ok((status, out))`: if `out.len() > output_buffer_length`, complete with `STATUS_BUFFER_TOO_SMALL` and an empty buffer
  (the server retries with a doubled length, 3.2.5.2); otherwise complete with `status` and `CompletionBody::DeviceControl(out)`.

The smart card capability set (`CAP_SMARTCARD_TYPE`) is claimed in the capability response when a smart card device is
attached and the server listed the set. The buffer rule applies to a deferred completion as well.

## The system backend (`tools/rdpkit-pcsc`, 2026-12-29)

`PcscBackend` implements `SmartCardBackend` over `pcsckit`, the portfolio's binding of `WinSCard` and `pcsc-lite`. It is a
member crate with its own workspace and not a feature of `rdpkit`: an optional path dependency on an unpublished crate would
stop `cargo publish`, and the library keeps its empty dependency graph. It expects a `pcsckit` checkout beside the `rdpkit`
one. What it forwards, what it refuses with `SCARD_E_UNSUPPORTED_FEATURE` and what it translates are listed in its crate
documentation.

- **Blocking calls.** `GetStatusChange` is asked first with a zero timeout; only a timeout then waits, on a thread with a
  context of its own, in slices of 250 ms so that a cancel that arrives before the thread is waiting is not lost.
  `BeginTransaction` waits on a thread and is answered at once if it returns within 100 ms. A `Cancel`, a release, a file
  close or a drop ends the wait; a transaction that is then granted is ended again.
- **One context per connection, one per wait.** `pcsc-lite` runs the calls on a context one at a time, so a waiting call
  must not share one.
- **One reader, several connections** (2026-12-29). The thread that makes the card calls is the one that reads
  `EndTransaction`, so while a connection of this backend holds or waits for a transaction on a reader, calls on its other
  connections to that reader, and `Connect` to it (2027-01-01), answer `SCARD_E_SHARING_VIOLATION` at once,
  `BeginTransaction` among them, and a `Disconnect` among them is carried out when the reader is free. This also means a
  server cannot make a second wait by cancelling and asking again; `MAX_WAITING` counts the threads still alive.
- **Another application's transaction** (measured 2027-01-01, `pcsc-lite` 2.3.3, `vpcd` with two slots, `fakecard`).
  While one application holds a transaction, another's `SCardConnect` (shared, exclusive, direct), `SCardReconnect`,
  `SCardStatus`, `SCardTransmit`, `SCardBeginTransaction` and `SCardDisconnect` with a reset did not return until the
  transaction ended: still blocked after 5 s each, `SCardConnect` after 40 s; an exclusive `Connect` then answered a
  sharing violation. `SCardGetAttrib`, `SCardSetAttrib`, `SCardControl`, `SCardEndTransaction`, a `Disconnect` that
  leaves the card, `SCardReleaseContext`, `SCardCancel`, `SCardListReaders` and `SCardGetStatusChange` returned at once,
  as did connect, transmit and transaction on the second reader, also with three `Connect` calls blocked. The holder
  ending its process, or the card leaving, released a blocked `Connect`. So the stall is per reader in the service, but
  the backend made these calls on the session thread, which serves every reader and connection of the session.
  PC/SC Part 5 3.2.5.2 says a transaction blocks other applications from the card; MS-RDPESC 3.1.4.31 that Begin
  Transaction must block until it can be met. Neither was read as saying what `Connect` does.
- **What the backend does about it** (2027-01-01, not on Windows). `Connect`, `Reconnect`, `Status`, `State`,
  `Transmit` and a resetting `Disconnect` run on a thread, and the session thread waits 2 s (`set_wait_limit`).
  `Status`, `State`, `Transmit` and shared `Reconnect` first take a transaction: the limit covers only that wait, and a
  call given up then is never made. `Connect` has no such step: a late connection is disconnected, leaving the card.
  While a given-up call still waits, further calls on its reader are refused at once. Costs: a thread and a transaction
  per card call, and a call fails that would have waited out a command of more than 2 s in another application's
  transaction. A reset or removed card lets no transaction start; the call is then made without one, and if another
  application's transaction holds it up, it is made late.
- **`SCardReconnect` under `pcsc-lite` 2.3.3** (observed 2027-01-01). To exclusive access it does not return while
  another connection to the card exists, transaction or not, even one of the same program: the backend refuses at once
  when the other is its own and limits the wait otherwise (a late success is turned back to shared). From exclusive to
  shared access it leaves the connection holding a transaction (one `SCardEndTransaction` succeeds where none was
  begun), and other applications' `Connect` blocks; the backend ends it.
- **A `Disconnect` while `BeginTransaction` waits** answers the pending call `SCARD_E_INVALID_HANDLE` at once; the
  connection closes in the service when the wait ends, since the wait cannot be interrupted.
- **The driver gets little by default** (2026-12-29). `Control` passes the feature list request and the codes that list
  names for PIN entry (PC/SC Part 10 2.3; tags 8, 9 and 19 left out), `SetAttrib` nothing; the owner can allow both.
- **Not forwarded, by choice** (2026-12-29): the calls that change this computer for a remote server, that is reader and
  reader group administration and `WriteCache`. The read-only calls that only `WinSCard` has are forwarded.
- **A `BeginTransaction` cannot be interrupted.** Its thread stays until the card is free.
- **Observed under `pcsc-lite` 2.3.3 with `vpcd` and `fakecard`** (2026-12-29, not stated by a header): a connected card
  with a protocol reports "negotiable" where the protocol's `SCARD_SPECIFICMODE` is meant; another connection to the card
  does not wake a status change, removing the card does; `SCardGetAttrib` refuses a buffer longer than 264 octets; the
  virtual reader serves `TAG_IFD_ATR` (0x0303) and not `SCARD_ATTR_ATR_STRING`.
- **Not run.** `WinSCard` with a card, any physical reader, and a Windows server using the backend. Which `WinSCard`
  calls wait for another application's transaction is not known here, and nothing is limited on Windows.

## Not modelled (rows in `ROADMAP.md`, `#[ignore]` stubs)

- A server's retry after `STATUS_BUFFER_TOO_SMALL` for a blocking call: the call was consumed when it was completed, and the
  retry is a new request.
- A comparison with octets captured from a Windows peer (`scard::windows_capture_vectors`). Until then every NDR detail
  above is a reading, not an observation.
- The protocol client role (a server that sends the calls): `Call::encode` and `Return::decode` exist and are tested,
  there is no state machine around them.
- The routing in `rdpdr` is done (rows `rdpdr::smart_card_calls_over_device_control` and
  `rdpdr::smart_card_blocking_calls_through_the_session`).
