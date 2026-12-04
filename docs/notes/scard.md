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
- **No asynchrony.** The trait is synchronous. `GetStatusChange` with a timeout and `BeginTransaction`, which the real
  resource manager blocks, are answered when the backend returns; a deferred completion and the `Cancel` that ends it
  with `SCARD_E_CANCELLED` are an open row.
- **Failure form.** A non-success `ReturnCode` is encoded with every other field zero whatever the `Return` holds
  (2.2.3), and decoded without reading past the code.
- **No clock, no random source, no I/O.** `AccessStartedEvent` sends four zero octets where the text says SHOULD be
  random; they are ignored on receipt.
- **Redaction.** `Bytes` prints a length. Context and handle tokens, ATRs, APDUs, attributes, cache data and the
  `CardIdentifier` are `Bytes`. Reader names and cache lookup names are shown.

## Wiring to `rdpdr` (for the owner of `src/rdpdr.rs`)

`rdpdr::DeviceAnnounce::smart_card` announces the device. For each `RequestBody::DeviceControl` on that device id,
call `ScardClient::handle_device_control(io_control_code, &input)`:

- `Err(_)`: send nothing.
- `Ok((status, out))`: if `out.len() > output_buffer_length`, complete with `STATUS_BUFFER_TOO_SMALL` and an empty buffer
  (the server retries with a doubled length, 3.2.5.2); otherwise complete with `status` and `CompletionBody::DeviceControl(out)`.

The smart card capability set (`CAP_SMARTCARD_TYPE`) is already part of `rdpdr`'s capability exchange.

## Not modelled (rows in `ROADMAP.md`, `#[ignore]` stubs)

- Asynchronous completion of blocking calls and `Cancel` (`scard::blocking_calls_complete_asynchronously`).
- A comparison with octets captured from a Windows peer (`scard::windows_capture_vectors`). Until then every NDR detail
  above is a reading, not an observation.
- The protocol client role (a server that sends the calls): `Call::encode` and `Return::decode` exist and are tested,
  there is no state machine around them.
- The routing in `rdpdr` (the existing row `rdpdr::smart_card_calls_over_device_control`).
