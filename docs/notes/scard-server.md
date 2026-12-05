# Notes: the call-sending side of smart card redirection (`scard_server`)

Read through `openspecs_read` on 2026-12-04; no specification text is held here. MS-RDPESC calls the receiving side of
a call the "protocol server" (the RDP client, `scard::ScardClient`) and the sending side the "protocol client" (the TS
server, section 3.2). This module is the second one: it turns a typed `scard::Call` into a device control request on
the smart card device of `rdpdr_server::Server`, pairs the completion with its call and decodes the typed `Return`. The
call and return structures, the NDR layer and the IOCTL table are `scard`'s; nothing is encoded twice. Built as a test
peer for the crate's own client; no production server is claimed (`PLAN.md`).

## What was read

| Source | Status | Facts confirmed |
| --- | --- | --- |
| MS-RDPESC 3.2.1, 3.2.3, 3.2.4 | read | The state is `dwDeviceId` and `rgOutstandingMessages` (call packets without a return); both set at the device announce, the list empty; no higher-layer events |
| MS-RDPESC 3.2.5.1 | read | A call is a device I/O control message on `dwDeviceId`, the call packet follows the IOCTL rules, the structure is encoded as MS-RPCE 2.2.6, the output buffer length SHOULD be 2,048 |
| MS-RDPESC 3.2.5.2 | read | On `STATUS_BUFFER_TOO_SMALL` the message SHOULD be retransmitted with the previous buffer length doubled; on zero the IOCTL-specific reply processing MUST be done; otherwise the call is a failure and the error MUST be propagated |
| MS-RDPESC 3.2.5.3.1 to 3.2.5.3.4, .41, .42, .45 to .48, .51, .53, .55, .56, .59 to .62, .65, .66, .69 to .75, .77, .79, .80, .83, .84, .87 to .89, .91 | read | One pattern: "`IoControlCode` MUST be set to X; the call MUST be initialized as 2.2.2.n; the `OutputBuffer` MUST be decoded as the return of 2.2.3.m". Return shapes: `Long_Return` for release, cancel, begin transaction, set attribute, access started event and write cache; `GetStatusChange_Return` for `LocateCardsByATR`; `Status_Return` and `State_Return` as named |
| MS-RDPESC 3.2.5.3.73 | read | `ScardAccessStartedEvent_Call` "MUST NOT be encoded and MUST be sent as is" (four octets); its return is `Long_Return` |
| MS-RDPESC 3.2.6, 3.2.7 | read | No timer events and no other local events |
| MS-RDPESC 3.2.5 | no text | The parent page has no text in the store; its children are the pages above |
| MS-RDPESC 3.2.5.3.5 to .40, .43, .44, .49, .50, .52, .54, .57, .58, .63, .64, .67, .68, .76, .78, .81, .82, .85, .86, .90, .92 | not read | The sending and processing pages that remain. The ones read show one pattern; the structure of each is in the IOCTL table of 3.1.4 and the IDL of Appendix A, which `docs/notes/scard.md` records as read. A reading that a page differs from the pattern would show up as a failing vector, not as a silent difference |
| MS-RDPEFS 2.2.1.4.5, 2.2.1.5.5, 3.3.5.2.x | read in the `rdpdr` passes | The device control request and its completion; the checks `rdpdr_server::Server` applies to a request |

## What the text states and what it leaves unclear

- **The titles of three pages do not match their text.** 3.2.5.3.69 and .71 are titled "GetReaderCapabilities" and
  "SetReaderCapabilities" and say `SCARD_IOCTL_GETATTRIB` and `SCARD_IOCTL_SETATTRIB`; 3.2.5.3.73 is titled
  "WaitForResourceManager" and says `SCARD_IOCTL_ACCESSSTARTEDEVENT`. The text, which agrees with the IOCTL table, is
  followed. 3.2.5.3.17 and .19 are both "ForgetReaderGroup (ASCII)" (one is the Unicode call).
- **The text says nothing about contexts and handles on the sending side.** The state of 3.2.1 is the device id and the
  outstanding calls only.
- **"Doubling" has no stated end.** A client that answers `STATUS_BUFFER_TOO_SMALL` for ever would be retried for ever.

## What is this crate's choice (not stated) - unverified against a live peer

- **Names.** `ScardServer`, `ScardServerPolicy`, `ScardEvent`, `ScardRequest`; typed constructors for the common calls in
  `scard_server::calls` (`SCARD_AUTOALLOCATE` where the client allocates, 2.2.2.3, 2.2.2.4, 2.2.2.17, 2.2.2.18, 2.2.2.21).
  Every `Call` variant can be built directly; `tests/scard_server.rs` builds one for each of the 47 IOCTLs.
- **The device file.** A create request on the device with every field zero and an empty path (the specification gives
  the smart card no create rule); the `FileId` of the completion is used for the control requests, and the close request
  ends the file. `docs/notes/scard.md` records the client side of the same reading and its open point (whether a server
  sends control requests on a file it did not create).
- **Contexts and handles.** The contexts that `EstablishContext` returns and the handles that `Connect` returns are held;
  a successful `ReleaseContext` drops the context and the handles under it, a successful `Disconnect` its handle. A call
  naming a context or handle that is not held is `UnknownContext` or `UnknownHandle` before anything is sent, unless
  `ScardServerPolicy::strict_handles` is off (a lab tool sending a bad token on purpose, answered by the failure form).
  A failed return changes nothing. The file closing does not forget them: they belong to the client's resource manager.
- **The retransmission** is sent by `on_event`; the pure layer (`on_completion`) reports it and sends nothing. The bound is
  `ScardServerPolicy::max_output_buffer` (8 MiB, above the 4 MiB the icon of `GetReaderIcon` may take); past it the call is
  `ScardEvent::Failed` with `STATUS_BUFFER_TOO_SMALL`. A retransmission the channel refuses is reported the same way.
- **Timeouts.** A request the caller's timeout gave up on is remembered (bounded), so that its late completion is still
  decoded and a late `EstablishContext` or `Connect` still grants its context or handle; it is reported as
  `ScardEvent::Late`.
- **Termination.** `Server::terminate` aborts every request with `AbortReason::ChannelClosed`; the first such abort for the
  device (or `ScardServer::terminate`) ends every outstanding call and the file. Contexts and handles are kept.
- **Bounds** (the text states none): 64 calls outstanding, 64 contexts, 256 handles. A refusal sends nothing and records
  nothing.
- **Redaction.** `Call` and `Return` print lengths for every token and buffer (`scard`); `ScardRequest` and the server
  print lengths; no card data reaches a log.

## Not modelled (rows in `ROADMAP.md`, `#[ignore]` stub)

- A live Windows peer: every reading above, and the NDR octets of `docs/notes/scard.md`, stay unverified.
- A smart card device announced by the client but opened by this module more than once at a time (one file at a time).
