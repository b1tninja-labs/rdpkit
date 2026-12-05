# Notes: the server side of the XPS print channels (`rdpexps_server`)

Read through `openspecs_read` on 2026-12-04; no specification text is held here. The PDUs are `rdpexps`'s. The module is
an `XpsServer` whose `DvcServerHandler`s run the Printer Ticket interface (`TSVCTKT`) and the Printer Driver interface
(`XPSRD`) on a `DvcServerManager`, one channel per printer. Built as a test peer for `rdpexps::XpsClient`; no production
server is claimed (`PLAN.md`). The printing subsystem is the caller's: the server sends the requests the caller asks for
and reports the responses.

## What was read

| Source | Status | Facts confirmed |
| --- | --- | --- |
| MS-RDPEXPS 3.1.1, 3.1.3 | read | `ClientPrinterId` is the `DeviceId` of the `RDPDR` announce; an `InterfaceId` is valid when issued (or 0) and not released; a `MessageId` is unique within its interface and reusable after the reply; a `FunctionId` is meaningful only within its interface; no initialization of its own |
| MS-RDPEXPS 3.1.5.1 | read | An invalid `InterfaceId` or `MessageId` (a reply that matches no request, a reply twice) SHOULD drop the connection; an invalid `FunctionId` is answered with the header-only failure; a payload that does not parse MUST drop the connection |
| MS-RDPEXPS 3.1.5.2.1.1, 3.1.5.2.1.2 | read | The server MUST NOT send an interface query; one from the client is answered with the failure form of the response |
| MS-RDPEXPS 3.1.5.2.2.1, 3.1.5.2.2.2 | read | An interface release is one way; after it any packet with the `InterfaceId` is a failure case that SHOULD end the connection |
| MS-RDPEXPS 3.3.1, 3.3.3, 3.3.4, 3.3.6, 3.3.7 | read | Model and initialization are those of 3.1; no events, timers or local events |
| MS-RDPEXPS 3.3.5.1.1.1 to 3.3.5.1.1.4 | read | Get Supported Versions is sent whenever a document is printed, with the `DeviceId` as `ClientPrinterId`; Bind Printer passes the printing subsystem's version; the responses are passed back, an error propagated |
| MS-RDPEXPS 3.3.5.1.2.1 to 3.3.5.1.2.12 | read | The six ticket calls are sent for the printing subsystem with its documents unchanged; a null flag in a response means a null document |
| MS-RDPEXPS 3.3.5.2.1.1, 3.3.5.2.1.2 | read | Initialize Printer is sent when the virtual driver is initialized; success in its response means the driver is initialized |
| MS-RDPEXPS 3.3.5.2.2.1 to 3.3.5.2.2.10 | read | Get All Dev Caps is sent immediately after initialization; the `cbProvided`, `InputBufferSize` and `OutputDevModeSizeProvided` fields bound the responses; a failure `Result` is propagated |
| MS-RDPEXPS 3.3.5.2.3.1.1 to 3.3.5.2.3.1.6, 3.3.5.2.3.2.1 to 3.3.5.2.3.2.6, 3.3.5.2.3.3, 3.3.5.2.3.4 | read | The asynchronous printer and document property dialogs: the callback requests are acknowledged "immediately", the cancel requests, and the move request which MUST follow the document dialog's response |
| MS-RDPEXPS 3.3.2, 2.1 | not read | Timers of the server (3.1 has none); the transport page was read in the client pass |
| MS-RDPEXPS 4 | read in the `rdpexps` pass | The sequences, which are the vectors of `tests/rdpexps_server.rs` |

## What the text states and what it leaves unclear

- **Every `MessageId` in section 4 is 0.** Each message is answered before the next is sent; the dumps are reproduced
  by allocating the lowest free id of the interface.
- **A response has no `FunctionId`** (2.2.1), so a message cannot be told from a request by its shape: the server calls a
  message a response when its `InterfaceId` and `MessageId` match an outstanding request, and a request otherwise (an interface
  query, a release or a callback of the client). A client request that happens to reuse an outstanding id on interface 0 would
  be misread; the client sends none on that interface in the sequences.
- **The text does not say what a server MUST do before the initialization.** 3.3.5.2.1.1 and 3.3.5.2.2.1 say Initialize Printer
  starts the driver and Get All Dev Caps follows "immediately after"; nothing forbids another request first.
- **3.3.5.2.3.3** says the move request MUST be sent right after the document dialog's response; the module does not send it
  by itself (the caller does, with the position of its window).

## What is this crate's choice (not stated) - unverified against a live peer

- **Order** (`XpsServerLimits::strict_order`, on by default): a driver channel's first request is Initialize Printer, once,
  and the others wait for its successful response; a ticket channel's Bind Printer is once, Get Supported Versions needs
  nothing, and the other ticket calls wait for a successful Bind Printer response. This is the reading the client side takes
  (`docs/notes/rdpexps.md`). A failed initialization leaves the channel not ready, and Initialize Printer cannot be repeated.
  The switch lets a lab tool send out of order.
- **What a server sends on a channel** is the requests of that channel's interface only; an interface query, a release (use
  `release`), a callback request and the other interface's request are `NotAServerRequest`.
- **Callbacks.** The `Callback` field of an asynchronous dialog request is registered when the request is queued (0 and an
  id in use are refused, `new_callback_id` gives the lowest free one); the client's callback request on it is reported and
  acknowledged with the header and a `Reserved` of 0 (the octets of the dump: `01000000 00000000 00000000`); the client's
  release removes the interface; a release the server sends removes it too. A message on an interface that was not issued, or
  was released, ends the channel; so does a callback request on interface 0.
- **A release of interface 0 ends the channel**, as on the client side: the text does not say what it would mean.
- **A header-only reply to a request is the "not supported" form** (`Response::Unsupported`); a header-only message that
  matches no request is a protocol violation.
- **Protocol errors** are events and then `close_requested`: a message below a header, one over `max_message`, an unissued
  interface, a response that does not parse, a request of the client that does not parse, a server request arriving from
  the client.
- **Several channels per printer** are allowed up to `max_channels`; the handler constructors refuse past it.
- **Bounds**: 16 channels, 32 requests outstanding per channel, 8 callback interfaces per channel, 256 events, 16 MiB per
  message.
- **Redaction.** `Request` and `Response` already print names and sizes; the events of this module print through them.

## Not modelled (rows in `ROADMAP.md`, `#[ignore]` stub)

- A live Windows peer: every reading above.
- The printing subsystem itself, the XPS data (which travels on `RDPDR`, `rdpepc_server`), and the window handle of
  MS-RDPERP (`hServerWindow` is carried opaque).
