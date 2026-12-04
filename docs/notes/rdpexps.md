# Notes: XPS print virtual channel (`rdpexps`)

Read through `openspecs_read` on 2026-12-04; no specification text is held here. The module holds the PDUs of the Printer
Ticket and Printer Driver interfaces of MS-RDPEXPS and a sans-I/O client driver over `dvc_manager` that calls a
caller-supplied `XpsBackend`. The crate runs no printer driver; XML documents and `DEVMODE` blobs are opaque.

Document check: MS-RDPEXPS is in the store. Its only recorded change in the latest release (section 7) is the addition of
Windows Server 2025 to Appendix A; the store carries no version number.

## What was read

| Source | Status | Facts confirmed |
| --- | --- | --- |
| MS-RDPEXPS 2.1, 2.2.1 | read | Channels `TSVCTKT` (ticket) and `XPSRD` (driver); the header: `InterfaceId`, `MessageId`, and `FunctionId` in requests only; the function ids per interface |
| MS-RDPEXPS 2.2.2.1.1, 2.2.2.1.2, 2.2.2.2 | read | Query Interface request and response (an absent `NewInterfaceId` means unsupported), Interface Release (one way) |
| MS-RDPEXPS 2.2.3.1.1 to 2.2.3.2.12 | read | The eight ticket requests and their responses |
| MS-RDPEXPS 2.2.4.1.1 to 2.2.4.3.2.8 | read | Initialize Printer, the device capability, devmode and adjustment messages, and both asynchronous property dialogs with their callback requests, cancels and the move request |
| MS-RDPEXPS 2.2.5, 2.2.6, 2.2.7 | read | `XML_DOCUMENT`, `TSDEVICE_CAPABILITIES` (`numBytes2` equals `numBytes`), `TSPRINTER_PROPERTY` (type and size agree) |
| MS-RDPEXPS 3.1.1, 3.1.3, 3.1.5.1, 3.1.5.2.1.2, 3.1.5.2.2.2 | read | Interface and message id rules, the validity rules of a header (drop the connection; an unknown function is answered with the header-only failure), the query failure form, release |
| MS-RDPEXPS 3.2.1, 3.2.3, 3.2.5.1.1.1, 3.2.5.2.1.1, 3.2.5.2.1.3, 3.2.5.3.1.1, 3.2.5.3.3.1.1, 3.2.5.3.3.1.3, 3.2.5.3.3.1.5 | read | Client rules: find the printer by `ClientPrinterId`, Bind Printer binds the channel, Initialize Printer opens the driver, the printer dialog request, its callback, its cancel |
| MS-RDPEXPS 4 (including the continuation) | read | The sequences: printer setup, document properties dialog, printer properties dialog, both cancelled, printing a document; the vectors |
| MS-RDPEXPS 1.3.x, 1.4 to 1.9, 3.1.2, 3.1.4, 3.1.6, 3.1.7, 3.2.2, 3.2.4, 3.2.6, 3.2.7, the other 3.2.5.x leaf pages, 5 | not read | The narrative pages (the parents of 1.3.2 return no text in the store), the trivial pages, the "processing" and "sending" pages whose layouts are in 2.2, and security |
| MS-RDPEXPS 3.3 (server) | not read | The server role is not built |

## What the text states and what it leaves unclear

- **A response has no `FunctionId`** (2.2.1: "present only in request packets"): a response is the 8-octet header and its
  payload. The failure form is the header alone.
- **The `is_null_flag` bit rows are a layout artefact.** The tables place the flag in bits 0 to 7 and the following field in
  bits 8 to 31 of one row; the 83-octet dump of 4 (8) settles that the flag is one octet and the string follows at once, with
  no padding. The flag is 0 for present, 1 for absent; other values are an error.
- **A `PrintTicket` and `Capabilities` field is an `XML_DOCUMENT`**: `cbXMLSize` and the octets; the size, not a NUL, ends it.
- **The 4 annotation of `OutputDevModeSize`** says 0x100000, the octets `00 00 01 00` are 0x00010000. The octets are used
  in the vectors. The Async Document Properties dump calls the two fields after it `NumCallbacks` and `Callback` where the
  table says `Reserved` (MUST be 1) and `Callback`; same octets. `Reserved` is carried as sent and not enforced on receipt.
- **Several dumps are cut** ("skipped"): the large `TSDEVICE_CAPABILITIES` response, the devmode and XML bodies. The tests
  rebuild the stated fields and sizes and say so; the first three capability entries are the dump's own.
- **The callback requests are sent by the client**, with the `Callback` field of the dialog request as their `InterfaceId`,
  `FunctionId` 0x100 and a `MessageId` the client chooses (0 in every dump). The server answers with the header and a
  `Reserved` field of 0 (the "Result = S_OK" annotation of one dump shows the same octets). The client then sends an Interface
  Release for the callback interface (the end of every dialog sequence in 4).

## What is this crate's choice (not stated) - unverified against a live server

- **Order.** The driver channel's first message must be Initialize Printer (2.2.4.1.1) - anything else, or a second one,
  closes the channel. On the ticket channel Get Supported Versions needs no bind; Bind Printer binds; the other ticket
  calls before it get the header-only failure (the text says only that subsequent calls "implicitly refer to the same printer").
- **A `ClientPrinterId` the client does not have** (not registered with `XpsClient::add_printer`) gets a response with
  `E_INVALIDARG` and no binding.
- **An unknown `FunctionId`** gets the header-only failure and the channel stays open (3.1.5.1); a payload that does not parse,
  an `InterfaceId` that was not issued, a message shorter than a header, or one over `XpsLimits::max_message` closes the channel.
- **Releasing the default interface** (`InterfaceId` 0) closes the channel: the text does not say what it would mean.
- **A Query Interface Request** is answered with the failure form; this client issues no interface on request (3.2.5.1.1.1).
- **Callback interface ids** are taken from the dialog requests: 0, a repeated one, or one past
  `XpsLimits::max_interfaces` is answered `E_INVALIDARG` without calling the backend; the interface is registered only when
  the backend's response `Result` is a success HRESULT. A callback request is built with `finish_printer_props` and
  `finish_doc_props` (the devmode may not exceed the request's `OutputDevModeSize`); the acknowledgement must carry the
  message id of the request sent, and is answered with the Interface Release; a server Interface Release of a callback
  interface just removes it.
- **A cancel request** reaches the backend like any request; the dialog's callback request is still sent when the caller calls
  `finish_*` (the cancelled sequences in 4 show the client calling back with `ReturnValue` 2 or 1).
- **What the backend may return** is checked where the text says MUST: the response kind must be the request's; a convert
  devmode output at most `cbProvided` and `cbNeeded` at least the output; a device capability output at most
  `InputBufferSize`; a document properties output at most `OutputDevModeSizeProvided` when `ReturnValue` is 0. A response that
  breaks them is replaced by the header-only failure and reported as `Event::BackendError`.
- **Bounds**: `XpsLimits` - channels 16, callback interfaces 8 per channel, message 16 MiB, events 256.
- **Redaction.** `Debug` of requests, responses and properties prints names and sizes, not the documents.

## Not modelled (rows in `ROADMAP.md`, `#[ignore]` stub)

- A live Windows server; the server role of MS-RDPEXPS 3.3.
- Rendering and spooling of the XPS data itself, which travels on `RDPDR` (`rdpepc`); the DEVMODE, print ticket and capability
  documents are the caller's.
