# Notes: the server side of serial and parallel port redirection (`rdpesp_server`)

Read through `openspecs_read` on 2026-12-04; no specification text is held here. MS-RDPESP adds no PDU: the server's
create, close, read, write and device control requests are MS-RDPEFS device I/O requests on a port device. The module is
a `PortServer` over `rdpdr_server::Server`: the ports are learned from the announcements, each request is checked and
sent, and each completion is paired with its request and reported. Built as a test peer for `rdpesp::PortDevice`; no
production server is claimed (`PLAN.md`).

## What was read

| Source | Status | Facts confirmed |
| --- | --- | --- |
| MS-RDPESP 3.3.1 | read | The abstract data model is that of 3.1.1 |
| MS-RDPESP 3.3.5.1.1 | read | After a Client Device List Announce the server MUST create a pseudo port device per announced device and MUST keep the `DeviceId` association |
| MS-RDPESP 3.3.5.1.2 to 3.3.5.1.6 | read | The server sends a create, close, write, read and device control request when an application does the same on the pseudo port; a create passes "all the create parameters" of the application |
| MS-RDPESP 3.3.5.1.7 | read | The server MUST keep the association between the `FileId` the client returned and the application's handle, and SHOULD send later I/O with that `FileId` |
| MS-RDPESP 3.3.5.1.8 to 3.3.5.1.11 | read | The results of the close, write, read and device control responses are forwarded to the application |
| MS-RDPESP 2.2.2.6 | read | The 49 `IoControlCode` values; the buffers are "as defined in [MSFT-WDDK] and [MSDN-PORTS]" |
| MS-RDPESP 4.2, 4.4 | read | The create request dump (`DesiredAccess` 0x00100080, `SharedAccess` 7, disposition 1, `CreateOptions` 0x60, `PathLength` 0) and the read, write, device control and close request and response dumps |
| MS-RDPESP 3.3.2 to 3.3.4, 3.3.6, 3.3.7 | not read | Timers, initialization and local events of the server (3.1 has none) |
| [MSFT-WDDK], [MSDN-PORTS] | not in the store | The structures behind the control codes |

## What the text states and what it leaves unclear

- **The buffers of the control codes are not in the specification.** So a typed reply exists for one code only:
  `IOCTL_SERIAL_GET_BAUD_RATE`, whose dump in 4.4 is four octets, `80 25 00 00`, 9600 baud
  (`typed_control_reply`). Everything else is opaque octets. A typed layer needs the driver headers read from a source
  `primarysource` has.
- **The 4.2 and 4.4 dumps do not agree on the ids** (`docs/notes/rdpesp.md`: the requests use `DeviceId` 1 or 2 and `FileId`
  2, the responses 2 and 1); `tests/rdpesp_server.rs` sets the id fields of each request to the dump's before comparing.
- **The 4.4 write dump is cut** after the header and the first octets of data; the test sends 520 octets and checks the
  header and the length.

## What is this crate's choice (not stated) - unverified against a live peer

- **Names.** `PortServer`, `PortServerPolicy`, `PortEvent`, `PortOp`, `PortInfo`, `TypedControl`.
- **Control codes are checked** against the table of 2.2.2.6 and the kind of the port (a serial code on a parallel port is
  refused) unless `PortServerPolicy::allow_unlisted_ioctls`; the client side makes the same refusal with
  `STATUS_INVALID_DEVICE_REQUEST`. The text of 3.3.5.1.6 states no rule for the server.
- **Files.** A file is open from the create response to the close response whatever the close said; a request on a file
  that is not open is `NotOpen` before anything is sent. At most `max_open` files per port, counting creates in flight.
- **The offset** of a read and a write is 0: the client ignores it (3.2.5.1.4, 3.2.5.1.5).
- **The create** uses the values of the dump of 4.2 and an empty path (2.2.2.2: `PathLength` 0); `open_with` takes the
  application's parameters and clears the path.
- **A failed completion** is forwarded with its status and the kind of request (`PortEvent::Failed`); a body of the wrong
  kind for a successful completion is reported as failed with `STATUS_UNSUCCESSFUL`.
- **Pending requests** are the client's business: a read or `IOCTL_SERIAL_WAIT_ON_MASK` held by the client stays
  outstanding until the client completes it, and a close makes the client answer it with `STATUS_CANCELLED` first
  (3.2.5.1.3). `rdpdr_server::Server` allows one read and one write per file unless the client set `ENABLE_ASYNCIO`.
- **Removal.** The client queues a Device List Remove for a port although 2.2.2.1 says ports are not removed
  (`docs/notes/rdpesp.md`); the server forgets the port, its files and its requests.
- **Bounds**: 4 files per port, 16 requests outstanding, 1 MiB per read and write, 64 KiB of control input and output.
- **Redaction.** `Debug` of an event prints lengths, never the octets of a read, a write or a control reply.

## Not modelled (rows in `ROADMAP.md`, `#[ignore]` stub)

- Typed `SERIAL_*`, `PAR_*` and IEEE 1284 buffers.
- A live Windows server.
