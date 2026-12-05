# Notes: the server side of Plug and Play device redirection (`rdpepnp_server`)

Read through `openspecs_read` on 2026-12-04; no specification text is held here. The PDUs are `rdpepnp`'s. The module is a
`PnpServer` whose two kinds of `DvcServerHandler` run the two sub-protocols on a `DvcServerManager`: one control channel
(`PNPDR`) and one I/O channel (`FileRedirectorChannel`) per opened file. Built as a test peer for `rdpepnp::PnpClient`; no
production server is claimed (`PLAN.md`).

## What was read

| Source | Status | Facts confirmed |
| --- | --- | --- |
| MS-RDPEPNP 3.1.1, 3.1.3, 3.1.5 | read | The device list, the 24-bit request ids ("unique", reusable after the reply, a duplicate at the client SHOULD end the channel), the outstanding-request list, and that the dynamic channel must exist first; no common sequencing rules |
| MS-RDPEPNP 3.3.1, 3.3.3, 3.3.4 | read | Model and initialization are those of 3.1; no higher-layer events |
| MS-RDPEPNP 3.3.5.1.1.1 to 3.3.5.1.1.3 | read | The Server Version MUST be the first message on a new channel; the server MUST receive the Client Version before any meaningful exchange; the server SHOULD NOT accept device commands until a user logged on, and MUST send the Authenticated Client message when one does |
| MS-RDPEPNP 3.3.5.1.2.1, 3.3.5.1.2.2 | read | A remote device per description, keyed by the client device id; a description with `CustomFlag` 1 MAY be dropped silently; a duplicate id SHOULD end the control channel while the I/O channel goes on and the devices are removed when the session ends; a removal drops every reference |
| MS-RDPEPNP 3.3.5.2.1.1, 3.3.5.2.1.2 | read | The Server Capabilities Request MUST be the first message on each I/O channel; the reply MUST arrive before any other message; no I/O is processed before a version arrived |
| MS-RDPEPNP 3.3.5.2.2.1 to 3.3.5.2.2.10 | read | Create, read, write and IOControl requests carry a unique `RequestId`; I/O only after the create exchange; a reply is paired by its id; an `IOControl` reply with `cbBytesReadReturned` above `cbOut` MUST end the channel; at most one `IoCancel` per request and the request is completed only by its reply; a custom event is processed only at version 6 or later on both ends |
| MS-RDPEPNP 2.2.2.2.2, 2.2.2.3.4, 2.2.2.3.6 | read | The Capabilities Reply (`Version` 4 or 6), the Read Reply (`cbBytesRead`, `Data`) and the Write Reply (`cbBytesWritten`) |
| MS-RDPEPNP 4.1 to 4.4 | read in the `rdpepnp` pass | The dumps, which are the vectors of `tests/rdpepnp_server.rs` |
| MS-RDPEPNP 3.3.2, 3.3.6, 3.3.7 | not read | Timers and local events; 3.1 has none |

## What the text states and what it leaves unclear

- **Every request id in the dumps is 0.** Each message is answered before the next is sent, so "unique among the
  outstanding" and a counter that never reused ids both fit; the dumps are reproduced by allocating the lowest free id.
- **The cancel's own request id.** The 4.4 dump has the header word 0xFFFFFFFF (its unused octet is 0xFF); this crate
  writes the 24-bit id 0xFFFFFF and an unused octet of 0, and never allocates 0xFFFFFF to a request.
- **Version numbers.** The 4.1 dumps carry 1.6 on both sides; Appendix A says Windows sends 1.5 (`docs/notes/rdpepnp.md`).
  The server sends `PnpServerLimits::version` (default 1.6, the dump).
- **What the server does with a Read or Write Reply longer or larger than asked.** Only the `IOControl` case is stated.

## What is this crate's choice (not stated) - unverified against a live peer

- **Names.** `PnpServer`, `PnpServerLimits`, `PnpServerEvent`, `PnpOpen`. As on the client side the driver is shared by its
  handlers through `Rc<RefCell>`; requests are queued by methods of `PnpServer` and sent by
  `DvcServerManager::poll`.
- **The Authenticated Client message waits for the Client Version** as well as the user logging on (3.3.5.1.1.2: the Client
  Version is needed "before any meaningful exchange"). `PnpServer::user_logged_on` may be called before the control channel
  exists.
- **Protocol violations close the channel** (an event, then `close_requested`): a malformed message; a device addition or
  removal before the Client Version or the Authenticated Client message; a repeated Client Version; a server message from
  the client; a duplicate `ClientDeviceId`; a reply that no request was made for; a reply of the wrong kind; a read, write or
  `IOControl` reply larger than the request allowed (the `IOControl` rule is stated; the other two are this crate's reading).
- **After a duplicate id the devices stay and the I/O channels continue** (3.3.5.1.2.1). After any other close of the control
  channel the devices are forgotten, because the client announces them again on its next control channel (its devices go out
  again after the next Authenticated Client message, `docs/notes/rdpepnp.md`) and would otherwise be duplicates.
- **A removal ends the device's I/O channels**: they are closed at the next poll.
- **A failed `CreateFile` reply** (an `HRESULT` with the high bit set) is `FileFailed`, and the channel is closed: "abort the
  printer operation" in the text is read as ending the file.
- **One control channel at a time** (2.1): a second handler takes over the state; the manager creates what it is asked to.
- **Custom events** are delivered when the lower of the two versions is 6 or later and the file is open; otherwise they are
  ignored without an error (3.3.5.2.2.10).
- **`IOControl` sends no `DataOut`**: the 3.2.5.2.2.7 rule on the client makes a `DataOut` that differs from `cbOut` an error.
- **Bounds**: 64 devices, 64 I/O channels, 16 requests outstanding per channel, 1 MiB per I/O, 256 events.
- **Redaction.** `Debug` of an event prints lengths, not read data, control output or custom event data.

## Not modelled (rows in `ROADMAP.md`, `#[ignore]` stub)

- A live Windows peer: every reading above.
- Anything about what the I/O codes or the device data mean.
