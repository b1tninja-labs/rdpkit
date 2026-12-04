# Notes: Plug and Play device redirection (`rdpepnp`)

Read through `openspecs_read` on 2026-12-04; no specification text is held here. The module holds the PDUs of both
sub-protocols of MS-RDPEPNP and a sans-I/O client driver over `dvc_manager` that calls a caller-supplied `PnpBackend`.
The crate touches no device.

Document check: MS-RDPEPNP is in the store. Its only recorded change in the latest release (section 7) is the addition of
Windows Server 2025 to Appendix A; the store carries no version number.

## What was read

| Source | Status | Facts confirmed |
| --- | --- | --- |
| MS-RDPEPNP 1.3, 1.3.1, 1.3.2, 2.1 | read | Two sub-protocols; dynamic channels `PNPDR` (one active instance, the control channel) and `FileRedirectorChannel` (one connection per CreateFile) |
| MS-RDPEPNP 2.2.1.1 to 2.2.1.3.2 (with 2.2.1.3.1.1) | read | `Size` and `PacketId` header; Version (one layout for both directions), Authenticated Client (no payload), Device Addition with `PNP_DEVICE_DESCRIPTION`, Device Removal |
| MS-RDPEPNP 2.2.2.1.1 to 2.2.2.3.10 | read | Request and reply headers (24-bit `RequestId`), Capabilities, CreateFile, Read, Write, IOControl, Specific IoCancel, and the replies and the Custom Event |
| MS-RDPEPNP 3.1.1, 3.1.3, 3.1.5, 3.2.1, 3.2.3 | read | Device list, request ids (a duplicate: the client SHOULD terminate the channel), the channel must exist first |
| MS-RDPEPNP 3.2.5.1.1.1 to 3.2.5.1.2.2, 3.2.5.2.1.1, 3.2.5.2.1.2, 3.2.5.2.2.1, 3.2.5.2.2.3, 3.2.5.2.2.5, 3.2.5.2.2.7, 3.2.5.2.2.9, 3.2.5.2.2.10 | read | Client rules: Server Version first, no device message before the Authenticated Client, Capabilities first on each I/O channel, I/O only after CreateFile, the `DataOut` size rule, cancel, custom events at version 6 |
| MS-RDPEPNP 4.1 to 4.4 | read | The dumps: both version messages, the authenticated client, a device addition and removal, the capabilities pair, and CreateFile, read, write, IOControl, cancel and custom event with their replies |
| MS-RDPEPNP 6 | read | Appendix A notes: Windows sends 1.5 and not 1.6 (notes 2 to 5), `ContainerId` and `DeviceCaps` are absent in Vista and Server 2008 (6 to 8), duplicate ids are ignored by Windows (11, 12) |
| MS-RDPEPNP 1.4 to 1.9, 3.1.2, 3.1.4, 3.1.6, 3.1.7, 3.2.2, 3.2.4, 3.2.5.2.2.2, 3.2.5.2.2.4, 3.2.5.2.2.6, 3.2.5.2.2.8, 3.2.6, 3.2.7, 5 | not read | Overview, trivial pages, the "sending a reply" pages (the layouts are in 2.2) and security |
| MS-RDPEPNP 3.3 (server) | not read | The server role is not built |

## What the text states and what it leaves unclear

- **`RequestId` and the unused octet.** The header table puts the `RequestId` in bits 0 to 23 and the unused octet in 24 to 31
  of the first word, little-endian, so the id is the low three octets. The dump annotations list the unused octet first, but
  the custom event dump (`00 00 00 01 ...`) shows the packet type in the last octet of the word, which agrees with the table.
  `idToCancel` is the opposite: bits 8 to 31, the unused octet in bits 0 to 7 (table and the 4.4 dump agree).
- **`DataSize` of a `PNP_DEVICE_DESCRIPTION`** is the number of octets after the `DataSize` field (4.2: `DataSize` 0x56, 0x5E
  octets after the count; the table says "the size of the structure"). This is read from the dump and is how the optional
  `ContainerId` and `DeviceCaps` are delimited on decode. **Unverified** for a description that carries them: no dump has one.
- **The trailing unused octet** of Write and IOControl requests and of Read and IOControl replies is present in every dump
  (0x20 in the write request, 0 elsewhere). The decoders make it optional and ignore it; the encoders write 0. The IOControl
  request dump has no `DataOut` although `cbOut` is 8: the `DataOut` size is the octets after `DataIn`, less the unused octet
  (3.2.5.2.2.7), and a non-empty `DataOut` of another size than `cbOut` is answered `ERROR_INSUFFICIENT_BUFFER`.
- **Version numbers.** The 4.1 dumps carry 1.6, Appendix A says Windows sends 1.5. The I/O versions are 4 and 6 (2.2.2.2).
  `PnpLimits::version` defaults to the dump (1, 6); nothing in the text says what a server does with another value.
- **The Server Version capabilities bit** (dynamic addition) is not consulted: devices are announced after the Authenticated
  Client message whatever the server said. The text does not say what a server without the bit does.

## What is this crate's choice (not stated) - unverified against a live server

- **HRESULTs of refusals** (the text expects "no specific HRESULT values", 2.2.2.3.2): an unknown device in CreateFile is
  `HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)` (0x80070002; MS-ERREF 2.2 for the code, 2.1.2 for the macro); a backend error
  passes through; an answer longer than allowed, a write claiming more than it got, or a pending bound is `E_FAIL`
  (MS-ERREF 2.1.1); a write over `PnpLimits::max_io` is `E_INVALIDARG`; a cancelled pending request is answered
  `HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED)` (995).
- **Protocol violations close the dynamic channel** (they are `Event::ProtocolError`s): a malformed or unknown-function
  request (2.2.2.1.1 says terminate), a request before the capabilities exchange or before a successful CreateFile, a second
  CreateFile or capabilities request on a channel, a duplicate `RequestId` while the first is pending (3.1.1), and on the
  control channel an Authenticated Client before a Server Version, a repeated one, or a client-to-server message from the server.
- **One `PNPDR` channel at a time** (2.1): a second is refused. When it closes the devices are announced again after the next
  Authenticated Client message.
- **Several I/O channels per device** are allowed (one per CreateFile); each is bounded by `PnpLimits::max_channels`.
- **Version used on an I/O channel** is the lower of the server's and `PnpLimits::io_version`; custom events need version 6 on
  both ends (2.2.2.3.10) and `send_custom_event` refuses otherwise.
- **Pending I/O.** A backend may answer a read or an IOControl with `Reply::Pending` and finish it later with
  `PnpClient::complete`; a Specific IoCancel for a pending request answers it as aborted (3.2.5.2.2.9: the reply MUST still be
  sent), and one for nothing pending is ignored.
- **A device removed with files open** closes them through the backend and ends their channels.
- **`DeviceCaps` without `ContainerId`** cannot be encoded (the table shows them in that order); the decoder reads them in that
  order too. `CustomFlag` values are not checked.
- **Bounds**: `PnpLimits` - devices 64, I/O channels 64, pending per channel 16, read or output 1 MiB, events 256.
- **Redaction.** `Debug` of requests, replies and descriptions prints lengths, not data.

## Not modelled (rows in `ROADMAP.md`, `#[ignore]` stub)

- A live Windows server; the server role of MS-RDPEPNP 3.3.
- Any interpretation of the I/O codes or of the device data: they are the device driver's.
