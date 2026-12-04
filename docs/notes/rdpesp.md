# Notes: serial and parallel port redirection (`rdpesp`)

Read through `openspecs_read` on 2026-12-04; no specification text is held here. MS-RDPESP adds no PDU: the port
requests and responses are MS-RDPEFS device I/O messages (`rdpdr`). The module holds the port device announce, the table of
`IoControlCode` values, and a sans-I/O client over a caller-supplied `PortBackend`. The crate opens no port.

Document check: MS-RDPESP is in the store. Its only recorded change in the latest release (section 7) is the addition of
Windows Server 2025 to Appendix A; the store carries no version number.

## What was read

| Source | Status | Facts confirmed |
| --- | --- | --- |
| MS-RDPESP 1.3.2, 1.7 | read | The extension runs after `RDPDR` initialization and takes its versioning from it |
| MS-RDPESP 2.2.1, 2.2.2.1, 2.2.2.2 | read | No data types of its own; the announce (`RDPDR_DTYP_SERIAL` or `_PARALLEL`, `DeviceDataLength` 0, no naming convention enforced, no Device List Remove); the create request (`PathLength` 0, parameters opaque) |
| MS-RDPESP 2.2.2.6 | read | The 49 `IoControlCode` values; the buffers are "as defined in [MSFT-WDDK] and [MSDN-PORTS]" |
| MS-RDPESP 3.1.1, 3.2.5.1.1 to 3.2.5.1.7, 3.2.5.1.9, 3.2.5.1.11 | read | Client rules: announce, create (FileId, `Information` 0), close (cancel pending operations), read (`Offset` ignored when non-zero, partial result allowed, not longer than asked), write (`Offset` ignored), device control, the responses |
| MS-RDPESP 4.1 to 4.4 | read | The dumps: COM2 and LPT1 announce, a create request, the create response, a read, a write, a `GET_BAUD_RATE` control and the responses, a close |
| MS-RDPESP 5.1, 6 | read | No security considerations of its own; Appendix A note 2: the IOCTL contents "are opaque to the protocol", Windows singles out critical IOCTLs and passes the rest to the client-side driver |
| MS-RDPESP 2.2.2.3 to 2.2.2.5, 2.2.2.7 to 2.2.2.11, 3.2.5.1.8, 3.2.5.1.10 | not read | These pages only point at MS-RDPEFS layouts (read in the `rdpdr` pass); the close and write response texts are covered by the 4.4 dumps |
| MS-RDPESP 3.3 (server) | not read | The server role is not built |
| [MSFT-WDDK], [MSDN-PORTS], [MSDN-Ntddser], [MSDN-Ntddpar], [MSDN-IoCtlCodes] | not in the store | The structures behind the IOCTLs (`SERIAL_TIMEOUTS` and the rest) are not defined here, and the `CTL_CODE` bit layout is not used by the code |

## What the text states and what it leaves unclear

- **The IOCTL buffers are opaque to MS-RDPESP.** The module therefore defines no structure for them. The one buffer the text
  shows (4.4: `IOCTL_SERIAL_GET_BAUD_RATE`, `OutputBufferLength` 4, the answer `80 25 00 00`, 9600) is a test vector.
  A typed layer is an open row and needs the driver headers read from a source `primarysource` has.
- **The 4.3 and 4.4 response dumps do not match their requests or their own annotations.** The create response octets carry
  `DeviceId` 2 and `CompletionId` 0 where the annotation says 1 and 1; the read, control and close responses carry `DeviceId`
  2 (the write response 1) and `CompletionId` 0. The requests use device 1 or 2 and `FileId` 2. The octets are followed:
  the tests replay each exchange against a client whose `DeviceId` is the one in the octets and open twice to get `FileId` 2.
- **The 4.1 annotation of the printer entry** shows `04 00 00` for `DeviceType`; the dump has four octets.
- **The write request dump is cut** ("..."): the 520 data octets are synthesised with the first octets of the dump.

## What is this crate's choice (not stated) - unverified against a live server

- **Unlisted `IoControlCode` values are refused by default** with `STATUS_INVALID_DEVICE_REQUEST`, as are serial codes on a
  parallel port and the reverse, without reaching the backend. The text says Windows passes the others to the driver
  (Appendix A note 2); the crate sits where untrusted server input meets a real port, so `PortLimits::allow_unlisted_ioctls`
  turns the pass-through on. The status is this crate's.
- **FileId.** Allocated from 1, skipping ids in use; `Information` is 0 (3.2.5.1.7). A request with an unknown `FileId`, or
  any function the port protocol does not use, is `STATUS_UNSUCCESSFUL` (MS-RDPEFS 3.1.5.2).
- **Output length.** A control answer longer than `OutputBufferLength`, or a read answer longer than `Length`, is a backend
  bug and is answered `STATUS_UNSUCCESSFUL` (3.2.5.1.9: the length MUST NOT exceed the request); `handle_device_control`
  returns `Err(TooLong)` for the same. A read larger than `PortLimits::max_read` is served as a partial read.
- **Pending operations.** A read or a device control (`IOCTL_SERIAL_WAIT_ON_MASK` is the usual one) may be left pending by
  the backend (`Reply::Pending`); the caller finishes it with `PortClient::complete`. A close answers each pending operation
  on the file with `STATUS_CANCELLED` before the close response (3.2.5.1.3: the client MUST cancel pending IO). Writes are
  never pending. Bounded by `PortLimits::max_pending`; a repeated `CompletionId` is not held twice.
- **`handle_device_control(ioctl, in_data)`** has no request around it: it uses the first open file (file 0 when none is open)
  and `PortLimits::max_control_output` as the output cap; `handle_device_control_bounded` takes the request's
  `OutputBufferLength`.
- **Test-only derivation.** The test of the table checks that serial codes carry 0x001B and parallel codes 0x0016 in their high
  half, which the table shows; it does not read that as the `CTL_CODE` device type.
- **Bounds**: `PortLimits` - open files 4, pending 16, read and write 1 MiB, control input and output 64 KiB.
- **Names.** `PortClient`, `PortBackend`, `Reply`, `Handled`; no `Rdpesp*` prefix.

## Not modelled (rows in `ROADMAP.md`, `#[ignore]` stubs)

- Typed `SERIAL_*`, `PAR_*` and IEEE 1284 buffers, and any handling of what the buffers mean (baud rate state and so on).
- A live Windows server; the server role of MS-RDPESP 3.3.
- The `ROADMAP.md` row `rdpdr::port_device_data_and_io` (written before this module) is closed by the attach wiring of
  2026-12-04: `PortDevice` (a `PortClient` with the name it is announced under) implements `rdpdr::DeviceHandler`, so
  `rdpdr::Session::attach_device` announces the port, serves its requests and finishes a read or control left `Pending` with
  `Session::complete_request` and `DeferredResult::Data` (`docs/notes/rdpdr.md`, "Attached devices"). A request the client
  answered with no completion is the held one; a close returns the cancelled completions first, as before. `close_all` ends
  every open file (cancelling what is pending) without answers when the device is removed or the sequence restarts. The
  remove PDU is queued for a port as for any device although MS-RDPESP 2.2.2.1 says it is not supported for ports
  (unresolved, see the rdpdr note).
