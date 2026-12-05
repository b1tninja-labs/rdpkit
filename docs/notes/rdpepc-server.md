# Notes: the server side of printer redirection (`rdpepc_server`)

Read through `openspecs_read` on 2026-12-04; no specification text is held here. MS-RDPEPC adds no PDU of its own to
the I/O path: a print job is an `IRP_MJ_CREATE`, a run of `IRP_MJ_WRITE` and an `IRP_MJ_CLOSE` on the printer device of
the `RDPDR` channel. The module is a `PrinterServer` over `rdpdr_server::Server`: it learns the printers from their
announcements, runs the jobs and builds the Set XPS Mode and cache PDUs. Built as a test peer for
`rdpepc::PrinterClient`; no production server is claimed (`PLAN.md`).

## What was read

| Source | Status | Facts confirmed |
| --- | --- | --- |
| MS-RDPEPC 3.3.1, 3.3.3, 3.3.4 | read | Data model and initialization are those of 3.1.1 and 3.1.3; the events that make the server send a message |
| MS-RDPEPC 3.3.5.1.1 | read | The server creates a printer queue per announced printer; it MUST use the cached configuration of the announce; it MAY use the XPS pseudo driver for the XPS flag and the `PrinterName` for the queue name |
| MS-RDPEPC 3.3.5.1.2 | read | For an XPS-capable printer the server MAY send XPS; if it does it MUST send the Set XPS Mode before any data in a write request |
| MS-RDPEPC 3.3.5.1.3 to 3.3.5.1.6 | read | The four cache PDUs go to the client when a user installs, reconfigures, deletes or renames the queue |
| MS-RDPEPC 3.3.5.1.7 to 3.3.5.1.9 | read | The create request MUST precede any data; the close request MUST be sent when the application is done; a job can be spread over many writes and a write MUST be sent only after the create response |
| MS-RDPEPC 3.3.5.1.10 to 3.3.5.1.12 | read | A failed create fails the printer operation; the close response is ignored after validation by MS-RDPEFS 3.1.5.2; the amount written is inspected and the next packet is sent |
| MS-RDPEPC 4.1.2 to 4.1.9 | read | The dumps: Set XPS Mode, the four cache PDUs, and the create, close and write requests (the write dump is cut after the header; its `Length` is 0x10000) |
| MS-RDPEPC 3.3.2, 3.3.6, 3.3.7, 4.1.10 to 4.1.12 | not read | Timers (none in 3.1.2), local events and the response dumps (the client pass compared those) |
| MS-RDPEPC 2.2.2.1, 2.2.2.7 to 2.2.2.12, 3.1.1 | read in the `rdpepc` pass | The announce data, the request and response layouts and the cache model |

## What the text states and what it leaves unclear

- **The create dump has values the text calls unused.** 2.2.2.7 says every field but the header is unused and
  `PathLength` is 0; the 4.1.7 dump carries `DesiredAccess` 0x0012019F, `SharedAccess` 3, a disposition of 1 and
  `CreateOptions` 0x40 (its annotation prints 0x00000004 for the same octets). The module sends the dump's octets.
- **The dumps have `FileId` 0 and `CompletionId` 0.** A live exchange has neither; `tests/rdpepc_server.rs` zeroes those
  fields before comparing, and says so.
- **The direction of the cache PDUs.** 3.3.5.1.3 to 3.3.5.1.6 have the server send them and 3.2.5.1.3 to 3.2.5.1.6 have the
  client process them; `rdpdr_server::Server` nevertheless accepts one from the client and reports it as
  `ServerEvent::PrinterCache` (a reading in the older module, not edited here). This module only builds them.
- **What a server does with a short write.** 3.3.5.1.12 says the amount is inspected and the next packet sent; it does not
  say what happens to the part that was not taken.

## What is this crate's choice (not stated) - unverified against a live peer

- **Names.** `PrinterServer`, `PrinterServerPolicy`, `PrinterEvent`, `JobId` (the server's handle, not a wire value).
- **A short write sends the rest.** The tail of the packet goes out again; a write that took nothing ends the queue
  (`JobWriteFailed` with status success) so a client that never takes data cannot be retried for ever. A failed write drops
  the queue too.
- **Writes wait for the create response.** Data given before it is queued (bounded) and starts when it arrives; one request
  is outstanding per job (MS-RDPEFS 3.3.5.2.9 would need `ENABLE_ASYNCIO` for more).
- **Cut size.** A piece of data is cut at `PrinterServerPolicy::max_write` (64 KiB, the size of the 4.1.9 dump).
- **`close_job` waits for the data**: it is refused with `JobBusy` while a write is outstanding or data is queued, and with
  `NotOpen` before the create response; a closing job takes no more data.
- **XPS.** `open_job(.., xps: true)` needs the printer's `XPSFORMAT` flag and sends the Set XPS Mode PDU first, once per
  printer; the PDU's `Flags` field is 0 (4.1.2 prints 0x7FFA5BF8; the text calls it unused).
- **Several jobs per printer** are allowed up to `max_jobs`; each is its own file. The text describes one job and states
  no limit.
- **A printer whose announce does not parse** is reported (`PrinterInvalid`) and not tracked.
- **Removal and termination.** A removed printer ends its jobs with `JobAborted`; so does `Server::terminate`
  (`PrinterServer::terminate`), and a caller's timeout ends the job (`JobTimedOut`). A late completion is ignored.
- **Bounds**: 64 printers, 16 jobs, 64 MiB queued per job.
- **Redaction.** No print data is printed anywhere; `PrinterAnnounce` prints lengths.

## Not modelled (rows in `ROADMAP.md`, `#[ignore]` stub)

- A live Windows server: every reading above.
- Keeping the printer cache the server sent, and the user-interface events that make a real server send the cache PDUs.
