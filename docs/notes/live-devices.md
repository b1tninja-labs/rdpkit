# Live run of the printer, smart card, serial and parallel port and Plug and Play drivers against Windows Server 2025

2026-12-05, one guest of its own (a differencing-disk copy of the lab's Windows Server 2025 evaluation image, TLS 1.3,
CredSSP version 6, the local Administrator account, no policy changed: `fDisableCpm`, `fDisableCcm`, `fDisableLPT` all 0 as
installed), `tools/rdpconnect` with the new opt-in flags `--printer`, `--smartcard`, `--smartcard-atr`, `--serial`,
`--parallel`, `--pnp` and `--device-trace` (backends in `tools/rdpconnect/src/devices.rs`: fakes that touch no hardware).
Triggers ran inside the RDP session (session 2) through the guest agent and `CreateProcessAsUser`. Octets below are from
`--device-trace` (control buffers of the device control requests, which carry no secret) and the guest's own view. Print
data, serial write data and APDU contents were counted, never kept.

As on the drive run (`docs/notes/live-channels.md`), the server started `RDPDR` only when `RDPSND` was requested too (a run
with the devices alone got no server message on `RDPDR`; with `--audio` it did).

## What the server did, and what changed

### 1. Smart card calls arrive on a file nobody created (change)

`ScardDevice` answered a device control on a `FileId` it had not handed out with `STATUS_UNSUCCESSFUL` (a chosen reading,
`docs/notes/scard.md`). The server sends every call on `FileId` 1 (and `CompletionId` 0, 1 or 2) and never sends an
`IRP_MJ_CREATE` to the smart card device: the first run answered the first `SCARD_IOCTL_ACCESSSTARTEDEVENT` with
`0xC0000001`, and four of them in a row. A device control is now served whether or not a file exists. A create and a close
are still answered as before (the run saw neither on the smart card device). Test:
`rdpdr::smart_card_calls_over_device_control` (the not-open and the after-close request are now served), mutation-checked
with the old guard put back.

### 2. A length query is answered with the data (change)

MS-RDPESC 2.2.2.4 says that with `fmszReadersIsNULL` set "only the length of the data will be returned" and 2.2.3.4 shows
`msz` as a unique pointer, so the client answered with `cBytes` and a NULL pointer (`Output::LengthOnly`). The server's
`SCardListReaders` and `SCardListReaderGroups` with a NULL buffer failed with 0x6F7 (`RPC_X_NULL_REF_POINTER`) on both
calls, with `cchReaders` 0 in the request. Answering with the whole multistring (and `cBytes` of its length) made both
succeed with the right length (22 characters for `rdpkit Fake Reader 0`'s 44 octets and for the group list). The
request seen: `fmszReadersIsNULL` 1, `cchReaders` 0, a four-octet empty group multistring. `cchReaders` is ignored in that
case, as the text says. The other length-only cases of the library (the `cchReaders` 0 case with `fmszReadersIsNULL` clear,
which the text defines as success with a NULL `msz`, `Status`, `Transmit`, `GetAttrib`, ...) were not exercised and stay as
read. Test: `scard::client_dispatches_to_the_backend` (changed expectation) and
`scard::windows_server_2025_capture_vectors`; mutation-checked.

### 3. `IOCTL_SERIAL_GET_CHARS` and `IOCTL_SERIAL_SET_CHARS` are the other way round (change)

The table of MS-RDPESP 2.2.2.6 names 0x001B0058 `IOCTL_SERIAL_SET_CHARS` and 0x001B005C `IOCTL_SERIAL_GET_CHARS`. The server
sent 0x001B0058 with `OutputBufferLength` 6 and no input (a get, repeatedly, at every open) and 0x001B005C with
`InputBufferLength` 6 holding `1a 00 00 1a 11 13` (the six octets of `SERIAL_CHARS`, the usual defaults) as input (a set).
The names in `rdpesp::ioctl` and the table follow the server; the values did not change. The other 8 codes the server sent
with buffers agree with their names (get with an output buffer and no input, set the reverse):
`GET_BAUD_RATE` (out 4), `GET_LINE_CONTROL` (out 3), `GET_HANDFLOW` (out 16), `GET_TIMEOUTS` (out 20),
`SET_BAUD_RATE` (in 4), `SET_LINE_CONTROL` (in 3), `SET_HANDFLOW` (in 16), `SET_TIMEOUTS` (in 20), `SET_WAIT_MASK` (in 4),
`SET_QUEUE_SIZE` (in 8), `WAIT_ON_MASK` (out 4). Test: `rdpesp::the_serial_chars_codes_are_the_ones_windows_sends`,
`second_reader_9::rdpesp_ioctl_values_match_2_2_2_6` (its transcription now says so); mutation-checked.

## What was verified (no change needed)

**RDPDR with devices.** The Server Core Capability Request carried the general, printer, port, drive and smart card sets
(types 1 to 5, versions 2, 1, 1, 2, 1 in the trace); the client answered with the sets of the devices it has. The server
accepted every announced device with `STATUS_SUCCESS` (printer id 2, smart card 3, serial 4, parallel 5) in one
Client Device List Announce. With no drive, `RDPDR` ran with a `ReadOnlyDir` backend that was never asked for anything.

**Printer** (`--printer rdpkitq --printer-driver "Microsoft IPP Class Driver"`, flags 0, Unicode names, `PRN1`, no cache
data). The driver name has to be one installed on the server: the guest has `Microsoft IPP Class Driver`,
`Microsoft Virtual Print Class Driver`, `Universal Print Class Driver` and the enhanced Point and Print driver; it has no
`Microsoft Print To PDF` and no `Microsoft XPS Document Writer` (not tried as names). The server created the queue
`rdpkitq (redirected 2)` (`Get-Printer`: driver `Microsoft IPP Class Driver`, port `TS001`, status Normal; the port's
description is `RDPKIT:  PRN1:# 2`). `"text" | Out-Printer` produced one job: `IRP_MJ_CREATE`, one `IRP_MJ_WRITE` of 48 009
octets (47 953 of data, a PDF by its first octets, not XPS) and `IRP_MJ_CLOSE`, all answered `STATUS_SUCCESS`. A Printer
Cache Data PDU of 19 132 octets (`PAKID_PRN_CACHE_DATA`) arrived after the announce and was applied by the library
(`PrinterCacheChanged`). Not tried: the XPS flag, several printers, a default printer, `Set XPS Mode`.

**Smart card** (`--smartcard`, one reader `rdpkit Fake Reader 0`). Calls seen, all in `SCARD_IOCTL_*` (W forms):
`ACCESSSTARTEDEVENT` (four input octets, a different value each time: `d9f57712`, `02000000`, `49f4fffd`, `10361327`; the
library ignores them), `ESTABLISHCONTEXT` (scopes 0 and 2, 24 octets in), `RELEASECONTEXT`, `ISVALIDCONTEXT`,
`LISTREADERSW` (group `SCard$AllReaders` and `SCard$DefaultReaders`, `SCARD_AUTOALLOCATE`; the empty group list), `LISTREADERGROUPSW`,
`GETSTATUSCHANGEW` (one reader with `dwCurrentState` 0 and an infinite timeout, or two readers: the reader and the
pseudo-reader `\\?PnP?\Notification`, held pending by the backend), and with a card: `CONNECTW` (shared, protocols 3,
answered T=1), `BEGINTRANSACTION`, `TRANSMIT` (APDUs of 5, 14 and 16 octets, answered `6D 00`), `ENDTRANSACTION`, `DISCONNECT`.
Every reply was accepted: `certutil -scinfo` listed the reader and `SCARD_STATE_EMPTY` / "No card" without a card, and with
the ATR `3B8F8001804F0CA0000003060300030000000068` it printed the state `SCARD_STATE_PRESENT`, "The card is available for
use" and the ATR octets, then asked for the card type's provider (an error of the server's own, no card database).
`Get-PnpDevice` showed `rdpkit Fake Reader 0` (`SWD\SCDEVICEENUM\2_RDPKIT_FAKE_READER_0`, status OK) as a smart card
reader device. The requests and the replies that the server accepted are in `scard::windows_server_2025_capture_vectors`
(EstablishContext, two ListReaders requests, the ListReaders and EstablishContext replies, AccessStartedEvent). This is a
capture of one server's requests, 5 of the 47 calls (plus those listed above whose octets were not compared), so the
roadmap row stays open. One `GetStatusChange` request with a NULL reader name pointer (the PowerShell test's marshalling
fault) was refused with `STATUS_UNSUCCESSFUL` by the library; what a real client does with such a request was not
established.

**Serial and parallel ports** (`--serial`, `--parallel`; `COM1`, `LPT1`). The server made the ports visible to the session as
`QueryDosDevice("COM1")` = `\Device\RdpDrPort\;COM1:2\tsclient\COM1` and `LPT1` the same, and created printer ports `TS034`
(`RDPKIT:  COM1:# 2`) and `TS033` (`RDPKIT:  LPT1:# 2`). `System.IO.Ports.SerialPort` opened `COM1` (three opens: the
runtime's own probe and ours), set 19200 baud, wrote 6 octets (an `IRP_MJ_WRITE` answered with length 6) and read one octet
(an `IRP_MJ_READ` of length 1, which the fake left pending: the read's timeouts, `SET_TIMEOUTS` `ffffffff ffffffff dc050000
00000000 dc050000`, are the driver's job and the fake does not implement them, so the read ended when the port closed and
`SerialPort.Close` reported "An unexpected network error occurred"). Control codes seen, with their buffers: see 3 above,
and `SET_RTS`/`CLR_RTS`, `SET_DTR`/`CLR_DTR` (no buffer), `GET_MODEMSTATUS` (out 4), `GET_PROPERTIES` (out 64),
`SET_WAIT_MASK` (`fb010000`), `WAIT_ON_MASK` (out 4, held pending), `SET_QUEUE_SIZE` (`00100000 00080000`). The fake answered
every get with zero octets (9600 baud: `80250000`) and `mode` printed `COM1` with 9600 baud, no parity, data bits 0 (the
zero line control), 1 stop bit. No parallel I/O was tried (`\\.\LPT1` could not be opened by .NET: "Could not find file").

## Not settled

- **Plug and Play** (`--pnp`): `PNPDR` and `FileRedirectorChannel` were registered on `drdynvc` and one made-up device was
  added (`USB\VID_1209&PID_0001`, the Windows Portable Devices interface GUID, unverified values). In 100 s sessions the
  server created 13 other dynamic channels (graphics, input, geometry, video, display control, `AUDIO_PLAYBACK_DVC`, `ECHO`,
  `TextInput_ServerToClientDVC`, ...) and never `PNPDR`. The trigger is not in MS-RDPEPNP (1.5 says only that it runs on an
  established dynamic channel transport); a policy (`fDisablePNPRedir` under the Terminal Services policy key) or a flag of
  the Client Core Data may be needed, neither tried. Every row about `rdpepnp` against a live server stays open.
- The server-side printer rows (XPS, several printers, cache persistence), a card with several readers, `Transmit` with real
  responses, `Control`, `GetAttrib`, `Cancel` and a blocking `GetStatusChange` that completes, serial reads with the driver's
  timeouts, `IOCTL_SERIAL_PURGE` and the status calls, parallel I/O and the parallel `IOCTL_PAR_*` codes (the server sent none
  in these runs).
- Other Windows versions, and whether the server's `RDPDR` start depends on `RDPSND` (`docs/notes/live-channels.md`).

## Tool changes

`tools/rdpconnect/src/devices.rs` (new): `DeviceOptions`, the fake backends, `DeviceReport`, the `device:`, `device_call:`,
`device_pending:`, `printer:` and `pnp:` lines of `summary.txt`, and `device-trace.txt`. Small edits in `channels.rs` (options,
report, the `RDPDR` session built with devices attached, a send tap, the event hooks, the Plug and Play pump), `cli.rs`
(the flags), `output.rs` (the summary and the file) and `lib.rs`.
