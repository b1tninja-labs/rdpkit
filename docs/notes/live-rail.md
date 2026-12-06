# Live run: RemoteApp (RAIL), audio input and desktop composition against Windows Server 2025

2026-12-05. The lab client `tools/rdpconnect` (new switches below) against a fresh guest, Windows Server 2025 Datacenter
Evaluation, version 10.0.26100, build 26100, over TLS with CredSSP, 1024x768. The guest is a differencing disk over the lab's
prepared image; it was run first as shipped and then again after `Install-WindowsFeature RDS-RD-Server` and a restart (the
Session Host role). Every number below is read from the files a run writes (`rail.txt`, `audio-input.txt`, `compdesk.txt`,
`license.txt`, `summary.txt`); the run directories are scratch outside the repository.

## What this settled

### The RAIL handshake order and its first PDUs (both server configurations, repeated in more than 20 connections)

| Order | Direction | Octets (hex) | Reading |
| --- | --- | --- | --- |
| 1 | server to client | `13 00 0c 00 00 00 00 00 7e 00 00 00` | HandshakeEx (type 0x0013, `orderLength` 12): `buildNumber` **0**, `railHandshakeFlags` **0x7e** (EXTENDED_SPI, SNAP_ARRANGE, TEXT_SCALE, CARET_BLINK, EXTENDED_SPI_2 and EXTENDED_SPI_3, no HIDEF). The server speaks first. A client that set `INFO_HIDEF_RAIL_SUPPORTED` got the same PDU with **0x7f**. |
| 2 | client to server | `05 00 08 00 00 00 00 00` | Handshake, build number 0 (also tried with 7601: no difference). |
| 3 | client to server | `0b 00 08 00 05 00 00 00` | Client Information with ALLOWLOCALMOVESIZE and ZORDER_SYNC. |
| 4 | server to client | `03 00 09 00 77 00 00 00 00` | Server System Parameters Update: `SPI_SETSCREENSAVESECURE` (0x77), false. |
| 5 | server to client | `03 00 09 00 11 00 00 00 00` | Same, `SPI_SETSCREENSAVEACTIVE` (0x11), false. |

* **The one-octet system parameter body is confirmed for the server's two parameters** (nine octets in all). The client side
  (2.2.2.4.1) was not answered by anything, so the client parameters are still the text's reading.
* **`orderLength` equalled the message length in every PDU the server sent** (three kinds, 40 or so messages): no trailing
  octets were seen, so the strict decoder (`orderLength` must equal the buffer) refused nothing. The `4.3.1` two-octet tail is
  therefore not what Windows does on this side.
* The server's Demand Active carries the Remote Programs set with `RailSupportLevel` **0xff** and the Window List set with
  `WndSupportLevel` **2**, 3 icon caches of 12 entries, **whether or not the client asked for RAIL** (a run without `--rail`
  saw the same sets among 17: types 0x09, 0x01, 0x14, 0x0a, 0x08, 0x1b, 0x0e, 0x02, 0x1d, 0x03, 0x12, 0x0d, 0x17, 0x18,
  0x1a, 0x1c, 0x1e).
* The handshake and the Client Information were accepted: the connection stayed up and the server answered with the system
  parameters. The client's `Policy::server_rail_level` must be set from the Demand Active (the lab tool does it); the library's
  default is already `SUPPORTED | HANDSHAKE_EX_SUPPORTED`.

### The licensing exchange of a Session Host

Without the role the server skipped licensing. With it, the server answered the Client Info with a `LICENSE_REQUEST` (certificate
376 octets, key exchange list `[1]`, one scope) and **waited**: the session leaves the exchange to the caller
(`Event::License`), and the run timed out until `ErrorInfo` and a disconnect after 60 seconds. `tools/rdpconnect/src/licclient.rs`
now answers (New License Request with a fresh 48-octet premaster under the server's key, then the Platform Challenge Response
from `LicensingKeys`), and the server accepted it: `PLATFORM_CHALLENGE` (`ConnectFlags` 0, blob type 0, **10** encrypted
octets), then the connection went on to the Demand Active. The grace period applied (no licence server). This is the first
live use of the keys of `src/licensing_server.rs` on the client side; the `PlatformId` value 0x04010000 is a guess (the field
text names the two parts and the values are in footnotes not read), and the server did not object.

### Windowing orders in the update stream

`orders::OrderDecoder` refused every windowing order (`Unsupported("windowing order")`), which fails the whole orders update
that carries one. It now routes control octet 0x2E to `rail::WindowOrder` as `Order::Window` (decode, encode, `Screen` ignores
it, `rdpconnect` hands it to the `RailClient` window table). Test `orders::windowing_orders_are_routed_to_rail_and_do_not_fail_the_update`
(mutation-checked: with the arm disabled it fails). **No windowing order was ever received from the real server** (see below),
so this routing is proved against the specification's dump and not against Windows.

### Audio output over `drdynvc` (a by-product)

With `drdynvc` hosted the server did not use the static `RDPSND`: it created **`AUDIO_PLAYBACK_DVC`** and
**`AUDIO_PLAYBACK_LOSSY_DVC`** (priority 3). `rdpconnect --audio` now registers `SndDvc` beside the static driver; with a sound
playing in the session the formats (844 octets) arrived on the first, the training pack (1024) was answered, and 30 samples
(983 040 octets) were counted and confirmed. This is the first live run of the DVC transport of `rdpsnd`.

## What did not run, and what is known

### RAIL: no Client Execute was ever answered

Everything after the handshake stayed silent. The Client Execute (`01 00 4a 00 00 00 3e 00 00 00 00 00` and the 31 UTF-16 units of
`C:\Windows\System32\notepad.exe`) got **no Server Execute Result, no window order, no Z-order sync and no Language Bar answer**
in any of these variants, each run for 12 to 70 seconds:

* program as a full path, as `||notepad`, as `notepad.exe`; Execute straight after the handshake or 4 or 20 seconds later;
* with and without the client system parameters first (DragFullWindows, KeyboardCues, KeyboardPref, MouseButtonSwap, WorkArea,
  DisplayChange, TaskbarPos); with and without a Language Bar request before it;
* HIDEF (Enhanced RemoteApp) with the graphics pipeline and the geometry channel hosted; `WndSupportLevel` 1 and 2; RAIL level
  0xdf and the default; `AlternateShell` empty and `rdpinit.exe`; build number 0 and 7601; Client Information flags 5;
* the unlisted-programs policy set (`fAllowUnlistedRemoteProgs`, `fDisabledAllowList` under both key paths) and removed;
* with the Session Host role installed and licensing answered.

The session did start `rdpinit.exe` and `rdpshell.exe` (session 2 to 6, seen with a process list) and drew an empty desktop (a
black screen, with the pointer updates a session sends), and no program ever started. Because the server answered nothing,
**these stay unknown**: the `ApplicationId` field width, `ShowState`, `AppBarEdge` and the window order field combinations,
the Compartment and IME PDUs, the Move/Size PDUs, the icon orders. What is *not* the cause, as far as the runs show: the allow
list, the Session Host role, licensing, the Client Information flags, the capability levels, the order capabilities (`--orders`
was on for most runs) and the arrival order of the system parameters. What was not tried: a client that is a real `mstsc`
(for a trace of the wire sequence it uses), the RDPGFX AVC modes, a domain account, the RAIL channel options with
`CHANNEL_OPTION_COMPRESS_RDP` (the session refuses to compress), and a second Windows version. The cause is open.

### Audio input

The server **never created the `AUDIO_INPUT` channel**: across five runs the dynamic channel list held `AUDIO_PLAYBACK_DVC`,
`AUDIO_PLAYBACK_LOSSY_DVC`, `RDCamera_Device_Enumerator` and the `Microsoft::Windows::RDS::*` channels, never `AUDIO_INPUT`.
Settings made on the guest, none changing that: `fDisableAudioCapture` 0 in the policy key and in the `RDP-Tcp` WinStation
key (it was already 0 there), `fDisableCam` 0, `Audiosrv` and `AudioEndpointBuilder` automatic and running, a sound playing in
the session (`waveOutGetNumDevs` = 1), the Session Host role installed. A program in the session that asked for the default
capture device saw `waveInGetNumDevs` = **0**, so no recording device is exposed. `rdpconnect --audio-input` (the driver with a
made-up microphone, `--audio-input-refuse HEX` for the refusal, `--audio-input-version`, `--audio-input-packets`) is built and
ran, but with no Version PDU to answer, the open and format negotiation refusals, the repeated Open and the unexpected PDUs
were **not observed**. How a Windows server decides to expose the capture endpoint (the client's side of it, if any) is open.

### Desktop composition

The server's Demand Active carried **no Desktop Composition capability set** (type 0x19 is not among the 17 listed above), and
a client that advertised the set at level 1 (`--compdesk`, which also needs `--orders`) received **no composition order** in a
plain desktop session or a RemoteApp session (`compdesk.txt` holds only the server's capability line). The chosen readings of
`src/rdpedc.rs` stay unconfirmed. Whether another server edition or a desktop with compositing on sends the set is not known.

## The lab client

New switches of `tools/rdpconnect` (each opt-in): `--rail PROGRAM` with `--rail-args`, `--rail-dir`, `--rail-level`,
`--rail-status`, `--rail-flags`, `--rail-hidef`, `--rail-probe`, `--rail-sysparams`, `--rail-exec-delay-ms`, `--rail-build`,
`--rail-shell`, `--rail-window-level` (writes `rail.txt`: every RAIL message in hex, every windowing order, every driver event);
`--audio-input` and its three modifiers (writes `audio-input.txt`); `--compdesk` (writes `compdesk.txt`); and, always on, the
licensing answers (`license.txt`). `src/tlschan.rs` got a catch-all arm for the events a newer `tlskit` adds, because the
sibling `tlskit` checked out beside this tree had grown a variant and the tool did not build against it.

## Sources

MS-RDPERP 1.3.2.1 (the alternate shell is not used; the Client Execute carries the program; the server's Demand Active has to
carry both capability sets) and 1.3.2.3 (desktop synchronisation), 3.1.1.1 (the server state machine: the Client Execute is
processed in `WaitForData` after the desktop sync), 3.3.5.2.2.1: read 2026-12-05 through `openspecs_read`. MS-RDPELE 2.2.2.2
(`PlatformId` composition, the New License Request fields): read. MS-RDPEAI 1.3.1: read. `openspecs_search` was down (its index
had a newer schema than the tool), so pages were read by reference. Registry value names for the allow list and the capture
policy are the ones in common Windows administration use and were not read from any page (unverified).
