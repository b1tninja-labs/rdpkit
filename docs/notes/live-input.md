# Notes: input, pointer, resize, disconnect and licensing against a real Windows server (2026-12-05)

`tools/rdpconnect --script FILE` against Windows Server 2025 Datacenter Evaluation (build 26100, 1024x768 session, TLS 1.3,
CredSSP, `Active`), on a throwaway Hyper-V guest of its own (the shared lab guest was taken over by other agents'
connections, which ends a run with Error Info 5; see below). One server, one build. Nothing here says anything about
another Windows version or another server.

How the evidence was kept independent of the client's own decoders: at each `pause NAME` step the script waits while a
second program asks the guest, through the Hyper-V agent, for (1) a screenshot of the interactive session taken with
`CopyFromScreen` by a scheduled task that runs in that session (`schtasks /IT`, no stored password), (2) the cursor
position (`Cursor.Position`), the window titles and the clipboard text of that session, and (3) the Terminal Services
Local Session Manager event log. Typed files and key logs were read back as octets. The hypervisor thumbnail was not
usable (Hyper-V returned a thumbnail whose size did not match its pixels, at every size tried, and it shows the console,
not an RDP session).

## Keyboard (scancode, Unicode, sync): verified

- Slow-path and fast-path scancodes, with the extended (`E0`) Windows key, Shift for capitals, Ctrl+A/C/S, the Enter key
  and a typed path (`C:\Windows\Temp\...txt`, backslashes and a shifted colon) into the Save As box: the saved file read
  back as `54 79 70 65 64 ...`, exactly the typed text.
- Unicode events: `café € 中 😀` (BMP letters and a surrogate pair, two events each) arrived as the UTF-8 octets
  `63 61 66 c3 a9 20 e2 82 ac 20 e4 b8 ad 20 f0 9f 98 80`, in Notepad and in the clipboard of the session.
- `sync caps` followed by `x` and `sync none` followed by `y` produced `Xy`: the toggle bits are honoured.

## Input must be paced: a burst is lost, duplicated and reordered

The first run typed forty lines of eight characters and an Enter each (about 720 events) as fast as the socket allowed.
The result was wrong on both paths, in three different applications:

- Notepad and the clipboard: lines 10 to 16 missing, lines 17 to 22 twice, pieces such as `slow L22w L17`.
- The Run box: `powershell -NoProfile ... C:\Wind` lost between `powe` and `rows\Temp`.
- A console that logged every key it read (`[Console]::ReadKey`, one character per append to a file): in order, but lines
  25 to 35 missing in one run and a stretch repeated in another.

Every event was sent: the trace lists all 82 PDUs and the server accepted the connection throughout, so the loss is on
the server side (a bounded input queue that overwrites; the mechanism is not known). The same text with the PDUs
spaced was exact, on both paths:

| Spacing | Slow path | Fast path |
| --- | --- | --- |
| none (64 events per PDU) | lost or garbled | lost or garbled |
| 5 ms between PDUs of 16 events | exact | exact |
| 20 ms, 60 ms | exact | not run |

`--script` therefore spaces its input PDUs by 5 ms (`pace MS`; `pace 0` sends everything at once). The library cannot
pace: `Session::send_input` and `Session::send_fast_path_input` have no clock for input, which is the caller's. The doc
comments now say so.

## Mouse: verified

- Positions: after `move 700 300`, `click left 261 744` and `click left 40 40` the session's `Cursor.Position` was
  `700,300`, `261,744` and `40,40`; after the notepad click, `500,400`. Exact.
- Left button: a click on the Start button opened the Start menu; two clicks in a row on the Recycle Bin icon
  (the double click) opened the Recycle Bin in File Explorer.
- Vertical wheel: five notches of `-120` scrolled Notepad from line 1 at the top to line 16 (three lines a notch, as
  Windows scrolls); five of `+120` brought line 1 back.
  Wheel encoding: `PTRFLAGS_WHEEL | PTRFLAGS_WHEEL_NEGATIVE | 0x88` for `-120` (the nine-bit two's complement of
  MS-RDPBCGR 2.2.8.1.1.3.1.1.3), pinned in `rdpconnect::script::tests::wheel_flags_are_nine_bit_twos_complement`.
- Right button: sent; the context menu is in the screenshots. Not an independent check beyond the screenshot.
- **Not verified:** the extended mouse buttons (`xclick`, back and forward) and the horizontal wheel: the packets were
  accepted (no refusal, no disconnect) but no application reacted visibly. The attempt to see Back in File Explorer ran
  into a modal "Turn on indexing" box that the Gallery item opens.

## Pointer updates

Kinds seen from this server, with `--large-pointer 384` and without it:

| Update | Seen | Detail |
| --- | --- | --- |
| System Default (`SYSPTR_DEFAULT`) | yes, from the first update | |
| System Null (`SYSPTR_NULL`) | yes | typing hides the pointer, moving shows it |
| New Pointer | yes | 24 bpp 32x32, hot spot 8,9, XOR 3072 octets, AND 128 octets (default); with a larger pointer size set in the session 32 bpp 41x39, XOR 6396 octets, AND 234 octets |
| Cached Pointer | yes | indexes 0 to 20 (the server's cache size is 25 in the Pointer capability set) |
| Color Pointer (old form) | no | |
| Pointer Position | no | |
| Large Pointer (fast path) | no | advertised with `--large-pointer 384`; the shapes stayed at 41x39, which fits the ordinary form |

No pointer update was refused by the `Screen` (`screen_errors: 0`).

## Deactivate All and reactivation after a resize: verified

`resize WxH` sends a Display Control Monitor Layout PDU of one primary monitor on the dynamic channel the server opened
(`Microsoft::Windows::RDS::DisplayControl`, channel 11 in that run). Three times (1280x800, 800x600, 1024x768):

- `Deactivate All`, a new `Demand Active`, `DesktopResize` and `Active` arrived within 6 to 7 ms of each other, 25 to 35 ms
  after the layout was sent.
- The client re-ran the capability exchange and kept drawing; its screenshot had the new size and the guest's own
  screen size (`SystemInformation.VirtualScreen`) was the same.
- Against the guest's screenshot taken afterwards the client's picture differed in 0.45 to 0.77 percent of the pixels
  (title-bar focus, the clock and a taskbar entry added by the probe itself), the same 0.5 percent as with no resize
  (`pngdiff.py`, scratch).

**Fault found and fixed.** The client's Confirm Active said 1024x768 in its Bitmap capability set whatever the Demand
Active said, because `confirm_and_finalize` built the default list with a fixed size. MS-RDPBCGR 2.2.7.1.2 calls the field
"the width of the desktop in the session". Windows accepted the wrong size, so no server broke; the specification's
reading is now followed
(`session_server_pdus::the_confirm_active_after_a_resize_names_the_session_desktop_size`, which failed with `(1024, 768)`
against `(1280, 720)` before the change). An explicit `Config::capabilities` list is sent as given.

## Disconnection, Error Info, Shutdown

From the Local Session Manager log of the guest and the events of the run:

| What the client does | What the server answers | Session afterwards |
| --- | --- | --- |
| Shutdown Request PDU | Shutdown Request Denied, 1 ms later | untouched |
| MCS Disconnect Provider Ultimatum (`rn-user-requested`), then closes | nothing (the client has gone) | disconnected, LSM reason code 0 |
| closes the socket | nothing | disconnected, LSM reason code `0x80004004` (E_ABORT) |

| What happens at the server | What the client receives |
| --- | --- |
| the session is logged off by an administrator (`logoff 2` through the agent) | Set Error Info `0x2` `ERRINFO_RPC_INITIATED_LOGOFF`, then a Disconnect Provider Ultimatum with `rn-provider-initiated` 145 ms later; the session is gone |
| another connection takes the session over (seen on the shared guest) | Set Error Info `0x5` `ERRINFO_DISCONNECTED_BY_OTHERCONNECTION`, then the Ultimatum (`ProviderInitiated`) about 200 ms later |
| normal connection | Set Error Info `0x0` `ERRINFO_NONE` during finalization, 350 to 1000 ms after the connection starts |

A user-initiated logoff inside the session was tried with a task running `logoff` in the session and did nothing, so that
Error Info code was not seen.

## Licensing

The server did not start a licensing exchange. The Client Info was answered at once (11 to 14 ms later) by one
licensing PDU of 34 octets (`sec_flags 0x80`, `user_data_len 20`), a licensing error message with
`STATUS_VALID_CLIENT`, which the session turns into `Event::LicensingComplete`; the Demand Active followed about 30 ms
after. So `Event::License` (a request, a new licence, a platform challenge) never occurred, and
`Outcome::license_pdu_seen` is false by design: the session absorbs the valid-client alert and says so with
`LicensingComplete`. A server that really issues licences (a Remote Desktop licensing server in a domain) was not
available, so the request and challenge answers stay unverified. `events.txt` writes the alert as
`licensing complete (ERROR_ALERT STATUS_VALID_CLIENT)`.

## Auto-reconnect cookie

Save Session Info arrived twice on every connection: the Logon Info Version 2 (with the session id, here 2) and a
Logon Info Extended with an auto-reconnect cookie (`version=1 logon_id=2`) and no logon errors. Both decoded. A
reconnection with the cookie was not tried: it needs `SecurityVerifier = HMAC-MD5(cookie random, ClientRandom)` with the
client random taken as 32 zero octets under Enhanced RDP Security (MS-RDPBCGR 5.5, read), which the crate does not
compute, and a second connection in the tool.

## Other findings

- A connection that sends a Shutdown Request, or closes, leaves the session on the server (`Disc` in `query user`);
  a run that follows reconnects to it. The windows opened by one run are there in the next.
- `--hold-s` and the connect deadline: a script that outlasted the 30 s connect timeout was ended by it, because
  `rdpconnect`'s loop applied the deadline whenever the hold had not started. Fixed in the driver (a script's pauses
  are not "waiting to connect").
- The first scripted run against the shared guest ended after 15 s with Error Info 5: another agent's connection took
  the session. Runs on a guest of one's own do not have this.
- One scripted run ended at about 5 s with the socket closed and no Error Info, no Ultimatum and no TLS alert in the
  trace (before the driver wrote the link end to `events.txt`). It did not recur in more than twenty later runs.
  Cause unknown.

## Reproducing

`tools/rdpconnect/README.md` describes the script file. The runs here used `--script` files with `pause` steps and the
helper programs kept in the scratch directory (guest screenshot, state probe, comparison); they are not part of the
crate.
