# rdpwin

A native Windows window for a **lab RDP session**. The connection, TLS, CredSSP and session are
[`rdpconnect`](../rdpconnect)'s; this crate is the window around them: GDI painting, mouse, keyboard, pointer shape and
clipboard text. No third-party crate and no GUI library; the Win32 declarations are written out in `src/ffi.rs`.

**Use it only against servers you own or are authorised to test.** It has the limits of `rdpconnect` (classic bitmap
output; no audio playback, drives or printers; the graphics pipeline only with `--weston`; resize only with `--resize`, see "In the window"; reconnect only
with `--reconnect`, see "Reconnect"). It is not published (`publish = false`).

## Run

Windows, Rust 1.85 or newer, and the sibling checkouts `rdpconnect` needs (`tlskit` beside the repository). In
PowerShell, from the repository root (`cargo test` also builds `tools/rdpserve`, which needs the `pemkit`, `x509kit`
and `berkit` checkouts beside `tlskit`):

    cd tools\rdpwin
    cargo build --release
    .\target\release\rdpwin.exe

With no arguments a connect window asks for the server, user name, domain and password. Then, because nothing is pinned,
the server's certificate fingerprint is shown and you are asked whether to trust it for this connection (the default is
No; nothing but the TLS handshake has happened until you say Yes). A Yes lasts for that connection; to keep it, save a
profile (next section).

With the account in the environment and the certificate pinned, it connects at once:

    $env:RDP_USER = "alice"; $env:RDP_DOMAIN = "LAB"
    $env:RDP_PASSWORD = Read-Host "password" -MaskInput   # PowerShell 7; or set it your own way
    .\target\release\rdpwin.exe --host server.example --trust-fingerprint FP --size 1600x900 --clipboard
    Remove-Item Env:RDP_PASSWORD

`--credentials prompt` reads user, domain and password as three lines of standard input instead. `--help` lists every
option. No option takes a user name or password. A password typed in the connect window is not logged and not saved; the
control is emptied when read and the program's copies are overwritten (the control's own memory is Windows').

### Against a Weston server

    .\target\release\rdpwin.exe --host HOST:PORT --weston

`--weston` (off by default) is the set `rdpconnect` was run with against Weston 9 with FreeRDP 2.4, which closed the
connection without it: the graphics pipeline, RemoteFX surface commands at 32 bpp, and the clipboard and audio channels.
Server audio is taken and dropped, and the clipboard is shared only with `--clipboard`. It is not saved in a profile.
`rdpwin` itself has been run with it only against `tools/rdpserve`.

### Against the lab server on this machine

In one PowerShell window (choose your own test password):

    cd tools\rdpserve
    $env:RDPSERVE_USER = "labuser"; $env:RDPSERVE_PASSWORD = "a-test-password"
    cargo run --release -- --listen 127.0.0.1:33900 --generate-cert --size 800x600

In another:

    cd tools\rdpwin
    $env:RDP_USER = "labuser"; $env:RDP_PASSWORD = "a-test-password"
    cargo run --release -- --host 127.0.0.1:33900 --size 800x600

Compare the fingerprint in the box with the one `rdpserve` printed, then choose Yes.

## Profiles

The connect window has a **Profile** picker above the Server row (the first entry, **New**, is a blank form). Choosing
a profile fills server, user name, domain, the clipboard checkbox and the desktop size, and puts the cursor in the
password box. **The password is never filled in and never saved**: there is no password field in the profile type, in the
file, or in any option. Tick **Save as profile**, give it a name and connect to write the profile (server, user, domain,
size, clipboard). Saving the picked profile again for its own server replaces it without a question. Replacing any other
profile of that name, or saving under a name whose profile is for a different server, asks first (default No; No leaves
the window open and nothing is written). Command line:

    rdpwin --list-profiles                 # name, server and user, tab separated
    rdpwin --profile lab                   # fills the connect window; with RDP_PASSWORD set it connects at once
    rdpwin --profile lab --size 1600x900   # an option given here wins over the profile
    rdpwin --profiles-file D:\lab\p.txt ...  # another file

`--clipboard` can only turn sharing on (a profile that has it on keeps it). A trust option on the command line
(`--trust-fingerprint`, `--insecure-trust-any`) wins over the profile's pin.

`--profile X --host OTHER`, where OTHER is not the server of X, still takes from X the **user name, domain and
clipboard setting** (and the desktop size, unless `--size` is given). X's **pin is dropped**, so OTHER's certificate is
asked about as on first use unless a trust option is given, and the connection is not tied to X: no pin is written to it.
With the password variable set this connects at once, with X's user and domain (`RDP_USER` and `RDP_DOMAIN` instead
when `RDP_USER` is set), and the sign-in happens after the certificate is accepted. Without it the connect window opens,
filled from X, with **New** in the picker.

**The file** is `%APPDATA%\rdpwin\profiles.txt` (`%USERPROFILE%\.rdpwin\profiles.txt` when `APPDATA` is not set). It is
plain text, at most 64 KiB, and may be edited by hand:

    rdpwin-profiles 1

    [lab]
    host = 192.0.2.10:3389
    user = alice
    domain = LAB
    fingerprint = 3b1f...(64 hex digits; colons and capitals are read and written back as lowercase hex)
    width = 1280
    height = 800
    clipboard = false

`host` is required (`host`, `host:port`, or `[v6]:port`); the rest are optional (size defaults to 1280x800). The reader is
strict: an unknown key (so a `password` line too), a key twice, a name twice (ignoring ASCII case), a control character,
a bad port or fingerprint, a size outside 200 to 8192, a missing or other header version, or a file over 64 KiB makes the
whole file an error, reported with a line number and fixed text and **never the text of the line**. A leading byte order
mark is stripped and `\r\n` line ends are accepted; blank lines and `#` comment lines are skipped (and are not written
back when the program saves). A malformed file is never overwritten: the picker is empty, the window says so, and saving
is refused until you fix or move the file. Saving writes a temporary file beside it and renames it over the old one.

**The certificate pin.** The first time a profile meets a server nothing is pinned: you get the usual question with the
fingerprint, default No. Yes connects with exactly that certificate, and the fingerprint is written to the profile
only **after the desktop is live**, not when you click Yes. From then on the profile connects only to that certificate.
If the server presents a different one, the window says the certificate **changed**, shows the saved and the new
fingerprint, and offers a separate question, default No, to replace the pin; nothing is replaced unless you answer Yes,
and (as for first use) the new fingerprint is written only after the desktop is live. A failed save is reported and the
connection goes on. Changing the server name of a profile in the window drops its pin for that connection; writing the same server another
way (capitals, or the default port spelled out) does not. Ticking **Save as profile** under the old name then asks
before the profile and its pin are replaced.

This is application policy, so there is no specification to cite. How `mstsc` treats saved certificates is **not
verified** here and nothing above relies on it.

## In the window

- The desktop is scaled to the window with its aspect kept; the title shows connecting, connected or why it ended.
- `--resize` (off by default, refused with `--view-only`) makes the remote desktop follow the window. It offers the
  Display Control endpoint on `drdynvc`, which changes what the server sees. When the window changes size, its client
  area in physical pixels is asked for, with the same rules as `rdpconnect --resize`: the width is rounded down to even,
  both edges are clamped to 200..=8192, and one layout is sent after 300 ms without a new size, once the channel is open
  and the server's limits are known. A minimised window asks for nothing. Nothing is asked until Windows reports a
  size change after the connection has started (restoring a minimised window is one), so the desktop starts at `--size`
  even if the window had to be made smaller to fit the screen. A size asked for before you answer the certificate question
  is asked again of the connection that follows. A size over the server's Display Control limits is not sent: the title
  shows `connected; resize WxH refused locally against the server limits: ...` (the same line goes to standard error),
  at the latest half a second after the refusal, the picture stays scaled as before, and the next size that is sent clears it. A server that does not serve the channel
  leaves the picture scaled as before. There is no resize key in a profile.
- Keys go by the keyboard's own scancode and extended bit, so the server's layout applies. Alt combinations, F10 and
  Alt+F4 go to the server. Keys and buttons still held are released when the window loses the focus.
- Combinations Windows keeps for itself (Alt+Tab, the Windows key's shortcuts, Ctrl+Alt+Del) act locally; there is no
  keyboard hook. For Ctrl+Alt+Del use **Session > Send Ctrl+Alt+Del**.
- **Session > Disconnect**, or closing the window, sends a disconnect. The session stays on the server (it is not a
  log off).
- `--clipboard` (or the checkbox) shares text both ways. Off by default: with it on, what you copy on this machine
  while connected is offered to the server.

## Reconnect

`--reconnect` (off by default; command line only) tries again when a **live** session is **lost to the network**: the
socket fails, or closes with no word from the server. Up to five attempts, after 1, 2, 4, 8 and 16 seconds, each with
the usual 30 second limits; the title says `connection lost, retrying in N s`, then `reconnecting`, and `connected` again.
The count starts again only after a session that stayed live for a minute. **Session > Disconnect** and closing the
window end it.

Nothing is retried after your own disconnect or close, or when the server said why it ended (a sign-out, another
connection taking the session, a shutdown: Set Error Info, the Disconnect Provider Ultimatum, a TLS alert or
`close_notify`), or when the link went while the desktop was not live (a sign-out begins that way, and so does a resize,
so a loss in the middle of one is not retried either). An attempt stops the whole thing when it is refused: a certificate
other than the lost session's, a `CredSSP` (sign-in) failure, or any protocol error. A link lost during `CredSSP` also
stops it, because it cannot be told from a refused sign-in.

**Certificate.** Every attempt is pinned to the certificate of the session that was lost, whatever the first connection
was allowed (`--insecure-trust-any` and several `--trust-fingerprint` included). No attempt asks anything; a different
certificate ends the retries with a notice.

**Sign-in.** Each attempt signs in again with the same account. The password is held no longer than without the switch:
the window already keeps it from Connect until it closes (the certificate question connects a second time), and each
attempt's copy is overwritten when the attempt ends. If the server sent an auto-reconnect cookie (MS-RDPBCGR 5.5), the
attempt presents it too. It is kept in memory only. It does not replace the password here: `CredSSP` still needs it, and
in the one live run of the cookie (`docs/notes/live-reconnect.md`, with `rdpconnect`) a wrong cookie under NLA left the
session at its logon screen, so a server that no longer accepts ours may do the same. When the server reports that
automatic reconnection failed (Auto-Reconnect Status, 3.2.5.6.1) the cookie is discarded, and only one issued afterwards
is presented.

When it is a write that fails, what the server had already sent is read first, so that its reason is seen: until the
socket closes or fails, or nothing arrives for 200 ms. A server still sending after 5 seconds is not retried.

A link that dies without the socket noticing (a cable pulled, an idle session) is not detected, so nothing is retried
until Windows reports the socket as failed.

## Code

`src/ffi.rs` is the only module with `unsafe` (the crate lint denies it and `src/main.rs` forbids it on every other
module), with a safety comment per block and size and offset assertions for the 64-bit layouts. `keys.rs`, `scale.rs`,
`framebuf.rs`, `args.rs` and `profiles.rs` are pure and tested; `session.rs` runs the connection thread and reads the viewer `Hub`
through the same calls the browser page uses.

## Verified and not verified

Run once on 2026-12-06 on Windows 11 against `tools/rdpserve` on 127.0.0.1 (both ends from this repository), driving
the window with messages posted to it and capturing it with `PrintWindow`:

- the test pattern appears with the right colours, at 800x600 and scaled with bars in a differently shaped window;
- the connect window appears; the certificate box shows the server's fingerprint; No refuses (exit code 1, no sign-in)
  and Yes, or `--trust-fingerprint`, connects;
- the server counted exactly the keys posted (a plain key, an extended key, Alt, the Ctrl+Alt+Del menu item, and a held
  Shift released on focus loss) and the mouse events posted (move, left, right, middle, an extra button, wheel); the
  horizontal wheel was held back because `rdpserve` does not advertise it;
- Disconnect and closing the window end the connection without an error.

Profiles, run on 2026-12-25 on Windows 11 (the window was not driven):

- `cargo test` (unit tests for the file format, the store in a temporary directory, the arguments, and the trust decision
  in every case), `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check` pass;
- an ignored loopback test against two `tools/rdpserve --generate-cert` servers on 127.0.0.1 (test account of its own):
  the first certificate was observed with `Refuse` (no sign-in), written to a profile file, reloaded and used as a pin
  to reach the desktop; the second server's different certificate gave a mismatch, and the file was byte-identical
  afterwards. Run it with `RDPWIN_LOOPBACK=ADDR1,ADDR2 RDPWIN_LOOPBACK_USER=.. RDPWIN_LOOPBACK_PASSWORD=.. cargo test
  -- --ignored loopback`;
- `rdpwin --list-profiles --profiles-file F` printed the profiles; a file with a `password` line was refused with a line
  number and without the value; an unknown `--profile` name did not echo the name.

`--resize`, run on 2026-12-27 on Windows 11 against `tools/rdpserve --disp --no-egfx` on 127.0.0.1:

- `cargo test`: the switch (off by default, refused with `--view-only`), when a window size is asked for, the mouse
  mapping before and after the desktop follows, and a loopback run with the window's own options and no window (the
  picture at 800x600 for a client area of 801x600, then 8192x8192 refused against the server's limits, then 640x480:
  two layouts, two resizes); with a window that is never shown, that `WM_SIZE` reaches the Hub only with `--resize`, that
  a second attempt is asked for the same size, and that the title shows a refusal until a size is sent;
- the program itself, once, with `--insecure-trust-any`: the window was resized from another process with
  `SetWindowPos`; the server accepted one layout of the new client area (1478x964) and reported itself active again.
  Minimising and restoring afterwards sent no second layout. The same steps without `--resize` sent none, and both runs
  ended without an error when the window was closed. The picture and the mouse were not looked at in that run.

The pin and save paths, run on 2026-12-27 on Windows 11 (no window was shown):

- `cargo test`, with the session window's message boxes replaced by the test: a changed certificate is asked about, No
  writes nothing and makes no second attempt, Yes connects with the new certificate and writes it only when the desktop
  is live; a profile too long for the 64 KiB file is reported and the file is unchanged; the connect window, never shown,
  keeps the pin for the same server written another way and drops it for another;
- the ignored loopback test above passed against two `rdpserve --generate-cert` servers.

Replacing a profile, run on 2026-12-28 on Windows 11 (no window was shown):

- `cargo test`: the connect window, never shown and with its question answered by the test, asks before the picked
  profile is replaced by one for another server, and No connects nothing; saving it again for its own server, or under a
  new name, asks nothing. The question box itself was not seen.

`--reconnect`, run on 2026-12-29 on Windows 11 (no window was shown):

- `cargo test`: windows that are never shown against `tools/rdpserve` in the test process, through a relay on 127.0.0.1
  that cuts the connection: a lost session comes back, pinned to its certificate; a second certificate, a wrong password
  and the server's own Disconnect Provider Ultimatum end it; five failed attempts (closed at once, and closed after the
  Connection Confirm) and no sixth; a session that did not last does not reset the count; Disconnect and closing the
  window stop a waiting retry, and Disconnect stops one under way. The cookie reaching the next attempt's options is
  tested with a made-up cookie.

Not verified:

- `--reconnect` against any Windows server, over a real network fault, or with the program itself (only its window code
  ran); the cookie on the wire from this window (`rdpserve` sends none); a server's Set Error Info or `close_notify`
  without an Ultimatum, and a loss first seen by a failed write in a whole session (the rule that judges them and the
  reading after the failed write are unit tested, the latter against a TLS server in the test with `close_notify`; no
  test sends a Set Error Info that way); an Auto-Reconnect Status from a real server;
- `--resize` with the graphics pipeline (`rdpserve --disp` does not apply a layout then), against any Windows server,
  with a window dragged or maximised by hand, or with a change of DPI;
- the connect window's profile picker, its focus order, the Save as profile checkbox and the message boxes (the
  certificate question and the certificate-changed question use a Yes/No box whose buttons cannot be relabelled): the
  code compiles and is lint-clean, but no window was opened or driven;
- a pin saved from a real window session (the path through `App::on_active` ran only in tests, with no connection
  behind the window);
- how `mstsc` treats saved certificates;
- any Windows RDP server (so also: real scancode handling there, Num Lock, Pause, Print Screen, AltGr, IME input);
- a real keyboard and mouse (posted messages only), and the horizontal wheel on the wire;
- remote pointer shapes in the window (`rdpserve` sends none; only cursor creation is unit tested);
- clipboard sharing (not run, to leave this machine's clipboard alone);
- a password typed into the connect window (never filled in testing);
- high-DPI changes between monitors, 32-bit Windows, and long sessions or high frame rates.
