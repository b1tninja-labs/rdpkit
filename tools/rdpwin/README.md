# rdpwin

A native Windows window for a **lab RDP session**. The connection, TLS, CredSSP and session are
[`rdpconnect`](../rdpconnect)'s; this crate is the window around them: GDI painting, mouse, keyboard, pointer shape and
clipboard text. No third-party crate and no GUI library; the Win32 declarations are written out in `src/ffi.rs`.

**Use it only against servers you own or are authorised to test.** It has the limits of `rdpconnect` (classic bitmap
output; no audio, drives, printers, graphics pipeline, resize or reconnect from this window). It is not published
(`publish = false`).

## Run

Windows, Rust 1.85 or newer, and the sibling checkouts `rdpconnect` needs (`tlskit` beside the repository). In
PowerShell, from the repository root:

    cd tools\rdpwin
    cargo build --release
    .\target\release\rdpwin.exe

With no arguments a connect window asks for the server, user name, domain and password. Then, because nothing is pinned,
the server's certificate fingerprint is shown and you are asked whether to trust it for this connection (the default is
No; nothing but the TLS handshake has happened until you say Yes). The choice is not saved.

With the account in the environment and the certificate pinned, it connects at once:

    $env:RDP_USER = "alice"; $env:RDP_DOMAIN = "LAB"
    $env:RDP_PASSWORD = Read-Host "password" -MaskInput   # PowerShell 7; or set it your own way
    .\target\release\rdpwin.exe --host server.example --trust-fingerprint FP --size 1600x900 --clipboard
    Remove-Item Env:RDP_PASSWORD

`--credentials prompt` reads user, domain and password as three lines of standard input instead. `--help` lists every
option. No option takes a user name or password. A password typed in the connect window is not logged and not saved; the
control is emptied when read and the program's copies are overwritten (the control's own memory is Windows').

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

## In the window

- The desktop is scaled to the window with its aspect kept; the title shows connecting, connected or why it ended.
- Keys go by the keyboard's own scancode and extended bit, so the server's layout applies. Alt combinations, F10 and
  Alt+F4 go to the server. Keys and buttons still held are released when the window loses the focus.
- Combinations Windows keeps for itself (Alt+Tab, the Windows key's shortcuts, Ctrl+Alt+Del) act locally; there is no
  keyboard hook. For Ctrl+Alt+Del use **Session > Send Ctrl+Alt+Del**.
- **Session > Disconnect**, or closing the window, sends a disconnect. The session stays on the server (it is not a
  log off).
- `--clipboard` (or the checkbox) shares text both ways. Off by default: with it on, what you copy on this machine
  while connected is offered to the server.

## Code

`src/ffi.rs` is the only module with `unsafe` (the crate lint denies it and `src/main.rs` forbids it on every other
module), with a safety comment per block and size and offset assertions for the 64-bit layouts. `keys.rs`, `scale.rs`,
`framebuf.rs` and `args.rs` are pure and tested; `session.rs` runs the connection thread and reads the viewer `Hub`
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

Not verified:

- any Windows RDP server (so also: real scancode handling there, Num Lock, Pause, Print Screen, AltGr, IME input);
- a real keyboard and mouse (posted messages only), and the horizontal wheel on the wire;
- remote pointer shapes in the window (`rdpserve` sends none; only cursor creation is unit tested);
- clipboard sharing (not run, to leave this machine's clipboard alone);
- a password typed into the connect window (never filled in testing);
- high-DPI changes between monitors, 32-bit Windows, and long sessions or high frame rates.
