# rdpweb

An RDP client that runs **in the browser**: the `rdpkit` session, screen and input, TLS (`tlskit`) and CredSSP/NTLM
are all in one WebAssembly module. A small native host serves the page on `127.0.0.1` and relays the module's TCP
connection to the server you name. A lab tool, `publish = false`; no third-party Rust crate or JavaScript library, no
`wasm-bindgen`. The design is in [DESIGN.md](DESIGN.md).

## Run it (PowerShell)

Needs the `wasm32-unknown-unknown` target, and `tlskit` and `wasihost` checkouts beside the `rdpkit` repository.
`wasihost` (the host, protocol and client that carry the connection) is a sibling project:
<https://github.com/b1tninja-labs/wasihost>. Clone it next to `rdpkit`; `rdpweb` depends on it by path.

```powershell
cd D:\code\rdpkit\tools\rdpweb
cargo build --release --target wasm32-unknown-unknown -p rdpweb-client
cargo run --release -p rdpweb-host -- --target 192.0.2.10:3389
```

The host prints a URL with a per-run token; open it in a browser on the same machine. **The URL gives access to the
targets**, so treat it as private. `--target` may be repeated; `--port N` fixes the port (default: any free one);
`--wasm FILE` names the module when it is not in `target\wasm32-unknown-unknown\release`.

In the page: choose the server, **Check server**, compare the SHA-256 fingerprint with the server's own, then type the
account and sign in. On a Windows server the fingerprint can be read there with:

```powershell
$c = Get-ChildItem 'Cert:\LocalMachine\Remote Desktop' | Select-Object -First 1
([System.Security.Cryptography.SHA256]::Create().ComputeHash($c.RawData) | ForEach-Object { $_.ToString('X2') }) -join ':'
```

### Against the lab server in this repository

In one window (any account values; they are read from the environment):

```powershell
cd D:\code\rdpkit\tools\rdpserve
$env:RDPSERVE_USER = "labuser"
$env:RDPSERVE_PASSWORD = Read-Host "a throwaway password for the lab server"
cargo run -- --generate-cert --listen 127.0.0.1:33931
```

In another:

```powershell
cd D:\code\rdpkit\tools\rdpweb
cargo run --release -p rdpweb-host -- --target 127.0.0.1:33931
```

## Resizing

Off unless "remote desktop follows the window" is ticked at sign-in; the sign-in's width and height are then only the
first size. It uses Display Control (MS-RDPEDISP) on `drdynvc`: the page sends the size of the picture area in CSS
pixels, and the module applies the rules of `rdpconnect --resize` (width made even, both edges 200 to 8192, one layout
once the size has been quiet for 300 ms, none before the server's capabilities, one monitor at 100 % scale, checked
against the server's limits). The server then deactivates and reactivates the session; keys, clicks and pointer motion
made meanwhile are dropped, not sent later (a release of something already held is still sent afterwards). A server
that has sent no Display Control capabilities ten seconds after the desktop came up, and a layout over the server's
limits (not sent), are reported beside the state; a long report is cut short there, with all of it in the tooltip. To try it, add `--disp` to the `rdpserve` command above. There is no view-only mode
here, so no case where resizing is refused for one.

## Credentials

The password is typed into a password field, copied into wasm memory and the field emptied. It is not stored (no
`localStorage`, no cookie), not logged and never sent to the host except inside the TLS connection that ends in the
server. Wiping is best effort: the page's JavaScript strings and some copies inside the module are released, not
overwritten. A browser's own password manager may offer to save what is typed; decline it.

## What it does not do

No clipboard, drive, audio, printer or smart card channels, no graphics pipeline (the server sends Bitmap Updates), no
RDP-UDP, no multiple monitors, no automatic reconnection, no Kerberos, no licensing exchange (a server
that asks for one is reported on the page), no Standard RDP Security (refused). The size given at sign-in is 200 to 4096
each way; with resizing on, a later size may be up to 8192. Scancodes are the US PC set 1 table of the viewer; the server's keyboard layout decides the characters.

## Commands

    cargo fmt --check -p rdpweb-client -p rdpweb-host
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo build --release --target wasm32-unknown-unknown -p rdpweb-client

## Verified, and not

Verified on 2026-12-06, on one Windows 11 machine:

* tests: the host's refusals and framing (now in `wasihost`), the module's logic natively, and an end to end run of
  the module's logic through the real host to `rdpserve` (fingerprint, wrong password, frozen picture pixel for pixel,
  input counted by the server, changed certificate refused, no password or account name in clear on the WebSocket);
* once in the built-in (Chromium-based) browser pane against `rdpserve` on loopback: the fingerprint shown matched the
  server's, sign-in over TLS 1.3 and CredSSP, the moving test desktop at 800x600, keys, a click, the wheel and
  Ctrl+Alt+Del counted by the server, disconnect, nothing in browser storage;
* `cargo +1.85 check --all-targets` on the host target.

Verified on 2026-12-27, natively, against `rdpserve --disp`'s library on loopback: a burst of window sizes gives one
layout and one resize, the page stays on the session across the reactivation, and without the opt-in no Display Control
channel is opened.

Verified on 2026-12-28 in the built-in (Chromium-based) browser pane against `rdpserve --no-egfx` on loopback, with
emulated window sizes: without the tick nothing resizes; with it the desktop takes the picture area's size, one layout
a change; keys arrive after resizes; a server without `--disp` is reported; a layout over the server's limits is
reported (shown with `rdpserve` rebuilt with a small limit); disconnect; no console messages; nothing in browser storage.
That run found that a long report wrapped the header and so resized the desktop without end; the state line is now one
line. A tab that is not being drawn does not see a size change until it is.

Not verified: any real Windows server (so also not the large screens, pointer shapes or timing one sends), TLS 1.2 from
the browser build, other browsers, speed on a busy desktop, the wasm build on Rust 1.85, and the PowerShell
fingerprint commands above. `rdpserve` shares this repository's reading of the specifications, so a shared mistake
passes.
