# rdpconnect

A **lab RDP client** built on [`rdpkit`](https://crates.io/crates/rdpkit), the sans-I/O Remote Desktop Protocol codec, and
[`tlskit`](https://crates.io/crates/tlskit), a native TLS library. It connects to an RDP server over TCP, negotiates TLS and
CredSSP with NTLM (Kerberos is optional), drives the session to the active state, writes a redacted trace and, on request, the
screen as PNG or PPM. It has no third-party dependency and no `unsafe` code in this crate.

**Use it only against servers you own or are authorised to test.** It is a measurement tool for the library, not a
general-purpose remote desktop client: it has no window of its own (`--view` shows the desktop in a browser on the same
machine), and it deliberately logs counts, lengths and header words rather than content.

## Install

    cargo install rdpconnect

Rust 1.85 or newer. The binary is `rdpconnect`. It needs no system library.

## Credentials

Credentials are **never command-line arguments** (`--password`, `--user`, `--domain` and `--pass` are refused) and are never
written to the trace, the summary or standard output.

- Environment (the default): `RDP_USER`, `RDP_DOMAIN` (optional) and `RDP_PASSWORD`, or the variable you name with
  `--password-env NAME`.
- Standard input: `--credentials prompt` reads user, domain and password as three lines. A terminal echoes what you type, so
  pipe it from a file or a password manager.

Unset the variables after the run.

## Examples

`HOST` is the server, `DIR` an output directory **outside any git repository** that does not yet hold the output files (use a
fresh one per run), `FP` the certificate's SHA-256 fingerprint.

    # PowerShell
    $env:RDP_USER = "alice"; $env:RDP_PASSWORD = "..."; $env:RDP_DOMAIN = "LAB"
    # POSIX shell
    export RDP_USER=alice RDP_PASSWORD=... RDP_DOMAIN=LAB

First run: there is no trust decision yet, so the tool stops after the TLS handshake and prints the certificate fingerprint.
Check it out of band, then pin it.

    rdpconnect --host HOST --out DIR1
    rdpconnect --host HOST --out DIR2 --trust-fingerprint FP --screen png --hold-s 10

Diagnose a failed connection (adds `wire-trace.txt`: TLS record types and lengths and the DER skeleton of each CredSSP
`TSRequest`, contents elided):

    rdpconnect --host HOST --out DIR --trust-fingerprint FP --wire-trace --tls-max 1.2

Standard RDP Security (no TLS, no NLA; the server must be set to the RDP Security Layer; do not run it across an untrusted
network):

    rdpconnect --host HOST --out DIR --security rdp --encryption 128 --churn 700 --refresh 3500 --screen png --insecure-trust-any

A Hyper-V VM console through the host's management service (TCP 2179; **not tried against a host**, see below).
`--vmconnect` sends the MS-RDPEPS pre-connection PDU naming the VM, starts TLS and CredSSP at once and runs the connection
sequence inside them (MS-RDPBCGR 5.4.2.2); the account is one the host accepts, and `--enhanced` asks for the enhanced
session:

    rdpconnect --host HOST --out DIR --vmconnect VM-GUID --enhanced --trust-fingerprint FP

Graphics pipeline, drawn into the screenshot:

    rdpconnect --host HOST --out DIR --trust-fingerprint FP --egfx --dvc-trace --screen png --hold-s 25

Static channels (clipboard text both ways, one read-only shared directory, audio):

    rdpconnect --host HOST --out DIR --trust-fingerprint FP --clipboard-in IN.txt --clipboard-out OUT.txt --share-dir SHARE --audio --channel-trace

Scripted input and resize (see "Scripted input"):

    rdpconnect --host HOST --out DIR --trust-fingerprint FP --script SCRIPT.txt --screen png --hold-s 5

Automatic reconnection and RDP-UDP multitransport:

    rdpconnect --host HOST --out DIR --trust-fingerprint FP --reconnect
    rdpconnect --host HOST --out DIR --trust-fingerprint FP --multitransport both --mt-version 2

Output files in `DIR`: `trace.txt`, `trace.json`, `summary.txt` (state, TLS version and suite, certificate fingerprints,
CredSSP version; no host, address or credential), `events.txt` for scripted runs, the optional traces below and the screen.
`--out` must be outside a git repository unless `--allow-inside-repo`; a screenshot of a server shows account names and
whatever was open, so treat captures as private.

## Interactive viewer

`--view [PORT]` connects as every other run does, serves one page on `127.0.0.1` and prints its URL. Open it in a browser
on the same machine: the desktop is drawn on a canvas; mouse (move, buttons, wheel), keyboard and a **Ctrl+Alt+Del**
button go to the server; the header shows the connection state and has a **Disconnect** button. The run lasts until
Disconnect, the server leaving, or Ctrl+C (`--hold-s` does not apply).

    rdpconnect --host HOST --view --trust-fingerprint FP
    rdpconnect --host HOST --view 8777 --view-clipboard --trust-fingerprint FP --out DIR
    rdpconnect --host HOST --view --view-only --trust-fingerprint FP

- `--view-only` takes no keyboard, mouse or clipboard from the page (Disconnect still works).
- `--resize` lets the page resize the remote desktop to its window. It offers the Display Control endpoint on
  `drdynvc`, which changes what the server sees, so it is off by default, and it is refused with `--view-only`;
  without it `POST /resize` is answered 403. The page
  sends its size (`POST /resize`, same token and `Origin` checks as the other requests; the width is rounded down to even
  and both edges are clamped to 200..=8192); the tool waits for 300 ms without a new size, then sends one monitor layout
  once the channel is open and the server's limits are known (a request made earlier is held, with no time limit). A size
  over the server's limits is not sent: the page says why, over the picture, until a later size is sent. Only
  the Bitmap Update path was exercised: with the graphics pipeline active, whether the picture follows a resize is
  not verified (this tool reads `ResetGraphics`, and `rdpserve --disp` does not send it). Not verified: whether a server
  accepts a layout equal to the current size (the tool sends the first one it is asked for), and any Windows server
  beyond the one run of `docs/notes/live-input.md` in the rdpkit repository, which accepted a scripted resize. Checked
  against `rdpserve --disp --no-egfx` only.
- `--view-clipboard` hosts the clipboard channel. The page has a text box that shows what the server copied, and a button
  that makes its contents the clipboard the server may paste (64 KiB at most from the page). It does not touch this
  machine's clipboard.
- `--out` is optional with `--view`; without it nothing is written to disk. `--script` and `--reconnect` are not allowed.
- `--egfx` and the other output flags work as usual; the viewer shows what the screen holds.

**Security of the viewer.** It listens on `127.0.0.1` only. The URL carries 128 random bits from the operating system,
required on every request: anyone on this machine who has the URL (shoulder, terminal log, browser history) controls the
session until the run ends. A request whose `Host` is not the loopback address, or whose `Origin` is another site, is
refused; request sizes and connections are bounded. The account stays in the tool: the page has no password field and is
never sent a credential. There is no TLS between the browser and the tool, so it does not guard against an account on the
same machine that can read loopback traffic. Do not forward the port to another machine.

**Limits.** Keys are sent as US-keyboard-position scancodes, so the server's layout decides the character; the browser
and the operating system keep some combinations for themselves (Ctrl+W, Alt+Tab, the Windows key on some systems); no
IME or touch input; the browser resizes the remote desktop only with `--resize` (see above; no DPI scaling, one
monitor); no sound; pointer images larger than the browser's cursor limit show as the default arrow.

## Flags

`rdpconnect --help` prints the full list. The main ones:

| Flag | Meaning |
| --- | --- |
| `--host HOST[:PORT]`, `--out DIR` | the server and the output directory (both required) |
| `--trust-fingerprint HEX` | accept a leaf certificate with this SHA-256 fingerprint (repeatable) |
| `--insecure-trust-any` | accept any certificate; the handshake signature is still verified; lab hosts only |
| `--credentials env\|prompt`, `--password-env NAME` | where the account comes from (never an argument) |
| `--protocols LIST`, `--security rdp\|tls\|nla` | `ssl`, `hybrid`, `hybrid-ex` offered; `rdp` is Standard RDP Security |
| `--vmconnect VM-GUID`, `--enhanced` | Hyper-V VM console (default port 2179): pre-connection PDU, then TLS and CredSSP before X.224; NLA only |
| `--encryption LIST`, `--allow-weak-keys` | Standard RDP Security methods offered; accept 40 or 56-bit keys |
| `--server-name NAME`, `--credssp-version N`, `--no-spnego`, `--lenient-ntlm`, `--allow-no-ems` | narrow or loosen one layer for diagnosis |
| `--kerberos --kdc HOST[:PORT] --realm R --spn SERVICE/HOST` | Kerberos instead of NTLM (the `--krb-*` flags tune it) |
| `--tls-max 1.2`, `--tls-compat`, `--no-tls-tickets` | change the TLS hello |
| `--screen none\|png\|ppm\|both`, `--width N --height N` | picture output and desktop size (default 1024x768) |
| `--connect-timeout-s N`, `--hold-s N` | time to become active (30) and to keep reading once active (5) |
| `--wire-trace`, `--dvc-trace`, `--channel-trace`, `--device-trace` | extra traces: framing, lengths and header words, never payload |
| `--clipboard-in FILE`, `--clipboard-out FILE` | clipboard text from and to a file (never overwrites) |
| `--share-dir DIR` | redirect `DIR` as one read-only drive named `rdpshare` |
| `--avc420-record DIR` | implies `--egfx`: offer AVC420 and write each payload (metablock and H.264 stream) into DIR (with `--reconnect`, DIR/first and DIR/second), undecoded. **The files hold screen content.** Not run against a server |
| `--audio`, `--egfx`, `--geometry`, `--video`, `--echo` | host one channel (each is off unless given) |
| `--rail PROGRAM` (with `--rail-args`, `--rail-dir`, `--rail-level`, `--rail-status`, `--rail-flags`, `--rail-hidef`, `--rail-probe`, `--rail-sysparams`, `--rail-exec-delay-ms`, `--rail-build`, `--rail-shell`, `--rail-window-level`) | RemoteApp: start PROGRAM; writes `rail.txt` (every RAIL message in hex, windowing orders, driver events). A Windows Server 2025 answered the handshake and nothing after it (`docs/notes/live-rail.md` in the rdpkit repository) |
| `--audio-input` (with `--audio-input-refuse HEX`, `--audio-input-version N`, `--audio-input-packets N`), `--compdesk` | the `AUDIO_INPUT` channel with a made-up microphone (`audio-input.txt`); the Desktop Composition capability set and `compdesk.txt`. Neither was offered by the server tried |
| `--printer NAME`, `--smartcard`, `--serial`, `--parallel`, `--pnp` | redirect a fake device (no hardware is touched) |
| `--host-smartcard` | redirect this computer's real smart card readers; refused by `rdpconnect`, see below |
| `--script FILE` | run scripted input, resize and disconnect steps once active |
| `--view [PORT]`, `--view-only`, `--view-clipboard`, `--resize` | the interactive viewer (see above) |
| `--update-stats`, `--bpp N`, `--codecs LIST`, `--orders`, `--connection-type N`, `--compression N` | measure the classic output path |
| `--reconnect` (and `--reconnect-*`) | connect, take the auto-reconnect cookie, disconnect and reconnect with it |
| `--multitransport r\|l\|both`, `--mt-version 1\|2\|3`, `--mt-*` | RDP-UDP side channels |
| `--allow-inside-repo` | permit an output directory inside a git repository |

With no channel flag the run requests no static channel.

### This computer's smart cards

`rdpconnect` links no smart card library and refuses `--host-smartcard`. The program that takes it is
[`rdpconnect-pcsc`](https://github.com/b1tninja-labs/rdpkit/tree/main/tools/rdpconnect-pcsc), built from the
repository: the same program with the system PC/SC service behind the option.

With `--insecure-trust-any`, add `--security nla` so that an interceptor cannot pose as the server and reach the cards;
the program warns when it could, and leaves the choice to you.

A program of your own can supply a backend the same way: `rdpconnect::card::CardSource` and `rdpconnect::app::main`.

### Scripted input

`--script FILE` runs a text file once the session is active: `wait`, `key`, `keys` (US-layout ASCII), `text` (Unicode),
`move`, `click`, `down`, `up`, `xclick`, `wheel`, `hwheel`, `sync`, `resize WxH`, `screenshot NAME`, `pause NAME`,
`shutdown`, `disconnect` and `close`. Lines starting with `#` are comments, times are milliseconds. Input PDUs are spaced
5 ms apart by default, because a Windows Server 2025 lost and repeated input sent in a burst (`pace MS` changes it).
`resize` waits up to 15 seconds for the Display Control channel and the server's capabilities, then is skipped.

    pace 5
    wait 1000
    move 700 300
    click left 261 744
    keys notepad
    resize 1280x800
    screenshot after-resize
    disconnect

## What was verified, and what was not

Run against one **Windows Server 2025 Datacenter Evaluation (build 26100)** guest over TCP, with a client of this
repository: the connection to the active state over TLS 1.3 and CredSSP version 6 with NTLM; Standard RDP Security at its
four encryption levels; the graphics pipeline and the classic bitmap paths (screen compared with the guest's own
screenshot); clipboard text both ways, a 1.5 MB file read through the redirected drive, audio blocks; scripted keyboard,
mouse and resize; printer, smart card, serial and parallel devices; automatic reconnection; and the RDP-UDP reliable
transport and tunnel at version 2.

Not verified: any other server product or Windows version, domain accounts, Kerberos against a real KDC, `HYBRID_EX`, the
lossy UDP transport and DTLS, RDP-UDP version 3, the Hyper-V socket transport, `--vmconnect` against any Hyper-V host
(only the loopback test server, which was written from the same reading), writes to a redirected drive. The test peers
in the repository were written from the same specifications as this client, so a shared misreading passes the loopback tests
(see [unverified.md](https://github.com/b1tninja-labs/rdpkit/blob/main/tools/rdpconnect/docs/unverified.md)). A pass shows
that one server accepted what the library sent; it is not a conformance claim.

The viewer (`--view`) has unit and socket tests of the refusals, the rectangle encoding and the key and mouse mapping, and
an end-to-end test against `rdpserve` (`tools/rdpserve/tests/viewer.rs`) in which an HTTP client rebuilt the server's
picture exactly, posted input the server counted, round-tripped clipboard text and disconnected. On 2026-12-06 it was also
run once from a Chromium-based browser against a **Windows Server 2025** guest (NLA, 1024x768, no `--egfx`): the desktop
was drawn; clicks and a right-click context menu, Win+R, typing into Notepad with Shift, Home, Shift+End, Delete,
Ctrl+C and Ctrl+V, clipboard text both ways, the wheel (up scrolls up), the **Ctrl+Alt+Del** button (the Windows security
screen appeared), a pointer image set as the canvas cursor and Disconnect all worked. The key and wheel events were
dispatched to the page by script, not typed on a physical keyboard.

Not verified: any other browser; a physical keyboard, and so non-US layouts, AltGr and what the browser keeps for itself;
the extra mouse buttons and the horizontal wheel; the lock-key synchronisation's effect; `--egfx` with a Windows server;
a resolution change during the session; long sessions and frame rate. How the pointer images look was not judged: pixels
that invert the screen are drawn transparent (the library's rule), so a text cursor can be faint or invisible.

## Gateway and RPC probes

Two further binaries, for a gateway or a Windows host you own. `rdgprobe --gateway HOST --target HOST --out DIR
--trust-fingerprint FP` runs the RD Gateway HTTP transport (two TLS connections, `RDG_OUT_DATA` and `RDG_IN_DATA`, NTLM with
`tls-server-end-point` channel bindings, then the RDGHTTP packets of MS-TSGU to a created channel, a first RDP exchange through it and a
close) and writes `gateway-trace.txt`; `--udp` also tries the RDGUDP side channel. The account comes from `RDP_USER`, `RDP_DOMAIN`
and `RDP_PASSWORD`. `rpcprobe HOST` binds the endpoint mapper over TCP port 135 and prints the PDUs. Both were run against one
Windows Server 2025 guest (`docs/notes/live-gateway.md` in the repository); nothing about RPC over HTTP, pluggable authentication or
the UDP data path is verified.

## Safety notes

`--insecure-trust-any`, `--allow-weak-keys`, `--lenient-ntlm`, `--allow-no-ems` and Standard RDP Security are lab switches. The
tool never writes clipboard text, file names or contents, typed text or audio to a log; clipboard text goes only to
`--clipboard-out`.

## More

- [Live testing against a Windows server](https://github.com/b1tninja-labs/rdpkit/blob/main/docs/live-testing.md)
- [`rdpserve`](https://crates.io/crates/rdpserve), the matching lab server
- [The library](https://github.com/b1tninja-labs/rdpkit)
- [Changelog](https://github.com/b1tninja-labs/rdpkit/blob/main/tools/rdpconnect/CHANGELOG.md)

Licensed under the Apache License, Version 2.0.
