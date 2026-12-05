# rdpconnect

Connects `rdpkit` to an RDP server over TCP with TLS (by `tlskit`) and CredSSP/NTLM, drives `Session` to the active
state, writes a redacted trace and, on request, the screen as PNG or PPM. Standalone crate, empty `[workspace]`,
`publish = false`, std only apart from the two path dependencies. One run has reached the active state against a
Windows Server 2025 lab guest (`../../docs/notes/live-nla.md`), and the clipboard, drive and audio drivers have run against
it (`../../docs/notes/live-channels.md`); everything else is still unverified (`docs/unverified.md`).

## Run

From `tools/rdpconnect`:

    $env:RDP_USER = "alice"; $env:RDP_PASSWORD = "..."; $env:RDP_DOMAIN = "LAB"     # PowerShell
    cargo run --release -- --host 192.0.2.10 --out D:\captures\run1

The first run has no trust decision, so it stops after the TLS handshake and prints the certificate's SHA-256
fingerprint. Check it out of band, then:

    cargo run --release -- --host 192.0.2.10 --out D:\captures\run2 --trust-fingerprint AB:CD:... --screen png

`--insecure-trust-any` accepts any certificate (the handshake signature is still verified). Credentials are never
arguments: environment (`RDP_USER`, `RDP_DOMAIN`, `RDP_PASSWORD` or `--password-env NAME`) or `--credentials prompt`
(three lines on standard input; a terminal echoes the password, so pipe it). `--out` must be outside a git repository
and must not already hold the output files. `cargo run -- --help` style usage is printed on a bad command line.

Diagnostics: `--wire-trace` also writes `wire-trace.txt` (TLS record types, versions and lengths in both directions and the
DER skeleton of every CredSSP `TSRequest` with contents elided: no NTLM response, key, nonce, sealed value or password);
`--tls-max 1.2` offers TLS 1.2 at most; `--tls-compat` turns on TLS 1.3 middlebox compatibility; `--no-tls-tickets` leaves
`psk_key_exchange_modes` out of the TLS 1.3 hello (Windows Server 2025 then ends the connection after the handshake).

Output: `trace.txt`, `trace.json`, `summary.txt` (state, TLS version and suite, certificate fingerprints, CredSSP
version; no host, address or credential) and with `--screen png|ppm|both` the picture.

Over a Hyper-V socket: `python ../../scripts/hvsock_bridge.py --vm-id GUID --service-id GUID --listen-port 13389` listens on
loopback and relays to the VM's `AF_HYPERV` service (std only, no `unsafe`), and the tool takes `--host 127.0.0.1:13389`.
No service of the lab guest carried RDP (`../../docs/notes/live-hvsocket.md`).

## Channels (each an opt-in; none is on by default)

With no channel flag the run requests no static channel, as before. Each flag below attaches one driver to
`rdpkit::channel_host::ChannelHost`, which requests the channel through `Session::set_static_channels`:

| Flag | Channel | What it does |
| --- | --- | --- |
| `--clipboard-out FILE` | `CLIPRDR` | asks for the text the server copies and writes it to `FILE` (a file that exists is never overwritten; `FILE` must be outside a git repository unless `--allow-inside-repo`) |
| `--clipboard-in FILE` | `CLIPRDR` | announces the UTF-8 text of `FILE` (at most 1 MiB) as the clipboard and serves it when the server asks |
| `--share-dir DIR` | `RDPDR` | redirects `DIR` as one read-only drive named `rdpshare`; the library refuses `..`, `/`, `:` and device names before the backend is asked and the backend re-checks that every path stays under the canonical root once links are resolved; nothing is written or deleted |
| `--audio` | `RDPSND` | accepts the server's samples, counts and confirms them, drops them (offers four PCM formats) |
| `--egfx` | `drdynvc` | opens the graphics pipeline (`EgfxClient`, versions 10, 8.1 and 8, AVC never claimed) and paints its output surface on the screen with `Screen::apply_egfx_client`, so `--screen png` shows what the pipeline drew, not only Bitmap Updates |
| `--printer NAME` | `RDPDR` | announces one printer queue `NAME` (`--printer-driver`, default `Microsoft Print To PDF`; `--printer-xps`); print data is counted and dropped, with the kind of document noted from its first octets (`src/devices.rs`) |
| `--smartcard`, `--smartcard-atr HEX` | `RDPDR` | announces a smart card device with one fake reader; no card, or one card with that ATR (`ScardDevice` over a fake `SmartCardBackend`) |
| `--serial`, `--parallel` | `RDPDR` | announces `COM1` or `LPT1`; every control is answered with success and zero octets (a lab answer) |
| `--pnp` | `drdynvc` | redirects one made-up Plug and Play device over `PNPDR` (`PnpClient`) |
| `--device-trace` | `RDPDR` | writes `device-trace.txt`: each device control request with its `IoControlCode` name, lengths and the first octets of the input, and the octets of the reply |
| `--channel-trace` | (all hosted) | writes `channel-trace.txt`: one line per static-channel message in both directions with its length and header words (no payload, name or content), at most 40 lines per kind |

`--egfx` also sets `RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL` and `RNS_UD_CS_SUPPORT_NETCHAR_AUTODETECT` in the Client Core Data
(`ChannelHost::early_capability_flags`) and `RNS_UD_32BPP_SUPPORT` in `supportedColorDepths`; Windows Server 2025 creates no
graphics channel without the first and resets the connection when the first comes without the last
(`../../docs/notes/live-dvc.md`). Diagnostics: `--dvc-trace` adds one `dvc[n]:` line per server `drdynvc` message (command,
channel id and name, lengths, the RDPGFX command ids of an uncompressed message; no payload) and the `egfx_command:` and
`egfx_event:` lines count what the server sent; `--early-flags HEX` ORs extra bits into `earlyCapabilityFlags`; `--hold-s N`
keeps the session open for N seconds once active.

Probes (opt-in, count only): `--geometry`, `--video` and `--echo` attach the geometry tracking, video optimized remoting
(control and data) and echo drivers to the `drdynvc` manager (`src/liveprobe.rs`) and add `geometry:`, `geometry_event:`,
`geometry_mapping:`, `video:`, `video_event:`, `video_presentation:`, `echo:` and `echo_lengths:` lines (ids, lengths and
rectangles, no sample and no echoed octet). What Windows Server 2025 did with them: `../../docs/notes/live-dvc2.md`.

`summary.txt` and standard output carry counts and lengths only (`channels:`, `clipboard:`, `drive:`, `audio:`, `egfx:`
lines): never clipboard text, a file name, a file's contents or an audio octet. A driver refusal is listed as a
`channel_error` with the library's static text. Clipboard text goes to `--clipboard-out` and nowhere else.

## Scripted input (`--script FILE`)

Opt-in. Once the session is active the tool runs the steps of a text file: `wait`, `key`, `keys` (US-layout ASCII as
scancodes), `text` (Unicode events), `move`, `click`, `down`, `up`, `xclick`, `wheel`, `hwheel`, `sync`, `resize WxH`
(Display Control on `drdynvc`, which the script asks for), `screenshot NAME`, `pause NAME`, `shutdown`, `disconnect`
(an MCS Disconnect Provider Ultimatum) and `close` (the socket only). The full table and the `pace` and `path` settings are
in `src/script.rs`. Input PDUs are spaced 5 ms apart by default: a Windows Server 2025 lost and repeated input sent in a
burst (`docs/notes/live-input.md`). Screenshots go to the output directory; `pause NAME` creates `at-NAME` there and
waits for `go-NAME`, so another program can inspect the guest meanwhile. Every run writes `events.txt`: lifecycle events
(licensing alert, Demand Active, Deactivate All, desktop resize, Error Info code, disconnect, session info kind), pointer
update kinds with sizes and the script steps, never typed text, cookie bytes or names. `--large-pointer 96|384` advertises
large pointer shapes.

## Where tlskit is found

`Cargo.toml` says `tlskit = { path = "../../../tlskit" }`: from the main checkout `D:\code\rdpkit\tools\rdpconnect` that
is `D:\code\tlskit`. A checkout at another depth (a worktree under `.claude\worktrees\<name>`) resolves the same
relative path to a different place. Cargo cannot override a path dependency from a config file (`paths` and `[patch]`
work for registry and git sources only, and a registry name here would invite a stranger's crate), so link the expected
place to the real one instead, outside any repository:

    # PowerShell, worktree D:\code\rdpkit\.claude\worktrees\NAME  (the link goes next to it)
    New-Item -ItemType Junction -Path D:\code\rdpkit\.claude\worktrees\tlskit -Target D:\code\tlskit
    # Unix
    ln -s /path/to/tlskit /path/to/the/directory/above/the/checkout/tlskit

(`TLSKIT_PATH` below is only a convention for your own script: the directory you link.) Remove the junction with
`Remove-Item` on the link; that does not touch the target. The same link serves the second path dependency, `tlskit-io` (`../../../tlskit/tlskit-io`, the operating-system
entropy source). tlskit moves: pin the commit you tested in the run notes.

## Standard RDP Security (no TLS)

`--security rdp` requests `PROTOCOL_RDP`; the session does the Security Exchange, the encrypted Client Info, licensing and the
encrypted active phase, with the client random from the operating system generator. `--encryption LIST` is what the client
offers (`40`, `56`, `128`, `fips`, `low`, `compat`, `high`, `all`; default all); the level itself is the server's setting.
`--allow-weak-keys` accepts a server that selects 40-bit or 56-bit; `--insecure-trust-any` is needed for an X.509 server
certificate (its chain is then not validated; the proprietary certificate is always checked against the published key).
`--churn N` (fast-path mouse moves) and `--refresh N` (Refresh Rect for the whole desktop) make enough traffic to pass the 4,096-packet
key update in both directions. `summary.txt` gains `standard_security:` and `standard_security_certificate:` lines. Run against a
Windows Server 2025 on 2026-12-05 at levels 1 to 4: `../../docs/notes/live-std-security.md`.

## Automatic reconnection (`--reconnect`)

`--reconnect` connects, waits for the auto-reconnect cookie (and for a `--script` to finish), sends the Disconnect Provider
Ultimatum without a logoff (the session stays `Disc` on a Windows server), connects again and presents the cookie in the Client
Info (MS-RDPBCGR 5.5; `Session::set_reconnect_cookie`). `--out` gets `first/`, `second/` and `reconnect.txt` (both session ids, the
states, `same_session_id`). Switches for the second connection: `--reconnect-blank-info`, `--reconnect-autologon` (both connections),
`--reconnect-wrong-cookie`, `--reconnect-no-cookie`, `--reconnect-cluster`, and `--reconnect-wait-s N`. The cookie is never written.
The credentials from the environment are still read: under NLA `CredSSP` needs them whatever the Client Info says. What a Windows
Server 2025 did with each combination is in `../../docs/notes/live-reconnect.md`.

## Multitransport (`--multitransport r|l|both`)

Advertises `CS_MULTITRANSPORT` (and `CS_MCS_MSGCHANNEL`, plus one static channel when none is hosted, the ECHO probe:
a Windows Server 2025 gives a message channel of 0 otherwise), puts the correlation identifier in the Connection Request,
accepts each Initiate Multitransport Request and runs `src/multitransport.rs`: a UDP socket to the server's port, the
RDP-UDP handshake with `rdpkit::udp` (version 1, 2 or 3 and `udp2` after 3), TLS 1.3 or 1.2 by tlskit over the reliable
stream (DTLS 1.2 over the best-effort one), the Tunnel Create Request, then the tunnel PDUs: the auto-detect results are
answered by the session, the dynamic channel data goes to the `drdynvc` manager (`--echo`, `--egfx`, ...). `--mt-version
1|2|3` (default 3), `--mt-preferred`, `--mt-softsync` (set both for `TRANSPORTTYPE_UDP_PREFERRED` and
`SOFTSYNC_TCP_TO_UDP`; the data goes to the tunnel only with soft-sync), `--mt-udp-only`, `--mt-tls12`, `--mt-drop-rx N,M`
(lose datagrams on purpose). `multitransport.txt` holds times, datagram flags and header words, TLS and DTLS record headers,
tunnel PDU headers and the names of dynamic channel creates, never a cookie, key or payload octet. What a Windows Server
2025 did: `../../docs/notes/live-udp.md` (reliable transport and tunnel at version 2: yes; version 3, the lossy transport
and DTLS: not reached). Use `--connection-type 7 --early-flags 0x0080` to make the server send its auto-detect results in
the tunnel.

## Gates

From this directory: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` (the loopback runs
a TLS handshake and an NTLM exchange per case; a few seconds with the dependencies optimised),
`RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`, `cargo build`, `cargo +1.85 build`. `tests/roadmap_rows.rs` in the
repository root does not cover this crate.

See `docs/tlskit-gaps.md` and `docs/unverified.md`, and `../../docs/notes/rdpconnect.md`.

## Measuring the classic output path (each an opt-in)

`--update-stats` writes `update-stats.txt`: counts and sizes by kind (Bitmap Update rectangles by depth and compression
flag, Set Surface Bits by codec id and depth with the structure of a RemoteFX message, drawing orders by type, pointer
updates, the bulk decompressor's units by compression type and source), never a pixel or an octet of payload. The
switches choose what the client advertises so the server uses each path in turn: `--bpp 16|24|32`, `--codecs
none|rfx|rfx-image|nsc|both`, `--surface-commands`, `--orders`, `--large-pointer`, `--connection-type N`,
`--compression 0..3` (the Client Info level) with `--rdp6-order lsb|msb`, `--no-fast-path-output`, `--egfx-caps
10|81|8`. `--render-orders` draws Cache Bitmap Revision 2 cells with `MemBlt` and `ScrBlt` (SRCCOPY) onto the screen so
orders can be compared with the real picture; the library renders no order. See `../../docs/notes/live-pixels.md` for
what each variant got from a Windows Server 2025 and how the picture was compared with the real session desktop.
