# Changelog

## Unreleased

- `--avc420-record DIR`: offers AVC420 on the graphics pipeline and writes each payload, undecoded, into DIR (the files hold screen content; not in a git repository; with `--reconnect` each connection has its own subdirectory, `first` and `second`). `ChannelOptions` has a new field, `avc420_record`. Not run against a server.
- `--host-smartcard` redirects a smart card backend supplied by the program (`card::CardSource`, `app::main`, new);
  `rdpconnect` itself has none and refuses the option. The repository's `tools/rdpconnect-pcsc` supplies this computer's
  readers. No control buffer of that device is written to `device-trace.txt`. Run against a loopback server and a
  made-up backend only. The command line program moved from `main.rs` to `app::main`; `devices::DeviceOptions` has
  two new fields and `devices::DeviceRig::attach` now takes the tool's own drive session.

- `--resize` (with `--view`): the page resizes the remote desktop to its window through Display Control, debounced by 300 ms
  (`POST /resize`; `Hub::request_resize` and `Hub::take_resize` for another front end; `script::monitor_layout_bytes`).
  Off by default because it offers `drdynvc`; refused with `--view-only`. Checked against `rdpserve --disp` only.
  Without it `Hub::request_resize` refuses and `POST /resize` is answered 403.
  A layout refused locally against the server's limits is kept for a front end to show (`Hub::resize_refusal`), and
  the viewer page shows it over the picture until a later size is sent (`GET /refusal`, a code in bits 3 to 7 of the
  frame flags, `Hub::frame_noting`).
- A script's `resize` waits for the server's Display Control capabilities, not only for the channel (MS-RDPEDISP 1.3), and
  a reopened channel forgets the capabilities of the earlier one.

- `--vmconnect VM-GUID` (with `--enhanced`): the Hyper-V VM console form (pre-connection PDU, then TLS and CredSSP before
  X.224), default port 2179. Checked against the loopback test server only.

- `--view [PORT]` (with `--view-only`, `--view-clipboard`): an interactive viewer. The desktop in a browser on the same
  machine, mouse, keyboard, Ctrl+Alt+Del and Disconnect, the remote pointer shape and clipboard text; a std-only web
  server on `127.0.0.1` with a per-run token and `Host` and `Origin` checks; one self-contained page, no library. Checked
  against `rdpserve` and once against a Windows Server 2025 (README, "What was verified"). `--out` is optional with it.
`rdgprobe` (RD Gateway HTTP transport and RDGUDP probe) and `rpcprobe` (endpoint mapper probe); the TLS loop ignores the
`CertificateStatus` event of current `tlskit`.

- `--rail`, `--audio-input` and `--compdesk` (RemoteApp, audio input and desktop composition probes), `AUDIO_PLAYBACK_DVC` when `--audio` runs beside a dynamic channel, and answers to a Session Host's licensing exchange (`license.txt`); a catch-all arm for events a newer `tlskit` adds.

## 0.1.0

First release to crates.io. A lab tool built on `rdpkit` 0.1.0 and `tlskit` 0.1.0, with no third-party dependency. See the
README for what was verified against a Windows Server 2025 and what was not.
