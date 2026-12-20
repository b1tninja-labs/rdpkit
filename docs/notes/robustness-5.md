# Robustness sweep, part 5 (`tests/robustness_5.rs`)

`tests/robustness.rs` to `robustness_4.rs` are not edited. This file covers the modules added after part 4 and reuses its
harness, copied: the deterministic corpus, the per-case watchdog, the counting allocator of `testsupport/alloc_counter`, and
the `scenario_sweep` driver (a pristine run records the messages the peer sends to the target; each is then replaced in turn
by every corrupted form while the rest of the scenario still runs). No specification was read for it and no source was
changed. Seed octets are the ones the scenarios produce with the crate's own client drivers and encoders.

Three shapes of scenario are new:

* **The dynamic channel pair** (`dvc_settle`): a `DvcServerManager` with the server driver and the real `DvcManager` with
  the matching client driver. Every dynamic channel PDU the client manager sends (replies, the driver's own messages) goes
  through the hook, so a corrupted PDU is a corrupted payload inside real channel framing; a Data PDU carries its payload to
  its end, so a truncation of the PDU is a truncation of the payload. The server driver's own messages are kept and, at the
  end of every scenario, pushed back at it from the wrong side (`reflect`), because several client drivers send nothing
  unprompted (geometry tracking) and the server must refuse its own octets too.
* **The `RDPDR` pair** (`dr_pump`): `rdpdr_server::Server` with the device server on top (`ScardServer`, `PrinterServer`,
  `PortServer`) and `rdpdr::Session` with the attached device; the client's PDUs go through the hook, including the ones a
  deferred completion produces.
* **The connection pair** (`FeatRig`, `HostRig`): `ServerSession` (with `ServerChannelHost`) against the client `Session`
  (with `ChannelHost`), TLS stub, the message channel and extended client data on, packets through the hook one way or both
  ways, whole or in pieces of 5 or 7 octets.

## What each sweep drives

| Test | Module | What is corrupted or driven |
| --- | --- | --- |
| `sweep_server_channel_host_*` | `server_channel_host::ServerChannelHost` with the audio, clipboard, drive, dynamic channel (echo and graphics) and RAIL adapters, against `Session` and `ChannelHost` | a whole connection and then audio (sample, confirmation, close), clipboard both ways, drive create and read, a 9,000 octet dynamic message, a spontaneous message, a graphics frame, a RAIL execute and result and a window order, the host's timers at 100 ms and 60 s, shutdown; client packets only, then packets both ways, then the client's packets in pieces of 5 octets |
| `sweep_server_session_features_*` | `server_session::ServerSession` and the client `Session` | auto-detect (round trip, bandwidth start, payloads, stop, result) on a clock, static channel data both ways (text, noise, text) at VCChunkSize 4000, a compressed slow-path update, Set Error Info, Monitor Layout, `resize_desktop` with a layout, `begin_reactivation` with new capability sets, Deactivate All then `reactivate`, a redirection, a shutdown request and denial, `disconnect_with_error`; plain, with static channel and slow-path compression at the 8K, 64K and RDP 6.0 types (with `SHOW_PROTOCOL` headers handed to the client on the 64K run), and with the pre-connection PDU read in pieces of 7 octets; the client's monitor blocks and early capability flags are in every run |
| `sweep_session_compressed_chunks_*` | `Session`, `ServerSession` | the packets a real compressing peer sends for four messages (text, noise, text, text), each corrupted in turn into a fresh connection that has the earlier packets intact and the later ones after it, so the decompressor's history is hit at every position; server to client at the 8K, 64K and RDP 6.0 types, client to server at 8K |
| `sweep_session_channel_header_bombs` | `Session`, `ServerSession` | 972 Channel PDU headers: lengths 0, 1, 100, 1600, 65,535, 2^20, 2^24, `u32::MAX - 1` and `u32::MAX`, nine compression bit patterns (types 0 to 3 and 15, flushed, at front), six framings with and without `SHOW_PROTOCOL`, with and without negotiated compression, to both ends, three times each, then an honest message |
| `sweep_camera_server_*` | `camera_server::CameraServer` with `CameraClient` | version negotiation at 2/2 and 1/2, activation, stream list, media types, start, three sample requests (ready, failed, ready), property list, value and set, stop, deactivate |
| `sweep_rdpeai_server_*` | `rdpeai_server::AudioInputServer` with `AudioInputClient` | formats, open, audio packets of 0 to 1764 octets, format change, a second open |
| `sweep_rdpegt_server` | `rdpegt_server::GeometryServer` | its own window and region updates and the clear, pushed back at it |
| `sweep_rdpev_server_*` | `rdpev_server::VideoServer` with `VideoClient` | format check, a presentation with an audio stream (and with a video window and geometry), topology, allocator, preroll, playback start, volumes, rate, samples, pause, restart, flush, end of stream, stop, remove, shutdown, with the stream channels the driver asks for |
| `sweep_rdpevor_server` | `rdpevor_server::VideoServer` with `VideoClient` | presentation start, samples of 1000, 50 and 101 octets, the client's frame rate request and its network notification, stop |
| `sweep_rdpepnp_server*` | `rdpepnp_server::PnpServer` with `PnpClient` | version, authentication, device addition, an I/O channel (version 4 and 6), read, write, IO control, a read left pending and cancelled, four more reads, close |
| `sweep_rdpexps_server` | `rdpexps_server::XpsServer` with `XpsClient` | the ticket sequence (versions, bind, namespace, ticket and devmode conversions, capabilities, validate) and the driver sequence (init, capabilities, document properties, the two asynchronous dialogs with their callbacks, cancel, move, release) |
| `sweep_scard_server` | `scard_server::ScardServer` over `rdpdr_server::Server` with `rdpdr::Session` and an attached `ScardDevice` | context, readers (with a buffer too small), status change, 24 blocking waits against a policy of 16 outstanding (the surplus is refused), six of them completed by the client, completions twice and for unknown ids, a Cancel, eight more waits with Cancels, connect to a reader and to none, status, state, transaction, transmit, control, attribute, disconnect, release, close, terminate |
| `sweep_rdpepc_server` | `rdpepc_server::PrinterServer` with `PrinterClient` | a 70,000 octet job (larger than one write), an XPS job, close |
| `sweep_rdpesp_server` | `rdpesp_server::PortServer` with `PortDevice` | serial and parallel ports: open, write, read, every control code of MS-RDPESP 2.2.2.6 (49), a wait that never ends, close |
| `sweep_rdpdr_attached_devices` | `rdpdr::Session` with the smart card, printer and port devices attached together | the three scripts above on one channel |
| `sweep_rail_window_orders_transcript` | `rail::WindowTable`, `rail::LocalWindows` | sixteen windowing orders (desktop, windows, icons, cached icons, notification icons, deletions) encoded and then decoded from corrupted octets, applied with the table capped at 8 windows, 6 notification icons and 4 KiB of icons, a backend that refuses every third window, margins on and off |
| `sweep_rail_window_order_storms` | the same | 40 random streams of 4,000 orders built as values (ids from 0 to `u32::MAX`, icons of any size, caches that do not exist, windows with 300 rectangles, margins of `u32::MAX`), 100,000 distinct windows and notification icons, 2,000 desktop orders of 255 ids |

## Knobs

`RDPKIT_R5_PREFIX` (500), `RDPKIT_R5_FLIPS` (400), `RDPKIT_R5_FORGE` (24) and `RDPKIT_R5_NOISE` (100) are the per-message
counts, all multiplied by `RDPKIT_R5_SCALE` (1). A scenario of many messages or heavy cases runs a percentage of them (the
smart card, printer, port and channel host scenarios run 6 to 50 percent; each setting is its own test, so they run in
parallel). Runtime, debug build, default knobs, all 31 tests in parallel: about 42 s wall clock on 32 threads, about 290 s of
thread time in all, the longest tests being the attached devices (about 41 s), the channel host (about 23 s) and the smart card
server (about 21 s); about 2 to 3 minutes on 4 cores.

## What fails a case

A panic; a case of one second or more (scaled by the machine's load, up to four times; `robustness.md`); more than the sweep's memory bound held at once; a limit broken, checked inside the
case. The watchdog aborts on a 30 s case or a 1 GiB request.

| Sweep | Limit checked in the case |
| --- | --- |
| dynamic channel drivers | the pair goes quiet within 120 rounds and 64 MiB; at most `max_channels` channels; events at most `max_events`; delivered samples at most the cap; mappings, presentations, pending requests at most their limits |
| `server_channel_host` | at most 70,000 octets buffered by the server, at most 4,096 messages queued in the host; the pristine run reaches Active with no host error |
| `server_session` features | at most 70,000 octets buffered, events at most the octets fed plus 64; the pristine run reaches Active on both ends |
| compressed chunks and header bombs | at most 70,000 octets buffered, at most 64 MiB of channel data delivered to the client for one corrupted chunk |
| `scard_server`, `rdpepc_server`, `rdpesp_server` | outstanding calls at most the policy (16 here), jobs at most `max_jobs`, port requests at most `max_outstanding`, open files and outstanding requests of the channel server at most its policy; the pair goes quiet |
| RAIL windows | windows, notification icons and icon octets at most the table's limits, local windows equal to the backend's live handles and at most 256, a Z-order of at most 255 ids |

## Result

31 tests, all passing; also at `RDPKIT_R5_SCALE=4` (111 s wall clock). The checks were verified by breaking the code once and reverting: with
the window cap of `src/rail.rs` (the check at line 3150 of `WindowTable::window_info`) disabled, `sweep_rail_window_order_storms`
fails ("50000 windows"); with the outstanding-call cap of `src/scard_server.rs` (line 395, in `ScardServer::build`) disabled,
`sweep_scard_server` fails at the first (pristine) run. No panic, unbounded allocation or quadratic work was found in these
modules, so no row was added to `ROADMAP.md`.

## Not covered

* Corruption of the server's messages to the *client drivers* is not swept here for the dynamic channel and `RDPDR` pairs
  (the client drivers are `robustness_3.rs`'s); it is for the connection pairs (`HostRig` and `FeatRig` with both ways on),
  which run the client `Session` and `ChannelHost` on corrupted server packets.
* `WindowTable::apply` takes a `WindowOrder` value: a Desktop order with more than 255 `window_ids` is not a value the decoder
  makes (the encoder refuses it), and the table replaces its Z-order with it whole, so a caller that builds one by hand holds
  that many ids. The sweep builds at most 255.
* The pre-connection PDU is covered by one connection (a V2 PDU with a Hyper-V string, read in pieces of 7 octets); the
  decoder itself is `robustness.rs`'s.
* Standard RDP Security under the feature scenarios (an RSA operation per case) is `robustness_4.rs`'s; the feature scenarios
  run under TLS.
