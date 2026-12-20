# Robustness sweep, part 3 (`tests/robustness_3.rs`)

`tests/robustness.rs` and `tests/robustness_2.rs` are not edited. This file covers every module added after part 2 and
reuses its method: the harness (a deterministic corpus, a per-case watchdog, the counting allocator of
`testsupport/alloc_counter`) is copied, and each sweep replays a valid transcript while corrupting one message of it at a
time. No specification was read for it and no source was changed. The seed octets are taken from the modules' own tests
(which cite their dumps) or built with the modules' encoders.

## Modules and what each sweep drives

| Test | Module | Transcript corrupted |
| --- | --- | --- |
| `sweep_rdpsnd_client` | `rdpsnd::SndClient` | formats, training, two `WaveInfo`/Wave pairs, `Wave2`, volume, pitch, close, restart; on the static and the lossy transport; the clock starts below the 32-bit wrap and `confirm` is driven after each message |
| `sweep_rdpsnd_udp_assembler` | `rdpsnd::UdpWaveAssembler` | UDP wave fragments and last PDUs of four blocks (one-octet and two-octet fragment numbers, a lying total); a storm of every fragment number |
| `sweep_rdpdr_session` | `rdpdr::Session` over an in-memory `DriveBackend` | the whole redirection: announce, capabilities, client id, logon, device reply, then create, read, write, query and set information, directory query, notify, lock, volume, device control, close, a path with `..`, a restart; read-write and read-only drives; 30 opens in a row afterwards |
| `sweep_rail_client`, `sweep_rail_window_orders` | `rail::RailClient`, `WindowOrder` | the server PDUs of every kind with execute requests in flight (policy limit 3, a clock storm); window, icon, cached icon, deleted window and notification icon, desktop orders and the two dumps of the module's tests |
| `sweep_camera_client` | `camera::CameraClient` through a `DvcManager` | version selection on the enumerator channel, then activate, stream list, media types, start, four sample requests, properties, stop, deactivate; the caller answers or fails samples between steps |
| `sweep_udp_connections`, `sweep_udp_forged_ack_fec_storms` | `udp::Connection` | a live client and server pair (reliable v2 with FEC, lossy v2 with FEC, v1, v3 with a cookie hash); every datagram bound for the target (the first twelve and every fifth after) is replaced in turn while the peer answers whatever arrives; data both ways, then a timer storm (keepalive, retransmit give-up, dead interval, a clock that goes backwards, `u64::MAX`); separately 2,400 forged ACK vectors (1 to 2,048 octets, all run states), acknowledgment numbers, ACK-of-ACKs, source and FEC payloads delivered to an established pair |
| `sweep_udp2_connections`, `sweep_udp2_forged_ack_storms` | `udp2::Connection` | the same for RDP-UDP2 (two window sizes, both `LongLength` values, a 4 and a 16 packet reorder buffer) and 868 forged `Ack`/`AckVec`/data packets (of 1,200 built, those the encoder accepts) |
| `sweep_scard_every_ioctl`, `sweep_scard_context_and_input_bounds` | `scard::ScardClient` | one seed per IOCTL (47 calls, both character sets) and one per return structure, through `handle_device_control`, `Call::decode` and `Return::decode`; on top of the corpus every aligned word of every seed is replaced by seven hostile counts; a storm of `EstablishContext`; every IOCTL with an input over the policy |
| `sweep_rdpepc_printer_client` | `rdpepc::PrinterClient` | creates, XPS mode, writes (one over the limit), closes, cache add/update/rename/delete (one over the limits), a request for another device |
| `sweep_rdpesp_port_client` | `rdpesp::PortClient` | serial and parallel: create, reads (one 4 GiB), write, a device control for each IOCTL of the table (49 in all), close; pending calls finished by the caller with oversize results; the direct device-control entry points |
| `sweep_rdpepnp_client` | `rdpepnp::PnpClient` | control channel (versions, authenticated) and the I/O channel (capabilities, create, read, write, IOCTL, cancel) of the module's dumps |
| `sweep_rdpexps_client` | `rdpexps::XpsClient` | the driver and ticket channels with a backend that answers every request kind |
| `sweep_rdpeai_client` | `rdpeai::AudioInputClient` | version, the 21 server formats, open, three format changes, a second open; audio pushed after every step and in a storm |
| `sweep_rdpegt_client` | `rdpegt::GeometryClient` | updates (new, replaced, over the mapping limit) and clears |
| `sweep_rdpedc_composition_client` | `rdpedc::CompositionClient` | 18 orders singly and as one stream walked with `process_bytes`/`order_len` |
| `sweep_rdpev_client` | `rdpev::VideoClient` | control and stream channels: capabilities, presentation, format check, stream, topology, allocator, preroll, playback, samples (one of 70,000 octets), rate, rectangle, shutdown; a storm of unplayed samples |
| `sweep_rdpevor_client` | `rdpevor::VideoClient` | start, one-packet and three-packet samples, a missing packet, a 5,000 octet sample, a second start, stop; 64 packets of one forged sample |
| `sweep_rdstls_client` | `rdstls::Client` | capabilities and response, whole and byte by byte, password and cookie credentials |
| `sweep_rdsaad_client_and_json_reader` | `rdsaad::Client`, `ServerNonce`, `AuthResult`, `AuthRequest` | nonce and result, whole and byte by byte; JSON nested 8 to 20,000 deep as arrays and as objects, a 70,000 octet string, a lone surrogate, out-of-range codes |
| `sweep_tsgu_client` | `tsgu::Client` | the packets of a whole sequence to the connected state, data, keepalive, service message, reauth, close; whole and in three-octet chunks; `authorize_tunnel`, `send_data`, `keepalive` called between |
| `sweep_session_static_channels_and_host` | `session::Session` with a `ChannelHost` | after a full join and activation, the RDPSND, RDPDR and `drdynvc` transcripts delivered as static channel traffic through the session, each message cut into 1,600 or 11 octet chunks; and a pass over the raw chunks (Channel PDU Header included) |

A seed transcript is asserted to run clean before any corruption (replies and events counted), and each state-bound sweep
also checks a limit. The clipboard driver is not repeated: `sweep_clip_session` of part 2 covers it, and the host test
attaches a `ClipChannel` only to see it receive nothing.

## Corpus and knobs

The same four counts per message as part 2 with the prefix `RDPKIT_R3_`, and smaller defaults because there are more
sweeps: `RDPKIT_R3_PREFIX` 500, `RDPKIT_R3_FLIPS` 400, `RDPKIT_R3_FORGE` 24, `RDPKIT_R3_NOISE` 100, all multiplied by
`RDPKIT_R3_SCALE` (default 1). A sweep whose case is expensive (the session, `rdpev`, the connection pairs) runs a
percentage of them (25 to 100).

Runtime, debug build, 32 cores, default knobs: about 35 s wall clock; about 50 s with `--test-threads=1`. The session
sweep is the longest (about 43 s alone).

## What fails a case

A panic; a case of one second or more (scaled by the machine's load, up to four times; `robustness.md`); more than the sweep's memory bound held at once; a limit broken, checked inside
the case. The watchdog aborts on a 30 s case or a 1 GiB request.

| Sweep | Memory bound | Limit checked in the case |
| --- | --- | --- |
| rdpsnd | 4 MiB | unconfirmed samples at most `max_unconfirmed`, a sample at most `max_sample`, formats negotiated at most those offered, every queued PDU encodes; the assembler never delivers over `max_bytes` and holds at most `max_fragments` |
| rdpdr | 8 MiB | open files at most `max_open_files` (also after 30 opens), pending requests at most `max_pending`, replies under `max_read` plus 64 KiB |
| rail | 4 MiB, 8 MiB for orders | pending executions at most `max_pending_exec` (also in the clock storm); a decode uses no more than it was given |
| camera | 8 MiB | events, device queue and enumerator queue at most their limits, also after a request storm |
| udp, udp2 | 16 MiB | no datagram over the MTU, no send over the queue limit accepted, no more data delivered than was sent plus one forged datagram, at most 5,000 datagrams per scenario |
| scard | 16 MiB | contexts at most `max_contexts`, an input over `max_input` answered `STATUS_NO_MEMORY` and not decoded, an unknown IOCTL dropped, a reply at most 1 MiB |
| rdpepc, rdpesp | 8 MiB | open jobs, cache entries, open files at most their limits, write and control completions at most the limits |
| rdpepnp, rdpexps, rdpeai, rdpegt, rdpev, rdpevor | 8 to 12 MiB | the queues and event lists at most their limits, mappings at most `max_mappings`, at most 1 MiB sent back in total |
| rdpedc | 4 MiB | table sizes at most the limits, a successful `process_bytes` uses between 1 and `len` octets |
| rdstls, rdsaad, tsgu | 4 to 8 MiB | none beyond the bound and the one-second case limit |
| session | 16 MiB | the host's outbox at most 4,096 messages |

The checks were verified by breaking the code once and reverting: `src/scard.rs` with the `max_input` test disabled failed
`sweep_scard_context_and_input_bounds`; `src/rdpdr.rs` with the open file limit disabled failed `sweep_rdpdr_session`, but
only after the 30 opens in a row were added (the transcript alone never reaches the limit of 6, so the first version of the
sweep passed with the limit removed).

## Result

No panic and no unbounded allocation was found. One case of unbounded-looking work was found and recorded as an ignored
test:

* `bug_rdsaad_bytewise_feed_is_quadratic`: `rdsaad::Client::feed` (`src/rdsaad.rs`) parses the whole buffered message
  again on every call, so a Server Nonce at the 64 KiB `MAX_MESSAGE` bound delivered one octet at a time costs about
  n squared over two steps: 24 s in a debug build (measured on this machine). The work is bounded by `MAX_MESSAGE`, but a
  peer that trickles octets pins a core. The live sweeps leave that case out for messages over 1,000 octets. A fix keeps
  the parse position (or waits for the closing brace) and parses once.

`rdstls::Client` and `tsgu::Client` do not have the problem (fixed lengths; `peek_len` is constant time).

## Not covered

* The clipboard driver (part 2) and the DVC manager itself (part 2); the manager is exercised here only as the carrier of
  the handlers.
* `rail` window orders are decoded and re-encoded but not run through a session: the session does not route them yet.
* `udp` and `udp2` run against the crate's own peer, so a corrupted datagram reaches states the peer produced; arbitrary
  states are reached by the forged storms.
* Cryptographic and TLS layers are the caller's.
