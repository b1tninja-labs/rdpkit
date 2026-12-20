# Robustness sweep, part 2 (`tests/robustness_2.rs`)

`tests/robustness.rs` is not edited. This file covers the modules added after it, which keep state across messages, so a
single-buffer decoder sweep does not reach their interesting states. Each sweep replays a valid transcript and corrupts
one message of it at a time. No specification was read for it, and no source was changed.

## Modules and what each sweep drives

| Test | Module | Transcript corrupted |
| --- | --- | --- |
| `sweep_clip_session` | `clip_session` | a client and a server through initialization, a file list, lock, file size and range requests, unlock, a text paste and a refused paste (every PDU on the wire, either direction), plus noise into fresh sessions of both roles |
| `sweep_egfx_client_and_screen` | `egfx_client`, `screen` (`apply_egfx_client`), `planar`, `progressive`, `clearcodec` via the driver | three scenarios: every command PDU and codec; progressive first pass and upgrade; the same with the Reduce-Extrapolate DWT. Output painted onto three screens of different starting size after each message |
| `sweep_egfx_default_limits_forged_sizes` | `egfx_client` | forged `ResetGraphics` and `CreateSurface` sizes against the default `EgfxLimits` |
| `sweep_progressive` | `progressive` | the `Decoder` alone, with a 16 tile per call and 32 context budget; first pass then upgrade; tile budget refusal |
| `sweep_planar` | `planar` | five valid streams (raw, RLE, colour loss, chroma subsampling) against nine dimensions including forged ones; `decode_rle_plane` alone |
| `sweep_bulk_ncrush_and_rdp8` | `bulk` | the RDP 6.0 (NCRUSH) decompressor on three chained packets from `Rdp6Compressor`, both bit orders, every flags octet; the RDP 8.0 and Lite decompressors on chained segments |
| `sweep_tunnel` | `tunnel` | a lossy and a reliable tunnel's datagrams: create response, bandwidth start and stop, network characteristics, unknown subheader, payload; `TunnelPdu` and `Subheader` decode on their own |
| `sweep_dvc_manager_routed_and_compressed` | `dvc_manager` | a v3 session: two channels, fragmented and compressed data on the static channel and on both tunnels, soft-sync, close; the send and queue paths exercised after every step; steered noise on every route |
| `sweep_dvc_manager_compressed_send` | `dvc_manager` (`DvcLimits { compress: true, .. }`), `bulk::Rdp8LiteCompressor`, `Rdp8Decompressor::new_lite` | a v3 session of two channels (a static channel, then a UDPFECR and a UDPFECL tunnel after soft-sync) whose handler echoes every message, so the replies are compressed: plain fragmented messages in, the echo out. After every step, every send path (`send_routed`, `send`, `queue_message` with `next_outbound`) is driven with messages of 1 and 1,591 octets, and of 0, 1, 1,590, 1,591 octets at two steps (and 64 KiB, `max_message`, in the clean run), in four contents (a run, a phrase, noise, noise repeated); steered by bounded corruption of each incoming PDU |
| `sweep_lite_compressor` | `bulk::Rdp8LiteCompressor` | every size 1 to 300 and the boundaries 511 to 513, 1,023 to 1,025, 1,589 to 1,592, 2,047/2,048, 4,095 to 4,097, 5,791 to 5,793 and 8,189 to 8,192, four contents each, with a fresh context and with one chained context (its 8,192 octet history wraps); an empty block and an 8,193 octet block refused with the history untouched; a second block repeating the first at a distance of exactly 8,192 octets and at 1, 2, 3 and 100 more; 400 chained blocks of random size |
| `sweep_credssp_server_ntlm` | `credssp_server` | the client's three messages, bare NTLM and SPNEGO NTLM |
| `sweep_credssp_server_kerberos` | `credssp_server`, `ServiceKeyAcceptor`, `EncTicketPart` | the client's three messages with a real sealed ticket (AES256 and RC4-HMAC); corrupted ticket plaintext re-sealed and offered in a well-formed AP-REQ |
| `sweep_enc_ticket_part` | `kerberos::EncTicketPart` | `decode` (with `encode` and `check_validity` on what decodes) on a full and a minimal part; `open` over a corrupted ciphertext |

The compressed-send sweep checks what a peer would see. A mirror holds one `Rdp8Decompressor::new_lite()` per channel and is fed every PDU the manager emits, in order, from `handle_routed`, `send`, `send_routed` and `next_outbound`; it reassembles Data First and Data PDUs. A case fails when an emitted PDU does not decode, exceeds `max_pdu`, is compressed on the lossy tunnel, is refused by the Lite decoder (a wrong history, a wrong `Length`), or reads back as anything but the original message (for the echo, the message the handler was given). A message the manager refuses (`queue_message` over `max_queued`) must leave the channel's compression context alone: the mirror stays in lockstep with the compressor, so a refusal that changed it would fail the next message. The clean transcript is asserted to compress on the static channel and on the reliable tunnel and to send plain on the lossy one.

A seed transcript is asserted to run clean before any corruption (the clipboard flow has no error, the EGFX transcripts
raise no `Malformed`, `Protocol`, `Failed` or `CapsMismatch` event, the progressive tile paints, the NTLM and Kerberos
exchanges complete), so the corruption starts from states that exist.

## Corpus and knobs

Per message: every truncation, single-bit flips, forged `u16`/`u32` length fields (both byte orders, 0/1/max/max-1),
trailing junk, and xorshift noise (random buffers, half led by the seed's first octets, and the seed with one to four
octets replaced). Everything is deterministic. The counts below are per message; `RDPKIT_R2_SCALE` (default 1)
multiplies all four, and each can be set alone. A sweep that does real work per case (cryptography, pixels) runs a
percentage of them.

| Variable | Default | Meaning |
| --- | --- | --- |
| `RDPKIT_R2_SCALE` | 1 | multiplier on the four counts |
| `RDPKIT_R2_PREFIX` | 1500 | truncations per message (all of them below this length, strided above) |
| `RDPKIT_R2_FLIPS` | 1200 | single-bit flips per message (all of them when the message has fewer bits) |
| `RDPKIT_R2_FORGE` | 40 | positions that get forged `u16`/`u32` values |
| `RDPKIT_R2_NOISE` | 200 | random cases per message |

Runtime, debug build, 32 cores, default knobs: about 35 s wall clock (about 70 s with `--test-threads=1`; the two sweeps added after that measurement take about 14 s and under 1 s, the first at 5 percent of the knobs). With
`RDPKIT_R2_SCALE=6 RDPKIT_R2_PREFIX=100000` it is 2 min 18 s. The EGFX sweep dominates (it decodes progressive tiles per
case).

## What fails a case

A panic; a case of one second or more (scaled by the machine's load, up to four times; `robustness.md`) (20 s in the default-limits sweep, whose inputs legitimately ask for a 100 MiB
output buffer); more than the sweep's memory bound held at once; a documented limit broken, checked inside the case. The
watchdog aborts the process on a 30 s case or a 1 GiB allocation request.

| Sweep | Memory bound | Limit checked in the case |
| --- | --- | --- |
| clip_session | 16 MiB (policy `max_format_data` and `max_file_data` 1 MiB) | none beyond the bound |
| egfx_client+screen | 40 MiB, with `EgfxLimits` set to 4 MiB surfaces, 2 MiB cache, 4 MiB output, 1 MiB message, 16 progressive tiles | replies at most 1 MiB, queued events at most `max_events`, damage list at most 257 |
| egfx_client default limits | `max_surface_bytes + 2 * max_output_bytes + 64 MiB` | none beyond the bound |
| progressive | 16 MiB | tile contexts at most the limit, tiles applied per call at most the limit, a stream over the tile budget refused with no state |
| planar | 64 MiB | pixel output is exactly `width * height * 4` |
| bulk | 64 MiB | NCRUSH output at most max(64 KiB, input length); RDP 8.0 output at most the `max_output` argument |
| tunnel | 64 MiB | reply octets at most 8 times the datagram, a data event no longer than its datagram |
| dvc_manager | 16 MiB, with `DvcLimits` of 64 KiB messages and queue, 4 channels, 1600 octet PDUs | no PDU over `max_pdu`, the outbound queue drains |
| dvc_manager compressed send | 16 MiB, the same limits with `compress: true` | no PDU over `max_pdu`, none compressed on the lossy tunnel, every message read back by the Lite decoder, the queue drains |
| Lite compressor | 4 MiB | output at most two octets longer than the block, read back equal, 0 and 8,193 octets refused with the history untouched |
| credssp, kerberos | 16 MiB or 64 MiB | none beyond the bound |

The compressed-send checks were verified the same way: letting `will_compress` choose the lossy tunnel failed `sweep_dvc_manager_compressed_send` ("a compressed PDU on the lossy tunnel"), and raising the match distance bound of `Rdp8LiteCompressor::find` by 100 failed `sweep_lite_compressor` (the Lite decoder refused a distance beyond its history) only once the far-repeat case was added: the other contents never repeat at a distance above 4,096. Compressing every message with a fresh `Rdp8LiteCompressor` instead of the channel's did not fail anything, correctly: a block that references no history decodes the same with or without the receiver's history, so the lockstep check cannot see it (it only costs compression).

The checks were verified by breaking the code once: a temporary unchecked slice in `planar::decode_rle_plane` and a
disabled tile budget in `progressive::Decoder::process` each failed their sweep, and both edits were reverted.

## Result

No panic, no unbounded allocation and no limit violation was found at the default knobs or at `RDPKIT_R2_SCALE=6`, and none in the compressed send path or the Lite compressor. No
`#[ignore = "bug: ..."]` test was recorded.

## Not covered

* `planar::decode` called with a `height` near `usize::MAX` and a `width` of 0 loops over the rows doing nothing. Callers
  pass `u16` dimensions, so the sweep stays within them.
* The client side of the `CredSSP` exchange is `credssp.rs`, covered by `tests/robustness.rs`.
* A reachable allocation is bounded by the limits the caller sets; the sweep checks the limits hold, not that the
  defaults are small (the default `EgfxLimits` admit about 0.5 GiB).
