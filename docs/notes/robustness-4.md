# Robustness sweep, part 4 (`tests/robustness_4.rs`)

`tests/robustness.rs`, `robustness_2.rs` and `robustness_3.rs` are not edited. This file covers the modules added after
part 3 and reuses their harness (deterministic corpus, per-case watchdog, the counting allocator of
`testsupport/alloc_counter`, copied). No specification was read for it and no source was changed. Seed octets come from
the modules' own tests (which cite their dumps) or are built with the modules' encoders.

Two drivers are new. `scenario_sweep` runs a *scenario*: the target and a well-behaved peer (the crate's own client, or
hand-built messages), where every message the peer sends to the target passes through a hook. A pristine run records the
messages; each is then replaced in turn by every corrupted form while the rest of the scenario still runs, so each state
the exchange reaches is hit by hostile bytes. `sweep_seeds` corrupts plain seeds for the stateless decoders.

## What each sweep drives

| Test | Module | What is corrupted or driven |
| --- | --- | --- |
| `sweep_server_session_tls`, `_standard_*`, `_credssp_handoff` | `server_session::ServerSession` against `session::Session` | every client packet of a whole connection (Connection Request to Active, then channel data, slow and fast path input, shutdown request, disconnect): TLS, TLS with the message channel, Standard RDP Security at 128-bit levels 3 and 1 and FIPS (so every encrypted PDU gets flipped octets), PROTOCOL_HYBRID and HYBRID_EX with the `TSRequest`s of the hand-off passed through `credssp_receive`; also fed whole, in 1, 5 and 7 octet pieces |
| `sweep_server_session_stream_bombs` | `ServerSession` | headers claiming 65,535 / 32,767 octets followed by junk, 10,000 fast-path input PDUs, Channel PDU headers claiming 4 MiB on every static channel |
| `sweep_licensing_server`, `sweep_licensing_keys_hostile_lengths` | `licensing_server` | new licence, current, renewable, unusable with refusal, unreachable, personal flows (client messages decoded with `LicensePdu::decode`, then `handle`); `LicensingKeys` with data of 0 to 1 MiB and every byte as premaster and random |
| `sweep_dvc_server_*` | `dvc_server::DvcServerManager` with `DvcManager` as peer | capabilities response, create responses (one refused), echoed fragmented data, soft-sync response, tunnelled data, close; compressed and not; storms of soft-sync responses (up to 30,000 tunnels), Data First claims to `u32::MAX`, cap-edge messages, channel cap |
| `sweep_egfx_server_*` | `egfx_server::EgfxServer` | advertise, acknowledgements (normal, suspend, unknown frame, two in one message), QoE, cache import offers, re-advertisement, under both unacknowledged policies; 3,000 acks in a message, 100,000 and 200,000 frames, every builder with zero, maximum and out-of-range arguments |
| `sweep_update_server_*`, `sweep_fast_path_builder_edge_sizes` | `update_server` | `bitmap_rect` and `tile_bitmap` for every depth (valid and not), size, image kind and coding, compared in the client `Framebuffer`; pointers either side of every limit; surface commands; slow-path PDUs around 65,535; `FastPathBuilder` at every PDU size edge, fragmentation size and compressor, reassembled and decompressed back |
| `sweep_nscodec_and_planar_encoders`, `sweep_clearcodec_encoder`, `sweep_rfx_progressive_encoders`, `sweep_display_rle_compress` | the encoders | NSCodec and planar at every level and flag, ClearCodec with caches across three images, RLGR1 and RLGR3 at every length to 65,537, `encode_tile` with good and bad quantisation, progressive first and upgrade passes over random layouts and bit positions, `rle_compress`; round trips compared where the format is lossless |
| `sweep_rdpdr_server*` | `rdpdr_server::Server` with `rdpdr::Session` | the client's announce, completions of create, read, write, FSCTLs, queries, notify, closes; opens past the limit, forged completions, device lists claiming `u32::MAX` devices |
| `sweep_rail_server*` | `rail_server::RailServer` | the client PDUs of every kind with execute requests past the cap and a clock storm; window and notification-icon order builders with oversize titles, rectangle lists and icons |
| `sweep_rdpsnd_server_*` | `rdpsnd::SndServer` | the client reply, quality mode, training confirm and wave confirms on both the channel and the UDP receive path, versions 2, 5 and 8; UDP, encrypted and plain samples of 0 to 200,000 octets at every fragment size |
| `sweep_rpce_*`, `sweep_ndr`, `sweep_tsgu_rpc_*`, `sweep_rdgudp_*` | `rpce`, `ndr`, `tsgu_rpc`, `rdgudp` | every PDU kind and the client with and without a security provider; a reader driven by the input; every TsProxy packet, call and return under every opnum; the TsProxy sequence of MS-TSGU 4.1.1 with the gateway's messages corrupted; datagrams, the fragment assembler (100,000 forged fragments), `fragment_connect`, the client |
| `sweep_fsctl_decoders`, `sweep_notify_and_directory_decoders` | `rdpdr::fsctl`, `notify`, directory information | every listed FSCTL code (and neighbours) for requests and replies from canonical seeds found by decoding patterned buffers; notify and directory buffers of every class |

Where a decoded value has an encoder the case also checks that it re-encodes to something that decodes to the same value.
A counter (`checked`) records round trips actually compared, and the encoder tests fail if too few were, so a sweep whose
inputs were all refused cannot pass.

## Knobs

`RDPKIT_R4_PREFIX` (500), `RDPKIT_R4_FLIPS` (400), `RDPKIT_R4_FORGE` (24) and `RDPKIT_R4_NOISE` (100) are the per-message
counts, all multiplied by `RDPKIT_R4_SCALE` (1). A sweep whose case does real work runs a percentage of them (the Standard
RDP Security connections do an RSA private operation per case, about 10 ms in a debug build, so run 3 to 10 percent; each
setting is its own test so they run in parallel). Runtime, debug build, default knobs, all 36 tests in parallel: about
61 s wall clock, the FIPS connection being the longest (about 60 s alone); about 36 s when the Standard RDP Security
fractions were halved.

## What fails a case

A panic; a case of one second or more (scaled by the machine's load, up to four times; `robustness.md`); more than the sweep's memory bound held at once; a limit broken, checked inside the
case. The watchdog aborts on a 30 s case or a 1 GiB request.

| Sweep | Limit checked in the case |
| --- | --- |
| `server_session` | at most 70,000 octets buffered after the case (read from `Debug`), events no more than the octets fed plus 64 |
| `dvc_server` | at most `max_channels` channels, delivered octets bounded, a 40-round exchange goes quiet, a message of exactly `max_message` delivered and one over it not |
| `egfx_server` | unacknowledged frames at most the window, surfaces at most `max_surfaces`, events at most `max_events`, outbox at most its bound |
| `update_server` | every fast-path PDU at most the maximum, decodes with no trailing octets and reassembles (and decompresses) to the updates given; a pointer that passes `check_pointer` encodes; slow-path PDUs at most 65,535 |
| encoders | refused exactly when out of range, accepted output decodes with our decoder, lossless settings compare equal (NSCodec level 1 within 3 steps: its transform rounds, see `nscodec.md`) |
| `rdpdr_server`, `rail_server`, `rdpsnd_server` | open files, outstanding requests, pending executions, windows, notification icons and unconfirmed samples at most their limits |
| `rpce`, `tsgu_rpc`, `rdgudp` | calls in flight at most `max_calls`, assembled connect request at most 70 fragments, built datagrams at most the data plus 64 |

## Result

36 tests, all passing. The checks were verified by breaking the code once and reverting: with the unacknowledged-frame
cap of `src/egfx_server.rs` disabled, `sweep_egfx_server_storms_and_builders` fails ("5 unacknowledged, window 4").
No panic and no unbounded allocation was found in these modules.

Two assertions written first were wrong and were corrected, not findings: NSCodec level 1 is not exact (the AYCoCg forward
transform rounds, as `nscodec.md` says), and `rdgudp::Client::send_data` does not cap a datagram at `fragment_limit` (that
number is advice for the caller's DTLS layer, per its documentation).

## Not covered

* `rdgudp::fragment_connect` takes a caller-chosen padding size and resizes the first datagram to it; a value near
  `usize::MAX` would abort the process on allocation. It is a caller parameter (the client passes at most 65,435), so it is
  noted here and not run.
* Authentication providers behind `rpce::Auth` other than the test one; the TLS and DTLS layers are the caller's.
* `ServerSession` is driven by this crate's client, so a corrupted packet reaches states the client produced; arbitrary
  states are reached by the noise cases and the stream bombs.
