# Robustness sweep, part 6 (`tests/robustness_6.rs`)

`tests/robustness.rs` to `robustness_5.rs` are not edited. This file covers what the last round added to the server and
reuses the harness of part 5, copied: the deterministic corpus, the per-case watchdog, the counting allocator of
`testsupport/alloc_counter` and the `scenario_sweep` driver (a pristine run records the messages the peer sends to the
target; each is then replaced in turn by every corrupted form while the rest of the scenario still runs). The knobs are
`RDPKIT_R6_*`. No specification was read for it and no source was changed.

The connection scenarios run on a pair, `Rig`: `ServerSession` (message channel on, multitransport on, the connect-time hold
on or off, compression on or off) against the client `Session` with its automatic Auto-Detect answers. The client answers an
Initiate Multitransport Request itself (`S_OK` to the reliable one, `E_ABORT` to the lossy one). One scenario run is: the
connection to the hold, the connect-time measurement (RTT, bandwidth start, two payloads, stop), two multitransport requests,
a heartbeat and a refused one, the result message, the end of the hold (called twice), the heartbeat and the continuous
measurement in the Active state, a third multitransport request (to be refused), a tunnel for each outstanding request
(Create Request, Create Response, data, a bandwidth measurement with data PDUs between Start and Stop, a Network
Characteristics Result, data from the client), a slow-path update, a disconnect with an error and the client's disconnect.
Every packet the client sends, and every tunnel datagram the client end sends, goes through the hook; with `both` the
server's packets do too.

## What each sweep drives

| Test | Target | What is corrupted or driven |
| --- | --- | --- |
| `sweep_tunnel_server_create_request` | `tunnel::TunnelServer` | eight Tunnel Create Requests (right and wrong id, cookie and tunnel kind, one flipped cookie bit, zeros, `u32::MAX`) against both tunnel kinds and the store of two requests; limit: `Opened` only for a request that decodes to a store entry of that kind, at most one event and one reply, the next calls (data, `encode_data`, bandwidth start and stop) are safe |
| `sweep_tunnel_server_data_before_match` | `TunnelServer` | ten data, results and response PDUs as the first datagram; limit: nothing but a Create Request is accepted, the tunnel sends nothing, and the right request still opens it afterwards |
| `sweep_tunnel_server_open_data` | `TunnelServer` | twelve data PDUs (payloads, Bandwidth Measure Results for the measurement in progress and for another, zero and `u32::MAX` fields, connect-time results, requests only a server sends, unknown and truncated subheaders, two subheaders at once) fed three times to an open tunnel; limit: at most one results event for one measurement, the rate is `(byteCount * 8) / timeDelta`, a data event no longer than the datagram, no reply |
| `sweep_tunnel_bandwidth_storms` | `TunnelServer` with `TunnelClient` | 3,000 measurements in a row (start, data PDUs of 0, 1, 1,200 and 9,000 octets, stop, the answer back, the answer again, the stop three more times) on both tunnel kinds with a clock that runs forward, jumps back, sits around `u64::MAX` or stands still; 70,000 measurements (the sequence number wraps); 100,000 starts with forged results fed back; limit: one results event per measurement with `byteCount` equal to the octets sent, a reliable client answers a Stop once and a lossy one repeats the same answer |
| `sweep_multitransport_request_storm` | `ServerSession::send_multitransport_request`, `multitransport_tunnel_opened` | 50,000 requests with random ids, protocols and cookies and 50,000 `multitransport_tunnel_opened` calls, in the Active state and in the hold; limit: at most two requests accepted and in the store, each opens once |
| `sweep_hold_request_storm` | the hold | 20,000 rounds of RTT requests, payloads, heartbeats (refused) and, every 50, a bandwidth start, stop and result message, with the client reading and answering every 500 rounds, then the end of the hold |
| `sweep_hold_misordered_client_pdus` | `ServerSession` in the hold | the client packets of a plain connection (Confirm Active, finalization, input, ...) and of the held one, each fed to the held server before every packet of the held run (629 cases) |
| `sweep_server_helpers_at_every_stage` | every helper of the round | 600 seeds, each a connection (plain, with compression types 3 or 0, with the hold or not, multitransport or not, whole or in pieces of 7 octets, one way or both) in which two random helper calls are made after every packet either way: hold on and off, finish, multitransport request and tunnel opened with ids from 0 to 5, heartbeat, RTT, bandwidth start, payload of 0, 1, 100, 16,371, 16,372 or 70,000 octets, stop, result, message channel data, slow-path and fast-path updates |
| `sweep_connect_time_hold_client_packets` | the hold and everything after it | the scenario above, client packets corrupted (27 messages) |
| `sweep_connect_time_hold_both_directions` | same | the same with the server's packets corrupted too (62 messages) |
| `sweep_multitransport_and_heartbeat_active_both_directions` | multitransport and heartbeat without the hold | requests sent in the Active state, both directions (50 messages) |
| `sweep_multitransport_compressed_split_stream` | same, compression type 3, the stream in pieces of 5 octets | 62 messages |
| `sweep_heartbeat_to_client` | the client `Session`'s heartbeat reader | four heartbeats the server sends (5/3/2, 0/0/0, 255/255/255, 1/255/0) corrupted; 100,000 heartbeats |
| `sweep_rdp61_sender_hostile_sizes` | `send_slow_path_update`, `send_fast_path_update`, `send_channel` under compression types 3, 0, 1 and 2 | bodies of 24 sizes (0 to 5, 15 to 17, 31, 32, 49 to 51, 100, 1,000, 16,381 to 16,384, 32,767, 32,768, 65,535, 70,000) in nine patterns (zeros, one octet, noise, text, periods of 15, 16, 251, a period with a mismatch every 17 octets, a slowly changing pattern), each sent, sent again, followed by noise and sent once more, on one connection for each way to send (the output history is shared by all of them); limit: a slow-path update is read back by a level-1 receiver written in the test (type 3), a fast-path update and channel data come out of the client `Session` as they went in, an error queues nothing, a fast-path update is never more than an eighth larger than its body |
| `sweep_rdp61_sender_small_packet_storm` | the same | 5,000 small slow-path updates, alternating noise and text so that every other block restarts the history; the time is printed |
| `sweep_client_compressed_slow_path_type_0` to `_type_3` | the client `Session`'s slow-path decompression | five slow-path updates (text, noise, text, text, text) compressed with the type, each corrupted in turn in a fresh connection that has the earlier packets intact and the later ones after it |
| `sweep_client_compressed_fast_path_type_0` to `_type_3` | the client `Session`'s fast-path decompression | the same with fast-path updates (seven bodies, 120 to 40,000 octets, fragmented) |
| `sweep_client_forged_compression_fields` | both readers | on each packet of those transcripts, the earlier packets intact: every value of `compressedType` and twelve values of `compressedLength` (slow path), every value of `compressionFlags`, the four values of the `compression` bits, six forged `size` values and the four fragmentation values (fast path), and, for type 3, every value of the two level-1 flag octets: 18,720 cases |

## Knobs

`RDPKIT_R6_PREFIX` (500), `RDPKIT_R6_FLIPS` (400), `RDPKIT_R6_FORGE` (24) and `RDPKIT_R6_NOISE` (100) are the per-message
counts, all multiplied by `RDPKIT_R6_SCALE` (1); the connection scenarios run 3 to 40 percent of them. `RDPKIT_R6_SEEDS` (600)
is the number of seeds of the stage sweep; the storm sweeps and the hostile-size sweep scale their counts with
`RDPKIT_R6_SCALE`. Runtime, debug build, default knobs, all 24 tests in parallel: 17 s wall clock on the machine that wrote
it (the longest is the forged compression fields, 17 s, then the multitransport scenario both ways, 7 s, and the hold both
ways, 6 s), about a minute of thread time in all; `RDPKIT_R6_SCALE=4` 25 s.

## What fails a case

A panic; a case of one second or more (scaled by the machine's load, up to four times; `robustness.md`) (twenty seconds for the storms, five for the hostile sizes); more than 64 MiB held at
once; a limit broken, checked inside the case. The watchdog aborts on a 30 s case or a 1 GiB request.

| Sweep | Limit checked in the case |
| --- | --- |
| connection scenarios, stage sweep | at most 70,000 octets buffered by the server; server events at most the octets fed plus the helper calls plus 64; at most two multitransport requests outstanding; no security cookie in the `Debug` output of the server; the pristine run reaches the hold, then Active, on both ends |
| `TunnelServer` | see the table: a tunnel opens only for a request that is in the store with that kind; events and replies bounded by the datagram |
| client readers | at most 64 MiB of update and channel data delivered (and under 4,096 times the octets fed plus 64 KiB), events at most the octets fed plus 64 |

## Result

24 tests, all passing; also at `RDPKIT_R6_SCALE=4`. The checks were verified by breaking the code twice and reverting: with
the one-request-per-protocol rule removed from `ServerSession::send_multitransport_request` (the `any` in
`src/server_session.rs`), `sweep_multitransport_request_storm` fails ("40000 multitransport requests were accepted" of
50,000); with the cookie comparison of `cookie_eq` in `src/tunnel.rs` made constant, `sweep_tunnel_server_create_request`
fails (a tunnel opened for a request that matches nothing, 261 cases in the first seed). While the harness was being
written two sweeps were wrong, not the code: a helper battery whose calls queued packets the client answered, which poked the
battery again and grew without bound (now capped at 400 calls), and a size sweep that never fed the slow-path packets to the
client although the session has one output history for slow-path, fast-path and channel data (now one connection for each
way). No panic, unbounded allocation or quadratic work was found, so no row was added to `ROADMAP.md`.

Measurements, none a finding:

- 5,000 small slow-path updates (alternating noise and text, every other block restarting the history) took 288 ms for
  type 3, 147 ms for type 0, 129 ms for type 1 and 202 ms for type 2 in a debug build, about 58 microseconds an update for
  type 3. The sender's restart clears the 2,000,000 octet history only up to its high-water mark and the 128 KiB hash table;
  the receiver (`Rdp61Level1Decompressor::decompress` in `src/bulk.rs`) zeroes the whole 2,000,000 octets for every packet that
  carries `L1_PACKET_AT_FRONT`, whatever its size, so a hostile server makes the client do one 2 MB `fill` per packet it
  sends: a constant cost that does not grow with the input but is some 30,000 times a 64 octet packet. It is within the
  specification (3.1.8.2.2.2: the flag means the history "MUST be reinitialized (by filling it with zeros)") and was not turned
  into a finding; a high-water mark like the sender's would make the cost follow what was written. No loop of such packets
  was timed. Done since (2026-12-04, `docs/notes/bulk.md`, `tests/audit_bulk.rs`): the restart now clears
  `history[..offset]`, which is the same buffer (everything from the offset on is still zero), proved equal to the full
  fill over random packets and bounded in cost by a test.
- The slowest storm case, 70,000 measurements on a lossy tunnel so that the sequence number wraps, took 1.4 s in a debug
  build.

## Not covered

* The RDP 6.1 level-2 stage (the sender never chains it) and `L1_INNER_COMPRESSION` input on the client are `bulk.rs`'s;
  the forged level-1 octets are fed but the inner stage is only reached through a corrupted first octet.
* The tunnel is driven as datagrams: the transports below it (`udp`, `rdgudp`, DTLS) are `robustness_2.rs` and `_3.rs`'s.
* The multitransport request under Standard RDP Security (an RSA operation per case) and the connect-time hold with an
  encrypted Client Info are `robustness_4.rs`'s kind of scenario; these scenarios run under TLS.
* Hostile VCChunkSize values for compressed channel data: the server clamps the value to 1,600 to 16,256 octets, so no
  chunk reaches the 16,383 octet limit of the level-1 block; not swept.
