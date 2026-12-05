# Mutation audit of the channel drivers and transports, 2026-12-04

Run against commit 83f83f4. Scope: `clip`, `clip_session`, `dvc`, `dvc_manager`, `dvc_server`, `egfx_client`,
`egfx_server`, `rdpsnd`, `rdpdr`, `rdpdr_server`, `rail`, `rail_server`, `camera`, `scard`, `tunnel`, `udp`, `udp2`,
`rdgudp`, `rpce`, `tsgu`, `tsgu_rpc`, `channel_host`, `server_channel_host`, `update_server`. The aim was to find tests that
cannot fail: a one-line change to `src/` that no test notices.

## Counts

| | Mutants |
| --- | ---: |
| Generated (sampled at random, 24 modules, by line) | 480 |
| Run (the first 335 of the shuffled list; the rest were not run, the machine was too loaded) | 335 |
| Not valid (the change did not compile) | 13 |
| Valid | 322 |
| Killed by the module's own test targets | 249 |
| Killed by the wider list of targets that exercise the module (`robustness*`, `second_reader*`, the server and session tests) | 18 |
| **Killed by existing tests, total** | **267** |
| Survived every existing test | 55 |
| of these, killed by a test added in this audit | 39 |
| of these, equivalent (reasons below) | 9 |
| of these, left open (reasons below) | 7 |

Mutants per module (run): camera 14, channel_host 7, clip 12, clip_session 14, dvc 4, dvc_manager 10, dvc_server 5,
egfx_client 14, egfx_server 10, rail 30, rail_server 12, rdgudp 9, rdpdr 39, rdpdr_server 10, rdpsnd 15, rpce 18, scard 31,
server_channel_host 8, tsgu 15, tsgu_rpc 24, tunnel 2, udp 12, udp2 9, update_server 11. The sample is proportional to file
size, so `rdpdr`, `rail`, `scard` and `tsgu_rpc` carry the most; `dvc`, `tunnel` and `dvc_server` are thin and should be
sampled again before anyone claims them audited.

No surviving mutant revealed a bug in `src/`; no `#[ignore]` test and no ROADMAP row were added.

## Method

The driver is a set of Python scripts outside the repository (`D:\temp\claude\audit_chan\audit_chan_*.py`). A generator
reads each module and lists sites for one textual change each: a comparison flipped (`==`/`!=`, `<`/`<=`, `>`/`>=`), `&&`
and `||` swapped, `+` and `-` swapped, `+ 1`/`- 1` moved by one, a shift amount or an integer or hexadecimal literal changed
by one, `.min`/`.max` swapped, an `if` condition negated, and a whole statement deleted (replaced by `;`). Comments, strings,
attributes, `use` lines and signatures are skipped. One site per line is picked at random, per module in proportion to its
length, with a fixed seed.

A runner applies the change to `src/<module>.rs`, builds, runs the test targets that import the module (`cargo test --test
<name>`, never the whole suite), records killed, survived or invalid (compile error), and restores the file from its saved
bytes. After every batch `git diff --stat` was empty, with `git checkout -- src` as the safety net. A hung test is a kill
(timeout). Two passes: the module's own targets first; the survivors again against every other target that imports the
module, in a separate copy of the repository so the two passes ran in parallel. To fit the loaded machine the runner later
batched mutants in different modules that cannot reach each other's targets (a conflict check over the crate's `use`
graph and the tests' imports), built once, ran each target alone, and attributed a failing target to the mutant whose list
holds it.

Every new test was proved: it passes on the clean source, and it fails when its mutant is applied again (one of the first
tests passed only because the proof run did not check the clean source; it was fixed and every test was then run on the
clean source as well).

## Tests added

In `tests/audit_chan.rs`: `rdpdr` general capability length (588), `update_server` compression history kept after a good
build (868), `dvc_manager` handler told on a local close (1126), `StaticChunk::first`/`last` (135), default caps
`rdpdr_server` 256 and `egfx_server` 256 (116, 140), `server_channel_host` `queue_routed` (981), the audio server's
datagrams (496), the drive server channel's events (596), `channel_host` RAIL timer events (569), `egfx_server` scaled
mapping before confirmation (950), `FileBasicInformation::LEN` (834), `tsgu_rpc` empty machine name (747), `scard` NULL
`CardIdentifier` (1240), and a constants test (below).

In the module test files: `tests/tsgu_rpc.rs` (refused CloseChannel drops the handle, 2085), `tests/camera.rs` (outgoing
queue bound 1712, a second enumeration channel 1091, a started stream is listed selected 1416), `tests/clip_session.rs`
(file contents need a remote Format List 1082; a short format name keeps 15 units 358), `tests/egfx_client.rs` (codec
contexts survive deleting another surface 1009, map of an unknown surface 1233, a persistent entry with a zero side 245),
`tests/server_channel_host.rs` (a server close reaches the client 1026), `tests/rail_server.rs` (a cached icon of an
unknown window 940), `tests/scard.rs` (multi-string bound 1751, ATR mask bound 1815, handle length 240),
`tests/clip.rs` (an unknown capability set on the wire 748), `tests/udp.rs` (`max_payload` = MTU less 92, 87; three later
acknowledgements declare a loss before the timer, 1733; the ACK-of-ACKs period, 92), `tests/udp2.rs` (acknowledgement gap
scale boundary 161), `tests/dvc_manager.rs` (a repeated channel id in unsorted lists 765).

Constants pinned from the specification pages (read from the local `openspecs` tree, because the `openspecs_*` tools'
index was out of date that day): `TF_PROFILETYPE_KEYBOARDLAYOUT` 0x0002 and `GUID_PROFILE_CANTONESE` (MS-RDPERP),
`RPC_C_AUTHN_LEVEL_CONNECT` 0x02 and the `bind_nak` extended-error signature 90740320-fad0-11d3-82d7-009027b130ab
(MS-RPCE), `TSG_MESSAGING_CAP_SERVICE_MSG` 0x00000008 (MS-TSGU).

## Equivalent mutants

| Mutant | Why it cannot change behaviour |
| --- | --- |
| `egfx_client.rs` 1006, `scaled.remove` on delete | A delete also removes `mapped`; a surface drawn again needs a new map, and both map PDUs overwrite or clear `scaled`. |
| `egfx_client.rs` 1648, `with_capacity(len * 4)` to `len + 4` | A capacity hint only. |
| `rdgudp.rs` 335 and 336, the 70 fragment cap in `fragment_connect` | `pktLen` is 16 bits, so a request is at most 66 pieces; the cap is not reachable from this side (the receive side has its own test). |
| `rdpsnd.rs` 1356, `unwrap_or(0)` on `try_from(v & 0xFFFF)` | The conversion of a masked 16 bit value cannot fail. |
| `rdpdr_server.rs` 883, `abandoned.clear()` in `terminate` | The field is private and nothing reads it once the state is `Terminated`. |
| `tsgu.rs` 1150, `buf.clear()` when failed or closed | `feed` refuses input in those states before the buffer is read. |
| `udp.rs` 1948, `total <= 0` to `< 0` | With zero the loop does not run and the empty run list encodes to nothing, the same as the early return. |
| `rail.rs` 2865, `num_caches` 0 to 1 in an empty table | `num_entries` is 0 as well, so the location check (`id >= caches \|\| entry >= entries`) fails either way. |

## Left open

| Mutant | Why it is not killed |
| --- | --- |
| `egfx_server.rs` 811, `>` to `>=` when the pending batch exactly fills `max_message_bytes` | Observable as one earlier flush; needs a message sized to the byte. |
| `rdpdr.rs` 4634, `announced = true` | Not seen to change an output; the effect (re-announce after a reconnect) was not constructed. |
| `rdpsnd.rs` 1121, default `pitch` 0x0001_0000 | A default value; the specification text was not read to pin it. |
| `rpce.rs` 54, `PTYPE_CO_CANCEL` 18 | The value is DCE 1.1 RPC (C706), not printed in the MS-RPCE pages read; unverified, so not pinned. |
| `udp.rs` 1593, `last_tx_ms = now` at the end of the handshake | Moves the first keepalive timer; no test sits at that boundary. |
| `update_server.rs` 52 and 164, `MAX_BITMAP_RECT_DATA` and its `>` | An uncompressed rectangle is a multiple of four octets, so 0xFFFF is reachable only by a hand-built RLE stream of exactly that size. |

## Not covered

- Mutants not run: 145 of the 480 generated.
- Operators that change several lines, reorder arguments or replace whole expressions were not applied.
- Hangs and timeouts count as kills; a mutant killed only by a timeout (for example one `rail` mutant) shows the module is
  under test, not that a precise assertion exists.
