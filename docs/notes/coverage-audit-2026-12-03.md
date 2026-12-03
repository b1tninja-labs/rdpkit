# Specification coverage audit, 2026-12-03

Scope: which parts of the [MS-RDP*] family have no `ROADMAP.md` row and no `src/` module. Method: `openspecs_docs` for the
catalogue, `openspecs_outline` for MS-RDPBCGR, MS-RDPEGFX, MS-RDPEDYC, MS-RDPECLIP, MS-RDPEI, MS-RDPEPS, MS-RDPEMT,
MS-RDPEUDP, MS-RDPEUDP2, MS-RDPRFX, MS-RDPEA and MS-RDPEGDI, then `grep` of `src/` for each section's type or constant,
at commit b699773. Nothing here was read beyond the outline: the section numbers below are outline-verified (the page
exists with that title), not read, so a row's implementer reads the section before the row lands (`AGENTS.md`, invariant 2).
Not outlined, only catalogued by page count: MS-RDPEUSB, MS-RDPEWA, MS-RDPEDISP, MS-RDPELE, MS-RDPNSC (already covered by
rows and `docs/notes/`), and every document in the "Catalogued only" table. This note proposes rows; it does not edit
`ROADMAP.md`.

## Names that do not exist

The catalogue has no `MS-RDPSND` and no `MS-RDPDR`. The `rdpsnd` channel is specified by **MS-RDPEA** (Audio Output
Virtual Channel Extension) and the `rdpdr` channel by **MS-RDPEFS** (File System Virtual Channel Extension). The
catalogue also holds the following [MS-RDP*] pages the brief did not list (page counts from `openspecs_docs`): MS-RDPADRV 43,
MS-RDPCR2 461, MS-RDPEAI 112, MS-RDPEAR 108, MS-RDPECAM 166, MS-RDPECI 73, MS-RDPEDC 91, MS-RDPEECO 49, MS-RDPEGT 57,
MS-RDPEL 71, MS-RDPEMC 107, MS-RDPEMSC 76, MS-RDPEPC 106, MS-RDPEPNP 128, MS-RDPERP 278, MS-RDPESC 267, MS-RDPESP 91,
MS-RDPET 43, MS-RDPETXT 144, MS-RDPEV 204, MS-RDPEVOR 63, MS-RDPEXPS 234, MS-RDWR 63 and the overview MS-RDSOD 59.

## What is covered (verified by grep)

- MS-RDPBCGR 2.2.1 (connection sequence PDUs), 2.2.7 (capability sets, all listed types), 2.2.8.1.1 and 2.2.8.1.2
  (slow and fast-path input, except the two events below), 2.2.9 (basic output, pointer, surface commands, fast-path
  updates), 2.2.10.1, 2.2.11, 2.2.12, 2.2.13 to 2.2.16, 3.1.8 and 3.1.9 (bulk and RLE), 3.2.5.3 (connection sequence
  as a client), 3.2.5.5, 5.3 (Standard RDP Security and FIPS): rows exist and the modules `x224`, `mcs`, `gcc`, `share`,
  `info`, `caps`, `update`, `fastpath`, `input`, `display`, `redirect`, `security`, `session` implement them.
- MS-RDPEGFX 2.2.1 to 2.2.3 and 2.2.5: all PDUs including 0x0016 to 0x0018 (`QoeFrameAcknowledge`,
  `MapSurfaceToScaledOutput`, `MapSurfaceToScaledWindow`), capability sets V8 to V107, `RDP_SEGMENTED_DATA`; ClearCodec
  (2.2.4.1) decoded. MS-RDPEDYC 2.2: all PDUs except the two compressed data PDUs (refused, `src/dvc.rs`).
  MS-RDPECLIP 2.2: all PDUs including file contents, metafile and palette payloads. MS-RDPEI, MS-RDPEDISP, MS-RDPEPS,
  MS-RDPELE: complete message sets. MS-RDPRFX 2.2.1 client caps, 2.2.2 and RLGR and DWT (colour step within one).
  MS-RDPEGDI 2.2.2.2: 22 primary, secondary and alternate-secondary orders decoded (`src/orders.rs`).

## Gaps

### A. Needed to connect and draw

These are the things a headless client on a modern server (Windows 10 / Server 2025) needs and does not have today.

| # | Gap | Spec sections | Evidence it is missing |
|---|---|---|---|
| A1 | No dynamic channel **manager**: nothing answers `DYNVC_CAPS` with a response, matches a Create Request's channel name to a handler, answers `DYNVC_CREATE_RSP`, or answers Soft-Sync. The PDUs encode and decode; the session surfaces `Event::Dvc` and offers `send_dvc` | MS-RDPEDYC 3.2.3, 3.2.5.1 to 3.2.5.3, 3.1.5.2.3 | `grep CapsResponse\|CreateResponse src/session.rs` finds none; `src/dvc.rs` is PDU codec plus a reassembler and a sender |
| A2 | No **EGFX client driver**: caps advertise on channel create, caps confirm, `ResetGraphics`, per-frame `FrameAcknowledge` (the server stalls without them), cache import. `Screen` consumes the PDUs and ignores `FrameAcknowledge`, `QoeFrameAcknowledge` | MS-RDPEGFX 3.3.5.1 to 3.3.5.23, 3.3.1.14 | `src/screen.rs` lines 1343-1348 match those PDUs and do nothing; no code builds an ack |
| A3 | **Early User Authorization Result PDU** after CredSSP (HYBRID_EX): not decoded, and `Session::security_upgrade_done` does not read it | MS-RDPBCGR 2.2.10.2, 3.2.5.10.2 | `grep -i "early user\|EUAR\|HYBRID_EX" src` finds nothing |
| A4 | **Disconnection**: Shutdown Request, Shutdown Request Denied, MCS Disconnect Provider Ultimatum (send and process), Status Info PDU. A server hang-up cannot be told from a fault | MS-RDPBCGR 2.2.2.1 to 2.2.2.3, 3.1.5.1.1, 3.1.5.1.2, 3.2.5.4.1, 3.2.5.4.2, 2.2.5.2, 3.2.5.7.2; T.125 (Disconnect Provider Ultimatum) | `grep -i "Shutdown\|Ultimatum\|StatusInfo" src` finds only a word in `update.rs`; `McsPdu` has no such variant |
| A5 | GCC client blocks **cluster, monitor, monitor extended, unused1**: held as `Unknown`. Multi-monitor at connect and session-ID reconnect need them | MS-RDPBCGR 2.2.1.3.5, 2.2.1.3.6, 2.2.1.3.6.1, 2.2.1.3.9, 2.2.1.3.10, 2.2.1.3.10.1 | `ClientBlock` has Core, Security, Network, Unknown only |
| A6 | **Network characteristics detection answering**: the request and response structures exist (`redirect::AutoDetectRequest`, `AutoDetectResponse`) but no state machine computes RTT, bandwidth and netchar responses; the session lists it as out of scope | MS-RDPBCGR 3.2.5.14, 3.2.1.17, 3.2.1.18, 3.2.2.2 | `src/session.rs` module doc "Out of scope" |
| A7 | **Persistent Key List PDU** (client, send): not built; only matters with persistent bitmap caches | MS-RDPBCGR 2.2.1.17, 3.2.5.3.17, 3.2.1.14, 3.2.1.15 | `src/session.rs` line 51 says so |
| A8 | **Relative mouse** and **QoE timestamp** input events, slow and fast path. The ROADMAP slow/fast input row already says "relative mouse not decoded"; the QoE event is not mentioned | MS-RDPBCGR 2.2.8.1.1.3.1.1.7, 2.2.8.1.2.2.6, 2.2.8.1.2.2.7 | `InputEvent`, `FastPathEvent` variants; `INPUT_FLAG_MOUSE_RELATIVE` exists in `caps.rs` only |
| A9 | **Progressive codec** (`RFX_PROGRESSIVE_*`): blocks, region, tile simple, first, upgrade, and the first/upgrade passes. `Screen` counts them unrendered. An open row names "progressive" in passing, with a stub that tests nothing specific | MS-RDPEGFX 2.2.4.2 and its subsections, 3.1.8.1, 3.3.8.2, 4.1.2 | `grep -i progressive src` hits `egfx.rs` and `screen.rs` only (codec id, counting) |
| A10 | **AVC420 / AVC444 / AVC444v2 stream envelopes** (metablock, quant-quality) and the **alpha codec** stream; no H.264 decoder | MS-RDPEGFX 2.2.4.3, 2.2.4.4, 2.2.4.5, 2.2.4.6, 3.3.8.3 | opaque in `egfx.rs`; decoding H.264 is an owner decision (below) |
| A11 | **Drawing orders are decoded but never executed**, and the client error PDUs (bitmap cache, offscreen, NineGrid, GDI+) are not built. Matters only for servers or sessions that do not use surface commands or EGFX | MS-RDPEGDI 2.2.2.3, 3.2.5.1 to 3.2.5.2, 3.1.1.1, 3.2.1 | `Screen::unrendered_orders`; no `*Error*` PDU in `orders.rs` |
| A12 | MS-RDPRFX **server capabilities container** (2.2.1.2) and the client `TS_FRAME_ACKNOWLEDGE_PDU` (2.2.3.1): no type found by grep (unverified: confirm by reading `caps.rs`/`rfx.rs`) | MS-RDPRFX 2.2.1.2, 2.2.3.1 | `grep -n "SRVR" src/rfx.rs` empty |

### B. Needed for common channels

| # | Gap | Spec sections | Note |
|---|---|---|---|
| B1 | **Clipboard state machine** (initialization sequence, copy, paste, lock bookkeeping, capability gating by direction); `src/clip.rs` is a codec | MS-RDPECLIP 3.1.5.x, 3.2.5.1.x, 1.3.2 | rung 3; depends on A1 |
| B2 | **Compressed DVC data** (`DATA_FIRST_COMPRESSED`, `DATA_COMPRESSED`): refused. The RDP 8.0 bulk decoder it needs already exists | MS-RDPEDYC 2.2.3.3, 2.2.3.4, 3.1.5.2.5, 3.1.5.2.6 | only seen over multitransport; depends on D6 |
| B3 | **Audio output** (`rdpsnd`): no module. PLAN Non-goals list audio, printers, drives, smart cards and cameras "until a consumer needs one" | MS-RDPEA 2.2.1 to 2.2.4, 4 | owner decision |
| B4 | **File system / drive redirection** (`rdpdr`) | MS-RDPEFS (224 pages, outline not read) | owner decision; non-goal today |
| B5 | **Remote Programs (RAIL)**: capability sets stay `Unknown`; no channel | MS-RDPERP (278 pages, outline not read); MS-RDPBCGR 2.2.7.2 | owner decision |
| B6 | Smart card, auth redirection (Remote Credential Guard), camera, video redirection, text input, mouse cursor, core input, location, geometry tracking, telemetry, echo, multiparty, composition, plug and play, print, XPS, serial and parallel | MS-RDPESC, -EAR, -ECAM, -EV, -EVOR, -ETXT, -EMSC, -ECI, -EL, -EGT, -ET, -EECO, -EMC, -EDC, -EPNP, -EPC, -EXPS, -ESP | outlines not read; none has a `src/` module or a row; MS-RDPEECO (echo) is the smallest and the usual first channel to prove a DVC manager |

### C. Niche or transport-gated

| # | Gap | Spec sections | Note |
|---|---|---|---|
| C1 | **Multitransport tunnel PDUs**: `RDP_TUNNEL_HEADER`, create request and response, data | MS-RDPEMT 2.2.1.1, 2.2.2.1 to 2.2.2.3, 3.1.5.x, 4.1, 4.2 | codec only needs no I/O; gated by D6. `redirect.rs` already carries the bootstrapping PDUs (MS-RDPBCGR 2.2.15) |
| C2 | **RDP-UDP** datagrams: SYN, SYN+ACK, ACK vector, FEC, source payload, correlation id, SYNDATAEX | MS-RDPEUDP 2.2.2.1 to 2.2.2.9, 3.1.1.6 (FEC), 4.1, 4.2 | codec plus FEC arithmetic is I/O free; congestion and retransmit logic is timer driven; D6 |
| C3 | **RDP-UDP2** packet header, ack, delay-ack, ack-of-acks, data header, data body, overhead payloads | MS-RDPEUDP2 2.2.1.1 to 2.2.1.3, 4.4 | D6 |
| C4 | **RDSTLS** (capabilities, password and auto-reconnect-cookie requests, response) | MS-RDPBCGR 2.2.17.1 to 2.2.17.4 | used by RDP-over-TLS with saved credentials, gateway and Hyper-V-adjacent hosts; credential-bearing, so D3 |
| C5 | **RDS AAD Auth** (server nonce, authentication request with RDP assertion, result) | MS-RDPBCGR 2.2.18.1 to 2.2.18.3 | Entra-joined hosts; token acquisition is outside the codec; D3 |
| C6 | Client Auto-Reconnect cookie handling beyond `ArcCsPrivate`/`ArcScPrivatePacket` PDUs (the use of the cookie in a new connection) | MS-RDPBCGR 2.2.4, 3.2.5.6 | partly built: PDUs exist; the reconnect flow does not |
| C7 | Encoders for secondary and alternate-secondary orders, a server-side anything | MS-RDPEGDI 3.3.5 | PLAN says "a server" is a non-goal |
| C8 | MS-RDPEA UDP wave PDUs, MS-RDPEDYC tunnelling of static channel traffic | MS-RDPEA 2.2.3.6, 2.2.3.7; MS-RDPEDYC 3.1.5.4 | depends on B3, C1 |

## Owner decisions this audit would need

- **D6** (already open): carry the UDP transports. C1, C2, C3 and B2 wait for it.
- **D7, new: channel scope.** PLAN's non-goals exclude audio, printers, drives, smart cards and cameras. Rows for B3 to B6
  need that sentence changed or a consumer named.
- **D8, new: H.264.** A10 needs a decoder or none. A pure-Rust decoder is a large dependency (`AGENTS.md`: "no dependency
  today"), and H.264 carries patent pools (D5 is the open patent question). The envelope parse (metablock and quant
  rects) needs no decision; pixel output does.
- **D3** (already open) gates C4 and C5, because both carry credentials or tokens.

## Proposed rows

Grammar `| Status | Obligation | Anchor | Test |`. Every row is `[open]`, so each needs its `#[ignore = "not implemented ..."]`
stub as the first test under `tests/<module>.rs` (`tests/roadmap_rows.rs` rule 5; a stub with no row fails rule 6). The test
names are suggestions. The first 80 characters of an Obligation are the row's id (`ROADMAP.md`, "Row identity"), so the
beginnings below are final wording. Rungs are `PLAN.md`'s ladder.

Ranking is by what unblocks a real session soonest, cost, and dependency order. Rows 1 and 2 are the two that turn the
existing PDU codecs into a client that completes a graphics session on a modern server.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | A sans-I/O dynamic channel manager on the `drdynvc` channel: answers `DYNVC_CAPS` (version negotiation), routes a Create Request by channel name to a registered handler and answers `DYNVC_CREATE_RSP` with success or `NO_LISTENER`, closes, answers Soft-Sync, and reassembles messages per channel with a bound on open channels (rung 3) | MS-RDPEDYC 3.2.3.1, 3.2.3.2, 3.2.5.1 to 3.2.5.3, 3.1.5.2.3, 3.1.5.2.4, 4.1, 4.2; `src/dvc.rs`; `src/session.rs` | `dvc::manager_negotiates_creates_routes_and_closes` |
| [open] | An EGFX client driver on the `Microsoft::Windows::RDS::Graphics` channel: advertises capability sets on create, adopts the confirmed set, tracks surfaces, cache and output mapping, acknowledges every `EndFrame` with `FrameAcknowledge` (queue depth, total frames decoded) and applies `ResetGraphics`, feeding `Screen`; the acknowledge arithmetic is read from 3.3.5.13, nothing is captured (rung 2) | MS-RDPEGFX 3.3.1.4 to 3.3.1.8, 3.3.1.14, 3.3.5.9 to 3.3.5.19, 2.2.2.13; `src/egfx.rs`; `src/screen.rs` | `egfx::driver_acknowledges_frames_and_adopts_confirmed_caps` |
| [open] | Early User Authorization Result PDU (`HYBRID_EX`): decode the 4-octet result after CredSSP, surface access denied as a typed event, and refuse to continue on denial; the session requests the protocol only when the caller opts in (rung 1) | MS-RDPBCGR 2.2.10.2, 3.2.5.10.2, 2.2.1.1.1, 2.2.1.2.1; `src/x224.rs`; `src/session.rs` | `session_flow::early_user_authorization_result_after_credssp` |
| [open] | Orderly disconnection: Client Shutdown Request, Server Shutdown Request Denied, MCS Disconnect Provider Ultimatum sent and processed with its reason, Server Status Info PDU, each as a typed `Session` event or transmit item, so a server hang-up is distinguishable from a fault (rung 0) | MS-RDPBCGR 2.2.2.1 to 2.2.2.3, 2.2.5.2, 3.1.5.1.1, 3.1.5.1.2, 3.2.5.4.1, 3.2.5.4.2, 3.2.5.7.2; T.125 Disconnect Provider Ultimatum (to read, `pdftotext` if `itu_*` lacks it); `src/mcs.rs`; `src/session.rs` | `session_flow::shutdown_and_disconnect_provider_ultimatum` |
| [open] | GCC client Cluster, Monitor, Monitor Extended and Unused1 data blocks typed in `ClientBlock`, with monitor-count and size limits, and `Config` able to request a multi-monitor desktop (rung 1) | MS-RDPBCGR 2.2.1.3.5, 2.2.1.3.6, 2.2.1.3.6.1, 2.2.1.3.9, 2.2.1.3.10, 2.2.1.3.10.1, 3.2.5.3.3; `src/gcc.rs` | `gcc::cluster_monitor_and_monitor_ex_blocks_round_trip` |
| [open] | Network characteristics detection answered by the `Session`: RTT measure responses, bandwidth measure start, payload and stop accounting with the byte-count and sequence-number state, results and sync messages, all driven by the caller's clock (rung 0) | MS-RDPBCGR 2.2.14.1, 2.2.14.2, 3.2.5.14, 3.2.1.17, 3.2.1.18, 3.2.2.2, 4.5; `src/redirect.rs`; `src/session.rs` | `session_flow::autodetect_rtt_and_bandwidth_are_answered` |
| [open] | Relative mouse and QoE timestamp input events, slow-path and fast-path, gated by `INPUT_FLAG_MOUSE_RELATIVE` and the corresponding capability; the first reverses the ROADMAP note "relative mouse not decoded" (rung 2) | MS-RDPBCGR 2.2.8.1.1.3.1.1.7, 2.2.8.1.2.2.6, 2.2.8.1.2.2.7, 2.2.7.1.6; `src/input.rs` | `input::relative_mouse_and_qoe_timestamp_events` |
| [open] | RemoteFX Progressive bitmap stream: block framing (sync, context, frame begin and end, region, quant tables), tile simple, first and upgrade, sub-band diffing state, the progressive entropy first and upgrade passes, as a decoder to dequantised sub-bands that reuses `rfx` for the inverse DWT; the 4.1.2 encode and decode example values are the vectors (rung 2) | MS-RDPEGFX 2.2.4.2, 2.2.4.2.1.x, 3.1.8.1, 3.3.8.2.1, 3.3.8.2.2, 3.3.8.2.3, 4.1.2; `src/egfx.rs`; `src/rfx.rs` | `egfx::progressive_decodes_the_spec_example_frames` |
| [open] | A clipboard channel state machine over the `cliprdr` static channel: capability exchange, monitor ready, temporary directory, format list and response, paste request and response, lock and unlock bookkeeping, direction gating of file transfer; payloads stay untrusted (rung 3) | MS-RDPECLIP 1.3.2.1, 3.1.5.2.x, 3.1.5.3.x, 3.1.5.4.x, 3.2.5.1.x, 4.1 to 4.5; `src/clip.rs` | `clip::client_session_runs_init_copy_and_paste` |
| [open] | Multitransport tunnel PDUs: `RDP_TUNNEL_HEADER`, subheader, create request and response, data, with the header-length and payload-length rules, and the two section 4 dumps; no sockets, DTLS or UDP (rung 3) | MS-RDPEMT 2.2.1.1, 2.2.1.1.1, 2.2.2.1 to 2.2.2.3, 3.1.5.1 to 3.1.5.5, 4.1, 4.2; `src/redirect.rs` or a new `src/tunnel.rs` | `tunnel::create_request_and_response_match_the_spec_dumps` |

Further rows, ranked below the ten above (each a candidate for a later pass; dependencies and decisions in brackets):

11. AVC420 and AVC444 bitmap stream envelopes (metablock, quant-quality) parsed to H.264 byte ranges with their region
    rectangles, pixel decode left to the caller (MS-RDPEGFX 2.2.4.4 to 2.2.4.6, 3.3.8.3; rung 2; depends on row 2; decode
    is D8).
12. Persistent Key List PDU built and sent in 3.2.5.3.17 order (MS-RDPBCGR 2.2.1.17; rung 1; only with persistent caches).
13. Executing drawing orders into `Screen`: bitmap, glyph, colour table and brush caches, offscreen surfaces, ScrBlt,
    MemBlt, PatBlt, fills and lines, the client cache error PDUs (MS-RDPEGDI 3.1.1.1, 3.2.5, 2.2.2.3, 4.8; rung 2;
    large).
14. RDP-UDP and RDP-UDP2 datagram codecs, FEC encode and decode, ack vector (MS-RDPEUDP 2.2.2, 3.1.1.6, 4;
    MS-RDPEUDP2 2.2.1, 4.4; D6; depends on row 10).
15. Compressed DVC data wired to the RDP 8.0 bulk decoder (MS-RDPEDYC 2.2.3.3, 2.2.3.4, 4.3.3, 4.3.4; depends on rows 1
    and 14).
16. RDSTLS PDUs (MS-RDPBCGR 2.2.17; D3) and RDS AAD Auth PDUs (2.2.18; D3).
17. MS-RDPEA audio output PDUs, formats, wave and training (MS-RDPEA 2.2.1 to 2.2.4, 4.1, 4.2; D7).
18. MS-RDPEECO echo channel, as the smallest second consumer of the DVC manager (outline not read).
19. MS-RDPRFX server capabilities container and `TS_FRAME_ACKNOWLEDGE_PDU` (2.2.1.2, 2.2.3.1), after confirming by
    reading the code that they are absent.
20. Auto-reconnect use of the cookie across a new connection (MS-RDPBCGR 2.2.4, 3.2.5.6).

## Dependencies

- Row 2 depends on row 1 (the manager delivers the Create and Data events) and on `screen` (exists).
- Row 9 depends on row 1 for the channel and on the `Session` carrying `cliprdr` as a static channel (it does:
  `Event::ChannelData`).
- Row 8 depends on `rfx` (exists); its examples are in MS-RDPEGFX 4.1.2, which are values, not octet dumps (the audit did
  not read them), so the row's vector claim may weaken to "derived".
- Row 10 needs no I/O but has no consumer until D6 is decided; it is listed only because the audit was asked for it.
- Rows 1 to 7 need no owner decision.

## Notes for whoever lands a row

- Add the row and its `#[ignore]` stub in one change, or `tests/roadmap_rows.rs` fails (rules 5 and 6).
- `docs/sources.md` and a `docs/notes/<module>.md` carry the reading record (invariant 2); an Anchor section is cited only
  after it is read.
- Several named test files do not exist yet (`tests/tunnel.rs`); create them with the stub.
