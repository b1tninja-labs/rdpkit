# Robustness sweep, part 7, mutation audit and second reading of the live-server changes

`tests/robustness_7.rs`, `tests/audit_live.rs` and `tests/second_reader_15.rs`. The stretch of 2026-12-05 changed the
library under pressure from a live Windows Server 2025 (`docs/notes/live-channels.md`, `live-dvc.md`, `live-dvc2.md`,
`live-input.md`, `live-nla.md`, `live-pixels.md`, `live-std-security.md`) and none of the new code had a hostile-input
sweep or a mutation audit. The range audited is `git diff 83f83f4..1400d0b -- src`. Protocol facts come from
`openspecs_read` (MS-RDPBCGR 2.2.6.1.1, 3.1.5.2.1, 2.2.10.1.1, 2.2.10.1.1.2, 2.2.1.3.2, 5.3.6.2; MS-RDPEFS 2.2.1.3,
2.2.3.1; MS-RDPEGDI 2.2.2.5.1); the sweeps themselves assert crate behaviour, not the text.

## `tests/robustness_7.rs`

The harness is part 6's, copied (corpus, watchdog, counting allocator, `Sweep`). Where the target is a state machine a
valid history is replayed with ONE input corrupted; where the input set is closed (MPPC distances, length codes, flag
words) it is enumerated against a model written in the test. The two rigs of the existing suites are copied into
modules (`mod tun` from `tests/server_channel_host.rs`, `mod gfx` from `tests/egfx_client.rs`). Knobs:
`RDPKIT_R7_PREFIX` (500), `_FLIPS` (400), `_FORGE` (24), `_NOISE` (100) per message, `_SCALE` (1), `_SEEDS` (600, capped
per sweep). Runtime, debug build, all 28 tests: about 8 s.

| Test | Target | What is driven | Limit checked |
| --- | --- | --- | --- |
| `sweep_fips_chained_packet_corruption` | `SecurityContext` FIPS path | the corpus of seven of twelve chained packets (sizes 0 to 1023, aligned and not) | a corrupted packet is refused or gives the genuine octets; a refusal changes nothing; an acceptance moves the count and the chain once |
| `sweep_fips_replay_reorder_drop` | same | 600 random schedules of replayed, reordered, dropped and truncated (by a block, by an octet) packets | exactly the packet the count expects is accepted |
| `sweep_fips_forged_padlen_and_version` | same | every `padlen` 0 to 255 and three versions on each packet | as the first |
| `sweep_sealed_fast_path_every_bound` | `OutputPdu::protect`, `FastPathBuilder::with_protection`, `build_sealed` | four methods, 15 PDU bounds (64 to 0x7FFF), update sizes around each bound, fragmentation on above 100 octets | a sealed PDU never exceeds the bound, `pdu_length` agrees, the peer opens each in order, the data octets come back; a refusal leaves the cipher in step |
| `sweep_sealed_fast_path_corruption` | the opener | the corpus of four sealed PDUs for each method | no panic, no desynchronisation |
| `sweep_mppc_64k_circular_copy_at_every_edge`, `..._8k_...` | `MppcDecompressor` match source | 17 fill levels times about 25 distances (0, 1, the class edges 63/64, 319/320, 2367/2368, 37,412, the history size and one over, offset-relative) times 12 lengths, with and without `PACKET_AT_FRONT` | output, error and offset equal a circular-history model written in the test |
| `sweep_mppc_round_trip_across_history_wraps` | `MppcCompressor` with the decompressor | three histories of random, periodic and text packets, flushes | round trip |
| `sweep_ncrush_every_length_of_match_code` | `Rdp6Decompressor` | all 32 length-of-match codes with their extra bits (0, 1, 2, max-1, max, 776, 777, 2433), both bit orders, Huffman codes built in the test | codes 0 to 27 base plus extra, 28 and 29 two plus 14 bits, 30 and 31 `Unsupported` |
| `sweep_ncrush_long_code_streams_corrupted` | same | the corpus of four streams that use the long codes | no panic, output within the history |
| `sweep_level1_front_restart_equals_a_fresh_history` | `Rdp61Level1Decompressor` | 120 seeds of 30 random packets (uncompressed, match tables reading anywhere in 2,000,000 octets) with `L1_PACKET_AT_FRONT` | the restarted decompressor equals a new one, output, error and offset |
| `sweep_static_channel_flags_at_chunk_boundaries` | `Session::send_channel`, `ServerSession::send_channel` | three chunk sizes, three channels (with and without `CHANNEL_OPTION_SHOW_PROTOCOL`), message sizes 0, 1, c-1, c, c+1 up to 3c+1 and 70,000, both ways | FIRST/LAST/SHOW_PROTOCOL per chunk, the length field, the chunk count, reassembly |
| `sweep_static_channel_header_corruption` | the server's reassembly | every flag word 0 to 255 and five wide ones, eight length words, on every chunk of three messages | never more than one message delivered |
| `sweep_bulk_stats_account_for_every_unit` | `Session::bulk_stats` | four compression types, 160 sends of mixed kinds | units by type equal units by source, none under another type |
| `sweep_confirm_active_follows_the_demand_active_desktop` | Confirm Active size | 12 desktops from 0x0 to 65535x65535 | the Bitmap set names the Demand Active's size |
| `sweep_echo_huge_and_hostile_requests` | `EchoClient` | five limits times twelve sizes to 3 MiB, fragmented; a 20,000 request storm | never echoed above the limit; events bounded; closes after the refusals |
| `sweep_geometry_many_channels_against_a_model` | `GeometryClient` | 480 random open/close/update/clear histories over 24 channel ids and limits 1, 2, 4, 16 | mappings and open channels equal a model (a mapping goes with the channel that last sent it) |
| `tun::sweep_tunnelled_static_channel_scripts` | `ServerChannelHost` tunnelling | 16 scripts of hostile DVC data (forged totals, a 4 GiB total trickled, first inside first, 3,000 tiny messages, close mid-message) | delivered messages and octets as expected, queue bounded |
| `tun::sweep_tunnelled_message_cap_boundary` | `MAX_TUNNELLED_MESSAGE` | totals of 16 MiB, 16 MiB + 1, `u32::MAX` | delivered at the cap, dropped over it |
| `tun::sweep_tunnelled_dvc_pdu_corruption` | the drdynvc path of tunnelled channels | the corpus of four DVC PDUs after a first block | no panic |
| `tun::sweep_tunnelling_flag_grid` | `setup_tunnelling` | 7 times 7 multitransport flag values | tunnelled exactly when both carry `TRANSPORTTYPE_UDP_PREFERRED` |
| `gfx::sweep_progressive_context_state_stays_bounded_over_many_surfaces` | `EgfxDriver` progressive state | 4, 24 and 80 surfaces, each with a context of 16 tiles created and deleted | peak memory within the live-context limit |
| `gfx::sweep_progressive_create_delete_storm_costs_follow_the_input` | same | 400 create and delete rounds on a surface that holds 512 tiles | time follows the input |
| `gfx::sweep_progressive_delete_create_storms` | same | 60 random create/delete/stream histories with tight limits | the driver does not fail |
| `gfx::sweep_progressive_seeded_context_corruption` | same | the corpus of a first-pass and an upgrade stream in a seeded context | the driver does not fail |
| `sweep_drive_name_device_data_round_trip_and_garbage` | `DeviceAnnounce::drive`, `full_name` | 15 names (ASCII, Latin-1, CJK, astral, 300 characters) and the corpus of six garbage `DeviceData` | round trip, no panic |
| `sweep_logon_info_v2_trailing_octets` | `SaveSessionInfo` logon v2 | zero tails of 0 to 65,536 octets, one non-zero octet at three places, the corpus | zeros accepted, a non-zero octet refused |
| `sweep_bitmap_rect_32bpp_planar_round_trip` | `bitmap_rect` at 32 bits | 13 sizes, six pixel patterns, alpha or not, four codings | the planar body decodes to the source |

## Findings (two defects, both fixed here)

1. **The progressive state of deleted codec contexts was kept for every surface and copied for every new context**
   (`src/egfx_client.rs`, added in the live-pixels change). `prior` held one decoder per surface (up to 512 tiles of
   61 KiB each) without counting against `max_codec_contexts`: the sweep measured 7 MiB for 4 surfaces, 32 MiB for 24
   and 101 MiB for 80, against a limit of 2 contexts of 16 tiles. And a new context cloned that state, so 400 rounds of
   a create and a delete (21,200 octets of input) on a surface with a full tile set took 4.4 s in a debug build: about
   1.5 MB of copying for every octet of input. Now `prior` keeps at most `max_codec_contexts` surfaces (lowest surface
   id goes first) and the state moves to the new context (6 ms for the same input). The one behavioural difference: a
   second new context made while the first still lives starts empty (the live pattern, create after delete, is
   unchanged). Tests: `audit_live::gfx::the_state_of_deleted_contexts_is_kept_for_at_most_max_codec_contexts_surfaces`,
   `..::with_one_codec_context_allowed_one_surface_keeps_its_state`, and the two sweeps above, which failed before.
2. **`FastPathBuilder::build_sealed` left the compressor ahead of the peer when it refused a PDU** (`src/update_server.rs`).
   The arrays are compressed before the size check; a refusal (a builder not told of the protection with
   `with_protection`) dropped them but kept the history, so the next PDU referred to octets the client never got.
   `build_arrays` flushes on its own failures; `build_sealed` now flushes too. Test
   `audit_live::a_sealed_build_above_the_bound_is_refused_and_leaves_cipher_and_compression_in_step`.

No panic, unbounded allocation or quadratic work was found in the FIPS chain (a refused packet leaves the receiver
exactly where it was, for replay, reorder, truncation, every `padlen` and version), the MPPC circular copy (the model
agrees at every edge; `distance > size` is refused, a wrap into a never-written history reads zeros), the RDP 6.0
length codes, the static channel chunking (the header words forged on every chunk never deliver more than one message),
`ECHO`, the geometry channels or the tunnelled static channels. Observations, not changed:

* The 16 MiB cap of a tunnelled message (`MAX_TUNNELLED_MESSAGE`) is per channel: a hostile client with 31 static channels
  tunnelled can hold 31 partial messages, about 500 MiB, before any of them completes.
* The state `prior` keeps is now bounded, but a surface that is deleted keeps nothing; a surface re-created is clean.
* Under a type-3 connection the server in this crate never compresses static channel data (the channel option is
  `CHANNEL_OPTION_COMPRESS_RDP`, not `COMPRESS`), so `BulkStats::channel_units` is not reached by any fixture here.

## `tests/audit_live.rs`: the mutation audit

248 one-token mutants of the lines the range added (operators `== != < <= > >= && || + - | &`, `!`, `true`/`false`,
`is_some`/`is_none`, `min`/`max`, `any`/`all`, `saturating_sub`/`saturating_add`, integer constants plus or minus one) in
`security`, `session`, `channel`, `channel_host`, `dvc_server`, `server_channel_host`, `update_server`, `fastpath`,
`bulk`, `egfx_client`, `update`, `rdpeeco`, `rdpegt` and `rdpdr`, sampled across the files, each built and run in a
byte-exact COPY of the tree outside the repository (restoration hash-checked after every mutant) against the file's own
suite, then `tests/robustness_7.rs` and `tests/second_reader_15.rs`. The runner is `D:\temp\claude\rdplab\r7\mutate.py`
(scratch, not kept).

| Round | Valid mutants | Killed | Survived |
| --- | --- | --- | --- |
| existing suites plus `robustness_7`, `second_reader_15` | 236 (12 did not compile) | 174 | 62 |
| after `tests/audit_live.rs` (21 tests) | 62 re-run | 43 | 19 |

217 of 236 killed (92 percent); the 19 that remain are argued equivalent or unreachable here:

| Mutant | Why it cannot be told apart |
| --- | --- |
| `server_channel_host.rs` `map_or(true, ..)` of `usize::try_from(u32)` | the conversion cannot fail on a 64-bit target |
| `unwrap_or(0)` of the two multitransport flags changed to 1 (two mutants) | `TRANSPORTTYPE_UDP_PREFERRED` is 0x100, the test is `a & b & 0x100` |
| `skipping = false` after the last chunk, `in_progress = false`, `skipping = true` on overflow (three) | `static_chunk` guarantees a FIRST before any other block and a total no larger than the announced one, so the state is reset by the next FIRST and the overflow branch is not reachable |
| `fastpath.rs` `ctx.protect(0, ..)` to `1` | the flag word is not read back: only `SEC_SECURE_CHECKSUM` of the header is used |
| `update_server.rs` bound of `encode_one` with `reserve` (three) | the pieces chosen in `build_inner` never reach it ("cannot happen with the sizes chosen here") |
| `rdpeeco.rs`: `map_or(0, ..)` of two counters, `rejections: 0` of a new client, `return false` of a failed borrow (four) | the arms of a failed `try_borrow`, and a value `open` resets |
| `session.rs` `BulkStats` `channel_units += 1` to 2 and the compressed test on the flags octet `& != 0` as `\| != 0` or `& != 1` (three) | no unit that reaches the counters is uncompressed (the server sends such data without the flag and the session does not inflate it), and no fixture compresses a channel |
| `session.rs` `channel_wants_protocol` `return false` of an unknown channel | `send_static_channel` checks the channel first |
| `channel.rs` `chunks(.., 0, ..)` to `1` for `encode_chunks` | the single-chunk flag word already holds `CHANNEL_FLAG_FIRST`, which is 1 |

The 19 are counted by the rows above (three, three, one, three, four, three, one, one). The tests, with the mutant each was written for named in its comment: the
exact `protect` bound and `protection_overhead`; the clipboard channel options; the autodetect answer of a host with the
graphics handler (`configure`, `early_capability_flags`); the send tap and its `Debug`; the sealed build bound;
the refusal and hoarding of a closed or refused tunnel; an unrequested channel and a non-`DvcServerChannel` `drdynvc`
slot are not tunnelled; an ended host polls no driver; the lossy-tunnel refusal over several lists and with ordinary
channels present; `create_static_channel` priority; the default limits of `ECHO` and geometry; one echo channel at a
time; the echo event queue; sixteen geometry channels; `BulkStats` counts; the Confirm Active default desktop.

## `tests/second_reader_15.rs`: text or observed server

| Test | The text | The server | The crate follows |
| --- | --- | --- | --- |
| `encode_chunks_follows_the_text` | 3.1.5.2.1: SHOW_PROTOCOL on every chunk of chunked data, FIRST|LAST on a single chunk, silent on SHOW_PROTOCOL for a single chunk | an `RDPDR` application closed the channel on chunked completions with the flag | the text, in `encode_chunks` (the server session) |
| `encode_chunks_with_follows_the_observed_server` | same | the flag on none for `RDPDR`, on all (single chunks too) for `CLIPRDR` | the observed server, in `encode_chunks_with` (the client session, by channel option) |
| `drive_device_data_text_form_decodes_and_the_encoder_follows_the_observed_server` | MS-RDPEFS 2.2.3.1: null-terminated Unicode | read as 8-bit (`Xyzzy` as UTF-16 became share `X`) | decodes both; encodes ASCII as 8-bit (observed), non-ASCII as UTF-16 (text, untried) |
| `logon_info_v2_follows_the_text_and_tolerates_the_observed_zero_tail` | 2.2.10.1.1.2: ends at UserName; Pad ignored | 562 zero octets after UserName | the text, tolerating a zero tail; a non-zero octet is refused |
| `fips_chained_cbc_and_padlen_follow_the_observed_server` | 5.3.6.2: the IV is the fixed value "prior to performing an encryption or decryption operation" (a restart per packet); silent on `padlen` of an aligned payload | CBC chained across packets; `padlen` 8 for an aligned payload | the observed server; the restart reading is refused for the second packet and leaves the context unharmed |
| `early_capability_flag_values_and_the_pair_the_graphics_pipeline_needs` | 2.2.1.3.2: 0x0080 NETCHAR_AUTODETECT, 0x0100 DYNVC_GFX_PROTOCOL, the second "requires" the first | no graphics channel without 0x0100 | the text (both bits, 0x0180, when the graphics handler is attached) |
| `gfx::planar_rows_in_a_pipeline_rectangle_follow_the_observed_server` | MS-RDPEGDI 2.2.2.5.1: the structure only, in a Bitmap Update; silent on row order in a pipeline rectangle | first stream row on top, 716,800 pixels exact | the observed server |

32 bits per pixel: the text (2.2.1.3.2) puts the request in `RNS_UD_CS_WANT_32BPP_SESSION` 0x0002 with
`highColorDepth` 24 and `RNS_UD_32BPP_SUPPORT` 0x0008 in `supportedColorDepths`; this file does not test those flags (the
crate's default client sets neither), and the planar encoding of `bitmap_rect` at 32 bits is covered by
`robustness_7::sweep_bitmap_rect_32bpp_planar_round_trip`, which checks the round trip, not what a server accepts
("whether a client accepts it without a capability is unverified" in `src/update_server.rs`).

## Not covered

* `src/rail.rs` (68 lines in the range) and `src/lib.rs`: not named in the assignment, not swept.
* The mutants were sampled: 248 of 1,100 or so sites in the range; `src/session.rs` and `src/bulk.rs` were reached by 26
  and 24 mutants.
* The `BulkStats` channel arm, uncompressed units under a type and the FIPS fast-path form against a live server.
* The cost of the 16 MiB cap summed over channels (above).
