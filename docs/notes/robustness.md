# Robustness sweep

`tests/robustness.rs` feeds every public decoder in the crate the inputs a hostile peer would send. The
failure modes of a `forbid(unsafe_code)` codec are a panic (index, arithmetic overflow, `unwrap`), an
allocation sized by a forged field, and a loop that does not end. The sweep looks for those three.

## What it runs

Per module, one `#[test]` (`sweep_<module>`), over the module's seed vectors:

- every prefix of every seed;
- every single-byte mutation (`00 01 7f 80 fe ff`);
- length-field forgery: every `u16`, `u32` and `u64` position, both byte orders, set to 0, 1, max and
  max-1;
- the seed plus 32 `ff` octets, and the seed doubled;
- 400 pseudo-random buffers (xorshift64*, fixed seed, lengths spread from 0 to 4 KiB with an occasional
  60 KB one), half of them starting with a seed's first octets so the decoder gets past its header checks;
- a discovery pass: sub-slices of every seed and short random buffers are offered to the decoder, and up to
  12 inputs of distinct lengths that decode are added to the seeds. This reaches exact-size PDUs and nested
  structures for which no seed has the right size on its own.

A case fails when it panics, takes one second or longer (see below for how a loaded machine moves that), or holds more than 64 MiB at once for an input
under 64 KiB. A watchdog thread aborts the process, naming the target and the input, if one case runs
30 s or one allocation asks for 1 GiB or more (an out-of-memory abort would not name the input). Whatever
decodes is re-encoded where an encoder exists; the re-encode must not panic. All findings of a module are
reported in one assertion, with the first input of each kind.

The slow-case threshold is wall clock, which on a machine running many builds measures the machine as much as the
code (two sweeps failed at 1.1 s and 1.9 s on a loaded machine and passed when rerun alone). `tests/load/mod.rs`,
included by every `robustness*.rs`, scales the threshold: only for a case that has already reached it, it times a
fixed piece of CPU work three times, divides the median by the quickest the same work has run in the process (the
baseline is taken when the harness installs), and multiplies the threshold by that factor, within 1 and 4. The
threshold therefore never falls below the stated one second (or the sweep's own 5 to 60 s) and never rises above
four times it. A sleep or a quadratic loop does not slow the calibration, so its factor stays near one and it is
found as before. `HANG` (30 s) stays on the plain wall clock.

Allocation is measured by `testsupport/alloc_counter`, a per-thread counting `GlobalAlloc`. It is a
separate path dev-dependency because the crate's lint table forbids `unsafe` in every target, tests
included, and a `GlobalAlloc` impl is `unsafe`; the unsafe code lives there and the codec never links it.
`harness_detects_panic_slow_and_allocation` makes the harness fail on purpose: if it stops detecting a
panic, a slow case or a 64 MiB allocation, that test fails. The sweep was also checked once by breaking
`ChannelPduHeader::decode` (an unconditional `buf[8]`), which failed `sweep_channel` with the location and
the input, and then reverting it.

Seeds are copied from each module's own tests (byte arrays and hex strings, harvested mechanically and
embedded in the file) plus a few built by hand or with the encoders (`extra_seeds`). The seed list does not
depend on the other test files at run time.

`sweep_parameter_extremes` takes the parameters a caller picks (`max_message`, `max_output`, counts,
fragment sizes, image dimensions) to 0, 1, 2, 3, 2^16, 2^32, `usize::MAX / 2` and `usize::MAX`.

## Coverage

Decoders per module, as run (cases include derived, discovered and random inputs; one debug run):

| Module | Decoders | Cases |
| --- | --- | --- |
| x224 | `decode_tpkt_header`, `ConnectionRequest`, `ConnectionConfirm`, `NegData` | 23,783 |
| mcs | `ConnectInitial`, `ConnectResponse` | 72,528 |
| gcc | `ConferenceCreateRequest/Response`, `decode_client_blocks`, `decode_server_blocks` | 147,673 |
| caps | `CapabilitySet::decode`, `decode_list` | 81,585 |
| share | `ShareControlHeader`, `ShareDataHeader`, `DemandActive`, `ConfirmActive`, `DataPdu`, `SharePdu` | 299,424 |
| input | `InputPduData`, `FastPathEvent::decode`, `decode_fast_path_events` | 8,006 |
| info | `SecurityHeader` (3 forms), `SecurityExchange`, `InfoPacket`, `ClientInfoPdu` (3), `LicensePdu`, `LicenseDataPdu` (3) | 345,755 |
| fastpath | `pdu_length`, `InputPdu`, `OutputPdu`, `parse_update(s)`, `Reassembler`, `UpdateCode`, `bitmap_rects`, `apply_palette_update` | 37,085 |
| update | all 15 `decode` types, `decode_fastpath*`, `decode_with_limit`, `SurfaceCommand::decode_all` | 1,088,268 |
| redirect | all 11 decoders, certificate container, `decode_unicode_string` | 619,898 |
| channel | `ChannelPduHeader`, `Reassembler` | 15,539 |
| dvc | `DvcPdu` (both senders), `DvcReassembler` | 9,704 |
| clip | `ClipPdu` (both name widths) | 17,666 |
| webauthn | CBOR `Value`, `Request` (+`web_authn_payload`), `Response` | 41,612 |
| usb | 19 targets: every `decode`/`parse`, `TsUrb` (15 kinds + by function), `TsUrbResult` (5 kinds) | 558,015 |
| credssp | `TsRequest`, `TsCredentials`, `TsPasswordCreds`, the three NTLM messages, `parse_av_pairs`, `subject_public_key`, `NtlmSession::unseal_message`, `CredSsp::start/receive` | 791,486 |
| spnego | `decode_negotiation_token`, `decode_initial_context_token` | 62,149 |
| nscodec | `Header::parse`, `decode` (15x10, 32x32, 1x1) | 123,612 |
| rfx | `parse_message(s)`, tile sub-band decode and `inverse_dwt_ll2` on what parses, `rlgr_decode`, `decode_subbands` | 712,358 |
| egfx | `Header`, `Pdu::decode/_all/_segmented/_segmented_with`, `SegmentedData` (+ `into_bytes*`) | 226,067 |
| clearcodec | `decode` at 78x17, 8x9, 4x2 (primed caches), 300x40, 1x1 | 102,024 |
| bulk | `Rdp8Decompressor::decompress/_segment`, `Rdp61Level1Decompressor` (both) | 44,509 |
| display | `parse_bitmap_update`, `Framebuffer::apply_bitmap_update` (5 depths), `apply_palette_update`, `decode_rle_plane` | 149,425 |
| parameter extremes | see above | 278,250 |

About 5.8 million cases in all; the debug run takes about 30 s on eight threads, the release run about 5 s.
The slowest single case was 8.5 ms.

## Second wave: security, kerberos, disp, touch, orders, session and the exact-size cases

The first wave left `security`, `kerberos`, `disp`, `touch`, `orders` and `session` out. They are now swept,
with the same harness (`sweep_budget` is `sweep_with` plus a per-target count of random buffers, and `capped`
limits what a cryptographic target sees to 2 KiB: a 60 KB buffer through the hashes cost seconds in debug).
Cases, one debug run, and the slowest single case:

| Test | Targets | Cases | Slowest |
| --- | --- | --- | --- |
| `sweep_security` | `RsaPublicKey::from_blob`, `ProprietaryCertificate::parse` (+ verify), `SecurityContext::unprotect` (fresh and one long-lived context), protect then unprotect (must return the plaintext), mac, hmac, sha1, session and FIPS key derivation | 433,292 | 18 ms |
| `security_rsa_operands_of_every_edge_size` | `private_op`, `public_op`, `decrypt_client_random` on 0 to 100 octet operands, the modulus, modulus - 1 | fixed list | under 1 s |
| `sweep_kerberos` | `KdcReq`, `KdcRep`, `EncKdcRepPart`, `Ticket`, `ApReq`, `ApRep`, `Authenticator`, `EncApRepPart`, `KrbError` (+ `etype_info`), `PaEncTsEnc`, METHOD-DATA, ETYPE-INFO and ETYPE-INFO2, `gss_unframe`, `KerberosTime::parse`, `AsClient::process_error`; each decode is re-encoded and decoded again and must be equal | 2,337,557 | 2.1 ms |
| `sweep_kerberos_crypto` | `process_as_rep`, `process_tgs_rep` (with and without subkey), `process_ap_rep`, `EncryptionKey::decrypt` and `verify_checksum` for all three key types, `GssContext::unwrap` and `verify_mic`, `cts_decrypt`, `derive_key` | 106,069 | 11 ms |
| `sweep_disp` | `DispPdu::decode` (+ geometry and accessors), and with `Length`, `MonitorLayoutSize` and `NumMonitors` made consistent | 41,262 | 2.7 ms |
| `sweep_touch` | `Pdu::decode`, with event id and `pduLength` made consistent for every event id, the five variable-length integer readers (+ writer round trip) | 45,143 | 1.2 ms |
| `sweep_orders` | `decode_order` (fresh and long-lived), both update entry points, every primary type with all fields present, every secondary type under a synthetic header, every alternate-secondary type, delta lists, integers, extended bitmap data, brushes, ROP3 tables; decode, encode (3 option sets, a capability-restricted encoder, a resumed encoder) and decode again must give the same order, and forged lists and counts must be refused or round-trip | 869,892 | 7.7 ms |
| `sweep_caps_typed` | `CapabilitySet::decode` under a forged header for each of 36 type codes; encode then decode must be equal | 35,250 | 7.2 ms |
| `sweep_clip_files` | `ClipPdu` plus `FileList::decode` (also with `cItems` made consistent), the payload decoders chained from format-data and file-contents responses, packed metafile, palette, file size | 817,373 | 15.8 ms |
| `sweep_usb_sized` | `TsUrb::decode` (15 kinds + by function) and `TsUrbResult::decode` with `Size` made equal to the buffer: without it every case stops at the `Size` check and the bodies are never reached | 63,277 | 5.2 ms |
| `sweep_fastpath_sequences` | `fastpath::Reassembler` driven by sequences of fragments (max 1 MiB, 300 and 0), against a model of the state machine of 3.2.5.9.3.1; an error must leave it idle | 9,734 | 90 ms |
| `sweep_egfx_decompressors` | `Pdu::decode_segmented_with` and `SegmentedData::into_bytes_with` with a fresh and with a primed `Rdp8Decompressor`, on the egfx and bulk seeds and on segments with forged back-references | 154,598 | 4.7 ms |
| `sweep_session` | `Session::feed` over 12,780 mutated copies of the assembled stream of `tests/session_flow.rs` (copied into this file as `mod flow`): every packet cut, truncated, with each of its first 40 octets and 12 random ones set to 6 values, TPKT length forged, dropped, repeated, swapped; plus 150 random tails. After an error the session must be `Failed` and refuse `feed`, an empty slice and the send calls. Every third stream is also fed one octet at a time and must end in the same state with the same events and queued packets. The unmodified stream is fed whole and in pieces of 1, 2, 3, 7, 64 and 1000 octets with identical results | 17,040 | 6.9 ms |

Exact-size and parameter tests (each a plain `#[test]`, run under a timeout thread):

- `security_sha1_and_hmac_agree_with_an_independent_implementation_at_edge_sizes`: sha1 at every size 0 to 200 and
  around 256 and 400, HMAC at key sizes 0 to 400, against a second implementation written in the test (checked
  first against the RFC 3174 "abc" vector).
- `security_mod_pow_edge_sizes_and_identities`: every modulus size 60 to 264 octets in steps of 4, three moduli per
  size, exponents 3 to 499 and `u32::MAX`; compares with `0^e`, `1^e`, `2^e`, `(n-1)^e`, `(n-2)^e` (about 11 s in
  debug). `security_largest_private_operation_finishes`: a 2048-bit private operation takes 0.6 s in debug.
- `touch_integer_readers_every_prefix_and_writers_round_trip`: every first octet, four fills, lengths 0 to 9 for
  the five readers, and every writable value of the two-octet types.
- `kerberos_decrypt_truncations_bad_keys_and_extreme_usages`, `kerberos_string_to_key_extreme_parameters` (counts
  0, 1, 2, 4096, the limit + 1, `u32::MAX`; the limit itself, 1,000,000, was not run), and
  `kerberos_crypto_primitives_at_degenerate_sizes`.
- `caps_encode_of_forged_counts_and_lengths_errors`, `orders_encode_of_forged_lists_and_counts_errors`,
  `disp_layout_checks_scale_to_the_largest_message` (4,000 monitors: 0.2 s; the check is quadratic),
  `rdp61_forged_back_references_and_history_overflow` (6,480 cases, 2.3 s),
  `rdp8_forged_back_references_respect_the_history` (5,096 cases),
  `rdp8_history_wraps_and_matches_reach_across_it`, `session_security_upgrade_state_is_guarded`.

The whole file takes about 46 s in debug on eight threads (about 7 s in release).

Still not swept: the encoders of `touch`, `disp`, `kerberos` messages and `usb` beyond "re-encode what decoded";
`Session::send_*` with hostile arguments (only the refusal after a failure is checked); the TLS path of the
session beyond the state guard; the 1,000,000-iteration `string_to_key` limit.

## Findings and fixes

No decoder panicked, overflowed, or allocated more than 64 MiB for an input under 64 KiB, and no case took
a second. Three problems showed up only when a caller-chosen parameter was pushed to its extreme; each is
fixed with a regression test in `tests/robustness.rs`.

1. `display::decode_rle_plane` with `width == 0` and a huge `height` iterated every row (2^64 passes for
   `usize::MAX`) and never returned. Found as the watchdog abort `case still running after 30 s` on the
   empty input. The callers pass `u16`-sized values, so a network peer cannot reach it, but a caller can.
   Fix: return `Ok((vec![], 0))` when the plane is empty. Test:
   `rle_plane_zero_width_with_huge_height_returns`.
2. `channel::Reassembler::push` reserved `Vec::with_capacity(total)` from the announced `length` of a first
   chunk. With a large `max_message` (the sweep used `usize::MAX`) a 12-byte chunk reserved 4 GiB; the
   doc comment says the bound is what prevents this, but any bound a real client sets is far above the
   size of a chunk. Fix: reserve at most 64 KiB up front and let the buffer grow with the data received.
   Test: `channel_reassembler_does_not_reserve_the_announced_length`.
3. `dvc::DvcReassembler::push`, the same, for a Data First PDU. Test:
   `dvc_reassembler_does_not_reserve_the_announced_length`.

Both reservations were already bounded by `max_message`, so this hardens a bound that was set too high,
not a missing check. Behaviour is otherwise unchanged.

### Second wave

No panic, overflow, unbounded allocation or hang was found in `security`, `kerberos`, `disp`, `touch`, `orders`,
the typed caps and clip payloads, the usb URB bodies, the fast-path reassembler or the bulk decompressors. Every
`n_fold` and `pbkdf2_hmac_sha1` behaviour at degenerate sizes matched its doc comment (a panic on empty input, an
empty result for zero iterations); the tests were corrected, not the code. One inconsistency:

4. `Session::feed` reports a different error for the same stream depending on how it is split. A Connection
   Confirm whose octet 15 is 0x80 (selected protocol 0x80), directly followed by the Connect Response, fails with
   `Invalid("octets after the Connection Confirm")` when fed whole and with
   `Invalid("octets before the security upgrade is done")` when fed one octet at a time. State, events and queued
   packets are identical, so the sweep's split comparison checked those and only whether it failed. Fixed
   2026-12-02: octets after a Connection Confirm that selected TLS or CredSSP, before `security_upgrade_done`,
   are one situation and give one error, `Invalid("octets before the security upgrade is done")`, in every
   split (see `docs/notes/session.md`). The regression test
   `session_error_does_not_depend_on_how_the_stream_is_split` is no longer ignored, and `sweep_session`
   now compares the whole outcome, error included.

Cost notes, not defects: `check_geometry` is quadratic in the number of monitors, and a layout is as large as the
message the caller accepted (a 1 MiB message holds about 26,000 monitors); `SecurityContext` and the RSA
operations are slow in debug (a 512-bit private operation takes milliseconds).

### Standard RDP Security session sweep (2026-12-02)

`sweep_session_standard_security` runs the `sweep_session` machinery over a Standard RDP Security stream. The
stream is not hand-assembled: the test server `Srv` of `tests/session_flow.rs` (built from the crate's own
security primitives, copied into `mod flow` with a `Harness` that records what the server sent) answers the
client's packets up to `Active` (128-bit, client compatible), and every packet it sent is kept, followed by an
encrypted slow-path and an encrypted fast-path pointer update. The client random is supplied up front, so the
recorded keys match. The test first asserts that the unmutated stream reaches `Active` with
`is_encrypted()` and an `EncryptionEstablished` event, then mutates per packet exactly as `sweep_session` does and
feeds each stream whole (every case) and one octet at a time (every third case), asserting no panic, identical
outcomes (error, state, events, queued packets) and that a failed session refuses `feed`, an empty slice, the
send calls, `send_protected` and `provide_client_random`. 6,811 cases, about 5,100 streams, slowest case 12 ms;
about 10 s in debug for the two session sweeps together.

Not covered: a stream that stops in `AwaitClientRandom` (the random is given up front); the bound on input held
there has its own test, `input_held_while_awaiting_the_client_random_is_bounded` in `tests/session_flow.rs`.

## Notes for the owners of the excluded files

- `session.rs`, `orders.rs`, `security.rs`: no finding. The sweep does not cover them (see above). When
  they land, add a target list to `tests/robustness.rs` (`targets_<module>` and a `module_test!` line;
  seeds come from `seeds()`/`extra_seeds()`), and run the parameter-extreme targets against any new
  `max_*`, count or size argument.
- `display::Framebuffer::new(width, height, bpp)` allocates `width * height * bytes_per_pixel` for
  `u16` dimensions, up to about 17 GB at 32 bpp (read from the code, not run). The caller supplies the
  dimensions from the negotiated desktop size, so this is the caller's bound, but a doc line saying so would
  help.
- `clearcodec` and `nscodec` take `width` and `height` as `u16`; the sweep ran them at 65535x65535 on small
  streams with no large allocation or slow case (ClearCodec has a `max_pixels` field). A stream that
  genuinely matches such a size was not built, so the output allocation for a valid huge image is untested.

## Release mode

`cargo test --release --test robustness` passes the same tests (56 passed, 1 ignored after the second wave; 7 s). Release disables overflow checks, so it
cannot find arithmetic overflow; the debug run is the authoritative one. Everything else (index panics,
allocation, time) is the same. One difference in the harness itself: the self-test's 80 MiB allocation was
optimised away in release until it was routed through `black_box`.

## Limits

- Seeds are the specification dumps and round-trip vectors the tests already use: a decoder's deep states
  (for example RemoteFX with real entropy-coded tiles, ClearCodec composite streams, compressed RDP 8.0
  segments with long matches) are reached by mutation of those few vectors, not by coverage guidance.
- Mutation is byte-level. Field-aware mutation (for example every field of a PDU to every boundary value of
  its own width) would go deeper; length-field forgery at every 2, 4 and 8 octet window approximates it.
- Time is measured, not bounded: a case that never returns is caught by the 30 s watchdog, not by a
  per-operation guard.

## Session hardening after the second review round (2026-12-02)

One harness change. `fail()` now drops the session's transmit queue (and its keys), so which packets a caller still saw
from a run that failed depends on when it polled, not on the stream: the same stream fed whole lost the Connect Initial
that the one-octet run had already polled. `drive_with` therefore leaves the packets of a failed run out of the
`Outcome` (and asserts that `poll_transmit` is empty after the failure); events, the error and the state are still
compared across splits, and `sent` is still compared for every run that does not fail. The new bounds
(`MAX_UNKNOWN_CHANNELS`, the 16,383-octet user-data limit checked before `protect`) and the caller-error cases are pinned
in `tests/session_flow.rs` (`f5_*`, `f7_*`), not here.

## Third wave (2026-12-02): rfx decode, bulk, touch tracking, typed licensing, PER, Kerberos, CredSSP, session

Everything added since the second wave. The harness gained `sweep_seeds` (seeds supplied by the caller, for
fixtures built by an encoder or copied from a data file); `sweep_budget` calls it.

| Test | Targets | Cases | Slowest |
| --- | --- | --- | --- |
| `sweep_rfx_decode` | `parse_messages` then `decode_tileset` and `decode_tile` with the quantisation indices and the tile coordinates forged (`u16::MAX`, 0 to 3, 255); `decode_tile`/`decode_tileset` over a `TileSet` built from the input (quantisation tables, entropy mode, indices, coordinates and the three components all taken from the bytes); `rlgr_decode` for both modes at output sizes 0, 1, 2, 3, 63, 4095, 4096, 4097, 65,536; `decode_subbands` at factors 6 and 15 | 711,711 | 55 ms |
| `sweep_bulk_mppc` | `MppcDecompressor` (both kinds) with the flags from the first octet on a long-lived history; every combination of the three flag bits on a fresh one; a stream written by an MPPC encoder from the input as a recipe (literals, copies in every offset class and length class, forged distances, runs that fill the history); `Rdp6Decompressor` in both bit orders. Invariants: the offset never passes the history, equals the output length on success and is restored on failure (the RDP 6.0 cache too) | 33,586 | 44 ms |
| `sweep_bulk_chains` | RDP 6.0 packets written by a Huffman encoder from a recipe (both bit orders, forged distances, empty cache slots, length codes 28 to 31, a missing end of stream); `Rdp61Level1Decompressor::decompress_packet` over level-1 packets with forged match tables, with and without the level-2 stage (the level-1 packet carried as MPPC literals under `L1_INNER_COMPRESSION`); every combination of the level-1 flags over the input | 36,104 | 30 ms |
| `bulk_history_wrap_and_forged_back_references` | 400 packets per kind with `PACKET_AT_FRONT` restarts, until more than one history length was written | fixed | |
| `sweep_touch_tracker` | `Pdu::decode`, then every frame through a touch and a pen `ContactTracker`: a refused frame leaves the tracker equal to its clone | 20,649 | 40 us |
| `touch_contact_tracker_random_frame_sequences_agree_with_an_independent_model` | 40 seeds x 400 frames over ids 0, 1, 2, 3, 128, 255, the twelve flag values (eight allowed, four not), positions at `i32::MIN` and `i32::MAX`, touch and pen frames, `reset`. An oracle written from the edge list of MS-RDPEI 3.1.1.1 gives the result, error values included; after each frame `state` of all 256 ids and `active_count` are compared; a refused frame (all or nothing) changes nothing | 16,000 frames | |
| `touch_contact_tracker_every_flag_value_in_every_state` | flags 0 to 0x7f and four wide values in each of the three states | fixed | |
| `sweep_license_typed` | `LicensePdu::decode`, `message()`, `from_message` (the re-encoding must read back as the same message), and the input as a body under each of ten message types; seeds are the seven MS-RDPELE dumps (`tests/data/rdpele_4_*.hex`, `include_str!`) | 1,618,505 | 39 ms |
| `license_examples_every_prefix_and_every_octet_value` | every prefix and all 256 values at each of the first 200 octets of every dump | 400,000+ | |
| `sweep_gcc_per` | the PER reader through request and response decoders; seeds are written by a PER writer in the test (12 requests with every optional component: two passwords, three privilege sets, two descriptions; 3 responses with tag lengths 1, 2, 4), and a target that puts the mutated bytes behind a correct outer length | 640,825 | 28 ms |
| `gcc_per_every_octet_value_at_every_position` / `gcc_per_every_length_determinant_forged` | all 256 values at each of the first 120 octets (every presence bit, every count and bit-length determinant); 22 determinant values in one- and two-octet form at each position | 200,000+ / 15,000+ | |
| `sweep_kerberos_more_errors_names_and_ap_options` | `KrbError::classify`, `kerb_error_data`, `kerb_ext_error`, `skew_retry_time` (also with the input as the e-data of each error code), `KerbErrorData`/`KerbExtError` round trips, `names_eq` (reflexive, symmetric, transitive, case-blind) and `principals_eq`, `ap_options_authorization_data` into an `Authenticator` round trip | 229,369 | 54 ms |
| `sweep_kerberos_more_tgs_rep_usage9_trial` | `process_tgs_rep_probing_usage9` with an RC4 subkey (the outcome must be `Opened`), an AES subkey and no subkey (the outcome must be `NotApplicable`) over TGS-REPs sealed under each reading of usage 9 | 52,294 | 21 ms |
| `sweep_kerberos_more_gss_unwrap` | `GssContext::unwrap`, `unwrap_sealed`, `verify_mic` over wrap tokens of all three `WrapStyle`s, sealed and plain, and a MIC; `EC` and `RRC` forged to ten values each. A failed call must leave the sequence number alone (a genuine token still opens afterwards), a successful one must consume it (the same token is then a replay) | 44,027 | 38 ms |
| `sweep_credssp_kerberos_v6`, `_v5`, `_v2` | a `CredSsp` client with `with_kerberos` (AES-256 with both subkeys, AES-128 with none, AES-256 with the acceptor subkey only) fed the two genuine server messages mutated, as the first reply and as the second; an acceptor in the test produces them and the unmutated flow must complete. After a refusal the client never recovers and refuses the genuine message | 113,529 | 86 ms |
| `sweep_fastpath_input_encrypted` | `InputPdu::decode` in both FIPS modes with the header count (0 to 15) and both security flags rewritten on every case; decode and `pdu_length` agree, an encrypted PDU never reads its events and never claims more than 15, and decode(encode(x)) equals x | 38,179 | 30 ms |
| `security_rsa_blob_and_certificate_extreme_lengths` | `RsaPublicKey::from_blob` for `bitlen` 0 to 4200 in steps of 8 and 12 extremes up to `u32::MAX`, `keylen` and `datalen` exact, off by one, 0 and `u32::MAX`, four exponents, three paddings; an accepted key goes through `public_op` on operands of five sizes; degenerate moduli; `ProprietaryCertificate::parse` with both length fields at twelve extremes against five signature sizes | about 12,000 blobs | |
| `sweep_session_skip_channel_join` | the full session sweep over a stream whose Connect Response agrees to skip the channel joins (no Channel Join Confirm follows the Attach User Confirm), the client having offered it | 15,608 | 63 ms |
| `session_skip_channel_join_negotiation_matrix` | the four pairings of client offer and server agreement, whole and in pieces of 1, 3 and 17 octets: only a client that offered and a server that agreed skip; a server that agrees to what was not offered fails the session | fixed | |
| `session_multitransport_response_and_random_wiping_in_every_state` | every prefix (whole packets) of the plain, skip and Standard Security streams: `send_multitransport_response` (three request ids and both results: one packet queued on success, none on refusal, refused after failure), `provide_client_random_wiping` twice (the array is zero after every call, successful or not), and a multitransport request answered once active | fixed | |

The whole file takes about 100 s in debug on this machine with other builds running (the second wave measured 46 s);
`license_typed` (1.6 million cases over the dumps of up to 1.5 KB each) and the three CredSSP-over-Kerberos sweeps
(an AES exchange per case) are the largest shares. About 33 s in release.

### Findings of the third wave

No panic, hang or unbounded allocation in a decoder reached from the wire by random bytes or by mutation of a
seed. Three kinds of finding, all in `rfx`, found by building the input instead of mutating:

1. **Overflow in the RemoteFX inverse transform, reachable from the wire** (debug builds panic, release builds wrap;
   `src/rfx.rs` `idwt_1d`, `attempt to add with overflow`). `decode_subbands` yields `i16` coefficients shifted left
   by the quantisation factor less one; `inverse_dwt` adds them in `i32` without a bound. Planes of `i16::MAX` shifted
   by 12 or more overflow; a tile whose three components are RLGR1 streams of 4,096 coefficients of magnitude 16,896
   (the largest the Golomb-Rice prefix limit allows; the test writes the stream with `rlgr1_stream`) overflows at
   quantisation factor 11, and random magnitudes overflow at 14 and 15. Factors up to 10 hold. `parse_message` checks
   the block lengths and the 6 to 15 range and nothing about the entropy-coded octets, so such a tile reaches
   `decode_tile` (a message carrying one was not built end to end). Random bytes and mutations of the real tiles never
   reached it; only a constructed stream does. Tests (debug only, `#[should_panic]`, to be flipped when fixed):
   `defect_rfx_decode_tile_of_a_hostile_stream_overflows_in_the_inverse_dwt` (minimal input: the pattern 0 stream at
   factor 11), `defect_rfx_inverse_dwt_overflows_on_planes_the_wire_can_make` (every sample `i16::MAX << 13`). The
   passing counterparts, `rfx_inverse_dwt_survives_wire_planes_up_to_shift_11` and
   `rfx_decode_tile_hostile_coefficients_at_low_quantisation_and_largest_coordinates`, hold the ground that works.
2. **`decode_subbands` with a `Quant` outside 6 to 15** (public fields; `Quant::parse` is the only guard): factor 0 is
   a `u32` underflow, factors of 33 and more shift an `i32` by 32 or more (`defect_rfx_decode_subbands_quant_factor_zero_overflows`,
   `defect_rfx_decode_subbands_quant_factor_above_32_overflows_the_shift`). Not reachable from the wire. Hardening:
   validate in `decode_subbands`/`decode_tile_subbands` or make the fields private.
3. **`Authenticator::encode` writes a `cusec` of a million or more** that `decode` refuses (`Microseconds range`).
   No panic; `kerberos_authenticator_encodes_a_cusec_it_cannot_decode` pins it (flip it when the encoder checks).

Checked and holding: `ycbcr_to_xrgb` at every combination of seven extreme samples; `rlgr_decode` at nine output
sizes; the tile coordinates `u16::MAX` (`x = y = 4,194,240`); quantisation indices out of range; MPPC and RDP 6.0
histories (offset bounded, restored on error, wrap through `PACKET_AT_FRONT`); the RDP 6.1 level-2 chain; the
tracker against its oracle; the sequence number untouched by a failed `GssContext::unwrap` under all three rotation
styles; the usage 9 trial's outcome; the typed licensing round trip.

Release mode: the four `defect_*` tests exist in debug only (`#[cfg(debug_assertions)]`), because a release build
wraps instead of panicking; the other 87 pass in release (13 s for the file's tests, 31 s with the build).

### Third wave: defects fixed after the sweep (parent note)

The four `defect_rfx_*` tests of the third wave were written against a tree that predated the review fix H2 (the widened
inverse DWT, Quant validation 6 to 15). After the fix they are ordinary tests (`rfx_inverse_dwt_survives_wire_planes_at_shifts_12_to_14`,
`rfx_decode_tile_of_a_hostile_stream_returns_in_the_inverse_dwt`, `rfx_decode_subbands_refuses_quant_factor_zero`,
`rfx_decode_subbands_refuses_quant_factor_above_15`) and pass in debug. The third defect (the Kerberos `Authenticator::encode`
accepting a `cusec` that `decode` refuses) is still pinned as it is.

## Third wave: x509, screen, preconnect, capability profiles, FIPS, framebuffer caps, PBKDF2, session

The new tests live in `mod third` at the end of `tests/robustness.rs` and use the same harness (`sweep_seeds`,
`run_case`, the watchdog, the counting allocator). `run_inputs` runs one target over inputs a test produces itself.
Cases, one debug run (a machine shared with other builds), and the slowest case:

| Test | What it feeds | Cases | Slowest case |
| --- | --- | --- | --- |
| `sweep_x509` | `Certificate::parse` and every accessor over every mutation of the real root; `ServerCertificateChain::parse`, `encode` (parse again must be equal), `validate`, `server_public_key` over every mutation of a two-certificate container; `validate_chain` with the input as one member (six positions, two clocks) and as a whole container, on 1,500 random buffers that start like the seeds | 32,359 + 65,591 + 2 x 1,506 | 21 ms |
| `x509_forged_lengths_tags_times_and_oids` | the certificates are parsed into a DER tree and written back with one node's length padded, indefinite, plus or minus, or fixed at 0, 0x7f, 0x80, 0xffff, 0xffffff, `u32::MAX`; and with one node's tag set to 24 values (long-form tags included); each goes to `Certificate::parse`, its accessors and its own signature check, and to `validate_chain` as a chain member and as an anchor | 12,240 | 31 ms |
| `x509_time_field_mutations` | every validity time with 24 forged strings (month 13, day 32, 29 February in leap and other years, second 60, offsets, the wrong length), every position set to ten non-digit characters, every length from 0 to len + 3, both time tags | 2,340 | 14 ms |
| `x509_oid_mutations` | every content octet of every object identifier set to 8 values (all 256 for the first identifier of the root, its signature algorithm), every identifier cut to 0, 1, 2 and lengthened | 4,964 | 15 ms |
| `x509_every_octet_value_of_the_real_certificates` | every position of the root, every 5th of two others, all 255 other values | 182,070 | 12 ms |
| `x509_container_forged_counts_and_sizes` | `dwVersion` x `NumCertBlobs` (0 to `u32::MAX`) x `cbCert` (0 to `u32::MAX`) in the first two blobs; 200, 201 tiny blobs with the real padding and off by one | 1,392 | 1 ms |
| `x509_every_single_octet_mutation_of_a_chain_member_is_refused` | each of 8 values at each position of the intermediate and the leaf, in the chain `[root, intermediate, leaf]` anchored at the root: none may validate (the real chain is the control); every prefix and every position dropped of all three; reordered, repeated and missing members; clocks `i64::MIN`, `i64::MAX`, 0, -1; 200 and 201 members | 8,529 + about 3,000 | 14 s for the test |
| `x509_signature_padding_forgeries_are_refused` | certificates re-signed under the 512-bit key of the MS-RDPBCGR 4.8 example (the control verifies): wrong hash, flipped hash bit, the other digest algorithm, no `NULL` in the algorithm identifier, a longer `DigestInfo`, `0xfe` and `0x00` in the padding, block type 2, no leading zero, trailing `0xff` or `0x00`, padding of 7, garbage after the hash, all zero, all ones, one; the representatives 0, 1, n - 1, n, n + 1, all ones; signatures one octet long or short | 2 x 30 | under 1 s |
| `x509_bleichenbacher_cube_root_forgery_is_refused` | the issuer key is the real root's modulus with exponent 3; the signature is the cube root (computed in the test with a small big-integer) of a block with the right prefix and garbage after the hash, for padding of 1, 2 and 3 `0xff` and both digests; the test checks the public operation really yields the prefix. Exponents 0, 1, 2, 3, 4, 65537, `u32::MAX` on degenerate moduli never panic | 6 forgeries | under 1 s |
| `sweep_preconnect` | the three MS-RDPEPS dumps: `decode` (decode of the re-encoding must be equal), `decode_prefix` / `decode_v1_only` / `decode_v2_only` (never both, together equal to `decode_prefix`), `decode_size` | 34,802 | 3.6 ms |
| `preconnect_forged_cch_pcb_and_sizes` | every `cchPCB` 0 to 65,535 on PDUs of 0, 1, 2, 5, 100 units; the largest PDU with the extreme `cchPCB`; `cbSize` at every power of two and the limits; lone surrogates, NULs inside and at the end; 300 random blobs round trip; the 65,534-unit blob fits and 65,535 does not; no blob in an error or `Debug` | 328,126 | 6 ms |
| `capability_profiles_every_combination_build_encode_and_decode_equal` | fast-path output and input, surface commands (none, set, stream), 10 codec selections (NSCodec levels 0, 1, 4, 7, 8, 255; an empty RemoteFX container), `VCChunkSize` 0, 1599, 1600, 16256, 16257, `u32::MAX`, large pointer (none, 96, 384), orders (none, empty, a typical set, all 256), three desktop sizes, the calls in a random order; `build` must fail where the documented rules say so and every built list must satisfy `decode_list(encode_list(l)) == l` and re-encode to the same octets | 5,400 built, 30,888 refused | 150 ms for the test |
| `sweep_screen_random_event_sequences` | 700 sequences of 45 typed `Event`s (and direct `apply_*` calls): `ServerCapabilities` with random sizes and depths, bitmap updates with random rectangles, depths, flags and well-formed and random data, palettes, drawing orders, every pointer variant (cache indices 0 to 65,535, shapes up to 65,535 pixels a side, correct and wrong mask lengths), surface commands with NSCodec, RemoteFX and unknown codec ids and real codec payloads, graphics pipeline messages with random surface ids, caches and rectangles (extreme coordinates, origins up to `u32::MAX`, sizes up to 65,535), snapshots. After each event: counters never decrease, the unrendered-order total is the sum of its kinds, an `Orders` event adds exactly one per drawing order, a cached pointer miss adds exactly one `PointerNotStored`, a refused bitmap update leaves the canvas unchanged, the dirty rectangle is inside the canvas, the canvas never exceeds `MAX_DIMENSION` and `MAX_CANVAS_BYTES`, the current pointer shape is stored, a capture carries the counters, and no event holds more than 640 MiB. The run also asserts that it reaches the drawing paths (3,598 pointers, 8,698 pipeline messages and 971 bitmaps accepted; 14,871 accepted events left a dirty rectangle) | 31,500 events | 4.6 s a sequence |
| `screen_byte_caps_hold_at_their_edges` | the canvas, the surfaces together (two of 128 MiB, a byte more refused, deleting frees the budget, 1,024 surfaces, replacing one), the cache (exactly 64 MiB, one pixel more refused, eviction), reset sizes, pointer cache 255 and 256: a refusal allocates less than 64 KiB; the canvas of exactly 256 MiB peaks at 256 MiB | fixed | 2 s |
| `screen_unsupported_counters_follow_the_events` | each counter kind is produced by its event, and the capture carries them | fixed | |
| `fips_round_trip_every_length_both_directions_and_the_header` | payload 0 to 300, 5,000 packets in a row, both directions, the header form, `padlen`, `SEC_ENCRYPT` | 5,600 | |
| `fips_every_prefix_and_every_octet_value_of_a_packet_and_the_context_survives` | seven payload lengths: every prefix, every octet at every value, every `padlen` 0 to 255; a refused packet must leave the context so that the genuine packet still decrypts | 65,280 | 10 s for the test |
| `fips_replay_reordering_truncated_headers_and_padlen_without_data` | out of order, replay, wrong direction, headers cut at every length with five flag values, a zero-length body with `padlen` 1 to 255, a ciphertext that is not a multiple of 8 | fixed | |
| `des_and_triple_des_with_extreme_keys_and_every_cbc_length` | the four weak keys (encrypting twice is the identity), a semi-weak pair, parity bits ignored, 200 random keys, k1 = k2 = k3 equals single DES, CBC at every length 0 to 130 (multiples of 8 only) and 64 KiB, `expand_fips_key` parity | fixed | |
| `framebuffer_limits_at_every_edge_allocate_nothing_beyond_the_cap` | `with_limit` at 11 depths x 9 dimensions x 9 limits (0, 1, bytes - 1, bytes, bytes + 1, `usize::MAX`...): the result matches the rule, a built buffer peaks at its size, a refusal under 4 KiB; `new` at exactly 256 MiB and one row more, `u16::MAX` squared | 7,959 | |
| `planar_and_rle_planes_at_the_pixel_cap` | `decode_rle_plane` at exactly `MAX_FRAMEBUFFER_PIXELS` in four shapes (peak 64 MiB), one pixel more, `usize` overflow, too little input; planar rectangles in a 256 MiB framebuffer at nine format octets and five sizes | about 100 | |
| `pbkdf2_limited_with_extreme_parameters` | iterations 0 to `u32::MAX`, lengths 0 to `usize::MAX`, ceilings 0 to `u32::MAX`: the refusal kind and order (zero iterations, ceiling, length), no allocation on refusal, the length of the result, truncation is a prefix | 1,134 | |
| `sweep_session_with_the_preconnection_pdu` | the assembled stream of `tests/session_flow.rs` through `sweep_session_stream` with a Hyper-V pre-connection PDU queued; the events and queued packets equal those without it, but for the first item (also with a V1 PDU) | 17,307 | 9 ms |
| `session_preconnection_is_first_and_guarded_in_every_state` | the PDU is the first transmit item and the Connection Request the second; refused a second time, after the request was taken, after every prefix of the server stream, on a failed session; a PDU the encoder refuses leaves the session usable; no blob in `Debug` or an error | fixed | |
| `sweep_session_fips` | a FIPS stream (new in `mod flow`: `fips_server_packets`, the test server of the existing Standard Security stream with method 0x10 and level 4, ending in an encrypted slow-path and an encrypted fast-path pointer update) through `sweep_session_stream`: the Security Exchange, the encrypted Client Info and finalization, the FIPS header, mutated and cut at every packet | 6,830 | 30 ms |
| `session_fips_method_and_level_pairings` | seven methods x seven levels: only 0x10 with level 4 may connect with FIPS, and a mismatch must not become `Active` | 49 | |

The skip-channel-join negotiation was already swept in the second wave (`sweep_session_skip_channel_join`,
`session_skip_channel_join_negotiation_matrix`); this wave added nothing there.

Budgets: nothing of the earlier sweeps was cut. The whole file passed in 92 s of wall time (118 tests, one
debug run on a machine that was also compiling for another agent; a run before this wave took 152 s under
similar load). The slowest additions are `sweep_x509` (about 25 s: the container target does RSA operations
per case, so each target takes one seed), `sweep_screen_random_event_sequences` (16 to 23 s), the chain-mutation
test (14 s), `sweep_session_fips` (12 s) and the FIPS mutation test (10 s). The first draft of the x509 sweeps
took over ten minutes: `validate_chain` costs milliseconds a case in a debug build (three RSA verifications with
a 1024-bit modulus), so the sweeps that validate see random buffers only and the exhaustive single-octet mutation
of a chain has its own test.

### Findings

No defect was found in this wave; no `should_panic` test was needed. What was checked and what it showed:

- A mutated certificate never validated: no single-octet change of the intermediate or the leaf (8,529 cases),
  no forged length or tag, and no re-signed block with a malleable padding (including a Bleichenbacher
  cube-root forgery under an exponent-3 key). The helper has its own control: a correctly signed certificate
  verifies, and the forged prefix is shown to be present in the public operation's result. A trust anchor's
  own octets are not checked (it is trusted by being the anchor), so a mutated anchor "validates" itself.
- FIPS: a refused packet never moves the packet counter, and the padding is not authenticated. A ciphertext
  octet changed in the last block of a payload of one or two octets is accepted about 1 time in 256 per
  octet (the garbled block happens to keep the payload), always with the original plaintext; with more data in
  the block it is never accepted. This follows from MS-RDPBCGR 5.3.6.2 signing the unpadded data, not from the
  code, and is recorded here rather than treated as a defect. `padlen` and the signature are always checked.
  The version octet, `flagsHi` and the length field are not checked (documented: the version "SHOULD" be 1).
- `Screen`: no panic, no allocation above 640 MiB per event, the caps hold at their edges. The first version
  of the screen sweep aborted in the test's own generator (a 17 GB buffer built for a rectangle of 65,408 by
  65,408), not in the crate.
- Observations that are not defects: `kerberos::crypto::n_fold` documents a panic for an empty input, a zero
  length or an overflow of the least common multiple, but it also allocates the least common multiple before
  checking anything else, so `n_fold(&[1], 1 << 40)` would ask for a terabyte. It is not reachable from a
  peer (the callers pass fixed lengths) and was not run. A planar bitmap at the framebuffer cap can hold up to
  four planes and the converted bitmap, so a few megabytes of RLE input can bring a decode to several
  hundred MiB; the test bounds one plane (64 MiB) and the rectangle decode (under 5 x 256 MiB).
