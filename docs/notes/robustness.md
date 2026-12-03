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

A case fails when it panics, takes one second or longer, or holds more than 64 MiB at once for an input
under 64 KiB. A watchdog thread aborts the process, naming the target and the input, if one case runs
30 s or one allocation asks for 1 GiB or more (an out-of-memory abort would not name the input). Whatever
decodes is re-encoded where an encoder exists; the re-encode must not panic. All findings of a module are
reported in one assertion, with the first input of each kind.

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
