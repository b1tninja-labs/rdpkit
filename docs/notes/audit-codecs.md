# Mutation audit of the codec modules, 2026-12-04

Scope: `nscodec`, `planar`, `clearcodec`, `rfx`, `progressive`, `bulk` (MPPC, NCRUSH, RDP 6.1, RDP 8.0 and Lite,
compressors and decompressors), `display` (bitmap RLE, the RLE compressor, the planar glue) and `egfx` (the PDUs).
Question asked: which tests cannot fail? Tests: `tests/audit_codecs.rs` and its generator `tests/audit_codecs/corpus.rs`.
No behaviour of `src/` was changed. No bug was found: no `#[ignore = "bug: ..."]` test and no ROADMAP row were added.

## Result

| Module | Mutants | Killed by the module's own tests | of which by a hang (timeout) | Killed by another existing test target | Killed by the new tests | Not killed |
|---|---|---|---|---|---|---|
| `nscodec` | 200 | 172 | 0 | 0 | 11 | 17 |
| `planar` | 134 | 124 | 3 | 0 | 2 | 8 |
| `clearcodec` | 122 | 113 | 1 | 0 | 3 | 6 |
| `rfx` | 127 | 115 | 2 | 0 | 10 | 2 |
| `progressive` | 124 | 112 | 1 | 0 | 8 | 4 |
| `bulk` | 129 | 106 | 4 | 2 | 11 | 10 |
| `display` | 130 | 111 | 6 | 0 | 11 | 8 |
| `egfx` | 130 | 116 | 0 | 4 | 10 | 0 |
| **all** | **1,096** | **969** | **17** | **6** | **66** | **55** |

The 55 that no test kills are: 47 equivalent mutants (reasons below), one boundary the type of input cannot reach
(`rfx` 1610), and seven changes to the cost estimates of a compressor that this audit could not make change an output
(not claimed equivalent; see the last table). Before the new tests 127 mutants survived the tests of their own module's
target; 6 of those were killed by another existing target, 66 by the new tests (46 tests, listed below), 55 are left.

A mutant counts as killed when the test binary fails: an assertion, a panic (an underflow or an out-of-range index in a
debug build is a failure of the test, as it should be) or a hang (a run that did not finish in 120 s; 17 mutants, all of
them loops that no longer end). A mutant that does not compile was discarded and replaced by another, not counted.

## Method

1. **Sites.** The driver scanned each `src/<module>.rs` above its `#[cfg(test)]` block for: comparisons (`<` `<=` `>` `>=`
   `==` `!=`), arithmetic (`+` `-` `*`), shifts (`<<` `>>`), masks (`&` `^`), `&&` and `||`, integer and hexadecimal
   literals (plus one and minus one, or the low bit flipped), the condition of every single-line `if` and `while`
   (negated), and every single-line statement (deleted). Lines that only list numbers (tables) were skipped. A site was
   chosen by a fixed-seed shuffle, so the sample is reproducible; 82 mutants came from a first pass that rebuilt the
   crate per mutant (`nscodec` and `planar` only), 1,014 from the second.
2. **Mutant schemata.** The first pass cost 15 to 150 seconds a mutant on this loaded machine, so the second compiled all
   chosen mutants of all eight files into one build, each behind a run-time switch (`AUDIT_MUT=<id>`, a function added to
   the end of the file for the audit only, `src/` restored byte for byte afterwards): the mutated expression or
   statement is `if __audit_cur() == id { mutant } else { original }`. A mutant that did not compile with its wrapper was
   dropped and the rest rebuilt (26 sites). The test binaries were then run once per mutant with the switch set. The
   baseline (no switch) of every target passed before any mutant was run.
3. **Test targets.** Pass one and two ran the module's own target (`cargo test --test <module>`: `nscodec`, `planar`,
   `clearcodec`, `rfx`, `progressive`, `bulk`, `display`, `egfx`). The survivors were run again against every other
   target that names the module (`caps`, `screen`, `egfx_client`, `egfx_server`, `dvc_manager`, `dvc_server`,
   `server_session`, `session_*`, `update_server`, `second_reader*` and others, 32 in all). **Not run:**
   `tests/robustness.rs` to `tests/robustness_5.rs` (20 to 110 seconds each under load); they are no-panic sweeps, and a
   mutant only they would have killed is counted as not killed here. None of the 55 is claimed equivalent on that basis.
4. **Verification of the new tests.** After the tests were written the survivors of step 3 were run again with the same
   switches against `tests/audit_codecs.rs` alone: 65 of 115 died (the 66th, `nscodec` line 343, belongs to the first
   pass and was re-applied by hand with the same result). The tests also pass on the real source, on Rust 1.85
   (`cargo +1.85 test --no-run`) and under `clippy::pedantic`. `git diff --stat` of `src/` was empty after every pass.
5. The scripts are scratch files of the audit (`audit_codecs_*.py` in the session's scratch directory), not part of the
   repository; this note and the test names carry what is needed to repeat a mutant by hand.

## What the new tests pin

Specification-derived (the expectation is a rule of the document, or a bound the code states):

| Test (`tests/audit_codecs.rs`) | What it pins | Mutants killed |
|---|---|---|
| `nsc::a_plane_of_four_octets_or_fewer_cannot_be_compressed` | the `expected <= 4` rule of 2.2.2 and the error for a short plane | `nscodec` 123 (three) |
| `nsc::a_header_of_exactly_twenty_octets_parses` | `HEADER_LEN` is enough | `nscodec` 78 |
| `nsc::dimension_limits_are_exact_for_the_decoder` / `_for_the_encoder` | `w * h == MAX_PIXELS` allowed, one more row refused; either dimension zero refused alone | `nscodec` 190 (two), 343 (four) |
| `nsc::chroma_averaging_rounds_half_up` | the 2 by 2 average `(sum + 2) >> 2` | `nscodec` 322 |
| `planar::the_pixel_limit_of_the_encoder_is_inclusive` | `n == MAX_FRAMEBUFFER_PIXELS` is allowed | `planar` 403 |
| `planar::three_zeros_at_the_start_of_a_line_are_a_run_only_segment` | 3.1.9.2: a run of three zeros opens a line as the single octet `03` | `planar` 325 |
| `clear::an_rlex_stop_index_equal_to_the_palette_count_is_refused` | `stopIndex < paletteCount` | `clearcodec` 520 |
| `clear::a_band_ending_at_the_bitmap_width_is_outside_the_bitmap` | `xEnd` is inclusive | `clearcodec` 373 |
| `clear::a_rectangle_of_128_colours_does_not_use_rlex` | a palette holds at most 127 colours | `clearcodec` 762 |
| `rfx::every_context_bit_field_is_limited_to_its_width` | 2.2.2.2.4 field widths, each at its maximum and one over | `rfx` 1754 (three) |
| `rfx::codec_versions_and_channels_keep_every_entry_in_place` | entry stride of 2.2.2.1.2 and 2.2.2.1.3 | `rfx` 449, 461 |
| `rfx::a_quantisation_factor_of_15_parses` | factors 6 to 15 | `rfx` 164 |
| `rfx::the_inverse_dwt_*_refuses_more_than_4096_values` | the documented panic | `rfx` 959 |
| `prog::a_first_pass_clears_the_sign_state` | 3.3.8.2.1.1 | `progressive` 807 |
| `prog::a_bit_position_of_15_is_allowed_and_16_is_not` | bit positions 0 to 15 | `progressive` 1196 |
| `prog::an_upgrade_checks_the_previous_bit_positions_too` | `prev` is validated as well as `target` | `progressive` 852 |
| `prog::an_srl_stream_that_ends_inside_a_remainder_reads_as_zeros` (and `an_exhausted_srl_stream_reads_as_zeros` for the first end) | 4.1.2.1.5: a stream that ends reads as zeros | `progressive` 675 |
| `prog::only_a_difference_first_pass_adds_to_the_tile` / `only_a_difference_simple_tile_adds_to_the_tile` | `RFX_TILE_DIFFERENCE` is bit 0 and only bit 0 | `progressive` 1140, 1148 (three) |
| `prog::a_region_holds_seven_quantisation_tables_and_not_eight` | `numQuant` at most 7 | `progressive` 1561 |
| `bulk::the_multipart_size_field_is_read_from_all_four_octets` | `uncompressedSize` is 32 bits | `bulk` 381 |
| `bulk::an_unencoded_run_cut_short_is_truncated_not_a_panic`, `an_unencoded_run_far_into_the_segment_is_read_from_its_own_octet` | the unencoded run of 3.1.9.1.2.4 | `bulk` 286, 290 |
| `bulk::a_level_one_match_reads_all_four_octets_of_the_history_offset` | `MatchHistoryOffset` is 32 bits | none new (`bulk` 729 is also killed by `server_session`) |
| `bulk::rdp6_accepts_a_copy_that_ends_on_the_last_octet_of_the_history` | an exact fit is not an overflow | `bulk` 1496 |
| `bulk::rdp6_restores_offset_and_cache_when_a_packet_fails` | an error leaves offset and cache as they were | `bulk` 1442 |
| `bulk::the_lite_trailer_counts_zero_to_seven_unused_bits` | 3.1.9.1.2.4: the trailer is 0 to 7, never 8 | `bulk` 570 |
| `display::a_destination_that_ends_before_it_starts_is_refused_on_either_axis`, `a_destination_may_touch_but_not_pass_the_last_row_and_column`, `the_destination_rectangle_clips_the_bitmap_to_its_span` | the checks of 2.2.9.1.1.3.1.2 and the clip to the destination | `display` 334, 337, 391, 392 |
| `egfx::a_header_only_pdu_is_a_pdu` | `pduLength` 8 | none new (`egfx` 661 is also killed by `second_reader`) |
| `egfx::graphics_dimensions_and_monitor_counts_are_inclusive_limits` | `MAX_GRAPHICS_DIMENSION` and `MAX_MONITORS` are allowed, one more is not, in both directions | `egfx` 1071 (two); 816 and 819 are also killed by `egfx_server` and `second_reader` |
| `egfx::a_cache_offer_holds_one_entry_fewer_than_the_limit` | 2.2.2.16: fewer than 0x1556 | none new (`egfx` 847 is also killed by `second_reader_2`) |
| `egfx::a_multipart_of_minimal_segments_decodes` | five octets per segment is the real minimum | `egfx` 1290 |
| `egfx::a_forged_element_count_is_refused_before_anything_is_reserved`, `a_count_that_the_octets_cannot_hold_is_refused_without_reserving_it` | the count-against-length guards of the array PDUs, measured with the counting allocator (a guard only decides whether a vector is reserved, not the error, so no other test can see it) | `egfx` 1004, 1111, 1123, 1132, 1290, 1503 |

**Regression pins, not specification vectors.** The specifications fix the formats of the compressors and of the
Reduce-Extrapolate transform, not the parse, and give no vector for the transform. A pin fixes this crate's choice with a
64-bit FNV digest of the output for a fixed corpus, and each stream is also decoded back by the independent decoder, so
a pin cannot pass on a stream the decoder refuses. If a compressor is changed on purpose a pin fails by design:
re-run, check the round trip, read the size change, and take the new digest from the failure message.

| Pin | Corpus | Mutants killed |
|---|---|---|
| `rfx::reduce_extrapolate_inverse_dwt_is_pinned` | four pseudo-random band arrays | `rfx` 1029 (rounding), 1085 (row copy), 1130 |
| `bulk::the_lite_compressor_parse_is_pinned` | 70 text blocks and 40 four-letter blocks | `bulk` 483 (two), 518 |
| `bulk::the_rdp6_compressor_parse_is_pinned` | 50 and 30 packets per bit order | `bulk` 1724 (two) |
| `bulk::the_mppc_compressor_parse_is_pinned` | 50 packets per history size | none in the sample (kept so that all three compressors are pinned) |
| `display::the_rle_compressor_choices_are_pinned`, `..._at_the_header_length_edges_are_pinned`, `..._on_the_search_corpus_are_pinned` | 448 images at four depths, 96 images on the order-header length edges, 240 images of the search corpus | `display` 828, 839, 934, 942, 965, 991, 1020 |

The seeds of the search corpus were found by comparing the compressor with one mutant of it over 6,000 generated images
(only one image, 8 bits per pixel, seed 37, told them apart); the same search over 16,000 images found no image on which
the seven mutants of the last table below differ from the real compressor.

## Mutants not killed

### Equivalent (47)

| Where (`src/`, line of the commit audited) | Change | Why no test can see it |
|---|---|---|
| `nscodec` 221, 315, 357, 358, 359, 372 (nine mutants) | the argument of `Vec::with_capacity` | a capacity hint; the contents and the length of the result are the same |
| `planar` 178 (two), 370, 425 | same | same |
| `clearcodec` 427, 471, 958 (two), 1103 | same | same |
| `rfx` 1786, `display` 723, 750 | same | same |
| `nscodec` 173, 305, 366 | `unwrap_or(0)` to `1`, `0xFE` to `0xFF` (279) | the `u8::try_from` is of a value masked or shifted to 8 bits (or `run - 2 <= 254`); the default is dead |
| `planar` 279, 347 (two) | `unwrap_or(15)` to `16`, `0` to `1` | the value is at most 47, 15 and 15 |
| `clearcodec` 917, `progressive` 1594, `bulk` 570, 1298 | `unwrap_or(0)` to `1` | a row count at most 52, a table count at most 7, an unused-bit count at most 7, a symbol index below 293 |
| `nscodec` 118 | `data.len() > expected` to `>=` | the equal case returned two lines above |
| `nscodec` 264 (three) | `plane.len() <= 4` to `<= 3`, `< 4`, `<= 5` | a plane of four or five octets gives an RLE form of the same length, which `encode_plane` discards (it keeps the RLE only when strictly shorter) |
| `planar` 272 | `while run > 0` to `> 1` | `push_run_only` is called with 3 or more, and the remainder after each take is 0 or at least 3, never 1 |
| `progressive` 1334 (two) | `v < 0` to `v < 1`, `<= 0` | `v == 0` gives `s == 0`, and `-0 == 0` |
| `progressive` 1283 | `v < 0` to `v < 1` | `v == 0` returned above |
| `bulk` 1198 (two) | `l - (1 << (k+1))` to `l - (1 >> (k+1))` and `l + ...` | the writer keeps only the low `k + 1` bits, in which the three differ by a multiple of `2^(k+1)` |
| `bulk` 1081 | `max_len` minus 1 to minus 0 | a packet is at most the history size and a match cannot start before the packet, so no match is longer than `2^(k+2) - 1` |
| `bulk` 1715 | `best` starts at `(0, 1)` | the distance of a zero-length best is never read |
| `bulk` 181 (two) | `pos = 0` in `reset` deleted or set to 1 | `pos` is only read once the history is full, and `put` sets it to 0 at that moment |
| `bulk` 1685 | `self.history.fill(0)` in the compressor's flush | the match table is cleared with it, and no candidate can point at a stale octet |

### Boundary the input cannot reach (1)

`rfx` 1610: `data.len() > MAX_COMPONENT_OCTETS` to `>=`. The two differ only for a coded component of exactly 65,535
octets. `encode_subbands` takes 4,096 coefficients; the longest RLGR output found for them (alternating extreme values,
RLGR3) was 41,721 octets, so the guard is a defence that no input reached in this audit. Not killed; if a longer
worst case is found, add the boundary.

### Cost estimates of a compressor, output never differed (7)

These change a number that ranks plans, not a byte of any stream; every stream is valid either way. They are not
claimed equivalent: an input on which an estimate of one octet flips the choice would show them, and none was found
in 16,000 generated images.

| Where | Change |
|---|---|
| `display` 851 (two), 850 | the FGBG image header: `n / 8 <= max_units` to `<`, `n / 9`, and `max_units` 15 to 16 for the lite form |
| `display` 981, 955 | a one-pixel background run offered only for `n > 1`; the dither pair offered from `i + 2` |
| `display` 948 | the benefit of the special single-octet FGBG order, 1 to 0 |
| `bulk` 518 | `n >= 3 && n > best.0` to `||` in the Lite match search (differs only on a hash collision with a short match, and then the code after it does not use the match) |
