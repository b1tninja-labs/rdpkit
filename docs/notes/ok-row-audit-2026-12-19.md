# Mutation audit of 12 more `[ok]` rows, 2026-12-19

Same question as `ok-row-audit-2026-12-16.md` (invariant 1: does the test a `[ok]` row names fail when the behaviour the
row promises is broken?), asked of a different batch: rows that no earlier audit touched, favouring limits at an exact
value, length and framing refusals and error paths. Twelve of the 417 `[ok]` rows, 17 mutations on the named tests.

## Method

For each row: read the obligation and the named test, change one line of `src/` so that it breaks exactly that promise,
run only the tests the row names with `cargo test --test <file> <name>`, restore `src/` from a copy kept outside the
repository, and check `git status` showed no `src/` change. Where a named test survived, the sibling tests of the same
file were tried, and where nothing named or sibling failed a test was added and shown to fail under the same mutation.
No `src/` file is changed by this audit.

## Results

"Named tests failed" says whether any test the row names failed under the mutation (yes means the row holds).

| # | Row (start of obligation) | Test | Mutation | Named tests failed | Result |
|---|---|---|---|---|---|
| 1 | Display control channel: caps PDU, monitor layout PDU with the specification's validity rules | `disp::layout_two_monitors_negative_left`, `disp::dimension_limits_enforced_both_ways` | primary-at-origin check removed from `Monitor::validate` | no | Weak row: the rule is pinned only by the sibling `disp::primary_must_be_at_origin_and_unique` (fails under the mutation). Sibling added to the row. |
| 2 | Clipboard session, file range bounds | `clip_session::file_range_is_checked_against_the_known_file_size` | `e > size` to `e >= size` | yes | Exactly at the size is accepted in the test. |
| 3 | Kerberos AS exchange against forged replies: hint iteration counts bounded below and above | `kerberos_referral::kerberos_as_exchange_refuses_a_forged_iteration_count_and_stays_usable` | upper bound `count > max` to `count >= max` | no | Only counts above the bound were tried (1,000,001); a count equal to the policy cap was never shown to be taken. New `kerberos_as_exchange_takes_an_iteration_count_exactly_at_the_cap` (cap 5000: 5000 taken, 5001 refused) fails under the mutation. |
| 4 | same | same | lower bound `count < min` to `count <= min` | yes | The genuine reply (4096) is taken. |
| 5 | Kerberos `KRB_ERR_RESPONSE_TOO_BIG`: TCP length framing | `kerberos_referral::kerberos_tcp_framing_rfc4120_7_2_2`, `kerberos_as_exchange_moves_to_tcp_once` | `tcp_frame` refusal `> MAX_MESSAGE` to `>=` | no | Only `MAX_MESSAGE + 1` was tried. New `kerberos_tcp_framing_takes_a_message_of_exactly_max_message` fails. `MAX_MESSAGE` is the crate's bound, not RFC 4120's. |
| 6 | same | same | `tcp_unframe` refusal `len > MAX_MESSAGE` to `>=` | no | Same gap, same new test fails. |
| 7 | The multitransport channel data blocks are typed (any other length an `Error`) | `gcc_blocks::multitransport_blocks_round_trip_and_keep_unknown_bits`, `session_sends_cs_multitransport_only_to_a_server_with_extended_client_data` | trailing-octet check (`finish`) removed from the client block decode | no | Weak row: the length refusal is pinned only by `gcc_blocks::multitransport_blocks_reject_a_wrong_length_with_an_error` (fails under the mutation). Sibling added to the row. |
| 8 | A sans-I/O DVC client manager: reassembles data under a byte cap | `dvc_manager::manager_negotiates_creates_routes_and_closes`, `message_byte_cap_closes_the_channel_and_keeps_the_manager`, `malformed_input_never_panics` | Data First `total > max_message` to `>=` (src/dvc.rs) | no | Only a total above the cap was tried as a Data First; exactly the cap in pieces was never shown to be delivered. New `a_message_of_exactly_the_cap_is_reassembled_from_pieces` fails. |
| 9 | Touch and pen input channel: the five variable-length integers | `touch::integer_examples_of_sections_2_2_2_1_to_2_2_2_5`, `touch::derived_pdu_vectors_encode_and_decode_byte_exact` | shortest-form test `magnitude >> width != 0` to `> 1` | yes (second test) | The spec-example test alone survives (no value sits on a width boundary); the derived-vector test of the same row fails, so the row holds. |
| 10 | Basic, non-FIPS and FIPS security headers ... encrypted PDUs are refused | `info::info_packet_dump_decodes_and_round_trips_byte_exact`, `info::password_is_redacted_everywhere` | `SEC_ENCRYPT` refusal in `check_plaintext` removed | no | Weak row: the refusal is pinned by `info::client_info_pdu_wraps_header_and_packet` (fails), which the row did not name. Added to the row. (`license_data_pdu_unencrypted_round_trip_and_bounds` also passes: it does not reach the refusal.) |
| 11 | Capability set list framing, opaque unknown sets, typed sets | `caps::capability_sets_round_trip` | trailing-octet check of `decode_list` removed | no | Weak row: framing refusals are pinned by `caps::list_errors` (fails), not named. Added to the row. |
| 12 | EGFX server driver, the bitmap cache (slots one-based within the negotiated count) | `egfx_server::the_bitmap_cache_round_trips_with_the_client_and_is_bounded`, `the_small_cache_has_4096_slots_and_16_mib_and_the_size_is_enforced`, `a_cache_import_offer_is_rejected_by_default_and_limited_to_the_first_entries` | slot bound `> cache_slots` to `>=` (last slot refused) | no | The highest slot was never used. New `the_last_slot_of_the_cache_is_usable_and_the_one_after_is_not` (4096 and 25,600; slot count + 1 and 0 refused) fails under `>=` and under `> cache_slots + 1`. |
| 13 | same | same | large cache limit (100 MiB) halved | no | The row says 16 or 100 MiB but only the 16 MiB cache was exercised. New `the_large_cache_holds_exactly_100_mib` fails. A limit one octet too high is equivalent at rectangle granularity (a cached rectangle is a multiple of 4 octets) and is not pursued. |
| 14 | RemoteFX Progressive block framing (every count and index the specification states checked) | `progressive::every_block_type_parses_derived`, `a_region_that_breaks_a_must_is_refused_derived`, `malformed_streams_never_panic` | `numQuant > 7` to `>= 7` | no | Seven tables were never shown accepted. New `a_region_may_carry_the_most_the_specification_allows_derived` fails. |
| 15 | same | same | progressive quantisation value `> 8` to `>= 8` | no | A value of 8 was never shown accepted. Same new test fails. |
| 16 | An X.509 server certificate chain ... chain validation against anchors and time | `x509::validates_a_chain_the_way_openssl_does`, `signatures_verify_under_the_issuer_key_only` | CA flag no longer required of an intermediate | no (named); yes (file) | Not claimed in the row text; three other tests in `tests/x509.rs` fail, so the behaviour is pinned. No change. |
| 17 | same | same | `pathLenConstraint` limit `+ 1` | no (named); yes (file) | Same: one other test in `tests/x509.rs` fails. No change. |

Rows audited: disp (1), clipboard range (2), Kerberos AS forged replies (3, 4), Kerberos TCP framing (5, 6), multitransport
blocks (7), DVC manager (8), touch integers (9), info (10), caps (11), EGFX server cache (12, 13), Progressive framing
(14, 15), X.509 chain (16, 17): 12 rows, with the sibling and new-test reruns on top.

## Weak tests

Boundary tests (a limit accepted at exactly its value; each fixed, each shown to fail under its mutation):

1. `kerberos_referral::kerberos_as_exchange_refuses_a_forged_iteration_count_and_stays_usable`: count equal to the cap.
2. `kerberos_referral::kerberos_tcp_framing_rfc4120_7_2_2`: a message of exactly `MAX_MESSAGE`, both directions.
3. `dvc_manager::message_byte_cap_closes_the_channel_and_keeps_the_manager`: a Data First total of exactly the cap.
4. The EGFX server cache tests: the last slot, and the 100 MiB cache.
5. `progressive::a_region_that_breaks_a_must_is_refused_derived`: seven quantisation tables, a table value of 8.

Rows whose Test column did not name the test that pins the promise (the sibling exists and fails under the mutation, so
the behaviour is covered; the column now names it): disp validity rules (`primary_must_be_at_origin_and_unique`),
multitransport block lengths, security headers refusing `SEC_ENCRYPT`, capability set list framing.

`MAX_MESSAGE` (Kerberos), `DvcLimits::max_message` and the DVC reassembler bound are the crate's choices, not the
specifications'; the new tests say so. The progressive limits (7 tables, value 8) are the ones the existing test already
cites; no new specification claim is made, so `docs/sources.md` is unchanged.
