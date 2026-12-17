# Mutation audit of 30 `[ok]` rows, 2026-12-16

Question: does the test a `[ok]` row names fail when the behaviour the row promises is broken (invariant 1)? Thirty of
the 409 `[ok]` rows were picked across the matrix, favouring exact bytes, refusals and limits; rows marked live-only were
skipped.

## Method

For each row: read the named test and the obligation, change one line of `src/` so that it breaks exactly that promise
(flip a bound, drop a check, change a constant, leak a secret into `Debug`), run only that test with
`cargo test --test <file> <name>`, then `git checkout -- src`. Where a row names several tests, the one that matches the
obligation was run. Nothing in `src/` was committed.

## Results

"Failed" is whether the test failed under the mutation (yes means the test is good). 30 rows, 41 mutations, 15 of them
survived: 10 are weak tests (listed below), 2 are covered by a sibling test of the same row, 3 are equivalent or outside the
row text.

| # | Row (start of obligation) | Test | Mutation | Failed | Comment |
|---|---|---|---|---|---|
| 1 | Class 0 X.224 Connection Request ... decode rejects bad version, code, class, length | `x224::malformed_requests_are_rejected` | `tpdu_of`: drop the "trailing octets after TPKT" check | no | No case with an octet after the TPKT length. Fixed. |
| 1 | same | same | `decode_tpkt_header`: `len < 7` to `len < 1` | no | No case with a TPKT length below 7. Fixed. |
| 1 | same | same | `fixed_part`: drop `li == 255` | no | Equivalent for a short buffer (`li + 1 > len` also refuses it); not pursued. |
| 2 | Fast-path headers ... bounds-checked fragment reassembler | `fastpath::reassembly_rejects_bad_sequences_and_resets` | `Single` update: `> max` to `>= max` | no | Only max+1 is tried, never exactly `max`. Boundary not pinned. Fixed. |
| 3 | Update PDU bodies: pointer updates ... | `update::pointer_dimension_limits_and_hostile_lengths` | drop the `height > max_dim` half of the bound | no | Only the width was ever varied. Fixed. |
| 4 | GCC client Cluster, Monitor ... blocks | `gcc_blocks::monitor_block_limits` | virtual desktop height measured as `h.max(200)` (minimum height unchecked) | no | Minimum width is tested (198), minimum height is not. Fixed. |
| 5 | Persistent Key List PDU | `share::persistent_keys_split_into_pdus_of_169_from_the_low_cache_up` | `PERSISTENT_KEYS_PER_PDU` 169 to 170 | yes | Exact split shapes and bytes. |
| 6 | RDP-UDP connection initialization ... SYN padded | `udp::the_syn_is_padded_to_the_smaller_mtu_and_the_syn_ack_is_not_larger` | SYN size `min(up, down)` to `max` | yes | |
| 7 | Audio output client ... caps | `rdpsnd::caps_are_enforced` | unconfirmed-sample cap `>=` to `>` | yes | |
| 8 | Server fast-path compression: updates over 50 octets | `update_server::only_updates_over_fifty_octets_are_compressed` | threshold `>` to `>=` | yes | Tests 50 and 51. |
| 9 | Session skips Channel Join ... bounds the input it holds | `session_flow::input_held_while_awaiting_the_client_random_is_bounded` | held-input bound `>` to `>=` | yes | Tests exactly the limit and limit + 1. |
| 10 | Printer device data of the DEVICE_ANNOUNCE | `rdpepc::printer_data_lengths_must_account_for_the_data` | length sum `!=` to `>` (shorter data accepted) | yes | |
| 11 | MS-RDPEPS pre-connection PDU | `preconnect::units_are_utf16_little_endian` | UTF-16 units written big-endian | yes | |
| 12 | Share control and share data headers | `share::share_control_header_byte_order_and_version_bits` | type mask `0xF` to `0x1F` | yes | |
| 13 | Kerberos clock-skew correction | `kerberos_referral::kerberos_clock_offset_arithmetic_and_bounds` | skew bound `<=` to `<` | yes | Tests exactly 300 and 301 s. |
| 14 | RDP-UDP2 packet layouts | `udp2::invalid_packets_are_refused` | `max_delayed_acks` limit `>` to `>=` (15 refused) | no | Only 16 is tried; 15 is never shown to be accepted here. Fixed. |
| 15 | RDPDR drive client ... | `rdpdr::append_is_available_from_minor_version_13` | append gate `>= 13` to `>= 12` | no | This test only runs at minor 13. Its sibling `client_serves_drive_requests_through_the_backend` (same row) fails under the same mutation, so the row holds. |
| 16 | Video optimized remoting server ... bounds | `rdpevor_server::starts_are_checked_before_anything_is_sent` | scaled height `> 1080` to `> 1081`; `MAX_EXTRA` + 1 | yes | Both. |
| 17 | Audio input redirection PDUs | `rdpeai::encoding_refuses_what_the_layout_cannot_carry` | data bound `> MAX_DATA` to `>=` | no | Only `MAX_DATA + 1` is tried; the exact bound is never encoded here. Fixed. A second mutation (`cbSize` bound + 1000) is equivalent, a later check says the same. |
| 18 | RAIL client window boundaries (move/snap) | `rail::window_move_and_snap_include_the_margins_and_need_not_match_the_reported_boundaries` | bottom margin dropped from the outer height | yes | Literal expected rectangle. |
| 19 | Geometry tracking server, bounds | `rdpegt_server::bounds_hold_and_the_client_sending_something_is_ignored` | mapping bound `>=` to `>`; event queue `>=` to `>` | yes | Both. |
| 20 | Clipboard session, policy caps | `clip_session::caps_are_enforced` | response size `>` to `>=`; outstanding requests `>=` to `>` | yes | Both. |
| 21 | RDP Assertion construction ... base64url | `rdsaad::base64url_round_trips_every_tail_length_and_rejects_bad_text` | length-1-mod-4 refusal removed | yes | |
| 22 | RD Gateway ... pluggable-authentication cookie | `tsgu::pluggable_authentication_cookie_is_sent_and_never_printed` | `Opaque` Debug prints the octets; config Debug prints `192` | yes | Both. The decimal needle would miss a hex leak, which no mutation here tried. |
| 23 | Server Set Error Info, Shutdown Denied and Server Redirection | `server_session::set_error_info_is_the_octets_of_2_2_5_1_1_and_needs_the_clients_flag` | drop the client-flag gate; drop the state gate | yes; no | The flag gate is tested. The "not before licensing" state gate is not in the row text and not tested by this test (other rows cover redirection). |
| 24 | Interleaved RLE compressor | `display::rle_orders_have_the_exact_octets_the_layout_gives` | `MEGA_MEGA_FG_RUN` 0xF1 to 0xF5 | no | The three compressor tests pin only some codes, and the round trip changes encoder and decoder together. The decoder tests `rle_mega_mega_forms` and two others fail, so the code is pinned elsewhere. |
| 25 | EGFX client driver, bounds and malformed input | `egfx_client::caps_on_surfaces_cache_events_and_messages_hold` | surface count `<` to `<=` | no | The byte cap (exactly two 8x8 surfaces) refuses the third surface, so the count cap was masked. Fixed. |
| 25 | same | same | surface byte cap `<=` to `<` | yes | |
| 26 | Server Redirection ... credential-like fields redacted | `redirect::credential_like_fields_are_redacted_in_debug_and_display` | `SecurityCookie` Debug prints the octets as `{:02x?}` | no | Needles were decimal (`90, 90`), `0x5a`, `5a5a`; hex with a separator passed. Fixed. |
| 27 | Camera server driver, sequencing rules | `camera_server::requests_outside_their_sequence_are_refused_and_send_nothing` | property list gate `Active` to `Open` | yes | |
| 27 | same | same | property value gate `Active` to `Open` | no | `request_property_value` was the one request never tried before Activate. Fixed. |
| 28 | The RPC client processes one large read of tiny fragments in time proportional to its length | `rpce::a_large_read_of_tiny_fragments_is_processed_in_linear_time` | copy the rest of the buffer after each fragment (quadratic) | yes | Wall-clock bound of 5 s; the mutant needed 28 s. A slow CI host is the only risk. |
| 29 | Smart card return structures | `scard::returns_round_trip_and_failures_carry_nothing` | `MAX_READERS_STATUS_CHANGE` 11 to 10; `MAX_ATR` 36 to 37 | yes | Both. |
| 30 | Audio input redirection PDUs (extensible structure) | `rdpeai::the_extensible_structure_is_checked` | `wValidBitsPerSample > bits` to `>=` | no | Equal values are never shown to be accepted. A mutant that drops the channel mask check fails. Fixed. |

## Weak tests (a mutation that breaks the obligation did not fail them)

1. `x224::malformed_requests_are_rejected`: TPKT length below 7 and octets after the TPKT. Strengthened.
2. `update::pointer_dimension_limits_and_hostile_lengths`: height never varied. Strengthened.
3. `egfx_client::caps_on_surfaces_cache_events_and_messages_hold`: count cap masked by the byte cap. Covered by the new
   `egfx_client::the_surface_count_cap_holds_on_its_own_and_a_known_id_may_be_recreated`, added to the row.
4. `redirect::credential_like_fields_are_redacted_in_debug_and_display`: hex leak with separators. Strengthened.
5. `camera_server::requests_outside_their_sequence_are_refused_and_send_nothing`: `request_property_value` gate.
   Strengthened.
6. `gcc_blocks::monitor_block_limits`: minimum virtual desktop height. Strengthened (each axis on its own).
7. `fastpath::reassembly_rejects_bad_sequences_and_resets`: a single update of exactly `max` octets. Strengthened (single, first, and a sum reaching `max`).
8. `udp2::invalid_packets_are_refused`: `max_delayed_acks` of exactly 15 accepted. Strengthened (encode, decode).
9. `rdpeai::encoding_refuses_what_the_layout_cannot_carry`: exactly `MAX_DATA` accepted. Strengthened (encode and decode; the bound is chosen, not specified).
10. `rdpeai::the_extensible_structure_is_checked`: `wValidBitsPerSample` equal to `wBitsPerSample` accepted. Strengthened (equal and one below, MS-RDPEAI 2.2.2.3.1).

Not weak: `rdpdr::append_is_available_from_minor_version_13` alone does not test the "not before 13" half, but its row
also names `client_serves_drive_requests_through_the_backend`, which does. `display::rle_orders_have_the_exact_octets_the_layout_gives`
leaves `MEGA_MEGA_FG_RUN` to the decoder tests, which pin it.

The five items that were open (6 to 10) were all boundary cases (a limit accepted at exactly its value) or a minimum; none
is a wrong behaviour in `src/`. Each is now strengthened and each was shown to fail under its mutation (`>` to `>=` at the
bound, or the minimum dropped) and pass again after the revert. `MAX_DATA` (rdpeai) and the fast-path reassembler's `max`
are chosen bounds the specification does not state, so their test comments say unverified. No `src/` file was changed.
