# Mutation audit of 10 more `[ok]` rows, 2026-12-25

Same question as `ok-row-audit-2026-12-19.md` (invariant 1: does the test a `[ok]` row names fail when the behaviour the
row promises is broken?), asked of rows that no earlier audit touched and whose Test column names one test: numeric
limits, bounds, a flag bit and a length. Ten of the 417 `[ok]` rows, 23 mutations on the named tests.

## Method

As in the earlier note: change one expression of `src/` so that it breaks exactly one promise, run only the named test
with `cargo test --test <file> <name>`, restore the file (byte for byte, from the bytes read before the change) and
check `git status` showed no `src/` change. Where the named test survived, a test was added under `tests/`, and the
same mutation was applied again to show the new test fails. No `src/` file is changed by this audit.

## Results

"Named test failed" says whether the test the row named failed under the mutation (yes means that promise holds).

| # | Row (start of obligation) | Test | Mutation | Named test failed | Result |
|---|---|---|---|---|---|
| 1 | RAIL client window table bounds | `rail::window_table_bounds_are_enforced` | `windows.len() >= max_windows` to `>` | yes | Held. |
| 2 | same | same | `notify.len() >= max_notify_icons` to `>` | yes | Held. |
| 3 | same | same | icon octet bound of a copy (`admit_copy`) `total > max` to `>=` | no | No test put the total exactly on the bound. New `rail::the_icon_octet_bound_is_inclusive` fails. |
| 4 | same | same | icon octet bound of a stored icon (`admit`) `>` to `>=` | no | Same new test fails. |
| 5 | Server VCChunkSize read-back | `server_session::the_chunk_size_is_read_back_from_both_virtual_channel_sets` | upper end `..=` to `..` | yes | Held. |
| 6 | same | same | `VC_CHUNK_MIN` 1600 to 1601 | no | Equivalent: a server value of 1600 gives the default 1600 either way. Not pursued. |
| 7 | same | same | the client's set no longer required to carry the field | yes | Held. |
| 8 | same | same | `VC_CHUNK_MIN` 1600 to 1599 | no | Only 1000 was tried below the range. New `server_session::the_chunk_size_range_is_inclusive_at_both_ends` fails. |
| 9 | same | same | `VC_CHUNK_MAX` 16256 to 16257 | no | Only 20000 was tried above the range. Same new test fails. |
| 10 | Server output on static channels cut at the server's `VCChunkSize` (host) | `server_channel_host::server_output_uses_the_servers_chunk_size_when_the_client_sent_one_too` | the client's set no longer required to carry the field | yes | Held. |
| 11 | same | same | range ends 1599 and 16257 | no | The range is the previous row's promise (2.2.7.1.10) and is pinned by its new test; this row's own promise is the client-carries-it rule. No change. |
| 12 | Deleted progressive codec context state kept for at most `max_codec_contexts` surfaces | `audit_live::the_state_of_deleted_contexts_is_kept_for_at_most_max_codec_contexts_surfaces` | `prior.len() >= max` to `>` | yes | Held. |
| 13 | Smart card server buffer rule | `scard_server::buffer_too_small_is_retransmitted_with_the_doubled_length` | doubled length `next <= max_output_buffer` to `<` | no | The doubled length was never equal to the bound (4000 against 4096). New `scard_server::the_doubled_buffer_length_may_equal_the_policy_bound` (bound 4096 retransmits, 4095 fails) fails. |
| 14 | RDPDR attach validation | `rdpdr::attaching_devices_is_checked_and_leaves_the_session_unchanged_on_error` | attach bound `devices + announces > max_drives` to `>=` | yes | Held. |
| 15 | same | same | drive bound of `Session::new` `devices.len() >= max_drives` to `>` | no | Only an attach beyond the bound was tried; a constructor with one drive too many was not (the existing test with `max_drives: 0` only refuses zero). New `rdpdr::the_drive_bound_is_inclusive` fails. |
| 16 | Clipboard `CB_FILECLIP_NO_FILE_PATHS` on descriptors | `clip_session::no_file_paths_flag_is_applied_to_descriptors` | flag read from the local flags only | yes | Held. |
| 17 | same | same | flag read from the peer's flags only | no | The flag was only ever set at the server, so only the client-side (peer) path was exercised. New `clip_session::no_file_paths_advertised_by_this_end_alone_is_applied` (server role, flag in its own policy only) fails. |
| 18 | RDP-UDP best-effort mode | `udp::lossy_mode_never_retransmits_and_keeps_order` | sender refusal `data.len() > max` to `>=` | no | A datagram of exactly `max_payload` was never sent. New `udp::a_best_effort_datagram_of_exactly_the_payload_limit_is_taken_and_delivered` fails. |
| 19 | same | same | sender refusal to `> max + 1` | yes | The refusal at `max + 1` is pinned. |
| 20 | same | same | receiver refusal `data.len() > mtu_rx - 16` to `>=` | no | Not pinned, and the new test does not pin it either: the receiver's reserve (16 octets) is smaller than the sender's `DATA_OVERHEAD`, so no datagram this crate sends reaches the receiver's limit. This is a separate promise from the row's; not pursued. |
| 21 | RDPDR path traversal refusal, over-long paths | `rdpdr::client_refuses_path_traversal_and_reserved_names` | `DrivePath::parse` `count > max_units` to `>=` | no | Only 2000 units against 1024 was tried. The same new rdpdr test (bound 5: five units parsed, six refused, an astral character two units) fails. |
| 22 | Static channel chunk carries `CHANNEL_FLAG_SHOW_PROTOCOL` only with the option | `session_channels::the_show_protocol_flag_follows_the_channel_option` | single-chunk message loses the flag (`chunks(.., 0, flag)`) | yes | Held. |
| 23 | same | same | multi-chunk message loses the flag (`chunks(.., flag, 0)`) | yes | Held. |

Rows audited: RAIL window bounds (1-4), server `VCChunkSize` (5-9), server channel host chunk size (10, 11), progressive
context state (12), smart card buffer doubling (13), RDPDR attach validation (14, 15), clipboard no-file-paths (16, 17),
RDP-UDP best-effort (18-20), RDPDR path refusal (21), `SHOW_PROTOCOL` (22, 23): 10 rows. Rows 6, 11 and 20 are not
defects of the tests (an equivalent mutation, another row's promise, another promise).

## Weak tests

Boundary tests added (each shown to fail under its mutation, listed by the number above):

1. `rail::the_icon_octet_bound_is_inclusive`: totals exactly on `max_icon_octets` for a cached, an uncached and a copied
   icon, and one octet over each (3, 4).
2. `server_session::the_chunk_size_range_is_inclusive_at_both_ends`: 1599, 1600, 1601, 16255, 16256 and 16257 (8, 9).
3. `scard_server::the_doubled_buffer_length_may_equal_the_policy_bound` (13).
4. `rdpdr::the_drive_bound_is_inclusive` (`max_drives` drives at construction, 15) and
   `rdpdr::the_path_bound_is_inclusive` (`max_units` units of path, 21).
5. `clip_session::no_file_paths_advertised_by_this_end_alone_is_applied` (17).
6. `udp::a_best_effort_datagram_of_exactly_the_payload_limit_is_taken_and_delivered` (18).

Seven rows name the new test beside the old one in `ROADMAP.md`: RAIL window bounds, server `VCChunkSize`, smart card
buffer rule, RDPDR attach validation, RDPDR path refusal, clipboard no-file-paths, RDP-UDP best-effort. Rows 474, 506
and 502 hold as written. The limits tested (the chunk range 1600 to 16256 is the specification's, 2.2.7.1.10, already
cited in `src/server_session.rs`; the rest are this crate's policy values) add no new specification claim, so
`docs/sources.md` is unchanged.
