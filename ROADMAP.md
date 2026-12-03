# rdpkit roadmap: the obligation matrix and the open decisions

Written 2026-12-02. `rdpkit` is a Rust library crate, a sans-I/O codec; `PLAN.md` holds the design and the ladder.
Rows are `Status | Obligation | Anchor | Test`, the grammar `projecthub sync` reads for Rust projects. Rung numbers are
those of the ladder in `PLAN.md`.

Status:

- `[ok]` the named test exists and passed on 2026-12-02.
- `[open]` not built; the named test is an `#[ignore]` stub under `tests/`, or a review for a row with no test.

## Row identity

`projecthub` derives a row's id from the first 80 normalised characters of its Obligation cell (lower-cased, runs of
non-alphanumerics collapsed to one space). That id is what ties a row to its GitHub issue, so the start of an Obligation
is its name:

- Do not reword the start of a row that has an issue. Edit after the first 80 characters: a count, a date, a test name,
  what is now built.
- When a row is partly built, leave the open row's start as it is and put the finished slice in a **new** `[ok]` row. Do
  not turn the open row into the finished slice and open a new one for the remainder: that renames the open row, so its
  issue goes stale and the remainder has none. This happened four times on 2026-12-02 (CredSSP, USB, framebuffer
  capture, RemoteFX), each leaving a stale issue.
- When a row must be renamed on purpose, expect `projecthub sync --check` to report the old issue as "no longer a
  row"; close it with a pointer to the new one and retire its marker (see `docs/notes/roadmap-ids.md`).

## Obligations

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | Class 0 X.224 Connection Request: TPKT header, fixed part, cookie or routing token, `RDP_NEG_REQ`; decode rejects bad version, code, class, length (rung 1) | T.123 clause 8; X.224 13.2.1, 13.3; MS-RDPBCGR 2.2.1.1, 2.2.1.1.1, 4.1.1; `src/x224.rs` | `x224::connection_request_round_trips`; `x224::malformed_requests_are_rejected` |
| [ok] | Class 0 X.224 Connection Confirm fixed part (rung 1) | X.224 13.4; MS-RDPBCGR 2.2.1.2; `src/x224.rs` | `x224::connection_confirm_round_trips` |
| [ok] | `RDP_NEG_RSP` and `RDP_NEG_FAILURE` in the Connection Confirm; correlation info in the Request, tied to its flag (rung 1) | MS-RDPBCGR 2.2.1.1.2, 2.2.1.2.1, 2.2.1.2.2; `src/x224.rs` | `x224::negotiation_response_and_failure_round_trip`; `x224::correlation_info_round_trips_and_must_match_its_flag` |
| [ok] | MCS Connect-Initial and Connect-Response, BER, with TPKT and the X.224 Data TPDU; the GCC `userData` is opaque; no other MCS PDU (rung 1) | T.125 clause 7 (in part); X.690 8.1-8.4; MS-RDPBCGR 2.2.1.3, 2.2.1.4, 4.1.3, 4.1.4; `src/mcs.rs`; `docs/notes/mcs.md` | `mcs::connect_initial_and_response_round_trip` |
| [ok] | GCC Conference Create Request/Response wrapper (fixed octet pattern plus PER length, not general PER) and the client core, security, network and server core, security, network user-data blocks; other block types opaque (rung 1) | MS-RDPBCGR 2.2.1.3.1-2.2.1.3.4.1, 2.2.1.4, 2.2.1.4.2-2.2.1.4.4, 4.1.3, 4.1.4; T.124 Part 3 (in part); `src/gcc.rs`; `docs/notes/gcc.md` | `gcc::request_dump_round_trips_byte_exact`; `gcc::response_dump_decodes` |
| [ok] | Share control and share data headers; Demand Active, Confirm Active, slow-path input, Synchronize, Control, Font List and Font Map PDUs; compression refused (rung 1) | MS-RDPBCGR 2.2.8.1.1.1.1, 2.2.8.1.1.1.2, 2.2.1.13.1, 2.2.1.13.2, 2.2.1.14-2.2.1.22 (in part), 4.1.12-4.1.22 (in part); `src/share.rs`; `docs/notes/share.md` | `share::data_pdu_dumps_decode_and_reencode_exactly`; `share::share_control_header_byte_order_and_version_bits` |
| [ok] | CredSSP `TSRequest`, `TSCredentials` and `TSPasswordCreds` in DER; NTLM NEGOTIATE, CHALLENGE and AUTHENTICATE messages and the NTLMv2 response, with hand-written MD4, MD5, HMAC-MD5 and RC4; the "recorded server" is the MS-NLMP 4.2.4.3 example, not a capture (rung 1) | MS-CSSP 2.2.1, 3.1.5, 4; MS-NLMP 2.2.1.1-2.2.1.3, 3.1.5.1, 3.3.2, 4.2; RFC 1320, 1321, 2202; `src/credssp.rs`; `docs/notes/credssp.md` | `credssp::negotiate_with_ntlm_against_recorded_server` |
| [ok] | NTLM sign and seal (connection-oriented), the CredSSP `pubKeyAuth` and `authInfo` steps for protocol versions 2 to 6 with the SHA-256 binding hashes, and a client state machine; the sealing is checked against the MS-NLMP 4.2 examples, the pubKeyAuth and authInfo ciphertexts and binding hashes only for self-consistency, since the specification has no vector for them (rung 1) | MS-NLMP 3.4, 4.2; MS-CSSP 2.2.1, 3.1.5, 4; RFC 6234; `src/credssp.rs`; `docs/notes/credssp.md` | `credssp::credssp_exchange_with_sealed_pub_key_auth`; `credssp::ntlm_seal_ms_nlmp_4_2_4_4` |
| [ok] | Fast-path input and output PDU headers (length forms, security and FIPS fields) and update framing with a bounds-checked fragment reassembler; encryption and compression refused; the 4.7 dump is the only specification vector (rung 2) | MS-RDPBCGR 2.2.8.1.2, 2.2.9.1.2, 3.2.5.9.3.1, 4.7; `src/fastpath.rs`; `docs/notes/fastpath.md` | `fastpath::dump_4_7_input_header_decodes_and_reencodes`; `fastpath::reassembly_rejects_bad_sequences_and_resets` |
| [ok] | Basic, non-FIPS and FIPS security headers, Security Exchange PDU, Client Info PDU with Extended Info and time zone, licensing preamble and error alert; the password is redacted and encrypted PDUs are refused (rung 1) | MS-RDPBCGR 2.2.8.1.1.2, 2.2.1.10-2.2.1.12, 4.1.9-4.1.11; `src/info.rs`; `docs/notes/info.md` | `info::info_packet_dump_decodes_and_round_trips_byte_exact`; `info::password_is_redacted_everywhere` |
| [ok] | Server Redirection (standard and enhanced security), target certificate container, auto-detect, multitransport initiate, heartbeat and Deactivate All bodies; credential-like fields redacted; the auto-detect and multitransport vectors are derived (rung 1) | MS-RDPBCGR 2.2.13, 2.2.14, 2.2.15, 4.5, 4.6; `src/redirect.rs`; `docs/notes/redirect.md` | `redirect::standard_redirection_packet_decodes_and_round_trips`; `redirect::credential_like_fields_are_redacted_in_debug_and_display` |
| [ok] | Typed capability sets beyond the first five: pointer, share, sound, font, glyph cache, brush, offscreen, bitmap cache 1 and 2, bitmap codecs, surface commands and the rest the specification lists; the 4.1.12 and 4.1.13 dumps round-trip with the ignored padding masked; Remote Programs and Window List stay opaque (rung 1) | MS-RDPBCGR 2.2.7.1, 2.2.7.2, 4.1.12, 4.1.13; `src/caps.rs`; `docs/notes/caps.md` | `caps::confirm_active_dump_4_1_13_round_trips` |
| [ok] | Update PDU bodies: pointer updates, Synchronize, Set Error Info with its code table, keyboard indicators and IME status, Play Sound, Save Session Info, Monitor Layout, Suppress Output, Refresh Rect, Auto-Reconnect Status, surface commands with opaque codec payloads; only the Save Session Info dumps are the specification's (rung 2) | MS-RDPBCGR 2.2.9, 2.2.5, 2.2.11, 2.2.12, 4.3; `src/update.rs`; `docs/notes/update.md` | `update::save_session_info_logon_v2_spec_dump`; `update::pointer_dimension_limits_and_hostile_lengths` |
| [ok] | RDP 8.0 bulk decompression with caller-held history, and the ClearCodec decoder (residual, bands, V-Bar and glyph caches, raw, RLEX and NSCodec subcodecs), checked against the MS-RDPEGFX bulk and ClearCodec examples (rung 2) | MS-RDPEGFX 2.2.4.1, 3.1.9.1.2, 4.1.1, 4.2.1; `src/bulk.rs`; `src/clearcodec.rs`; `docs/notes/clearcodec.md` | `bulk::example_4_match_reaches_into_earlier_unencoded_segments`; `clearcodec::example_2_rlex_subcodec_fills_the_bitmap` |
| [ok] | RDP 8.0 bulk decompression wired into `egfx::SegmentedData` (`into_bytes_with`, `decode_segmented_with`, caller-held history) and RDP 6.1 level 1 bulk decompression checked against the MS-RDPEGDI 4.7 example; ClearCodec accepts the specification's mid-session sequence numbers and its pixel order is documented (rung 2) | MS-RDPEGFX 2.2.5, 4.2; MS-RDPEGDI 2.2.2.4.1, 3.1.8.2, 4.7; `src/bulk.rs`; `src/egfx.rs`; `docs/notes/bulk.md` | `egfx::compressed_multipart_matches_into_earlier_segments_example_4`; `bulk::rdp61_level1_spec_example_two_packets` |
| [ok] | RDP 4.0 and 5.0 MPPC bulk decompression (8K and 64K history), chained as the level-2 stage under RDP 6.1 level 1; the prefix tables are text tables in MS-RDPBCGR 3.1.8.4.x and the examples are the specification's; RDP 6.0 NCRUSH is built with its bit packing chosen by the caller because the specification does not settle it (rung 2) | MS-RDPBCGR 3.1.8.2, 3.1.8.4.1, 3.1.8.4.2; MS-RDPEGDI 3.1.8.1; `src/bulk.rs`; `docs/notes/bulk.md` | `bulk::mppc_for_whom_the_bell_tolls_example`; `bulk::mppc_replicating_copy_example`; `bulk::rdp61_level2_stage_is_decoded_under_level1` |
| [open] | RDP 4.0 and 5.0 (MPPC) bulk compression, whose tables are figures only, and RDP 6.0 (NCRUSH), whose tables are readable but whose stream bit order, copy-offset base and OffsetCache update rule the text does not state (rung 2) | MS-RDPBCGR 3.1.8.4 (figures only); MS-RDPEGDI 3.1.8.1 | `bulk::rdp4_to_rdp61_bulk_compression_and_egfx_wiring` |
| [ok] | Drawing orders decode: all 22 primary orders with the stateful field history, bounds and delta coordinates, the secondary orders (cache bitmap 1 to 3, colour table, glyph, brush) and the alternate secondary orders with bitmap and EMF+ data opaque; the 22 primary dumps are the specification's, three of which print one octet short (decode only, no encoder) (rung 2) | MS-RDPEGDI 2.2.2, 3.2, 4.1, 4.2, 4.3 (in part); `src/orders.rs`; `docs/notes/orders.md` | `orders::line_to_example_with_delta_coordinates_and_bounds`; `orders::history_persists_between_orders` |
| [ok] | SPNEGO-wrapped NTLM tokens in the CredSSP client, behind a config switch: strict-DER `NegTokenInit` and `NegTokenResp`, the GSS initial-context framing and the `mechListMIC`; the only specification vector is the MS-SPNG 4 NegTokenInit2 dump, the exchange is self-consistency only (rung 1) | MS-SPNG 2.2, 3.1.5.1, 3.3.5.1, 4; RFC 4178; `src/spnego.rs`; `docs/notes/spnego.md` | `credssp::credssp_spnego_wrapped_ntlm_exchange`; `spnego::spnego_ms_spng_4_negtokeninit2_vector` |
| [ok] | Standard RDP Security without FIPS: SHA-1, HMAC-SHA1, RSA with a hand-written big-integer modular exponentiation, the server proprietary certificate with its signature check, session key derivation for 40, 56 and 128 bits, RC4 with the 4096-packet key update, the plain and salted MAC; the certificate of the 4.1.4 dump verifies, but the session-key derivation is checked only against an independent re-derivation, since the specification publishes no key for its encrypted dumps (rung 1) | MS-RDPBCGR 2.2.1.4.3, 5.3.3 to 5.3.8, 4.1.4, 4.1.9, 4.1.10, 4.8, 4.9; RFC 3174, 2202, 6229; `src/security.rs`; `docs/notes/security.md` | `security::server_certificate_of_4_1_4_parses_and_its_signature_verifies`; `security::protected_packets_match_the_independent_derivation_and_the_key_update` |
| [ok] | The `Session` runs Standard RDP Security (PROTOCOL_RDP, 40, 56 and 128-bit, levels 1 to 3): certificate signature check, caller-supplied client random, Security Exchange, encrypted Client Info, encrypted client data, fast-path MACs and key updates, downgrade policy; the stream is built from this crate's own security primitives and the specification's dumps, not captured, and FIPS is refused (rung 0) | MS-RDPBCGR 2.2.1.4.3, 5.3.1 to 5.3.8, 2.2.1.10, 2.2.8.1.1.2, 4.1.9; `src/session.rs`; `docs/notes/session.md` | `session_flow::standard_security_runs_the_whole_sequence_for_every_method_and_split`; `session_flow::standard_security_rejects_forgery_replay_and_stripped_encryption` |
| [ok] | `Session::feed` reports a different error message for the same malformed stream when it is fed whole and when it is fed one octet at a time (state, events and queued packets agree); a defect found by the robustness sweep (rung 0) | this document; `src/session.rs`; `docs/notes/robustness.md` | `robustness::session_error_does_not_depend_on_how_the_stream_is_split` |
| [ok] | The `Session` skips the Channel Join exchange when both sides set RNS_UD_CS_SUPPORT_SKIP_CHANNELJOIN (a SHOULD in 3.2.5.3.8), sends the Multitransport Response on the message channel, and bounds the input it holds while waiting for the client random; no real server was seen to omit the join confirms (rung 0) | MS-RDPBCGR 3.2.5.3.8, 2.2.1.3.2, 2.2.1.4.2, 2.2.15.2; `src/session.rs`; `docs/notes/session.md` | `session_flow::channel_join_is_skipped_only_when_both_sides_set_the_flag`; `session_flow::multitransport_response_goes_out_on_the_message_channel`; `session_flow::input_held_while_awaiting_the_client_random_is_bounded` |
| [ok] | The GCC Conference Create Request and Response read as real PER (T.124 Parts 2 and 3 with X.691), not a fixed octet pattern: numeric and text conference names, passwords, privileges, descriptions and the `Duca` or `McDn` user-data sets; PER extension additions and a non-success result stay `Unsupported`; a response tag of 128 or more now writes the two-octet INTEGER (rung 1) | T.124 (2007) Parts 2 and 3; X.691 11.5.7, 11.9, 12, 14, 19, 20, 22, 23, 24, 30.5; MS-RDPBCGR 2.2.1.3, 2.2.1.4, 4.1.3, 4.1.4; `src/gcc.rs`; `docs/notes/gcc.md` | `gcc::request_wrapper_is_the_x691_encoding_of_the_t124_asn1`; `gcc::request_decoder_reads_general_per_not_a_pattern` |
| [ok] | Typed MS-RDPELE licensing messages (licence request, platform challenge, new licence, upgrade licence, client hardware id, error alert) with the specification's first dump of examples 4.1 to 4.7 round-tripping byte for byte; certificates and the licence blob stay opaque and no cryptography is done; the examples carry blob types the text does not list (rung 1) | MS-RDPELE 2.2, 4.1 to 4.7; MS-RDPBCGR 2.2.1.12; `src/info.rs`; `docs/notes/info.md` | `info::rdpele_4_1_server_license_request`; `info::typed_licensing_messages_reject_bad_bodies` |
| [ok] | The MS-RDPEPS pre-connection PDU (V1 and V2), not TPKT framed and placed before the X.224 Connection Request: encode, decode, a prefix size helper, the Hyper-V blob builder (`<VM GUID>;EnhancedMode=1`), a bound on forged blob lengths and no GUID in errors or `Debug`; the three section 4 dumps are verbatim, the byte order is read from them, and nothing in the specification names the transport, port or service id (rung 0) | MS-RDPEPS 2.2.1.1, 2.2.1.2, 3.1.5.1, 3.1.5.2, 3.2.5.1, 4, Appendix A footnotes 2, 5, 9; `src/preconnect.rs`; `docs/notes/preconnect.md` | `preconnect::v2_hyperv_example_round_trips_and_matches_the_builder`; `preconnect::units_are_utf16_little_endian` |
| [ok] | Triple DES and the FIPS packet path, X.509 certificate chains for Standard RDP Security (rung 1) | MS-RDPBCGR 5.3.6.2, 5.3.3.2 | `security::fips_triple_des_packet_path` |
| [ok] | A sans-I/O `Screen` that keeps a 32-bit canvas from `Session` events and produces an untrusted-marked screenshot: bitmap updates at every depth (uncompressed, interleaved RLE, planar, palette), surface commands with NSCodec or RemoteFX payloads, the EGFX surface commands with uncompressed, ClearCodec and RemoteFX payloads, a pointer store and dirty rectangles; drawing orders, progressive and AVC are counted and reported as unrendered, and no test drives a real `Session` (rung 2) | MS-RDPBCGR 2.2.9.1.1.3.1.2, 2.2.9.2; MS-RDPNSC 2.2; MS-RDPRFX 2.2; MS-RDPEGFX 2.2.2; `src/screen.rs`; `docs/notes/screen.md` | `screen::bottom_up_rows_are_flipped`; `screen::orders_are_counted_as_unrendered_and_the_screenshot_says_so`; `screen::snapshot_is_untrusted_32bpp_bgra_with_provenance` |
| [ok] | An X.509 server certificate chain for Standard RDP Security as a library: the SERVER_CERTIFICATE container, a strict hand-written DER X.509 parser, the RSA key into `RsaPublicKey`, RSASSA-PKCS1-v1_5 verification with SHA-1 and SHA-256 and chain validation against caller-supplied anchors and time, checked against 16 real public certificates and `openssl verify`; a 3072-bit root is reported unsupported where openssl accepts it, and hostname, revocation and policies are not covered (rung 1) | MS-RDPBCGR 2.2.1.4.3, 5.3.3.2; RFC 5280, 8017; X.690 8.1.3.5, 10.1, 11; `src/x509.rs`; `docs/notes/x509.md` | `x509::validates_a_chain_the_way_openssl_does`; `x509::signatures_verify_under_the_issuer_key_only` |
| [ok] | The `Session` sends an optional MS-RDPEPS pre-connection PDU first (not TPKT framed) and builds its capability list from a `CapabilityProfile` (bitmap only by default, with opt-ins for fast-path, surface commands, NSCodec and RemoteFX codecs, large pointers and orders) with typed NSCodec and RemoteFX capability properties; the RemoteFX container matches the 49-octet capture of MS-RDPRFX 4.2.1, the NSCodec properties are derived, and whether a real Hyper-V host or server accepts them is untested (rung 0) | MS-RDPEPS 4; MS-RDPBCGR 2.2.7.1, 2.2.7.2; MS-RDPNSC 2.2.1; MS-RDPRFX 2.2.1, 4.2.1; `src/session.rs`; `src/caps.rs`; `docs/notes/session.md` | `transport::preconnection_pdu_is_the_first_transmit_item_and_not_tpkt_framed`; `session_flow::profile_capability_bytes_are_pinned`; `caps::rfx_caps_container_matches_the_4_2_1_capture` |
| [open] | X.509 certificate chains for Standard RDP Security: the server certificate form of MS-RDPBCGR 5.3.3.2, which the session refuses (rung 1) | MS-RDPBCGR 5.3.3.2 | `security::x509_certificate_chain_for_standard_security` |
| [ok] | The sans-I/O client `Session` drives a full connection without encryption: Client Info with redacted credentials, licensing, typed Confirm Active, finalization, typed update, order, fast-path, channel and DVC events, redirection as an event, reactivation after Deactivate All; the stream is assembled from the specification's dumps plus hand-built PDUs, not captured (rung 0) | MS-RDPBCGR 1.3.1.1, 1.3.1.3, 3.2.5.5.1, 4.1; `src/session.rs`; `docs/notes/session.md` | `session_flow::assembled_connection_runs_to_active_and_reactivates` |
| [ok] | Drawing order encoder for the 22 primary orders (inverse of the decoder, same history rules), ROP2, ROP3 and fill-mode types, the Order Capability Set to order-type mapping, Rev3 extended bitmap data and cache-brush views; 24 annotated dumps re-encode byte for byte (three are non-minimal valid encodings, reconciled in the test) (rung 2) | MS-RDPEGDI 2.2.2.2.1, 4.1, 4.2.7, 4.3; MS-RDPBCGR 2.2.7.1.3, 2.2.9.2.1.1; `src/orders.rs`; `docs/notes/orders.md` | `orders::reencoding_the_annotated_primary_dumps_reproduces_their_bytes`; `orders::rop3_table_is_consistent_for_all_256_indices` |
| [ok] | Display control channel: caps PDU, monitor layout PDU with the specification's validity rules; every vector is derived, section 4 has no examples (rung 3) | MS-RDPEDISP 2.1, 2.2.1.1, 2.2.2.1, 2.2.2.2, 3.1.5.2, 3.2.5.2; `src/disp.rs`; `docs/notes/disp.md` | `disp::layout_two_monitors_negative_left`; `disp::dimension_limits_enforced_both_ways` |
| [ok] | Touch and pen input channel: the five variable-length integers (checked against the specification's examples), SC_READY and CS_READY, touch, suspend, resume, dismiss-hovering and pen events; the PDU vectors are derived (rung 3) | MS-RDPEI 2.1, 2.2.2, 2.2.3, 4.1; `src/touch.rs`; `docs/notes/touch.md` | `touch::integer_examples_of_sections_2_2_2_1_to_2_2_2_5`; `touch::derived_pdu_vectors_encode_and_decode_byte_exact` |
| [ok] | The touch contact state machine (rung 3) | MS-RDPEI 3.1.1.1 (a diagram) | `touch::contact_state_machine` |
| [ok] | Clipboard file transfer: lock and unlock, File Contents request and response, the file-list descriptors with 520-octet names, capability gating; file names and contents are untrusted and never interpreted as paths (rung 3) | MS-RDPECLIP 2.2.4, 2.2.5.2, 2.2.5.3, 2.2.5.4, 4.3 to 4.5; `src/clip.rs`; `docs/notes/clip.md` | `clip::lock_and_unlock_4_3`; `clip::retrieving_a_file_list_4_5` |
| [ok] | A robustness sweep of every public decoder: about 5.8 million mutated, truncated, forged-length and random inputs with a counting allocator; it found and fixed three parameter-extreme problems (a zero-width RLE plane loop and two reassemblers that reserved the announced length) (all rungs) | this document; `tests/robustness.rs`; `docs/notes/robustness.md` | `robustness::sweep_parameter_extremes`; `robustness::channel_reassembler_does_not_reserve_the_announced_length` |
| [ok] | A sans-I/O Kerberos client: strict-DER RFC 4120 messages, AES-128/256 (CTS) and RC4-HMAC encryption, PBKDF2 string-to-key, AS, TGS and AP exchanges and RFC 4121 GSS MIC and Wrap tokens, not yet wired into the CredSSP client; the crypto is checked against the RFC 3961, 3962 and 4757 vectors and an independent Python reference, every message and token layout is derived, and the RC4 key usage 9 reading (RFC text or erratum 2562) is a documented policy (rung 1) | RFC 4120, 3961, 3962, 4757, 4121; MS-KILE 3.1.1.7, 3.2.5.2, 3.1.5.9; `src/kerberos.rs`; `docs/notes/kerberos.md` | `kerberos::kerberos_aes_cts_rfc3962_appendix_b`; `kerberos::kerberos_gss_key_usages_are_the_numbers_of_rfc4121_2` |
| [ok] | The CredSSP client over Kerberos: SPNEGO NegTokenInit offering both Kerberos OIDs with the caller-built AP-REQ as the mechToken, AP-REP and acceptor MIC verification, a Kerberos MIC for the mechListMIC, and `pubKeyAuth` and `authInfo` protected with the sealed GSS Wrap for protocol versions 2, 5 and 6; the only acceptor is built from this crate's own primitives, and nothing is checked against a real KDC or Windows server (rung 1) | MS-CSSP 2.2.1, 3.1.5; MS-SPNG 3.1.5, 3.3.5.1; MS-KILE 3.1.1.7, 3.2.5.2; RFC 4178, 4121; `src/credssp.rs`; `docs/notes/credssp.md` | `kerberos_credssp::kerberos_credssp_exchange_versions_6_5_2`; `kerberos_credssp::kerberos_credssp_wrong_server_mic_fails` |
| [open] | Kerberos, the SPNEGO server side and mechanism fallback, a CredSSP server side (rung 1) | MS-KILE; MS-SPNG | `credssp::kerberos_and_credssp_server_side` |
| [ok] | Capability set list framing, opaque unknown sets, and typed General, Bitmap, Order, Input, Virtual Channel sets; not the Demand/Confirm Active PDU bodies (rung 1) | MS-RDPBCGR 2.2.1.13.1.1, 2.2.7.1.1-2.2.7.1.3, 2.2.7.1.6, 2.2.7.1.10, 4.1.12; `src/caps.rs`; `docs/notes/caps.md` | `caps::capability_sets_round_trip` |
| [ok] | No credential in a log or an exception message: `Credentials` and every NTLM message redact on `Debug`; the module's errors carry static strings only (rung 1) | this document; `src/credssp.rs` | `credssp::no_credential_in_logs_or_exceptions` |
| [ok] | Slow-path and fast-path keyboard, unicode, mouse, extended mouse and sync events, without the share or fast-path PDU headers; relative mouse not decoded (rung 2) | MS-RDPBCGR 2.2.8.1.1.3.1, 2.2.8.1.2.2, 4.7; `src/input.rs`; `docs/notes/input.md` | `input::key_and_pointer_events_encode` |
| [ok] | Bitmap Update (uncompressed 15/16/24/32 bpp, Interleaved RLE 15/16/24 bpp) applied to a framebuffer; the vector is hand-built from the layouts and 3.1.9, not a recorded session, despite the test name (rung 2) | MS-RDPBCGR 2.2.9.1.1.3.1.2, 2.2.9.1.2.1.2, 3.1.9; `src/display.rs`; `docs/notes/display.md` | `display::framebuffer_matches_recorded_session` |
| [ok] | RDP 6.0 planar bitmaps (ARGB and AYCoCg, colour loss, subsampling, RLE planes), 8 bpp bitmaps with palette updates, and every RLE order form, applied to the framebuffer; the plane RLE is checked against the specification's examples, the full planar rectangles are derived (rung 2) | MS-RDPEGDI 2.2.2.5.1, 3.1.9; MS-RDPBCGR 2.2.9.1.1.3.1, 3.1.9; `src/display.rs`; `docs/notes/display.md` | `display::rle_plane_matches_the_spec_examples`; `display::planar_rle_planes_use_the_spec_vector`; `display::eight_bpp_palette_and_bitmaps` |
| [ok] | NSCodec bitmap stream decode to 32-bit pixels, checked against the MS-RDPNSC section 4 worked example (rung 2) | MS-RDPNSC 2.2.2, 3.1.8, 4; MS-RDPEGDI 3.1.9.1; `src/nscodec.rs`; `docs/notes/nscodec.md` | `nscodec::decodes_spec_example` |
| [ok] | MS-RDPEGFX graphics pipeline PDUs, capability sets and the segmented-data wrapper; codec payloads opaque; every command vector is derived, the bulk wrapper examples are the specification's (rung 2) | MS-RDPEGFX 2.2.2, 2.2.3, 4.2; `src/egfx.rs`; `docs/notes/egfx.md` | `egfx::bulk_single_unencoded_segment_example_2`; `egfx::cache_pdus_field_order_differs` |
| [ok] | RemoteFX message framing (sync, versions, channels, context, frame, region, tileset, tile) and RLGR1/RLGR3 decode to dequantised sub-bands, checked against the MS-RDPRFX section 4 dumps; the second RLGR3 vector is derived (rung 2) | MS-RDPRFX 2.2.2, 3.1.8.1, 3.1.8.2, 4.2; `src/rfx.rs`; `docs/notes/rfx.md` | `rfx::rlgr3_decodes_the_spec_y_component`; `rfx::subbands_match_the_spec_ll3_and_hl3_dumps` |
| [ok] | RemoteFX level-3 inverse DWT to the LL2 plane, checked against every value of the MS-RDPRFX 4.2.4.3.1.7 dump (rung 2) | MS-RDPRFX 3.1.8.1.7, 4.2.4.3.1; `src/rfx.rs`; `docs/notes/rfx.md` | `rfx::level3_inverse_dwt_matches_every_value_of_the_spec_ll2_dump` |
| [ok] | RemoteFX three-level inverse DWT exact against every value of the MS-RDPRFX 4.2.4.3 dumps (the LL2, LL1 and the 4096-value Y, Cb and Cr planes), with the odd step truncating where Figure 14 says floor; the YCbCr to RGB step is not exact: 3,439 of the 4,096 pixels of 4.2.4.4 match and the others differ by one in one channel, so tile pixels are within one (rung 2) | MS-RDPRFX 3.1.8.1.7, Figures 8, 14 and 15, 4.2.4.3, 4.2.4.4; `src/rfx.rs`; `docs/notes/rfx.md` | `rfx::inverse_dwt_matches_every_value_of_the_spec_y_plane_and_ll1`; `rfx::inverse_dwt_matches_every_value_of_the_spec_cb_and_cr_planes` |
| [open] | RemoteFX inverse DWT levels 2 and 1, YCbCr to RGB and tiles to pixels: the lifting equations are figures, and 18 rounding variants all differ from the level-1 and Y-plane dumps by one in some positions (rung 2) | MS-RDPRFX 3.1.8.1.7, 4.2.4.3 | `rfx::tileset_decodes_to_the_spec_pixels` |
| [open] | A capture of a real server session rendered to a framebuffer; RDPGFX codec payloads (ClearCodec, progressive, AVC), RDP 8.0 bulk decompression (rung 2) | MS-RDPRFX; MS-RDPEGFX 2.2.4, 3.1.8 | `display::recorded_server_session_renders` |
| [ok] | A screenshot is data with provenance, never an instruction: `Captured<T>` has no constructor that drops the untrusted marking and renders framed and escaped; it cannot stop a caller pasting its text into a trusted prompt (rung 2) | this document; `src/provenance.rs` | `provenance::screenshot_is_untrusted_data` |
| [ok] | Static virtual channel chunking and reassembly; dynamic virtual channel capabilities, create, data first, data, close and soft-sync PDUs; compressed DVC data refused (rung 3) | MS-RDPBCGR 2.2.6.1, 3.1.5.2; MS-RDPEDYC 2.2, 4; `src/channel.rs`; `src/dvc.rs`; `docs/notes/dvc.md` | `dvc::channel_create_data_close`; `channel::header_matches_dump_4_4` |
| [ok] | Clipboard PDUs: monitor ready, capabilities, temporary directory, format list (short and long names), format list response, format data request and response; lock, unlock and file contents carried opaque (rung 3) | MS-RDPECLIP 2.2.1-2.2.5, 4.1, 4.4; `src/clip.rs`; `docs/notes/clip.md` | `clip::format_list_and_data_exchange` |
| [ok] | WebAuthn redirection envelope: channel name `WebAuthN_Channel`, request and response messages, a virtual-authenticator trait; the CBOR payloads inside stay opaque and the response bytes are derived, not from dumps (rung 4) | MS-RDPEWA 2.1, 2.2.1, 2.2.2, 4; `src/webauthn.rs`; `docs/notes/webauthn.md` | `webauthn::request_is_answered_from_a_virtual_authenticator` |
| [ok] | USB redirection slice: shared header, capability exchange, channel created, add virtual channel, add device (derived vector), IO control, transfer in and out, completions; URB bodies opaque (rung 5) | MS-RDPEUSB 2.2.1-2.2.7, 4.1; `src/usb.rs`; `docs/notes/usb.md` | `usb::device_announced_and_requests_forwarded` |
| [ok] | USB cancel, query device text and response, retract device, the typed TS_URB bodies (2.2.9.2 to 2.2.9.16), TS_URB_RESULT bodies, and the bus-time IO control; the bulk URB and the bus-time IO control match the specification's dumps, the other bodies are derived (rung 5) | MS-RDPEUSB 2.2.6, 2.2.8-2.2.10, 2.2.13, 4.1.2, 4.1.4, 4.1.5; `src/usb.rs`; `docs/notes/usb.md` | `usb::typed_urb_bodies_round_trip`; `usb::bulk_urb_matches_spec_dump_and_typed_bodies_round_trip`; `usb::bus_time_ioctl_matches_spec_dump` |
| [open] | USB IO control codes and URB function numbers, which MS-RDPEUSB leaves to the driver-kit documents (rung 5) | MS-RDPEUSB 2.2.12 (no numeric values); Windows driver kit, not in the spine | `usb::driver_kit_defined_values` |
| [ok] | Sans-I/O client `Session`: TPKT reassembly over arbitrary stream splits, X.224, MCS and GCC, Erect Domain, Attach User, Channel Join, capability exchange and finalization to `Active` with no encryption; the server stream is assembled from the dumps, not recorded (rung 0) | MS-RDPBCGR 1.3.1.1, 4.1; T.125 (in part); `src/session.rs`; `docs/notes/session.md` | `transport::byte_stream_reassembly_reaches_active_state` |
| [open] | A byte stream reaches an active session over a Hyper-V socket (rung 0); a transport, outside the codec core | none official found; `docs/sources.md` | `transport::stream_reaches_active_session_over_hv_socket` |

A section number appears in an Anchor only after it was read; a document name without a section is catalogued, not read.

## Owner decisions

- **D1, the name.** Not cleared to publish; the repository is private. Checked 2026-12-02 against the snapshot of
  936,266 names with `projecthub shells names --index`: `rdpkit` returns 404 (free) on PyPI, npm, crates.io and
  RubyGems, but a GitHub repository `steelbrain/RDPKit` exists and `cdpkit`, `dpkit`, `rdkit`, `repkit`, `rtpkit` are one
  keystroke away. `rdkit` is a widely used package. `publish = false` stays until a name with no live neighbour.
- **D2, the language: decided 2026-12-02, Rust.** The sibling crates `isotpkit`, `udskit`, `berkit` and `cardkit` are
  offline codecs of the same shape, and the layout follows them. `hyperward` is C# behind a C ABI; a binding from that
  side is a later question.
- **D3, credentials.** Whether `hyperward` gains a tier for RDP sign-in, and where a credential may come from (never
  from a tool argument that an agent can read back).
- **D4, the transport.** The route through the Hyper-V management service, or a direct Hyper-V socket to the guest's
  RDP service. Neither is described in an official document found so far (`docs/sources.md`).
- **D5, patents.** Each Microsoft Open Specifications document carries a patent notice; whether a given one is covered
  by a promise has not been checked for any document in the spine.
- **D6, whether to carry the UDP transports** (MS-RDPEUDP, MS-RDPEUDP2), which a local socket does not need.

## Research findings carried in from hyperward

- The three specifications read for revision tables only, not body text: MS-RDPEWA revision 3.0 (2026-03-30),
  MS-RDPEUSB revision 19.0, MS-RDPEDYC revision 21.0.
- The channel name for WebAuthn is `WebAuthN_Channel` (capital N), stated in MS-RDPEWA 2.1 and read there on
  2026-12-02; the two secondary sources that disagreed are superseded.
- A personal blog reports that Enhanced Session reaches the guest through the management service on TCP port 2179 with
  a pre-connection blob. One source, unverified, and the first thing the transport spike must confirm or discard.

## Open points from the first implementation pass

- The MS-RDPBCGR 4.1.3 dump writes the integer 65535 as `02 02 ff ff`, which X.690 reads as negative; 4.1.4 writes it
  padded. The decoder reads integers as unsigned and the encoder writes the X.690 form, so the Connect Initial vector
  decodes but re-encodes five octets longer. Whether a real server accepts the padded form is unverified.
- The 0x0010 input flag is `INPUT_FLAG_UNICODE` in 2.2.7.1.6 and `INPUT_FLAG_VKPACKET` in the 4.1.12 annotation.
- There is no slow-path input dump in section 4, so the slow-path bytes rest on the field tables alone.
- Typed capability sets other than Virtual Channel must be exactly their layout length; no real peer was checked.
- Fast-path mouse header flags that the specification says MUST be zero are rejected on decode.

- The 4.1.4 dump gives the GCC `connectPDU` length as 42, but the content is 279 octets; the decoder ignores it, the
  encoder writes the true length, so the response does not round-trip byte for byte. The `nodeID` base of 1001 comes
  from the dump annotation, not from T.124.
- `uncompressedLength` is counted two ways in the share data dumps (body plus 4 in client dumps, the whole PDU in
  server dumps, uninitialised in the Font List dump); it is not checked on decode.
- The Confirm Active and Demand Active dumps do not round-trip byte for byte, because the typed capability sets drop
  non-zero padding the specification says to ignore.
- Client Core data past `deviceScaleFactor` is refused as `Unsupported`, so a newer client's block is not silently cut.
- The Client Info PDU and the security headers are not built; neither is T.124 PER beyond the dumps' fixed pattern.

- Several rows are `[ok]` on vectors that are hand-built or derived, not captured: the framebuffer (test named
  `framebuffer_matches_recorded_session`), the session (server stream assembled from the dumps), the CredSSP NTLM leg
  (MS-NLMP 4.2.4.3 example), the WebAuthn responses and the USB add-device message. A capture of a real server session
  would close those; none is held.
- Spec points recorded in `docs/notes/`: the DVC `Sp` field is non-zero in two dumps (`dvc.md`); MS-RDPEDYC says 1,590
  octets in a single Data PDU where the size rule gives 1,598 (`dvc.md`); the MS-RDPEWA 4.1.1 API_VERSION dump encodes
  command 5, and the response dumps do not show a 4-octet HRESULT (`webauthn.md`); the CLIPRDR `CB_ASCII_NAMES` flag
  is placed on two different PDUs (`clip.md`); the RLE pseudo-code in 3.1.9 omits the octet advance for single-octet
  orders (`display.md`); the NLMP 4.2.4.3 dump has no MIC where 2.2.1.3 draws one (`credssp.md`).
- NSCodec: the specification's text for chroma recovery ("shift left by ColorLossLevel") only gives the worked example's
  result when the shifted value is read as 9-bit two's complement and halved; the example, not the text, is the evidence
  (`nscodec.md`). The planar codec assumes a bottom-up stream and a floor on the inverse-matrix halves (`display.md`).
- CredSSP: MS-CSSP's prose orders the binding-hash inputs differently from its pseudo-code (the code follows the
  pseudo-code), and the NLMP 4.2.2.4 and 4.2.3.4 vectors only reproduce with keys the text does not name
  (`credssp.md`). The client sends bare NTLM tokens, with no SPNEGO wrapper.
- EGFX: no annotated dump exists for any command PDU, so byte order for them is unverified (`egfx.md`). USB: the IO
  control codes and URB function numbers are not in MS-RDPEUSB (`usb.md`).
- RemoteFX: the tileset dump's annotations disagree with its octets (regionFlags 0x0d against 0xcd, tilesDataSize 991
  against 958, frame-end blockLen 14 against 8); the parser follows the octets (`rfx.md`). The RLGR pseudo-code uses
  undefined names and its RLGR3 comments are reversed relative to the arithmetic.
- X.224 and MCS were re-read against T.123, X.224, T.125 and X.690 (`x224.md`, `mcs.md`): the 4.1.3 integer
  `02 02 ff ff` is non-canonical (the decoder accepts it, the encoder writes `00 ff ff`); the Data TPDU `02 f0 80` is
  settled by X.224 13.7; RDP's connection request variable part is not the X.224 13.2.3 parameter list. X.224 against
  ISO/IEC 8073 was compared in four clauses and found identical; the rest is not compared.
- Open or unresolved from the second round: the Large Pointer capability width (text says 2 octets, figure 4),
  about 135 hand-typed error-info codes not yet cross-checked value by value (`update.md`), the ClearCodec output
  byte order against what EGFX wants, and ClearCodec's sequence-number rule against the examples (`clearcodec.md`).
- Drawing orders: three printed dumps (ScrBlt 4.1.7, DrawNineGrid 4.1.21, the OpaqueRect 4.1.5 annotation) are one
  octet short, and several bound and control-byte annotations are misprinted; the decoder follows the field lists
  (`orders.md`). The encoder and the order-capability negotiation numbers are not built.
- Settled by the audit round: the 120 `ErrorInfo` constants match MS-RDPBCGR 2.2.5.1.1 value for value (an earlier
  note said about 135, a miscount); the three drawing-order dumps one octet short lost a trailing octet in the dump
  (ScrBlt, DrawNineGrid) by the stated maximum field lengths, while the OpaqueRect 4.1.5 case cannot be decided from
  the page; the Large Pointer width stays unresolved because no dump carries that set (`update.md`, `caps.md`,
  `orders.md`).
- SPNEGO: the sequence number after the `mechListMIC` (the client lets it advance) and the bare 16-octet MIC token are
  inferences with no real-peer check (`spnego.md`). RDP 6.0 bulk compression lacks three stated rules (`bulk.md`).
- Standard RDP Security: the 40 and 56 bit MAC key size (8 or 16 octets hashed) and whether EncryptionCount resets at
  a key update are readings of the text; only a real server can settle them (`security.md`). The crate gained a
  test-only path dev-dependency, `testsupport/alloc_counter`, because `unsafe` is forbidden in its own tests
  (`robustness.md`).
- Display control, touch and the clipboard file PDUs: section 4 of MS-RDPEDISP and MS-RDPEI has no PDU dumps, so
  their vectors are derived. MS-RDPEI's integer examples and MS-RDPECLIP's 4.3 to 4.5 dumps are the specification's.
- The independent review of 2026-12-02 (`docs/notes/review-2026-12-02.md`) found no wrong field width, byte order or
  constant in the connection, authentication, update and channel layers; its behavioural findings were fixed in the
  modules (`session.rs` now patches `serverSelectedProtocol`, joins the message channel and orders finalization;
  `clip.rs` ignores the four trailing octets Windows appends; `credssp.rs` gained an NTLM policy and a MIC default;
  `orders.rs` accepts either index of a polygon or ellipse pair). Unresolved by the specifications: the WebAuthn HRESULT
  width and byte order, the DVC ChannelId and CreationStatus byte order, the USB capability-response header form, and
  the NTLM user-name case mapping.
- RemoteFX: the inverse DWT matches every dumped value only when the odd step truncates (row pass `trunc((a+b)/2)`, column pass `trunc(a/2) + trunc(b/2)`) although Figure 14 says floor; the colour conversion with the Figure 15 matrix reproduces 3,439 of the 4,096 pixels of 4.2.4.4 and the rest differ by one in a channel, which no arithmetic on the dumped integers reproduces (the dump may come from planes of higher precision); the exported `ycbcr_to_xrgb` is documented as inexact (`rfx.md`).
- FIPS: DES and Triple DES are extracted mechanically from FIPS 46-3 and pass all 171 rows of SP 800-20 Tables A.1 to A.4; the FIPS packet path has no MS-RDPBCGR dump, so its tests recompute the expected bytes from the crate's own key derivation, and the padding octet, the padlen of an aligned payload, the per-packet IV restart and the EncryptionCount start are readings where the text is silent (`security.md`). The row text 'Triple DES and the FIPS packet path, X.509 certificate chains' predates the split: the X.509 part is the new open row.
- The `Session` treats licensing and a Demand Active by trying the share decode first; the deactivate-reactivate
  sequence and MS-RDPELE were not read; Standard RDP Security is wired but its static-channel and fast-path
  encryption details are inferred from 5.3.6 and 5.3.8 (`session.md`).

## Follow-ups

- `PORTFOLIO.md` carries the rdpkit row; `projecthub` reads this matrix with the scope prefix `roadmap.` (its
  `scope_of` rule for a top-level matrix file) and slugs cut at a fixed length, so those ids are by design.
- The `itu_*` MCP server running on 2026-12-02 did not list X.224 or T.123-T.128; restart it from the merged
  `primarysource` so the citations here can be re-checked with `itu_cite` and carry a span hash.
- Compare X.224 with ISO/IEC 8073 (`iso:8073@1997`): not compared.
