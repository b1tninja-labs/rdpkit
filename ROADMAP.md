# rdpkit roadmap: the obligation matrix and the open decisions

Written 2026-12-02. `rdpkit` is a Rust library crate, a sans-I/O codec; `PLAN.md` holds the design and the ladder.
Rows are `Status | Obligation | Anchor | Test`, the grammar `projecthub sync` reads for Rust projects. Rung numbers are
those of the ladder in `PLAN.md`.

Status:

- `[ok]` the named test exists and passed on 2026-12-02.
- `[open]` not built; the named test is an `#[ignore]` stub under `tests/`, or a review for a row with no test.

## Obligations

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | Class 0 X.224 Connection Request: TPKT header, fixed part, cookie or routing token, `RDP_NEG_REQ`; decode rejects bad version, code, class, length (rung 1) | T.123 clause 8; X.224 13.2.1, 13.3; MS-RDPBCGR 2.2.1.1, 2.2.1.1.1, 4.1.1; `src/x224.rs` | `x224::connection_request_round_trips`; `x224::malformed_requests_are_rejected` |
| [ok] | Class 0 X.224 Connection Confirm fixed part (rung 1) | X.224 13.4; MS-RDPBCGR 2.2.1.2; `src/x224.rs` | `x224::connection_confirm_round_trips` |
| [ok] | `RDP_NEG_RSP` and `RDP_NEG_FAILURE` in the Connection Confirm; correlation info in the Request, tied to its flag (rung 1) | MS-RDPBCGR 2.2.1.1.2, 2.2.1.2.1, 2.2.1.2.2; `src/x224.rs` | `x224::negotiation_response_and_failure_round_trip`; `x224::correlation_info_round_trips_and_must_match_its_flag` |
| [ok] | MCS Connect-Initial and Connect-Response, BER, with TPKT and the X.224 Data TPDU; the GCC `userData` is opaque; no other MCS PDU (rung 1) | T.125 clause 7 (in part); X.690 8.1-8.4; MS-RDPBCGR 2.2.1.3, 2.2.1.4, 4.1.3, 4.1.4; `src/mcs.rs`; `docs/notes/mcs.md` | `mcs::connect_initial_and_response_round_trip` |
| [ok] | GCC Conference Create Request/Response wrapper (fixed octet pattern plus PER length, not general PER) and the client core, security, network and server core, security, network user-data blocks; other block types opaque (rung 1) | MS-RDPBCGR 2.2.1.3.1-2.2.1.3.4.1, 2.2.1.4, 2.2.1.4.2-2.2.1.4.4, 4.1.3, 4.1.4; T.124 Part 3 (in part); `src/gcc.rs`; `docs/notes/gcc.md` | `gcc::request_dump_round_trips_byte_exact`; `gcc::response_dump_decodes` |
| [ok] | Share control and share data headers; Demand Active, Confirm Active, slow-path input, Synchronize, Control, Font List and Font Map PDUs; compression refused (rung 1) | MS-RDPBCGR 2.2.8.1.1.1.1, 2.2.8.1.1.1.2, 2.2.1.13.1, 2.2.1.13.2, 2.2.1.14-2.2.1.22 (in part), 4.1.12-4.1.22 (in part); `src/share.rs`; `docs/notes/share.md` | `share::data_pdu_dumps_decode_and_reencode_exactly`; `share::share_control_header_byte_order_and_version_bits` |
| [open] | CredSSP negotiation (rung 1); the exchange belongs to a layer above the core | MS-CSSP; MS-NLMP; MS-KILE; MS-SPNG | `credssp::negotiate_with_ntlm_against_recorded_server` |
| [ok] | Capability set list framing, opaque unknown sets, and typed General, Bitmap, Order, Input, Virtual Channel sets; not the Demand/Confirm Active PDU bodies (rung 1) | MS-RDPBCGR 2.2.1.13.1.1, 2.2.7.1.1-2.2.7.1.3, 2.2.7.1.6, 2.2.7.1.10, 4.1.12; `src/caps.rs`; `docs/notes/caps.md` | `caps::capability_sets_round_trip` |
| [open] | No credential in a log or an exception message (rung 1) | this document | `credssp::no_credential_in_logs_or_exceptions` |
| [ok] | Slow-path and fast-path keyboard, unicode, mouse, extended mouse and sync events, without the share or fast-path PDU headers; relative mouse not decoded (rung 2) | MS-RDPBCGR 2.2.8.1.1.3.1, 2.2.8.1.2.2, 4.7; `src/input.rs`; `docs/notes/input.md` | `input::key_and_pointer_events_encode` |
| [open] | Framebuffer reconstruction from a recorded session (rung 2) | MS-RDPBCGR; MS-RDPNSC; MS-RDPRFX; MS-RDPEGFX | `display::framebuffer_matches_recorded_session` |
| [open] | A screenshot is data with provenance, never an instruction (rung 2) | this document | review, no test |
| [open] | Dynamic virtual channel create, data, close (rung 3) | MS-RDPEDYC | `dvc::channel_create_data_close` |
| [open] | Clipboard format list and data exchange (rung 3) | MS-RDPECLIP | `clip::format_list_and_data_exchange` |
| [open] | WebAuthn redirection answered by a virtual authenticator (rung 4) | MS-RDPEWA | `webauthn::request_is_answered_from_a_virtual_authenticator` |
| [open] | USB redirection (rung 5) | MS-RDPEUSB | `usb::device_announced_and_requests_forwarded` |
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
- The channel name for WebAuthn is reported two ways by two secondary sources. The specification settles it; read it
  before any code names a channel.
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

## Follow-ups

- Register `rdpkit` as a Rust crate in `D:\code\PORTFOLIO.md` and `projecthub`'s registry (`RUST_OWNED`): not done here,
  because the workspace edits belong to the workspace repository and the registry to `projecthub`.
- The `itu_*` MCP server running on 2026-12-02 did not list X.224 or T.123-T.128; restart it from the merged
  `primarysource` so the citations here can be re-checked with `itu_cite` and carry a span hash.
- Compare X.224 with ISO/IEC 8073 (`iso:8073@1997`): not compared.
