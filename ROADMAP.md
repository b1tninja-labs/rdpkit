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
| [open] | MCS Connect-Initial and Connect-Response (rung 1) | T.125; MS-RDPBCGR; `src/mcs.rs` | `mcs::connect_initial_and_response_round_trip` |
| [open] | CredSSP negotiation (rung 1); the exchange belongs to a layer above the core | MS-CSSP; MS-NLMP; MS-KILE; MS-SPNG | `credssp::negotiate_with_ntlm_against_recorded_server` |
| [open] | Capability sets (rung 1) | MS-RDPBCGR | `caps::capability_sets_round_trip` |
| [open] | No credential in a log or an exception message (rung 1) | this document | `credssp::no_credential_in_logs_or_exceptions` |
| [open] | Key and pointer input events (rung 2) | MS-RDPBCGR | `input::key_and_pointer_events_encode` |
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

## Follow-ups

- Register `rdpkit` as a Rust crate in `D:\code\PORTFOLIO.md` and `projecthub`'s registry (`RUST_OWNED`): not done here,
  because the workspace edits belong to the workspace repository and the registry to `projecthub`.
- The `itu_*` MCP server running on 2026-12-02 did not list X.224 or T.123-T.128; restart it from the merged
  `primarysource` so the citations here can be re-checked with `itu_cite` and carry a span hash.
- Compare X.224 with ISO/IEC 8073 (`iso:8073@1997`): not compared.
