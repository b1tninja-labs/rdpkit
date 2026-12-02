# rdpkit: a Remote Desktop Protocol client, built from the specifications

Status: **plan, unsequenced (tier 0, wave 0).** Written 2026-12-02. No code, by rule (`AGENTS.md`).

## The idea

A headless RDP client that connects to a Windows guest, gives an agent a screenshot and input, and carries the dynamic
virtual channels that make a guest feel attached to the host: WebAuthn (passkey) redirection, USB redirection and the
clipboard. It exists because `hyperward` found that none of these is a Hyper-V feature. Passkey redirection is
MS-RDPEWA, a dynamic virtual channel; Hyper-V's Enhanced Session mode is RDP carried over a Hyper-V socket instead of
the network. Whoever speaks RDP over that transport gets the redirections; this project is the one `hyperward` builds
to do it from the specifications, headlessly.

**Decided 2026-12-02 (owner): build from the official specifications. No third-party RDP library is wrapped.** An
evaluation in `hyperward/docs/research/rdp-client-evaluation.md` recommended wrapping IronRDP and was overruled. It is a
record of the options, and its findings about transport are still the best available.

## Why a sibling and not a module of hyperward

`hyperward` is the control plane: policy tiers, a broker that holds the Hyper-V rights, and a guest agent that needs no
guest credentials. RDP is a protocol stack with its own specification set, its own tests against captured traffic, and a
different trust model (it signs in). A client that lives in its own repository can be tested without Hyper-V and reused
without the control plane. `hyperward` consumes it; it does not contain it.

## What it must not do

- **Hold credentials by default.** An RDP sign-in needs guest credentials, which `hyperward`'s guest channel avoids on
  purpose. Credentials arrive per connection from the caller, are never written to a log or an exception message, and
  need their own policy tier in `hyperward` before any tool exposes them (`ROADMAP.md`, D3).
- **Trust what the guest draws.** A screenshot is data from a machine the agent may not control, like guest output.
- **Claim a transport nobody documented.** How a client reaches Enhanced Session without `mstsc` is the open question
  (`docs/sources.md`, "Not found"). Nothing is promised until a spike shows a stream reach an active session.

## Specification spine

Detail, status and where each was read: `docs/sources.md`. In dependency order:

| Layer | Documents |
|---|---|
| Transport below RDP | ITU-T X.224, T.123 (and ISO/IEC 8073); the Hyper-V socket transport is undocumented officially |
| Connection and multiplexing | ITU-T T.125 (MCS), T.124, T.128; MS-RDPBCGR |
| Security | MS-CSSP (CredSSP), MS-NLMP, MS-KILE, MS-SPNG |
| Core protocol | MS-RDPBCGR (connection sequence, capabilities, input, fast-path output) |
| Graphics | MS-RDPBCGR bitmaps, MS-RDPNSC, MS-RDPRFX, MS-RDPEGDI, MS-RDPEGFX |
| Dynamic channels | MS-RDPEDYC, MS-RDPEMT and MS-RDPEUDP (multitransport) |
| Redirection | MS-RDPEWA (WebAuthn), MS-RDPEUSB, MS-RDPECLIP |
| Input and display extensions | MS-RDPEI, MS-RDPEDISP |

## Ladder

Each rung ends in something that runs against a real guest, and the next rung starts only when it does.

| Rung | Ends with |
|---|---|
| 0 | The specifications read through `primarysource`, and the transport spike: a byte stream reaches the guest's RDP endpoint from a non-elevated Hyper-V Administrators member |
| 1 | Connection and security: the connection sequence completes against a Server 2025 guest, with CredSSP |
| 2 | A headless session: a PNG of the guest desktop, and an injected input confirmed by a second screenshot |
| 3 | Dynamic channels, then clipboard |
| 4 | WebAuthn redirection against a virtual authenticator (`ctapkit`), then a real one |
| 5 | USB redirection |

## Obligations

| Id | Spec | Status | Where | Evidence | Rung |
|---|---|---|---|---|---|
| `rdp.transport` | none official found; `docs/sources.md` | [ ] | `transport` | `tests/test_transport.py::test_stream_reaches_active_session_over_hv_socket` (to be written) | 0 |
| `rdp.x224` | ITU-T X.224; MS-RDPBCGR | [ ] | `x224` | `tests/test_x224.py::test_connection_request_round_trips` (to be written) | 1 |
| `rdp.mcs` | ITU-T T.125; MS-RDPBCGR | [ ] | `mcs` | `tests/test_mcs.py::test_connect_initial_and_response_round_trip` (to be written) | 1 |
| `rdp.credssp` | MS-CSSP; MS-NLMP; MS-KILE; MS-SPNG | [ ] | `security` | `tests/test_credssp.py::test_negotiate_with_ntlm_against_recorded_server` (to be written) | 1 |
| `rdp.capabilities` | MS-RDPBCGR | [ ] | `caps` | `tests/test_caps.py::test_capability_sets_round_trip` (to be written) | 1 |
| `rdp.no-credential-leak` | this document | [ ] | `security` | `tests/test_credssp.py::test_no_credential_in_logs_or_exceptions` (to be written) | 1 |
| `rdp.input` | MS-RDPBCGR | [ ] | `input` | `tests/test_input.py::test_key_and_pointer_events_encode` (to be written) | 2 |
| `rdp.screenshot` | MS-RDPBCGR; MS-RDPNSC; MS-RDPRFX; MS-RDPEGFX | [ ] | `display` | `tests/test_display.py::test_framebuffer_matches_recorded_session` (to be written) | 2 |
| `rdp.untrusted-screen` | this document | [ ] | `display` | review: a screenshot is returned as data with its provenance, never as an instruction | 2 |
| `rdp.dvc` | MS-RDPEDYC | [ ] | `dvc` | `tests/test_dvc.py::test_channel_create_data_close` (to be written) | 3 |
| `rdp.clipboard` | MS-RDPECLIP | [ ] | `clip` | `tests/test_clip.py::test_format_list_and_data_exchange` (to be written) | 3 |
| `rdp.webauthn` | MS-RDPEWA | [ ] | `webauthn` | `tests/test_webauthn.py::test_request_is_answered_from_a_virtual_authenticator` (to be written) | 4 |
| `rdp.usb` | MS-RDPEUSB | [ ] | `usb` | `tests/test_usb.py::test_device_announced_and_requests_forwarded` (to be written) | 5 |

The `Spec` cells name documents, not sections: no section is cited until it has been read through `primarysource`, and
the cell is then filled in the same change as the entry in `docs/sources.md`. No test exists for any row, because this
directory holds no code; each Evidence name is the test that would close it, marked `(to be written)`.

## Non-goals

- A server. This is a client.
- A graphical window. The screen is a framebuffer a caller reads.
- Windows-only behaviour. The client runs wherever the host runs; the host that holds Hyper-V rights is Windows.
- Audio, printer, drive, smart-card and camera redirection, until a consumer needs one.
