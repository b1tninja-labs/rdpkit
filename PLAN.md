# rdpkit: a Remote Desktop Protocol client, built from the specifications

Status: **unsequenced (tier 0, wave 0); a Rust codec crate scaffolded 2026-12-02** at the owner's request, which
overrides the earlier plan-only rule (`AGENTS.md`). The crate is a sans-I/O codec of 86 public modules (the `pub mod` lines of
`src/lib.rs`, measured 2026-12-19), with `ROADMAP.md` as the authority on which rows are built and which are open. Built: the connection
sequence PDUs through a sans-I/O `Session` with an optional pre-connection PDU, Standard RDP Security including Triple
DES and the FIPS packet path, an X.509 chain library, input including touch and pen (with an opt-in contact tracker),
static and dynamic channels with a DVC client manager and the MS-RDPEMT tunnel PDUs, clipboard (messages and a session state machine), display control, WebAuthn and USB messages, an EGFX client driver, CredSSP with NTLM (optionally
SPNEGO-wrapped), a Kerberos client wired into it, and a CredSSP server side (NTLM, SPNEGO with fallback, Kerberos AP-REQ acceptance), fast-path and update framing, drawing orders (decoder and
primary-order encoder), decoders for bitmaps, planar, NSCodec, ClearCodec, RemoteFX and RemoteFX Progressive blocks, MPPC, NCRUSH, RDP 6.1 and RDP 8.0 bulk
compression (with MPPC and NCRUSH compressors; the RemoteFX three-level inverse DWT is exact and the colour step is within one), a `Screen` that
assembles session events into a canvas, a redacted `trace` recorder, and the standalone tools `tools/labrun`, `tools/rdpconnect`, `tools/rdpserve`, `tools/rdpvm`, `tools/rdpvm-ffi`, `tools/rdpwin` and `tools/rdpweb` (std only apart from path dependencies, `tlskit` among them; `docs/guide.md`, section 9).
Built since: sans-I/O server drivers (`server_session`, `egfx_server`, `dvc_server`, `licensing_server`, `rdpdr_server`, `rail_server`) and encoders (`update_server`, and the codec encoders), all tested against this
crate's own client and decoders; client drivers for audio output and input, drive redirection, Remote Programs, video capture, video redirection, geometry tracking, desktop composition, smart cards, printers, serial ports, Plug and Play and XPS printing; the RDP-UDP and RDP-UDP2 datagram state machines; the Remote Desktop Gateway transports; RDSTLS and RDS AAD Auth.
Open (the `[open]` rows of `ROADMAP.md` are the list): the Hyper-V socket transport, exact
RemoteFX colour pixels, Progressive tile pixels and AVC payloads, a live-peer check of the CredSSP server side, Kerberos and every driver that talks to a peer (the server drivers, the later redirections, the RDP-UDP and gateway transports), a live multitransport session, and a committed capture of
a real server. Since 2026-12-04 the client has run against a Windows Server 2025 guest through `tools/rdpconnect` (rungs 1 to 3 of the ladder below,
over TCP; `docs/live-testing.md`, `docs/history.md`), which found faults in the crate that no test had (TLS hello, channel chunk flags, FIPS chaining, four bulk and
graphics decoder faults). Almost no vector was captured from it (two RDP 6.0 packets in `tests/live_pixels.rs`); the crate otherwise agrees with the specifications
and with that one server, and the server side has run against this crate's own client only. The five independent review rounds are recorded in
`docs/notes/review-2026-12-02.md` (a second reading of derived vectors is in `docs/notes/second-reader.md`); the scripts that reproduce embedded tables and vectors are in `tools/provenance/`.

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
| Redirection | MS-RDPEWA (WebAuthn), MS-RDPEUSB, MS-RDPECLIP, MS-RDPEFS (drives), MS-RDPEA and MS-RDPEAI (audio), MS-RDPERP (Remote Programs), MS-RDPECAM (cameras), MS-RDPESC (smart cards), MS-RDPEPC, MS-RDPESP, MS-RDPEPNP and MS-RDPEXPS (printers, ports, Plug and Play, XPS), MS-RDPEV and MS-RDPEVOR (video), MS-RDPEGT and MS-RDPEDC (geometry, composition) |
| Gateway and session selection | MS-TSGU, MS-RPCE (Remote Desktop Gateway); MS-RDPEPS (pre-connection PDU); RDSTLS and RDS AAD Auth in MS-RDPBCGR; MS-RDPELE (licensing) |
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

Where the ladder stands (2026-12-05, `1400d0b`; evidence in `docs/live-testing.md`). Rung 1: reached against a Windows Server 2025 guest, with CredSSP version 6 and NTLM, and
also with Standard RDP Security at four encryption levels. Rung 2: reached; the picture was compared with a capture of the real session desktop taken inside
the guest, and typed text, pointer positions and the wheel were read back from the guest. Rung 3: reached for dynamic channels (the graphics pipeline, Display Control, echo)
and for the clipboard (text). All of it was over TCP port 3389 to the guest's network address: the rung 0 transport spike (the Hyper-V socket) was not done and stays
an open row, so the ladder's own order was not followed. Rungs 4 and 5 (WebAuthn and USB redirection) have not been run against any peer.

## Obligations

The matrix is in [ROADMAP.md](ROADMAP.md), in the `Status | Obligation | Anchor | Test` grammar the Rust siblings use.
The crate is a sans-I/O codec core: encode and decode with exact layouts and round-trip tests. The rungs above that
need a live guest (0, and the end of 1 to 5) are exercised by a caller that owns the transport, outside this crate. The
rows `rdp.transport`, `rdp.credssp` and `rdp.screenshot` therefore name the codec parts a core can own and leave the
exchange to the layer above. A section is cited in an Anchor only after it was read (`docs/sources.md`).

## Non-goals

- A production server. The crate is a client first; sans-I/O server drivers (`server_session`, `egfx_server`, `dvc_server`, `licensing_server`, `rdpdr_server`, `rail_server`, `update_server` and the codec encoders) exist as test peers and for lab tools, and owner direction of 2026-12-04 makes them wanted. They are checked against this crate's own client, never against Windows.
- A graphical window. The screen is a framebuffer a caller reads.
- Windows-only behaviour. The client runs wherever the host runs; the host that holds Hyper-V rights is Windows.
- Smart-card (MS-RDPESC) and printer device data (MS-RDPEPC) redirection stay open rows in `ROADMAP.md`. Audio output, drive redirection, camera and Remote Programs were non-goals until the owner's direction of 2026-12-04 (build the complete set natively); they are built as `rdpsnd`, `rdpdr`, `camera` and `rail`.
