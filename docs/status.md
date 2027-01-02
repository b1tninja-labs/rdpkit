# Status by layer, caveats and review

The detailed status that the crate's `README.md` used to carry, kept here so that the README can be read on crates.io. It was
written at `1400d0b` (2026-12-05) and has had two corrections since: the name is cleared and 0.1.0 is published
(`publishing.md`), and Kerberos, auto-reconnect, the printer, smart card and port redirections and RDP-UDP version 2 have run
against Windows Server 2025 since (`notes/kerberos-live.md`, `notes/live-reconnect.md`, `notes/live-devices.md`,
`notes/live-udp.md`, `notes/live-server.md`); where a sentence below says "in progress as of `1400d0b`" or "not run", read
the note. `../ROADMAP.md` is the authority on what is built and what is open.

## Against a real Windows server

Measured at `1400d0b`, 2026-12-05. The record is `docs/live-testing.md` (how the lab works, a flag per scenario, where the server
departed from the specification text, what could not be tested) and `docs/history.md` (the findings by commit); the per-run notes are
`docs/notes/live-*.md`. The scope is narrow: one server product (Windows Server 2025 Datacenter Evaluation, build 26100), one client
(`tools/rdpconnect`), TCP port 3389. The Hyper-V socket transport has not been tried, and a pass settles nothing about another
Windows version, a domain account or another server.

| Ran against it (client side) | Result |
|---|---|
| X.224 negotiation, TLS 1.3, CredSSP version 6 with NTLM under SPNEGO | `Active`, desktop drawn; the server needs `psk_key_exchange_modes` in the TLS 1.3 hello (`docs/notes/live-nla.md`). TLS 1.2 reached NLA success once |
| Standard RDP Security, levels 1 to 4 (40, 56, 128 bit and FIPS) | `Active` at each; key update past 4,096 packets in both directions; the FIPS packet path was wrong and is fixed (`docs/notes/live-std-security.md`) |
| Graphics pipeline (EGFX), version 10 with AVC disabled | ClearCodec, Progressive and (under a lossless policy) planar frames decoded and acknowledged; Progressive pixels within 47 per channel of the real framebuffer, 64.33% exact (`docs/notes/live-dvc.md`, `live-pixels.md`) |
| Classic bitmap paths | Interleaved RLE (16 and 24 bpp), planar (32 bpp), drawing orders, MPPC and RDP 6.1 exact against the real framebuffer over the compared pixels; RDP 6.0 (NCRUSH) only for the first packets, in progress as of `1400d0b` (`docs/notes/live-pixels.md`) |
| Clipboard text, a read-only drive, audio output | Run both ways with a verified copy of a 1.5 MB file; three server-visible faults fixed (`docs/notes/live-channels.md`) |
| Input, resize, disconnect, licensing | Scancode, Unicode, sync, mouse and vertical wheel checked against the guest's own state (input must be paced); resize with Deactivate All and reactivation; Shutdown, Error Info, a valid-client licensing alert only (`docs/notes/live-input.md`) |
| Dynamic channel names | ECHO answered; Geometry and Video accepted and then closed by the server, no data (`docs/notes/live-dvc2.md`) |

Not run against any Windows peer: everything on the server side (`server_session`, `credssp_server`, `egfx_server`, `dvc_server`,
`licensing_server`, `rdpdr_server`, `rail_server`, `update_server`, `server_channel_host`, and `tools/rdpserve`, which is in progress as
of `1400d0b`), Kerberos (in progress as of `1400d0b`), `HYBRID_EX`, a real licence exchange, auto-reconnect (in progress as of `1400d0b`),
classic RemoteFX and NSCodec (this server never sent them), AVC, RDP-UDP, the gateway transports, the Hyper-V transport, and the
redirections for WebAuthn, USB, Remote Programs, cameras, smart cards, printers, ports, Plug and Play, XPS, audio input and video.

## Status by layer

`ROADMAP.md` is the obligation matrix and the authority on what is built (`[ok]`) and what is open (`[open]`);
this table only orients. `docs/notes/<module>.md` says, per module, which sections were read and which were not.

| Layer | Modules | State |
|---|---|---|
| Transport framing | `preconnect`, `x224`, `mcs`, `gcc` | Implemented; `preconnect` is the MS-RDPEPS pre-connection PDU that precedes the Connection Request. The MCS and GCC vectors are the specification's dumps, which do not all round-trip byte for byte (see the open points in `ROADMAP.md`) |
| Connection PDUs | `share`, `info`, `caps`, `redirect` | Implemented, with the GCC monitor, cluster and message-channel blocks typed (`gcc`). Some vectors are derived from the layouts; the auto-detect, multitransport and heartbeat ones all are |
| Standard RDP Security | `security`, `x509` | Proprietary certificate, RSA key exchange, RC4 with key update, the non-FIPS MACs, Triple DES and the FIPS packet path (no specification dump exists for it, so its tests recompute the expected bytes from the crate's own key derivation). `x509` is a strict X.509 chain library, used by the `Session` through `X509Trust` (refuse by default, accept unverified, or validate against caller anchors). The big-integer private path is only partly hardened (no blinding, not side-channel safe) |
| Session driver | `session`, `server_session` | Implemented to `Active`, with Standard RDP Security (including FIPS), an optional pre-connection PDU, a multi-monitor request, opt-in network characteristics detection and Network Characteristics Sync on an auto-reconnect; the server streams in the test suite are assembled from the dumps, not recorded (the client against a real Windows server is the section above). Review findings on the MCS message channel and finalization order are in `docs/notes/review-2026-12-02.md`. `server_session` is the server side of the same sequence (X.224 negotiation, Basic Settings Exchange, channel connection, Standard RDP Security, Client Info, a licensing policy, capability exchange, finalization, the Active state, then input, channel data and output), for test peers and lab tools; it is tested against this crate's own client and nothing was tried against a Windows client (`docs/notes/server-session.md`) |
| Updates | `fastpath`, `update`, `orders`, `display`, `input`, `touch`, `update_server` | Implemented. `orders` decodes every order and encodes the primary ones. The touch contact state machine is the opt-in `ContactTracker`. Output vectors for `update` and `fastpath`, slow-path input and `touch` are derived. `update_server` is the output half for a server: the Bitmap Update encoder with an Interleaved RLE compressor, pointer builders and checks, surface command builders, slow-path update PDUs, orders update framing and a fast-path output builder with fragmentation and bulk compression; every encoder is tested by round trip through the decoder, none against a real client (`docs/notes/update-server.md`) |
| Codecs | `nscodec`, `planar`, `rfx`, `progressive`, `clearcodec`, `bulk`, `avc420` (framing, colour step and a decoder trait; no H.264; never run against a server), `egfx` | Partly implemented: decoders, and encoders that are their inverses for NSCodec, planar, ClearCodec, RemoteFX and RemoteFX Progressive (with message and block builders); no encoder was checked against a real peer. `nscodec` is checked against one specification example; `planar` is the RDP 6.0 planar decoder, shared by `display` and the EGFX driver; `clearcodec` and RDP 8.0 `bulk` decode; `egfx` is the PDU layer with no annotated dump. The RemoteFX three-level inverse DWT is exact against the dumps; the YCbCr to RGB step is not (3,439 of 4,096 pixels match, the rest differ by one in a channel). MPPC is built (decoder and compressor), and so is NCRUSH with a caller-chosen bit packing because the specification does not settle it. `progressive` frames and decodes RemoteFX Progressive blocks, with a per-tile `Decoder` over the first and upgrade passes; its tile-to-pixel path has no specification vector. Against Windows Server 2025 (2026-12-05) the RLE, planar, orders, MPPC, RDP 6.1, ClearCodec and pipeline planar decoders matched the real framebuffer over the compared pixels and Progressive was within 47 per channel (64.33% exact); classic RemoteFX and NSCodec never met a real stream, and NCRUSH decodes only the first packets (in progress as of `1400d0b`; `docs/notes/live-pixels.md`). AVC payloads are open |
| Channels | `channel`, `channel_host`, `dvc`, `dvc_manager`, `dvc_server`, `tunnel`, `egfx_client`, `egfx_server`, `clip`, `clip_session`, `disp`, `webauthn`, `usb`, `rdpsnd`, `rdpdr`, `rdpdr_server`, `rail`, `rail_server`, `camera`, `rdpeai`, `rdpegt`, `rdpedc`, `rdpev`, `rdpevor`, `scard`, `rdpepc`, `rdpesp`, `rdpepnp`, `rdpexps`, `rdpeeco`, `server_channel_host`, `camera_server`, `rdpeai_server`, `rdpegt_server`, `rdpev_server`, `rdpevor_server`, `scard_server`, `rdpepc_server`, `rdpesp_server`, `rdpepnp_server`, `rdpexps_server` | Message codecs, plus the sans-I/O state machines over them: `dvc_manager` (the `drdynvc` client manager, with soft-sync, compressed data and priority classes), `tunnel` (MS-RDPEMT tunnel PDUs and the auto-detect answers inside them; no UDP, TLS or DTLS), `clip_session` (the clipboard channel) and `egfx_client` (the graphics pipeline client driver: surfaces, caches, planar and Progressive painting, acknowledgements); `rdpsnd` (audio output), `rdpdr` (drive redirection through a caller-supplied backend), `rail` (Remote Programs) and `camera` (video capture) are client state machines over their channels; the datagram transports are in their own row. `disp` has no specification dump, so every vector is derived. Several `usb` and `webauthn` bodies stay opaque and the USB numeric codes are open. `channel_host` attaches the client drivers to the static channels a `Session` requests and routes the traffic both ways. The server roles are `dvc_server` (the `drdynvc` manager), `egfx_server` (the graphics pipeline), `rdpdr_server` and `rail_server`, tested against the client drivers; `server_channel_host` routes the server drivers' static channels, and the later server counterparts (`camera_server`, `rdpeai_server`, `rdpegt_server`, `rdpev_server`, `rdpevor_server`, `scard_server`, `rdpepc_server`, `rdpesp_server`, `rdpepnp_server`, `rdpexps_server`) are test peers of the same kind. Against Windows Server 2025 (2026-12-05) the clipboard, a read-only drive, audio output, the `drdynvc` manager with `egfx_client`, `disp` (resize) and the `rdpeeco` echo client have run; geometry and video channels were accepted and closed by the server without data; the other drivers have not met a real peer The later redirections (`rdpeai` audio input, `rdpegt` geometry tracking, `rdpedc` desktop composition, `rdpev` and `rdpevor` video, `scard` smart cards, `rdpepc` printers, `rdpesp` serial and parallel ports, `rdpepnp` Plug and Play, `rdpexps` XPS printing) are client drivers over a caller-supplied backend or sink; every vector in them is a specification dump or derived |
| Authentication | `credssp`, `credssp_server`, `spnego`, `kerberos`, `rdstls`, `rdsaad`, `licensing_server` | NTLM under CredSSP, with optional SPNEGO wrapping. `kerberos` is a client (RFC 4120 messages, AES and RC4-HMAC keys, GSS tokens, `EncTicketPart`) wired into `credssp` through `CredSsp::with_kerberos`. `credssp_server` is the server side: NTLM against a caller-supplied `NTOWFv2` lookup, SPNEGO with mechanism fallback, Kerberos AP-REQ acceptance and opt-in policy knobs. The NTLM CredSSP client ran against Windows Server 2025 on 2026-12-04 (`docs/notes/live-nla.md`); everything else here is self-consistency only: the CredSSP server side, the SPNEGO server side and Kerberos (in progress as of `1400d0b`) never met a Windows machine or a KDC. `rdstls` (RDSTLS redirection credentials) and `rdsaad` (RDS Azure AD authentication) are sans-I/O clients that `Session` can run; `licensing_server` is the MS-RDPELE licensing server state machine with the licensing key schedule and MAC |
| Datagram transport | `udp`, `udp2` | The MS-RDPEUDP and MS-RDPEUDP2 datagram state machines (handshake, version 1, 2 and 3 data transfer) with no socket, DTLS or clock; their octets are the (D)TLS stream of a `tunnel`. A native TLS and DTLS library, `tlskit`, is a separate project; no live RDP-UDP session has been run |
| Gateway | `tsgu`, `tsgu_rpc`, `rpce`, `ndr`, `rdgudp` | The Remote Desktop Gateway transports (MS-TSGU): HTTP packets and client (`tsgu`), the RPC transport (`tsgu_rpc` over the connection-oriented RPC of `rpce` with the `ndr` primitives) and the UDP side channel (`rdgudp`, over a DTLS association the caller runs). Every layout is read from the specifications except C706, which is not in the store; nothing was run against a gateway |
| Support | `provenance`, `screen`, `trace` | `provenance` marks captured screen data as untrusted; `screen` assembles `Session` events (or an `EgfxClient`'s output) into a 32 bpp canvas with a pointer store and a dirty rectangle, and counts what it did not draw (drawing orders, AVC, Progressive on its own graphics route); `trace` records a redacted structural capture of a `Session` run for lab use |

Open at the top of the ladder (`PLAN.md`): the Hyper-V socket transport, which no official document describes, and a
committed capture of a real server session (the only octets taken from a server that the tree holds are two RDP 6.0 packets in `tests/live_pixels.rs`). `tools/labrun` (a separate std-only crate, `docs/notes/lab-runner.md`) is the runner for
that capture; it has passed a scripted loopback test only. `tools/rdpconnect` is its TLS and CredSSP sibling for a current Windows server
(`docs/notes/rdpconnect.md`) and has run against Windows Server 2025 (section above); `tools/rdpserve` is a lab server on `ServerSession` (in progress as of `1400d0b`; its merge status is in `docs/guide.md`) and has run against this repository's own client and, once, the Windows client engine `mstscax.dll` (`docs/notes/live-server.md`).
What each is, how to build and run it and the credential and trust rules are in `docs/guide.md`, section 9.

## Caveats

- **Almost no vector was captured from a real server.** Vectors are either the specification's own dumps or derived
  from its layouts, and each matrix row says which; the exception is two RDP 6.0 packets in `tests/live_pixels.rs`. A passing test
  means the code agrees with our reading of the specification, not that a server accepts the bytes; the live runs
  (`docs/live-testing.md`) tested that, for one Windows server.
- **Derived-only areas** (no specification dump exists, so a wrong reading of a table would still pass): `disp`,
  `touch`, the auto-detect, multitransport and heartbeat parts of `redirect`, slow-path input, the output vectors of
  `update` and `fastpath`, most of `egfx` (its client side ran live) and `usb`, the server side of SPNEGO, the Kerberos exchanges and the CredSSP server side. The server drivers and encoders listed under "Open" are
  checked only against this crate's own client and decoders. Per-module
  detail is in `docs/notes/`.
- **Open** (`ROADMAP.md` is the list: 71 `[open]` rows, counted 2026-12-19 with `grep -c '^| \[open\]' ROADMAP.md`): the Hyper-V socket transport; a committed capture of a real
  server session; exact RemoteFX colour pixels, Progressive tile pixels and difference tiles, and AVC payloads and the decoding of redirected media
  (H.264); USB IO control and URB numbers; the Wave Encrypt check of `rdpsnd`; server reactivation; congestion control for RDP-UDP2; and a
  live-peer check of everything that talks to a peer and was not run in `docs/live-testing.md`: the CredSSP server side and Kerberos, the server drivers and encoders (`server_session`,
  `egfx_server`, `dvc_server`, `licensing_server`, `rdpdr_server`, `rail_server`, `update_server`), the later redirection drivers, the RDP-UDP and
  RDP-UDP2 transports, the gateway transports and a live multitransport session.
- **The name was cleared and 0.1.0 was published to crates.io on 2026-12-05** (`publishing.md`).
- **Specification text is not held here.** Layouts are cited by section and read through `primarysource`
  (`docs/sources.md`); a claim that could not be read is marked unverified.
- **Credentials come from the caller** per connection and are redacted from `Debug`, `Display` and errors.

## Review

On 2026-12-02 five rounds of read-only review re-checked the crate against the specifications:
the connection, authentication, update and channel layers, the Standard Security wiring and Kerberos CredSSP, the
hand-written RSA, SHA-1 and RC4, the RemoteFX, bulk, Kerberos and GCC additions, and X.509, FIPS, `screen` and the pre-connection PDU. No wire-level defect was found in
the first round; the findings are behavioural, strictness and test-gap items, each with its status, in
`docs/notes/review-2026-12-02.md`. Code added since is covered by `docs/notes/second-reader.md` (a second reading of derived vectors and constants) and `docs/notes/coverage-audit-2026-12-03.md` (which parts of the MS-RDP* family have no row); there has been no sixth review round. The scripts that reproduce the tables and vectors the crate embeds are in
`tools/provenance/`.

## Tools

Standalone crates under `tools/` (`labrun`, `rdpconnect`, `rdpserve`, `rdpvm`, `rdpvm-ffi`, `rdpwin` and the `rdpweb` workspace; `docs/layout.md`), each with an empty `[workspace]`, `publish = false` and no third-party crate (`rdpconnect` and `rdpserve` name `tlskit` by path). They are not built by
`cargo test` in this directory. `labrun` (plain TCP, Standard RDP Security) has only `rdpkit`, by path. `rdpconnect` and `rdpserve` (TLS) also
name the portfolio's native `tlskit` by **path** (`../../../tlskit`, `D:\code\tlskit` from the main checkout); a checkout at another depth links it with
a junction outside any repository. Credentials come from the environment, never from an argument. Details: `docs/guide.md`, section 9.

## Develop

Run from this directory:

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test                    # includes the doctests; the full suite is CI's to run
    RUSTDOCFLAGS=-D warnings cargo doc --no-deps
    cargo build                   # the no_std build
    cargo +1.85 build             # the declared minimum Rust version

`python -m projecthub shells verify --rust D:/code/rdpkit` runs the gate set in one pass.

The only dev-dependency is `testsupport/alloc_counter`, our own test-only crate holding a counting global allocator.
`tests/robustness.rs` uses it to show that no decoder allocates on the strength of a forged length. Implementing a
global allocator is `unsafe`, and the codec forbids `unsafe` in every target it owns, so that one `unsafe` lives in the
helper, which the library itself never links (`docs/layout.md`).

Size of the suite, counted with `grep` on 2026-12-19 at `86e2796` and not run for this file: 3,035 `#[test]` functions (`grep -r '#\[test\]' tests` 3,030, `src` 5) in 131 `.rs` files under
`tests/`, and 71 lines that begin `#[ignore` (`grep -rE '^\s*#\[ignore' tests src`), the stubs for open rows; doctests are extra. Whether they pass is for CI to say.

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`. Agents: `AGENTS.md`.
New module: `docs/layout.md`. Using the crate and the tools: `docs/guide.md`. Every module at a glance: `docs/index.md`.
Running against a Windows server: `docs/live-testing.md`; what each live run found, by commit: `docs/history.md`.
