# rdpkit

Offline RDP codec built from the published specifications: X.224, MCS, MS-RDPBCGR PDUs and the extensions
around them, for both ends of the connection. A sans-I/O library crate of 72 public modules: it encodes and decodes PDUs,
runs client and server connection drivers and channel drivers as state machines, and owns no socket, timer or thread.
`no_std` with `alloc`, no dependencies, `unsafe` forbidden. `publish = false`: the name is not cleared (`ROADMAP.md`, D1)
and the repository is private. The crate docs (`cargo doc --open`) carry the module map and short examples. New here: start with
`docs/guide.md` (how to drive the crate and the tools) and `docs/index.md` (every module, its specification, role and status).

## Status by layer

`ROADMAP.md` is the obligation matrix and the authority on what is built (`[ok]`) and what is open (`[open]`);
this table only orients. `docs/notes/<module>.md` says, per module, which sections were read and which were not.

| Layer | Modules | State |
|---|---|---|
| Transport framing | `preconnect`, `x224`, `mcs`, `gcc` | Implemented; `preconnect` is the MS-RDPEPS pre-connection PDU that precedes the Connection Request. The MCS and GCC vectors are the specification's dumps, which do not all round-trip byte for byte (see the open points in `ROADMAP.md`) |
| Connection PDUs | `share`, `info`, `caps`, `redirect` | Implemented, with the GCC monitor, cluster and message-channel blocks typed (`gcc`). Some vectors are derived from the layouts; the auto-detect, multitransport and heartbeat ones all are |
| Standard RDP Security | `security`, `x509` | Proprietary certificate, RSA key exchange, RC4 with key update, the non-FIPS MACs, Triple DES and the FIPS packet path (no specification dump exists for it, so its tests recompute the expected bytes from the crate's own key derivation). `x509` is a strict X.509 chain library, used by the `Session` through `X509Trust` (refuse by default, accept unverified, or validate against caller anchors). The big-integer private path is only partly hardened (no blinding, not side-channel safe) |
| Session driver | `session`, `server_session` | Implemented to `Active`, with Standard RDP Security (including FIPS), an optional pre-connection PDU, a multi-monitor request, opt-in network characteristics detection and Network Characteristics Sync on an auto-reconnect; the server stream is assembled from the dumps, not recorded. Review findings on the MCS message channel and finalization order are in `docs/notes/review-2026-12-02.md`. `server_session` is the server side of the same sequence (X.224 negotiation, Basic Settings Exchange, channel connection, Standard RDP Security, Client Info, a licensing policy, capability exchange, finalization, the Active state, then input, channel data and output), for test peers and lab tools; it is tested against this crate's own client and nothing was tried against a Windows client (`docs/notes/server-session.md`) |
| Updates | `fastpath`, `update`, `orders`, `display`, `input`, `touch`, `update_server` | Implemented. `orders` decodes every order and encodes the primary ones. The touch contact state machine is the opt-in `ContactTracker`. Output vectors for `update` and `fastpath`, slow-path input and `touch` are derived. `update_server` is the output half for a server: the Bitmap Update encoder with an Interleaved RLE compressor, pointer builders and checks, surface command builders, slow-path update PDUs, orders update framing and a fast-path output builder with fragmentation and bulk compression; every encoder is tested by round trip through the decoder, none against a real client (`docs/notes/update-server.md`) |
| Codecs | `nscodec`, `planar`, `rfx`, `progressive`, `clearcodec`, `bulk`, `egfx` | Partly implemented: decoders, and encoders that are their inverses for NSCodec, planar, ClearCodec, RemoteFX and RemoteFX Progressive (with message and block builders); no encoder was checked against a real peer. `nscodec` is checked against one specification example; `planar` is the RDP 6.0 planar decoder, shared by `display` and the EGFX driver; `clearcodec` and RDP 8.0 `bulk` decode; `egfx` is the PDU layer with no annotated dump. The RemoteFX three-level inverse DWT is exact against the dumps; the YCbCr to RGB step is not (3,439 of 4,096 pixels match, the rest differ by one in a channel). MPPC is built (decoder and compressor), and so is NCRUSH with a caller-chosen bit packing because the specification does not settle it. `progressive` frames and decodes RemoteFX Progressive blocks, with a per-tile `Decoder` over the first and upgrade passes; its tile-to-pixel path has no specification vector. AVC payloads are open |
| Channels | `channel`, `channel_host`, `dvc`, `dvc_manager`, `dvc_server`, `tunnel`, `egfx_client`, `egfx_server`, `clip`, `clip_session`, `disp`, `webauthn`, `usb`, `rdpsnd`, `rdpdr`, `rdpdr_server`, `rail`, `rail_server`, `camera`, `rdpeai`, `rdpegt`, `rdpedc`, `rdpev`, `rdpevor`, `scard`, `rdpepc`, `rdpesp`, `rdpepnp`, `rdpexps` | Message codecs, plus the sans-I/O state machines over them: `dvc_manager` (the `drdynvc` client manager, with soft-sync, compressed data and priority classes), `tunnel` (MS-RDPEMT tunnel PDUs and the auto-detect answers inside them; no UDP, TLS or DTLS), `clip_session` (the clipboard channel) and `egfx_client` (the graphics pipeline client driver: surfaces, caches, planar and Progressive painting, acknowledgements); `rdpsnd` (audio output), `rdpdr` (drive redirection through a caller-supplied backend), `rail` (Remote Programs) and `camera` (video capture) are client state machines over their channels; the datagram transports are in their own row. `disp` has no specification dump, so every vector is derived. Several `usb` and `webauthn` bodies stay opaque and the USB numeric codes are open. `channel_host` attaches the client drivers to the static channels a `Session` requests and routes the traffic both ways. The server roles are `dvc_server` (the `drdynvc` manager), `egfx_server` (the graphics pipeline), `rdpdr_server` and `rail_server`, tested against the client drivers; there is no server-side channel host. The later redirections (`rdpeai` audio input, `rdpegt` geometry tracking, `rdpedc` desktop composition, `rdpev` and `rdpevor` video, `scard` smart cards, `rdpepc` printers, `rdpesp` serial and parallel ports, `rdpepnp` Plug and Play, `rdpexps` XPS printing) are client drivers over a caller-supplied backend or sink; every vector in them is a specification dump or derived |
| Authentication | `credssp`, `credssp_server`, `spnego`, `kerberos`, `rdstls`, `rdsaad`, `licensing_server` | NTLM under CredSSP, with optional SPNEGO wrapping. `kerberos` is a client (RFC 4120 messages, AES and RC4-HMAC keys, GSS tokens, `EncTicketPart`) wired into `credssp` through `CredSsp::with_kerberos`. `credssp_server` is the server side: NTLM against a caller-supplied `NTOWFv2` lookup, SPNEGO with mechanism fallback, Kerberos AP-REQ acceptance and opt-in policy knobs. Every exchange here, Kerberos included, is self-consistency only: no peer was a Windows machine or a KDC. `rdstls` (RDSTLS redirection credentials) and `rdsaad` (RDS Azure AD authentication) are sans-I/O clients that `Session` can run; `licensing_server` is the MS-RDPELE licensing server state machine with the licensing key schedule and MAC |
| Datagram transport | `udp`, `udp2` | The MS-RDPEUDP and MS-RDPEUDP2 datagram state machines (handshake, version 1, 2 and 3 data transfer) with no socket, DTLS or clock; their octets are the (D)TLS stream of a `tunnel`. A native TLS and DTLS library, `tlskit`, is a separate project; no live RDP-UDP session has been run |
| Gateway | `tsgu`, `tsgu_rpc`, `rpce`, `ndr`, `rdgudp` | The Remote Desktop Gateway transports (MS-TSGU): HTTP packets and client (`tsgu`), the RPC transport (`tsgu_rpc` over the connection-oriented RPC of `rpce` with the `ndr` primitives) and the UDP side channel (`rdgudp`, over a DTLS association the caller runs). Every layout is read from the specifications except C706, which is not in the store; nothing was run against a gateway |
| Support | `provenance`, `screen`, `trace` | `provenance` marks captured screen data as untrusted; `screen` assembles `Session` events (or an `EgfxClient`'s output) into a 32 bpp canvas with a pointer store and a dirty rectangle, and counts what it did not draw (drawing orders, AVC, Progressive on its own graphics route); `trace` records a redacted structural capture of a `Session` run for lab use |

Open at the top of the ladder (`PLAN.md`): the Hyper-V socket transport, which no official document describes, and a
capture of a real server session. `tools/labrun` (a separate std-only crate, `docs/notes/lab-runner.md`) is the runner for
that capture; it has passed a scripted loopback test only. `tools/rdpconnect` is its TLS and CredSSP sibling for a current Windows server
(`docs/notes/rdpconnect.md`), and `tools/rdpserve` a lab server on `ServerSession` (its merge status is in `docs/guide.md`); both have run against this repository's own peers only.
What each is, how to build and run it and the credential and trust rules are in `docs/guide.md`, section 9.

## Caveats

- **No vector was captured from a real server.** Vectors are either the specification's own dumps or derived
  from its layouts, and each matrix row says which. A passing test means the code agrees with our reading of the
  specification, not that a server accepts the bytes.
- **Derived-only areas** (no specification dump exists, so a wrong reading of a table would still pass): `disp`,
  `touch`, the auto-detect, multitransport and heartbeat parts of `redirect`, slow-path input, the output vectors of
  `update` and `fastpath`, most of `egfx` and `usb`, the SPNEGO exchange, the Kerberos exchanges and the CredSSP server side. The server drivers and encoders listed under "Open" are
  checked only against this crate's own client and decoders. Per-module
  detail is in `docs/notes/`.
- **Open** (`ROADMAP.md` is the list: 53 `[open]` rows when this was written, counted 2026-12-04): the Hyper-V socket transport; a capture of a real
  server session; exact RemoteFX colour pixels, Progressive tile pixels and difference tiles, and AVC payloads and the decoding of redirected media
  (H.264); USB IO control and URB numbers; the Wave Encrypt check of `rdpsnd`; server reactivation; congestion control for RDP-UDP2; and a
  live-peer check of everything that talks to a peer: the CredSSP server side and Kerberos, the server drivers and encoders (`server_session`,
  `egfx_server`, `dvc_server`, `licensing_server`, `rdpdr_server`, `rail_server`, `update_server`), the later redirection drivers, the RDP-UDP and
  RDP-UDP2 transports, the gateway transports and a live multitransport session.
- **The name is not cleared** and the crate is private; nothing here is published.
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

Three standalone crates under `tools/`, each with an empty `[workspace]`, `publish = false` and no third-party crate. They are not built by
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

Size of the suite, counted with `grep` on 2026-12-04 and not run for this file: 2,249 `#[test]` functions in `tests/` and `src/` (91 files under
`tests/`), of which 53 are `#[ignore]` stubs for open rows; doctests are extra. Whether they pass is for CI to say.

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`. Agents: `AGENTS.md`.
New module: `docs/layout.md`. Using the crate and the tools: `docs/guide.md`. Every module at a glance: `docs/index.md`.
