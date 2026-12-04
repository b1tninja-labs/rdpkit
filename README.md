# rdpkit

Offline RDP codec built from the published specifications: X.224, MCS, MS-RDPBCGR PDUs and the extensions
around them. A sans-I/O library crate: it encodes and decodes PDUs and owns no socket, timer or thread. `no_std`
with `alloc`, no dependencies, `unsafe` forbidden. `publish = false`: the name is not cleared (`ROADMAP.md`, D1)
and the repository is private. The crate docs (`cargo doc --open`) carry the module map and short examples.

## Status by layer

`ROADMAP.md` is the obligation matrix and the authority on what is built (`[ok]`) and what is open (`[open]`);
this table only orients. `docs/notes/<module>.md` says, per module, which sections were read and which were not.

| Layer | Modules | State |
|---|---|---|
| Transport framing | `preconnect`, `x224`, `mcs`, `gcc` | Implemented; `preconnect` is the MS-RDPEPS pre-connection PDU that precedes the Connection Request. The MCS and GCC vectors are the specification's dumps, which do not all round-trip byte for byte (see the open points in `ROADMAP.md`) |
| Connection PDUs | `share`, `info`, `caps`, `redirect` | Implemented, with the GCC monitor, cluster and message-channel blocks typed (`gcc`). Some vectors are derived from the layouts; the auto-detect, multitransport and heartbeat ones all are |
| Standard RDP Security | `security`, `x509` | Proprietary certificate, RSA key exchange, RC4 with key update, the non-FIPS MACs, Triple DES and the FIPS packet path (no specification dump exists for it, so its tests recompute the expected bytes from the crate's own key derivation). `x509` is a strict X.509 chain library, used by the `Session` through `X509Trust` (refuse by default, accept unverified, or validate against caller anchors). The big-integer private path is only partly hardened (no blinding, not side-channel safe) |
| Session driver | `session` | Implemented to `Active`, with Standard RDP Security (including FIPS), an optional pre-connection PDU, a multi-monitor request, opt-in network characteristics detection and Network Characteristics Sync on an auto-reconnect; the server stream is assembled from the dumps, not recorded. Review findings on the MCS message channel and finalization order are in `docs/notes/review-2026-12-02.md` |
| Updates | `fastpath`, `update`, `orders`, `display`, `input`, `touch` | Implemented. `orders` decodes every order and encodes the primary ones. The touch contact state machine is the opt-in `ContactTracker`. Output vectors for `update` and `fastpath`, slow-path input and `touch` are derived |
| Codecs | `nscodec`, `planar`, `rfx`, `progressive`, `clearcodec`, `bulk`, `egfx` | Partly implemented. `nscodec` is checked against one specification example; `planar` is the RDP 6.0 planar decoder, shared by `display` and the EGFX driver; `clearcodec` and RDP 8.0 `bulk` decode; `egfx` is the PDU layer with no annotated dump. The RemoteFX three-level inverse DWT is exact against the dumps; the YCbCr to RGB step is not (3,439 of 4,096 pixels match, the rest differ by one in a channel). MPPC is built (decoder and compressor), and so is NCRUSH with a caller-chosen bit packing because the specification does not settle it. `progressive` frames and decodes RemoteFX Progressive blocks, with a per-tile `Decoder` over the first and upgrade passes; its tile-to-pixel path has no specification vector. AVC payloads are open |
| Channels | `channel`, `dvc`, `dvc_manager`, `tunnel`, `egfx_client`, `clip`, `clip_session`, `disp`, `webauthn`, `usb`, `rdpsnd`, `rdpdr`, `rail`, `camera`, `udp`, `udp2` | Message codecs, plus the sans-I/O state machines over them: `dvc_manager` (the `drdynvc` client manager, with soft-sync, compressed data and priority classes), `tunnel` (MS-RDPEMT tunnel PDUs and the auto-detect answers inside them; no UDP, TLS or DTLS), `clip_session` (the clipboard channel) and `egfx_client` (the graphics pipeline client driver: surfaces, caches, planar and Progressive painting, acknowledgements); `rdpsnd` (audio output), `rdpdr` (drive redirection through a caller-supplied backend), `rail` (Remote Programs) and `camera` (video capture) are client state machines over their channels, and `udp` and `udp2` are the MS-RDPEUDP and MS-RDPEUDP2 datagram state machines with no socket, DTLS or clock (a native TLS and DTLS library, `tlskit`, is a separate project). `disp` has no specification dump, so every vector is derived. Several `usb` and `webauthn` bodies stay opaque and the USB numeric codes are open |
| Authentication | `credssp`, `credssp_server`, `spnego`, `kerberos` | NTLM under CredSSP, with optional SPNEGO wrapping. `kerberos` is a client (RFC 4120 messages, AES and RC4-HMAC keys, GSS tokens, `EncTicketPart`) wired into `credssp` through `CredSsp::with_kerberos`. `credssp_server` is the server side: NTLM against a caller-supplied `NTOWFv2` lookup, SPNEGO with mechanism fallback, Kerberos AP-REQ acceptance and opt-in policy knobs. Every exchange here, Kerberos included, is self-consistency only: no peer was a Windows machine or a KDC |
| Support | `provenance`, `screen`, `trace` | `provenance` marks captured screen data as untrusted; `screen` assembles `Session` events (or an `EgfxClient`'s output) into a 32 bpp canvas with a pointer store and a dirty rectangle, and counts what it did not draw (drawing orders, AVC, Progressive on its own graphics route); `trace` records a redacted structural capture of a `Session` run for lab use |

Open at the top of the ladder (`PLAN.md`): the Hyper-V socket transport, which no official document describes, and a
capture of a real server session. `tools/labrun` (a separate std-only crate, `docs/notes/lab-runner.md`) is the runner for
that capture; it has passed a scripted loopback test only.

## Caveats

- **No vector was captured from a real server.** Vectors are either the specification's own dumps or derived
  from its layouts, and each matrix row says which. A passing test means the code agrees with our reading of the
  specification, not that a server accepts the bytes.
- **Derived-only areas** (no specification dump exists, so a wrong reading of a table would still pass): `disp`,
  `touch`, the auto-detect, multitransport and heartbeat parts of `redirect`, slow-path input, the output vectors of
  `update` and `fastpath`, most of `egfx` and `usb`, the SPNEGO exchange, the Kerberos exchanges and the CredSSP server side. Per-module
  detail is in `docs/notes/`.
- **Open:** the Hyper-V socket transport; exact RemoteFX colour pixels; Progressive tile pixels and AVC payloads;
  USB IO control and URB numbers; a live-peer check of the CredSSP server side and Kerberos; a live multitransport
  session; a capture of a real server session.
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

## Develop

Run from this directory:

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test                    # includes the doctests
    RUSTDOCFLAGS=-D warnings cargo doc --no-deps
    cargo build                   # the no_std build
    cargo +1.85 build             # the declared minimum Rust version

`python -m projecthub shells verify --rust D:/code/rdpkit` runs the gate set in one pass.

The only dev-dependency is `testsupport/alloc_counter`, our own test-only crate holding a counting global allocator.
`tests/robustness.rs` uses it to show that no decoder allocates on the strength of a forged length. Implementing a
global allocator is `unsafe`, and the codec forbids `unsafe` in every target it owns, so that one `unsafe` lives in the
helper, which the library itself never links (`docs/layout.md`).

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`. Agents: `AGENTS.md`.
New module: `docs/layout.md`.
