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
| Transport framing | `x224`, `mcs`, `gcc` | Implemented. The MCS and GCC vectors are the specification's dumps, which do not all round-trip byte for byte (see the open points in `ROADMAP.md`) |
| Connection PDUs | `share`, `info`, `caps`, `redirect` | Implemented. Some vectors are derived from the layouts; the auto-detect, multitransport and heartbeat ones all are |
| Standard RDP Security | `security` | Proprietary certificate, RSA key exchange, RC4 with key update and the non-FIPS MACs. Triple DES, the FIPS packet path and X.509 chains are open; the big-integer code is not constant time |
| Session driver | `session` | Implemented to `Active`; the server stream is assembled from the dumps, not recorded. Review findings on the MCS message channel and finalization order are in `docs/notes/review-2026-12-02.md` |
| Updates | `fastpath`, `update`, `orders`, `display`, `input`, `touch` | Implemented. `orders` decodes every order and encodes the primary ones. The touch contact state machine is open. Output vectors for `update` and `fastpath`, slow-path input and `touch` are derived |
| Codecs | `nscodec`, `rfx`, `clearcodec`, `bulk`, `egfx` | Partly implemented. `nscodec` is checked against one specification example; `clearcodec` and RDP 8.0 `bulk` decode; `egfx` is the PDU layer with no annotated dump. RemoteFX inverse DWT levels 2 and 1 and the pixel stage, MPPC and NCRUSH bulk compression, and progressive and AVC payloads are open |
| Channels | `channel`, `dvc`, `clip`, `disp`, `webauthn`, `usb` | Implemented as message codecs. `disp` has no specification dump, so every vector is derived. Several `usb` and `webauthn` bodies stay opaque and the USB numeric codes are open |
| Authentication | `credssp`, `spnego`, `kerberos` | NTLM under CredSSP, with optional SPNEGO wrapping (the exchange is self-consistency only). `kerberos` is a standalone client (RFC 4120 messages, AES and RC4-HMAC keys) not yet wired into `credssp`; any server side is open |
| Support | `provenance` | Marks captured screen data as untrusted |

Open at the top of the ladder (`PLAN.md`): the Hyper-V socket transport, which no official document describes, and a
capture of a real server session.

## Caveats

- **No vector was captured from a real server.** Vectors are either the specification's own dumps or derived
  from its layouts, and each matrix row says which. A passing test means the code agrees with our reading of the
  specification, not that a server accepts the bytes.
- **Derived-only areas** (no specification dump exists, so a wrong reading of a table would still pass): `disp`,
  `touch`, the auto-detect, multitransport and heartbeat parts of `redirect`, slow-path input, the output vectors of
  `update` and `fastpath`, most of `egfx` and `usb`, the SPNEGO exchange and the Kerberos exchanges. Per-module
  detail is in `docs/notes/`.
- **Open:** the Hyper-V socket transport; Triple DES and the FIPS path; MPPC and NCRUSH bulk compression; RemoteFX
  inverse DWT and the pixel stage; progressive and AVC payloads; USB IO control and URB numbers; the touch contact
  state machine; wiring `kerberos` into CredSSP, and every server side.
- **The name is not cleared** and the crate is private; nothing here is published.
- **Specification text is not held here.** Layouts are cited by section and read through `primarysource`
  (`docs/sources.md`); a claim that could not be read is marked unverified.
- **Credentials come from the caller** per connection and are redacted from `Debug`, `Display` and errors.

## Review

On 2026-12-02 four read-only reviewers re-checked the crate against the specifications. No wire-level defect was
found; the findings are behavioural, strictness and test-gap items, each with its status, in
`docs/notes/review-2026-12-02.md`.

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
