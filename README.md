# rdpkit

Offline RDP codec built from the published specifications: X.224, MCS, MS-RDPBCGR PDUs.

Status: early. Implemented: TPKT and X.224 with negotiation structures, MCS Connect-Initial and Response, GCC user-data
blocks, capability sets, share headers and the connection-finalization PDUs, client input events, static and dynamic
virtual channels, clipboard, WebAuthn and USB redirection messages, CredSSP's NTLM leg, bitmap updates into a
framebuffer, and a sans-I/O client session. Several vectors are hand-built, not captured; `ROADMAP.md` lists what is
open (the Hyper-V socket transport, the rest of CredSSP, graphics codecs, a real capture).
`publish = false`: the name is not cleared (`ROADMAP.md`, D1). Sans-I/O, `no_std` with `alloc`.

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
