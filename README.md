# rdpkit

Offline RDP codec built from the published specifications: X.224, MCS, MS-RDPBCGR PDUs.

Status: early. TPKT framing and the X.224 class 0 Connection Request and Confirm are implemented; every other
row of `ROADMAP.md` is open. `publish = false`: the name is not cleared (`ROADMAP.md`, D1). Sans-I/O, `no_std` with `alloc`.

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
