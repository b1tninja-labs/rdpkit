# Instructions for coding agents

`rdpkit` is a Rust library crate (edition 2024, MSRV 1.85): a sans-I/O codec for the Remote Desktop Protocol, built from
the published specifications. `PLAN.md` is the design and the ladder, `ROADMAP.md` the obligation matrix and the open
owner decisions, `docs/sources.md` the specification spine. This file takes precedence over `D:\code\AGENTS.md` for work
in this project. Read `docs/layout.md` before adding modules.

The directory was plan-only until 2026-12-02, when the owner asked for a correctly scaffolded Rust crate; that
overrides the earlier "plan only, no scaffold" rule. The crate is a no-I/O core: PDU encode and decode with exact
layouts and round-trip tests. Transport, sockets, TLS, CredSSP exchanges and timers stay out of the core.

## Commands

Run from this directory, never from `D:\code`:

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps          # with RUSTDOCFLAGS=-D warnings
    cargo build                  # the no_std build

`python -m projecthub shells verify --rust D:/code/rdpkit` runs the gate set in one pass. CI also builds on Rust 1.85.

## Invariants

1. **The matrix and the code agree.** `ROADMAP.md` rows are `Status | Obligation | Anchor | Test` (the Rust grammar
   `projecthub sync` reads). A row is `[ok]` only when the test it names exists and would fail if the behaviour
   regressed. Tests for unbuilt rows exist as `#[ignore]` stubs under `tests/`; fill them in, never delete them.
2. **No layout, field value or section number from memory.** Read it through `primarysource` (`openspecs_*` for
   MS-RDPBCGR and the other Microsoft documents, `itu_*` for X.224, T.123-T.128, `iso_*`, `rfc_*`) and cite it in
   `docs/sources.md` in the same change. A claim you could not read is marked unverified. If a tool does not know the
   document (the running `itu_*` server knew only the X.68x/X.690 family on 2026-12-02), read the pinned PDF under
   `D:\reference` with `pdftotext` and say so in `docs/sources.md`.
3. **Specification text is not held here.** Cite by reference; test vectors taken from a specification's own examples are
   cited by section.
4. **Third-party implementations are not wrapped and are not copied from** (owner, 2026-12-02). Reading one to find a bug
   in our reading of a specification is allowed; the specification stays the source of truth.
5. **No credential in a log or an error message.** Credentials arrive per connection from the caller (`ROADMAP.md`, D3).
6. **`unsafe` is forbidden** by the lint table; the crate is `no_std` with `alloc`.
7. **`rdpkit` is published; the tools are not.** `rdpkit` 0.1.0 went to crates.io on 2026-12-05 and its `Cargo.toml` no longer sets `publish = false` (commit `17aa6cd`, `docs/publishing.md`). `publish = false` stays in `tools/labrun`, `tools/rdpvm`, `tools/rdpvm-ffi`, `tools/rdpwin` and `tools/rdpkit-pcsc`; `rdpconnect` and `rdpserve` have it too and are the release candidates in `docs/publishing.md`. `ROADMAP.md` D1 (the name) is still recorded there as not cleared: do not treat a release as decided by this file.

## Rules

- Never run `cargo fmt` or `cargo clippy --fix` outside this directory.
- Do not raise `rust-version` without updating `clippy.toml`, `docs/msrv.md` and CI together.
- Do not add a dependency without reading its licence and saying why in the commit message. There is none today.
- `ROADMAP.md` carries the matrix; keep the owner decisions below it as prose, not as table rows.
- Write scratch output outside the repository; `git add -A` will commit it.
- A test that cannot fail is not a test: break the code once, watch it fail, revert.
- Commit messages carry no AI attribution trailer.
