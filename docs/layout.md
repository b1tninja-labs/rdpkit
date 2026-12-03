# Crate layout

A single crate: `Cargo.toml`, `src/lib.rs`, `tests/`, `docs/`, plus the test-only helper `testsupport/alloc_counter`.

- Library code lives under `src/`, one flat module per file. `lib.rs` holds the crate documentation (the layering, the
  module map and the doctests), the module declarations and the re-export of `Error`; no code.
- Integration tests live in `tests/`, about one file per module with the same name, and use only the public API. Unit
  tests sit beside the code in `#[cfg(test)]` modules.
- Lints are configured in the manifest (`[lints]`), not with `#![...]` attributes scattered in files.
- `ROADMAP.md` is the obligation matrix, `docs/sources.md` the specification spine, `docs/notes/<module>.md` the
  per-module reading record.

## Modules

The list grows with the matrix; the crate documentation in `src/lib.rs` is the map with the layering.

| Layer | Modules |
|---|---|
| Transport framing | `x224`, `mcs`, `gcc` |
| Connection PDUs | `share`, `info`, `caps`, `redirect` |
| Standard RDP Security | `security` |
| Session driver | `session` |
| Updates | `fastpath`, `update`, `orders`, `display`, `input`, `touch` |
| Codecs | `nscodec`, `rfx`, `clearcodec`, `bulk`, `egfx` |
| Channels | `channel`, `dvc`, `clip`, `disp`, `webauthn`, `usb` |
| Authentication | `credssp`, `spnego`, `kerberos` |
| Support | `error` (private; `Error` is re-exported), `provenance` |

## Tests

`tests/<module>.rs` for each module (same name), plus `tests/transport.rs` and `tests/session_flow.rs` for the session
over split streams and whole flows, and `tests/robustness.rs`, a sweep over every public decoder.

## The test-only helper crate

`testsupport/alloc_counter` is a separate crate, used as a dev-dependency only, with no `[lints]` table. It holds a
per-thread counting global allocator for `tests/robustness.rs`. A `GlobalAlloc` implementation is `unsafe`, and `rdpkit`
forbids `unsafe` in every target it owns, tests included, so the one `unsafe` the project needs sits here and the codec
never links it. Do not put other helpers there without the same reason.

## Notes files

`docs/notes/` is the per-module reading record (what was read, what was not, decisions, open points). Most files are
named after a module; some cover several modules or a row:

- Module notes: `caps`, `clip`, `credssp`, `disp`, `display`, `fastpath`, `gcc`, `info`, `input`, `kerberos`, `mcs`,
  `nscodec`, `orders`, `redirect`, `rfx`, `security`, `session`, `share`, `spnego`, `touch`, `update`, `usb`,
  `webauthn`, `x224`.
- `dvc.md`: static channel framing (`channel`) and the dynamic channel manager (`dvc`).
- `clearcodec.md`: RDP 8.0 bulk decompression and ClearCodec. `bulk.md`: bulk compression beyond RDP 8.0 and the EGFX
  wiring. `egfx.md`: the graphics pipeline PDUs.
- `robustness.md`: the robustness sweep over every public decoder and its allocation bounds.
- `review-2026-12-02.md`: the independent review, with each finding and what was done about it.
- `roadmap-ids.md`: how a `ROADMAP.md` row id is derived, and how to retire a stale issue after a row is renamed.

`provenance` and `error` have no notes file.

## Adding a module

1. **Placeholder commit.** Add `src/<name>.rs` holding only a `//!` line saying it is a placeholder, and the
   `pub mod <name>;` line in `src/lib.rs` (alphabetical), in a commit of their own so parallel work does not collide
   on the declaration.
2. **Matrix row.** Add a `ROADMAP.md` row in the `Status | Obligation | Anchor | Test` grammar, `[open]` until the
   test it names exists and would fail if the behaviour regressed.
3. **Ignored stub tests.** Add `tests/<name>.rs` with an `#[ignore]` stub for each unbuilt row. Fill the stubs in; never
   delete them.
4. **Notes file.** Write `docs/notes/<name>.md` with a table of what was read and what was not (`Source | Status |
   Facts confirmed`, status `read` or `not read`), the decisions taken and the open points. Cite sections, do not copy
   specification text.
5. **Sources entry.** Add the documents and sections to `docs/sources.md` in the same change, read through
   `primarysource` (or the pinned PDF under `D:\reference` when the tool does not know the document, saying so).
6. **Crate docs.** Add the module to the layers and the module map in `src/lib.rs`, and to the table above.
7. **Gates.** Run the commands in `AGENTS.md`; the doctests and `cargo doc` with `-D warnings` must pass.

A `//!` comment at the top of the module names the layouts it implements by section, what it refuses and where the
vectors come from.
