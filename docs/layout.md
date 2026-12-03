# Crate layout

A single crate: `Cargo.toml`, `src/lib.rs`, `tests/`, `docs/`.

- Library code lives under `src/`, one flat module per file. `lib.rs` holds the crate documentation (the layering and
  the module map), the module declarations and the re-export of `Error`; no code.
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
| Session driver | `session` |
| Updates | `fastpath`, `update`, `orders`, `display`, `input` |
| Codecs | `nscodec`, `rfx`, `clearcodec`, `bulk`, `egfx` |
| Channels | `channel`, `dvc`, `clip`, `webauthn`, `usb` |
| Authentication | `credssp`, `spnego` |
| Support | `error` (private; `Error` is re-exported), `provenance`, `security` |

Tests: `tests/<module>.rs` for each module that has one (`security` has none yet), plus `tests/transport.rs` for the session over split
streams. Notes: `docs/notes/<module>.md` for most modules; `channel` (covered with `dvc` and the clipboard), `error`, `provenance` and `security` have none at this revision.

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
   `primarysource` (or the pinned PDF under `D:
eference` when the tool does not know the document, saying so).
6. **Crate docs.** Add the module to the layers and the module map in `src/lib.rs`, and to the table above.
7. **Gates.** Run the commands in `AGENTS.md`; the doctests and `cargo doc` with `-D warnings` must pass.

A `//!` comment at the top of the module names the layouts it implements by section, what it refuses and where the
vectors come from.
