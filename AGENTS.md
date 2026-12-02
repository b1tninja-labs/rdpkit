# Instructions for coding agents

**Plan only. No code, no package, no runnable command in this directory.** Do not scaffold one: this project is
unsequenced (`PORTFOLIO.md` section 5), and a `pyproject.toml` or a source tree ahead of its wave turns a plan into a
shell nobody maintains.

## Read in this order

`PLAN.md` in full, then `docs/sources.md`, then `ROADMAP.md` for the owner decisions that are still open.

## Specification discipline

Never state a section number, field layout or normative wording from memory. Read it through `primarysource`:
`openspecs_*` for Microsoft Open Specifications, `fido_*`, `w3c_*`, `itu_*` and `iso_*` for the other bodies, `rfc_*` for
RFCs. If the tools are not offered in your session, the collection is not enabled on the MCP server; use the
`primarysource` command line against `$PRIMARYSOURCE_HOME` (`D:\reference`) and say so. `docs/sources.md` is the spine:
every document the plan rests on, what it is used for, and where it was read. Add to it in the same change as any new
citation, and mark a claim you could not read as unverified.

`ROADMAP.md` holds follow-ups and owner decisions as prose. Do not turn it into a table with `Id` and `Status`
columns: the planning tools would then read that file as the obligation matrix instead of `PLAN.md`.

## Rules

- Third-party implementations are not wrapped and are not copied from. The owner decided on 2026-12-02 that these kits
  are built from the published specifications. Reading another implementation to find a bug in our reading of a
  specification is allowed; the source of truth stays the specification.
- Nothing here holds specification text. Cite by reference and let the reader fetch it.
- The name is not cleared to publish; see `ROADMAP.md`.
