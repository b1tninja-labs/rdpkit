# rdpkit roadmap: follow-ups, as documents

rdpkit is a plan directory. Its obligation matrix is the table in [PLAN.md](PLAN.md); this file adds nothing to it.
Everything below is a proposal, a research finding or an owner decision, written as prose so that no row here is read by
the planning tools as an obligation before the owner accepts it. The deliverable of every item is a document or a
decision, never a `pyproject.toml`, a package or a test directory (`AGENTS.md`).

Written 2026-12-02.

## State

- Plan only: `AGENTS.md`, `PLAN.md`, `docs/sources.md`, this file. No code, by rule.
- The matrix in `PLAN.md` has 13 rows, `rdp.transport` to `rdp.usb`, all `[ ]`. Each Evidence name is
  `(to be written)` in a directory that cannot hold tests, recorded here as **`deferred: no code directory`** for every
  row, so a gate counts them as a plan and not as a missing test.
- Registered with no tier and no wave. Sequencing is the owner's (`PORTFOLIO.md`).

## Owner decisions still open

- **D1, the name.** `rdpkit` was the requested name. Checked 2026-12-02 against the snapshot of 936,266 names with
  `projecthub shells names --index`: both PyPI signals 404, and one keystroke from the live packages `cdpkit`, `dpkit`,
  `rdkit`, `repkit` and `rtpkit`. `rdkit` is a widely used package. The directory keeps the requested name; a release
  waits on a name with no live neighbour.
- **D2, the language.** `hyperward` is C# compiled with NativeAOT behind a C ABI, with a Python binding. A client in
  the same language shares its build and its policy plumbing; a Python client shares the workspace's other protocol
  kits. Not decided, and it changes nothing in `PLAN.md` until a rung 0 spike is written.
- **D3, credentials.** Whether `hyperward` gains a tier for RDP sign-in, and where a credential may come from
  (never from a tool argument that an agent can read back).
- **D4, the transport.** Whether to pursue the route through the Hyper-V management service or a direct Hyper-V socket to
  the guest's RDP service. Neither is described in an official document found so far (`docs/sources.md`).
- **D5, patents.** Each Microsoft Open Specifications document carries a patent notice; whether a given one is covered by
  a promise has not been checked for any document in the spine.
- **D6, whether to carry the UDP transports** (MS-RDPEUDP, MS-RDPEUDP2), which a local socket does not need.

## Research findings carried in from hyperward

- The three specifications read for revision tables only, not body text: MS-RDPEWA revision 3.0 (2026-03-30),
  MS-RDPEUSB revision 19.0, MS-RDPEDYC revision 21.0. Nothing in `PLAN.md` depends on a wire detail yet.
- The channel name for WebAuthn is reported two ways by two secondary sources. The specification settles it; read it
  before any code names a channel.
- A personal blog reports that Enhanced Session reaches the guest through the management service on TCP port 2179 with
  a pre-connection blob. One source, unverified, and the first thing the transport spike must confirm or discard.
