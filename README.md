# rdpkit

Offline RDP codec built from the published specifications: X.224, MCS, MS-RDPBCGR PDUs and the extensions
around them. A sans-I/O library crate: it encodes and decodes PDUs and owns no socket, timer or thread. `no_std`
with `alloc`, no dependencies, `unsafe` forbidden. `publish = false`: the name is not cleared (`ROADMAP.md`, D1)
and the repository is private. The crate docs (`cargo doc --open`) carry the module map.

## Status by layer

`ROADMAP.md` is the obligation matrix and the authority on what is built (`[ok]`) and what is open (`[open]`);
this table only orients. `docs/notes/<module>.md` says, per module, which sections were read and which were not.

| Layer | Modules | State |
|---|---|---|
| Transport framing | `x224`, `mcs`, `gcc` | Implemented. The MCS and GCC vectors are the specification's dumps, which do not all round-trip byte for byte (see the open points in `ROADMAP.md`) |
| Connection PDUs | `share`, `info`, `caps`, `redirect` | Implemented. Some vectors are derived from the layouts; plaintext only, encrypted PDUs are refused |
| Session driver | `session` | Implemented to `Active` without Standard RDP Security; the server stream is assembled from the dumps |
| Updates | `fastpath`, `update`, `orders`, `display`, `input` | Implemented; drawing orders are decode only |
| Codecs | `nscodec`, `rfx`, `clearcodec`, `bulk`, `egfx` | Partly implemented: RemoteFX inverse DWT levels 2 and 1 and the pixel stage, older bulk compression (MPPC, NCRUSH) and codec payloads such as progressive and AVC are open |
| Channels | `channel`, `dvc`, `clip`, `webauthn`, `usb` | Implemented as message codecs; several bodies stay opaque and the USB numeric codes are open |
| Authentication | `credssp`, `spnego` | NTLM under CredSSP, with optional SPNEGO wrapping; Kerberos and any server side are open |
| Support | `provenance`, `security` | `provenance` marks captured screen data as untrusted; `security` is a placeholder |

Open at the top of the ladder (`PLAN.md`): the Hyper-V socket transport, which no official document describes, and a
capture of a real server session.

## Caveats

- **No vector was captured from a real server.** Vectors are either the specification's own examples or derived
  from its layouts, and each matrix row says which. A passing test means the code agrees with our reading of the
  specification, not that a server accepts the bytes.
- **The name is not cleared** and the crate is private; nothing here is published.
- **Specification text is not held here.** Layouts are cited by section and read through `primarysource`
  (`docs/sources.md`); a claim that could not be read is marked unverified.
- **Credentials come from the caller** per connection and are redacted from `Debug`, `Display` and errors.

## Develop

Run from this directory:

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test                    # includes the doctests
    RUSTDOCFLAGS=-D warnings cargo doc --no-deps
    cargo build                   # the no_std build

`python -m projecthub shells verify --rust D:/code/rdpkit` runs the gate set in one pass.

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`. Agents: `AGENTS.md`.
New module: `docs/layout.md`.
