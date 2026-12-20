# Publishing to crates.io

**State, 2026-12-05:** `rdpkit` 0.1.0 is published on crates.io (crates.io's own record: version 0.1.0 created 2026-12-05T20:43Z, crate size
1,059,927 octets; `publish = false` was removed in commit `17aa6cd`). A published version cannot be replaced or deleted, only yanked. The sections
below were written before that; steps 1 to 4 of the one-time setup are done, steps 5 to 7 (Trusted Publishing, the `release`
environment, revoking the first token) are the owner's and were not checked from this repository. The version string is now
0.2.0 (breaking changes since 0.1.0; `CHANGELOG.md`); the tag `v0.2.0` exists (2026-12-14), but the crates.io sparse index listed only 0.1.0 for `rdpkit` on 2026-12-19, and `rdpconnect` and `rdpserve` are not on crates.io at all.
Before a release, run `cargo package --list` and `cargo package` with a scratch `CARGO_TARGET_DIR` and compare with the list below.

Source for the Trusted Publishing facts below: the crates.io page <https://crates.io/docs/trusted-publishing>, read
2026-12-05 (RFC 3691 is the design). Re-read it before relying on a detail, since crates.io changes.

## What Trusted Publishing is

A GitHub Actions workflow proves its identity to crates.io with an OpenID Connect token, and crates.io hands back a
publish token that expires after 30 minutes. No long-lived API token is stored in the repository. crates.io checks the
repository owner, the repository name, the workflow file name and, optionally, a GitHub environment.

## Prerequisites (from the crates.io page)

- The crate must **already be published**. The first publish needs an API token, made by the owner, used once from a
  terminal with `cargo login`, never stored in a repository or given to an agent. Trusted Publishing is for every later
  release.
- You must be an owner of the crate on crates.io.
- The repository must be on GitHub (or GitLab, in beta).

## One-time setup, in order

1. Check the name is still free (a public lookup: `https://crates.io/api/v1/crates/<name>` answers 404 when free).
   On 2026-12-05 every name of this family was free; names are first come.
2. Make `Cargo.toml` publishable: `description`, `license` (Apache-2.0 is set), `repository`, `readme`, `keywords` and
   `categories` (at most five keywords), a `version`, and `rust-version` (1.85). Remove `publish = false` only when the
   owner says to publish. Path dependencies must become version dependencies, with the dependency crates published
   first (rdpkit has no runtime dependency; its one path dependency is a dev-dependency, which `cargo publish` leaves
   out).
3. `cargo package --list` from the crate directory: look at every file that would ship. `Cargo.toml` carries an `include`
   list (`src/**/*.rs`, `examples/**/*.rs`, and `/README.md`, `/CHANGELOG.md`, `/LICENSE`, `/Cargo.toml` at the root only), so the tests, the docs and
   `tests/data/ncrush_win2025_20261205.bin` (a compressed Windows wallpaper from a live capture) are not in the package;
   they stay in the GitHub repository. Measured 2026-12-05 for 0.1.0: 93 files, 4.5 MiB (1.0 MiB
   compressed), and verifies by building from the packaged files alone. `cargo publish --dry-run` refuses while
   `publish = false` is set, so use `cargo package`, which uploads nothing. Whether the fixture may stay in the public
   repository is still the owner's decision.
4. The owner publishes version 0.1.0 once with an API token (`cargo login`, then `cargo publish`).
5. On crates.io: the crate's Settings, Trusted Publishing, Add, GitHub: repository owner `b1tninja-labs`, repository
   name, workflow filename `release.yml`, environment `release`.
6. On GitHub: Settings, Environments, New environment `release`, with required reviewers and a deployment branch or
   tag rule. This is the human gate before any release.
7. Revoke the first API token on crates.io (Account Settings, API Tokens) once Trusted Publishing works.

## A release

One tag publishes up to three crates, in this order: `rdpkit` (the root), `rdpconnect` (`tools/rdpconnect`), `rdpserve`
(`tools/rdpserve`). The tools are standalone packages (an empty `[workspace]` in each), not members of a workspace.

**The lockstep rule.** The tag must be `v<version>`, and a crate is published only when its own `version` in its own
`Cargo.toml` equals that version. A crate whose version differs is skipped with a message (`SKIP rdpconnect: version ...
differs from the tag ...`) and the others go on; a tag that matches none of the three fails the `verify` job. A crate whose
version is already on crates.io (looked up in the sparse index) is also skipped, so a re-run does not fail. So to release
only a tool, bump only its version, and tag with that version; to release all three, give them the same version. A tag
cannot name two different versions, so crates that are released at different versions need separate tags.

Steps: bump `version` in the `Cargo.toml` of each crate to release, commit, tag `v<version>` and push the tag.
`.github/workflows/release.yml`:

1. `verify`: at least one crate matches the tag; `cargo fmt --check`, `clippy -D warnings`, `cargo test`, `cargo doc` and
   `cargo package --list` for the root; then, for each tool whose own `version` equals the tag, the same checks (a tag that
   releases `rdpkit` alone verifies `rdpkit` alone, so a tool that is not being released cannot fail the job). The tools name `tlskit` and its siblings by
   path and by version (`version = "0.2.0", path = "../../../tlskit"`, a local checkout beside this one); the runner has
   only this repository, so the job drops the path part with `sed` and builds against the published crates. `rdpserve`'s
   `tests/loopback.rs` reads PEM files from a tlskit checkout, so the job runs the other rdpserve tests only (`--lib --bins
   --test channels --test interop`); the full suite runs locally.
2. `publish` waits for the `release` environment approval, takes a short-lived token from
   `rust-lang/crates-io-auth-action`, and for each crate that matches runs `cargo publish` from its directory (which
   verifies the extracted package builds). After `rdpkit` it waits, at most five minutes (30 tries, 10 s apart), until the
   new version is in the crates.io index before it packages the tools, which resolve it from the registry.

A published version cannot be deleted from crates.io, only yanked, so `cargo package` and the approval are the safety.

### Tool crates: owner steps

`rdpconnect` and `rdpserve` are crates of their own. Each has `publish = false` set until the owner removes it (the coordinator
does that at publish time), carries its own `LICENSE`, `README.md` and `CHANGELOG.md`, and an `include` list (`src`,
README, CHANGELOG, LICENSE, manifest); their tests, which need files outside the package, and their `docs/` stay in the
repository (the READMEs link to them on GitHub). Measured 2026-12-05 with `cargo package` (it builds the extracted package
against crates.io): `rdpconnect` 29 files, 465.7 KiB (124.5 KiB compressed); `rdpserve` 20 files, 203.7 KiB (57.2 KiB
compressed). Their manifests ask for `rdpkit` 0.2.0, `tlskit`, `tlskit-io` and `tlskit-pki` 0.2.0, and `pemkit` and `x509kit` 0.1.0; on 2026-12-19 the
sparse index listed `rdpkit` 0.1.0, the tlskit family 0.1.0 and 0.1.1, and `pemkit` and `x509kit` 0.1.0, so the tools cannot be packaged
from crates.io until `rdpkit` 0.2.0 and the tlskit family 0.2.0 are published (`rdpserve`'s dev-dependency on `rdpconnect` is by path only and is left out of the package).

For each of the two crates, in order:

1. First publish with an API token made by the owner (`cargo login`, then `cargo publish` from `tools/rdpconnect` and
   `tools/rdpserve`, after `rdpkit` 0.2.0 and the tlskit family 0.2.0 are up, which they were not on 2026-12-19). Trusted Publishing cannot make a crate's first release.
   A later `v0.1.0` tag then skips `rdpconnect` and `rdpserve` (already on crates.io) and `rdpkit` (its version is not the tag); use a new version for the first workflow release.
2. On crates.io, for **each** of `rdpconnect` and `rdpserve`: the crate's Settings, Trusted Publishing, Add, GitHub:
   repository owner `b1tninja-labs`, repository `rdpkit`, workflow filename `release.yml`, environment `release`.
   `rdpkit` itself has its own entry with the same four values.
3. The GitHub `release` environment only allows tags matching `v*`, which is why one `v<version>` tag serves all three.
4. Revoke the first API token once Trusted Publishing works.

## Pinned actions

The workflow pins each action to a commit (looked up through the GitHub API on 2026-12-05): `actions/checkout` v6,
`rust-lang/crates-io-auth-action` v1.0.6 and `dtolnay/rust-toolchain` (stable branch). Update a pin deliberately and
re-read the action's change log. `ci.yml` still uses floating tags; pin them the same way when `ci` is next edited.

## The family

Every sibling crate needs its own copy of the workflow with `release.yml` as the workflow filename. A crate in a
workspace publishes with `cargo publish -p <member>`, and members publish in dependency order (the leaves first).
Planned order for the TLS and PKI family, from the path dependencies (unconfirmed, the owning session lists it):
`berkit`, `pemkit`, `x509kit`, `tlskit` and its members, `certpath`. The tools of this repository (`rdpconnect`, `rdpserve`) are published from this repository's workflow, as described above.
