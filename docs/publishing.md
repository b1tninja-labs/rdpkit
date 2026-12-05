# Publishing to crates.io

**State, 2026-12-05:** `rdpkit` 0.1.0 is published on crates.io (crates.io's own record: version 0.1.0 created 2026-12-05T20:43Z, crate size
1,059,927 octets; `publish = false` was removed in commit `17aa6cd`). A published version cannot be replaced or deleted, only yanked. The sections
below were written before that; steps 1 to 4 of the one-time setup are done, steps 5 to 7 (Trusted Publishing, the `release`
environment, revoking the first token) are the owner's and were not checked from this repository. The next release is 0.1.1
(`CHANGELOG.md` holds its notes under "Unreleased"; the version string in `Cargo.toml` is still 0.1.0 until the owner bumps it).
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

Bump `version` in `Cargo.toml`, commit, tag `v<version>` and push the tag. `.github/workflows/release.yml` checks that
the tag matches the version, runs the same checks as `ci`, waits for the `release` environment approval, takes a
short-lived token from `rust-lang/crates-io-auth-action` and runs `cargo publish`. A published version cannot be deleted
from crates.io, only yanked, so the dry run and the approval are the safety.

## Pinned actions

The workflow pins each action to a commit (looked up through the GitHub API on 2026-12-05): `actions/checkout` v6,
`rust-lang/crates-io-auth-action` v1.0.6 and `dtolnay/rust-toolchain` (stable branch). Update a pin deliberately and
re-read the action's change log. `ci.yml` still uses floating tags; pin them the same way when `ci` is next edited.

## The family

Every sibling crate needs its own copy of the workflow with `release.yml` as the workflow filename. A crate in a
workspace publishes with `cargo publish -p <member>`, and members publish in dependency order (the leaves first).
Planned order for the TLS and PKI family, from the path dependencies (unconfirmed, the owning session lists it):
`berkit`, `pemkit`, `x509kit`, `tlskit` and its members, `certpath`. `rdpkit`'s tools (`rdpconnect`, `rdpserve`) stay
unpublished: they depend on siblings by path and are lab tools.
