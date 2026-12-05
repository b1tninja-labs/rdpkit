# Publishing to crates.io

Nothing here has been run. The crate is not published, `publish = false` is still set in `Cargo.toml`, and ROADMAP D1
(the name) is the owner's decision. This page prepares the setup so that a release is a tag push.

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
3. `cargo package --list` and `cargo publish --dry-run` from the crate directory: look at every file that would ship.
   Nothing from `D:\hyperv`, no capture, no credential, no specification text (AGENTS.md invariant 3). Decide about
   `tests/data/ncrush_win2025_20261205.bin`, a compressed Windows wallpaper from a live capture: exclude it with
   `exclude = [...]` in `Cargo.toml`, or replace the test with a synthetic stream, before the first publish.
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
