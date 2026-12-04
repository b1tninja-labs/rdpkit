# rdpconnect

Connects `rdpkit` to an RDP server over TCP with TLS (by `tlskit`) and CredSSP/NTLM, drives `Session` to the active
state, writes a redacted trace and, on request, the screen as PNG or PPM. Standalone crate, empty `[workspace]`,
`publish = false`, std only apart from the two path dependencies. **Nothing here has talked to a real Windows server**
(`docs/unverified.md`).

## Run

From `tools/rdpconnect`:

    $env:RDP_USER = "alice"; $env:RDP_PASSWORD = "..."; $env:RDP_DOMAIN = "LAB"     # PowerShell
    cargo run --release -- --host 192.0.2.10 --out D:\captures\run1

The first run has no trust decision, so it stops after the TLS handshake and prints the certificate's SHA-256
fingerprint. Check it out of band, then:

    cargo run --release -- --host 192.0.2.10 --out D:\captures\run2 --trust-fingerprint AB:CD:... --screen png

`--insecure-trust-any` accepts any certificate (the handshake signature is still verified). Credentials are never
arguments: environment (`RDP_USER`, `RDP_DOMAIN`, `RDP_PASSWORD` or `--password-env NAME`) or `--credentials prompt`
(three lines on standard input; a terminal echoes the password, so pipe it). `--out` must be outside a git repository
and must not already hold the output files. `cargo run -- --help` style usage is printed on a bad command line.

Output: `trace.txt`, `trace.json`, `summary.txt` (state, TLS version and suite, certificate fingerprints, CredSSP
version; no host, address or credential) and with `--screen png|ppm|both` the picture.

## Where tlskit is found

`Cargo.toml` says `tlskit = { path = "../../../tlskit" }`: from the main checkout `D:\code\rdpkit\tools\rdpconnect` that
is `D:\code\tlskit`. A checkout at another depth (a worktree under `.claude\worktrees\<name>`) resolves the same
relative path to a different place. Cargo cannot override a path dependency from a config file (`paths` and `[patch]`
work for registry and git sources only, and a registry name here would invite a stranger's crate), so link the expected
place to the real one instead, outside any repository:

    # PowerShell, worktree D:\code\rdpkit\.claude\worktrees\NAME  (the link goes next to it)
    New-Item -ItemType Junction -Path D:\code\rdpkit\.claude\worktrees\tlskit -Target D:\code\tlskit
    # Unix
    ln -s /path/to/tlskit /path/to/the/directory/above/the/checkout/tlskit

(`TLSKIT_PATH` below is only a convention for your own script: the directory you link.) Remove the junction with
`Remove-Item` on the link; that does not touch the target. The same link serves the second path dependency, `tlskit-io` (`../../../tlskit/tlskit-io`, the operating-system
entropy source). tlskit moves: pin the commit you tested in the run notes.

## Gates

From this directory: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` (the loopback runs
a TLS handshake and an NTLM exchange per case; a few seconds with the dependencies optimised),
`RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`, `cargo build`, `cargo +1.85 build`. `tests/roadmap_rows.rs` in the
repository root does not cover this crate.

See `docs/tlskit-gaps.md` and `docs/unverified.md`, and `../../docs/notes/rdpconnect.md`.
