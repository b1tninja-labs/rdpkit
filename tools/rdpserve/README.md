# rdpserve

A **lab RDP server**. It listens on TCP and serves a synthetic desktop (a moving test pattern) to a real client: mstsc,
FreeRDP or `tools/rdpconnect`. It is built from `rdpkit`'s sans-I/O server drivers and `tlskit`'s TLS server roles, with
nothing else: no third-party crate, no `unsafe` in this crate. Standalone, empty `[workspace]`, `publish = false`, never a
dependency of the library.

**Read this first.**

- It is a lab tool. `tlskit`'s server roles are documented by tlskit as test peers, not hardened for a network; this
  server handles one client at a time, has no rate limit and no lockout. Do not expose it to a network you do not control.
- **One real client has been tried** (2026-12-05: the Windows Remote Desktop ActiveX control, `docs/notes/live-server.md` in the
  repository root; not `mstsc.exe` itself, not FreeRDP). Everything else is tested only against this repository's own client
  (`rdpconnect` and the library's `Session`), so a misreading shared by both ends passes (`docs/unverified.md`).
- Unauthenticated modes are explicit opt-ins. Without an account the server refuses to start unless you pass
  `--allow-unauthenticated`; `--no-tls` (no encryption at all, for loopback tests) needs both flags.

## Run

From `tools/rdpserve`:

    $env:RDPSERVE_USER = "alice"; $env:RDPSERVE_PASSWORD = "..."; $env:RDPSERVE_DOMAIN = "LAB"   # PowerShell; domain optional
    cargo run --release -- --generate-cert --listen 127.0.0.1:3389

The certificate's SHA-256 fingerprint is printed at start; a client that pins fingerprints (`rdpconnect --trust-fingerprint`)
takes it from there. With files: `--cert chain.pem --key key.pem` (leaf first; the key may be RSA, P-256 or P-384, PKCS#8,
PKCS#1 or SEC1, not encrypted; a key that does not belong to the certificate is refused at start). `--generate-cert` makes a
self-signed ECDSA P-256 certificate, built by hand-written DER (no X.509 library); `--save-cert F --save-key F` keep it
(existing files are never overwritten); `--cert-name a,b` sets the common name and the DNS names.

The account is read from the environment when the server starts: `RDPSERVE_USER`, `RDPSERVE_DOMAIN` (optional),
`RDPSERVE_PASSWORD`, or the variables named by `--user-env`, `--domain-env`, `--password-env`. **No option takes a
password.** `--user NAME` gives the user name itself (not a secret, but visible in the process list). Without a configured
domain any domain the client sends is accepted; with one, the domain must match (case-insensitively). With an account the
server offers only `CredSSP` (`PROTOCOL_HYBRID`, `PROTOCOL_HYBRID_EX`): a client that asks for TLS alone is answered with a
negotiation failure.

Other options: `--tls-min/--tls-max 1.2|1.3`, `--size WxH`, `--depth 16|24` (Bitmap Update depth with `--no-egfx`; 32 whenever the graphics
pipeline is offered, because a Windows client needs the Bitmap capability set to say 32 to open it), `--fps N`,
`--frames N` (stop after N frames and disconnect; 0 is until the client leaves), `--no-egfx`, `--egfx-codec
uncompressed|clear`, `--egfx-version 8.0|8.1|10.0..10.7`, `--trace` (size and the first 14 octets of each PDU), `--freeze-at N` and
`--screen-png FILE` (stop the picture at frame N and write it as a PNG, to compare with what a client drew), `--no-clipboard`, `--audio-tone`, `--share`, `--share-read PATH`, `--computer-name`, `--once`,
`--quiet`. `--help` prints them all.

## What it serves

- X.224 negotiation and the whole connection sequence, by `rdpkit::server_session::ServerSession` (licensing: the
  valid-client message; capabilities; finalization).
- TLS 1.3 or 1.2 by what the client offers (a `ClientHello` peek chooses between tlskit's two server types).
- `CredSSP` version 6 with NTLM under SPNEGO (`rdpkit::credssp_server`), one account, the public-key binding of the leaf.
- Frames of `src/pattern.rs`: bars, a ramp, a strip whose cells are the bits of the frame number and a bouncing square.
  Bitmap Updates (RLE where smaller, tiles of 64x64, fast path when the client advertises it) or, when the client opens
  `drdynvc` and the graphics pipeline, EGFX frames (one surface, uncompressed or `ClearCodec` wire-to-surface payloads,
  acknowledgements accounted, at most 8 frames in flight). The pipeline gets 2.5 s to be confirmed, then Bitmap Updates.
- Input is counted by kind and never logged. Clipboard text the client copies is requested and announced back
  (echo), contents never logged. Refresh Rect repaints, Suppress Output pauses and resumes frames, a Shutdown Request is
  answered with a disconnect.

## Channels

The channels are hosted by `rdpkit::server_channel_host::ServerChannelHost`: only a channel the client requested **and**
this run enables is attached, and each is started when the session is active. The clipboard echo (`--no-clipboard` turns
it off) is the tool's own endpoint over the host; the graphics pipeline is the tool's `EgfxChannel` created on the host's
`DvcServerChannel`. Two more are off unless asked for:

- `--audio-tone`: when the client requests `RDPSND` and lists 44.1 kHz stereo 16-bit PCM, five 100 ms blocks of a 440 Hz sine
  are sent (the connection waits for their confirms before it closes after `--frames`). Standard output ends with
  `audio: N block(s) sent, ...`.
- `--share`: the drives the client redirects are listed (names, on standard output). `--share-read PATH` (implies `--share`)
  also opens `PATH` on the first drive, reads it to the end (at most 16 MiB) and prints its **length and an FNV-1a checksum,
  never its contents**. `PATH` is a path on the client's drive; a path the client's library refuses (for example with `..`)
  is reported as a failed status.

Clipboard text, file contents and audio are never logged.

## Where tlskit is found

`Cargo.toml` names `tlskit`, `tlskit-io` and `tlskit-pki` (members of the tlskit workspace) and the first-party `pemkit` and
`x509kit` by path, all `../../../NAME` from this directory. From the main checkout `D:\code\rdpkit\tools\rdpserve` those are
`D:\code\tlskit`, `D:\code\pemkit` and `D:\code\x509kit`, and **no link is needed** when the repositories (`tlskit`, `pemkit`,
`x509kit`, `berkit`, `rdpkit`) sit side by side under `D:\code`: `tlskit-pki` reaches `pemkit` and `x509kit` at `../../pemkit`
and `../../x509kit` relative to itself, and those two reach `berkit` at `../berkit`. Cargo normalises these paths lexically, so
from a checkout at another depth (a worktree under `.claude\worktrees\NAME`) all four siblings must exist next to the
worktrees; link them, outside any repository (the same convention as `tools/rdpconnect/README.md`):

    cd D:\code\rdpkit\.claude\worktrees
    New-Item -ItemType Junction -Path tlskit  -Target D:\code\tlskit
    New-Item -ItemType Junction -Path pemkit  -Target D:\code\pemkit
    New-Item -ItemType Junction -Path x509kit -Target D:\code\x509kit
    New-Item -ItemType Junction -Path berkit  -Target D:\code\berkit

Then, from `tools/rdpserve` of the worktree, the gates below run unchanged. Remove a junction with `Remove-Item` on the link (the
target is not touched). The loopback tests also read PEM pairs from `tlskit/tlskit-pki/tests/data` (RSA and P-384 certificates),
so tlskit must be a sibling checkout. tlskit moves: pin the commit you tested (this port: tlskit `daa352a`, pemkit `e597988`,
x509kit `e23b2a8`, berkit as checked out beside them).

## Gates

From this directory: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` (about 15 seconds),
`RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`, `cargo build`, `cargo +1.85 build`. `tests/roadmap_rows.rs` in the
repository root does not cover this crate.

See `docs/tlskit-gaps.md`, `docs/unverified.md` and `../../docs/notes/rdpserve.md`.
