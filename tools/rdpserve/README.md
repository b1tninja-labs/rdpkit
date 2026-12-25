# rdpserve

A **lab RDP server** built on [`rdpkit`](https://crates.io/crates/rdpkit), the sans-I/O Remote Desktop Protocol codec, and
[`tlskit`](https://crates.io/crates/tlskit), a native TLS library. It listens on TCP and serves a synthetic desktop (a moving
test pattern) to a real client: the Windows Remote Desktop client, FreeRDP or [`rdpconnect`](https://crates.io/crates/rdpconnect).
No third-party dependency and no `unsafe` code in this crate.

**It is a lab tool. Do not expose it to a network you do not control.** tlskit's server roles are test peers, not hardened
for a network; this server handles one client at a time and has no rate limit and no lockout.

## Install

    cargo install rdpserve

Rust 1.85 or newer. The binary is `rdpserve`.

## Credentials

**No option takes a password.** The account is read from the environment when the server starts: `RDPSERVE_USER`,
`RDPSERVE_DOMAIN` (optional) and `RDPSERVE_PASSWORD`, or the variables named by `--user-env`, `--domain-env` and
`--password-env`. Without a configured domain any domain the client sends is accepted. With an account the server offers only
CredSSP (`PROTOCOL_HYBRID`, `PROTOCOL_HYBRID_EX`); a client that asks for TLS alone gets a negotiation failure. Without an
account the server refuses to start unless you pass `--allow-unauthenticated`; `--no-tls` (no encryption at all, for loopback
tests) needs it as well. Credentials and clipboard text are never logged.

## Examples

    # PowerShell
    $env:RDPSERVE_USER = "alice"; $env:RDPSERVE_PASSWORD = "..."; $env:RDPSERVE_DOMAIN = "LAB"
    # POSIX shell
    export RDPSERVE_USER=alice RDPSERVE_PASSWORD=... RDPSERVE_DOMAIN=LAB

Serve on loopback with a freshly generated self-signed certificate (its SHA-256 fingerprint is printed at start; a client that
pins fingerprints, such as `rdpconnect --trust-fingerprint`, takes it from there):

    rdpserve --generate-cert --listen 127.0.0.1:3389

Keep the generated certificate and key (existing files are never overwritten), or serve your own (PEM, leaf first; RSA, P-256
or P-384 key, PKCS#8, PKCS#1 or SEC1, not encrypted):

    rdpserve --generate-cert --save-cert cert.pem --save-key key.pem --cert-name lab.test
    rdpserve --cert cert.pem --key key.pem

Test a client with `rdpconnect` on the same machine:

    rdpserve --generate-cert --once --frames 50
    rdpconnect --host 127.0.0.1 --out DIR --insecure-trust-any --screen png

Limit TLS to 1.2, serve the classic Bitmap Update path instead of the graphics pipeline, and write the frame a client should be
showing:

    rdpserve --generate-cert --tls-max 1.2 --no-egfx --freeze-at 30 --screen-png frame30.png

Channels (audio tone, drive listing and one file read; contents are never printed, only length and a checksum):

    rdpserve --generate-cert --audio-tone --share --share-read docs/readme.txt

## Flags

`rdpserve --help` prints the full list.

| Flag | Meaning |
| --- | --- |
| `--listen ADDR` | address to listen on (default `127.0.0.1:3389`) |
| `--generate-cert`, `--save-cert F --save-key F`, `--cert-name A[,B]` | self-signed ECDSA P-256 certificate made at start; where to keep it; its names |
| `--cert FILE --key FILE` | certificate chain and private key (PEM); a key that does not match is refused at start |
| `--user NAME`, `--user-env`, `--domain-env`, `--password-env` | the account: names of environment variables (a user name argument is visible in the process list) |
| `--allow-unauthenticated`, `--no-tls` | explicit opt-ins that serve without CredSSP, or without any encryption |
| `--tls-min`, `--tls-max` `1.2\|1.3` | TLS versions served (default 1.2 to 1.3) |
| `--size WxH`, `--depth 16\|24`, `--fps N` | desktop size (default 1024x768), Bitmap Update depth, frames a second (default 10) |
| `--frames N`, `--once` | stop after N frames; serve one connection |
| `--no-egfx`, `--egfx-codec uncompressed\|clear`, `--egfx-version V` | the graphics pipeline |
| `--disp` | Display Control on `drdynvc`: a valid monitor layout resizes the desktop (Bitmap Updates; use with `--no-egfx`, as the graphics pipeline gets no `ResetGraphics`). Lab aid for testing a client's resize; unverified against a Windows client |
| `--no-clipboard`, `--audio-tone`, `--share`, `--share-read PATH` | channels |
| `--freeze-at N`, `--screen-png FILE` | stop the picture at frame N and save it |
| `--computer-name NAME`, `--trace`, `--quiet` | NTLM computer name; header-only PDU trace; silence |

## What it serves

The whole connection sequence by `rdpkit`'s server session (X.224 negotiation, licensing by the valid-client message,
capabilities, finalization); TLS 1.3 or 1.2 by what the client offers; CredSSP version 6 with NTLM under SPNEGO and one
account; a test-pattern desktop as Bitmap Updates (RLE, fast path) or as graphics pipeline frames (uncompressed or ClearCodec);
input counted by kind and never logged; a clipboard echo; Refresh Rect, Suppress Output and Shutdown handling.

## What was verified, and what was not

**One real client has been tried:** the Windows Remote Desktop ActiveX control of a Windows Server 2025 (not `mstsc.exe`, not
FreeRDP). It reached the active state over TLS 1.3 with CredSSP version 6 and over Standard RDP Security, and drew the graphics
pipeline (ClearCodec, version 10.6) and RLE Bitmap Updates pixel for pixel. Everything else is tested only against this
repository's own client, which was written from the same specifications, so a shared misreading passes the loopback tests.
Not verified: `mstsc.exe`, FreeRDP and other clients, whether a Windows client accepts an ECDSA-only certificate, RemoteFX,
progressive and AVC codecs (never offered), other channels against a real client. See
[unverified.md](https://github.com/b1tninja-labs/rdpkit/blob/main/tools/rdpserve/docs/unverified.md).

## More

- [Live testing](https://github.com/b1tninja-labs/rdpkit/blob/main/docs/live-testing.md)
- [`rdpconnect`](https://crates.io/crates/rdpconnect), the matching lab client
- [The library](https://github.com/b1tninja-labs/rdpkit)
- [Changelog](https://github.com/b1tninja-labs/rdpkit/blob/main/tools/rdpserve/CHANGELOG.md)

Licensed under the Apache License, Version 2.0.
