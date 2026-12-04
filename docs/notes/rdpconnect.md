# Notes: the connection tool (`tools/rdpconnect`)

Written 2026-12-04, on the owner's direction to build the complete set of native first-party tools with no third-party
dependency. This is the sibling of `tools/labrun` (`docs/notes/lab-runner.md`) for a server that wants TLS and
CredSSP, which is every current Windows server. **No real server has been run.** The loopback tests are the only
evidence, and both ends of every protocol in them are written in this portfolio.

## What it is

`tools/rdpconnect` is its own package (empty `[workspace]`, `publish = false`, not a member of the rdpkit workspace,
never a dependency of the library, whose dependency graph stays empty). Its two dependencies are path dependencies,
`rdpkit` and `tlskit` (`D:\code\tlskit`, the portfolio's native sans-I/O TLS 1.2 and 1.3 library). Everything else is
`std`. `unsafe` is forbidden. The structure copies labrun's (`driver`, `output`, `main`) and does not depend on it.

The path it drives:

1. X.224 Connection Request for `PROTOCOL_SSL | PROTOCOL_HYBRID` (HYBRID_EX on request; no cookie, so no user name in
   the clear before TLS). A server that selects Standard RDP Security is refused before anything more is sent.
2. TLS by `tlskit::tls::Client` over `std::net::TcpStream`. The certificate is judged by the tool's `Authenticator`
   (`trust.rs`): refused by default after recording its SHA-256 fingerprint, accepted for a pinned fingerprint
   (`--trust-fingerprint`) or for anything (`--insecure-trust-any`). In every accepting case the server's handshake
   signature is verified against the leaf's key with `tlskit::sigverify`, because tlskit's engine does not.
3. CredSSP with NTLM inside SPNEGO over the decrypted stream (`rdpkit::credssp::CredSsp`), version 6 by default, the
   NTLM policy `strict` by default. Each `TSRequest` is read by its ASN.1 length and written in one TLS record.
4. `Session::security_upgrade_done`, then the basic settings exchange to `State::Active` and a hold. HYBRID_EX waits
   for the Early User Authorization Result, which the session already handles.
5. A redacted `Trace` and, on request, the `Screen` as `screen.png` or `screen.ppm`, both written by hand
   (`png.rs`: stored deflate blocks, CRC-32, Adler-32; no image crate).

## Secrets

Credentials come from the environment (`RDP_USER`, `RDP_DOMAIN`, `RDP_PASSWORD` or the variable named by
`--password-env`) or from three lines on standard input (`--credentials prompt`); no option takes one. `std` cannot
turn terminal echo off without `unsafe` or a platform crate, so an interactively typed password is visible; pipe it.
`Credentials` redacts `Debug`, has no `Display`, and wipes its strings on drop (best effort). The trace stores no
payload octet; the TLS records and the CredSSP messages are not traced; error strings are static text and
`io::ErrorKind`, plus tlskit and rdpkit error text, which carry no input by their own rules. The loopback test searches
the server's raw TCP view for the password, the user and the domain in ASCII and UTF-16LE, and every output file for
the same.

## Randomness

tlskit and CredSSP need cryptographically secure octets; `std` has no call for them. `rng.rs`: Unix reads
`/dev/urandom`; Windows runs `powershell` and asks .NET's `RandomNumberGenerator` (the operating system's generator) for
4096 octets in hex, once per pool refill; anything else is an error. `--allow-weak-random` selects labrun's
`RandomState`-keyed SipHash trick, which is not a vetted generator, and exists only so a lab host without PowerShell can
connect to a throwaway guest. A failing source fails the connection; nothing falls back to a constant.

## What the loopback proves

`tools/rdpconnect/tests/loopback.rs`, 12 cases, run from `tools/rdpconnect`. The server side is tlskit's
`tls13_server::Server` and `tls12_server::Server` test peers with an ECDSA P-256 key and a hand-built self-signed
certificate, rdpkit's `CredSspServer` with an NTLM account, and a scripted RDP stream (labrun's). Covered: TLS 1.3 and
TLS 1.2 each to `State::Active` with CredSSP (the delegated user, domain and password arrive intact), TLS alone,
HYBRID_EX with an Early User Authorization success and a denial, a pinned fingerprint accepted, a wrong one refused with
the real one reported and nothing sent after the handshake, the default policy refusing, `--insecure-trust-any`
accepting, a handshake signed by another key refused under both trust-any and a matching pin, Standard RDP Security
refused before the Connect Initial, a wrong password failing CredSSP without a leak, a server that closes at once,
and the output files (PNG decoded back by the test's own stored-block reader, PPM header, no credential).

Mutation checks (2026-12-04, each reverted): pin check made always-pass fails
`a_wrong_fingerprint_is_refused_and_the_real_one_is_reported`; signature verification made always-pass fails
`a_handshake_signed_by_another_key_is_refused_...`; the `Refuse` policy made accepting fails
`the_default_policy_refuses_and_says_which_fingerprint_it_saw`.

## What it does not prove

Everything in `tools/rdpconnect/docs/unverified.md`. The short form: no Windows server, no RSA certificate end to end,
no TLS 1.0 or 1.1, one reading of the CredSSP public-key binding that only a live peer settles, and a shared
misreading between this portfolio's client and server code would pass every test.

## tlskit gaps

`tools/rdpconnect/docs/tlskit-gaps.md`. tlskit was not edited.

## The matrix

No row was added to `ROADMAP.md`. `tests/roadmap_rows.rs` resolves each row's Test cell to `tests/<module>.rs` of this
crate, and the tests of `tools/rdpconnect` are not there; an `[ok]` row could not name one, and an `[open]` row needs an
`#[ignore = "not implemented: ..."]` stub under `tests/`, which this change was told not to touch. The rows to add, with
their stubs, when the owner allows a change under `tests/`:

- `[open]` A real Windows server reached through `tools/rdpconnect`: TLS, CredSSP with NTLM and the basic settings
  exchange to the active state, trace and screen written; anchors `tools/rdpconnect/README.md`,
  `tools/rdpconnect/docs/unverified.md`; first test `rdpconnect::windows_server_reaches_active`
  (`#[ignore = "not implemented: needs a Windows server"]`).
- `[ok]` The connection tool's loopback: TLS 1.2 and 1.3 plus CredSSP plus the session, trust by fingerprint refusing
  a wrong one and a bad signature, no secret on the wire or in a file; test names in
  `tools/rdpconnect/tests/loopback.rs`, which the matrix test cannot see.

## Reading record

| Source | Status | Facts taken |
|---|---|---|
| MS-RDPBCGR 2.2.1.1.1 | read 2026-12-04 | `requestedProtocols` values: SSL 0x1, HYBRID 0x2, RDSTLS 0x4, HYBRID_EX 0x8, RDSAAD 0x10; SSL "TLS 1.0, 1.1, or 1.2"; HYBRID SHOULD be accompanied by SSL; HYBRID_EX SHOULD be accompanied by HYBRID |
| MS-RDPBCGR 3.2.5.3.4 as implemented in `Session` | not re-read | the server's Core Data echoes `clientRequestedProtocols`; the loopback script sets it (the first run failed without it) |
| tlskit `docs/usage.md` section 3, `src/auth.rs`, `src/sigverify.rs`, `src/tls.rs` | read | the `Authenticator` contract and that the caller verifies the signature; the facade API |
| RFC 9846 section 4.5.2 (as tlskit's `Signer` docs cite it) | NOT read: `rfc_search` returned an error on 2026-12-04 | the 64-space prefix of the TLS 1.3 `CertificateVerify` content, used to tell the version; section number unverified |
