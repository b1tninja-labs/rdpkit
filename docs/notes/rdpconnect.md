# Notes: the connection tool (`tools/rdpconnect`)

Written 2026-12-04, on the owner's direction to build the complete set of native first-party tools with no third-party
dependency. This is the sibling of `tools/labrun` (`docs/notes/lab-runner.md`) for a server that wants TLS and
CredSSP, which is every current Windows server. **One real server has been run (2026-12-04, `docs/notes/live-nla.md`):
Windows Server 2025, to the active state.** Apart from that the loopback tests are the only evidence, and both ends of every
protocol in them are written in this portfolio.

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
   signature is verified against the leaf's key with `tlskit::sigverify` under the version tlskit reports in
   `ServerAuth::version`, because tlskit's engine does not verify it. A refusal leaves tlskit's typed alert in the
   summary (`tls_alert_sent`), and an alert the server sends is typed too (`tls_alert_received`).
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

tlskit and CredSSP need cryptographically secure octets; `std` has no call for them. `rng.rs` is a thin wrapper over
`tlskit_io::os::fill_random` (`BCryptGenRandom`, `getrandom`, `getentropy`; the only `unsafe` is inside tlskit-io, with its
own SAFETY arguments, which this tool did not review). The earlier PowerShell and `/dev/urandom` code is gone, and so is
`--allow-weak-random`: tlskit-io has a source for Windows, Linux and the BSDs, and a target without one fails the
connection. A failing source fails the connection; nothing falls back to a constant or to a weaker generator.

## What the loopback proves

`tools/rdpconnect/tests/loopback.rs`, 14 cases, run from `tools/rdpconnect`. The server side is tlskit's
`tls13_server::Server` and `tls12_server::Server` test peers with an ECDSA P-256 key and a hand-built self-signed
certificate, rdpkit's `CredSspServer` with an NTLM account, and a scripted RDP stream (labrun's). Covered: TLS 1.3 and
TLS 1.2 each to `State::Active` with CredSSP (the delegated user, domain and password arrive intact), TLS alone,
HYBRID_EX with an Early User Authorization success and a denial, a pinned fingerprint accepted, a wrong one refused with
the real one reported and nothing sent after the handshake, the default policy refusing, `--insecure-trust-any`
accepting, a handshake signed by another key refused under both trust-any and a matching pin, Standard RDP Security
refused before the Connect Initial, a wrong password failing CredSSP without a leak, a server that closes at once,
the refusal alert this side sends (`UnknownCa` for a pin mismatch, `DecryptError` for a bad signature), an alert the
server sends (`HandshakeFailure`, and RDP's untyped 21) reported typed in the error and the summary under both
versions, the accepted chain taken from tlskit's `peer_certificates`, the signature rules following
`ServerAuth::version` (a P-256 key under the `ecdsa_secp384r1_sha384` scheme is accepted as TLS 1.2 and refused as TLS
1.3, so the old content-based guess cannot pass), and the output files (PNG decoded back by the test's own stored-block reader, PPM header, no credential).

Mutation checks (2026-12-04, each reverted): pin check made always-pass fails
`a_wrong_fingerprint_is_refused_and_the_real_one_is_reported`; signature verification made always-pass fails
`a_handshake_signed_by_another_key_is_refused_...`; the `Refuse` policy made accepting fails
`the_default_policy_refuses_and_says_which_fingerprint_it_saw`. Rerun after adopting tlskit's new API (each
reverted): `ServerAuth::version` replaced by a constant TLS 1.2 fails `the_version_tlskit_reports_...`; verification
result ignored fails that and the bad-signature test; the received-alert record dropped fails
`an_alert_from_the_server_is_typed_...`; the sent-alert record dropped fails the two refusal tests; the pin check and
the `Refuse` policy as before.

## What it does not prove

Everything in `tools/rdpconnect/docs/unverified.md`. The short form: no Windows server, no RSA certificate end to end,
no TLS 1.0 or 1.1, one reading of the CredSSP public-key binding that only a live peer settles, and a shared
misreading between this portfolio's client and server code would pass every test.

## tlskit gaps

`tools/rdpconnect/docs/tlskit-gaps.md`. tlskit was not edited. On 2026-12-04 tlskit closed gaps 1, 2 (in part), 5
and 6 and the tool adopted them; 3 and 4 stay open (see the file). Built against tlskit `3d751e9` (local main, not
pushed), whose workspace crate `tlskit-io` is a second path dependency.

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
| tlskit `docs/notes/apigaps.md`, `docs/usage.md` sections 2 and 5, `tlskit-io/src` | read 2026-12-04 | `ServerAuth::version`, `Client::peer_certificates`, typed received alerts (the event, because `Error::Alert` also carries the alert the engine must send), `tlskit_io::os::fill_random` |

## Hosted channels (2026-12-04)

Owner direction: native first-party code only; the tool becomes useful for interop against a real Windows peer by hosting
channel drivers of the library. `src/channels.rs` builds a `ChannelHost` from `ChannelOptions` (all off by default: with
no flag `Channels::new` returns `None` and the session's Connect Initial is untouched), `Channels::configure` is
`Session::set_static_channels` through the host (and `set_raw_dvc` for `drdynvc`), `driver::drain_events` passes each
event to the host first (a hosted channel consumes its own `ChannelData`) and then to the trace and the screen, and after
each batch `Channels::service` runs what the drivers' events ask for.

| Flag | Driver | Policy chosen here |
| --- | --- | --- |
| `--clipboard-out`, `--clipboard-in` | `ClipChannel` (client role) | text only: `CF_UNICODETEXT` (13) preferred, `CF_TEXT` (1) as UTF-8 with replacement; the ids are the Windows API's (unverified, `docs/notes/rdpserve.md` says the same); a request is only made when `--clipboard-out` is set; the output file is created new, then rewritten by the same run |
| `--share-dir` | `DriveChannel` over `src/share.rs` | one drive, `DeviceId` 1, name `rdpshare`, `read_only`; the backend answers open (`FILE_OPEN` only), read, directory queries, basic and standard information and the volume queries; a `FILE_DELETE_ON_CLOSE` close and every write are refused |
| `--audio` | `SndChannel` | four PCM formats; every sample is confirmed at once and dropped |
| `--egfx` | `DvcChannel` with `EgfxClient::handler_with_initial_messages` | capability sets 10, 8.1 (small cache) and 8, each without AVC; the screen is updated with `apply_egfx_client` and `count_egfx_events` after each batch |

What is verified: `cargo test` here (unit tests for the options, the backend and the report) and `tools/rdpserve/tests/interop.rs`,
which runs this client against `rdpserve` over a real TCP socket (clipboard both ways, a 200,000-octet file read through the
drive, five audio blocks counted, 60 EGFX frames rendered equal to the pattern, and the off-by-default cases). What is not: any
Windows server. The access mask `rdpserve` opens files with, the clipboard format ids, the 8.3 volume answers (`FAT32`, 512-octet
sectors, zero free space) and the capability sets offered are this tool's choices, unverified against a real server.

Mutation checks of the hosted channels are recorded in `docs/notes/rdpserve.md` (they run through `tools/rdpserve/tests/interop.rs`).
