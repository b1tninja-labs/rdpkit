# Notes: the lab server (`tools/rdpserve`)

**Update 2026-12-05: a real Windows client has now been tried** (mstscax from Windows Server 2025, `docs/notes/live-server.md`): TLS 1.3
and Standard RDP Security (level none), CredSSP v6 with NTLM, licensing, finalization, the graphics pipeline with `ClearCodec` and
Bitmap Updates at 16, 24 and 32 bpp, each pixel-exact against the server's own picture. It found five faults (Client Info tail, Bitmap
set depth, `TS_CD_HEADER`, one rectangle per update, 32 bpp under a 24 bit fall-back), all fixed, and the tool did not build against
the checked-out tlskit (`Signer + Send`). The sentences below that say no real client was tried are the 2026-12-04 state.

Written 2026-12-04, on the owner's direction to build the complete set of native first-party tools with no third-party
dependency. It is the server-side sibling of `tools/rdpconnect` (`docs/notes/rdpconnect.md`): the owner points mstsc,
FreeRDP or `rdpconnect` at it. **No real client has been tried.** The loopback tests are the only evidence, and both ends of
every protocol in them are written in this portfolio.

## What it is

`tools/rdpserve` is its own package (empty `[workspace]`, `publish = false`, not a member of the rdpkit workspace, never a
dependency of the library). Dependencies, all by path and all first-party: `rdpkit`, `tlskit`, `tlskit-io` (operating-system
entropy and the blocking TCP driver; the workspace's only `unsafe` is inside it) and `tlskit-pki` (PEM and private keys, the certificate's key and SHA-256 pins, over `pemkit` and
`x509kit`; they need `berkit` beside them). Dev-dependency: `tools/rdpconnect`, for its TLS channel, trust policy, `CredSSP` step and `run`. `unsafe` is
forbidden in the crate.

| Module | What |
|---|---|
| `cert` | the identity: PEM load, key-matches-certificate check, and a self-signed P-256 certificate built by hand-written DER (RFC 5280 4.1, 4.2.1.3, 4.2.1.6, 4.2.1.12, RFC 5758 3.2, RFC 5915 3) |
| `tlsserver` | `ClientHello` peek, the two tlskit server engines behind one `StreamEngine`, the handshake over `tlskit-io`'s `TcpDriver` |
| `auth` | the account from the environment, the NTLM lookup, the per-connection `CredSspServer` |
| `pattern` | the picture as a pure function of size and frame number; the frame number is readable from the picture |
| `display` | `Painter` (tiles that changed), Bitmap Update bodies, `EgfxChannel` (a `DvcServerHandler` hosting `EgfxServer`) |
| `clipboard` | `ClipSession` in the server role, text echo, counts only |
| `conn` | one connection: X.224, TLS, `CredSSP`, the session to Active, frames, input counts, channels, Refresh Rect, Suppress Output, Shutdown |
| `cli`, `log`, `main` | options, a log that holds no payload, the accept loop |

The order of a connection: X.224 in the clear (the library picks the protocol; with an account only `HYBRID` and `HYBRID_EX`
are offered, with `--allow-unauthenticated` only `SSL`, with `--no-tls` only Standard RDP Security at level none); the
Connection Confirm is flushed before the TLS handshake; TLS; `attach_credssp` and one `TSRequest` per DER SEQUENCE through
`credssp_receive` (a failure sends the library's `error_response` first); the library's sequence to `Active`; then
`start_channels` (clipboard start; `DvcServerManager` start and an EGFX channel request) and a frame tick.

## Decisions

- **Authentication policy.** Without an account the server refuses to start unless `--allow-unauthenticated`; `--no-tls` needs
  both flags and takes no account. The account is one user from the environment; the NTLM key is derived per attempt from the
  stored password and the user and domain as the client sent them (`NTOWFv2` depends on both), the password living in
  `rdpkit`'s `Credentials` (redacted, wiped on drop, best effort). The user name may be given as `--user` (not a secret); the
  password has no option.
- **Frames.** Frame `n` is `pattern::render(w, h, n)`; each tick sends the tiles (64x64) that differ from the last committed
  frame, all of them for the first frame and after a new EGFX surface or an Allow. A frame is committed only when it was sent
  (the EGFX unacknowledged-frame cap can defer it). With `--frames N` the last picture is `render(w, h, N - 1)` whatever mix of
  paths carried it.
- **Graphics pipeline.** When the client opens `drdynvc`, the server starts a `DvcServerManager` and requests
  `Microsoft::Windows::RDS::Graphics`. Its frames wait for the confirmation up to `egfx_wait` (2.5 s by default), then the
  tool falls back to Bitmap Updates. After the confirmation: reset graphics, one `XRGB_8888` surface mapped at the origin, a
  full first frame. `ClearCodec` encodes each tile's residual layer; any error after a frame started ends the connection
  (the encoder's storages may have moved).
- **Refresh Rect** repaints the tiles that touch the areas, from the committed frame, and does not advance the frame number.
  **Suppress Output** stops ticks; **Allow** forgets the committed frame so the next tick is full. **Shutdown Request** is
  answered with `disconnect`.
- **Clipboard.** Text (format ids 13, then 1) the client announces is requested and announced back in the same format; the
  client's request for it is answered with what it sent; at most 64 echoes a connection.
- **Secrets and logs.** A log line is an event or a count: no credential, key, certificate content (only the leaf's SHA-256 at
  start), clipboard octet, keystroke or pixel. The loopback tests search the captured log of every run for the password, the
  user and the domain, and the clipboard test for the copied text.
- **One client at a time.** Accept, serve, accept again; `--once` ends after one.

## What the loopback proves

`tools/rdpserve/tests/loopback.rs` (12 cases, `rdpconnect::run` as the client) and `tests/channels.rs` (4 cases, a richer
client in the test file built from `Session`, `ChannelHost`, `DvcManager`, `EgfxClient`, `ClipSession` and rdpconnect's TLS
channel), plus 31 unit tests. Covered, over a real TCP socket:

- TLS 1.3 and TLS 1.2 (server limited to 1.2) each with `CredSSP` version 6, and the client's rendered screen equal to the
  pattern byte for byte (24 bpp; 16 bpp compared on the bits the wire keeps);
- RSA (PKCS#8 and PKCS#1 keys) and P-384 certificates loaded from tlskit's test data, over both TLS versions, with the client
  verifying the RSA handshake signature and the `CredSSP` public-key binding for an RSA key (the case
  `tools/rdpconnect/docs/tlskit-gaps.md` item 4 said had not run);
- refusals: a wrong password, an unknown user, a wrong domain, a client that asks for TLS alone while an account is configured
  (no handshake, `negotiation failed`), a client that does not trust the certificate (never reaches `CredSSP`), a pin for another
  certificate; in each, no desktop frame was sent;
- unauthenticated TLS and the `--no-tls` path (plain Standard RDP Security at level none) when opted in;
- EGFX frames with `ClearCodec` and with uncompressed payloads: every frame acknowledged, the client's picture equal to the
  pattern; the same client against `--no-egfx` gets Bitmap Updates;
- one session with the clipboard echo (the text copied comes back and is requested again), fast-path and slow-path input counted
  by kind, Refresh Rect, Suppress Output (no frames while suppressed) and Allow (frames resume, picture is the pattern at the
  frame it shows), and a Shutdown Request ending in a disconnect; no log line holds the clipboard text or the account.

Mutation checks (2026-12-04, each made once and reverted): `Account::matches` made always true fails
`an_unknown_user_is_refused_and_a_wrong_domain_too`; offering `PROTOCOL_SSL` beside `CredSSP` when an account is set fails
`a_client_that_asks_for_tls_only_is_refused_when_an_account_is_configured`; skipping the `CredSSP` exchange fails
`a_wrong_password_is_refused_and_no_desktop_is_sent` (and the three success cases, which then never see a valid stream);
skipping the key-matches-certificate check fails `a_key_that_is_not_the_certificates_is_refused`. The certificate trust
decision is the client's (`tools/rdpconnect/src/trust.rs`, whose own mutation checks are in `rdpconnect.md`); here
the server-side tests show that a client that refuses the certificate never reaches `CredSSP` and that the server sends nothing.

## What it does not prove

`tools/rdpserve/docs/unverified.md`. The short form: no Windows client, no FreeRDP, ECDSA-only generated certificates untried
with mstsc, EGFX untried against a real graphics client, and every agreement above is between two halves of one portfolio.

## tlskit gaps

`tools/rdpserve/docs/tlskit-gaps.md`: no unified server front end (the tool peeks the `ClientHello`), a generic TLS 1.3 signer
type, no RSA key generation, the fail-closed random handle duty, no TLS 1.0 or 1.1, and the `berkit` junction. tlskit was not edited.

## The matrix

No row was added to `ROADMAP.md`, for the reason `rdpconnect.md` gives: `tests/roadmap_rows.rs` resolves each row's Test cell to
`tests/<module>.rs` of this crate, and the tests of `tools/rdpserve` are not there. Rows to add when the owner allows a change
under `tests/` (an `[open]` row needs an `#[ignore = "not implemented: ..."]` stub there):

- `[open]` A real Windows client (mstsc) reaching the Active state against `tools/rdpserve` over TLS with `CredSSP` and showing the
  pattern; anchors `tools/rdpserve/README.md`, `tools/rdpserve/docs/unverified.md`; first test
  `rdpserve::mstsc_reaches_active` (`#[ignore = "not implemented: needs a Windows client"]`).
- `[open]` mstsc or FreeRDP opening the graphics pipeline against `tools/rdpserve` and showing EGFX frames; first test
  `rdpserve::real_client_opens_egfx` (`#[ignore = "not implemented: needs a real client"]`).
- `[ok]` The lab server's loopback: TLS 1.2 and 1.3, `CredSSP` with NTLM, RSA, P-256 and P-384 certificates, the refusals above,
  EGFX and Bitmap Update frames equal to the pattern, clipboard echo, input counting, Refresh Rect, Suppress Output, Shutdown; test
  names in `tools/rdpserve/tests/loopback.rs` and `tests/channels.rs`, which the matrix test cannot see.

## Reading record

| Source | Status | Facts taken |
|---|---|---|
| RFC 5280 4.1, 4.1.2.2, 4.1.2.5, 4.2.1.3, 4.2.1.6, 4.2.1.12 | read 2026-12-04 (`rfc_read`) | the certificate layout, serial number rules, `UTCTime` through 2049 with seconds, the keyUsage bit names, `dNSName` as IA5String, `id-kp-serverAuth` |
| RFC 5280 Appendix A.2 (the `GeneralName` tags) | not read to the CHOICE | the `[2]` tag of `dNSName` is the tool's reading, confirmed only by `tlskit-pki`'s summary |
| RFC 5758 3.2 | read | `ecdsa-with-SHA256` and the absent parameters |
| RFC 5915 3 | read | `ECPrivateKey` |
| MS-RDPECLIP | searched (`openspecs_search`) | no page gives the Windows ids of `CF_TEXT` and `CF_UNICODETEXT`; 1 and 13 are the Windows API's values |
| `docs/notes/server-session.md`, `egfx-server.md`, `update-server.md`, `credssp-server.md`, `dvc-server.md` | read (`licensing-server.md` not read: the default valid-client policy is used) | the library's own readings; this tool adds no layout |
| tlskit `docs/usage.md`, `tlskit-io`, `tlskit-cli/src/listen.rs`, `tlskit-pki` | read | the engine and driver APIs, the `ClientHello` peek, key loading |

## Hosted channels (2026-12-04)

The hand-wired channel code of `conn.rs` (the `send_static_channel` calls, the DVC polling and the clipboard routing by
channel id) is replaced by `rdpkit::server_channel_host::ServerChannelHost`. At `BasicSettingsExchanged` the granted channel
names (matched ignoring case, as before, and attached under the name the client used, because the host matches exactly) are
looked at and only those this run enables are attached: `drdynvc` with a `DvcServerChannel` whose `EgfxChannel` handler is
created before the start (the Create Request waits for the capability response, as in the library's host test),
`cliprdr` with `channels::ClipboardEndpoint` (the existing echo policy wrapped as a `ServerChannelEndpoint`), `rdpsnd` with
`SndServerChannel` only for `--audio-tone`, and `rdpdr` with `DriveServerChannel` only for `--share` or `--share-read`. The host
starts them when the channels are joined and the session is active and is pumped after every event and every tick. Behaviour kept:
the EGFX fallback to Bitmap Updates after `egfx_wait`, the ten-second capability timeout, the acknowledgement wait before a
disconnect, the clipboard echo cap. `finish_check` now also waits (up to `linger`) for the tone to be confirmed and the file read to
end.

`--audio-tone`: the format is 44.1 kHz stereo 16-bit PCM, the tone is a 440 Hz sine at amplitude 8000, five blocks of 4410 frames;
the format number sent is the position of that format in the client's list (the list is the client's reply, MS-RDPEA); no tone is sent
when the client lists none. `--share`, `--share-read`: the probe lists announced file system devices, then Create (`FILE_OPEN`,
`FILE_NON_DIRECTORY_FILE`, access `FILE_READ_DATA | FILE_READ_ATTRIBUTES` = 0x81), Read in 64 KiB requests until a short or empty answer,
Close; it keeps the length and an FNV-1a checksum. The access mask is read from memory of MS-SMB2 2.2.13.1.1 and **unverified**: the
`openspecs` index was unusable on 2026-12-04 (schema version mismatch) and the library's own test uses 0x80, which a real client may
refuse for reads.

Tests: `tests/interop.rs` (this server against `rdpconnect` with its channels, over TCP and TLS 1.2/1.3 by what the client offers),
`src/channels.rs` unit tests (tone, checksum, paths), the existing `loopback.rs` and `channels.rs` unchanged. Mutation checks done:
see the section below.

Two repairs made to existing code in the same change, both found because the suite was run against the current siblings:

- `tests/loopback.rs`, `tests/channels.rs` referred to `rdpconnect::Entropy` and `SharedRng::new(Entropy::os())`, which no longer
  exist; they use `SharedRng::os()`.
- `conn.rs` ran the TLS upgrade only at the top of its loop, so a client that starts TLS the moment it has the Connection Confirm
  could have its first octets fed to the session while it still awaited the upgrade ("invalid octets before the security upgrade
  was reported done"; every TLS loopback failed on 2026-12-04). The upgrade check now also runs right after the events of a read
  are drained (`upgrade_if_due`).

Build note (ported 2026-12-04): `tools/rdpserve` now builds against the current tlskit (`daa352a`) through `tlskit-pki`, over
`pemkit` (`e597988`) and `x509kit` (`e23b2a8`), by path, with no third-party crate. The changes: the `tlskit-der` dependency became
`tlskit-pki` plus direct `pemkit` and `x509kit` paths; `cert.rs` reads the certificate key with
`tlskit_pki::spki::public_key_of_certificate`, parses PEM with `pemkit::pem::parse_all` (field `data`, not `der`), takes
`id-ecPublicKey` and `secp256r1` from `pemkit::oids` and carries six object identifier octet strings of its own (`x509kit::oids`
lists arcs, not octets; a unit test encodes the arcs and compares); `main.rs` and `tlsserver.rs` changed an import; the loopback
test data moved to `tlskit/tlskit-pki/tests/data`. The hand-written DER certificate generator stays: neither `pemkit`, `x509kit`
nor `tlskit-pki` has a generator. 37 unit, 4 channels, 8 interop and 12 loopback tests pass (one unit test added for the
identifier octets).

### Mutation checks of the hosted channels (2026-12-04)

Each change was made in a scratch copy, `cargo test --test interop` in `tools/rdpserve` and `cargo test --lib` in
`tools/rdpconnect` were run, and the change was reverted.

| Change | Result |
| --- | --- |
| server attaches `RDPSND` without `--audio-tone` | killed (`interop`: a client that enables audio got a tone) |
| server attaches `RDPDR` without `--share` | killed (`interop`: the drive was announced to a server that did not list it) |
| client hosts audio without `--audio` | killed (`interop`, and the unit test that each flag requests exactly its channel) |
| client hosts the graphics pipeline without `--egfx` | killed (`interop`, unit test) |
| `--clipboard-out` may overwrite an existing file | killed (`interop`: the existing file must survive) |
| `--clipboard-out` text requested without the flag | killed (`interop`) |
| backend accepts create dispositions other than `FILE_OPEN` | killed by the backend's unit test only (the library's read-only drive refuses them first) |
| drive announced without `read_only` | survives: the backend refuses every write and delete itself (unit test), so the two defences cover each other; no test can make the server write because `rdpserve` has no write path |
