# tlskit gaps found by rdpconnect

First measured 2026-12-04 against `D:\code\tlskit` main 44a3490 (rdpkit commit ab558a7 recorded six items). tlskit then
closed most of them; this file was re-checked the same day against tlskit local main **3d751e9** (not pushed), reading
its `docs/notes/apigaps.md`, `docs/usage.md` and the code. tlskit was not edited. Closing commits are tlskit's:
`82afaad` (apigaps: version in `ServerAuth`, facade `peer_certificates`, typed received alerts, RSA and ECDSA signers,
fallible `Random` adapters, legacy-TLS decision row) and `6a1ba1e` (workspace with `tlskit-io`).

1. **The `Authenticator` is not told the negotiated version.** CLOSED by tlskit `82afaad`: `ServerAuth::version`
   (`auth::ProtocolVersion`, the same type as `sigverify::ProtocolVersion`). The tool passes `a.version` to
   `sigverify::verify` (`trust.rs`); the 64-space guess (`version_of`) and its test are deleted. Test:
   `the_version_tlskit_reports_decides_the_signature_rules` (a P-256 key under `ecdsa_secp384r1_sha384` is accepted as
   TLS 1.2 and refused as TLS 1.3; a content-based guess cannot satisfy both versions on either content).
2. **`tls::Client` has no `peer_certificates()`.** CLOSED by `82afaad` as an accessor, but its own documentation says
   what it keeps: empty until the `Certificate` is accepted, and cleared by the TLS 1.3 engine after a failed
   handshake, and `Client::authenticator()` is still discarded with the failed engine. The tool now takes the accepted
   chain from `peer_certificates()` (`TlsChannel::peer_certificates`, used in `driver.rs`). It still keeps the
   authenticator's shared record for the refusal case, which is exactly the case where the person needs the
   fingerprint; so the shared handle is reduced to refusals and the leaf's `SubjectPublicKey`, not removed. Dropping it
   needs either the accessor to survive a refused handshake or the authenticator to come back from a failed client.
3. **No TLS 1.0 or 1.1.** STILL OPEN, by tlskit's decision: tlskit's notes cite RFC 8996 sections 4 and 5 (not re-read here) for forbidding them, tlskit
   has a ROADMAP row and an ignored stub, and an opt-in is an owner decision there (`docs/notes/apigaps.md`, item 6).
   MS-RDPBCGR 2.2.1.1.1 describes `PROTOCOL_SSL` as TLS 1.0, 1.1 or 1.2, so a server limited to the older versions (an
   unpatched Windows 7 or Server 2008 R2) still cannot be reached. It decides which lab guests work.
4. **No RSA signing, so no RSA server in the loopback.** CLOSED in tlskit (`RsaPssSigner`, `RsaPkcs1Signer`,
   `EcdsaSigner`, `82afaad`), NOT YET ADOPTED here. Reason: an RSA loopback needs an RSA private key and an RSA-signed
   X.509 certificate; the tool has no certificate writer beyond the hand-built ECDSA one, and tlskit's key generator is
   test-only (`tests/common`), not a public API. The RSA verification path is therefore still covered only by the
   key-extraction unit test in `trust.rs` (`docs/unverified.md`).
5. **No source of randomness.** CLOSED by `6a1ba1e`: `tlskit_io::os::fill_random` (`BCryptGenRandom`, `getrandom`,
   `getentropy`). `rng.rs` is now a wrapper over it; the PowerShell and `/dev/urandom` code and the
   `--allow-weak-random` option are removed (a target without a source fails the connection, as before). The loopback
   suite no longer starts PowerShell. The `unsafe` in tlskit-io was not reviewed here.
6. **`tls12::Event::AlertReceived` reported only as the error of `handle_input`.** CLOSED by `82afaad`: every engine
   returns `Error::Alert(alert)` and queues `Event::AlertReceived(alert)`, with `Alert::Unknown(u8)` for codes with no
   name (RDP's 21). `Error::Alert` also carries the alert the engine itself must send, so the tool tells the two apart
   by the events (`TlsChannel::alerts`: `received` and `sent`) and reports them in the error text and in
   `summary.txt` as `tls_alert_received` and `tls_alert_sent` (name and wire code). Tests:
   `an_alert_from_the_server_is_typed_in_the_error_and_the_summary` (both versions, codes 40 and 21) and the alert
   assertions in the two refusal tests.
7. **A TLS 1.3 `ClientHello` without `psk_key_exchange_modes` is ended by Windows Server 2025 after the handshake.**
   FIXED in tlskit (commit 3cf9123, local when this was written, 2026-12-05: the facade's hello always lists
   `psk_key_exchange_modes` as `[1, 1]`); the workaround below is now redundant but harmless. The text that follows
   describes the state when it was found (2026-12-04, found live, `docs/notes/live-nla.md`). tlskit offers extension 45 only
   when resumption is configured; the default hello has none. Schannel completes the handshake (its event 36880) and
   answers the first application record with a fatal `InternalError` (80), its security layer logging 0x80090308. The
   same bytes sent through OpenSSL's TLS 1.3 client are answered with a CredSSP challenge. The tool now configures
   resumption with a store that holds nothing (`MemorySessionStore::new(0, ..)`), so the hello carries the extension and
   no ticket is kept; `--no-tls-tickets` turns it off. What tlskit could do instead is offer `psk_dhe_ke` always in a
   TLS 1.3 hello (RFC 8446 4.2.9 allows a client to send it without a `pre_shared_key`), or take a config switch. Not
   edited here.
