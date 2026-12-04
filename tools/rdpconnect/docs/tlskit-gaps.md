# tlskit gaps found by rdpconnect

Measured 2026-12-04 against `D:\code\tlskit` main. tlskit was not edited; each item is what the tool does instead.

1. **The `Authenticator` is not told the negotiated version.** `sigverify::verify` needs `ProtocolVersion`, and
   `ServerAuth` has only the scheme and the signed content. Workaround (`trust.rs::version_of`): content that begins with
   64 spaces is TLS 1.3, otherwise TLS 1.2; the guess errs towards the stricter 1.3 rules. Wanted: a `version` field in
   `ServerAuth`.
2. **`tls::Client` has no `peer_certificates()`.** The engines have it (`tls12::Client`, `tls13::Client`), the front end
   does not. Workaround: the authenticator records the chain and the leaf's `SubjectPublicKey` into a shared handle,
   because a failed handshake also discards `Client::authenticator()`.
3. **No TLS 1.0 or 1.1.** MS-RDPBCGR 2.2.1.1.1 describes `PROTOCOL_SSL` as TLS 1.0, 1.1 or 1.2. A server limited to the
   older versions (an unpatched Windows 7 or Server 2008 R2) cannot be reached. By design in tlskit; recorded because
   it decides which lab guests work.
4. **No RSA signing, so no RSA server in the loopback.** The server test peers sign with whatever `Signer` the test
   supplies, and `rsa` is verify-only (plus PKCS#1 v1.5 decryption). Windows RDP certificates are almost always RSA, so the
   RSA verification path of the tool is covered only by the key-extraction unit test, not by a handshake.
5. **No source of randomness**, by design; `std` has none either on Windows. The tool starts PowerShell for the
   operating system's generator (`src/rng.rs`). A `tlskit` or portfolio-level entropy crate would remove that.
6. **`tls12::Event::AlertReceived` is reported only as the error of `handle_input`** (tlskit's own note), so the tool
   cannot distinguish a server alert from a local parse error in TLS 1.2 beyond the error text.
