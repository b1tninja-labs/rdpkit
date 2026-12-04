# tlskit gaps found by rdpserve

Measured 2026-12-04 against `D:\code\tlskit` main (local, ahead of origin). tlskit was not edited; each item is what the
tool does instead.

1. **No unified server front end.** The client has `tls::Client` (one type, both versions); the server has two types,
   `tls13_server::Server<S: Signer>` and `tls12_server::Server`, with different constructors, signer traits and
   randomness contracts. The caller must read the `ClientHello` to choose. `tlskit-cli listen` does that in its private
   `hello` module; this tool carries its own ~60 lines (`src/tlsserver.rs`, `peek_client_hello`). Wanted: a `tls::Server` that
   picks the engine, or a public `ClientHello` peek in `tlskit-io`.
2. **The TLS 1.3 server is generic over its signer**, the TLS 1.2 one takes `Box<dyn Signer>`. RSA-PSS and ECDSA are
   different types, so the tool wraps them in an enum (`Signer13Any`) as `tlskit-cli` does. Wanted: `impl Signer for
   Box<dyn Signer>` or a boxed constructor.
3. **No key or certificate generation for RSA.** `--generate-cert` is P-256 only (the DER is written here, the signature
   is `EcdsaSigner::sign_with`). RSA works only from PEM files; the loopback proves it with tlskit's own RSA test pair.
   Windows' own RDP certificates are RSA; whether a client accepts an ECDSA-only server is untried.
4. **The TLS 1.2 server draws randomness through `FailClosedRandom`**, so the caller must check the `RandomFailure` handle
   after each call into the engine (tlskit's note). `Engine::handle_input` does; `take_output` and `send_application_data`
   do not (the 1.2 server draws only while handling the handshake input, which is the call that is checked). A server API
   that returned the failure as an error would remove the duty.
5. **No TLS 1.0 or 1.1** (by design). MS-RDPBCGR describes `PROTOCOL_SSL` as TLS 1.0, 1.1 or 1.2; a client limited to the
   older versions (an unpatched Windows 7 or Server 2008 R2 client) cannot be served. Recorded because it decides which lab
   clients work.
6. **The server roles are "test peers, not hardened for internet exposure"** (tlskit's own wording, decision D3). Not a gap in
   the API, but it bounds what this tool may claim.
7. **`tlskit-der` reaches `berkit` and `x509read` by `../../berkit` relative to tlskit**, so a checkout that reaches tlskit
   through a junction needs a second junction (see the README). Cargo normalises the path lexically, so the junction must
   sit next to the one for tlskit.
8. **ECDSA signing is deterministic (RFC 6979)** in `EcdsaSigner`; fine, noted because the TLS and certificate signatures
   here need no randomness for it.

Closed since `tools/rdpconnect/docs/tlskit-gaps.md` was written: that file's item 1 (the `Authenticator` is not told the
version) and item 4 (no RSA signing) no longer hold on tlskit main: `ServerAuth` has a `version` and `tlskit::signer` has
`RsaPkcs1Signer` and `RsaPssSigner`. `tools/rdpconnect` still uses its 64-space heuristic.
