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
7. **The sibling-path convention.** (2026-12-04, first measurement) `tlskit-der` reached `berkit` and `x509read` by
   `../../berkit` relative to tlskit, so a checkout that reaches tlskit through a junction needed a second junction. Cargo
   normalises the path lexically, so the junction must sit next to the one for tlskit. **Changed, not closed:** `tlskit-der`
   is gone; `tlskit-pki` reaches `pemkit` and `x509kit` by `../../pemkit` and `../../x509kit`, and those reach `berkit` by
   `../berkit`, so a worktree now needs four junctions (tlskit, pemkit, x509kit, berkit); the main checkout needs none.
8. **ECDSA signing is deterministic (RFC 6979)** in `EcdsaSigner`; fine, noted because the TLS and certificate signatures
   here need no randomness for it.

Closed since `tools/rdpconnect/docs/tlskit-gaps.md` was written: that file's item 1 (the `Authenticator` is not told the
version) and item 4 (no RSA signing) no longer hold on tlskit main: `ServerAuth` has a `version` and `tlskit::signer` has
`RsaPkcs1Signer` and `RsaPssSigner`. `tools/rdpconnect` still uses its 64-space heuristic.

## Status after the port to `tlskit-pki` (2026-12-04)

Re-measured against tlskit `daa352a` (merge of `srvfix`), pemkit `e597988` and x509kit `e23b2a8`; none was edited. The port
itself removed the dependency on the deleted `tlskit-der`: `tlskit-pki` now supplies key loading (`key::from_pem` with PKCS#8,
PKCS#1 and SEC1, encrypted keys refused), the certificate's key (`spki::public_key_of_certificate`), SHA-256 pins and
`colon_hex`, and the certificate summary the unit test reads.

Closed or changed:

- Item 7 changed as described above (the layout moved from `berkit`/`x509read` to `pemkit`/`x509kit`/`berkit`).
- The earlier statement that `tlskit-der` is the PEM and key loader is obsolete; a corrupt or encrypted key now comes back as
  a typed `tlskit_pki::Error` (the tool still prints a description with no key material).
- From the `rdpconnect` list (still true here): `ServerAuth` carries the negotiated `version` and `tlskit::signer` has
  `RsaPkcs1Signer` and `RsaPssSigner`.

Still open (grep of tlskit `src` and `tlskit-io/src` at `daa352a` finds no change):

- Items 1 and 2: two server types, no `ClientHello` peek in `tlskit-io`, and no `Signer` for a boxed signer; the tool keeps
  `peek_client_hello` and `Signer13Any`.
- Item 3: no certificate generator anywhere in `pemkit`, `x509kit` or `tlskit-pki` (all three read and write PEM or read
  certificates; none builds a `TBSCertificate`), and no RSA key generation, so `cert.rs` keeps its hand-written DER writer.
- Items 4, 5, 6 and 8 are unchanged by design or by the engine contract.
