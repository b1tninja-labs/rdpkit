# What is unverified

Nothing in this tool has talked to a real Windows server. Every test peer (tlskit's `Server`, rdpkit's `CredSspServer`,
the scripted RDP stream) was written in this portfolio from the same specifications, so a shared misreading passes.

- **Windows interoperability of every layer**: the X.224 request, TLS 1.2 and 1.3 with a Windows server (record version
  strictness, extended main secret, the single-record last flight), CredSSP version 6 under SPNEGO, NTLM `strict` policy
  against a real challenge, MIC, and the public-key binding. `docs/notes/credssp.md` of the library records the open
  reading of "SubjectPublicKey" (the BIT STRING contents, first octet 0x30 for RSA); only a live peer settles it.
- **RSA certificates end to end** (see `tlskit-gaps.md` item 4). Windows self-signed RDP certificates are RSA; the
  signature check against an RSA key through `tlskit::sigverify` has not run in a handshake here.
- **`Certificate::parse` on a real Windows certificate**: the library's strict parser may refuse a certificate that
  Windows issues; the run then fails closed with "could not be used".
- **Randomness** now comes from `tlskit-io` (`BCryptGenRandom` on this host). The tool did not review tlskit-io's
  `unsafe` module; the BSD and Apple `getentropy` branches are marked unverified by tlskit-io itself.
- **The screen**: only the one bitmap update of the script was rendered; no real graphics stream.
- **Licensing**: the session leaves licensing PDUs to the caller and this tool answers none; a server that requires a
  licence exchange will not reach the active state.
- Clock use: the NTLM fallback timestamp and the session's `set_time_ms` come from `SystemTime` and `Instant`.
- **Hosted channels** (`--clipboard-in/-out`, `--share-dir`, `--audio`, `--egfx`): only tried against `rdpserve`. A Windows
  server's clipboard formats, directory queries, volume queries and graphics codecs (AVC is never claimed; progressive and
  planar content the library decodes) are untested. The clipboard format ids 1 and 13 are the Windows API's, not read from a
  specification page.
