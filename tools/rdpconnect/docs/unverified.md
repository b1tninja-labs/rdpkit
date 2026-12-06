# What is unverified

One run (2026-12-04) reached the active state against a Windows Server 2025 lab guest, over TLS 1.3 (0x1302) and
CredSSP version 6 under SPNEGO with NTLM, its self-signed certificate and one local Administrator account
(`docs/notes/live-nla.md`). That is the only server; the paragraph below describes what the loopback proves. Every test peer (tlskit's `Server`, rdpkit's `CredSspServer`,
the scripted RDP stream) was written in this portfolio from the same specifications, so a shared misreading passes.

- **Windows interoperability of every layer** (settled for the one guest above only; TLS 1.2 reached NLA success on it once, before
  the Save Session Info fix, and was not re-run to the end; other Windows versions, domain accounts, Kerberos,
  HYBRID_EX and a licence exchange are untried): the X.224 request, TLS 1.2 and 1.3 with a Windows server (record version
  strictness, extended main secret, the single-record last flight), CredSSP version 6 under SPNEGO, NTLM `strict` policy
  against a real challenge, MIC, and the public-key binding. `docs/notes/credssp.md` of the library records the open
  reading of "SubjectPublicKey" (the BIT STRING contents, first octet 0x30 for RSA); only a live peer settles it.
- **RSA certificates end to end** (see `tlskit-gaps.md` item 4): the live guest's handshake signature verified (its key type
  was not recorded, so this does not yet count as an RSA run); the loopback still has none. Windows self-signed RDP certificates are RSA; the
  signature check against an RSA key through `tlskit::sigverify` has not run in a handshake here.
- **`Certificate::parse` on a real Windows certificate**: the library's strict parser may refuse a certificate that
  Windows issues; the run then fails closed with "could not be used".
- **Randomness** now comes from `tlskit-io` (`BCryptGenRandom` on this host). The tool did not review tlskit-io's
  `unsafe` module; the BSD and Apple `getentropy` branches are marked unverified by tlskit-io itself.
- **The screen**: only the one bitmap update of the script was rendered; no real graphics stream.
- **Licensing**: the session leaves licensing PDUs to the caller and this tool answers none; a server that requires a
  licence exchange will not reach the active state.
- Clock use: the NTLM fallback timestamp and the session's `set_time_ms` come from `SystemTime` and `Instant`.
- **Hosted channels**: `--clipboard-in/-out`, `--share-dir` and `--audio` ran against the Windows Server 2025 guest on
  2026-12-05 (`../../docs/notes/live-channels.md`: text both ways, a 1.5 MB file read through `\\tsclient\rdpshare`, audio
  blocks received and confirmed); clipboard files and other formats, writes, and a server that is not that one are untested.
  `--egfx` was only tried against `rdpserve`: a Windows server's graphics codecs (AVC is never claimed; progressive and planar
  content the library decodes) are untested. The clipboard format ids 1 and 13 are the Windows API's, not read from a
  specification page (the live server used 13 for text).
- **The viewer (`--view`)** met `rdpserve` and, once, a Windows Server 2025 (2026-12-06). The scancode table of
  `src/view/input.rs` is the PC set 1 numbering from the author's knowledge: MS-RDPBCGR says `keyCode` is a scancode and
  names the extended keys, and gives no table. Only the keys listed in the README's verification paragraph and those the
  scripted input used have been seen to arrive as meant. The browser's `KeyboardEvent.code` names are the W3C UI Events
  ones, not read through a tool here.
