# Native stack plan: what rdpkit lacks to talk to a real server

Status: plan only, 2026-12-04. No code, no new repository, no `PORTFOLIO.md` edit. Rewritten after the coordinator's
correction the same day: the portfolio already holds a TLS project and the sibling support libraries, so this note
starts from what exists, states the gap, and proposes a new name only where nothing in the portfolio covers the
capability.

Owner direction recorded 2026-12-04 (relayed): the aim is a complete set of native first-party libraries and tools, and
no third-party dependency. `AGENTS.md` still holds: the core keeps transport and TLS out, and the caller supplies the
secure channel (`ROADMAP.md` D4 and D6). Nothing below changes the core's no-I/O rule; every item is either a sibling
or a caller-side adapter.

**Reading status.** "Read" means read in this session through `rfc_info`, `openspecs_read` or the local files named.
Anything else is **unverified**. The `itu_*` tool errored on an index version; `D:\reference\itu\corpus` holds no H.26x
file (listing checked), so H.264 is not readable here.

## 1. What already exists, and where

Measured from the files named, 2026-12-04; row states from `python -m projecthub query` and each `ROADMAP.md`.

| Project | Language | What it is | Status and open rows | Consumes or serves |
|---|---|---|---|---|
| `tlswire` | Python | Sans-I/O TLS 1.3 client handshake engine for QUIC (RFC 9846), no record layer | First pass built. Suites AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305; groups x25519 and secp256r1; HelloRetryRequest; exporter; trust left to the caller's authenticator. Open: `tls.role.server`, `tls.psk.resumption`, `tls.early-data`, `tls.client-auth.certificate`, `tls.groups.more` (secp384r1), `tls.sigalgs.verify-more`, `tls.status-request`, `tls.interop.second-oracle`. Out by design: `tls.record-layer` `[no]`. A TLS 1.2 ServerHello is refused as `protocol_version` (`tls.serverhello.downgrade`) | Uses the `cryptography` package for X25519 and P-256 only (`kex.py`); the rest, HKDF included, is its own. Serves `quicmux`, planned for `ntspy` and `srtpkit` |
| `quicmux` | Python | QUIC (RFC 9000 to 9002) building blocks | Packet protection (AES-GCM, ChaCha20-Poly1305), header protection and framing built; connection, server role open | `cryptography` for AEAD; `tlswire` planned |
| `pkix`, `asn1core`, `idnawire` | Python | X.509 path validation, DER, names | Built; `pkix` has `anchors.no_cryptography` done | `tlswire.authenticators` imports them |
| `sigwire[verify]` | Python | Signature verification seam: RSA PKCS#1 v1.5 and PSS, ECDSA P-256/384/521, Ed25519/Ed448 | Rows `sw.verify.*` done | Over `cryptography`; consumed by `pkix`, `ctspy`, `tlswire` |
| `berkit` | Rust | BER and DER, `no_std`, no dependencies | Built, public on GitHub | Not a dependency of `rdpkit` today; `rdpkit` carries its own DER reading in `x509.rs` and `credssp.rs` |
| `cardkit`, `piv-card` | Rust | CCID, APDU and PIV | Built | Name PIV algorithm identifiers only; no crypto primitives (grep of `src` for sha, aes: only `piv-model/src/algorithm.rs`) |
| `srtpkit` | Python | SRTP and SRTCP | `dtls.export_keys` is `[no]`, `dtls.split_keying_material` `[ok]` | Waits on a DTLS exporter that does not exist; `cryptography>=42` |
| `syslogkit` | Python | Syslog | `dtls.*` `[no]`, "owner decision pending" (RFC 6012 needs DTLS; RFC 9662 says DTLS 1.2, as recorded in its notes, unverified here) | Waits on DTLS |
| `certledger` (`cl.tls-observe`), `lgc`, `tacacs`, `proxylens` | Python | Use the standard library's `ssl`, or read a ClientHello (`proxylens`) | Not engines | Show that the portfolio's TLS use is `ssl`-based outside QUIC |
| `projecthub` | Python | The board | `query` finds no row for `h264` and none for DTLS beyond `srtpkit`; none for a TLS record layer | n/a |

Also relevant: `PORTFOLIO.md` section 5 still carries "Own TLS implementation in Python: Declined", overruled for one
narrow case by section 9 item 15 (2026-11-13, QUIC only). Item 15 also states the rule that `cryptography` may supply
primitives and everything else, ASN.1 and certificate parsing included, is rolled in-house.

**What `rdpkit` already holds** (read from the source, not from a specification, so this is inventory, not a claim about
conformance): `security.rs` has SHA-1, HMAC-SHA1, big-integer RSA public and private operations (Montgomery, a flag
that marks a secret exponent), DES and Triple DES, RC4 streams and the Standard RDP Security key derivation;
`credssp.rs` has MD4, MD5, HMAC-MD5, RC4 and SHA-256 (module `crypto`); `kerberos.rs` has AES-128 and AES-256 block
encrypt and decrypt (table lookups; its own rustdoc says not constant time), CTS, PBKDF2-HMAC-SHA1, n-fold, HMAC-SHA1-96
and the RFC 3961 key derivation; `x509.rs` parses certificates, verifies RSA signatures and validates a chain. The
session reaches the trust decision through `X509Trust` (`Refuse`, `AcceptUnverified`, `Anchors`), the pattern a TLS
engine's authenticator would follow.

## 2. What tlswire can inform and what it cannot

**Cannot be reused.** `tlswire` is Python and imports the `cryptography` package; `rdpkit` is Rust, `no_std` with
`alloc`, and `PORTFOLIO.md` section 2 makes the sibling dependency a Cargo path dependency. A Rust crate cannot path-depend
on a Python project, and `cryptography` is not available in `no_std` Rust. Its engine also has no TLS 1.2 (it refuses
it), no record layer (marked `[no]`), no server role, and no DTLS. Its `authenticators` module is the Python `pkix`
seam and does not transfer.

**Can inform design** (ideas and vectors, not code): the layering (codec, key schedule, state machine, authenticator
as the only place trust is decided, no default authenticator, no insecure switch); bounded readers and the
`limits.py` caps before allocation; the sticky-failure rule; the hostile-input corpus idea; the row discipline
(`tls.flight.*`, `tls.hello.*`); the RFC 8448 byte-for-byte traces as vectors (RFC 8448 text is in the local mirror,
`D:\reference\rfc\mirror\rfc\rfc8448.txt`); and `docs/rfc-map.md` there, which already records the status of the TLS
spine. Its test oracle (OpenSSL through `ssl`) is a Python facility; a Rust crate would need a loopback peer of its
own.

## 3. The gap between that and what RDP needs

What the RDP side states (read through `openspecs_read` 2026-12-04): MS-RDPBCGR 5.4.5 lists the External Security
Protocols as TLS 1.0, 1.1, 1.2, 1.3 (footnotes 53 to 55 on which servers support which: **not read**), CredSSP, RDSTLS
and RDS AAD Auth, and says the certificates and key distribution centres are opaque to RDP. MS-RDPEMT 1.4 cites RFC 2246,
RFC 4346 and RFC 5246 for the reliable UDP stream and **RFC 4347 (DTLS 1.0)** for the lossy one, the handshake and
payload carried in the `RDPUDP_SOURCE_PAYLOAD_HEADER` of MS-RDPEUDP (that header **not read**). `rfc_info` says RFC 4347
is HISTORIC and obsoleted by RFC 6347, itself obsoleted by RFC 9147; `RFC 8996` (deprecating DTLS 1.0, named in
`syslogkit`'s notes) was **not read** here. Whether a current Windows server accepts DTLS 1.2 on the lossy transport is
therefore unverified and needs a live peer.

Status of the TLS documents, from `rfc_info` today: RFC 9846 (July 2026) is current and obsoletes RFC 8446, RFC 5246
(TLS 1.2), RFC 7627 (extended master secret) and RFC 8422 (ECC in TLS); it "specifies new requirements for TLS 1.2
implementations", so TLS 1.2 is now specified inside RFC 9846 plus its updates, not only in the obsolete RFC 5246.
RFC 6347 is obsolete for RFC 9147 (DTLS 1.3, current, updated by RFC 9853, **not readable here**). RFC 10015 (July
2026, text read in the mirror, abstract only) deprecates RSA key exchange and finite-field Diffie-Hellman in (D)TLS 1.2
and discourages static ECDH; this matters because an older RDP server may offer only RSA key exchange.

| # | Gap | Covered by an existing project? | Notes |
|---|---|---|---|
| G1 | TLS 1.2 client handshake (ECDHE with RSA or ECDSA certificates, AES-GCM suites, extended master secret, renegotiation indication) | No. `tlswire` is 1.3-only | Needed because RDP servers commonly negotiate 1.2 (claim from the owner's brief; MS-RDPBCGR footnotes unread) |
| G2 | TLS 1.3 client for TCP | Handshake: `tlswire` (Python). Record layer: no | `tlswire` marks `tls.record-layer` `[no]`; its test-only layer lives under `tests/` |
| G3 | TLS record layer, both versions, with sans-I/O in and out | No | Plain data in, records out; alerts; `close_notify`; key update for 1.3 |
| G4 | Server role | No (`tls.role.server` open in `tlswire`) | Only if a test peer or a server-side RDP is wanted; a loopback peer is the only RDP use today |
| G5 | DTLS 1.2 handshake and record layer (cookie exchange, fragmentation, retransmission timer, epoch and replay window) | No (`srtpkit` and `syslogkit` both blocked on it) | Timers are the caller's, as in `tunnel` today. 1.3 only if MS-RDPEUDP or MS-RDPEMT asks: not stated in what was read |
| G6 | Primitives in Rust: SHA-384 and SHA-512, general HMAC-SHA2, HKDF, the TLS 1.2 PRF, AES-GCM, ChaCha20-Poly1305, X25519, P-256 and P-384 ECDH, ECDSA verification, RSA PKCS#1 v1.5 and PSS verification, a CSPRNG seam | Python side: `cryptography`. Rust side: nothing | See section 4 |
| G7 | Constant-time arithmetic and secret handling | No | See section 4 |
| G8 | H.264 decoder for AVC420 and AVC444 | No row, no project, no spec text in the corpus | See section 6 |

### Options for how Rust `rdpkit` reaches TLS and DTLS (stated, not chosen)

- **Option A, keep TLS and DTLS in the caller.** This is today's contract (`AGENTS.md`, `ROADMAP.md` D4 and D6). The
  caller runs any secure channel it likes and hands the session plain octets; the core adds only what needs the
  protocol (the `X509Trust` decision on the RDP-level certificate, the TLS channel binding for CredSSP, which is read
  from the caller's certificate). Costs nothing in the portfolio; conflicts with "native stack" and with "no third-party
  dependency" only if the caller's TLS is third-party.
- **Option B, a Rust port of `tlswire`'s design as a sibling crate** (sans-I/O, record layer added, TLS 1.2 added, DTLS
  later), consumed by path dependency. This follows `PORTFOLIO.md` section 2 and gives the portfolio a TLS that is not
  QUIC-only. It is the largest piece of work in this note and the one with the most security weight, because
  `PORTFOLIO.md` section 5's "declined" row gave the trust model as the reason. The Python `tlswire` would remain, and
  the two would share only vectors and row ids.
- **Option C, a Python RDP stack on the Python siblings** (`tlswire`, `quicmux`, `pkix`, `sigwire`). `rdpkit` is
  Rust (`ROADMAP.md` D2, decided 2026-12-02), so this means a second implementation of the codec or a binding; the
  Python TLS would still need a record layer and TLS 1.2 added to `tlswire` before it could talk to a Windows server.

Options are not exclusive: A is the state until B or C lands, and B's engine can be exercised by the lab runner
(`docs/notes/lab-runner.md`) the way the plain-TCP path is.

## 4. Primitives

### 4.1 Inventory and what is missing

| Need | In `rdpkit` now | In the portfolio elsewhere | Missing |
|---|---|---|---|
| SHA-1, SHA-256, MD4, MD5, HMAC-SHA1, HMAC-MD5 | Yes (`security.rs`, `credssp.rs`) | Python `hashlib` | Moves; see 4.3 |
| SHA-384, SHA-512, HMAC-SHA2, HKDF, TLS 1.2 PRF | No | `tlswire.hkdf` (Python) | All |
| AES block (128, 256) | Yes, table-based, **not constant time** (`kerberos.rs`) | Python `cryptography` | Constant-time form |
| AES-GCM (GHASH) | No | `cryptography` | Yes |
| ChaCha20-Poly1305 | No | `cryptography` | Yes |
| RC4, DES, 3DES | Yes | n/a | Legacy; stay with RDP Standard Security |
| Big-integer RSA | Yes (public and private modular exponentiation, `exp_secret` flag) | n/a | PKCS#1 v1.5 and PSS verify paddings (the chain code verifies RSA PKCS#1 signatures; PSS: **not checked**) |
| X25519 | No | `tlswire.kex` over `cryptography` | Yes |
| P-256 and P-384 ECDH, ECDSA verify | No | `sigwire[verify]` over `cryptography` | Yes |
| Ed25519 | No | `sigwire[verify]` | Only if a certificate chain needs it; optional |
| CSPRNG | No (caller supplies randoms) | `os.urandom` | Keep as a caller-supplied trait; the core must not read an OS source |

### 4.2 One crate or several

Stated both ways, not chosen:

- **One `cryptokit`-style sibling** (a Cargo workspace, `no_std`, no dependencies, one crate per family inside it:
  hashes and MACs, block ciphers and AEAD, big integers and RSA, elliptic curves). Fits `berkit` and `cardkit`'s own
  shape (`cardkit` is already a workspace of six crates), keeps one constant-time policy and one vector corpus, and lets
  `rdpkit` depend on one path.
- **Several siblings** by family. Smaller reviews and earlier reuse (`srtpkit` needs only AES-CTR and HMAC-SHA1; a
  future Rust `srtpkit` would not want RSA), at the cost of several registrations.

Proposed name if one workspace: **`cryptokit`**, unchecked for clashes (no check run against crates.io, PyPI or the
portfolio's name index; `projecthub shells names` was not run). The portfolio has no Rust primitive crate, so no
existing name is displaced; the Python side keeps `cryptography` under item 15 and is unaffected.

### 4.3 Moving rdpkit's hand-written primitives

Planned as a refactor, not done here. `rdpkit` re-exports nothing today for these, so the move is: (1) the new crate
takes the code with its tests and vectors; (2) `rdpkit` replaces `security::sha1`, `credssp::crypto` and `kerberos::aes`
with the path dependency; (3) `invariant 6` and the `unsafe` ban carry over to the new crate's lint table; (4) the
`docs/notes/security.md`, `credssp.md` and `kerberos.md` notes keep their specification citations and point to the new
crate for the code. Until the owner decides, the primitives stay where they are, and no `Cargo.toml` change is made
(`AGENTS.md`: no dependency without a licence reading and a commit message saying why; there is none today).

### 4.4 Constant time and how to test it

Requirements (the policy to write down in the new crate): no secret-dependent branch or table index in AES (a
bit-sliced or fixed-sequence S-box replaces the table), GHASH, Poly1305, field and scalar arithmetic and the RSA private
operation; comparison of MACs and Finished values through a constant-time equality; secrets wiped on drop (the existing
`wipe` helpers show the pattern); no logging of key material (`AGENTS.md` invariant 5).

Tests that can be written without a hardware rig: (a) known-answer vectors for functional correctness; (b) a
differential test of each implementation against a second, independently written slow reference inside the test tree
(never a third-party library); (c) a structural check that scans the source for forbidden patterns (indexing by a
secret value is not detectable by a scan, so this is a lint aid only); (d) a timing harness in the style of dudect run
by the owner on a quiet machine, reported as evidence, not as a CI gate, because wall-clock timing is noisy. What these
do not prove: that the compiler's output is constant time. That claim stays unverified and is stated as such.

## 5. Specifications to read, vector sources, and what was confirmed

Confirmed by `rfc_info` on 2026-12-04 (status and relations); no body text of these was read for this plan except where
stated, so every protocol detail below is **unverified** until the owner of a wave reads it.

| Piece | Specification | Status from `rfc_info` | Vectors available locally |
|---|---|---|---|
| TLS 1.3 | RFC 9846 | current; obsoletes RFC 8446, 5246, 7627, 8422, 5077, 6961 | RFC 8448 traces (mirror file present); RFC 5869 appendix A for HKDF |
| TLS 1.2 | RFC 9846 sections on 1.2 requirements, with RFC 5246 (obsolete, errata 10 verified) as the historical layout, RFC 5746 (renegotiation indication, mirror text present, `rfc_info` errored), RFC 7627 (obsolete into 9846), RFC 8422 (obsolete into 9846) | as listed | No full TLS 1.2 handshake trace is known; RFC 5246 has none. Source of such traces: owner's lab capture or a second implementation's test vectors (not located) |
| TLS 1.2 suites | RFC 5288 (AES-GCM, current), RFC 5289 (mirror present), RFC 7905 (ChaCha20-Poly1305, current), RFC 10015 (deprecates RSA and DH key exchange; mirror) | as listed | RFC 8439 and the NIST GCM material below |
| Policy | RFC 9325 (BCP 195; mirror text present; `rfc_info` errored) | not confirmed | n/a |
| DTLS 1.2 | RFC 6347 (obsolete into RFC 9147; updated by RFC 7905, 10015), with RFC 9146 named only in the `updated by` list | obsolete | No vectors known; the handshake has none in RFC 6347 |
| DTLS 1.3 | RFC 9147 (current, updated by RFC 9853) | current | Not read |
| DTLS 1.0 | RFC 4347 (cited by MS-RDPEMT 1.4) | HISTORIC, obsolete | Not a target; recorded because the Microsoft text names it |
| Exporter | RFC 5705 (updated by RFC 9846) | current | None published for 1.3 (`tlswire` `tls.exporter.external-vector`) |
| AEAD and hashes | RFC 8439 (current), NIST SP 800-38D (GCM), FIPS 197, FIPS 180-4, FIPS 198-1 | RFC 8439 confirmed; NIST files present at `D:\reference\nist\corpus` | RFC 8439 sections 2.x and appendix A test vectors; SP 800-38D and FIPS 180-4 PDFs there. The NIST CAVP vector files themselves are **not** held; the NIST text is. Where a CAVP file is wanted the owner must supply it |
| Curves and signatures | RFC 7748 (X25519; vectors in section 5 and 6, **not read here**), RFC 8032 (Ed25519), RFC 6979 (deterministic ECDSA, A.2.5 for P-256 named from memory: **unverified**), FIPS 186-5, SP 800-186 (curves), SP 800-56A r3 (ECDH) | RFC statuses confirmed; NIST files present | Local files above |
| RSA | RFC 8017 (current), FIPS 186-5 | confirmed | None read |
| KDFs | RFC 5869 (HKDF, appendix A) | confirmed | `tlswire` already carries these three vectors; reuse the numbers, not the Python |
| Certificates | RFC 5280, RFC 9525 (name matching; RFC 6125 obsolete into it) | 6125 confirmed obsolete | n/a; `rdpkit`'s `x509.rs` covers the RDP-specific chain today |

Specifications on the RDP side to read in the wave that needs them: MS-RDPBCGR 5.4.5 footnotes 53 to 55 and 2.2.1.2.2
(which TLS versions the negotiation names), MS-RDPEUDP (the secure payload header and the version of DTLS it expects),
MS-RDPEMT 5.1 and 6, MS-TLSP (Microsoft's TLS profile; `openspecs_search` shows its reference list names RFC 5246 and
RFC 5289; the body is **not read**).

## 6. H.264 (AVC420 and AVC444) for MS-RDPEGFX

Read through `openspecs_read`: MS-RDPEGFX 2.2.4.4 (`RFX_AVC420_BITMAP_STREAM`): YUV420p, Annex B byte stream, the
stream's width and height aligned to a multiple of 16 and cropped by the regions of the metablock, the data carried in
`WIRE_TO_SURFACE_PDU_1` or inside the AVC444 and AVC444v2 structures. The section 3.3.8.3 page has no text in the
store (`primarysource openspecs sync` was the tool's own hint); the colour conversion in 3.3.8.3.1 is **not read**.

What is readable of the base standard: **nothing.** `D:\reference\itu\corpus` has no `H.*` file, `iso_search` returns only
MPEG-1 and MPEG-2 conformance documents, and the `itu_*` tools "know only the X.68x/X.690 family" (`AGENTS.md`). The
Microsoft text cites `[ITU-H.264-201201]` and MS-RDPECAM cites a 2017-04 edition. The decoder cannot be built until the
owner puts the pinned H.264 PDF under `D:\reference\itu\corpus` (and ideally the matching edition's errata). That is a
genuine owner action, not a decision.

Scope when it can be built, as a sibling and not a module of `rdpkit` (a baseline, main and high profile intra and inter
decoder is large and has no RDP content): Annex B parsing, SPS and PPS, slice headers, CAVLC and CABAC entropy decoding,
intra and inter prediction, the inverse transform and deblocking, DPB handling only as far as the server's low-delay
streams need (to be read from the MS-RDPEGFX text; **unverified**), and the 4:4:4 recombination of AVC444 from two
4:2:0 streams (MS-RDPEGFX 2.2.4.5, **not read**). Test vectors: the H.264 conformance bitstreams are not in the
portfolio; the sources would be the JVT conformance suite named in the standard, fetched by the owner. Without them the
only evidence would be bitstreams from a lab server. Proposed name **`avcwire`**, unchecked for clashes; it does not
displace an existing project because `projecthub query h264` returns no rows.

## 7. Ordering

Dependencies drive the order; none of this is scheduled, and `PORTFOLIO.md` sequencing stays the owner's.

1. **Decide the policy questions in section 8** (A, B or C; what may supply primitives in Rust). Every later wave
   depends on them.
2. **Primitives (if B).** SHA-2 family, HMAC, HKDF, then AES (constant time) with GCM, then ChaCha20-Poly1305, X25519, P-256,
   P-384, ECDSA verify, RSA verify paddings. Vectors from the NIST and RFC files above. Moves `rdpkit`'s existing code last.
3. **TLS record layer and TLS 1.2 client** on those primitives, then TLS 1.3 client for TCP, as one sibling. Trust stays
   with the caller's authenticator; the pattern is `X509Trust`. A loopback server role is a later row.
4. **DTLS 1.2** on the same crate or a sibling, then the `MS-RDPEUDP` secure payload wiring in `rdpkit` (that wiring is
   a codec task and can start with the header once MS-RDPEUDP is read). `srtpkit` and `syslogkit` gain a path if they
   are ever ported.
5. **H.264** in parallel with 2 to 4, after the PDF is in the corpus; it shares nothing with them.

In every step the live-peer check is the lab runner; no step may claim interoperability from a hand-built vector.

## 8. Open questions for the owner

1. **Rust primitives.** The relayed direction is "no third-party dependency, ever", while `PORTFOLIO.md` section 9
   item 15 (2026-11-13) lets the Python side use `cryptography` for RSA, AES, ECDSA, X25519, ChaCha20-Poly1305 and HKDF.
   Rust has no such sanctioned source. Is item 15 unchanged for Python and superseded for Rust (so the primitives are
   written in-house in Rust), or does the new direction replace item 15 too (so `tlswire` and `quicmux` would also drop
   `cryptography`)? This note plans the first reading.
2. **A, B or C** in section 3. Option B is the only one that satisfies "native, no third-party, TLS 1.2 to a real
   server", and the portfolio's earlier "declined" row concerned the trust model; is the trust model in a Rust engine
   (the caller's authenticator) accepted on the same terms as the QUIC exception?
3. **RSA key exchange in TLS 1.2.** RFC 10015 deprecates it; an old server may offer nothing else. Refuse (the RFC's
   position), or allow behind an explicit caller flag with a loud type name, as `AcceptUnverified` is allowed today?
4. **DTLS version for MS-RDPEMT.** The Microsoft text cites DTLS 1.0 (RFC 4347); the RFC series has retired it. Is the
   target DTLS 1.2 only, with 1.0 never implemented, or is 1.0 needed for old servers? Needs a live peer to settle.
5. **The H.264 and CAVP sources.** Please place the H.264 edition and the JVT conformance suite, and, if wanted, the NIST
   CAVP vector files, under `D:\reference`. Until then neither can be read.
6. **Names.** `cryptokit` and `avcwire` are proposals only and unchecked; confirm or replace after `projecthub shells
   names` is run by the owner or a coordinator.
