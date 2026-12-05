# Notes: Standard RDP Security (`src/security.rs`, `tests/security.rs`)

Read on 2026-12-02 through `openspecs_read` (MS-RDPBCGR) and `rfc_read` / `rfc_grep` (RFCs). No specification text is held here.

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-RDPBCGR 5.3.4, 5.3.4.1 | read | Randoms are 32 octets; the client random is a little-endian integer, `c = r^e mod n`, copied into a zeroed buffer of `bitlen/8 + 8` octets |
| 5.3.5, 5.3.5.1 | read | Pre-master, master and session key blob via `SaltedHash`, `FinalHash`; Table 1 salts for 40 and 56 bits; which half of the blob is whose key |
| 5.3.5.2 | read | FIPS: SHA-1 of the last/first 128 bits of the randoms, 168 to 192 bit expansion, odd parity, the HMAC key. Example of the expansion (first five octets) |
| 5.3.6, 5.3.6.1, 5.3.6.1.1 | read | Level/method table; MAC over the plaintext; salted MAC adds `EncryptionCount` (LE32) |
| 5.3.6.2 | read | FIPS: fixed 3DES IV, `HMAC(HMACKey, Data + EncryptionCount)`, padding to 8 octets and `padlen` in the header. The padding byte value and the `padlen` of an already-aligned payload are NOT stated |
| 5.3.7, 5.3.7.1, 5.3.7.2 | read | Update after 4,096 packets from initial and current key; no update under FIPS |
| 5.3.8 | read | Header present in all packets when encryption is in force; no header otherwise except Client Info and licensing |
| 2.2.1.4.3, 2.2.1.4.3.1, 2.2.1.4.3.1.1, 2.2.1.4.3.1.1.1 | read | Server Security Data, `dwVersion` (31-bit version, `t` bit), proprietary certificate, `RSA_PUBLIC_KEY` and its MUST-level length relations |
| 5.3.3.1, 5.3.3.1.1, 5.3.3.1.2, 5.3.3.1.3 | read | The Terminal Services signing key (n, d, e), the 63-octet signing block, verification |
| 5.3.3.2 (X.509 chains) | not read | Handled through `X509Trust` (`session.md`, `x509.md`) |
| 5.3.3.1.1 (signing modulus) | read | The Terminal Services signing key is Microsoft-published text embedded as data in the crate and the tests; it falls under owner decision D5 (patent and licence status of the Open Specifications, `ROADMAP.md`), which is not decided |
| 5.3.1, 5.3.2, 5.3.2.1 (levels, negotiation, failures) | not read | The caller passes the negotiated method; levels are not interpreted here |
| 5.4 (Enhanced RDP Security) | not read | Out of scope: TLS and CredSSP carry their own protection |
| 4.1.4, 4.1.9, 4.1.10, 4.8, 4.9 | read | See Vectors |
| RFC 3174 (5, 7.2, 7.3), RFC 2202 (3), RFC 6229 (2) | read | SHA-1 constants and test vectors, HMAC-SHA1 vectors, RC4 vector |
| FIPS 46-3 (IP, IP-1, E, P, S1 to S8, PC-1, PC-2, shift schedule, TDEA definition), SP 800-20 Tables A.1 to A.4 | read | Tables extracted by script from `D:\reference\nist\corpus` (see "Triple DES and the FIPS packet path"); SP 800-67 was not read |

## Triple DES search (2026-12-02, second attempt)

Superseded the same day: FIPS 46-3 and SP 800-20 became available and the work is below. What the second attempt found, kept as history:

FIPS stayed blocked then. Searched:

- `nist_search` and `nist_info` (FIPS 46-3): both returned `Error executing tool`.
- `D:\reference\nist\corpus`: holds FIPS 140-3, 180-4, 186-5, 197, 198-1, 199-205, SP 800-38A and many other SP 800
  documents, but no FIPS 46 and no SP 800-67 or SP 800-20. SP 800-175B and SP 800-131A mention TDEA in prose only;
  none prints the permutation or S-box tables.
- `D:\reference\rfc\mirror`: grep for the first row of the initial permutation and of S1 found no RFC that prints
  them. The 0123456789ABCDEF string matches are unrelated text.
- Whole of `D:\reference`: the only file with the S-box rows is `smatrix.h` in the ISO/IEC TR 13818-5 electronic
  inserts (IPMPTool_DES), a third-party C++ implementation. It is not a specification and carries no known-answer
  vectors, so it was not used (AGENTS.md invariant 4; a table with no independent vector cannot be checked).

Nothing was implemented and nothing was typed from memory. To unblock: fetch FIPS 46-3 (or SP 800-67 and SP 800-20)
into `D:\reference\nist\corpus`, or repair the `nist_*` tools.

## Triple DES and the FIPS packet path (2026-12-02, third attempt)

**Route.** The `nist_*` MCP tools of the session were stale: `nist_search` returned `Error executing tool` even with its
schema loaded. The documents were read from `D:\reference\nist\corpus`, where `fips46.txt`, `fips46-1` to `fips46-3`, `sp800-20.txt`,
`sp800-67` and `sp800-67r1`/`r2` now exist (`.pdf` and `.txt`). Cited here by the document and section: FIPS 46-3 "Enciphering" (IP, IP-1),
"The Cipher Function f" (E, S1, P), Appendix 1 (S1 to S8, P, PC-1, PC-2, the left-shift table), the TDEA section
(`O = EK3(DK2(EK1(I)))`), and SP 800-20 Appendix A Tables A.1 to A.4.

**Extraction.** The `.txt` of FIPS 46-3 has columns that its layout mode interleaves (an S-box row broken in the
middle, `07` for `0 7`), so the tables were taken from `pdftotext -raw fips46-3.pdf`, which prints each row on one line. A script
(`tools/provenance/fips46_3_des_tables.py`, with `sp800_20_kat_tables.py` for the known answers) parsed each table and checked its shape before emitting the Rust
constants: IP, IP-1, P and PC-1 are permutations of their ranges, PC-2 has 48 distinct entries, every row of every S-box is a
permutation of 0 to 15, and IP-1 is the inverse of IP. Nothing was typed. The shape checks are not a proof; the known-answer
tests are: all 171 vectors of SP 800-20 A.1 (64, variable plaintext), A.2 (56, variable key), A.3 (32, permutation operation) and
A.4 (19, substitution table) pass on both single DES and TDEA with K1 = K2 = K3 (the document says "Tables A.1 through A.4 were
used with single DES. They will work with the triple DES Validation Modes that are backwards compatible"), and decryption
inverts them. A broken S-box entry makes four of those tests fail and a broken padlen rule two packet tests (done once, then
reverted). The A.4 table is single-DES style (key, plaintext, ciphertext per row) and is checked as TDEA encrypt and single-DES
decrypt. SP 800-20's other tables (A.5 to A.12, the interleaved and pipelined modes, the Monte Carlo test) are not used. TCBC is
checked against A.1's heading "PLAINTEXT or IV (depending on mode)": a zero plaintext under the IV of a row gives that row's
ciphertext. Chaining beyond one block is checked against `encrypt_block` composed by hand, not against a published vector.

**The packet path (5.3.6.2).** Built: signature `First64Bits(HMAC-SHA1(HMACKey, Data + EncryptionCount))`, padding, Triple DES in CBC
under the fixed IV `12 34 56 78 90 AB CD EF`, the 16-octet FIPS header (`length` 0x0010, `version` 1, `padlen`, signature), with the
keys of 5.3.5.2. No key update (5.3.7). The specification has no FIPS dump, so the packet tests recompute the expected octets from
the pieces (`derive_fips_keys`, `fips_signature`, `TripleDes`) and pin the structure, not a published vector. Readings where the text is
silent. **Settled by a Windows Server 2025 on 2026-12-05 (`docs/notes/live-std-security.md`): the IV reading below was wrong, the
padding reading is half right, the count and the signature input were right.** The bullets keep the original readings, each
marked:

- The padding octet is zero, and a payload that is already a multiple of 8 gets no padding (`padlen` 0). The text says only that
  the data "is padded to be a multiple of the block size" and that `padlen` counts the bytes appended. **Live:** zero for 1 to 7
  octets (seen); for an aligned payload the server sent `padlen` 8 (a full block, values not constant) and accepts our 0 and our 8.
  Receipt now accepts 0 to 8; this side still sends 0.
- The IV is configured "prior to performing an encryption or decryption operation", read as: restarted for every packet, so equal
  payloads give equal ciphertext and only the count tells packets apart. Chaining across packets is the alternative reading.
  **Live: wrong. The server chains** (the last ciphertext block of a packet is the IV of the next in that direction), and it
  accepts our chained packets. Fixed in `SecurityContext` (`send_iv`, `recv_iv`).
- `EncryptionCount` is the number of packets already sent (or received) in that direction, so the first packet has 0, as for the
  salted non-FIPS MAC; every packet counts. The `SaltedCountMode` choice does not apply under FIPS. **Live: confirmed** (the licensing PDU is count 0, the
  next packet count 1, and the licensing PDU counts).
- The signature is over the unpadded data. **Live: confirmed** (also for the aligned `padlen` 8 packet). `SEC_SECURE_CHECKSUM` is not set by `protect` under FIPS (the header has no use for it).
- On receipt `version` is not checked (the text says SHOULD), `padlen` above 8 (was 7 before the live run) or above the data length is refused, and the
  ciphertext must be a whole number of blocks. A packet that fails any check, including the signature, changes nothing in the context
  (the count does not advance), unlike the non-FIPS path where the RC4 stream has already moved.
- FIPS pairs with level 4 only in the session (5.3.6 pairs level 4 with FIPS; a FIPS method at another level is refused as this
  crate's reading).
- Fast path: the header carries `fipsInformation` (`length`, `version`, `padlen`) and `dataSignature`; the events are padded to a
  multiple of 8 and encrypted as in the slow path, the optional `numEvents` octet stays in the clear. 2.2.8.1.2.1 (as cited by `fastpath.rs`) fixes the
  header fields; that the MAC and padding are those of 5.3.6.2 is the reading. The redirection PDU under FIPS is read in the FIPS
  header form.

## What is built

RSA public/private raw operation (Montgomery, 32-bit limbs, 512 to 2048-bit moduli), `RsaPublicKey::from_blob`,
`ProprietaryCertificate::parse` and `verify_signature`, `encrypt_client_random` / `decrypt_client_random`,
`SecurityExchange` construction, SHA-1, HMAC-SHA1, `derive_session_keys`, `SecurityContext`
(`protect` / `unprotect`, RC4, plain and salted MAC, key update every 4,096 packets), `derive_fips_keys`,
`expand_fips_key`, `fips_signature`, `Des`, `TripleDes` (with CBC) and the FIPS packet path in `SecurityContext`. MD5 and RC4 are
reused from `credssp::crypto`.

## Not built

- Triple DES keying options 2 and 3 as separate types (a 24-octet key with repeated parts gives them), and any DES mode other than CBC.
  DES here is bitwise and table driven: it is not constant time and is meant for this protocol's packets only.
- X.509 certificate chains (`CERT_CHAIN_VERSION_2`), signing a certificate (the TS private key is not held; the
  signing block is built by `certificate_signing_block`).
- Fast-path framing of encrypted packets: the client session (`session.rs`) and the server session lift the MAC out of the security header
  into the fast-path header, in the non-FIPS and the FIPS form; the server's output side is `OutputPdu::protect` in `fastpath.rs`, also
  used by `FastPathBuilder::build_sealed` (see `update-server.md`).
- A random number generator; the caller supplies the client random.
- Hardened (blinded, CRT) big-integer arithmetic; see the third review round below.

## Vectors

SPEC (the specification's own data):

- 4.1.4: a real proprietary certificate (184 octets) with a real signature. `verify_signature` accepts it with the
  5.3.3.1.1 key, which exercises RSA, MD5 and the signing-block layout on data nobody here made. Flipping one bit of the
  modulus, of the signature or of the `t` bit makes it fail.
- 4.1.9: the Security Exchange dump decodes, its ciphertext has the certificate's `bitlen/8` octets and is a valid
  residue modulo the certificate's modulus.
- 4.8 and 4.9: the two key pairs. Their printed output is not in the text, so the expected ciphertext and signature
  are DERIVED (below); the round trips are real.
- 5.3.5.2: the first five octets of the 168 to 192 bit expansion example.
- RFC 3174 (four vectors including one million `a`), RFC 2202 (four HMAC-SHA1 cases), RFC 6229 (RC4, key
  0x0102030405 at offset 0).

DERIVED: session keys for 128/56/40 bits, the first packet and the 4,097th packet (after the key update), plain and
salted, for client-to-server traffic with the 4.8 client random and the 4.1.4 server random. Computed by a
separate Python implementation of the same formulas (`hashlib`, `pow`). It is the same reading of the text, so it
catches coding errors, not misreadings.

**The 4.1.10 ciphertext cannot be used as a decryption vector.** The specification prints no client random or key
for it. 4.1.9 gives the client random only encrypted under the key of the 4.1.4 certificate, whose private half is
not published (it is not the 4.8 key; the moduli differ). Only the header is used (`SEC_INFO_PKT | SEC_ENCRYPT`,
non-FIPS header decode). Ciphertext XOR the printed plaintext would give a keystream, but nothing here can be compared
with it without the keys. The session derivation is therefore not checked against any specification-published
session key: that is the open verification gap.

## Decisions and ambiguities (all UNVERIFIED against a server)

- **MAC key length for 40 and 56 bits.** 5.3.5.1 defines `MACKey40` and `MACKey56` as 8 octets (salt plus the last 5 or
  7 octets of the first 64 bits); this code uses exactly that, and the MAC hashes the 8-octet key. Whether a peer
  hashes 16 octets for those methods is not settled by the text read. A mismatch would show only against a real server.
- **EncryptionCount.** 5.3.6.1.1 calls it cumulative; it is kept as a 32-bit wrapping count that is NOT reset by the
  4,096-packet key update, and starts at 0 for the first packet (the text's own example: 42 packets done, next uses 42).
- **When the update happens.** "After 4,096 packets have been sent or received": the key is replaced right after the
  4,096th packet, so the 4,097th uses the new one. Same for each direction independently.
- **Salted MAC selection.** The sender's `SEC_SECURE_CHECKSUM` flag decides per packet (5.3.6.1.1 says the flag
  indicates it); `set_salted_mac` is the sender-side switch that the General Capability Set decides.
- **Which key is whose.** Client encrypt = third 128 bits through `FinalHash`, client decrypt = second, as written in
  5.3.5.1; the server is the mirror.
- **`t` bit of `dwVersion`.** Taken as bit 31: the 4.1.4 dump shows 01 00 00 00 for `CERT_CHAIN_VERSION_1`, so the
  version occupies the low 31 bits. The bit order of the diagram is not described in the text read.
- **Public key checks.** `bitlen` must be 512..=2048 (an implementation limit, the text names none) and a multiple of 8
  so that `bitlen / 8` is exact; `keylen`, `datalen`, zero padding and exact blob size follow the MUSTs. See the third
  review round for what was loosened.
- **Signature blob.** Any non-empty length whose octets past the 64th are zero (the TS key is 512 bits; the 4.1.4 sample
  has 72). A proprietary certificate signed by another key is rejected by `verify_signature`; no policy is applied
  beyond that.
- A failed `unprotect` has already advanced the RC4 stream and the counters: the connection is to be dropped. (A packet refused before decryption, by `unprotect_expecting` or by the strict MAC form below, does not advance anything.)

## Review of 2026-12-02, findings C5 and C6

Re-read: MS-RDPBCGR 5.3.6, 5.3.6.1, 5.3.6.1.1, 5.3.8, 2.2.8.1.1.2.1, 2.2.1.12.

- **C6 confirmed.** `unprotect` returns a packet without `SEC_ENCRYPT` as a clear packet: no MAC, no error. That is needed (licensing PDUs have "optional encryption", and at Encryption Level Low only client-to-server traffic is encrypted, 5.3.6), but a caller that does not look at the returned flags lets an attacker strip the bit from a protected PDU and substitute the payload. The contract is now in the rustdoc of `unprotect`. The new `unprotect_expecting(data, EncryptionPolicy)` refuses a clear packet with `Error::Invalid("PDU must be encrypted")` under `Required`, before any state moves. `PduKind::encryption()` maps what the specification states: Client Info (`SEC_INFO_PKT`, "MUST also be encrypted", 2.2.8.1.1.2.1), Standard Security Redirection (`SEC_REDIRECTION_PKT`, "the PDU is encrypted") and client-to-server data (5.3.6) are `Required`; licensing PDUs (5.3.6, 2.2.1.12) are `Optional`; server-to-client data is `Optional` because it depends on the Encryption Level, which this context does not hold (pass `Required` yourself at level 2 and above). The Security Exchange PDU is sent before any key exists and never goes through a context. Message-channel PDUs (heartbeat, auto-detect, multitransport): the pages read do not say whether they must be encrypted, so there is no `PduKind` for them. Test: `c6_stripped_sec_encrypt_is_refused_when_encryption_is_required`.
- **Salted MAC.** 5.3.6.1.1 says the use of the salted MAC "is dictated by capability flags in the General Capability Set" and "indicated by the presence of the SEC_SECURE_CHECKSUM flag". Receiving still follows the packet flag by default (no behaviour change). `set_strict_mac_form(true)` makes the receiver follow `set_salted_mac` instead: a packet whose flag differs from the configured choice is refused before the RC4 stream or the counters move. Off by default because whether peers set the flag on every packet once the capability is agreed is unverified. A flipped flag could not make a forged packet verify (the MAC key is secret and the two forms hash different inputs); the strict form closes the leftover room for a peer that omits the flag. Test: `c6_strict_mac_form_follows_set_salted_mac`.
- **C5 confirmed, fixed where practical.** The concatenations for the salted hash, the MAC and the key update, the SHA-1 padded copy and word schedule, intermediate digests and the RSA limb vectors (each replaced accumulator, the base and the result) are overwritten with the same best-effort `Wiped` buffer as `credssp.rs` (see `docs/notes/credssp.md`). No behaviour changed; the vectors above pass untouched. Not observable from safe code, so no test beyond the existing vectors.

## Second review round, findings F1 and F2 (2026-12-02)

- **F1 confirmed and fixed.** MS-RDPBCGR 2.2.8.1.1.2.1 says `SEC_REDIRECTION_PKT` "indicates that the packet is a Standard
  Security Server Redirection PDU ... and that the PDU is encrypted", and 2.2.13.2.1 requires the non-FIPS header for the
  non-FIPS methods. The 4.5 dump has the flags 0x0C00 (`SEC_REDIRECTION_PKT | SEC_SECURE_CHECKSUM`, no `SEC_ENCRYPT`), a
  12-octet header and an encrypted body. `SecurityContext::unprotect_expecting` (and so `unprotect`) therefore reads a packet
  with `SEC_REDIRECTION_PKT` in the encrypted non-FIPS form whether or not `SEC_ENCRYPT` is set; the MAC is still verified. The
  dump cannot be decrypted here (no key is published), so the test builds the same shape with a protected packet whose
  `SEC_ENCRYPT` bit is cleared. `SEC_INFO_PKT` ("MUST also be encrypted") binds the sender and does not change how a receiver
  reads the header, so it is not treated this way; `PduKind::ClientInfo` already maps it to `Required`.
- **F2 open, mode added.** `SecurityContext::set_salted_count_mode(SaltedCountMode::Cumulative | SaltedOnly)`. 5.3.6.1.1 calls
  `EncryptionCount` cumulative but does not say whether packets sent with the plain MAC are counted. The default is the
  existing behaviour (every packet, `Cumulative`); `SaltedOnly` counts only salted packets. Both directions use the mode, and
  both counters are kept at all times, so the mode can be switched before the first packet of a trial against a real server.
  Not settled: only a real Windows server, which sends salted MACs from some packet on, can show which count it uses.
  Tests: `f2_salted_count_mode_cumulative_and_salted_only` (each mode against `mac_signature` with the count it names, and a
  peer in the other mode fails at the first salted packet that follows plain ones).

## Third review round, big-integer arithmetic and certificate strictness (2026-12-02)

Re-read: MS-RDPBCGR 2.2.1.4.3.1, 2.2.1.4.3.1.1, 2.2.1.4.3.1.1.1, 5.3.3.1, 5.3.3.1.2, 5.3.3.1.3.

- **(1) confirmed, fixed.** `Montgomery::pow` branched on every exponent bit and `mul`'s last step used an early-exit
  comparison. Now: `mul_into` always computes `t - n` and selects with a mask (the top limb and the borrow decide), with
  one scratch buffer and no allocation per product; `limbs_ge` no longer exits early; a private exponent (`exp_secret`)
  runs in fixed 4-bit windows with a masked scan of the whole 16-entry table, so branches and addresses depend only on
  the exponent's length; the public exponent of `RsaPublicKey::public_op` is not secret and keeps plain
  square-and-multiply (the base, which is secret there, never steers a branch). The table, accumulator, scratch and
  the selected entry are overwritten; the two top limbs that `mul` used to truncate live in the scratch and are wiped
  with it. Results are unchanged: the 4.8 and 4.9 vectors, the earlier differential tests and the new ones below pass.
  Cost, release build on the development machine: a 2048-bit private operation with a full-length exponent 13.0 ms
  (15.6 ms before), a 2048-bit public operation with e = 65537 0.30 ms, 512-bit 0.019 ms. Tests:
  `rsa_private_op_matches_independent_python_pow` (embedded values from Python `pow`, re-derivation in `tools/provenance/rsa_private_op_python_pow.py`), `both_exponent_paths_agree_with_a_schoolbook_reference` (shift-and-add reference written in the test),
  `reduction_edges_survive_the_branch_free_final_subtraction`. Breaking the select (dropping the top-limb term) failed
  five tests. **Still not hardened:** no blinding, no CRT, no measurement on hardware, the compiler may turn a mask into
  a branch on some target, and the operand-below-modulus check reports its outcome. The client only needs the public
  operation; a server must not treat `RsaPrivateKey` as side-channel safe.
- **(2) confirmed, fixed.** `decrypt_client_random` returned three different errors. Every failure now returns
  `Error::Invalid("client random")` (wrong length, padding, operand not below the modulus, plaintext wider than 32
  octets); the padding and the plaintext tail are folded with OR instead of `any`. That a wide plaintext is refused at
  all is one bit the format forces. Test: `decrypt_client_random_refuses_everything_with_one_error`.
- **(3) partly confirmed.** The text of 2.2.1.4.3.1.1.1 fixes `keylen = bitlen/8 + 8`, `datalen = bitlen/8 - 1`, the
  8 octets of zero padding and magic; it requires no multiple of 32, no non-zero top octet. 2.2.1.4.3.1.1 gives the
  signature blob only a type and a length (5.3.3.1.2/3: an integer made with a 64-octet key), not 72 octets. Loosened:
  the modulus may have any length from 64 to 256 octets (bit length a multiple of 8, since `bitlen/8` must be exact; a
  520-bit key works, the arithmetic pads to whole limbs internally), a zero top octet is accepted (only a modulus of 1
  or an even one is refused: Montgomery needs an odd modulus), and a signature blob may be 64 octets, 72 or any length
  with zero octets past the 64th. The 512 to 2048 bit range stays as a documented implementation limit. Not loosened: a
  `bitlen` that is not a multiple of 8 (the text divides by 8 without saying how to round). **`dwVersion` and the `t`
  bit:** 2.2.1.4.3.1 defines `dwVersion` as 31 bits of version plus `t`; 2.2.1.4.3.1.1 says the same field "MUST be set
  to" 0x00000001. The two statements disagree for a temporary certificate; the parser follows the first (a client should
  accept what a server sends), reports `temporary`, and the signature covers the raw field. Tests:
  `signature_blob_of_64_octets_is_accepted_and_verifies`, `key_blob_bit_length_need_only_be_a_multiple_of_8`,
  `dw_version_t_bit_is_kept`. Assertion changed: `rsa_refuses_bad_moduli_and_operands` used to require that a zero top
  octet is refused; it now requires it to be accepted and a modulus of 1 refused.

## Fifth review, findings I6 and I7 (2026-12-02)

- **Even public exponents (I6), confirmed, fixed.** `RsaPublicKey::new` refuses every even exponent (it already refused
  below 3). RFC 8017 3.1 (read) requires `GCD(e, lambda(n)) = 1` for a valid key and `lambda(n)` of a product of odd primes is
  even, so a valid `e` is odd; the RFC does not say "odd", so this is derived from that sentence. The bound `e <= n - 1`
  cannot fail for a 32-bit exponent and a modulus of 512 bits or more. A 512-bit modulus stays accepted (an implementation
  range, not a safety statement; the minimum is `x509::ValidationOptions::min_rsa_bits`). Test:
  `rsa_public_exponents_must_be_odd`. Existing tests: none changed (the existing exponents in `tests/security.rs` and
  `tests/robustness.rs` are all odd or below 3).
- **Packet counter (I7), confirmed, fixed.** `Stream::used` is never reset under FIPS (there is no key update, MS-RDPBCGR
  5.3.7) and was incremented with `+=`, which panics in a debug build after 2^32 packets. It now saturates at `u32::MAX`; it is
  not consulted under FIPS, so nothing else changes. `total` and `salted_total` already wrapped. The test is a unit test in
  `src/security.rs` (`fips_packet_counter_saturates`) because `Stream` is private and 2^32 packets cannot be sent.
