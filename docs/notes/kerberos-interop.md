# Notes: Kerberos interoperability of the CredSSP client (`CredSsp::with_kerberos`, `GssContext`)

A research note, dated 2026-12-02. It re-reads the specifications against the Kerberos CredSSP path of `src/credssp.rs`
and `src/kerberos.rs` (the findings G1 to G7 of `docs/notes/review-2026-12-02.md`, `docs/notes/kerberos.md`,
`docs/notes/credssp.md`) and says, per concern, what the specifications fix, what the crate does, and what only a
Windows KDC and a Windows acceptor can settle. **No code was changed and nothing here was run against a real peer.**
No specification text is held here; everything is cited by reference.

## Sources and how they were read

| Source | Status | Notes |
| --- | --- | --- |
| MS-KILE 1.7, 2.2.1 to 2.2.10, 3.1.1.2, 3.1.1.7, 3.1.5.1 to 3.1.5.11, 3.2.1, 3.2.4.2, 3.2.5.1 to 3.2.5.8, 3.3.5.1 to 3.3.5.7, 3.4.1, 3.4.4, 3.4.5 to 3.4.5.7, 4.1 to 4.5, 5.1.2, section 6 notes 4, 5, 27 to 30, 35, 38, 43, 44, 80 to 85 | read | from `D:\reference\openspecs\sections.sqlite` (read-only). The `openspecs_*` MCP tools answered "not downloaded" for every page in this session, so they are stale; the database has the text |
| MS-SPNG 1.3.2, 1.3.3, 2.2.1, 2.2.2, 3.1.5.1, 3.1.5.2, 3.2.5, 3.3.5, 3.3.5.1, section 6 notes 5 to 11 | read | same database |
| MS-CSSP 1.3, 1.4, 1.7, 2.2.1, 3.1.5 (all steps), 5.1 | read | same database. A keyword search of every MS-CSSP page for `TERMSRV`, `SPN` and `channel bindings` found nothing; the word "channel" there means the TLS channel |
| MS-RDPBCGR 5.4.5.2 and a corpus-wide search for `TERMSRV`, `service principal`, `RestrictedKrbHost`, `sPNMappings` | read | the only SPN statements in the corpus are in MS-KILE 3.1.5.11, 3.2.4.2, 4.1 and 5.1.2 (generic). The `TermSrvBindSecure` example in MS-TSTS 4.3 is RPC, not CredSSP |
| RFC 4120 3.1.5, 3.2.2 to 3.2.5, 5.2.7.2 to 5.2.7.5, 5.5.1, 5.5.2, 5.9.1, 6.2.1, 7.5.1, 7.5.2, 7.5.9 | read (mirror text) | `rfc_read` raised an unspecified error for every call in this session; the text under `D:\reference\rfc\mirror\rfc` was read instead |
| RFC 4121 2, 4.1, 4.1.1, 4.1.1.1, 4.1.1.2, 4.2.1 to 4.2.6.2 | read (mirror text) | |
| RFC 1964 1.1.1, 1.2.1.2 and the AP-REP paragraph of 1.1 | read (mirror text) | for the sequence-number origin |
| RFC 4757 3, 7.1 to 7.3 and the 8 verified errata (the 2 rejected ones were not opened) | read (mirror text; errata from `rfclib.db`, read-only) | `rfc_errata` failed ("cannot import name 'errata'"); the `errata` table of `D:\reference\rfc\rfclib.db` has the verified rows 1372, 1646, 1647, 1651, 1674, 1675, 2562, 2628 |
| RFC 4178 4.2.2, 5, Appendix C | read (mirror text) | |
| RFC 6806 3, 6, 7, 8, 9, 11, Appendix A | read (mirror text) | |
| RFC 3961 (errata only), RFC 3962 (the four-octet `s2kparams` sentence), RFC 5929 4 | read in part | enough to cite; no new cryptographic fact was needed beyond `docs/notes/kerberos.md` |
| MS-NEGOEX, MS-KKDCP, MS-PAC, MS-PKCA | present in the database, **not read** | out of scope except the one-line cross references below |
| Any third-party implementation | not read | AGENTS.md rule 4. Where a statement below is marked "recalled" it is a memory of how other software behaves, is not a source, and must be treated as a hypothesis for the capture plan |

Scratch scripts that produced the verified vectors live outside the repository (`D:\temp\kx`); the vectors are inlined
below so an implementer does not need them.

## 1. Test vectors found (new, for later implementation)

### V1. MS-KILE 4.4, AES128 key creation: independently reproduced

The page gives a password of 240 octets of `ff` read as UTF-16LE (120 code units U+FFFF), converted to UTF-8, the salt
`DOMAIN.COMhostclient.domain.com` (the computer-account form of 3.1.1.2), an iteration count printed as eight octets
`00 00 00 00 00 00 03 e8`, and two outputs. Reproduced with a stand-alone Python PBKDF2 and an own AES implementation
(first checked against the FIPS 197 C.1 and C.3 block vectors and the RFC 3961 n-fold vectors):

- UTF-8 password: 120 times `ef bf bf` (360 octets).
- `PBKDF2-HMAC-SHA1(password, salt, 1000, 16)` = `c7 73 0d aa 23 52 1b c1 6a b8 3c be e3 b3 7f 41` (the page's "random2key" line).
- `DK(that, "kerberos")` = `b8 2e e1 22 53 1c 2d 94 82 1a c7 55 bc cb 58 79` (the page's final key).

Use: a `string_to_key` test for etype 17 with `s2kparams` `00 00 03 e8` (RFC 3962 4 says the parameter is four octets,
so the eight-octet print is a documentation oddity; the low four octets are the count) and the password
`"\u{FFFF}"` repeated 120 times (a valid Rust `char`). `src/kerberos.rs` and `tests/` do not contain this vector today
(searched for the output octets). It is the only specification vector in this area for a non-default iteration count, and it
exercises the 1000 iterations path, UTF-8 of a non-character and a 31-octet salt that is not `realm|name`.

### V2. MS-KILE 4.5, RC4 `GSS_WrapEx`: reproduced, and it settles three RFC 4757 questions

Inputs printed by the page: session key `81 a2 cb 90 af 7f c2 d1 95 54 a1 50 d8 18 53 59`; initiator; confidentiality;
sequence number `60 cb ac d3`; confounder `52 56 f3 fb 63 0c f1 2a`; plaintext `11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff`
(15 octets) plus one pad octet `01`. Printed outputs: data `8e d6 3f 0a c8 38 15 33 5b 72 e2 93 ba e1 f6 60`, and the 45-octet
signature (GSS header with the standard OID, then the token):

    60 3b 06 09 2a 86 48 86 f7 12 01 02 02 02 01 11 00 10 00 ff ff
    e2 9e 8b bc 63 48 e7 40  eb aa 61 92 44 a1 56 a1  3b 5c f6 5e 3c 21 b9 aa
    (SND_SEQ, encrypted)     (SGN_CKSUM)               (confounder, encrypted)

A stand-alone implementation (HMAC-MD5, MD5, RC4, no library) reproduces **all 45 octets and the data** with these
readings of RFC 4757 7.3, each of which is where the RFC text alone fails:

1. The checksum salt for a Wrap token is **13**, not 15 (verified erratum 1372). Salts are little-endian int32.
2. The checksum is `HMAC(Ksign, MD5(le32(13) | header8 | confounder | padded_data))[0..8]`, with `Ksign = HMAC(Kss, "signaturekey\0")`.
   The pseudo-code line `Sgn_Cksum += MD5(data)` therefore means "continue the same MD5 over the data", **not** "append
   a second MD5 output": the literal two-MD5 reading gives `0c f8 a4 90 73 cd 49 09`, which does not match.
3. The confounder and the data are encrypted as one RC4 stream, confounder first (verified erratum 1674). The data key is
   `Kcrypt = HMAC(HMAC(Kss xor 0xF0..., le32(0)), be32(seq))`; the sequence number enters the key derivation **big-endian**
   (the RFC says only `(int32)seq`).
4. `SND_SEQ` is `be32(seq)` followed by `00 00 00 00` for the initiator and `ff ff ff ff` for the acceptor (verified erratum
   1675), encrypted with RC4 under `HMAC(HMAC(Kss, le32(0)), SGN_CKSUM)`.
5. Padding is one octet `01` appended to the data before checksumming and encrypting (the data length 15 became 16).

`GssContext::new` refused RC4 keys when this note was written; RC4 GSS tokens are built now (the vector is the test
`kerberos_rc4_gss_wrap_matches_ms_kile_4_5`, reproduced by `tools/provenance/rc4_gss_wrap_ms_kile_4_5.py`). The sequence number `60 cb ac d3` is also the only specification value showing that a
Windows-style initial per-message sequence number is not small (section 2.1).

### V3. Derived DER (not specification vectors; built by hand, to pin an encoder)

- `AD-IF-RELEVANT` (ad-type 1) holding `AD-AUTH-DATA-AP-OPTIONS` (143) with `KERB_AP_OPTIONS_CBT` (0x4000 as four little-endian
  octets `00 40 00 00`), MS-KILE 3.2.5.8:
  `30 1b a0 03 02 01 01 a1 14 04 12 30 10 30 0e a0 04 02 02 00 8f a1 06 04 04 00 40 00 00`.
  As the authenticator's `[8] authorization-data` field it is `a8 1f 30 1d` followed by those 29 octets.
- `KERB-PA-PAC-REQUEST` with include-pac TRUE (MS-KILE 2.2.3): `30 05 a0 03 01 01 ff`; as a `PA-DATA` of type 128:
  `30 11 a1 04 02 02 00 80 a2 09 04 07 30 05 a0 03 01 01 ff`.
- `KERB-ERROR-DATA` with `data-type` 2 (`KERB_AP_ERR_TYPE_SKEW_RECOVERY`) and no `data-value` (MS-KILE 2.2.2): `30 05 a1 03 02 01 02`.
- The authenticator checksum body for no channel bindings (RFC 4121 4.1.1, 4.1.1.2 (3)): `10 00 00 00`, sixteen zero octets,
  then the flags as little-endian: MUTUAL|SEQUENCE|CONF|INTEG = 0x3a gives `3a 00 00 00`; adding REPLAY gives `3e 00 00 00`.

## 2. Per-concern findings

### 2.1 Initial per-message sequence numbers (authenticator, AP-REP, mechListMIC, first Wrap)

What the specifications say.

- The authenticator `seq-number` is "the initial sequence number for messages from the client to the server"; in the AP-REP
  it is the initial number for messages from the server to the client; the field is a UInt32 that wraps to zero after 2^32 - 1
  (RFC 4120 5.5.1, the `seq-number` paragraph of the Authenticator; RFC 4120 5.5.2 refers to it). RFC 4120 3.2.5 says the client
  retains the AP-REP sequence number and subkey. RFC 4120 3.2.3 says the server saves the authenticator's number.
- RFC 4121 4.1.1 makes the sequence number and checksum **mandatory** in the authenticator. RFC 1964 1.1 (the AP-REP
  paragraph) says the AP-REP sequence number "shall be included"; RFC 4121 does not repeat that for the AP-REP.
- RFC 4121 4.2.1: per-message tokens carry a 64-bit big-endian number, incremented by one after each `GSS_GetMIC` or `GSS_Wrap`
  token is sent. **No RFC and no MS-* page says in so many words that the first per-message number equals the authenticator or AP-REP
  number.** It follows from the RFC 4120 wording ("messages from client to server"; "application specific messages") and is
  what this crate does. The 32-bit field against the 64-bit token field (zero-extension, and what happens at 2^32) is not
  stated anywhere read.
- MS-KILE is silent on both points. MS-KILE 4.5 (V2) uses a sequence number `60 cb ac d3`, so an arbitrary 32-bit start is expected.
- MS-SPNG 3.3.5.1 and 3.2.5.1 restore the RC4 handle after the `mechListMIC` **for NTLM only**. There is no Kerberos
  counterpart, so the MIC token consumes one sequence number (RFC 4121 4.2.1) and the first Wrap follows it. That is the reading
  the crate implements (`credssp.md`): client MIC = authenticator number, `pubKeyAuth` = +1, `authInfo` = +2; acceptor MIC =
  AP-REP number, `pubKeyAuth` reply = +1; with no MIC exchanged (accept-completed without a MIC) the wraps start at the base numbers.

What the crate does. `GssContext` requires exactly the next number (`check_recv`), and `on_ap_rep` fails with "AP-REP sequence
number missing" if the AP-REP has none.

Only a live peer settles: whether the Windows acceptor's first Wrap carries the AP-REP number or one more (that is, whether
a MIC was generated even when none is sent); what it does when the AP-REP omits the number; the 2^32 behaviour. **Cheap
insurance without a peer:** accept whatever number the first acceptor token carries and enforce strict increments afterwards,
and treat a missing AP-REP number as "learn from the first token". This weakens nothing that matters: the tokens are inside
TLS and integrity-protected under a direction-flagged key; the sequence number is only replay detection.

### 2.2 EC, RRC and the rotation (MS-KILE 3.4.5.4.1)

What the specifications say.

- RFC 4121 4.2.3: with confidentiality EC counts the filler octets; without it EC is the trailing checksum length. 4.2.4: the
  sealed token is `header | encrypt(data | filler | header-copy)`, the copy has RRC zero and keeps EC; unsealed it is
  `header | data | checksum` with EC and RRC taken as zero for the checksum input. 4.2.5: the body after the 16-octet header is
  rotated **right by RRC**, "the receiver MUST be able to interpret all possible rotation count values", including values
  above the token length (the crate does `rrc % len`).
- MS-KILE 3.4.5.4.1 (AES-SHA1 case): EC must not be zero and the sender should use one block (16); the RRC field is 12 without
  encryption and 28 with it; and "the trailing meta-data H1 is rotated by RRC+EC bytes, which is different from RRC alone".
  MS-KILE 4.3 (the four-buffer figure, which has no octets) lists the order "build, sign, encrypt, **right rotation by (EC+RRC)
  count**, split", and describes the signature buffer as `clearhdr + padding + enchdr + checksum + confounder`.
- Those two statements disagree with RFC 4121 4.2.5 unless the on-wire `RRC` field is not the full rotation. Two readings are
  self-consistent: (a) RFC 4121: the header field RRC (28) is the rotation; (b) MS-KILE as literally written: the field RRC (28)
  excludes the EC filler and the physical rotation is RRC+EC (44 for the sealed token, which would be filler + encrypted header
  copy + 12-octet HMAC, the three things the 4.3 buffer list names). The unsealed numbers do not obviously fit (b): RRC 12 plus EC 12 is a rotation of 24 over a body of data plus a
  12-octet checksum, which wraps for data shorter than 12 octets; this is one reason the crate chose (a) (`kerberos.md`, review item 1). **For CredSSP the unsealed Wrap is irrelevant**: `pubKeyAuth`
  and `authInfo` are always sealed (MS-CSSP 2.2.1, 3.1.5), and the `mechListMIC` is a MIC token, which has no EC or RRC.
- Whether a receiver must accept both: RFC 4121 4.2.5 obliges any receiver to accept any RRC, and 4.2.3 to follow EC. MS-KILE
  3.4.5.4.1 says the recipient "must follow the EC field" to find the padding. Nothing says a receiver must accept both
  *rotation interpretations*; (b) would be a Windows-specific reading.

What the crate does. Decision of 2026-12-03: the default sender is reading (b), `WrapStyle::MsKileLiteral`: sealed EC 16, field RRC 28,
physical rotation RRC+EC = 44 (unsealed: field 12, rotation 24). Reasons, all from the text read (MS-KILE via `openspecs_read`,
RFC 4121 4.2.5 and 4.2.4 via `rfc_grep` on 2026-12-03; `rfc_read` of those sections errored that day while the corpus was
present, so the paragraphs were taken from the grep line output):
(1) MS-KILE 3.4.5.4.1 says in terms that the trailing meta-data "is rotated by RRC+EC bytes, which is different from RRC alone"; the
sentence has no sense if the field were the whole rotation. (2) MS-KILE 4.3 lists "right rotation by (EC+RRC) count" and the
signature buffer as `clearhdr + padding + enchdr + checksum + confounder`; padding, header copy and checksum are 16 + 16 + 12 = 44
octets, the trailer that comes to the front only under a rotation of RRC+EC, not RRC (28 would leave the filler behind the data).
(3) RFC 4121 4.2.5 defines the field as the rotation and says the sender chooses the count, so the RFC does not forbid 44 so long as the
field says 44; but the field says 28 here, which is where the two documents differ and where MS-KILE, which describes what Windows
builds, is the more specific text. Neither MS-KILE 4.3 (a figure, no octets) nor the 4.5 RC4 example (RC4 has no EC or RRC) contains
an AES token with octets, so **no published vector pins the rotation**; the choice rests on prose. It accepts any EC and any RRC and
tries rotation RRC first and RRC+EC second, the integrity check deciding, so the receiver is independent of the default. The old default,
rotation by the field alone (28), remains as `WrapStyle::MsKile`. Test: `kerberos_gss_wrap_default_rotates_by_rrc_plus_ec`.

**Live-peer question:** whether the Windows acceptor really sends rotation 44 and rejects 28 (or reads either). Only a live peer settles: which of (a) or (b) the Windows acceptor sends and which it can read. Because every sealed token is
integrity-checked, **the receiver can try both rotations (`RRC` and `RRC + EC`, each modulo the body length) and accept the one
that authenticates**, at the price of one extra decryption on the failure path and no loss of security. The sender cannot be
made safe that way; hence the `WrapStyle` knob in section 4 (item 2). The sender candidates, in order of how much they rely on an
unproven reading: EC 0 / RRC 0 (relies only on RFC 4121 4.2.5's rule that a receiver handles any RRC, but breaks MS-KILE's "EC
must not be zero" if Windows enforces it on receipt, which no page says it does); EC 16 / RRC 28 (reading (a), what is built);
EC 16 / physical rotation 44 with the field 28 (reading (b)). The first token a real server sends back reveals its own style
(the 16 header octets are not secret).

### 2.3 Authenticator checksum, flags, `AD-AUTH-DATA-AP-OPTIONS`, channel bindings

What the specifications say.

- Layout and validity: RFC 4121 4.1.1 (type 0x8003, at least 24 octets, `Lgth` 16, `Bnd`, `Flags`; no delegation fields without
  `GSS_C_DELEG_FLAG`; extensions after octet 24 are for acceptors to ignore). RFC 4121 4.1.1.1: a flag for every service that
  will be active MUST be set; undefined flags MUST be clear when sent and are ignored on receipt.
- Which flags a Windows client sets: MS-KILE 3.2.5.2 maps each of the abstract variables Confidentiality, Delegate,
  ExtendedError, Identify, Integrity, MutualAuthentication, ReplayDetect, SequenceDetect to the corresponding GSS flag. It does not say
  which of them the CredSSP caller turns on. Values: `GSS_C_DCE_STYLE` 0x1000, `GSS_C_IDENTIFY_FLAG` 0x2000,
  `GSS_C_EXTENDED_ERROR_FLAG` 0x4000 (RFC 4757 7.1).
- DCE style (MS-KILE 3.4.5.1): the AP-REQ is sent **without** GSS framing, a third leg is added, and `GSS_Wrap` is not supported.
  CredSSP uses the framed token and Wrap, so the DCE flag must stay clear. MS-KILE 3.4.5: when the checksum is missing the
  acceptor treats all flags as clear.
- Extended error (RFC 4757 7.1, MS-KILE 3.2.1 "ExtendedError", 2.2.1, 2.2.2): with the flag set the server may return Windows
  status codes in a KRB-ERROR `e-data` as `KERB-ERROR-DATA` / `KERB-EXT-ERROR`; the client may then resubmit the AP-REQ.
  MS-KILE 3.2.5.8: on `KRB_AP_ERR_SKEW` with `KERB-ERROR-DATA` the client retries the AP-REQ using the time in the KRB-ERROR.
- `AD-AUTH-DATA-AP-OPTIONS` (143) and CBT, MS-KILE 3.2.5.8: when the abstract variable ChannelBinding is TRUE, the client puts
  type 143 with `KERB_AP_OPTIONS_CBT` (0x4000, four octets little-endian) in the **first** `AD-IF-RELEVANT` element of the
  authenticator's authorization data; the element's presence says the client expects the application to supply channel
  bindings "whenever Kerberos authentication takes place over an outer channel such as TLS". `UnverifiedTargetName` adds 0x8000.
  Windows also sends 141 (`KERB_AUTH_DATA_TOKEN_RESTRICTIONS`, inside the first IF-RELEVANT, note 43: not on Vista SP1 to 2008 R2),
  144 (`KERB_AUTH_DATA_CLIENT_TARGET`: the server name with realm, inside the first IF-RELEVANT) and 142
  (`KERB_AUTH_DATA_LOOPBACK`, separate element) for non-`krbtgt` servers. Servers must ignore 141 and 142 unless on the same
  machine (MS-KILE 3.4.5.3) and Windows servers read only the first IF-RELEVANT container (note 85). Acceptor side (3.4.5, 3.4.1,
  notes 80 and 83): if `ApplicationRequiresCBT` is set the server SHOULD return `GSS_S_BAD_BINDINGS` for an AP-REQ whose `Bnd` is all
  zero **and** which lacks the CBT option; RFC 4121 4.1.1.2 lets an acceptor without bindings ignore what the initiator sent.
- What the channel bindings contain for TLS in CredSSP: **nothing in MS-CSSP, MS-KILE, MS-SPNG or MS-RDPBCGR says.** MS-CSSP
  binds the TLS session through `pubKeyAuth` instead (3.1.5 steps 3 to 5), not through GSS channel bindings. The only
  candidate in the corpus for the data is RFC 5929 4 (`tls-server-end-point`: a hash of the server certificate as sent; the
  prefix-and-colon convention is RFC 5056, not read) and its use in CredSSP is unattested. MS-NLMP carries the same hash
  in `MsvAvChannelBindings` (2.2.2.1, 3.1.1.2), also without saying what an RDP client puts there.

What the crate does. `build_ap_req` always sets `authorization_data: None`; `Bnd` is the caller's; `validate` requires
INTEG, CONF, MUTUAL, SEQUENCE and a clear DELEG (`REPLAY`, `IDENTIFY`, `EXTENDED_ERROR` are optional and unvalidated).

Verdict. Sending zero `Bnd` and no type 143 is the interoperable default (any acceptor may ignore bindings; one that requires
them will fail the same way for any client that does not know the data). Do not set DCE. Setting EXTENDED_ERROR is only useful
if the client then decodes `KERB-ERROR-DATA` (section 4, item 8). Whether the Windows CredSSP caller sets REPLAY, adds CBT
data or sets EXTENDED_ERROR is unknowable here.

### 2.4 Mechanism OID, service principal, realm and canonicalization

- OID. The standard OID is `1.2.840.113554.1.2.2`; Windows also knows 1.2.840.48018.1.2.2 (MS-KILE 3.1.1.7). MS-SPNG 3.1.5.2:
  an implementation SHOULD use the standard OID; note 10: Windows offers and accepts both; note 5 (about `NegTokenInit2`): Windows
  prefers the Microsoft form as its optimistic mechanism. MS-SPNG 3.2.5: a server that accepts an optimistic token identified by
  the 48018 OID MUST answer `supportedMech` with that same 48018 OID; MS-SPNG 3.3.5 (note 11): a client SHOULD accept a
  `supportedMech` in a later `NegTokenResp` and ignore it. RFC 4178 Appendix C names the 48018 value as the legacy-Windows
  "incorrect" OID. **The OID inside the GSS framing of the AP-REQ (RFC 4121 4.1) when `mechTypes[0]` is the Microsoft OID is
  not specified**; the crate frames with whichever OID it listed first and accepts either on receipt (`gss_unframe`).
- Service principal. The corpus never mentions `TERMSRV/host` for CredSSP (searched). What it does fix: SPNs are
  `serviceclass/hostname[:port][/servicename]` (MS-KILE 3.1.5.11); applications calling GSS-API directly MUST provide an SPN
  as the target (same section); a KDC looks the name up identically for `NT-PRINCIPAL`, `NT-SRV-HST` and `NT-SRV-INST`
  (MS-KILE 3.3.5.1.1, so the name type is not a Windows interop variable) and for `NT-ENTERPRISE`; an unknown name gives
  `KDC_ERR_S_PRINCIPAL_UNKNOWN`; a service account with no SPN gives `KDC_ERR_MUST_USE_USER2USER` (3.3.5.7); the host part of a
  server name must be lowercase when case-insensitive (RFC 4120 6.2.1) and Windows compares names case-insensitively
  (MS-KILE 3.1.5.7). `RestrictedKrbHost/host` exists (3.1.5.11, 5.1.2) but gives only computer authentication and shares keys
  across services, so it is not a CredSSP default. *Recalled, not a source:* Windows RDP clients use `TERMSRV/<host>`; a
  domain-joined computer account normally carries `TERMSRV/` and `HOST/` SPNs; clients fall back to `HOST/`. Which
  the caller must pass, and whether the host is the typed name or a canonicalized one, is unknowable here and is the caller's
  business (`credssp.md` already says so).
- Realm and canonicalization. MS-KILE 3.2.5.1: the client sets the `canonicalize` option (a non-KILE realm only if
  `RealmCanonicalize` is set); the KDC may canonicalize server principals when it is set (3.3.5.1.2) and returns
  `krbtgt/FQDN` for initial and referral TGTs. RFC 6806 6: names MAY change in an AS reply but MUST NOT change in a TGS reply
  (a referral TGT is the stated exception, section 3 and 8), and clients SHOULD reject an AS server-name change unless
  expected. RFC 6806 7 and 8: client referral is `KDC_ERR_WRONG_REALM` (68; "reserved" in RFC 4120 7.5.9) with the true realm in `crealm`;
  server referral is a cross-realm TGT; limit about 5 hops. The crate has the `canonicalize` bit and skips its name checks when
  it is set, but has had no referral loop or `KDC_ERR_WRONG_REALM` handling until 2026-12-13 (`kerberos.md`). A Windows realm
  is the DNS domain name in upper case (salt rule, MS-KILE 3.1.1.2, uppercase DNS realm).

### 2.5 Ticket and authenticator flags, KDC pre-authentication, `KRB-ERROR` data, RC4

- Flags. MS-KILE 3.2.5.1: the client sets FORWARDABLE in the TGS-REQ only when delegation is wanted, never PROXY or PROXIABLE, and
  forwards a ticket only if the TGT has OK-AS-DELEGATE. 3.3.5.1: the KDC does not set PROXIABLE or FORWARDABLE for accounts that are not
  delegable or are in Protected Users, and sets OK-AS-DELEGATE for trusted-for-delegation services (3.1.5.4). So a client must
  **not require** FORWARDABLE in a reply. CredSSP carries credentials in `TSPasswordCreds`, so Kerberos delegation, OK-AS-DELEGATE
  and `KRB-CRED` do not apply to this client; the crate refuses `GSS_C_DELEG_FLAG` and does not inspect the ticket flags. The
  AS default `FORWARDABLE | RENEWABLE_OK | CANONICALIZE` is harmless; for the service ticket `CANONICALIZE` alone matches
  MS-KILE 3.2.5.1.
- MS-KILE extensions in replies: PA-SUPPORTED-ENCTYPES (165) is returned "in the encrypted part" of AS-REP and TGS-REP
  (3.3.5.6, 3.3.5.7), which is `EncKDCRepPart [12] encrypted-pa-data` (RFC 6806 11 shows `[12] SEQUENCE OF PA-DATA`). This
  resolves the "existence of a `[12]` is unverified" remark in `kerberos.md`: it exists, and the decoder's rule of skipping
  well-formed higher context tags in order already ignores it. The AS-REP etype is the one used in pre-authentication (note 28).
  RFC 6806 11 also defines PA-REQ-ENC-PA-REP (149) and ticket flag `enc-pa-rep` (15), which MS-KILE 3.1.5.1 does not list among
  the types it supports; the crate sends no 149, so nothing is owed.
- Pre-authentication types Windows KDCs know (MS-KILE 3.1.5.1): PA-TGS-REQ 1, PA-ENC-TIMESTAMP 2, PA-ETYPE-INFO 11,
  PA-ETYPE-INFO2 19, PA-PAC-REQUEST 128, PA-PK-AS-REQ 16 and the old forms 14 and 15, PA-SVR-REFERRAL-INFO 20, PA-FX-COOKIE 133,
  PA-FX-FAST 136, PA-FX-ERROR 137, PA-ENCRYPTED-CHALLENGE 138, KERB-KEY-LIST-REQ 161 and REP 162, PA-SUPPORTED-ENCTYPES 165,
  PA-PAC-OPTIONS 167. Unknown types are ignored by KDCs. **PA-FOR-USER is not in MS-KILE** (it belongs to MS-SFU, not in the
  corpus) and is not needed by a client authenticating as itself. The same section says a password client MUST send
  PA-ENC-TIMESTAMP in the *initial* AS-REQ and that a client "can" request a PAC with PA-PAC-REQUEST; 3.2.5.5 says the Windows
  client **always** includes PA-PAC-REQUEST. The crate sends a bare first AS-REQ and pre-authenticates after
  `KDC_ERR_PREAUTH_REQUIRED` (RFC 4120 3.1.1, 5.2.7.4, 5.2.7.5), the standard two-step. The MS-KILE sentence can be read as
  requiring the one-step form; a KDC that answers the bare request with the error and the hints is the RFC 4120 path.
  A PAC is generated by default (3.3.5.3: unless the NA bit or an upstream PAC says not), so omitting PA-PAC-REQUEST does not
  drop it; including it (V3) is free and matches Windows.
- `KDC_ERR_PREAUTH_REQUIRED` and `e-data`. RFC 4120 5.2.7 and 5.9.1: `e-data` is `METHOD-DATA`; the error carries
  PA-ENC-TIMESTAMP plus PA-ETYPE-INFO2 (19) and, for old clients, PA-ETYPE-INFO (11); RFC 4120 3.1.3 says a KDC must use
  ETYPE-INFO2 when the client lists a newer etype. `KERB-ERROR-DATA` (MS-KILE 2.2.2) is a **different** `e-data` shape,
  used for AP-exchange skew recovery by the application server (data-type 2) and for KDC extended errors (data-type 3, a
  `KERB-EXT-ERROR` of NTSTATUS, reserved word, flags 1). `KrbError::etype_info` reads `e-data` as `METHOD-DATA` and is called only for
  error 25, which is right; there is no reader for `KERB-ERROR-DATA`. RFC 4120 5.2.7.5 lets the ETYPE-INFO2 salt carry
  locale characters; MS-KILE 3.1.5.7 says KILE uses UTF-8 and no normalization; the crate keeps the octets.
- Salt and keys. MS-KILE 3.1.1.2: user salt = upper-case DNS realm then the user name; computer salt = upper-case realm, `host`,
  lower-case name without `$`, `.`, lower-case realm (V1 uses the latter). The user name is whatever the account holds, so a
  differently cased typed name gives a wrong salt: always use the KDC's ETYPE-INFO2 salt (the crate does; its fallback is the
  RFC 4120 default, which is wrong for computer accounts).
  **Lockout hazard:** a wrong-key `PA-ENC-TIMESTAMP` gives `KDC_ERR_PREAUTH_FAILED` (24) and a Windows account is *recalled, not read* to count it as a
  bad password attempt toward lockout (no page read says so); the caller must not retry a failed pre-authentication
  with the same secret or with guessed salts.
- RC4-HMAC (etype 23). Key usages follow RFC 4757 3 (list of 15, with `T = 8` for the AS-REP and `T` equal to the usage for
  1, 2, 4 to 7, 10 to 12; `T = 13` for Wrap data and 15 for MIC data). Item 9 (TGS-REP under the authenticator subkey) says `T=8`
  in the RFC text and **verified erratum 2562 says it should be `T=9`** (its status in the local errata table is Verified, not held or rejected). MS-KILE 3.1.5.9 adds only usages 16 and 17 and says nothing on usage 9; MS-KILE 4.5 refers to "RFC4757 and
  corresponding errata" (so the errata apply to Windows too). `Rc4Usage9` defaults to the RFC text (`T=8`), the opposite of the verified
  erratum; the choice only matters when a TGS-REQ carries an authenticator subkey and the TGT or session key is RC4. *Recalled, not a source:*
  other implementations use 9. Because the decryption is integrity-checked, trying one then the other is safe and settles it
  without a peer. MS-KILE 3.1.5.2: AES (17, 18, 19, 20) MUST be supported, RC4 and DES SHOULD be; note 29 points at the 2022
  Windows Kerberos vulnerabilities (CVE-2022-33647 and -33679) as the reason other types SHOULD be rejected; 2.2.7 bit J
  ("AES256-CTS-HMAC-SHA1-96-SK") makes a KDC replace RC4 **session** keys by AES ones. A service ticket may therefore be
  RC4-encrypted while its session key is AES; the AP-REP, `mechListMIC` and Wrap tokens depend on the **session or sub-key**
  type, not the ticket type. Which etype list makes a Windows KDC choose an AES session key for a service that has only an RC4
  key is unknowable here; listing **only AES types** in the service TGS-REQ (`TgsParams.etypes`) is the way to ask for it, and
  the crate no longer refuses RC4 GSS tokens (they are built). The RC4 GSS tokens themselves (RFC 4757 7.2, 7.3
  with errata 1372, 1646, 1647, 1651, 1674, 1675) were specified well enough to build, and V2 was a vector for them; MS-KILE
  4.5 uses the standard OID header and Windows RC4 MIC data uses `T=15`.

### 2.6 The SPNEGO exchange Windows CredSSP servers use for Kerberos

What is fixed.

- MS-CSSP 3.1.5 step 2: SPNEGO tokens ride in `negoTokens` as many times as needed; the key under SPNEGO "is either a Kerberos
  subsession key or an NTLM session key" (so an AP-REP subkey is expected). **Message order (steps 2 to 5):** TLS; SPNEGO/Kerberos
  exchange; **the client's last SPNEGO token and `pubKeyAuth` go in one TSRequest ("MUST have both")**; server sends `pubKeyAuth` only
  (no `negoTokens`, no `authInfo`); client sends `authInfo` only. `errorCode` (version 3 or above; the 2.2.1 text says 3, 4 or 6) ends
  the exchange at once. The hash includes the NUL of the magic string (steps 3 and 4).
- RFC 4178 5, Kerberos with mutual authentication exchanges two mechanism tokens (AP-REQ, AP-REP), so the acceptor sends the
  last one: case (b). When the mechanism is the preferred one of both sides the MIC exchange is OPTIONAL; the acceptor then either
  completes with no MIC (III) or sends `accept-incomplete` plus a MIC (I); an acceptor wanting legacy-Windows compatibility
  "should not generate" a MIC when it is optional. If the acceptor sends a MIC the initiator verifies it and answers with its
  own MIC and `accept-completed`; a wrong MIC ends the negotiation (II); a missing MIC where it is required ends it (IV).
  `request-mic` in the first reply makes the exchange mandatory. RFC 4178 Appendix C and MS-SPNG note 8: Windows 2000, XP and 2003 produce
  no `mechListMIC` and ignore one received; a newer client sending the last token to such a server omits `negState`; if
  the initiator has the last token the legacy server answers `accept_complete` with no MIC.
- MS-SPNG 3.1.5.1 and note 9: Late Fallback (extended `mechTypeList` with delimiter OIDs) exists in Windows 11 24H2 and
  Server 2025 and later **but is disabled by default**; this client does not offer it, so the MIC input stays the plain DER `MechTypeList`
  (RFC 4178 5 (a)).
- `mechToken` framing: RFC 4121 4.1 (every context-establishment token, the AP-REP too, has the `[APPLICATION 0]` framing and a
  two-octet `TOK_ID`; AP-REQ 01 00, AP-REP 02 00, KRB-ERROR 03 00); RFC 2743 3.1 (only the first SPNEGO token is wrapped in
  the SPNEGO InitialContextToken). Note the opposite for DCE style (MS-KILE 3.4.5.1): no framing.

What the crate does. It offers `[chosen OID, other OID]`, sends the AP-REQ as `mechToken` of the framed `NegTokenInit` with no MIC,
accepts `accept-incomplete`, `request-mic` or `accept-completed` as the first reply, requires `supportedMech` to equal the chosen OID byte for byte
(`Unsupported` otherwise), verifies the MIC if present, answers with MIC plus `accept-completed` plus `pubKeyAuth` in one TSRequest, and
accepts one optional closing `NegTokenResp` before the server's `pubKeyAuth`.

Open and unknowable here: whether a current Windows acceptor, offered Kerberos with mutual authentication, replies
`accept-incomplete` with a MIC or `accept-completed` with or without one (all three are handled); whether its reply echoes the OID the client
listed first (MS-SPNG 3.2.5 says so for the Microsoft OID); whether the AP-REP carries an acceptor subkey (MS-KILE 3.1.1.2 says that with AES
"the subkey in the KRB_AP_REP message is used" and the subkeys differ, so expect yes); whether the server sends a `NegTokenResp` after the
client's MIC (RFC 4178 5 says none is needed); what it does with a TSRequest that holds `pubKeyAuth` but no `negoTokens`
(the no-MIC path, where MS-CSSP's "MUST have both" cannot be met because the last token already went out in message 1).

### 2.7 MS-KILE section 3 that the crate violates or omits

| MS-KILE | Requirement | Crate | Effect |
| --- | --- | --- | --- |
| 3.1.5.1 | password clients MUST send PA-ENC-TIMESTAMP in the first AS-REQ; always send PA-PAC-REQUEST (3.2.5.5) | first AS-REQ is bare, no PA-PAC-REQUEST | RFC 4120 two-step works; the second is free to add (V3) |
| 3.1.5.2 | AES 17, 18, 19, 20 MUST be supported | 17, 18 (and RC4 23); not 19, 20 (RFC 8009) | none while 19 and 20 are not requested; do not list them |
| 3.1.5.5 | MUST support `KRB_ERR_RESPONSE_TOO_BIG` (52) | sans-I/O: no constant, no retry rule | the caller should use TCP only (RFC 4120 7.2.2) |
| 3.1.5.7 | names compared case-insensitively, UTF-8, no normalization | exact string equality in `process_as_rep`, `process_tgs_rep_for`, `open_kdc_rep` (ticket vs encrypted part) | spurious "reply server name differs" if a KDC changes case; skipped when `canonicalize` is set (default) |
| 3.1.5.8 | key version numbers are **signed 32-bit** (RODC ids in the high 16 bits) | `EncryptedData.kvno` is parsed as `u32` | a ticket with a negative `kvno` (RODC-issued) fails to decode; the crate re-encodes tickets instead of keeping their DER |
| 3.1.5.6 | directional addresses ignored | no addresses sent or read | fine |
| 3.2.5.1 | sets `canonicalize`; no PROXY | matches (`for_tgt`); `TgsParams.kdc_options` is the caller's | fine |
| 3.2.5.8 | skew recovery: retry the AP-REQ with the KRB-ERROR time; 141/142/143/144 authorization data | none of it; `authorization_data: None` | an AP skew error is a hard failure; an acceptor that wants 144 (target name) is unknowable |
| 3.3.5.1.1, 3.3.5.1.2 | server lookup and canonicalization | KDC side; the client sees only `sname` changes | see 2.4 |
| 3.1.5.4, 3.4.5.3 | ticket flags; PAC verification (server MUST verify the server signature) | a client cannot open a ticket; **no PAC logic belongs in this client** | none |
| 3.1.1.1, 3.4.5 | replay cache MUST exist | acceptor side only | none for the client; the client must never reuse an authenticator (fresh `ctime`/`cusec`/confounder per AP-REQ) |
| 3.4.5 | clock skew handled by an AP error carrying `KERB-ERROR-DATA`; tickets and authenticator times checked by the server | the client checks the AP-REP `ctime`/`cusec` echo (RFC 4120 3.2.5) but not ticket `starttime`/`endtime` against its clock, and keeps no offset | a stale or not-yet-valid ticket is sent anyway and fails at the server |
| 3.1.5.1, RFC 6806 7, 8 | referral and `KDC_ERR_WRONG_REALM` | built 2026-12-13 (`AsExchange`, `TgsExchange`; `kerberos.md`), not run against a KDC | cross-domain RDP needs it |

## 3. Facts only a live Windows peer can settle (capture plan)

Record, per connection, **non-secret** values only (token headers and flags are clear on the wire; never log keys, tickets or
`TSRequest` contents):

1. First acceptor `NegTokenResp`: `negState`, `supportedMech` OID bytes (48018 or standard), presence and length of
   `mechListMIC`, the GSS-framing OID inside `responseToken`.
2. AP-REP: whether `subkey` and `seq-number` are present; the subkey etype; whether the authenticator `ctime/cusec` echo checked.
3. The 16 header octets of the server's MIC token (flags, `ff` filler, sequence number) and of its `pubKeyAuth` Wrap token
   (flags including AcceptorSubkey and Sealed, **EC, RRC, sequence number**) and the body length. This answers 2.1 and 2.2 together: compare
   the sequence numbers against the AP-REP number and the MIC count; compare EC and RRC against 16/28 and the two rotation readings
   (a trial decrypt with RRC and with RRC+EC tells which authenticates).
4. Whether the server accepts our tokens when the sender style is EC 16 / RRC 28, and the alternatives (section 4, item 2).
5. Whether the server accepts a `TSRequest` carrying only `pubKeyAuth` after an `accept-completed` first reply without a MIC.
6. The SPN that worked (`TERMSRV/` against `HOST/`), the realm case, whether the KDC canonicalized `sname`, and the service-ticket
   etype against the session-key etype with an AES-only etype list.
7. Which flags (REPLAY, EXTENDED_ERROR) the server needs: try the minimal set first, then add one at a time.
8. The `KRB-ERROR` returned for each failure (wrong SPN 7, skew 37, wrong key 24, wrong realm 68) and, with EXTENDED_ERROR set,
   the `KERB-EXT-ERROR` status values.
9. RC4: the usage that decrypts a TGS-REP carrying an authenticator subkey; the inner OID of an RC4 GSS token.

## 4. Prioritised code changes

Priority 1 means "likely to make a first Windows connection fail or hides why"; 3 is hardening or later. Nothing below
has been implemented. Every change should add its test first and watch it fail.

| # | Pri | File and function | Change | Citation |
| --- | --- | --- | --- | --- |
| 1 | 1 | `src/kerberos.rs` `GssContext::unwrap_checked` | for a sealed token, if decryption fails with rotation `RRC`, retry with rotation `(RRC + EC) mod len`; accept whichever passes the integrity check; keep the header-copy comparison and consume the sequence number only on success. Tests: a token rotated each way is accepted, a flipped bit in either is not | MS-KILE 3.4.5.4.1 and 4.3 against RFC 4121 4.2.5 |
| 2 | 1 | `src/kerberos.rs` `GssContext::wrap` (and a `KerberosConfig` field) | add `WrapStyle { MsKile (EC 16, RRC 28, today), Rfc4121Plain (EC 0, RRC 0), MsKileLiteral (EC 16, field 28, physical rotation 44) }`; default was `MsKile` here and is now `MsKileLiteral` (2026-12-03, section 2.2); the test server accepts all | same as 1 |
| 3 | 1 | `src/credssp.rs` `on_ap_rep` (the `supported_mech` check, line about 3060) | treat the two Kerberos OIDs as the same mechanism: accept `supportedMech` equal to either; keep `Unsupported` for anything else (NTLM, other). Keep accepting either inner GSS OID | MS-SPNG 3.2.5, 3.3.5 note 11, RFC 4178 Appendix C |
| 4 | 1 | `src/credssp.rs` `KerberosOid` default | consider `Standard` as the default; MS-SPNG 3.1.5.2 says SHOULD use the standard OID and Windows offers and accepts both; the Microsoft default helps only against a Windows acceptor and could fail a non-Windows one. Owner decision, record it | MS-SPNG 3.1.5.2, notes 5 and 10 |
| 5 | 1 | `src/kerberos.rs` `GssContext::check_recv` and `credssp.rs` `on_ap_rep` | `SeqPolicy::LearnFirst` for the acceptor: accept the first acceptor token's number, strict increments afterwards; accept a missing AP-REP `seq-number` under this policy. Strict stays available | RFC 4120 5.5.1, RFC 1964 1.1, RFC 4121 4.2.1; section 2.1 |
| 6 | 2 | `src/kerberos.rs` `EncryptedData` decode/encode, `Ticket`, `TicketGrant` | accept `kvno` as signed Int32 or UInt32 (store the value as read); keep the **raw DER of the ticket** in `TicketGrant` and put it verbatim in `build_ap_req`/`build_tgs_req` rather than re-encoding | MS-KILE 3.1.5.8 |
| 7 | 2 | `src/kerberos.rs` `process_tgs_rep` / `Rc4Usage9` | for RC4 with a subkey, try `T=9` then `T=8` and remember which worked; make `Erratum2562` the first choice | RFC 4757 3 item 9 with verified erratum 2562 |
| 8 | 2 | `src/kerberos.rs` `KrbError` | add `kerb_error_data()` (MS-KILE 2.2.2) and `kerb_ext_error()` (2.2.1); implement the skew retry helper that returns the KRB-ERROR `stime/susec` for a new authenticator; only then set `gss_flag::EXTENDED_ERROR` | MS-KILE 3.2.5.8, 2.2.1, 2.2.2; RFC 4757 7.1 |
| 9 | 2 | `src/kerberos.rs` comparisons in `process_as_rep`, `process_tgs_rep_for`, `open_kdc_rep` | compare realms and name strings case-insensitively (Unicode simple fold, no normalization) | MS-KILE 3.1.5.7 |
| 10 | 2 | `src/kerberos.rs` `AsClient::body` / `build_as_req` and `build_as_req_preauth` | add `PA-PAC-REQUEST` with include-pac TRUE to both AS-REQs (V3 bytes); add `KDC_ERR_WRONG_REALM` (68), `KRB_ERR_RESPONSE_TOO_BIG` (52) and `KDC_ERR_S_PRINCIPAL_UNKNOWN` (7) constants; document "TCP only" | MS-KILE 3.2.5.5, 3.1.5.5; RFC 6806 7; RFC 4120 7.5.9 |
| 11 | 2 | `src/kerberos.rs` `TicketGrant`/docs, `TgsParams` | check `starttime`/`endtime` against the caller's clock before building an AP-REQ (new `Error::Invalid("ticket not valid now")`); the service-ticket request should list only the AES etypes and set `CANONICALIZE` alone, as a documented constructor `TgsParams::for_service` | MS-KILE 3.2.5.1, 3.4.5; section 2.5 |
| 12 | 3 | new `GssContext` RC4 mode (`src/kerberos.rs`) | RFC 4757 7.2 and 7.3 tokens with errata 1372, 1646, 1647, 1651, 1674, 1675, and the single-MD5 reading from V2; test with V2 byte for byte; remove the `Unsupported` for etype 23 only after V2 passes and after the mutation check | RFC 4757 7; MS-KILE 3.4.5.4.1 and 4.5 |
| 13 | 3 | `src/kerberos.rs` `ApReqParams` / `build_ap_req` | optional `authorization_data` input and a helper for the 143 element (V3 bytes); wire it so `channel_bindings` non-zero implies type 143 with 0x4000 | MS-KILE 3.2.5.8 |
| 14 | 3 | tests | add V1 (`string_to_key` etype 17, count 1000) and V2 (once item 12 exists); add the V3 byte pins as derived (not specification) tests | MS-KILE 4.4, 4.5 |
| 15 | 3 | (built 2026-12-13) referral and cross-realm loop (new helper over `build_tgs_req`) | follow referral TGTs up to 5 hops, caller supplies each KDC exchange; `KDC_ERR_WRONG_REALM` for AS | RFC 6806 7 to 9 |
| 16 | 3 | `src/credssp.rs` `KerberosConfig::validate` | also allow `REPLAY` and `EXTENDED_ERROR`; keep `DELEG` and `DCE_STYLE` (0x1000) refused | RFC 4121 4.1.1.1; MS-KILE 3.4.5.1 |

## 5. What this note does not settle

- It does not say what a Windows CredSSP client actually sets in the GSS flags, in the authenticator authorization data,
  or in the SPN; the specifications describe the abstract variables, not the CredSSP caller's choices.
- It does not resolve reading (a) against (b) for the sealed rotation; item 1 makes the receiver independent of it and item 2 makes the
  sender switchable. Nothing in the corpus gives an octet-level sealed AES Wrap example (MS-KILE 4.3 is a figure with no data).
- Specifications for MS-PAC, MS-KKDCP, MS-NEGOEX and PKINIT were not read; a Windows client may offer NEGOEX in its
  `mechTypes` list, which this client never does.
