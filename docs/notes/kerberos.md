# Notes: Kerberos client (`src/kerberos.rs`, `tests/kerberos.rs`)

Covers the Kerberos half of the open row "Kerberos, the SPNEGO server side and mechanism fallback, a CredSSP server side"
(stub `credssp::kerberos_and_credssp_server_side`). The SPNEGO server side, mechanism fallback and a CredSSP server side
are not done here, and nothing in `credssp.rs` or `spnego.rs` was changed: the client pieces exist but are not yet wired
into `CredSsp`. What was read, by reference. No specification text is held here.

| Source | Status | Facts taken |
| --- | --- | --- |
| RFC 4120 Appendix A | read | the whole ASN.1 module: every message and field tag used by `src/kerberos.rs`. `PA-DATA` fields are `[1]`/`[2]`; `KDC-REQ` fields start at `[1]`; `KRB-PRIV` has no `[2]` (not built) |
| RFC 4120 4, 5.2.3, 5.2.7.4, 5.2.7.5, 5.2.8, 6.2, 7.5.1, 7.5.2, 7.5.9 | read | default salt is realm plus name components, no separators; `KerberosTime` is `YYYYMMDDHHMMSSZ` only; `ETYPE-INFO2` before `ETYPE-INFO`; `KerberosFlags` at least 32 bits, a reader may take fewer; name types; key usages 1 to 15; pa-data types; error codes |
| RFC 4120 3.1 to 3.3, 5.2.7.2, 5.3 to 5.5.2 | not read (message semantics taken from the ASN.1 comments and the key-usage list) | the AS, TGS and AP flows follow the usual exchange as this crate's author understands it; checks made: nonce, etype requested, integrity, mutual-authentication time. Also checked now: AS-REP `crealm`/`cname`/`sname`/`srealm` against the request (skipped when the request sets `canonicalize`, RFC 6806 4, read from the local mirror), TGS-REP `crealm`/`cname` against the TGT, the ticket's `realm`/`sname` against the encrypted part (RFC 4120 3.1.5 and 3.3.4 read from the local RFC mirror). `process_tgs_rep_for` also checks the server name against `TgsParams`. Not checked: ticket lifetimes, clock skew |
| RFC 3961 5.1, 5.2, 5.3, 5.4, A.1 | read | `DK`/`DR` by repeated one-block encryption, `n-fold` description (the text is elided in the tool output; the algorithm was written from the A.1 vectors and the description), simplified profile `encrypt`, `get_mic`, `Kc`/`Ke`/`Ki` constants `usage | 0x99/0xAA/0x55`, 64/56/168/192-fold vectors |
| RFC 3961 other sections (3, 4, 6, A.2 onward) | not read | |
| RFC 3962 3 to 7, Appendix A, Appendix B | read (through `format='html'`; `rfc_read` in text form failed in this session) | PBKDF2-HMAC-SHA1 then `DK(tkey, "kerberos")`, default 4096 iterations, parameter is 4 octets big-endian, 0 means 2^32; CTS layout; 96-bit HMAC; `m` is 1; etypes 17 and 18, checksum types 15 and 16; all string-to-key and CTS vectors |
| RFC 3962 8 | not read | security considerations (iteration-count limits) |
| RFC 4757 2 to 5 | read | `String2Key` is MD4 of UTF-16LE; message-type table (`T`); checksum `CHKSUM`; `ENCRYPT`/`DECRYPT` pseudo-code; `String2Key("foo")` value. RFC 4757 is HISTORIC |
| RFC 4757 errata | **not read**: `rfc_errata` failed in this session ("cannot import name 'errata'"). The index lists 8 verified errata; the RC4-HMAC code is unchecked against them |
| RFC 4757 7 (GSS tokens for RC4-HMAC) | not read, not built | |
| RFC 4121 1, 2, 3, 4.1, 4.1.1, 4.1.1.1, 4.1.1.2, 4.2.1 to 4.2.6.2, 4.3, 4.4 | read | authenticator checksum 0x8003 layout (`Lgth`, `Bnd`, `Flags`), flag values, `TOK_ID`s, key usages 22 to 25, base-key choice, MIC and Wrap layouts, EC, RRC rotation, the checksum inputs (data then header; EC and RRC zero) |
| RFC 4121 5 onward | not read | |
| RFC 4178 Appendix D | read (see `spnego.md`) | the Kerberos V5 mechanism OID content octets, reused from `spnego::OID_KERBEROS_V5` |
| MS-KILE 3.1.1.7 | read | the "truncated" OID 1.2.840.48018.1.2.2 exists. Its DER octets in the code are derived by base-128 encoding (the fourth arc 113554 becomes 48018), not copied from a dump |
| MS-KILE 3.2.5.2 | read | the flags the Windows client sets in the authenticator checksum, including `GSS_C_EXTENDED_ERROR_FLAG` and `GSS_C_IDENTIFY_FLAG` (values live in RFC 4757 7.1, **not read**, so those two flags are not defined here) |
| MS-KILE other sections, MS-KKDCP, MS-PAC | not read | |
| FIPS 197 | not read: `nist_search` failed in this session | AES is verified only through the RFC 3962 vectors (string-to-key exercises 128 and 256-bit key schedules and encryption; the CTS vectors exercise 128-bit encryption and decryption) |

## Built

- `kerberos::crypto`: AES-128 and AES-256 (`Aes`; the S-box is computed at compile time from the field inverse and the
  affine map instead of being typed in), `cts_encrypt`/`cts_decrypt`, `pbkdf2_hmac_sha1`, `n_fold`, `derive_key` (`DK`),
  `hmac_sha1_96`. SHA-1 and HMAC-SHA-1 come from `security`, MD4, MD5, HMAC-MD5 and RC4 from `credssp::crypto`; nothing
  was copied or edited.
- `EncType`, `EncryptionKey` (`encrypt`, `decrypt`, `checksum`, `verify_checksum`) for types 17, 18 and 23, with
  `string_to_key` (iteration count from `s2kparams`, 0 and over 1 000 000 refused) and `default_salt`.
- Strict-DER encode and decode of `Ticket`, `KdcReq` (AS and TGS), `KdcReqBody`, `KdcRep`, `EncKdcRepPart`, `KrbError`,
  `ApReq`, `Authenticator`, `ApRep`, `EncApRepPart`, `PaEncTsEnc`, `PaData`, `METHOD-DATA`, `ETYPE-INFO` and
  `ETYPE-INFO2`, `HostAddress`, `AuthorizationData`. Definite minimal lengths, minimal INTEGERs, ascending context tags,
  no trailing octets, `KerberosTime` in the one DER form (impossible dates refused by round trip), flags of fewer than 32
  bits read leniently. Fields above the last known tag number of a message are skipped if they are well-formed
  context-tagged TLVs in ascending order (extensions of later RFCs: the existence of a `[12]` in `EncKDCRepPart` is
  unverified). Bounds: 1 MiB per message, 64 elements per `SEQUENCE OF`, 16 name components, 1024 octets per string.
  Decoders are tried against every truncation and three bit flips at every octet of eight sample messages.
- `AsClient`: `build_as_req`, `process_error` (learns `ETYPE-INFO2` or `ETYPE-INFO` from `KDC_ERR_PREAUTH_REQUIRED`),
  `build_as_req_preauth` (`PA-ENC-TIMESTAMP`, key usage 1, salt and iteration count from the hint), `process_as_rep`.
  `ClientSecret` holds a password or a key. `TicketGrant` is the result.
- `build_tgs_req` (`PA-TGS-REQ`; authenticator checksum over the DER of `req-body` with usage 6, authenticator encrypted
  with usage 7, optional subkey), `process_tgs_rep` (usage 8, or 9 with a subkey).
- `build_ap_req` (checksum type 0x8003 with `Bnd` and flags, sequence number, optional subkey, usage 11, optional
  `mutual-required`), `process_ap_rep` (usage 12, `ctime` and `cusec` must match), `gss_frame` and `gss_unframe`
  (`[APPLICATION 0]` with the mechanism OID and `TOK_ID`).
- `GssContext`: RFC 4121 MIC and Wrap tokens for the AES types, sealed and unsealed, any RRC accepted on receipt (sent as
  MS-KILE 3.4.5.4.1 says: sealed EC 16 and RRC 28, unsealed RRC 12 and EC the checksum length; the body is rotated right
  by RRC on send), `unwrap_sealed` for callers that require confidentiality, strict sequence numbers, direction and `AcceptorSubkey` flags checked.
- Secrets: `EncryptionKey`, `ClientSecret`, `GssContext` print `<redacted>`; keys and passwords are wiped on drop on a
  best-effort basis (`black_box`, as in `credssp`); derived keys live in a wiping wrapper. Errors are `&'static str`.

## Tests (`tests/kerberos.rs`)

Specification vectors (RFC 3961 A.1, RFC 3962 Appendix B, RFC 4757 2, RFC 4120 5.2.3):
`kerberos_n_fold_rfc3961_a1`, `kerberos_aes_cts_rfc3962_appendix_b`, `kerberos_string_to_key_rfc3962_appendix_b` (seven
cases, both key sizes, PBKDF2 outputs and keys), `kerberos_rc4_string_to_key_rfc4757`, `kerberos_time_rfc4120_example`.

Derived (hand-derived or built by an independent small DER writer, **not** specification vectors):
`kerberos_der_exact_bytes_derived` (AS-REQ, KRB-ERROR with `ETYPE-INFO2`, Ticket, AP-REQ),
`kerberos_pa_enc_ts_exact_bytes_derived`, `kerberos_der_integer_edges`, `kerberos_aes_encrypt_structure_matches_rfc3961_5_3`,
`kerberos_rc4_encrypt_structure_matches_rfc4757_5`, `kerberos_gss_framing`, `kerberos_gss_token_layouts_derived`,
`kerberos_gss_key_usages_are_the_numbers_of_rfc4121_2`.

Self-consistency against a test KDC and acceptor built from this crate's own primitives (a misreading shared by client
and test peer would pass): `kerberos_as_exchange_all_types`, `kerberos_as_exchange_with_a_key_instead_of_a_password`,
`kerberos_as_rep_checks_fail_when_they_should`, `kerberos_preauth_uses_the_salt_and_iteration_count_the_kdc_gave`,
`kerberos_tgs_exchange_with_and_without_subkey`, `kerberos_tgs_req_rejects_bad_inputs_and_as_rep_is_not_a_tgs_rep`,
`kerberos_ap_exchange_and_gss_contexts` (both AES types; initiator and acceptor subkeys in all four combinations),
`kerberos_ap_exchange_without_mutual_and_with_channel_bindings`, `kerberos_gss_accepts_rotated_tokens`.

Robustness and secrecy: `kerberos_der_rejects_malformed`, `kerberos_der_bounds`, `kerberos_decoders_never_panic_on_damage`,
`kerberos_der_tolerates_known_extension_fields_only_in_order`, `kerberos_decrypt_rejects_tampering_wrong_key_wrong_usage`,
`kerberos_gss_rejects_tampering_replay_reflection`, `kerberos_gss_context_limits`,
`kerberos_secrets_never_appear_in_debug_or_errors` (a distinctive password; its hex and byte-list forms for keys).

Also: `kerberos_encrypt_decrypt_round_trip_all_types_and_lengths`, `kerberos_enc_type_properties`,
`kerberos_string_to_key_parameter_handling`.

Mutation checks, each reverted: skipping the nonce comparison in `process_as_rep` failed two tests; swapping the
initiator seal usage for the acceptor one passed every test until `kerberos_gss_key_usages_are_the_numbers_of_rfc4121_2`
was added (both ends of the crate used the same constant), and then failed it.

**No specification vector exists in what was readable for**: a whole `encrypt` output (RFC 3961 or 3962), any RFC 4120
message encoding, any RFC 4121 token, RC4-HMAC `encrypt` or `CHKSUM` (RFC 4757 gives the `String2Key` value only), the
GSS authenticator checksum. AES decryption is verified only by the CTS vectors (128-bit) and round trips (256-bit).

## Inconsistencies and ambiguities

- RFC 4757 3 lists message type `T` for each use; AS-REP (RFC 4120 usage 3) maps to 8. For TGS-REP under an
  authenticator subkey (usage 9) the RFC text says `T=8` but verified erratum 2562 (errata.rfc-editor.org/rfc4757,
  read 2026-12-02) corrects it to `T=9`. MS-KILE 3.1.5.9 only adds usages 16 and 17 and does not settle it, so the
  sources conflict and the choice is a policy, `Rc4Usage9`, set per key with `EncryptionKey::with_rc4_usage9`. The
  default is the RFC text (`T=8`); `Erratum2562` selects `T=9`. Which one a given KDC expects is unverified here;
  tests pin both. The table has no entry for the RFC 4121 usages 22 to 25 (RC4 GSS tokens are not built).
- RFC 4121 2: the Wrap usage values (24 initiator, 22 acceptor) are used for every Wrap token, "even if the Wrap token
  does not provide for confidentiality". Only MIC tokens use 25 and 23. Before 2026-12-02 an unsealed Wrap used the MIC
  values; that was wrong on the wire, and `kerberos_gss_key_usages_are_the_numbers_of_rfc4121_2` (which had pinned the
  wrong reading) now asserts 24/22 and that 25/23 fail.
- Decoding strictness follows RFC 4120: `KerberosFlags` is `BIT STRING (SIZE (32..MAX))` and shorter strings are
  rejected here (5.2.8 lets a lenient reader accept them); `ETYPE-INFO2` is `SIZE (1..MAX)` so an empty one is an
  error; an empty `additional-tickets` is read as omitted (5.1.3: SHOULD accept). An empty `padata` is still rejected
  although 5.1.3 says SHOULD accept; kept as before. `PrincipalName.name-string` has no size bound in the ASN.1 and
  an empty one is accepted. `KerberosString` is `GeneralString (IA5String)`, but 5.2.1 lets an implementation accept
  other characters; this decoder takes any well-formed UTF-8 (Windows sends it) and the encoder emits whatever the
  caller gives it.
- `GssContext::wrap` validates the confounder before it takes a sequence number, so a failed call does not desynchronise
  the peer. `EncryptionKey::decrypt` returns `Plaintext`, which wipes on drop (`into_vec` opts out); DER temporaries
  holding a key, and the PBKDF2 intermediates, are wiped too.
- `gss_flag::IDENTIFY` (0x2000) and `EXTENDED_ERROR` (0x4000) are defined in RFC 4757 7.1 (read); `GSS_C_DCE_STYLE`
  (0x1000) is there as well and is not added.
- The ENCRYPT pseudo-code in RFC 4757 5 computes the checksum over `edata` (confounder and data); the DECRYPT code over
  `concat(Confounder, Data)`. The code does the latter in both directions. The verified errata of RFC 4757 were read on 2026-12-02 (1372 salt 13 for WRAP, 1646, 1674, 1675, 2628, 1647, 1651 concern section 7 and 5 pseudo-code; 2562 is the usage 9 point above); 2628 agrees with the code here.
- RFC 3962 5 leaves the padding of an input shorter than one block unspecified; Kerberos always has a 16-octet
  confounder, so `cts_encrypt` refuses shorter input instead of choosing a padding.
- Review of 2026-12-02, item 1 (confirmed against MS-KILE 3.4.5.4.1, read from the local Open Specifications
  database). For AES-SHA1 "the extra count (EC) must not be zero. The sender should set extra count (EC) to 1 block -
  16 bytes", and "The RRC field ... is 12 if no encryption is requested or 28 if encryption is requested". The sender
  now does that: sealed tokens carry EC 16 (16 zero filler octets between the data and the encrypted header copy, which
  keeps EC and has RRC zero, RFC 4121 4.2.4) and RRC 28; unsealed tokens carry RRC 12 and keep EC as the checksum
  length (RFC 4121 4.2.3; MS-KILE's "EC must not be zero" is met and the receiver here requires EC equal to the
  checksum length when not sealed). The body after the 16-octet header is rotated right by RRC as RFC 4121 4.2.5
  defines (the trailing 28, or 12, octets first). MS-KILE also says the trailer is "rotated by RRC+EC bytes"; that is not
  read as a second rotation, because RRC is the rotation count by RFC 4121 and 28 already is 12 plus 16. Whether this
  matches Windows byte for byte is unverified (no capture); the receiver accepts any EC and RRC. Tests changed: the pinned
  `05 04 02 ff 00 00 00 00` and `05 04 00 ff 00 0c 00 00` headers of `kerberos_gss_token_layouts_derived`, the sealed
  and unsealed layout reads of `kerberos_gss_key_usages_are_the_numbers_of_rfc4121_2` (they now undo the sender's
  rotation first), and `kerberos_gss_accepts_rotated_tokens` (it now undoes the sender's rotation before rotating by
  the count under test). New: `kerberos_gss_wrap_sender_rotation_matches_ms_kile`,
  `kerberos_gss_unwrap_sealed_refuses_an_unsealed_token_without_consuming_it`.
- The RFC 4121 per-message sequence numbers start where the caller says. What a real peer starts from (the authenticator
  `seq-number` for the initiator, the AP-REP `seq-number` for the acceptor) is this crate's reading, unverified against
  a peer.
- `GssContext` refuses to send the sequence number `u64::MAX` (the counter would overflow after it).
- Some KDCs tag an AS-REP encrypted part as `EncTGSRepPart` (tag 26). `EncKdcRepPart::decode` accepts either tag and
  reports which; `process_as_rep` does not insist on 25.
- `string_to_key` caps iterations at 1 000 000, above the 50 000 RFC 3962 4 suggests as a minimum limit.
- AES is table-driven and not constant time; the MAC comparisons are. Fine for a client that holds one session key,
  not for an oracle.

## Not built

- Wiring into `CredSsp` (a `with_kerberos` path, the SPNEGO `mechListMIC` over a Kerberos MIC token, `pubKeyAuth` sealed
  with `GssContext::wrap`). SPNEGO server side, mechanism fallback, a CredSSP server side.
- RFC 4757 section 7 GSS tokens, so no MIC or Wrap over an RC4-HMAC session key; DES and 3DES types (1, 2, 3, 16);
  the SHA-2 AES types of RFC 8009; export-grade RC4 (type 24).
- Delegation (`KRB-CRED`, `GSS_C_DELEG_FLAG` is refused), `KRB-SAFE`, `KRB-PRIV`, `EncTicketPart` (a client cannot open a
  ticket), referral handling, renew, validate, user-to-user, S4U, PKINIT, FAST armor, KDC proxying
  (MS-KKDCP), `PA-PAC-REQUEST` and PAC parsing, `PA-FOR-USER`, KDC discovery, retry and `KDC_ERR_RESPONSE_TOO_BIG` handling,
  clock-skew correction from `KRB_AP_ERR_SKEW`.
- Replay caches and ticket lifetime checks on the client side. The acceptor side exists only in the test.
- An independent check of AES-256 decryption against a published block vector (FIPS 197 was not readable).
