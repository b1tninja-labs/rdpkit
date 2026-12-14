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
| RFC 4757 errata | read from the `errata` table of `D:\reference\rfc\rfclib.db` (read-only): verified 1372, 1646, 1647, 1651, 1674, 1675, 2562, 2628; rejected 1648 and 2067 (2067: the padding is already part of the data, as 1674 covers). 1372, 1674 and 1675 are applied to the GSS tokens; 2562 is the `Rc4Usage9` policy; 2628 and the `CHKSUM`/`ENCRYPT` code were not re-checked here |
| RFC 4757 7 (GSS tokens for RC4-HMAC) | read (mirror text), built | 7.1 (sequence number big-endian), 7.2 (MIC), 7.3 (Wrap) with the errata above; MS-KILE 3.4.5.4.1 and 4.5 (page JSON) |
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

RC4-HMAC GSS tokens: `kerberos_rc4_gss_wrap_matches_ms_kile_4_5` is a **specification vector** (MS-KILE 4.5, all 45 signature octets and
the 16 data octets, and the decode back to the plaintext); the others are behaviour tests:
`kerberos_rc4_gss_round_trips_with_the_padding_boundary` (lengths 0 to 64, sealed and not), `kerberos_rc4_gss_mic_layout_and_direction`,
`kerberos_rc4_gss_rejects_tampering_replay_reflection`, `kerberos_rc4_gss_limits_and_oids`, `kerberos_rc4_gss_debug_does_not_leak_the_key`.
Mutation check: setting the Wrap checksum salt to 15 fails the 4.5 vector.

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
  tests pin both. The table has no entry for the RFC 4121 usages 22 to 25; RC4 GSS tokens do not use key usages (RFC 4757 7 derives its own keys).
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
- The exportable ("fortybits") variant of the RFC 4757 section 7 tokens, `SEAL_ALG` 00 00 (DES) and the MS-RPCE length
  convention for Wrap; DES and 3DES types (1, 2, 3, 16); the SHA-2 AES types of RFC 8009; export-grade RC4 (type 24).
- Delegation (`KRB-CRED`, `GSS_C_DELEG_FLAG` is refused), `KRB-SAFE`, `KRB-PRIV`, `EncTicketPart` (a client cannot open a
  ticket), renew, validate, user-to-user, S4U, PKINIT, FAST armor, KDC proxying
  (MS-KKDCP), PAC parsing, `PA-FOR-USER`, KDC discovery, and `PA-REQ-ENC-PA-REP` (RFC 6806 11).
- Wiring `AsExchange` and `TgsExchange` (next section) into a caller; automatic retry of an AP exchange after
  `KRB_AP_ERR_SKEW` (`ClockOffset::from_error` is there for the caller).
- Replay caches and ticket lifetime checks on the client side. The acceptor side exists only in the test.
- An independent check of AES-256 decryption against a published block vector (FIPS 197 was not readable).

## Referrals, TCP fallback and clock skew (2026-12-13)

`AsExchange`, `TgsExchange`, `KdcPolicy`, `KdcTransport`, `tcp_frame`, `tcp_unframe`, `ClockOffset`; tests in
`tests/kerberos_referral.rs`. Read with `rfc_read`: RFC 4120 1.2, 3.1.5, 3.2.3, 3.3.1, 3.3.3, 3.3.4, 5.2.7.2,
5.9.1, 6.2, 7.2, 7.3; RFC 6806 6 to 9, 11, 13. Errata (`rfc_errata`): RFC 6806 has none; RFC 4120 has 7022 (verified,
editorial) and 4399 (held), neither bearing on this. No specification vector exists for these exchanges, and nothing
was run against a KDC.

This crate's reading or choice, not fixed by the text:

- RFC 6806 7 names both `crealm` (third paragraph) and "the realm field" (fourth) as the client referral target;
  `crealm` is used, as `ErrorKind::WrongRealm` already did.
- Client referrals are refused unless the realm is listed. RFC 6806 7 asks for local policy without fixing one.
- Trust lists compare exactly; loop detection folds case (`names_eq`), so each errs toward refusal.
- The 86 400 s bound on a skew correction and the one correction per realm.
- A KDC error's `ctime` and `cusec` are not compared with the request's.
- A correction starts only from `KRB_AP_ERR_SKEW`. A grant that follows one replaces it with the offset the AS-REP's
  authenticated `authtime` gives (RFC 4120 3.1.5), so a forged error does not carry into later exchanges.
- `AsPolicy::min_s2k_iterations` (4096, the RFC 3962 4 default) bounds a hint from below: RFC 3962 8 (read) says
  bounds may be enforced and should be configurable, without fixing one. `AsExchange` checks the hints of an error
  before taking them, so a refused one leaves the exchange able to read the genuine answer.
- With `canonicalize` an AS-REP may not change the server name (RFC 6806 6, read: the request's `sname` is not
  protected). Reading of "explicitly expected": under `allow_canonical_change`, `krbtgt/X` may become the
  ticket-granting service of the reply's realm.
- After `KRB_ERR_RESPONSE_TOO_BIG` the exchange stays on TCP, later realms included.

## Interoperability changes of 2026-12-02 (from `kerberos-interop.md` section 4)

Each was re-read first: MS-KILE 3.1.5.7, 3.1.5.8, 3.2.5.8, 2.2.1 to 2.2.3, 3.1.5.1, 3.4.5.4.1, 4.4 and 4.5 (from the
`[MS-KILE].pdf` in `D:\reference\msos\zips\windows.zip` with `pdftotext`, and the sections database before it was
re-synced mid-session), MS-SPNG 3.2.5 and 3.3.5, RFC 6806 7, RFC 4120 7.5.9, and the RFC 4757 errata table (rows 1372,
1646, 1647, 1651, 1674, 1675, 2562, 2628). Mutation checks, each reverted: the receiver's second rotation reading, the
case fold, the CBT element in `build_ap_req`, and the OID acceptance each made their new test fail.

| Table item | Done | What and where |
| --- | --- | --- |
| 1 (receiver, both rotations) | yes | `GssContext::unwrap` tries `RRC` then `RRC + EC` and lets the integrity and header-copy check decide; the sequence number is consumed only on success. `kerberos_gss_wrap_styles_are_all_accepted_by_the_receiver` |
| 2 (sender switch) | yes | `WrapStyle { MsKile (default, today's bytes), Rfc4121Plain, MsKileLiteral }`, `GssContext::with_wrap_style`, `CredSsp::with_kerberos_wrap_style` (a method, not a `KerberosConfig` field, so existing struct literals still compile). Only a live peer settles which a Windows acceptor reads. `kerberos_gss_wrap_style_headers_and_rotation`, `kerberos_credssp_wrap_style_is_switchable_and_every_style_completes` |
| 3 (either OID in `supportedMech`) | yes | `credssp.rs` `on_ap_rep` accepts either Kerberos OID, anything else stays `Unsupported`. The closing `NegTokenResp` already ignored `supportedMech` (MS-SPNG 3.3.5). `kerberos_credssp_accepts_either_kerberos_oid_in_supported_mech` |
| 6 (signed `kvno`, raw ticket DER) | yes | `EncryptedData.kvno` is `Option<i32>` (MS-KILE 3.1.5.8; a UInt32 of 2^31 and up is read as the same 32 bits). `KdcRep::decode_with_ticket_der`, `TicketGrant::ticket_der`, `ApReq::encode_with_ticket_der`, `ApReqOptions::ticket_der`; `build_tgs_req` uses the raw DER. `kerberos_kvno_is_signed_32_bit_ms_kile_3_1_5_8`, `kerberos_ticket_der_is_kept_and_forwarded_verbatim` |
| 7 (`Rc4Usage9` trial) | yes | `process_tgs_rep_probing_usage9` returns `Usage9Outcome`; the default is unchanged. `kerberos_tgs_rep_usage9_trial_reports_which_reading_opened_it` |
| 8 (KRB-ERROR) | yes | `KrbError::{classify, kerb_error_data, kerb_ext_error, skew_retry_time}`, `ErrorKind`, `KerbErrorData`, `KerbExtError`, constants 6, 7, 52, 68, `CredSsp::kerberos_error`. Never retries. The `KERB-EXT-ERROR` octet layout (three little-endian words) is unverified: the page gives a C `typedef`. RFC 6806 7 says both "crealm" and "the realm field" for the referral; `crealm` is used and both are exposed. `kerberos_krb_error_*` tests |
| 9 (case-insensitive names) | yes | `names_eq`, `principals_eq` (BMP characters by single-character lower case, nothing outside the BMP folded, no normalization: a reading of "surrogates MUST NOT be supported"); used in `process_as_rep`, `process_tgs_rep(_for)`, `open_kdc_rep`. `name_type` is still compared exactly |
| 10 (`PA-PAC-REQUEST`, error constants) | yes | `PaData::pac_request`, `AsClient::with_pac_request` (off by default, after `PA-ENC-TIMESTAMP`). `kerberos_pa_pac_request_exact_bytes_derived` (DERIVED) |
| 12 (RC4 GSS tokens) | yes | `GssContext::new` accepts RC4-HMAC keys; `get_mic`, `verify_mic`, `wrap`, `unwrap`, `unwrap_sealed` then build and read the RFC 4757 7.2 and 7.3 tokens inside the RFC 2743 3.1 framing (`60 len 06 09 <Kerberos OID> TOK_ID ...`; the length covers the data; the Microsoft OID is accepted on receipt). Readings: Wrap checksum salt 13 (erratum 1372), MIC salt 15, one MD5 over `salt | header | confounder | padded data` (not two digests), confounder and data one RC4 stream (1674), `SND_SEQ` = `be32(seq)` then `00 00 00 00` from the initiator and `ff ff ff ff` from the acceptor (1675), sequence big-endian in the data key (RFC 4757 7.1 and the 4.5 vector). Padding is always one octet `01` (sealed or not); the receiver accepts 1 to 8 equal octets. The Wrap `confounder` argument must be 8 octets even when not sealing (the checksum covers it). The sequence number is 32 bits; sending past `u32::MAX` is an `Error`. Sequence checking is strict, direction is checked, nothing is consumed on failure. The 4.5 vector (`kerberos_rc4_gss_wrap_matches_ms_kile_4_5`) passes. Not built: export ("fortybits") keys, DES `SEAL_ALG`, the MS-RPCE length convention. Not tested against a live Windows peer |
| 13 (`AD-AUTH-DATA-AP-OPTIONS`) | yes | `ap_options_authorization_data`, `build_ap_req_with`, `ApOptionsAd`; `build_ap_req` now adds the CBT element when `channel_bindings` is not all zero. `kerberos_ap_options_authorization_data_exact_bytes_derived` (DERIVED) |
| 14 (vectors) | V1 yes | `kerberos_string_to_key_ms_kile_4_4_aes128_with_1000_iterations`; V2 `kerberos_rc4_gss_wrap_matches_ms_kile_4_5` |

Not done from the table: 4 (default OID; an owner decision), 5 (`SeqPolicy::LearnFirst`), 11 (ticket lifetime check and
`TgsParams::for_service`), 15 (referral loop), 16 (`KerberosConfig::validate` flags).

Existing assertions changed: `kerberos_credssp_other_acceptor_answers_fail` and
`kerberos_credssp_mic_is_still_required_where_rfc4178_requires_it` now use the NTLM OID, not the other Kerberos OID, as the
unacceptable `supportedMech`; the test helper `parse_encrypted_data` builds an `i32` `kvno`. No vector was found wrong.

**Account lockout.** A wrong-key `PA-ENC-TIMESTAMP` gives `KDC_ERR_PREAUTH_FAILED` (`ErrorKind::PreauthFailed`), which a
Windows account is recalled, not read, to count toward lockout. Nothing here retries; the caller must not resend with the
same secret, guess salts or loop over encryption types.

## Review follow-up (2026-12-02, findings H5 to H11)

The text of the reviewer's findings H9 to H11 was not in the brief in full; what follows is what was done under those numbers as the brief stated them, and where a finding's content was inferred it says so.

- **H5, confirmed and fixed.** `process_tgs_rep_probing_usage9` returned `Opened(reading)` for a `KRB-ERROR` answer when the request had an RC4 subkey, because `process_tgs_rep_for` returns `Ok(Reply::Error(..))` and the probe treated every `Ok` as "opened". A `KRB-ERROR` now gives `Usage9Outcome::NotApplicable` (documented: the caller must not record a reading for the KDC on it). Test `kerberos_usage9_probe_does_not_report_opened_for_a_krb_error` (fails with the guard disabled).
- **H6, confirmed; policy added.** `AsPolicy` (`AsClient::with_policy`) and `AsClient::process_as_rep_with(buf, accept)`.
  - `EncKDCRepPart` (RFC 4120 5.4.2) carries `srealm` and `sname` but not the client name, so `crealm` and `cname` of an AS-REP are never authenticated by the key; with `canonicalize` they were not even compared. Default now: with `canonicalize` the reply's `crealm` and `srealm` must still be the requested realm (case-insensitive `names_eq`) unless `allow_canonical_change`. The client name inside the realm may still change (RFC 6806 4: for example a UPN to a logon name), which is what the existing test `kerberos_as_rep_names_must_match_the_request` asserts, and that leaves the shared-password substitution of RFC 6806 13.1 possible inside one realm: the hook is for that. `accept` runs on the opened grant (`crealm`/`cname` unauthenticated, `srealm`/`sname` authenticated) and refuses with `Error::Invalid("reply refused by the caller's policy")`.
  - Hints: an etype named by a KRB-ERROR `PA-ETYPE-INFO2`/`PA-ETYPE-INFO` entry now selects the type of the `PA-ENC-TIMESTAMP` only if it is AES-128 or AES-256, unless `allow_rc4`. With nothing acceptable the type is the first of `AsParams::etypes`, as before (an explicit caller choice is not overridden). The reply's own etype is only checked against the requested list, as before.
  - PBKDF2: the `s2kparams` iteration count of a hint is checked against `AsPolicy::max_s2k_iterations` before any hashing (`Error::TooLong`). Default `MAX_S2K_ITERATIONS` = 1 000 000 (the existing `string_to_key` limit, RFC 3962 4 says a limit SHOULD be at least 50 000). The default is deliberately not lowered, to keep behaviour for existing callers; a caller facing an untrusted KDC should set 100 000 or less.
  - One existing test helper changed: `run_as` in `tests/kerberos.rs` now builds its client with `allow_rc4: true`, because `kerberos_as_exchange_all_types` runs an RC4-only test KDC whose hint selects RC4, which the new default refuses. No assertion was changed. Tests: `kerberos_as_hint_policy_does_not_downgrade_to_rc4_by_default`, `kerberos_as_hint_policy_caps_the_pbkdf2_iteration_count`, `kerberos_as_rep_canonical_realm_policy_and_hook` (each fails with its check disabled).
- **H7, documented and bounded.** The time in a skew-recovery `KRB-ERROR` is the peer's and unauthenticated. Module docs gain "Clock skew recovery"; `KrbError::skew_retry_time_within(local_now, max_offset_secs)` returns the time only if it is within the window of the caller's own clock (the unbounded `skew_retry_time` is unchanged, "default none"); `RetryGuard` (`try_acquire` is true once) states the one-retry rule as the caller's obligation. Test `kerberos_skew_retry_time_is_bounded_and_guarded` (edge of the window, years away, no recovery data, the guard).
- **H8, partly settled by reading, implemented as tolerance.** MS-KILE 2.2.2 says the `data-value` of `KERB_AP_ERR_TYPE_SKEW_RECOVERY` is "NULL" while the ASN.1 is `[2] OCTET STRING OPTIONAL`, which can carry only absence or an octet string. The text does not say what the NULL looks like on the wire. `KerbErrorData::decode` now accepts a `[2]` whose content is exactly `05 00` (an ASN.1 NULL) as present and empty (`Some(vec![])`), and nothing else non-OCTET STRING (`[2] { 05 01 00 }`, `[2] { 02 00 }`, an empty `[2]` are refused). That is this crate's reading of the word "NULL", not a captured form, and the encoder never writes it. Test `kerberos_error_data_accepts_a_literal_null_data_value`.
- **H9, documentation only (by design).** The brief gave no text for H9; recorded as the design points of the module that bear on it: nothing in the module retries, reads a clock or draws randomness (time, nonces and confounders are inputs), a `KRB-ERROR` is decoded and classified and never acted on, and the pre-authentication failure rule of the "Account lockout" module section stands.
- **H10, stale text fixed.** `src/credssp.rs` (`KerberosConfig`) said the session key must be an AES key and that RC4-HMAC GSS tokens are not built; they are, since 2026-12-02 (`kerberos_credssp_rc4_session_key_is_accepted_and_a_bogus_mic_is_refused`). `docs/notes/credssp.md` carried the same claim and the old test name; both corrected. `kerberos.rs` already described the RC4 tokens correctly at this base.
- **H11, documented.** The case fold of names (`fold_char`, used by `names_eq` and `principals_eq` and through them by every reply and ticket name check) is an unverified reading of MS-KILE 3.1.5.7 (single-character lower-case mapping inside the BMP, exact above it, no normalization), not a table from Windows. It is now documented as the single policy point of name comparison, with the direction of the possible error (a refusal where Windows accepts is safe; an acceptance where Windows refuses is possible in principle) and the advice to compare exact strings where a name decides an authorization. Test `kerberos_name_fold_is_the_documented_policy_point` pins the documented behaviour.

## Review follow-up (2026-12-02): PBKDF2 bounds and the wrap-style decision

- `crypto::pbkdf2_hmac_sha1` used `Vec::with_capacity(len + 20)` (overflow for a huge `len`) and ran any `u32` iteration count. It keeps its signature and now returns an empty vector for every request that the new `crypto::pbkdf2_hmac_sha1_limited(password, salt, iterations, len, max_iterations) -> Result<Vec<u8>, Error>` refuses: zero iterations (`Error::Invalid`, previously also an empty vector), iterations over `MAX_PBKDF2_ITERATIONS` (2^24) or over the caller's own ceiling (`Error::TooLong`; pass `u32::MAX` to reach the whole 32-bit range), and `len` over `MAX_PBKDF2_LEN` (1024) or one whose `len + 20` overflows (`Error::TooLong`). The AS client's own `MAX_S2K_ITERATIONS` check is unchanged. `crypto::n_fold` computes its least common multiple with `checked_mul` and documents the panic. Other `with_capacity(a + b)` sites sum the lengths of slices already in memory, so they cannot overflow. Test: `pbkdf2_bounds_length_and_iterations`; the RFC 3962 Appendix B vectors and the robustness cases (zero iterations give an empty vector) are unchanged.
- **Decision required before use against Windows.** `WrapStyle::MsKile` (the default) sends sealed `EC` 16 and `RRC` 28, unsealed `RRC` 12, and rotates the body by the `RRC` field. `WrapStyle::MsKileLiteral` sends the same fields but rotates by `RRC + EC` (44 sealed), the other reading of MS-KILE 3.4.5.4.1's "rotated by RRC+EC bytes". `WrapStyle::Rfc4121Plain` sends `EC` 0 and `RRC` 0 and does not rotate. Nothing in the specifications read settles which one a Windows acceptor accepts; only a live capture does. The default was not changed. The same paragraph is in the rustdoc of `WrapStyle` and `CredSsp::with_kerberos`.


## `EncTicketPart` and the RC4 confounder (2026-12-03)

- `EncTicketPart` (RFC 4120 5.3, read with `rfc_read`): decode, encode, `open` (decrypt `Ticket.enc_part` with key usage 2 and decode) and `check_validity` (3.2.3: `INVALID` flag or a start time, `authtime` when absent, later than now by more than the skew is `KRB_AP_ERR_TKT_NYV`; an end time earlier than now by more than the skew is `KRB_AP_ERR_TKT_EXPIRED`). Strict DER, unknown trailing fields above `[10]` skipped, `KerberosFlags` under 32 bits refused as elsewhere. The transited contents stay octets: `DOMAIN-X500-COMPRESS` (3.3.3.2) is not expanded. Vector: `tests/kerberos.rs::ENC_TICKET_PART_HAND_DER`, assembled by hand from the ASN.1, not from the encoder; no specification dump exists.
- Error code constants 31 to 36, 40, 44, 45, 50, 51 and 60 (RFC 4120 7.5.9). Flag masks `INVALID` (bit 7) and `TRANSITED_POLICY_CHECKED` (bit 12).
- Bug fixed: `CredSsp::with_kerberos` passed 16-octet confounders to `GssContext::wrap`, which RC4-HMAC refuses (8 octets, RFC 4757 7.3), so every RC4 exchange failed after the AP-REP. It now slices `KerberosConfig::confounders` by `GssContext::wrap_confounder_len`. Regression: `kerberos_credssp::kerberos_credssp_exchange_with_an_rc4_session_key` (failed with `Invalid("confounder length")` before).
- `pbkdf2_hmac_sha1` was already bounded on the base commit (`checked_add`, `MAX_PBKDF2_LEN`, `MAX_PBKDF2_ITERATIONS`, the `_limited` form), tested by `pbkdf2_bounds_length_and_iterations`; a test of the plain function's empty-vector refusals was added.

- Acceptor additions of 2026-12-03 (server policy): `KRB_AP_ERR_MODIFIED` (41, RFC 4120 7.5.9, MS-KILE 3.4.5), `KerbErrorData::skew_recovery` (MS-KILE 2.2.2, `data-value` read as absent, unverified against Windows) and `ap_options_from_authorization_data` (the reader that pairs with `ap_options_authorization_data`; first `AD-IF-RELEVANT` only, MS-KILE note 85 as cited in the code). Tests are in `tests/credssp_server.rs`; details and open questions in `credssp-server.md`.
