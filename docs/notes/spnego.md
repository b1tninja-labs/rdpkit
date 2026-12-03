# Notes: row `SPNEGO-wrapped NTLM tokens` (`src/spnego.rs`, `CredSsp::with_spnego`)

What was read, by reference. No specification text is held here.

| Source | Status | Facts taken |
| --- | --- | --- |
| RFC 4178 4.2, 4.2.1, 4.2.2 | read (through `rfc_grep`; `rfc_read` failed in this session) | `NegotiationToken` CHOICE `[0]`/`[1]`; `NegTokenInit` and `NegTokenResp` field tags and order; `negState` values 0 to 3; only the first token is in the GSS-API framing; `reqFlags` should be omitted |
| RFC 4178 4.2.1 paragraph 7 (lines 453 to 462) | not read | the grep skipped these lines of the ContextFlags remark; DER trailing-zero-bit rule for `reqFlags` is this crate's reading of X.690 and is only partly enforced (padding bits must be zero; trailing zero octets are accepted) |
| RFC 4178 5 | read | `mechListMIC` input is the DER of `MechTypeList`, not the `[0]` field; when the initiator sends the last mechanism token the MIC is optional unless the acceptor said `request-mic`; the acceptor then answers with a MIC and `accept-completed` and the initiator must verify it |
| RFC 4178 Appendix D | read | the DER prefix of the MIC input; Kerberos V5 OID bytes |
| RFC 4178 Appendix A (ASN.1 module) | not read | tagging taken from the dump in MS-SPNG 4: every `[n]` is EXPLICIT (`a0 1a 30 18 ...`, `a2 .. 04 ..`) |
| RFC 2743 3.1 | read (`rfc_grep`) | `[APPLICATION 0] IMPLICIT SEQUENCE { thisMech, innerContextToken }`, tag `0x60`; subsequent tokens unframed |
| MS-SPNG 2.2.1 | read | `NegTokenInit2`: same outer tag as `NegTokenInit`, adds `negHints [3]` and moves `mechListMIC` to `[4]` |
| MS-SPNG 2.2.2 | read, not built | the Negotiate Late Fallback `mechTypes [4]` of `negTokenResp` |
| MS-SPNG 3.1.5.1 | read, not built | the extended mechTypeList with delimiter OIDs is for Negotiate Late Fallback only; this client does not offer it, so the plain list is the MIC input |
| MS-SPNG 3.1.5.5 | read | `reqFlags` is not integrity protected and the acceptor ignores it |
| MS-SPNG 3.2.5.1, 3.3.5.1 | read | with NTLM, save the handle before generating or validating the `mechListMIC` and restore it after, so the MIC and the first application-signed message share RC4 key state |
| MS-SPNG 4 | read | one dump: a `NegTokenInit2` with SPNEGOEX and NLMP offered. It gives the NTLM OID bytes (`2b 06 01 04 01 82 37 02 02 0a`), the SPNEGO OID bytes, and a byte-exact vector for the framing, `mechTypes`, `mechToken` and `negHints` |
| MS-SPNG 1.3.3 | read | client-initiated flow: `negTokenInit`, then `negTokenResp` |
| MS-NLMP 3.4.8, 3.4.9 | read | `GSS_GetMICEx` and `GSS_VerifyMICEx` pages are interface tables only ("identical to GSS_GetMIC"); nothing about the token layout |
| MS-NLMP 3.4.2, 3.4.4.2 | read (see `credssp.md`) | the signature this crate uses as the MIC token |

## Built

- `spnego`: DER encode and decode of `NegTokenInit` (including the MS-SPNG `negHints` variant, kept raw), `NegTokenResp`, the `InitialContextToken` framing for the first token, `mech_list_der`. Strict DER (definite minimal lengths, field order, no repeats, no trailing octets; unknown context fields above the known ones are skipped, RFC 4178 6, see below; OID content minimal base-128, `negState` 0 to 3, `reqFlags` at most 32 bits with zero padding). Bounded: tokens over 1 MiB, more than 16 mechanisms, OIDs over 32 octets are errors. Decoding never panics (tests truncate and flip every byte).
- `NtlmSession::sign_restoring_handle` and `verify_restoring_handle`: sign or verify, then put the RC4 handle back.
- `CredSsp::with_spnego(true)`: NEGOTIATE in a framed `NegTokenInit` offering only NTLM; the server's first reply must be a `NegTokenResp` with `negState` accept-incomplete or request-mic, `supportedMech` (if present) NTLM, and a `responseToken`; AUTHENTICATE in a `NegTokenResp` with `responseToken` and a `mechListMIC` (always sent, although RFC 4178 5 makes it optional unless `request-mic`); `pubKeyAuth` sealed after the MIC from the same RC4 state. The server's second `TSRequest` must carry a `NegTokenResp` with `negState` accept-completed (or absent) and a `mechListMIC` that verifies; otherwise the exchange fails. The default stays bare NTLM.

## Tests

- `spnego_ms_spng_4_negtokeninit2_vector`: the only specification vector. Decodes the 353-octet dump, checks the two OIDs, the 254-octet `mechToken` (`NEGOEXTS`), the hint string, re-encodes to the identical bytes, and every truncation fails.
- `spnego_ntlm_negtokeninit_exact_bytes`, `spnego_negtokenresp_roundtrip_and_fields`, `spnego_rejects_malformed`, `spnego_debug_shows_lengths_only`: hand-derived from the DER rules. Not specification vectors.
- `credssp_spnego_wrapped_ntlm_exchange` (the former stub): full exchange at versions (6,6), (5,5), (4,4), (2,2) against a test server on `NtlmSession`; the client MIC is compared with one rebuilt by hand (HMAC-MD5 over sequence 0 and the DER mechanism list, RC4 from the start of the sealing key stream); `pubKeyAuth` is shown to use the same keystream start and sequence number 1; six failure cases (missing or wrong closing MIC, `reject`, missing closing token, bare challenge, wrong `supportedMech`) all fail.
- **No specification or capture vector exists for the MIC token, the `NegTokenResp` carrying AUTHENTICATE, or the whole SPNEGO CredSSP exchange.** Everything beyond the dump above is self-consistency; a misreading shared by the client and the test server would pass.
- Mutation: removing the handle restore in `sign_restoring_handle` made the exchange test fail; reverted.

## Inconsistencies and ambiguities

- MS-SPNG 3.3.5.1 restores the RC4 handle only. It does not say what happens to the sequence number; this crate lets it advance, so `pubKeyAuth` is sequence 1 and a peer that rewinds the sequence number too would not interoperate. Unverified against a real peer.
- Whether the MIC token for NTLM is the bare 16-octet signature: MS-NLMP 3.4.8 says only "identical to GSS_GetMIC()". Assumed from 3.4.2.
- RFC 4178 5 says a legacy-Windows-compatible initiator should not send a MIC when it is not required; MS-NLMP/MS-SPNG require the handle dance when it is sent. This client always sends it, and requires the server's closing MIC (RFC 4178 5, case c I). A server that omits the closing MIC fails here.
- The MS-SPNG 4 dump is a `NegTokenInit2` (server initiated); no client `NegTokenInit` dump exists.
- MS-CSSP 2.2.1.1 does not say whether `negoTokens` under SPNEGO holds the first token framed. This crate frames the first (RFC 4178 4.2) and leaves the rest bare.

## Review of 2026-12-02, finding C7 (Negotiate Late Fallback)

Re-read: MS-SPNG 2.2.2, 3.1.5.1, 3.1.5.4, 3.3.5, 4, and the Late Fallback sentences of 3.1.1.

- **Confirmed as a gap, not a defect in the path this crate uses.** What the text fixes: the extended `mechTypeList` that is the `mechListMIC` input "when Negotiate Late Fallback is supported by both parties" is built as initiator delimiter plus initiator `mechTypes`; then, from the acceptor's first `negTokenResp`, acceptor delimiter, acceptor `mechTypes` and `supportedMech`; then one delimiter plus new `supportedMech` per fallback (3.1.5.1 steps 1 to 3; delimiter OIDs and their DER are tabulated there). It is signalled by the acceptor's first `negTokenResp` carrying `mechTypes [4]` (2.2.2: "MUST be present only in the first negTokenResp ... when both parties support" it, `supportedMech` present and equal to its first entry) and by the OID 1.3.6.1.4.1.311.2.2.40 (3.1.5.4).
- **What the text does not say**, which is why the extended MIC is not implemented: how the initiator announces support (whether its `NegTokenInit` `mechTypes` carries the Late Fallback OID, and where in the list), and whether the initiator delimiter and list in step 1 are built only after the acceptor's `mechTypes` arrives; the MS-SPNG 4 example is a `NegTokenInit2` with SPNEGOEX and NLMP and has no Late Fallback token, so no byte-exact vector exists to check any reading. The rule cannot be stated exactly, so by the task's own condition it is left open.
- **Can the CredSSP client trigger it?** No. The client offers a one-element list (NTLM) and never offers the Late Fallback OID, so no acceptor has grounds to send `[4]`, and the `mechListMIC` input stays the plain DER `MechTypeList` (RFC 4178 5), as implemented. If a server sends `mechTypes [4]` regardless, `NegTokenResp::decode` fails closed (unknown field after `mechListMIC`) and the exchange fails; it is not ignored, because ignoring it would leave the client computing and verifying a MIC over a list the server did not use. Test: `c7_negtokenresp_with_late_fallback_mech_types_is_refused` (the same token without the field decodes, so the failure is the field).
- Open: the initiator-side signalling; the extended list against a vector; interaction with the `request-mic` first reply (see Not built).

## Review of 2026-12-02, item 5 (unknown fields)

Confirmed: RFC 4178 6 says "Implementations receiving unknown fields MUST ignore these fields" (read from the local mirror text; `rfc_read` failed). The decoders used to refuse anything after the last known field. Now `decode_negotiation_token` skips, after the known fields have been read in order, context-tagged constructed fields `[n]` with `n` above the highest known (`NegTokenResp`: above 4; `NegTokenInit`: above 4, 4 being the MS-SPNG `mechListMIC` after `negHints`), and each skipped field must still be a well-formed DER TLV. Still errors: a repeated or out-of-order known field (its tag is at or below the known range), a primitive or non-context tag, a bad length, trailing octets. Not skipped: `[4]` of a `NegTokenResp`, the MS-SPNG Late Fallback `mechTypes` (C7 above), because ignoring it would leave a MIC computed over a list the server did not use; this is a deliberate exception to RFC 4178 6 and `c7_negtokenresp_with_late_fallback_mech_types_is_refused` is unchanged. The "decode then encode returns the input" property no longer holds for tokens carrying unknown fields. Test: `spnego_unknown_extension_fields_are_ignored`.

## Not built

- Server side of SPNEGO and `NegTokenInit2` generation; Negotiate Late Fallback (extended mechList, `negTokenResp` `[4]`); Kerberos and SPNEGOEX (NEGOEXTS is carried as opaque `mechToken` in the vector only); `reqFlags` semantics; a client that falls back when the server picks another mechanism; the case where the server's first reply is `request-mic` and carries a MIC to verify (`request-mic` is accepted but a MIC in the first reply is not checked).

## Kerberos mechanism (client side)

The CredSSP client can offer Kerberos inside SPNEGO (`CredSsp::with_kerberos`; details, sources and the unverified list in `docs/notes/credssp.md`). **Not checked against a real KDC or Windows server**; the only acceptor is a test-file one built from this crate's primitives.

- `mechTypes` is the chosen Kerberos OID then the other one (1.2.840.48018.1.2.2 and 1.2.840.113554.1.2.2; MS-SPNG 3.1.5.2 and product notes 5 and 10 read). The optimistic `mechToken` is the AP-REQ framed per RFC 4121 4.1 with the chosen OID; the acceptor must answer `supportedMech` with that same OID, else the client fails with `Unsupported` (no fallback).
- `mechListMIC` is the RFC 4121 MIC token (`GssContext::get_mic`) over the plain `MechTypeList` DER (RFC 4178 5; Late Fallback not offered). With Kerberos the acceptor sends the last mechanism token (RFC 4178 5 case b): the client demands its MIC with `accept-incomplete` or `request-mic`, verifies it, and replies with `accept-completed` and its own MIC; with `accept-completed` the MIC is optional (case b III, MS-SPNG note 8) and, if absent, nothing is sent back (`docs/notes/credssp.md`). The NTLM RC4 handle restoration (MS-SPNG 3.3.5.1) has no Kerberos counterpart.
- Not built: the acceptor side, fallback to or from NTLM, and anything about `NegTokenInit2` for Kerberos.

## Interop changes of 2026-12-02

No change in `spnego.rs`; the OID acceptance is in `credssp.rs` (see `credssp.md`, `kerberos.md`). MS-SPNG 3.3.5: a later `supportedMech` is ignored, as the closing-token path already did.

## Second reading (2026-12-03, independent reader)

Read before the code: RFC 4178 Appendix A (the whole ASN.1 module, lines 862 to 923, through `rfc_grep` because `rfc_read` of section refs and line ranges failed in this session) and section 4 (EXPLICIT TAGS, DER); MS-SPNG 2.2.1 (`NegTokenInit2`, `NegHints`) and 2.2.2 (`negTokenResp` with `mechTypes [4]`).

**Result: no mismatch.** `NegotiationToken` CHOICE `[0]` init and `[1]` resp, both EXPLICIT; `NegTokenInit` fields `mechTypes [0]`, `reqFlags [1]`, `mechToken [2]`, `mechListMIC [3]`; `NegTokenResp` fields `negState [0]` ENUMERATED 0 to 3, `supportedMech [1]`, `responseToken [2]`, `mechListMIC [3]`; `NegTokenInit2` `negHints [3]` and `mechListMIC [4]`; the late-fallback `mechTypes [4]` of the response, which the decoder refuses on purpose (C7). The three OID constants decode to 1.3.6.1.5.5.2, 1.3.6.1.4.1.311.2.2.10 and 1.2.840.113554.1.2.2 (compared as dotted arcs in the test, not as bytes).

Appendix A closes the "RFC 4178 Appendix A (ASN.1 module): not read" row of the table at the top: the tagging is now read from the RFC itself, not only from the MS-SPNG dump. MS-CSSP was not re-read in this pass (the question whether `negoTokens` under SPNEGO is framed stays as noted above).

**Tests** in `tests/second_reader.rs`: `spnego_negtokeninit_field_order_and_tags_match_rfc_4178_appendix_a`, `spnego_negtokenresp_field_order_and_tags_match_rfc_4178_appendix_a`, `spnego_negstate_values_match_rfc_4178_appendix_a`, `spnego_negtokeninit2_tags_match_ms_spng_2_2_1`, `spnego_oids_are_the_ones_the_specifications_print`; hand-assembled byte strings with every optional field present. Mutation: encoding `responseToken` as `[3]` failed the response table; reverted.

Observations, not defects:

- MS-SPNG 2.2.1 prints `mechTypes [0]` as OPTIONAL in `NegTokenInit2`; `decode_body` requires it. RFC 4178 makes it mandatory in `NegTokenInit`. Left as is: the only vector has it, and a token without it names no mechanism.
- `ContextFlags` is `BIT STRING (SIZE (32))` with named bits; DER drops trailing zero bits of a named bit string, so one to five contents octets are accepted. Unchanged.

## Key usage numbers (second reading, 2026-12-03)

RFC 4120 7.5.1 (read) lists 1 PA-ENC-TIMESTAMP, 3 AS-REP encrypted part under the client key, 6 PA-TGS-REQ authenticator checksum, 7 the authenticator, 8 TGS-REP encrypted part under the session key, 9 under the authenticator subkey, 11 AP-REQ authenticator, 12 AP-REP encrypted part; RFC 4121 2 (read through `rfc_grep`) gives 22 acceptor seal, 23 acceptor sign, 24 initiator seal, 25 initiator sign. `kerberos::usage` matches on all twelve. `kerberos_key_usage_numbers_match_rfc_4120_7_5_1_and_rfc_4121_2` writes the table out literally; mutating the usage 9 constant failed it; reverted. Not covered: 2, 4, 5, 10, 13 to 15 and 19, which this crate does not use.
