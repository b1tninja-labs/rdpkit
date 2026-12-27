# Notes: rows `rdp.credssp` and `rdp.no-credential-leak` (CredSSP TSRequest, NTLM v2 client)

What was read for `src/credssp.rs` and `tests/credssp.rs`, by reference. No specification text is held here.
This file is a hand-off for whoever updates `docs/sources.md` and `ROADMAP.md`.

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-CSSP 2.2.1 (TSRequest) | read | ASN.1 of `TSRequest`; field tags `[0]`..`[5]`; versions 2 to 6; `errorCode` is a 32-bit INTEGER; `clientNonce` is 32 octets; larger versions are treated as the newest understood |
| MS-CSSP 2.2.1.1 (NegoData) | read | `SEQUENCE OF SEQUENCE { negoToken [0] OCTET STRING }` |
| MS-CSSP 2.2.1.2, 2.2.1.2.1 | read | `TSCredentials` (`credType` 1, 2, 6) and `TSPasswordCreds` ASN.1 |
| MS-CSSP 2.2.1.2.2, 2.2.1.2.3 | not read | smart-card and remote-guard bodies are carried as opaque octets |
| MS-CSSP 3.1.5 | read | message sequence; version 5/6 hash `SHA256(magic NUL, nonce, SubjectPublicKey)` with the magics "CredSSP Client-To-Server Binding Hash" and "CredSSP Server-To-Client Binding Hash"; version 2 to 4 public key plus one; `errorCode` aborts the client |
| MS-CSSP 4 | read | the unencrypted `authInfo` dump (275 octets) is a decode and byte-exact re-encode vector |
| MS-NLMP 2.2.1.1, 2.2.1.2, 2.2.1.3 | read | NEGOTIATE, CHALLENGE and AUTHENTICATE layouts, field triples, payload rules |
| MS-NLMP 2.2.2.1 | read | AV_PAIR layout, ids 0 to 10, `MsvAvFlags` bit 0x2 means MIC provided |
| MS-NLMP 2.2.2.5 | read | NegotiateFlags; masks derived from the field diagram (bit 0 is the most significant) |
| MS-NLMP 2.2.2.7, 2.2.2.8, 2.2.2.10 | read | `NTLMv2_CLIENT_CHALLENGE`, `NTLMv2_RESPONSE`, `VERSION` |
| MS-NLMP 2.2.2.2, 2.2.2.3, 2.2.2.4, 2.2.2.6 | not read | `Single_Host_Data`, LM/NTLMv1 responses |
| MS-NLMP 3.1.5.1.1, 3.1.5.1.2 | read | client NEGOTIATE flags; AUTHENTICATE construction, timestamp rule, Z(24) LM rule, key exchange, MIC |
| MS-NLMP 3.3.2 (NTLM v2 Authentication, ref `3.3.2-2`) | read | NTOWFv2, ComputeResponse, NTProofStr, SessionBaseKey |
| MS-NLMP 3.4.5.1 | read | NTLM v2 KXKEY is the session base key |
| MS-NLMP 4.2.1, 4.2.4.1.1 to 4.2.4.1.3, 4.2.4.2.1 to 4.2.4.2.3, 4.2.4.3 | read | the worked example, used as vectors for every step and for the whole AUTHENTICATE_MESSAGE |
| MS-NLMP 2.2.2.9, 2.2.2.9.1, 2.2.2.9.2 | read | the 16-octet `NTLMSSP_MESSAGE_SIGNATURE` in both forms |
| MS-NLMP 3.4, 3.4.1, 3.4.2, 3.4.3 | read | connection-oriented rules (sealing keys computed once, one handle each way), SEAL = RC4 of the message then MAC over the plaintext |
| MS-NLMP 3.4.4.1, 3.4.4.2 | read | MAC without extended session security (CRC32, RC4-encrypted pad, checksum and sequence number) and with it (HMAC-MD5 over sequence number and message, first 8 octets, RC4-encrypted only with key exchange) |
| MS-NLMP 3.4.5.2, 3.4.5.3 | read | SIGNKEY, all SEALKEY branches (128, 56, 40 bit; LM key; plain); magic strings null-terminated |
| MS-NLMP 3.4.6, 3.4.6.1 | read | GSS_WrapEx: NTLMv2 signs all buffers |
| MS-NLMP 4.2.2.4, 4.2.3.4, 4.2.4.4, 4.2.2.2.3, 4.2.3.1.3, 6 | read | the three GSS_WrapEx vectors, the keys they need, CRC32 named (polynomial not stated) |
| MS-NLMP 3.4.4.3 (without SIGN), 3.4.7 to 3.4.9 (unwrap, MIC calls) | not read | `unseal` mirrors the wrap; no separate MIC call is built |
| MS-CSSP 1.7, 2.2.1 (prose) | read | `authInfo` and `pubKeyAuth` "carry the message signature and then the encrypted data"; version 5+ `pubKeyAuth` holds a hash; `clientNonce` only for 5+; higher peer version treated as the one understood |
| MS-SPNG 3.1.5.1, 3.3.5.1 | read, built (`docs/notes/spnego.md`) | mechListMIC input, and the RC4 key state shared by the mechListMIC and the first signed message (so a SPNEGO exchange consumes sequence number 0 before `pubKeyAuth`) |
| RFC 6234 section 8.2.2 (K constants), 8.5 (SHA-256 vectors 1 to 4, 6) | read | SHA-256 round constants and test vectors; vectors 5 and 7 to 10 are bit-length inputs and are not run |
| RFC 1320 Appendix A, RFC 1321 Appendix A, RFC 2202 section 2 | read | MD4 (7), MD5 (7) and HMAC-MD5 (7) vectors; all pass. `rfc_read` reports 3 verified errata on RFC 1320 and 5 on RFC 1321; none were opened and the vectors agree with the code, so none was needed |
| RFC 2104 | not read | HMAC-MD5 construction (ipad 0x36, opad 0x5c, 64-octet block) was written from the construction already pinned by the RFC 2202 vectors; those 7 vectors include a key of 80 octets and one of 25 |
| RC4 | no document read | no RFC defines it; the implementation is checked by the MS-NLMP 4.2.4.2.3 vector only |
| ITU-T X.690 clause 8, 10 | not re-read | DER rules (definite minimal length, minimal INTEGER) taken from the note in `docs/notes/mcs.md`, where 8.1.3 and 8.3 were read |

## What is built

- `TsRequest`, `TsCredentials`, `TsPasswordCreds`: DER encode and decode, strict (indefinite and non-minimal lengths, non-minimal INTEGERs, out-of-order fields, trailing octets and a `clientNonce` that is not 32 octets are errors).
- `NegotiateMessage`, `ChallengeMessage`, `AuthenticateMessage`, AV_PAIR parse and encode.
- `ntowf_v2`, `compute_ntlmv2_response` (NTProofStr, NT and LM responses, session base key), `compute_mic`, `NtlmClient` (NEGOTIATE, then AUTHENTICATE with key exchange through RC4 and optional MIC).
- `crypto::{md4, md5, hmac_md5, rc4, Rc4, crc32, sha256}`; `Rc4` is the stateful handle sealing needs.
- `sign_key`, `seal_key` (all branches), `NtlmSession` (client or server role; `seal`, `unseal`, `seal_message`, `unseal_message`, `sign`; connection-oriented only; datagram mode is `Unsupported`).
- `client_binding_hash`, `server_binding_hash`, `public_key_plus_one`, `subject_public_key` (contents of the BIT STRING of a `SubjectPublicKeyInfo`).
- `CredSsp` client state machine over bare NTLM tokens (`start`, `receive`, `is_complete`, `server_error`, `negotiated_version`): NEGOTIATE; AUTHENTICATE plus sealed `pubKeyAuth` (and `clientNonce` for 5+); verification of the server's `pubKeyAuth`; sealed `authInfo`. `errorCode` aborts at once and is readable through `server_error`. The TLS public key, nonce, randomness and clock come from the caller (`CredSspConfig`).
- `Credentials`, `SecretKey`, `SecretBytes`, `Rc4`, `NtlmSession`, `CredSsp` and every message type redact on `Debug`; the module returns only the crate `Error`, whose payloads are `&'static str`.

## Test status

`negotiate_with_ntlm_against_recorded_server`: the "recorded server" is the CHALLENGE_MESSAGE of MS-NLMP 4.2.4.3, the only server transcript in the specifications read. The client reproduces the AUTHENTICATE_MESSAGE of the same section byte for byte (NTOWFv2, session base key, LMv2, NTLMv2 response, RC4-encrypted session key all match their own vectors too), and both tokens round-trip inside a `TSRequest`. This is the NTLM leg of CredSSP negotiation only. A capture of a real server, SPNEGO wrapping and the `pubKeyAuth` / `authInfo` ciphertexts are not covered; see Not built.

Sealing and `CredSsp`:

- `ntlm_seal_ms_nlmp_4_2_4_4`, `ntlm_seal_ms_nlmp_4_2_3_4`, `ntlm_seal_ms_nlmp_4_2_2_4_without_extended_session_security`: the sealing key, signing key, ciphertext, checksum and signature of each GSS_WrapEx example, byte for byte (all three MAC variants). `sha256_rfc6234_vectors`: RFC 6234 vectors 1 to 4 and 6.
- `credssp_exchange_with_sealed_pub_key_auth` (the former stub, now real): a full exchange for version pairs (6,6), (5,5), (6,4), (4,4), (3,6), (2,2) against a test server built from `NtlmSession` in the server role and the 4.2.4.3 CHALLENGE. The client's AUTHENTICATE equals the specification dump; the server opens `pubKeyAuth` and `authInfo` and decodes the `TSPasswordCreds`.
- **No specification vector exists for the `pubKeyAuth` or `authInfo` ciphertexts, the binding hash or the public key plus one.** MS-CSSP 4 shows an unencrypted smart-card `authInfo` only. Those steps are tested for self-consistency: an independent construction in the test (`binding_hashes_include_the_nul_and_order_magic_nonce_key`), and a peer opening what the client sealed. A mistake that both sides of this crate share (for example the NUL, or which octets the public key covers) would pass; the NUL and order are pinned by the test against a hand concatenation, and a mutation dropping the NUL failed that test (and not the exchange test, as expected).
- Mutation check: sealing with the MAC computed before the encryption failed the 4.2.4.4 and 4.2.2.4 tests and the exchange; reverted.
- `credssp_client_rejects_bad_servers`: server `errorCode`, wrong state order, missing token, wrong nonce hash, flipped ciphertext bit, reflected client message, bad constructor input.
- `credssp_spnego_wrapped_ntlm_exchange` (the former stub, now real): the SPNEGO-wrapped exchange, see `docs/notes/spnego.md`.

`no_credential_in_logs_or_exceptions` (now also covers `NtlmSession`, `Rc4`, `SecretBytes`, `CredSsp` at each stage, the sealed token and `CredSsp` errors): a distinctive password is pushed through every type's `Debug` and `{:#?}`, `Credentials` `Display`, and 100+ error values; the check covers the text, the decimal byte list, and hex, in UTF-8 and UTF-16LE. The detector is itself asserted to fire on known leaks. Broken once on purpose (a `Debug` printing the password, a `Debug` printing the UTF-16LE bytes): the test failed both times, then was reverted.

## Decisions

- The error type is the crate `Error` unchanged (`&'static str` payloads). No variant can carry credential material, by construction, so no new variants were added.
- `Credentials` shows domain and user in `Debug`; only the password and derived keys are redacted.
- Zeroing on drop is best effort (`black_box`), since `unsafe` is forbidden and there is no volatile write. The DER of `TsPasswordCreds` holds the password in the clear by design.
- Randomness and the clock are inputs (`AuthInputs`), as sans-I/O requires. The client challenge, the random session key and the fallback time are the caller's.
- When the challenge has `MsvAvTimestamp`, its value is used as `Time` and the LM response is `Z(24)` (both from 3.1.5.1.2, where they are SHOULDs).
- Strings in AUTHENTICATE are UTF-16LE; an OEM-only challenge (`NEGOTIATE_UNICODE` clear) is `Unsupported`.
- `TsRequest.version` encodes only 2 to 6 but decodes anything from 2 up.

## Spec inconsistencies and ambiguities (recorded, not resolved)

- MS-NLMP 4.2.4.3: the CHALLENGE flags are `0xe28a8233` and the AUTHENTICATE flags are `0xe2888235`. 2.2.1.3 says AUTHENTICATE flags are those negotiated in the previous messages; here the OEM and TARGET_TYPE_SERVER bits are cleared and REQUEST_TARGET is set. The test passes the dump's flags explicitly (`AuthInputs.flags`); by default the client echoes the challenge's.
- MS-NLMP 4.2.4.3: the AUTHENTICATE dump has a Version field and no MIC (header 72 octets), while 2.2.1.3 draws a MIC after Version. MIC presence is therefore detected from `MsvAvFlags` bit 0x2 in the NT response; that rule is this crate's reading, not stated in the specification.
- MS-NLMP 4.2.4.1.3 prints `temp` starting mid-row (its first row is truncated in the rendering read) and with a `δ∩j` transliteration of the ASCII column; the bytes were taken from the AUTHENTICATE dump instead.
- MS-NLMP 3.1.5.1.2 has the text "th11302e current version" in the Version sentence, an editorial slip; the intent (the current VERSION) is clear.
- MS-NLMP 2.2.2.5: the AUTHENTICATE `NegotiateFlags` description for connection-oriented mode says "the set of bit flags negotiated in the previous messages"; whether that is the CHALLENGE's flags verbatim is not stated.
- MS-CSSP 2.2.1: `errorCode` is "a 32-bit value encoded as an ASN.1 INTEGER". An NTSTATUS failure code has the top bit set, so the unsigned and signed readings differ (`02 04 c0 ..` against `02 05 00 c0 ..`). This crate encodes the signed 32-bit reading and decodes both. Which one a peer sends is unverified.
- MS-CSSP 4: the dump's printed `creds_len` of 262 is the length of the `[1]` wrapper (the OCTET STRING inside is 258). Consistent with the DER, but a naive reader takes 262 as the body length.
- MS-NLMP 4.2.3.4 prints the signing key as made from `RandomSessionKey` (and the sealing key from "key exchange key cut to 56 bits"). With `RandomSessionKey` = 55..55 the signing key is the 4.2.4.4 one (`4788...`), not the 4.2.3.4 one (`60e7...`); the printed keys and signature follow only from the key exchange key `eb93...` (no key exchange in 4.2.3, so it is the exported session key). The test uses the key exchange key.
- MS-NLMP 4.2.2.4 gives neither flags nor the sealing key. The 16-octet `RandomSessionKey` as sealing key (SEALKEY's final branch, no LM key flag) reproduces all values; the 56-bit flag alone does not change the result since only the LM-key and datagram branches truncate. Identified by trial, not stated.
- MS-NLMP 3.4.4.1 ends with "Set RandomPad to 0", but the 4.2.2.4 assembled signature carries the RC4-encrypted pad (`45c844e5`). The code follows the vector.
- MS-NLMP 3.4.5.3: the datagram branch also requires `NTLMRevisionCurrent >= NTLMSSP_REVISION_W2K3`; the revision is not an input of `seal_key`, so the flag alone selects the branch (datagram sessions are refused anyway).
- MS-CSSP 3.1.5 step 3 prose says the hash covers the SubjectPublicKey "concatenated with" the magic and the nonce; the pseudo-code lists magic, nonce, SubjectPublicKey. The code follows the pseudo-code (unverified against a real peer).
- MS-CSSP 2.2.1 says `errorCode` is used when the negotiated version is 3, 4 or 6; 3.1.5 says "3 or greater". The client honours `errorCode` at any version.
- MS-CSSP 3.1.5 step 4 for version 2 to 4: "adds 1 to the first byte representing the public key"; overflow of 0xff is not addressed. Decided 2026-12-03: the first octet (the ASN.1 identifier octet, 0x30 for RSA), no carry into the second; a key whose first octet is 0xff (or an empty key) is refused by `CredSsp::new` and `try_public_key_plus_one` instead of wrapped to 0x00. `public_key_plus_one` still wraps and is kept for callers that built tests on it. Tests: `plus_one_is_the_first_octet_without_carry_and_refuses_ff`.
- MS-CSSP 3.1.5 step numbering restarts at 1 after the version-dependent blocks in the rendering read; the sequence was taken from the content, not the numbers.

## Unverified

- That `domainName`, `userName` and `password` of `TSPasswordCreds` are UTF-16LE. MS-CSSP 2.2.1.2.1 says only "OCTET STRING"; the 2.2.1.2.2 smart-card dump in section 4 shows UTF-16LE for the PIN, which this crate extends by analogy.
- That a real server accepts `DEFAULT_CLIENT_FLAGS` (SEAL, 56, 128 and VERSION beyond the 3.1.5.1.1 list). 3.1.5.1.1 says "flags specified by the application"; these are this crate's choice.
- The MIC path (`with_mic`) has no specification vector. It is tested for self-consistency (the HMAC is correct per RFC 2202; the layout follows 3.1.5.1.2), not against a recorded message.
- Header length of an AUTHENTICATE with a MIC (88 octets) is derived from the 2.2.1.3 layout.
- The Windows behaviour behind `<N>` product notes (for example footnote 25 on `NTLMSSP_NEGOTIATE_VERSION`) was not read.

- What "SubjectPublicKey" covers. MS-CSSP 3.1.5 (steps 3 and 4, read 2026-12-03) says "the ASN.1-encoded SubjectPublicKey sub-field of SubjectPublicKeyInfo" and, for version 2 to 4, that the first byte of "the ASN.1 structure corresponding to the SubjectPublicKey field" gets the 1. Decided: the BIT STRING value without its tag, length and unused-bits octet (the DER of `RSAPublicKey` for RSA, first octet 0x30); that reading is the one under which "ASN.1 structure" and "first byte" are consistent. The whole BIT STRING element is the other reading and is not excluded by the text. Test: `the_binding_covers_the_bit_string_contents_not_the_element`. Residual: a live Windows peer (or a capture) is the only thing that settles it; the hash input and the magic order are likewise unconfirmed live.
- That the version sent after the server's first reply is the minimum of the two (2.2.1 says only to treat a higher peer as the version understood), and that the first message carries the client's own version.
- The NTLM keys and signature when the server's CHALLENGE flags differ from the AUTHENTICATE flags: the session uses the flags the client sent.
- Sequence numbers: `pubKeyAuth` is the client's sequence 0 and `authInfo` sequence 1, the server's reply its sequence 0. That holds for bare NTLM tokens; under SPNEGO the mechListMIC is sequence 0 and `pubKeyAuth` is 1, with the RC4 handle restored in between (MS-SPNG 3.3.5.1; the sequence-number half is this crate's reading).
- Raw NTLM in `negoTokens` against a real server: MS-CSSP 3.1.5 describes SPNEGO, Kerberos or NTLM messages and 2.2.1.1 only says "SPNEGO tokens or Kerberos/NTLM messages", but whether a given server accepts a bare NTLM token was not established.
- That RC4 sealing with a 40- or 56-bit key (non-ESS) works as the code does: only the 128-bit ESS branch and 56-bit ESS and plain-16-octet branches are vectors; the LM-key branches are tested by their stated constants only.

## Review of 2026-12-02, findings C1 to C5 (`docs/notes/review-2026-12-02.md`)

Each finding was re-read against MS-NLMP before any change (3.1.5.1.2, 3.1.1.2, 2.2.2.1, 3.3.2, 6).

- **C1 confirmed.** 3.1.5.1.2: "the client MUST determine if the features selected by the server are strong enough for the client authentication policy", and with `ClientRequire128bitEncryption` an unnegotiated 128-bit key returns `SEC_E_UNSUPPORTED_FUNCTION`. The policy itself is not defined by the text, so it is a field set, `NtlmPolicy` (`NtlmClient::with_policy`, `CredSsp::with_ntlm_policy`): `require_128bit` (the MUST; default off because the client has no such setting until the caller sets it), and `require_requested_strength` (every flag of `STRENGTH_FLAGS` the NEGOTIATE carried, SEAL, SIGN, 128, KEY_EXCH, ESS, must survive into the CHALLENGE; default off, `NtlmPolicy::strict()` turns both on and is the setting a `CredSsp` caller should use). UNICODE and TARGET_INFO were already required in the CHALLENGE (`Unsupported` otherwise). Tests: `c1_cleared_strength_flags_fail_when_the_policy_asks_for_it`, `c1_require_128bit_encryption`, `c1_credssp_takes_the_policy`. The defaults stay permissive so existing callers keep working; that is a decision for the owner (a secure default would be `strict()`).
- **C2 confirmed, enforced by default.** The MUST: NTLM v2, signing or sealing in force, CHALLENGE lacking either `MsvAvNbComputerName` or `MsvAvNbDomainName` gives `STATUS_LOGON_FAILURE` (here `Error::Invalid`). Integrity or Confidentiality is read as SIGN or SEAL in the flags being sent. `NtlmPolicy::require_nb_names` (default true) is the escape hatch for a peer that omits them. Test: `c2_netbios_names_are_required_with_signing_or_sealing`.
- **C3 confirmed.** `MicPolicy::Auto` (default) adds the MIC and `MsvAvFlags` bit 0x2 when the CHALLENGE has `MsvAvTimestamp` (the SHOULD) as well as when `AuthInputs::with_mic` is set; `MicPolicy::Explicit` keeps the old behaviour. The MS-NLMP 4.2.4.3 challenge has no timestamp, so that vector and every test that passes `with_mic: false` on it are untouched; a timestamped challenge without a prior `negotiate` now fails with "MIC requested before negotiate" (as the explicit option always did). `NtlmPolicy::channel_bindings` (`ClientChannelBindingsUnhashed`, hashed here with MD5 into `MsvAvChannelBindings`), `target_name` (`ClientSuppliedTargetName`, UTF-16LE without terminator into `MsvAvTargetName`) and `unverified_target_name` (`MsvAvFlags` 0x4) are available; `send_binding_pairs` sends the SHOULD's Z(16) and empty-name forms. All default off because the extra pairs change the NTLMv2 response and with it every 4.2.4 vector. MS-CSSP has no text on channel bindings (a search of its pages for "channel binding" and `MsvAvChannelBindings` found nothing), so what a CredSSP caller puts in `channel_bindings` for the TLS certificate is not specified by anything read; RFC 4121 4.1.1.2 (not re-read: `rfc_read` failed in this session) is where the `gss_channel_bindings_struct` hash is defined. Tests: `c3_mic_defaults_on_when_the_challenge_has_a_timestamp`, `c3_channel_binding_and_target_name_pairs`.
- **C4 confirmed as an unresolved question.** MS-NLMP 3.3.2 uses `Uppercase(User)` and section 6 says only "the uppercase representation of string"; a text search of the MS-NLMP, MS-DTYP, MS-UCODEREF, MS-CIFS and MS-SMB* pages in the local corpus for "uppercase" found no statement of which mapping. `str::to_uppercase` is the full Unicode mapping (`ß` becomes `SS`), which can only be right if Windows does the same. `ntowf_v2` now maps each UTF-16 code unit by its simple one-to-one uppercase and leaves a unit alone when the uppercase is several characters or outside the BMP, which is what a per-code-unit table would do (the review's inference; no document read says Windows does this). OPEN: which mapping Windows applies, and whether it is locale-invariant. ASCII user names (all the vectors) are the same under every candidate. Test: `c4_user_name_is_upper_cased_per_utf16_code_unit`.
- **C5 confirmed, fixed where practical.** A `Wiped` buffer (zeroed on drop with `wipe`, which is `fill`-style stores plus `black_box`) now holds: the padded copy inside MD4, MD5, SHA-256 (the MD4 input is the password), the inner and outer HMAC buffers and the 64-octet key block, the message-word arrays, the DER wrapping levels of `TsPasswordCreds::encode` and `TsCredentials::encode` (buffers are sized up front so `Vec` growth leaves no stale copy), the sequence-number-plus-message buffer of `NtlmSession::mac`, the password UTF-16 in `ntowf_v2`; in `security.rs` the concatenations for the salted hash, MAC and key update, the SHA-1 padded copy, intermediate hashes, and the RSA limb vectors (every replaced accumulator, the base and the result). No behaviour changed (the existing vectors pass untouched). Not testable from safe code: nothing can observe memory after a `Vec` is freed, so the only test is that the helpers zero what they are given (`wipe_helpers_zero_their_buffers`). Still not covered: the `Vec<u8>` results that are handed to the caller, `String` copies of the password inside `Credentials::clone`d values (they wipe on drop), and compiler or allocator copies.

## Server-supplied client pairs in `TargetInfo`, 2026-12-27

MS-NLMP 3.1.5.1.2 (read with `openspecs_read`) has the client add `MsvAvChannelBindings`, `MsvAvTargetName` and `MsvAvFlags` bits 0x2 and 0x4 and says nothing about copies the server put in the CHALLENGE; 2.2.2.1 names no direction for the two pairs and describes 0x2 and 0x4 as the client's statements. Dropping them is this crate's choice: echoed under the proof, a relay could place the real server's values there and pass Extended Protection, and `set` replaced only the first of a repeated pair. The client now removes every 9 and 10, keeps one `MsvAvFlags` with the two bits cleared before its own are set, and returns the server's list unchanged when there is nothing to drop or add. Tests: `server_supplied_channel_bindings_and_target_name_are_dropped`, `server_supplied_av_flags_are_cleared_and_sent_once`, `a_target_info_with_nothing_to_drop_or_add_is_echoed_byte_for_byte`. Not checked against Windows.

## Kerberos mechanism, client side (`CredSsp::with_kerberos`, `tests/kerberos_credssp.rs`)

**Nothing here was checked against a real KDC or a Windows server.** The only peer is an acceptor written in
`tests/kerberos_credssp.rs` from this crate's own primitives, so a misreading shared by both sides passes. No
specification vector exists for any of these tokens.

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-CSSP 3.1.5 (steps 2 to 5) | read | the key under SPNEGO is "a Kerberos subsession key or an NTLM session key"; the client's last SPNEGO/Kerberos token and `pubKeyAuth` go in one `TSRequest`; `pubKeyAuth` and `authInfo` are encrypted with "the confidentiality support of the authentication protocol"; version 5/6 hashes and version 2 to 4 plus-one are mechanism independent, so the existing functions are reused |
| MS-CSSP 2.2.1 | read | `pubKeyAuth` is produced with `GSS_WrapEx()` of the negotiated protocol; `authInfo` carries "the message signature and then the encrypted data" (a sealed RFC 4121 Wrap token is the Kerberos reading; unverified against Windows) |
| MS-SPNG 3.1.5.2, product notes 5, 8, 10 (section 6) | read | standard OID SHOULD be used; Windows offers and accepts both OIDs and prefers the truncated one as the optimistic mechanism; a Windows client fails if the acceptor accepts the truncated-OID token but answers `supportedMech` with the standard OID; with AES Kerberos the `mechListMIC` "has to be processed by the recipient" |
| MS-SPNG 3.2.5 | read | the server answers `supportedMech` with the truncated OID when it accepted the truncated-OID optimistic token |
| MS-SPNG 3.1.5.1 | read | Late Fallback only: not offered, so the plain `MechTypeList` DER is the MIC input |
| MS-KILE 3.1.1.7, 3.2.5.2 | read | the truncated OID exists; the flags a client sets in the authenticator checksum (the caller sets them in `ApReqParams`) |
| RFC 4178 5 (cases b and c), RFC 4121 4.1 | read (`rfc_read` text failed; read through `format='html'`) | with Kerberos and mutual authentication the acceptor sends the last mechanism token (case b): AP-REP with `mechListMIC` and `accept-incomplete`; the initiator verifies it and sends its own MIC with `accept-completed`; every context-establishment token, the AP-REP too, carries the `[APPLICATION 0]` framing and a `TOK_ID` |
| MS-SPNG 3.3.5.1 | read | NTLM RC4 handle restoration only; no Kerberos counterpart is needed |

### Built

- `KerberosConfig` (AP-REQ bytes from `kerberos::build_ap_req`, the ticket session key, the initiator subkey,
  `ctime`/`cusec`/`seq_number` of the authenticator, the OID choice, two 16-octet confounders) and
  `KerberosOid { Microsoft (default), Standard }`. KDC exchanges, the clock and randomness stay with the caller.
  `CredSsp::start` decrypts the authenticator under usage 11 and refuses a configuration that disagrees with it
  (`ctime`, `cusec`, `seq-number`, subkey), an AP-REQ without `mutual-required` or with another etype.
- Message 1: SPNEGO `NegTokenInit` with `mechTypes` = chosen OID then the other, `mechToken` = the AP-REQ framed
  with `gss_frame(chosen, TOK_AP_REQ, ..)`.
- Message 2 in: `NegTokenResp` with `accept-incomplete`, `request-mic` or `accept-completed` (see the review notes
  below for when the MIC may be absent), `supportedMech` (if present) equal to the
  chosen OID (otherwise `Unsupported`, there is no fallback), a framed AP-REP with `TOK_AP_REP` (a `TOK_ERROR` is an
  error), `process_ap_rep` for the mutual-authentication check, the acceptor's sequence number required, and the
  acceptor's `mechListMIC` verified with `GssContext::verify_mic` over the `MechTypeList` DER (required unless the state is
  `accept-completed`).
- Message 2 out: `NegTokenResp` (`accept-completed`, `mechListMIC` from `GssContext::get_mic`) and, in the same
  `TSRequest`, `pubKeyAuth` = `GssContext::wrap` (sealed) of the version 5/6 hash or the version 2 to 4 public key,
  plus `clientNonce` for 5 and 6. The context key is the acceptor subkey, else the initiator subkey, else the session
  key (RFC 4121 2); send sequence = the authenticator's `seq-number`, receive sequence = the AP-REP's.
- Message 3 in: `pubKeyAuth` unwrapped and compared in constant time with the server hash or plus-one value; a
  `negoTokens` entry, if the server sends one, must be a `NegTokenResp` with no state or `accept-completed`, no
  `responseToken`, and a MIC (if any) that verifies. Message 3 out: `authInfo` = sealed Wrap of `TSCredentials`.
- Token order inside the context, which the sequence numbers enforce: client MIC, `pubKeyAuth` wrap, `authInfo`
  wrap; acceptor MIC, `pubKeyAuth` wrap. NTLM is untouched (all NTLM tests still pass).
- Debug redaction: `KerberosConfig` shows the AP-REQ length and `EncryptionKey`'s redacted form; `CredSsp` shows the
  `GssContext`, which redacts. Errors are `&'static str`.

### Tests

`kerberos_credssp_exchange_versions_6_5_2` (versions 6, 5, 2; AES-256 and AES-128; the four initiator/acceptor subkey
combinations; both OIDs), `kerberos_credssp_first_token_shape`, failures: `kerberos_credssp_wrong_server_mic_fails`,
`kerberos_credssp_server_mic_over_another_list_fails`, `kerberos_credssp_replayed_ap_rep_fails` (an AP-REP of
another `cusec`), `kerberos_credssp_missing_ap_rep_or_mic_fails`, `kerberos_credssp_other_acceptor_answers_fail`
(KRB-ERROR, other OID, wrong `negState`, `errorCode`), `kerberos_credssp_final_token_failures` (reflected
`pubKeyAuth`, missing `pubKeyAuth`), `kerberos_credssp_wrong_binding_value_fails_exactly`,
`kerberos_credssp_replayed_server_mic_fails`, `kerberos_credssp_nothing_is_accepted_after_completion`,
`kerberos_credssp_closing_token_rules`, `kerberos_credssp_refuses_a_mismatched_configuration`,
`kerberos_credssp_rc4_session_key_is_accepted_and_a_bogus_mic_is_refused`, `kerberos_credssp_secrets_never_appear_in_debug`.
Mutation: the acceptor-MIC verification in `on_ap_rep` was removed; eight tests failed (the sequence numbers fall out
of step); restored.

### Unverified or policy

- Review of 2026-12-02, item 2 (confirmed). The first acceptor reply used to have to be `accept-incomplete` or
  `request-mic` with a MIC. RFC 4178 5 case b: when the preferred mechanism is chosen the exchange is optional and the
  acceptor may send `accept-completed` with no MIC (III; legacy Windows form, MS-SPNG note 8) or a MIC (I). Now:
  `accept-completed` is accepted with or without a MIC, a MIC that is present is verified (II) and answered with the
  client's own MIC and `accept-completed` (I); `accept-incomplete` and `request-mic` still need the MIC (IV, V); a
  `supportedMech` other than the chosen OID is still `Unsupported`, so a non-preferred mechanism never gets the
  optional path. A MIC that is not exchanged uses no sequence number: the `pubKeyAuth` wrap then carries the
  authenticator's `seq-number` and the server's reply the AP-REP's. In that path the client has no SPNEGO output
  token, so its `TSRequest` carries `pubKeyAuth` without `negoTokens`; MS-CSSP 3.1.5 step 3 says both MUST be present
  when the client sends the last SPNEGO token, and here the last token (the AP-REQ) went in the first message. How a
  Windows server treats that is unverified. Tests: `kerberos_credssp_accept_completed_with_or_without_a_mic`,
  `kerberos_credssp_no_mic_uses_no_sequence_number`, `kerberos_credssp_mic_is_still_required_where_rfc4178_requires_it`.
- Item 3 (confirmed). MS-CSSP 2.2.1 says `pubKeyAuth` is encrypted (and `authInfo` encrypted under the negotiated
  key). The client now opens the server's `pubKeyAuth` with `GssContext::unwrap_sealed`, which refuses a token without
  the Sealed flag before any sequence number is consumed. Test: `kerberos_credssp_unsealed_pub_key_auth_is_refused`.
- Item 4 (confirmed). `KerberosConfig::validate` now also requires the authenticator checksum: type 0x8003, at least
  24 octets, `Lgth` 16 (RFC 4121 4.1.1), and the flags `GSS_C_INTEG`, `CONF`, `MUTUAL` and `SEQUENCE` set (the services
  this client relies on and MS-KILE 3.2.5.2 has the client announce; RFC 4121 4.1.1.1 says flags of services in use MUST
  be set) and `DELEG` clear (not built). Test: `kerberos_credssp_authenticator_checksum_is_checked`.
- Item 6. `gss_channel_bindings` packs the `gss_channel_bindings_struct` per RFC 4121 4.1.1.2 (read from the local
  mirror text, `rfc_read` failing again): in order of declaration, integers and lengths as four little-endian octets,
  lengths always present, values only when non-empty. That is interleaved (type, length, value per member), not four
  words followed by the data as the review described; RFC 2743 has no octet layout. `channel_bindings_hash` is the
  MD5 for the Kerberos `Bnd`; `NtlmPolicy::channel_bindings` takes the packed form (the client hashes it). MS-CSSP has no
  text on channel bindings (searched again), so what goes in `application_data` for TLS is the caller's choice.
  MS-KILE 3.2.5.8 also has a client with channel binding set add `AD-AUTH-DATA-AP-OPTIONS` (143) with
  `KERB_AP_OPTIONS_CBT` (0x4000) to the authenticator; not built. Test:
  `gss_channel_bindings_layout_derived_from_rfc4121`.
- Item 8. The `confounders` reuse hazard is documented on the field with an example, and `CredSsp::start` has a
  `debug_assert!` that the two values differ (test `kerberos_credssp_identical_confounders_are_refused_in_debug_builds`,
  skipped in release). The type is unchanged.
- Whether Windows sends the acceptor `mechListMIC` in its AP-REP reply and with which state, whether it sends an
  acceptor reply after the client's MIC, and the order of MIC and `pubKeyAuth` wrap, is still unverified.
- Sealed Wrap tokens are sent as MS-KILE 3.4.5.4.1 has the sender do it (review item 1): `EC` 16, `RRC` 28 (unsealed:
  `RRC` 12). See `docs/notes/kerberos.md`. Any RRC is accepted on receipt.
- The first sequence numbers (authenticator `seq-number`, AP-REP `seq-number`) are this crate's reading of RFC 4121.
- The service principal for RDP (`TERMSRV/host`) is the caller's business and was not read.
- RC4-HMAC session keys: `GssContext` accepts them now (RFC 4757 section 7 tokens, `docs/notes/kerberos.md`); a Kerberos
  CredSSP over an RC4 key runs, and the test `kerberos_credssp_rc4_session_key_is_accepted_and_a_bogus_mic_is_refused`
  shows a forged MIC is what fails. (This note said the tokens were refused until 2026-12-02; the code had moved on.)

## A security context supplied by the caller (`ContextCredSsp`, `tests/credssp_context.rs`)

For signing in as the current Windows user. The host implements `SecurityContext` (SSPI Negotiate, in a crate that may
use FFI); the core keeps the `TSRequest` sequence and the public-key binding. Tokens pass through unframed, so SPNEGO and
its `mechListMIC` are the mechanism's business and the trait has no signature call. Tested only with a context made of
this crate's NTLM against `CredSspServer`. Nothing has met SSPI or Windows.

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-CSSP 3.1.5 | read again | after verifying the server's `pubKeyAuth` the client encrypts the credentials into `authInfo`; no step omits it; one of `TSPasswordCreds`, `TSSmartCardCreds`, `TSRemoteGuardCreds` at most; after Remote Guard credentials the TLS channel carries MS-RDPEAR requests |
| MS-CSSP 2.2.1.2, 2.2.1.2.1 | read again | `credType` is 1, 2 or 6; the three password fields are OCTET STRINGs and no minimum length is stated |
| MS-CSSP 2.2.1.2.3, 2.2.1.2.3.1, 6 (notes 2, 22) | read | Remote Guard logon credential is a `KERB_TICKET_LOGON` holding a TGT; Windows' own CredSSP client can use the user's default (logon) credentials |
| MS-RDPBCGR 2.2.1.1.1, 2.2.1.2.1 | read | empty `TSPasswordCreds` is acceptable when Restricted Admin mode is asked for (request flag 0x01) and supported (response flag 0x08); Remote Guard is request flag 0x02, response 0x10 |
| Learn: `InitializeSecurityContext (Negotiate)` (updated 2025-05-05) | read | the token loop, `SEC_E_OK` / `SEC_I_CONTINUE_NEEDED` / `SEC_I_COMPLETE_*`; security attributes are checked on the final return only; a call after success asks for reauthentication |
| Learn: `EncryptMessage (Negotiate)` (updated 2021-01-07), `DecryptMessage (Negotiate)` (2025-05-05) | read | `MessageSeqNo` is zero for an application with no sequence numbers of its own; `SECQOP_WRAP_NO_ENCRYPT` reports an unencrypted message; `SEC_E_OUT_OF_SEQUENCE` |
| Learn: "Remote Credential Guard" (updated 2026-11-17) | read | Restricted Admin needs Administrators membership on the remote host and `DisableRestrictedAdmin` = 0 there; Remote Credential Guard is Kerberos only, domain-joined targets |
| Learn: KB 954357, "Can't use Vmconnect to connect to virtual machine" | read | VMConnect uses CredSSP with the SPN `Microsoft Virtual Console Service/*`, listed under the delegation policies for default, fresh and saved credentials |

What follows for password-less sign-in:

- `authInfo` is always sent. The protocol has no "no credentials" message and no such `credType`.
- A desktop session by Restricted Admin with empty `TSPasswordCreds` is what MS-RDPBCGR provides for. It needs the
  negotiation flag and the server-side conditions above.
- Remote Credential Guard needs a TGT and an MS-RDPEAR channel. The seam carries the opaque `TSCredentials` but the
  crate builds neither, and the SSPI calls above do not yield the TGT.
- Delegating the logon password itself is what Windows' CredSSP package can do; a caller of the Negotiate package gets a
  context, not the password.
- **Hyper-V console: not settled.** No page read says what `vmms.exe` requires in `authInfo`. The VMConnect policy above
  shows Microsoft's client is set up to delegate default credentials to it, so it may or may not need them. A third-party
  crate (`ironrdp-vmconnect`, documentation only, unverified) says it signs in there with the current user's SSPI context;
  what it puts in `authInfo` its documentation does not say. The lab test is: SSPI context for
  `Microsoft Virtual Console Service/<host>`, `TsCredentials::empty_password()`.

Choices of this crate, unverified against a peer: `ContextStep::Ready` (seal before `SEC_E_OK`; whether SSPI allows it was
not read), requiring the closing token in that case, ignoring a server token once the context is complete, refusing a
context that is established before the server has answered, and `MessageSeqNo` 0.

## Not built

- SPNEGO is built behind `CredSsp::with_spnego`; Negotiate Late Fallback, SPNEGOEX and the server side are not (`docs/notes/spnego.md`).
- The Kerberos server (acceptor) side of CredSSP and SPNEGO, mechanism fallback (an acceptor that picks NTLM after the client offered Kerberos, or the reverse), KDC exchanges inside `CredSsp`, ticket delegation (`TSRemoteGuardCreds`). The matrix stub `credssp::kerberos_and_credssp_server_side` stays `#[ignore]` for those.
- NTLM v1 authentication, anonymous NTLM, connectionless (datagram) signing, the smart-card and remote-guard credential bodies, a client that retries after `errorCode` with a lower version.
- The server side of CredSSP (only `NtlmSession`'s server role exists, used by the tests).

## Interop changes of 2026-12-02

`supportedMech` in the first acceptor reply may be either Kerberos OID (MS-SPNG 3.2.5; RFC 4178 Appendix C); other values stay unsupported. `CredSsp::with_kerberos_wrap_style` and `CredSsp::kerberos_error` were added. See `kerberos.md`.

## Constant provenance (review follow-up, 2026-12-02)

`credssp::crypto::MD5_K` (RFC 1321 section 3.4) and `SHA256_K` (RFC 6234 section 5.1; FIPS 180-4 section 4.2.2) now carry source comments. Both tables were compared by a script with the RFC text in the local mirror (`rfc1321.txt` appendix A.3 reference code, `rfc6234.txt` `K[64]`): all 64 entries of each match. The RFC 1321 listing prints entry 22 as `0x2441453`, a dropped leading zero for `0x02441453`; the script read it as the number. Unit tests in `src/credssp.rs` recompute both from their definitions with integer arithmetic and no file access: `md5_k_is_floor_of_sine` (`floor(2^32 * abs(sin(i)))` in 2^-62 fixed point, `sin(1)` and `cos(1)` by Taylor series and angle addition) and `sha256_k_is_cube_root_fractions` (integer cube root of `p << 96`, low 32 bits, for the first 64 primes). The tables are `pub(crate)` for that test; no public item changed.

## Version and field rules (decided 2026-12-03, MS-CSSP 2.2.1 and 3.1.5)

- `clientNonce` is sent only when the negotiated version (the minimum of the two) is 5 or higher; 2.2.1 says it is "only used in version 5 or higher". The binding is the hash for 5 and 6, the key itself (client) and key plus one (server) for 2 to 4. Test: `error_code_aborts_at_every_version_and_nonce_follows_the_negotiated_version`.
- `errorCode`: 2.2.1 names versions 3, 4 and 6 and a SHOULD for the server; 3.1.5 says a client that receives it MUST fail at once. The client aborts at any version. A peer's errorCode integer may be signed or unsigned 32-bit (see above); both decode.


## Client mechanism fallback (2026-12-03)

`CredSsp::with_ntlm_fallback(true)`, after `with_kerberos`, offers `[Kerberos, Kerberos (other OID), NTLM]`. When the acceptor answers `supportedMech` NTLM with `accept-incomplete` or `request-mic` and no token or MIC (RFC 4178 3.2 c II: the optimistic token is ignored), the Kerberos state is dropped and the NTLM NEGOTIATE goes in a `NegTokenResp`; the CHALLENGE, AUTHENTICATE with `mechListMIC`, `pubKeyAuth` and the server's closing MIC are the existing NTLM-under-SPNEGO path. Tests in `tests/credssp_server.rs` (`credssp_client_*`). Unverified: what a Windows acceptor does with an unsupported optimistic token.
