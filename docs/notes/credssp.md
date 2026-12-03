# Notes: rows `rdp.credssp` and `rdp.no-credential-leak` (CredSSP TSRequest, NTLM v2 client)

What was read for `src/credssp.rs` and `tests/credssp.rs`, by reference. No specification text is held here.
This file is a hand-off for whoever updates `docs/sources.md` and `ROADMAP.md`.

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-CSSP 2.2.1 (TSRequest) | read | ASN.1 of `TSRequest`; field tags `[0]`..`[5]`; versions 2 to 6; `errorCode` is a 32-bit INTEGER; `clientNonce` is 32 octets; larger versions are treated as the newest understood |
| MS-CSSP 2.2.1.1 (NegoData) | read | `SEQUENCE OF SEQUENCE { negoToken [0] OCTET STRING }` |
| MS-CSSP 2.2.1.2, 2.2.1.2.1 | read | `TSCredentials` (`credType` 1, 2, 6) and `TSPasswordCreds` ASN.1 |
| MS-CSSP 2.2.1.2.2, 2.2.1.2.3 | not read | smart-card and remote-guard bodies are carried as opaque octets |
| MS-CSSP 3.1.5 | read | message sequence; version 5/6 hash `SHA256(magic NUL, nonce, SubjectPublicKey)`; version 2 to 4 public key plus one; `errorCode` aborts the client |
| MS-CSSP 4 | read | the unencrypted `authInfo` dump (275 octets) is a decode and byte-exact re-encode vector |
| MS-NLMP 2.2.1.1, 2.2.1.2, 2.2.1.3 | read | NEGOTIATE, CHALLENGE and AUTHENTICATE layouts, field triples, payload rules |
| MS-NLMP 2.2.2.1 | read | AV_PAIR layout, ids 0 to 10, `MsvAvFlags` bit 0x2 means MIC provided |
| MS-NLMP 2.2.2.5 | read | NegotiateFlags; masks derived from the field diagram (bit 0 is the most significant) |
| MS-NLMP 2.2.2.7, 2.2.2.8, 2.2.2.10 | read | `NTLMv2_CLIENT_CHALLENGE`, `NTLMv2_RESPONSE`, `VERSION` |
| MS-NLMP 2.2.2.2, 2.2.2.3, 2.2.2.4, 2.2.2.6, 2.2.2.9 | not read | `Single_Host_Data`, LM/NTLMv1 responses, message signature |
| MS-NLMP 3.1.5.1.1, 3.1.5.1.2 | read | client NEGOTIATE flags; AUTHENTICATE construction, timestamp rule, Z(24) LM rule, key exchange, MIC |
| MS-NLMP 3.3.2 (NTLM v2 Authentication, ref `3.3.2-2`) | read | NTOWFv2, ComputeResponse, NTProofStr, SessionBaseKey |
| MS-NLMP 3.4.5.1 | read | NTLM v2 KXKEY is the session base key |
| MS-NLMP 4.2.1, 4.2.4.1.1 to 4.2.4.1.3, 4.2.4.2.1 to 4.2.4.2.3, 4.2.4.3 | read | the worked example, used as vectors for every step and for the whole AUTHENTICATE_MESSAGE |
| MS-NLMP 3.4.1 to 3.4.9 (SIGNKEY, SEALKEY, GSS_WrapEx) | not read | sign/seal is not implemented |
| RFC 1320 Appendix A, RFC 1321 Appendix A, RFC 2202 section 2 | read | MD4 (7), MD5 (7) and HMAC-MD5 (7) vectors; all pass. `rfc_read` reports 3 verified errata on RFC 1320 and 5 on RFC 1321; none were opened and the vectors agree with the code, so none was needed |
| RFC 2104 | not read | HMAC-MD5 construction (ipad 0x36, opad 0x5c, 64-octet block) was written from the construction already pinned by the RFC 2202 vectors; those 7 vectors include a key of 80 octets and one of 25 |
| RC4 | no document read | no RFC defines it; the implementation is checked by the MS-NLMP 4.2.4.2.3 vector only |
| ITU-T X.690 clause 8, 10 | not re-read | DER rules (definite minimal length, minimal INTEGER) taken from the note in `docs/notes/mcs.md`, where 8.1.3 and 8.3 were read |

## What is built

- `TsRequest`, `TsCredentials`, `TsPasswordCreds`: DER encode and decode, strict (indefinite and non-minimal lengths, non-minimal INTEGERs, out-of-order fields, trailing octets and a `clientNonce` that is not 32 octets are errors).
- `NegotiateMessage`, `ChallengeMessage`, `AuthenticateMessage`, AV_PAIR parse and encode.
- `ntowf_v2`, `compute_ntlmv2_response` (NTProofStr, NT and LM responses, session base key), `compute_mic`, `NtlmClient` (NEGOTIATE, then AUTHENTICATE with key exchange through RC4 and optional MIC).
- `crypto::{md4, md5, hmac_md5, rc4}`.
- `Credentials`, `SecretKey` and every message type redact on `Debug`; the module returns only the crate `Error`, whose payloads are `&'static str`.

## Test status

`negotiate_with_ntlm_against_recorded_server`: the "recorded server" is the CHALLENGE_MESSAGE of MS-NLMP 4.2.4.3, the only server transcript in the specifications read. The client reproduces the AUTHENTICATE_MESSAGE of the same section byte for byte (NTOWFv2, session base key, LMv2, NTLMv2 response, RC4-encrypted session key all match their own vectors too), and both tokens round-trip inside a `TSRequest`. This is the NTLM leg of CredSSP negotiation only. A capture of a real server, SPNEGO wrapping and the `pubKeyAuth` / `authInfo` ciphertexts are not covered; see Not built.

`no_credential_in_logs_or_exceptions`: a distinctive password is pushed through every type's `Debug` and `{:#?}`, `Credentials` `Display`, and 100+ error values; the check covers the text, the decimal byte list, and hex, in UTF-8 and UTF-16LE. The detector is itself asserted to fire on known leaks. Broken once on purpose (a `Debug` printing the password, a `Debug` printing the UTF-16LE bytes): the test failed both times, then was reverted.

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
- MS-CSSP 3.1.5 step numbering restarts at 1 after the version-dependent blocks in the rendering read; the sequence was taken from the content, not the numbers.

## Unverified

- That `domainName`, `userName` and `password` of `TSPasswordCreds` are UTF-16LE. MS-CSSP 2.2.1.2.1 says only "OCTET STRING"; the 2.2.1.2.2 smart-card dump in section 4 shows UTF-16LE for the PIN, which this crate extends by analogy.
- That a real server accepts `DEFAULT_CLIENT_FLAGS` (SEAL, 56, 128 and VERSION beyond the 3.1.5.1.1 list). 3.1.5.1.1 says "flags specified by the application"; these are this crate's choice.
- The MIC path (`with_mic`) has no specification vector. It is tested for self-consistency (the HMAC is correct per RFC 2202; the layout follows 3.1.5.1.2), not against a recorded message.
- Header length of an AUTHENTICATE with a MIC (88 octets) is derived from the 2.2.1.3 layout.
- The Windows behaviour behind `<N>` product notes (for example footnote 25 on `NTLMSSP_NEGOTIATE_VERSION`) was not read.

## Not built

- NTLM sign and seal (SIGNKEY, SEALKEY, GSS_WrapEx, 3.4.x) and therefore the encrypted `pubKeyAuth` and `authInfo`.
- The SHA-256 binding hash and nonce handling of CredSSP versions 5 and 6 (needs SHA-256, not written), and the version 2 to 4 public-key-plus-one check.
- A CredSSP client state machine (TLS key extraction, retry on `errorCode`).
- SPNEGO (MS-SPNG), Kerberos (MS-KILE), NTLM v1, anonymous NTLM, the channel-binding and target-name AV_PAIRs of 3.1.5.1.2, the smart-card and remote-guard credential bodies.
