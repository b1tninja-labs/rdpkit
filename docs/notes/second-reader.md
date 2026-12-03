# Second independent reading, 2026-12-03

Tests: `tests/second_reader_2.rs` (the first reading is `tests/second_reader.rs`). Every expectation was written from the
specification text read in the same session, with values different from the first reading's.

| Item | Source read | Result |
|---|---|---|
| Kerberos key usages 1, 2, 3, 6, 7, 8, 9, 11, 12 | RFC 4120 7.5.1 (`rfc_read`) | match; usage 2 (`TICKET`) was not in the first reading and is now |
| Kerberos key usages 22 to 25 | RFC 4121 2 (`rfc_grep`) | match; RFC 4120 7.5.1 reserves 22-25 for them |
| `TOK_ID` 01 00, 02 00, 03 00 | RFC 4121 4.1 table (`rfc_grep`) | match |
| MS Kerberos OID 1.2.840.48018.1.2.2 | MS-KILE 3.1.1.7 | match (the OID arcs decode from `OID_MS_KERBEROS_V5`) |
| MD5 K table (64) | RFC 1321 A.3 `FF`/`GG`/`HH`/`II` constants, `rfc_read` lines 710-797 | all 64 equal; the RFC prints #22 as `0x2441453` and #44 as `0x4881d05` (dropped leading zero) and the crate has `0x02441453`, `0x04881d05` |
| MD5 behaviour | RFC 1321 A.5 test suite | all 7 digests match |
| SHA-256 K table (64) | RFC 6234 8.2.2 `K[64]`, `rfc_read` lines 2649-2663 | all 64 equal |
| SHA-256 behaviour | RFC 6234 8.5 TEST1, TEST2_1, TEST3 | match |
| NTLM `NegotiateFlags` constants | MS-NLMP 2.2.2.5 (diagram order W V U r1 r2 r3 T r4 S R r5 Q P r6 O N M r7 L K J r8 H r9 G F E D r10 C B A, W most significant) | all 19 constants equal `1 << (31 - position)` |
| EGFX header, 2.2.1.1 to 2.2.1.4 | MS-RDPEGFX | match |
| EGFX command PDUs 2.2.2.1 to 2.2.2.23 | MS-RDPEGFX field tables | field order, widths and `pduLength` match for all 22 PDUs, including empty arrays |
| EGFX capability sets 2.2.3.1 to 2.2.3.10 | MS-RDPEGFX | versions, `capsDataLength` and flag values match |
| `RDPGFX_START_FRAME_PDU` timestamp bits | MS-RDPEGFX 2.2.2.11 | match (milliseconds 0-9, seconds 10-15, minutes 16-21, hours 22-31) |
| Cache offer count limit 5462 | MS-RDPEGFX 2.2.2.16 | match: 5461 entries encode, 5462 are refused |

How the tests were checked: the code was changed once per test (a key usage, an MD5 and a SHA-256 constant, a flag, the
cache limit, a timestamp shift, a `TOK_ID`, the field order of `StartFrame`), the test failed, and the change was
reverted.

The MD5 and SHA-256 constant tables are crate-private, so an integration test cannot read them. They were compared as
tables, outside the crate, with the RFC text (the values were typed from the `rfc_read` output into a scratch script and
the script compared them with the `MD5_K` and `SHA256_K` literals in `src/credssp.rs`): no difference. The tests
exercise them through the digests, which use every constant in every message. FIPS 180-4 itself was not read; the
SHA-256 table agrees with RFC 6234, which reproduces it.

Not checked, and why:

- The three flag octets of an RFC 4121 per-message token (`SentByAcceptor` 0x01, `Sealed` 0x02, `AcceptorSubkey` 0x04) are
  crate-private constants. The bit numbers read in RFC 4121 4.2.2 (0, 1, 2) agree with them, and the existing test
  `kerberos_gss_token_layouts_derived` pins the first two through the token header; `AcceptorSubkey` is not pinned.
- The key-usage selection in the GSS token code (`GssContext::usage`) maps (sender, seal) to 22 to 25 as RFC 4121 2
  prints; it was read, not tested, because the context needs a negotiated key.
- Coverage-audit rows 8 and 9 (Progressive vectors) and A12 (RFX server capabilities) depend on code that is not written
  or not read in this pass.
