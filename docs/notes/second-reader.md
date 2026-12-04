# Second independent reading, 2026-12-03

Tests: `tests/second_reader_2.rs` and, for the RFC 4121 per-message tokens, `tests/second_reader_3.rs` (the first reading is `tests/second_reader.rs`). Every expectation was written from the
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
| RFC 4121 flag octet: SentByAcceptor 0x01, Sealed 0x02, AcceptorSubkey 0x04; MIC `04 04`, Wrap `05 04`, filler, big-endian `SND_SEQ` | RFC 4121 4.2.2, 4.2.6.1, 4.2.6.2 (`rfc_grep`) | match, for AES128 and AES256, both roles, with and without the acceptor subkey, MIC and Wrap with and without confidentiality; the subkey flag is set on tokens from either side, as RFC 4121 2 says (`tests/second_reader_3.rs`) |
| Key usage by (sender, token): MIC 25 (initiator) and 23 (acceptor); Wrap 24 and 22, also without confidentiality | RFC 4121 2 (`rfc_grep`) | match: a token the context builds opens under the usage named from the RFC and under none of the other three; a token built by hand from the RFC under that usage is accepted and under any other refused (both directions, sealed and unsealed) |

How the tests were checked: the code was changed once per test (a key usage, an MD5 and a SHA-256 constant, a flag, the
cache limit, a timestamp shift, a `TOK_ID`, the field order of `StartFrame`), the test failed, and the change was
reverted. For `tests/second_reader_3.rs` the initiator sign usage, the `AcceptorSubkey` constant and the usage of an unsealed Wrap checksum were each changed once; each failed (the initiator sign usage failed the usage test and the by-hand receive test, the flag constant failed the flag test and the receive test, the unsealed Wrap usage failed the usage test only) and was reverted.

The MD5 and SHA-256 constant tables are crate-private, so an integration test cannot read them. They were compared as
tables, outside the crate, with the RFC text (the values were typed from the `rfc_read` output into a scratch script and
the script compared them with the `MD5_K` and `SHA256_K` literals in `src/credssp.rs`): no difference. The tests
exercise them through the digests, which use every constant in every message. FIPS 180-4 itself was not read; the
SHA-256 table agrees with RFC 6234, which reproduces it.

Not checked, and why:

- The flag octets and the key-usage selection of the RFC 4121 per-message tokens are now pinned through public behaviour in `tests/second_reader_3.rs` (see the table). Still not independent: the AES key derivation and CTS cipher that `EncryptionKey::encrypt`, `decrypt` and `checksum` perform are the crate's own, so the test proves which usage number is used, not that the key derived from it is right (that is `tests/kerberos.rs` against RFC 3962). The RC4-HMAC tokens (RFC 4757) are not covered. `WrapStyle::Rfc4121Plain` is used so the rotation does not hide the layout; the MS-KILE rotation is not pinned here.
- Coverage-audit rows 8 and 9 (Progressive vectors) and A12 (RFX server capabilities) depend on code that is not written
  or not read in this pass.

## Part 4: capability sets and share headers, 2026-12-04

Tests: `tests/second_reader_4.rs` (40 tests). Every octet is typed from the MS-RDPBCGR field tables read through `openspecs_read` in the same session, with values different from the annotated dumps; each item is decoded through the public API, the fields are asserted, and the value is encoded again and compared with the octets (pad fields that the text says "MUST be ignored" are decoded from junk and must re-encode as zeros).

| Item | Source read | Result |
|---|---|---|
| 28 `capabilitySetType` codes | MS-RDPBCGR 2.2.1.13.1.1.1 | match |
| General, Bitmap, Order (88 octets, indices 0x00 to 0x1B, `orderFlags`, `orderSupportExFlags`), Input (88, all eight flag constants), Virtual Channel (8 and 12 octets), Pointer (8 and 10), Sound | 2.2.7.1.1 to 2.2.7.1.3, 2.2.7.1.5, 2.2.7.1.6, 2.2.7.1.10, 2.2.7.1.11 | match: field order, widths, constants and pad handling |
| Bitmap Cache Revision 1 (40) and Revision 2 (40; `CellInfo` 31-bit count and `k` in bit 31; cells past `NumCellCaches` ignored; count 6 refused), Brush, Glyph Cache (10 cache definitions, `FragCache`, level), Offscreen | 2.2.7.1.4.1, 2.2.7.1.4.2, 2.2.7.1.4.2.1, 2.2.7.1.7 to 2.2.7.1.9 | match |
| Bitmap Cache Host Support, Control, Window Activation, Share, Font, Multifragment Update, Large Pointer (2-octet flags, 6-octet set), Desktop Composition, Surface Commands, Bitmap Codecs (count, 16-octet GUID with little-endian first three parts, `codecID`, 2-octet length, properties; the four named GUIDs) | 2.2.7.2.1 to 2.2.7.2.10.1.1.1 | match |
| Color Table Cache, DrawNineGrid, Draw GDI+ (entry order graphics, brush, pen, image, image attributes; chunk sizes graphics, brush, pen, image attributes; image cache chunk, total, max) | MS-RDPEGDI 2.2.1.1, 2.2.1.2, 2.2.1.3 to 2.2.1.3.3 | match |
| Frame Acknowledge | MS-RDPRFX 2.2.1.3 | match |
| Share Control Header (`pduType` low 4 bits type, high 12 bits version; all five type values; 0x8000 `FlowPDU` unsupported) and Share Data Header (18 octets, field order, `streamID` and `pduType2` constants; compressed payloads unsupported) | 2.2.8.1.1.1.1, 2.2.8.1.1.1.2 | match |
| Demand Active (`lengthCombinedCapabilities` covers count, pad and sets), Confirm Active (`originatorID` 0x03EA enforced both ways) | 2.2.1.13.1.1, 2.2.1.13.2.1 | match |
| Synchronize, Control (all four actions, 0 and 5 refused), Font List (0x0032), Font Map (0x0004), `uncompressedLength` = body + 4 | 2.2.1.14.1, 2.2.1.15.1, 2.2.1.18.1, 2.2.1.22.1, dump 4.1.14 | match |
| Persistent Key List PDU layout (24 octets + 8 per key, `bBitMask` 0x01/0x02) | 2.2.1.17.1 | **not typed in the crate**: `src/share.rs` has no type for `PDUTYPE2_BITMAPCACHE_PERSISTENT_LIST` (0x2B). The test pins what exists: the PDU decodes as `DataBody::Other` and re-encodes byte for byte. Not a mismatch, a gap in coverage |

No discrepancy was found; no test is `#[ignore]`d.

How the tests were checked: the code was changed once per class and reverted with `git checkout src`. Capability sets: the `CAPSETTYPE_LARGE_POINTER` constant changed to 0x001A (three tests failed) and `desktopResizeFlag` written as the compression flag (the first Bitmap vector did not fail, because both fields are TRUE in it; a second vector with the two different was added and then failed). Share headers: the `PDUVersion` shift changed from 4 to 5 (seven tests failed) and the `uncompressedLength` overhead from 4 to 6 (two failed).

Not checked, and why:

- Values the text only bounds (cache maxima such as 200, 600, 65535 entries, the 169-key limit of a Persistent Key List PDU, the GDI+ maxima) are not enforced by the crate and not tested as limits; the Rev2 vector uses the stated per-cache maxima as ordinary values.
- Two points are not pinned from specification text: the 4-octet short Font set (the 4.1.12 dump's bug, a crate extension) and `lengthCapability` of the 6-octet sets that the pages of 2.2.7.2.7 to 2.2.7.2.10 and MS-RDPRFX 2.2.1.3 describe only as "the length in bytes of the capability data" (the tests assume the header is counted, as the 2.2.1.13.1.1.1 text says for every set).
- The annotated dumps 4.1.12 and 4.1.13 (whole Demand/Confirm Active) were not re-read; `tests/caps.rs` and `tests/share.rs` carry them. Only the 4.1.14 Synchronize dump was read, for the `uncompressedLength` rule.
