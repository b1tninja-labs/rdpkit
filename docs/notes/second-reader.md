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
# Second independent reading, part 5, 2026-12-04

Tests: `tests/second_reader_5.rs`. The specification text (MS-RDPBCGR through `openspecs_read`) was read in the same session and the octets and constants were written by hand from the field tables, before the code was consulted for anything but its public names. Each structure is decoded through the public API, its fields asserted, and re-encoded to the same octets (padding the specification says to ignore re-encodes as zero, and is tested separately).

| Item | Source read | Result |
| --- | --- | --- |
| Security headers: Basic, Non-FIPS (8 octet signature), FIPS (`length` 0x0010, `version`, `padlen`, signature); form selection by encryption method; all 15 `SEC_*` values | 2.2.8.1.1.2.1 to 2.2.8.1.1.2.3, 2.2.1.11.1, 2.2.1.12 | match; a FIPS `length` of 0x0011 is refused |
| Info Packet: field order (`CodePage`, `flags`, five `cb` fields, five strings), `cb` excluding the terminator, 22 `INFO_*` values, `CompressionTypeMask` 0x1E00 shifted by 9 | 2.2.1.11.1.1 | match |
| Extended Info: `cbClientAddress` and `cbClientDir` including the terminator, every optional-tail prefix (after `clientDir`, time zone, session id, performance flags, cookie, Dynamic DST), `cbAutoReconnectCookie` of 0 or 0x1C only, `reserved1`, `reserved2`, Dynamic DST name without terminator, the 80, 512 and 254 octet limits; 8 `PERF_*` values and `AF_INET`, `AF_INET6` | 2.2.1.11.1.1.1 | match |
| Time zone: 172 octets, field order, two 32-character names, `TS_SYSTEMTIME` with eight distinct values per date (month, day of week, day, hour, minute, second, milliseconds in table order), negative `DaylightBias` | 2.2.1.11.1.1.1.1, 2.2.1.11.1.1.1.1.1 | match |
| `ARC_CS_PRIVATE_PACKET`: `cbLen` 0x1C, `Version`, `LogonId`, 16 octet verifier | 2.2.4.3 | match |
| Client Info PDU envelope: Basic header with `SEC_INFO_PKT`; `SEC_ENCRYPT` and a missing `SEC_INFO_PKT` refused | 2.2.1.11.1 | match |
| Licensing: preamble (`bMsgType`, `flags`, `wMsgSize` counting the preamble), valid-client PDU octets, an `ERR_INVALID_SCOPE` message with a blob, the blob-type rule, 12 message and flag values, 9 blob types, 9 error codes, 4 state transitions | 2.2.1.12, 2.2.1.12.1 to 2.2.1.12.1.3 | match |
| Slow-path input: seven event types in one list with distinct times and values, `messageType` values, the 12 octet event, ignored padding, the vertical wheel flag arithmetic, the relative mouse flag set | 2.2.8.1.1.3.1, 2.2.8.1.1.3.1.1 to 2.2.8.1.1.3.1.1.7 | match |
| Fast-path input: eight event kinds, `eventCode << 5 | eventFlags`, zero flags on mouse, extended mouse, relative mouse and `QoE` events, code 7 refused | 2.2.8.1.2.2 to 2.2.8.1.2.2.7 | match |
| Input gates: relative mouse needs `INPUT_FLAG_MOUSE_RELATIVE` 0x0080 and version 0x00080011; `QoE` needs 0x0200 (and 0x0100 is not it) | 2.2.7.1.6 | match |
| Synchronize update: `updateType` 3, ignored padding, empty fast-path body | 2.2.9.1.1.3.1.3 | match |
| Pointer updates, slow path (position, hidden, default, cached, color, new) and fast path (codes 5, 6, 8, 9, 0xA, 0xB, 0xC), with the 3x3 and 7x7 stride examples from the text, the optional pad octet, the 32, 96 and 384 pixel limits, and the Large Pointer's 32-bit lengths and lack of a slow-path form | 2.2.9.1.1.4 to 2.2.9.1.1.4.6, 2.2.9.1.2.1, 2.2.9.1.2.1.11 | match |
| Set Keyboard Indicators: `UnitId` then `LedFlags`, four `TS_SYNC_*` values | 2.2.8.2.1.1 | match |
| `pduType2` values used by these modules (0x02, 0x1B, 0x29, 0x2F) | 2.2.8.1.1.1.2 | match |
| Set Error Info `errorInfo` table: all 120 rows (20 protocol-independent, 11 licensing, 11 Connection Broker, 78 RDP specific) checked value by value and by `ERRINFO_` name; no value from 0 to 0x12FF outside the 120 has a name; unknown codes survive a round trip | 2.2.5.1.1 | match, in both directions. The notes said the table was hand-typed; it has no missing, extra or mistyped row |

No discrepancy was found, so no test in this file is `#[ignore]`d.

How the tests were checked: the code was changed once per class and the tests failed, then it was restored (`git checkout src` leaves the tree clean). The month and day-of-week fields of `SystemTime::encode_into` swapped failed three tests (the time zone, the full tail and the prefix round trip); the `FP_MOUSEREL` event code changed from 5 to 7 failed the fast-path event and rejection tests; the value of `ERRINFO_DECRYPTFAILED2` changed from 0x1195 to 0x1196 failed the table test and the no-name-outside-the-table test; the order of `lengthAndMask` and `lengthXorMask` swapped in the Color Pointer encoder failed the color pointer test.

Not checked, and why:

- The Share Control Header and Share Data Header wrapped around the slow-path PDUs are not in these three modules; only the `pduType2` values they use are checked here.
- The Security Exchange PDU (2.2.1.10) and the encrypted forms of the Client Info and licensing PDUs: the crate leaves the ciphertext to the caller, and the MAC and key derivation of 5.3.6 were not read.
- `PERF_RESERVED1` (0x00000010) and `PERF_RESERVED2` (0x80000000) have no constants in the crate; both are "SHOULD be ignored", and a performance flags field carrying them is not rejected, which this reading did not need to test.
- The ANSI form of the Info Packet is `Error::Unsupported` by design (`docs/notes/info.md`).
- The licensing message bodies of MS-RDPELE are outside this pass.
- The Set Keyboard IME Status, Play Sound, Refresh Rect, Suppress Output, Monitor Layout and Save Session Info PDUs of `src/update.rs`, and the surface commands, were not read in this pass.
## Part 6, 2026-12-04: clipboard, display control, input, WebAuthn and USB layouts

Tests: `tests/second_reader_6.rs` (51 tests). Every expectation is a hand-written octet string or constant from the field tables, read in the same session through `openspecs_read` (MS-RDPECLIP 2.2.1 to 2.2.5.4 and the 4.x dumps, MS-RDPEDISP 2.1 and 2.2, MS-RDPEI 2.1 and 2.2, MS-RDPEWA 2.2 and 4.2/4.3, MS-RDPEUSB 2.2.x and the 4.1.x dumps) and `rfc_read` (RFC 8949 Appendix A for the CBOR heads). Each item is decoded through the public API, its fields asserted, then re-encoded and compared with the octets.

| Item | Source read | Result |
|---|---|---|
| Clipboard `msgType` 1 to 11, `msgFlags` 1, 2, 4, capability, `generalFlags` and `FD_*`/`FILE_ATTRIBUTE_*`/`FILECONTENTS_*` values, sizes 36, 520, 592 | MS-RDPECLIP 2.2.1, 2.2.2.1.1.1, 2.2.5.2.3.1, 2.2.5.3 | match |
| Capabilities (4.1.1 dump, no-set form), Monitor Ready, Temporary Directory (520 octets), long format list (4.1.5 dump), short format list (ASCII and Unicode, unnamed entry), Format List Response OK and FAIL, Data Request, Data Response OK and FAIL | MS-RDPECLIP 2.2.2 to 2.2.5.2, 4.1.1, 4.1.5 | match; a response with neither status flag is refused |
| Lock (4.3.1 dump) and Unlock, File Contents Request (4.4.3.2 dump; size request with `clipDataId` and `lindex` -1; range with `nPositionLow` before `nPositionHigh`), File Contents Response (4.4.4.1 dump, FAIL form), packed file list with `fileSizeHigh` before `fileSizeLow` | MS-RDPECLIP 2.2.4, 2.2.5.3, 2.2.5.4, 2.2.5.2.3, 4.3.1, 4.4.3.2, 4.4.4.1, 4.5.4 | match; both operation flags together and a size request whose `cbRequested` is not 8 are refused |
| Display control: channel name, type 5 and 2, 20-octet caps, `MonitorLayoutSize` 40, field order of the 40-octet monitor with a negative `Left`, width 200..=8192 and even, height 200..=8192, primary at (0, 0), the "MUST be ignored" ranges of physical size, orientation and scale factors | MS-RDPEDISP 2.1, 2.2.1.1, 2.2.2.1, 2.2.2.2, 2.2.2.2.1 | match |
| Input: event ids 1 to 6 and 8, protocol versions, ready flags, the six contact flags and the eight allowed combinations (every value 0 to 0xff checked), the five variable-length integers (the specification's five examples and the range limits and boundaries by hand), SC_READY with and without `supportedFeatures`, CS_READY, suspend, resume, dismiss, touch event with rectangle and pressure, orientation and a second frame, pen event with all five optional fields, range limits (orientation 359, pressure 1024, rotation 359, tilt -90 to 90) | MS-RDPEI 2.1, 2.2.2.1 to 2.2.2.6, 2.2.3.1 to 2.2.3.7.1.1 | match |
| WebAuthn: channel name, command values 5 to 9 and 12, CTAP command bytes, request dumps 4.2.1 and 4.3.1 byte for byte (key order command, flags, timeout, request, transactionId), a make/assert request with `flags` 0x00400000, response as `hresult` then body (API version, Boolean, empty), CBOR heads against RFC 8949 Appendix A | MS-RDPEWA 2.1, 2.2.1, 2.2.2, 4.2.1, 4.3.1; RFC 8949 Appendix A | match; the HRESULT width is the recorded live-peer question and is not re-read |
| USB: `STREAM_ID_*`, interface ids 1, 2, 3, every function id of 2.2.1, header word (30-bit interface, 2-bit mask, optional function id), capability request and response, CHANNEL_CREATED dumps (4.1.1), ADD_VIRTUAL_CHANNEL, ADD_DEVICE with all four counted strings and the 28-octet capabilities, REGISTER_REQUEST_CALLBACK with and without the id, IO_CONTROL, INTERNAL_IO_CONTROL (4.1.2 dump), IOCONTROL_COMPLETION (4.1.3 dump), CANCEL_REQUEST, QUERY_DEVICE_TEXT and its response, RETRACT_DEVICE, TRANSFER_IN (4.1.4 dump) and TRANSFER_OUT, URB_COMPLETION (4.1.5 dump, padding 9 ignored) and URB_COMPLETION_NO_DATA, TS_URB_HEADER with the NoAck bit | MS-RDPEUSB 2.2.1, 2.2.3 to 2.2.8, 2.2.9.1.1, 2.2.10.1.1, 2.2.11, 4.1.1 to 4.1.5 | match |

No discrepancy was found; no test is `#[ignore]`d.

How the tests were checked: the code was changed once per class and reverted with `git checkout src`. File descriptor size word order (`src/clip.rs`) failed `clip_file_descriptor_field_order_with_a_64_bit_size`; the `Left`/`Top` write order (`src/disp.rs`) failed the monitor layout test; `EVENTID_PEN` 8 to 7 failed the constant test and both pen vectors; the sign-bit position of the signed variable-length integers failed five tests (both signed integer tests and three PDU vectors); `Command::ApiVersion` 8 to 10 failed the command test; `FN_TRANSFER_OUT_REQUEST` 0x106 to 0x107 failed the constant test and the transfer vector. While writing the tests four of the author's own vectors were wrong and the code was right (a sign bit read as a count bit in a four-byte signed head, a six-byte eight-byte-unsigned code, a pduLength, a one-octet tilt whose sign bit was set); each was corrected from the specification table, not from the code.

Not checked, and why:

- The contact lifetime of MS-RDPEI 3.1.1.1 (`ContactTracker`), the display-control geometry checks of MS-RDPEDISP 3.1.5.2 (overlap, adjacency) and the clipboard state machine are behaviour, not layout; they were not re-read here.
- The typed `TS_URB` and `TS_URB_RESULT` bodies other than the bulk transfer of the 4.1.4 dump and the result header, the `USBD_INTERFACE_INFORMATION` structures and the select-configuration layouts (MS-RDPEUSB 2.2.9.2 to 2.2.9.16, 2.2.10.2 to 2.2.10.5) were not re-read; the isochronous bodies in particular want their own reading.
- Packed metafile and palette payloads (MS-RDPECLIP 2.2.5.2.1, 2.2.5.2.2) were not re-read.
- The WebAuthn inner CTAP maps (2.2.1.2, 2.2.1.3, 2.2.2.1.x) are opaque in the crate and were not read.
## Second independent reading, part 7, 2026-12-04

Tests: `tests/second_reader_7.rs` (42 tests). The connection-phase layouts and constants of `x224`, `mcs` (with the PER domain PDUs of `session::McsPdu`), `gcc`, `redirect` and `security`/`info`, each asserted from hand-assembled octets whose values differ from the MS-RDPBCGR section 4 dumps. Every vector was decoded through the public API, its fields asserted, and re-encoded where the API round-trips. Specification text read in the same session: MS-RDPBCGR through `openspecs_read`; T.123 clause 8, T.125 clause 7, X.224 13.3, 13.4 and 13.7, X.680 Table 1, X.690 8.1.2.2, 8.1.2.4, 8.2, 8.3.2 and X.691 11.5.7, 11.7, 11.9 by `pdftotext -raw` of the pinned PDFs under `D:\reference\itu\corpus` (the `itu_*` tools answered "the index was built by an older itulib or primarysource" for X.680, X.690 and X.691 and did not know T.123, T.125 or X.224); RFC 2104 section 2 through `rfc_read`; SP 800-67 (2004) Appendix B from `D:\reference\nist\corpus\sp800-67.txt`.

| Item | Source read | Result |
|---|---|---|
| TPKT: version 3, reserved octet, 16-bit length of the whole packet, minimum 7, maximum 65535 | T.123 clause 8 | match |
| Data TPDU `02 f0 80`; CR code 1110 and CC code 1101 | X.224 13.3.3, 13.4.3, 13.7.3 | match |
| CR: cookie or routing token ending CR LF, `RDP_NEG_REQ` (type 01, length 8), correlation info (type 06, length 0x24, 16 + 16 octets, reserved zero) with the 0x08 flag gate | MS-RDPBCGR 2.2.1.1, 2.2.1.1.1, 2.2.1.1.2 | match, including the refusals (flag without structure, structure without flag, nonzero reserved, wrong length) |
| CC: `RDP_NEG_RSP` type 02 with selectedProtocol 0, 1, 2, 4, 8, 0x10; `RDP_NEG_FAILURE` type 03 with codes 1 to 7 | 2.2.1.2, 2.2.1.2.1, 2.2.1.2.2 | match |
| MCS Connect-Initial and Connect-Response in BER: `7f 65` and `7f 66`, field order, INTEGER minimal form (65535 as `00 ff ff`, 128 as `00 80`), BOOLEAN `ff`, ENUMERATED `Result` 0 to 15 | T.125 clause 7, X.690 8.1.2.4, 8.2, 8.3.2, X.680 Table 1, MS-RDPBCGR 2.2.1.3, 2.2.1.4 | match for all 16 results; 16 refused |
| `DomainMCSPDU` indices 1, 10, 11, 14, 15, 25, 26 (counted from the 43 alternatives of the T.125 clause 7 CHOICE, so a 6-bit field) | T.125 clause 7, X.691 11.5.7.1 | match |
| Erect Domain Request (semi-constrained length plus minimal octets), Attach User Request/Confirm (4-bit `Result`, option bit), Channel Join Request/Confirm, Send Data Request/Indication (priority 2 bits, segmentation 2 bits begin first, length determinant 127, 128, 130, 300) | T.125 clause 7, X.691 11.5.7.3, 11.7, 11.9, MS-RDPBCGR 2.2.1.5 to 2.2.1.9 | match |
| Disconnect Provider Ultimatum (index 8, 3-bit reason) | T.125 clause 7 | match |
| GCC block types 0xC001 to 0xC00C and 0x0C01 to 0x0C08 | 2.2.1.3.1 | match |
| Client Core Data field order and the whole optional chain, each stopping point (15 of them) | 2.2.1.3.2 | match |
| Client Security, Network (CHANNEL_DEF and option bits), Cluster (flag and version mask), Monitor, Monitor Extended (attribute size 20), Message Channel, Unused1 | 2.2.1.3.3 to 2.2.1.3.7, 2.2.1.3.9, 2.2.1.3.10 | match |
| Server Core (version and the two optional words), Security (with and without encryption, method and level values), Network (pad for an odd count, none for an even count, pad value ignored), Message Channel, both Multitransport blocks | 2.2.1.4.2 to 2.2.1.4.6, 2.2.1.3.8 | match |
| Server Redirection Packet: field order of the eleven optional fields (the wire order is not the flag-bit order for TargetNetAddresses), every `LB_*` value, `Length`, `Pad`, Enhanced Security PDU (`pduType` 0x000A, version zero, `pad2Octets`, optional `pad1Octet`), certificate container | 2.2.13.1, 2.2.13.1.1, 2.2.13.1.2, 2.2.13.3.1, 2.2.8.1.1.1.1 | match |
| Auto-detect: type ids 0 and 1, `headerLength` (6, 8, 0x0E, 0x12) and `requestType`/`responseType` values for every message of 2.2.14.1.1 to 2.2.14.1.5 and 2.2.14.2.1 to 2.2.14.2.3 | 2.2.14.1.x, 2.2.14.2.x | match |
| Initiate Multitransport Request/Response (`requestedProtocol` 1 and 2, `hrResponse` 0 and 0x80004004), Heartbeat (reserved, period, count1, count2) | 2.2.15.1, 2.2.15.2, 2.2.16.1 | match |
| `SEC_*` flag values (`SEC_EXCHANGE_PKT` 0x0001 to `SEC_FLAGSHI_VALID` 0x8000; both `SEC_LICENSE_ENCRYPT_*` are 0x0200) and the three header forms (Basic 4, non-FIPS 12, FIPS 16 with `length` 0x0010, `TSFIPS_VERSION1` 1) | 2.2.8.1.1.2.1 to 2.2.8.1.1.2.3 | match |
| Security Exchange PDU data: header 0x0201, `length` counting the 8 octets of rear padding, as an MCS Send Data Request | 2.2.1.10, 2.2.1.10.1, 4.1.9 | match the dump's reading (see below) |
| Encryption method values 1, 2, 8, 0x10 and the `KEY_UPDATE_INTERVAL` 4096 | 2.2.1.4.3, 5.3.7.1 | match |
| Session keys of 5.3.5.1 (pre-master secret, `SaltedHash`, master secret with 0x41, 0x4242, 0x434343, session key blob with 0x58, 0x5959, 0x5A5A5A, `FinalHash`, client/server key swap, salts 0xD1269E and 0xD1 over the first 64 bits) | 5.3.5.1 | the test re-derives all keys from the text with the crate's SHA-1 and MD5 and compares for 40, 56 and 128 bits: equal |
| `MACSignature` of 5.3.6.1 and the salted form of 5.3.6.1.1 (Pad1 0x36 x 40, Pad2 0x5C x 48, `DataLength`, `EncryptionCount`) | 5.3.6.1, 5.3.6.1.1 | the pads are crate-private, so the test re-implements the MAC from the text: equal, unsalted and salted |
| FIPS key expansion (the worked example `D1 5E C4 7E DA` to `51 3D 10 76 26`), the four temporary keys, `HMACKey`, `MACSignature` with HMAC from RFC 2104 section 2, the initialization vector | 5.3.5.2, 5.3.6.2, RFC 2104 | equal |
| Triple DES: the three ECB blocks of SP 800-67 Appendix B, each intermediate DEA output, the inverse cipher, and CBC from `FIPS_IV` | SP 800-67 (2004) Appendix B | equal |

How the tests were checked: one change per class in `src`, each failing at least one test, then `git checkout src`: `NEG_FAILURE_TYPE` 3 to 5; `TAG_CONNECT_RESPONSE` `7f 66` to `7f 67`; `CHOICE_CHANNEL_JOIN_REQUEST` 14 to 13; the priority and segmentation bit positions of Send Data swapped; `CS_MONITOR_EX` 0xC008 to 0xC009; `colorDepth` and `SASSequence` swapped in the Client Core encoding; `REQ_BW_STOP_LOSSY` 0x0629 to 0x0628; `LB_PASSWORD_IS_PK_ENCRYPTED` 0x4000 to 0x2000; Pad1 of the MAC 0x36 to 0x37; the 40-bit salt 0x26 to 0x27; the last octet of `FIPS_IV`; the appended first octet of the FIPS temporary key; one entry of the DES key shift table.

No discrepancy between the crate and the specification was found. Two observations about the sources, none of them a crate defect:

- SP 800-67 (2004) Appendix B prints P1 as the hex `5468652071756663` and labels it "The quic". The ASCII of "The quic" is `54 68 65 20 71 75 69 63`; the printed hex has `66` where `69` belongs ("The qufc"). The printed intermediate and final ciphertexts (`A28E91724C4BBA31`, `5A2EA7F983A2F53F`, `A826FD8CE53B855F`) are those of the printed hex, which the test uses (an independent DES implementation, pycryptodome, gives the printed first block `A28E91724C4BBA31` and `A826FD8CE53B855F` from that hex). The crate agrees with the hex, not with the label.
- MS-RDPBCGR 2.2.1.10.1 says `length` is "the size in bytes of the buffer containing the encrypted client random value", which read alone excludes the eight octets of zero padding. The 4.1.9 dump has `length` 0x48 for a 64-octet random, so the padding is counted; the crate follows the dump (`SECURITY_EXCHANGE_PADDING`), and the test pins that reading.

Not checked, and why:

- The T.124 `ConferenceCreateRequest` and `ConferenceCreateResponse` PER wrapper around the data blocks (`gcc::ConferenceCreateRequest`): T.124 clause 9 was not read in this pass, so only the data blocks are covered here.
- The encryption levels 0 to 4 are not constants in the crate (`session.rs` keeps three private ones and the rest is carried as a raw `u32`), so the test pins only that the method and level words pass through the Server Security Data unchanged.
- The RC4 key update of 5.3.7.1 beyond its interval, the RSA exchange and the proprietary certificate (5.3.4, 2.2.1.4.3.1), the Client Info and licensing PDUs, and the Share Control and Share Data headers beyond `pduType` of the redirection PDU.
- A Send Data user data above 16383 octets (PER fragmentation, X.691 11.9.3.8) is refused by the crate and not tested here.

## Second independent reading, parts 8 and 9, 2026-12-04

Tests: `tests/second_reader_8.rs` (39 tests: `rdpsnd`, `rdpdr` with the MS-FSCC classes, `rail`) and `tests/second_reader_9.rs` (21 tests: `rdstls`, `rdsaad`, `tsgu`, `rdpegt`, `rdpedc`, `rdpeai`, `rdpepc`, `rdpesp`, `camera`, `udp`, `udp2`, `scard` constants). Specification text read in the same session through `openspecs_read` (MS-RDPEA, MS-RDPEFS, MS-FSCC 2.4 and 2.5, MS-SMB2 2.2.13, MS-ERREF 2.3 by search, MS-RDPERP, MS-RDPEGDI 2.2.2.2.1.3.1.1, MS-RDPBCGR 2.2.17 and 2.2.18, MS-TSGU, MS-RDPEGT, MS-RDPEDC, MS-RDPEAI, MS-RDPEPC, MS-RDPESP, MS-RDPECAM, MS-RDPEUDP, MS-RDPEUDP2, MS-RDPESC) and `rfc_read` (RFC 2361 Appendix A by grep, RFC 4648 sections 5 and 10). Every vector is hand-typed with values that differ from the specification dumps and the module tests, decoded through the public API, asserted field by field and re-encoded.

| Item | Source read | Result |
|---|---|---|
| rdpsnd: `SNDC_*`, `TSSNDCAPS_*`, WAVE tags, every PDU (formats with big-endian `wDGramPort`, quality mode, crypt key, training, WaveInfo and Wave, Wave2, Wave Encrypt with and without signature, UDP Wave one- and two-octet `cFragNo`, UDP Wave Last, confirm, volume, pitch, close) | MS-RDPEA 2.2.1 to 2.2.4, RFC 2361 | match |
| rdpdr: component, packet ids, capability types and versions, `IRP_MJ_*`, minor functions, `RDPDR_IRP_MJ_*`, extended PDU, lock operations, dispositions, options, access masks, 21 NTSTATUS values, every initialization PDU, general capability v1 and v2, every I/O request body and completion body, lock info | MS-RDPEFS 2.2.1 to 2.2.3, MS-SMB2 2.2.13, MS-ERREF 2.3.1, MS-FSCC | match |
| MS-FSCC classes: basic, standard, attribute tag, FS volume, size, full size, attribute, device, label, rename, the four directory entries with 8-octet alignment, all without the `Reserved` fields MS-RDPEFS says must not be present | MS-FSCC 2.4.6 to 2.4.47, 2.5.1 to 2.5.10, MS-RDPEFS 2.2.3.3.6 to 2.2.3.3.10 | match |
| rail: 26 order types, capability levels, client status, handshake-ex, exec flags and results, 30 system parameters, move/size and `SC_*` values, every client and server PDU, both capability sets, the window information order (all optional fields in table order, EX fields), icon (with and without colour table), cached icon, deleted window, notification icon, desktop orders | MS-RDPERP 2.2.1 to 2.2.2, MS-RDPEGDI 2.2.2.2.1.3.1.1 | match |
| rdstls, rdsaad (with base64url against RFC 4648), tsgu (15 packet types, all enumerations, every packet), rdpegt, rdpedc, rdpeai, rdpepc, rdpesp (all 49 IOCTLs by name and value), camera (all ids, errors, structures), udp (flags, versions, SYN with SYNEX, data with ACK vector, FEC, ack of acks), udp2 (flags, header, every payload, ACKVEC) | the sections named above | match |
| scard: 47 IOCTL values, 67 return codes, `SCARD_STATE_*`, protocols, share modes | MS-RDPESC 3.1.4, 2.2.5 to 2.2.8 | match |

No discrepancy between the crate and the specification was found; no test is `#[ignore]`d. Observations about the sources, none a crate defect:

- MS-RDPEFS 2.2.3.4.7 (Set Volume Information response) lists no padding, but the 4.25 dump has one trailing octet; the crate follows the dump and the test pins it.
- MS-RDPERP 2.2.2.8.1 prints `ApplicationId` as 520 octets, the 4.5.7 dump has 512; known, the crate reads both (`docs/notes/rail.md`).
- MS-RDPESC 2.2.7 draws the Reader State `Count` in bits 0 to 15 and `State` in 16 to 31, while the `SCARD_STATE_*` values are small low-word constants; the constants were asserted, the composite word was not.
- MS-RDPEUDP 4.1.2 prints the header as `02 01` in the table and `00 05` in the dump; MS-RDPEUDP2 4.4.4 prints header `18 c0` for a packet whose payloads make 0xc055 (already in `docs/notes/udp.md`).

How the tests were checked: one change per class, each failing at least one test, then `git checkout src`: `SNDC_WAVE2` 0x0D to 0x0E; `FIELD_RESIZE_MARGIN_Y`; `FLAG_CWR` of `udp`; `E_FILE_NOT_FOUND` of `scard`; `HTTP_CAPABILITY_REAUTH`; the padding of the Notify Change Directory request 27 to 26.

Not checked, and why:

- `rdpepnp`, `rdpexps`, `rdpev` and `rdpevor` were not re-read; the work ran out before their specifications were.
- The NDR call and return bodies of `scard` (field order of every `*_Call` and `*_Return`), the `SCARD_SCOPE_*`, card state and disposition values, and the structures of `GetStatusChange`, `Transmit` and the others were not re-read.
- The `ACKVEC` state-map mode bit order of MS-RDPEUDP2, FEC arithmetic, the `PacketPrefixByte`, the FilterKeys, StickyKeys, ToggleKeys and AccentColor bodies of RAIL, language bar and compartment PDUs, `rdpeai` HRESULT constants other than the dump's, `nRgnSize` of the RGNDATAHEADER (the crate writes 0), the `rdsaad` assertion JWS and the `tsgu` `SEC_E_LOGON_DENIED` value.

## Second independent reading, parts 10 and 11, 2026-12-04

Tests: `tests/second_reader_10.rs` (23 tests: the licensing server, `licensing_server` with the `info` licensing structures) and `tests/second_reader_11.rs` (27 tests, one `#[ignore]`d: `server_session`, `dvc_server`, `egfx_server`, `update_server`, `display`, `orders`). These re-read what the server modules derived themselves: the specification text was read in the same session through `openspecs_read`, and every expectation is a hand-typed octet string or constant with values different from the specification dumps and from `tests/licensing_server.rs`, `tests/server_session.rs`, `tests/dvc_server.rs`, `tests/egfx_server.rs` and `tests/update_server.rs`. Where a decoder exists the octets are decoded through the public API, the fields asserted and re-encoded; where the server only sends a PDU (nothing in the crate decodes it) the server module's output is compared with the hand-typed octets. The inputs the server consumes (the client's X.224, MCS, Client Info, Confirm Active and finalization PDUs) are built with the crate's client encoders in part 11: only what the server sends is under test.

For part 10 every vector (key schedule, RC4, MAC, RSA public operation, all eight message types, the error alerts) was produced by a separate Python program (hashlib, a ten-line RC4, Python integers for the RSA operation) from the field tables and the 5.1 formulas, and pasted as literals. The server is then driven with the client octets and its answers compared with the literals; the 5.1.2 schedule is also written out in the test from the text, with the crate's SHA-1 and MD5 only, and compared with the Python intermediates (master secret, session key blob, MAC salt key, encryption key).

| Item | Source read | Result |
|---|---|---|
| `LICENSE_PREAMBLE` (message types 0x01, 0x02, 0x03, 0x04, 0x12, 0x13, 0x15, 0xFF; flags 0x0F and 0x80; versions 2 and 3; `wMsgSize` counts the preamble; padding after it is left in the remainder), `LICENSE_BINARY_BLOB` (types 1, 2, 3, 4, 9, 0x0D, 0x0E, 0x0F, 0x10; zero length leaves the type ignored), `LICENSE_ERROR_MESSAGE` (error codes 1, 2, 3, 4, 6, 7, 8, 0x0B, 0x0C; transitions 1 to 4) | MS-RDPBCGR 2.2.1.12.1.1 to 2.2.1.12.1.3 | match |
| Server License Request (random, `PRODUCT_INFO` with the terminator counted in each `cb`, key exchange list blob, certificate blob with and without data, `ScopeCount` then one `BB_SCOPE_BLOB` per scope); Client New License Request and Client License Information (key exchange, `PlatformId`, 32-octet random, premaster blob, user/machine or license/HWID blobs, a bare 16-octet `MACData`); Client Hardware ID; Server Platform Challenge (reserved `ConnectFlags`, blob, bare `MACData`); Client Platform Challenge Response and its Response Data (`wVersion` 0x0100, client types 0x0100, 0x0200, 0x0300, 0xFF00, detail levels 1 to 3); Server New and Upgrade License (one body, the type differs) and `NEW_LICENSE_INFO` | MS-RDPELE 2.2.1.2, 2.2.1.3, 2.2.2.1 to 2.2.2.8 | match |
| Key schedule: `SaltedHash`, master secret `A`, `BB`, `CCC` with client random first, session key blob with server random first, MAC salt key = first 128 bits, encryption key = `MD5(second128 + ClientRandom + ServerRandom)`; MAC with Pad1 0x36 x 40, Pad2 0x5C x 48 and the little-endian data length; RC4 of the encryption key | MS-RDPELE 5.1.2, 5.1.3, 5.1.5 | match: the crate's keys give the Python MAC and RC4 literals |
| Server flows: Platform Challenge (RC4 of the challenge, MAC over the plaintext), New License and Upgrade License (RC4 of `NEW_LICENSE_INFO`, MAC over its plaintext), the MAC of Client License Information over the decrypted hardware id and of the Challenge Response over the response data followed by the hardware id, `STATUS_VALID_CLIENT` / `ST_NO_TRANSITION`, `ERR_INVALID_MAC` / `ST_TOTAL_ABORT`, `ERR_INVALID_CLIENT` / `ST_TOTAL_ABORT` (out of sequence and malformed), the personal terminal server, and the grace-period outcomes of the cases of 3.2.5.5 | MS-RDPELE 3.1.5.1, 3.2.5.1 to 3.2.5.9 | match (byte for byte against the Python literals) |
| Connection Confirm: with `RDP_NEG_RSP` (type 2, flags 0x01, length 8, selected protocol), for Standard RDP Security (selected 0), with no `rdpNegData` when the client sent none, and `RDP_NEG_FAILURE` (type 3, failure codes 1, 2, 5, 7); `DST-REF` 0 and `SRC-REF` 0x1234 | MS-RDPBCGR 2.2.1.2, 2.2.1.2.1, 2.2.1.2.2 | match |
| MCS Connect Response: BER `7f 66` prefix, result 0, the five server data blocks (Server Core, Security with method and level 0 and nothing after them, Network with an even channel count and no pad, Message Channel, Multitransport) as octets and through `ConferenceCreateResponse::decode`; the block order is the crate's (Core, Security, Network, ...), the 4.1.4 dump has Core, Network, Security and 2.2.1.4 says the order may vary | MS-RDPBCGR 2.2.1.4, 2.2.1.4.2 to 2.2.1.4.6 | match |
| Attach User Confirm (choice 11 with the initiator bit, `2e 00` and the user id minus 1001), five Channel Join Confirms (choice 15 with the channel bit, the requested and channel ids as raw integers), the Send Data Indication header the server writes (initiator 1002, priority high, begin and end) | MS-RDPBCGR 2.2.1.6 to 2.2.1.9, 4.1.7, 4.1.8 | match |
| License Error (Valid Client) as the server sends it: Basic security header with `SEC_LICENSE_PKT`, then the preamble and error | MS-RDPBCGR 2.2.1.12 | match |
| Demand Active (`pduType` 0x0011, `shareID`, source descriptor, `lengthCombinedCapabilities` counting the count, pad and sets, a Share and a Pointer set, `sessionId` last) | MS-RDPBCGR 2.2.1.13.1, 2.2.1.13.1.1 | match, as octets and through `DemandActive::decode` |
| Server Synchronize (`targetUser` 0), Control Cooperate (grant and control zero), Control Granted (grantId = user channel, controlId = 0x03EA), Font Map (0, 0, 3, 4) | MS-RDPBCGR 2.2.1.19 to 2.2.1.22, 3.3.5.3.19 | match except `uncompressedLength` and `streamID`, see the discrepancy |
| Set Error Info PDU through `SlowPath`, Deactivate All header | MS-RDPBCGR 2.2.5.1.1, 2.2.3.1, 2.2.8.1.1.1.2 | match except `uncompressedLength`; the Deactivate All is not sent by the server and has no type (`SharePdu::decode` answers `Unsupported`), only its share control header is read |
| Bitmap Update: `TS_BITMAP_DATA` field order, inclusive right and bottom, bottom-up rows padded to four octets (24 and 16 bits per pixel), `TS_CD_HEADER` (first row size 0, main body size, scan width in pixels, uncompressed size), `NO_BITMAP_COMPRESSION_HDR`; Palette Update (type 2, pad, 256, triplets); Orders update framing (slow path: type, pad, count, pad; fast path: count) | MS-RDPBCGR 2.2.9.1.1.3.1.1, 2.2.9.1.1.3.1.2.1 to 2.2.9.1.1.3.1.2.3, 2.2.9.1.2.1.2; MS-RDPEGDI 2.2.2.1, 2.2.2.2 | match |
| Fast-path output PDU: `fpOutputHeader` 0, one-octet length up to 127 and the two-octet big-endian form from 128, `updateHeader` code, fragmentation (single 0, last 1, first 2, next 3 in bits 4 and 5) and size, several updates in one PDU, fragmentation into three PDUs | MS-RDPBCGR 2.2.9.1.2, 2.2.9.1.2.1 | match |
| Color Pointer from BGRA: 24 bpp bottom-up XOR rows padded to two octets (the 3 by 3 example of 2.2.9.1.1.4.4), 1 bpp AND rows padded to two octets, field order with `lengthAndMask` before `lengthXorMask` and the XOR data first; New Pointer (`xorBpp` 32, 12-octet XOR rows) | MS-RDPBCGR 2.2.9.1.1.4, 2.2.9.1.1.4.4, 2.2.9.1.1.4.5 | match (the transparency convention, AND 1 with XOR 0, is not in the specification: pinned only as the crate's stated reading) |
| Surface commands: Set Surface Bits (cmdType 1, exclusive right and bottom), Stream Surface Bits (6), `TS_BITMAP_DATA_EX` with and without the 24-octet extended header (flag 0x01), Frame Marker (4; begin 0, end 1) | MS-RDPBCGR 2.2.9.2.1, 2.2.9.2.1.1, 2.2.9.2.1.1.1, 2.2.9.2.2, 2.2.9.2.3 | match |
| DVC server PDUs: Capabilities Request versions 1, 2, 3 (`0x50`, pad, version, four `PriorityCharge`), Create Request (`0x10 | Pri << 2`, one- and two-octet `ChannelId`, null-terminated name; priority only from version 2), Data and Data First (`0x24` with a two-octet length, 1596 octets, then 1598-octet Data PDUs, the length of the specification's 4.3.1 example), Close, Soft-Sync Request (`Length`, flags 3, tunnel count, channel list) | MS-RDPEDYC 2.2.1.1.1 to 2.2.1.1.3, 2.2.2.1, 2.2.3.1, 2.2.3.2, 2.2.4, 2.2.5.1, 2.2.5.1.1, 3.1.5.1.1, 3.1.5.1.2, 4.3.1 | match |
| EGFX commands the server sends, each in `RDP_SEGMENTED_DATA` (`0xE0`, `0x04`): Caps Confirm, Reset Graphics (always 340 octets), Create and Delete Surface, Map Surface To Output, Start Frame (timestamp bits), Solid Fill (`B`, `G`, `R`, `XA`), Surface To Surface, Surface To Cache, Cache To Surface, Evict Cache Entry, Wire To Surface 1, End Frame | MS-RDPEGFX 2.2.1.2 to 2.2.1.6, 2.2.2.1, 2.2.2.4 to 2.2.2.12, 2.2.2.14, 2.2.2.15, 2.2.2.18, 2.2.2.19, 2.2.3.2, 2.2.5.1, 2.2.5.3 | match |

One discrepancy, an open row in `ROADMAP.md` and the `#[ignore]`d test `server_finalization_uncompressed_length_is_the_whole_pdu_length_in_the_server_dumps`: the server writes the Share Data Header `uncompressedLength` as the body plus four (8 for Synchronize, 12 for Control and Font Map, and for a Set Error Info PDU built by `SlowPath` 8), where the four server dumps (MS-RDPBCGR 4.1.19 Synchronize, 4.1.20 and 4.1.21 Control, 4.1.22 Font Map) carry the whole PDU length (0x16, 0x1A, 0x1A, 0x1A) and 2.2.8.1.1.1.2 says "the uncompressed length of the packet". The client dumps 4.1.14 to 4.1.16 use body plus four, and `docs/notes/share.md` took that value for both directions. The dumps also use `STREAM_MED` for Control and Font Map and `STREAM_UNDEFINED` for Synchronize where the crate's server writes `STREAM_LOW`; 2.2.8.1.1.1.2 allows every value but says `STREAM_UNDEFINED` may appear only in the Server Synchronize, so that is not counted as a discrepancy. A client ignores the field, so the effect on a real peer is probably nil.

How the tests were checked: one change per class in `src`, each failing at least one test, then restored (`git status` shows no `src` change): the licensing MAC Pad1 0x36 to 0x37 (six tests); `BB_SCOPE_BLOB` 0x0E to 0x0F (three); the argument order of the second hash of 5.1.2 (six); `ST_TOTAL_ABORT` 1 to 5 (three); the Connection Confirm `SRC-REF` 0x1234 to 0x1235 (one, the form without negotiation data; the other two occurrences were not changed); the Granted Control `controlId` +1 (one); the DVC capabilities request always version 1 (one); the Color Pointer transparency flag (one); `RESET_GRAPHICS_PDU_LEN` 340 to 344 (one); `Fragmentation::First` 2 to 3 (one). While writing, three of the author's own expectations were wrong and the code was right (a `totalLength` of the Deactivate All header, the offsets of the Color Pointer masks within the body, the TPKT and X.224 prefix passed to `McsPdu::decode`); each was corrected from the specification table, not from the code.

Observations about the sources, none a crate defect:

- MS-RDPEDYC 2.2.3.2 and 3.1.5.1.1 say 1,590 octets as the threshold between Data and Data First where 2.2.3.1 and the 4.3.1 dump give a 1,600-octet PDU (1,598 octets of data after a one-octet channel id); the crate follows the 1,600 rule (`docs/notes/dvc.md` already records it) and the test pins the 4.3.1 split.
- The server writes the T.124 Conference Create Response with `nodeID` 0x03EA (its own channel); the 4.1.4 dump has 0x79F3. T.124 clause 9 was not read, so the test does not assert the value.
- MS-RDPELE 4.4 prints `ConnectFlags` 0xFFFFFFFF and a blob type 0xF750 as "ignored" in the Server Platform Challenge; the crate writes 0 and `BB_ENCRYPTED_DATA_BLOB` and the test pins those octets (decoding keeps whatever was received).
- Each licensing blob is encrypted with a fresh RC4 state from the key: the text writes `RC4(LicensingEncryptionKey, LicensingData)` per call, the Python vectors use the same reading, and the 4.x dumps cannot test it (their keys are not published).

Not checked, and why:

- The domain parameters of the Connect Response (the merge of 3.3.5.3.3 is pinned against the 4.1.4 dump in `tests/server_session.rs`), the T.124 wrapper, the Standard RDP Security paths of the server (encrypted PDUs, security exchange, salted MAC; covered for decoding in part 7 and 4), the Early User Authorization Result, the Server Redirection PDU wrapper (the redirection packet itself is part 7) and `RNS_UD_SC_SKIP_CHANNELJOIN_SUPPORTED`.
- The Interleaved RLE stream bytes of a compressed Bitmap Update (only the `TS_CD_HEADER` was read), the drawing order encodings (`OrderEncoder`), the Large Pointer and Cached/Position/System pointer bodies through the builders, and the fast-path output with encryption or compression.
- EGFX Wire To Surface 2, Delete Encoding Context, the window and scaled mappings, Cache Import Reply, QoE, the compressed (`PACKET_COMPRESSED`) and multipart wrappers (decoders read in parts 1 and 2), and the AVC payloads; DVC compressed Data PDUs, tunnel routing and the Soft-Sync Response; the behaviour (flow control, limits, state machines) of all four modules: only layouts and constants were read.
