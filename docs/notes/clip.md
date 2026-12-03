# Notes: row `rdp.clipboard` (MS-RDPECLIP PDUs)

Read through `openspecs_read` on 2026-12-02. No specification text is held here; facts are listed by reference.
Hand-off for whoever updates `docs/sources.md`.

| Section (MS-RDPECLIP) | Status | Facts taken |
| --- | --- | --- |
| 2.2.1 (`CLIPRDR_HEADER`) | read | `msgType` (2), `msgFlags` (2), `dataLen` (4, body size after the header); msgType values 1 to 0xB; flags `CB_RESPONSE_OK` 1, `CB_RESPONSE_FAIL` 2, `CB_ASCII_NAMES` 4 |
| 2.2.2.1, 2.2.2.1.1, 2.2.2.1.1.1 (Capabilities) | read | `cCapabilitiesSets` (2), `pad1` (2, ignored), sets of type (2) + `lengthCapability` (2, includes those 4 octets); only General (type 1, 12 octets: version, `generalFlags`); flags 0x02, 0x04, 0x08, 0x10, 0x20; absent General set means flags 0 |
| 2.2.2.2 (Monitor Ready) | read | Header only, flags 0 |
| 2.2.2.3 (Temporary Directory) | read | Header plus 520-octet null-terminated UTF-16 `wszTempDir`, tail SHOULD be null |
| 2.2.3.1, 2.2.3.1.1(.1), 2.2.3.1.2(.1) (Format List) | read | Short entry: `formatId` (4) + 32-octet name (ASCII 8 or UTF-16, truncated, zeros if unnamed); long entry: `formatId` (4) + null-terminated UTF-16 name (a single null if unnamed); form chosen by `CB_USE_LONG_FORMAT_NAMES` in the General set; `CB_ASCII_NAMES` for short ASCII lists |
| 2.2.3.2 (Format List Response) | read | Header only, OK or FAIL flag MUST be set |
| 2.2.5.1, 2.2.5.2 (Format Data Request / Response) | read | Request: `requestedFormatId` (4), flags 0. Response: OK or FAIL flag, body is generic, packed metafile or packed palette data |
| 4.1.1 to 4.1.6, 4.4.1, 4.4.2 | read | Vectors in `tests/clip.rs`; each round-trips byte for byte |
| 1.7 (versioning) | read 2026-12-02 | Capability-based; after capabilities are stored, neither end sends PDUs or data formats the peer cannot process. Used for `ClipCaps::allows` |
| 3.1.5.1 (processing a clipboard PDU) | read 2026-12-02 | Unexpected msgType SHOULD be ignored; a `dataLen` inconsistent with the data read SHOULD drop the connection. This crate only reports the inconsistency; ignoring and dropping are the caller's |
| 2.2.4, 2.2.4.1, 2.2.4.2 (Lock / Unlock) | read 2026-12-02 | Header (type 0xA / 0xB, flags 0) plus `clipDataId` (4). `2.2.4` itself has no text in the corpus; its two children were read |
| 2.2.5.2.3, 2.2.5.2.3.1 (file list, descriptor) | read 2026-12-02 | `cItems` (4) then descriptors of 592 octets: `flags` 4, `reserved1` 32, `fileAttributes` 4, `reserved2` 16, `lastWriteTime` 8, `fileSizeHigh` 4, `fileSizeLow` 4, `fileName` 520 (null-terminated UTF-16). Flag values FD_*, attribute values FILE_ATTRIBUTE_* are the constants in `clip.rs` |
| 2.2.5.3 (File Contents Request) | read 2026-12-02 | After the header: `streamId`, `lindex` (signed), `dwFlags`, `nPositionLow`, `nPositionHigh`, `cbRequested`, optional `clipDataId`. SIZE (1) needs `cbRequested` 8 and both positions 0; SIZE and RANGE (2) never together; positions SHOULD stay below 2^31 / high zero without `CB_HUGE_FILE_SUPPORT_ENABLED` |
| 2.2.5.4 (File Contents Response) | read 2026-12-02 | Header (OK or FAIL set) plus `streamId` plus data: for SIZE a 64-bit unsigned, for RANGE the bytes |
| 2.2.5.2.1, 2.2.5.2.2, 2.2.5.2.2.1 (metafile, palette) | read 2026-12-02 | `mappingMode`, `xExt`, `yExt` (4 each) then metafile bytes; palette is a bare array of 4-octet entries `red green blue extra` |
| 2.2.2.1.1.1 (flags, re-read) | read 2026-12-02 | `CB_STREAM_FILECLIP_ENABLED` gates File Contents PDUs, `CB_CAN_LOCK_CLIPDATA` gates Lock and Unlock, `CB_HUGE_FILE_SUPPORT_ENABLED` gates sizes above 4 GiB - 1 |
| 1.3.1.1.4, 1.3.1.1.5, 1.3.2.2.2, 3.1.1.2, 3.1.1.3, 3.1.5.3.1 to 3.1.5.3.4, 3.1.5.4.4 to 3.1.5.4.8 | read 2026-12-02 | Behaviour only (lock retains File Stream data until unlock; unknown id on unlock is ignored; a file request with `clipDataId` is served from the locked data; a request that cannot be served gets a FAIL response with no data; a size response is 64-bit little-endian). None of it is modelled: no state machine, no lock table |
| 4.2.1, 4.2.2, 4.3.1, 4.3.2, 4.4.3.1, 4.4.3.2, 4.4.4.1, 4.4.4.2, 4.4.5, 4.4.6, 4.5.1 to 4.5.4 | read 2026-12-02 | Vectors in `tests/clip.rs` (4.2.1 is the ten-name long list, test `copy_sequence_4_2`). 4.4.5 and 4.4.6 are used by prefix only (see below) |
| 4.2, 4.3, 4.4.3, 4.4.4, 4.4.5, 4.4.6, 4.5 (section pages) | no text of their own | The pages are one-line captions or absent from the corpus; the numbered children carry the dumps |
| 1.3.2.x (flows other than 1.3.2.2.2), 3.1.4.x, 3.1.5.2.x, 3.1.5.4.1 to 3.1.5.4.3, 3.2, 3.3 | not read | The form of Format List is an argument to `decode`; the state machine is not modelled |
| 5.1 (Security) | read 2026-12-02 | Only says channel traffic is protected by the underlying RDP security. It says nothing about untrusted file names or contents; the untrusted-data warning in the module docs is this crate's own statement |

## Decisions

- The buffer must be one PDU. Shorter than `dataLen` is `Truncated`. Longer is `Invalid`, except for exactly four extra octets, which section 6 footnote 1 says Windows Server 2003 to 2012 R2 (and Vista to 8.1) append without counting them in `dataLen`; `ClipPdu::decode` ignores them and `decode_counted` reports 4 (review finding E1). Any other excess stays `Invalid`, since the footnote names four. Reassembly is `channel`'s job.
- `ClipCaps::allows` refuses a File Contents range request at offset 2^31 or more without the huge-file flag. Section 6 footnote 2 says Windows 10 1803/1809 and Server 1803/2019 accept such offsets regardless; the capability exchange does not reveal the peer version, so the refusal is conservative and documented as such (review finding E5), with no version-aware option.
- The Temporary Directory encoder refuses a string containing NUL (`Invalid`), since the terminator would end it early (E6).
- Unknown or undecoded `msgType` is `ClipPdu::Opaque` (flags and body kept), not an error, and re-encodes exactly. Chosen so a relay or a later row can handle them.
- Flags the text fixes are enforced on decode (`MUST` be 0 for Monitor Ready, Capabilities, Temp Directory, Format Data Request; exactly one of OK or FAIL on the three response PDUs, so both or neither is `Invalid`; Format List flags only `CB_ASCII_NAMES`, and not with long names). A peer that sends otherwise is refused.
- `pad1` of the Capabilities PDU is dropped and written as zero. Unknown capability set types are kept as `Unknown`. A General set whose length is not 12 is `Invalid`.
- The Temporary Directory tail after the first null is neither checked nor kept; a non-zero tail therefore does not round-trip. Encode needs at most 259 UTF-16 units.
- Strings must be valid UTF-16 (unpaired surrogates are `Invalid`); long names with no terminator are `Invalid`. Short names are raw 32-octet blocks and are not interpreted.
- Format Data Response bytes are never interpreted, and the module documents them as untrusted. `FileList::decode` is a separate, explicit step on those bytes; a Format Data Response is not auto-decoded because the PDU does not say which format it answers.
- Lock, Unlock, File Contents Request and File Contents Response are typed variants of `ClipPdu`; `Opaque` remains for every other `msgType`. A malformed body for one of these four types is an error, not `Opaque` (same rule as the other typed PDUs). This changed one existing test vector: `unknown_and_unimplemented_types_are_opaque` used a Lock PDU as its "unimplemented" example and now uses undefined type 0x000c.
- File Contents Request decode enforces: header flags 0; body 24 or 28 octets; `dwFlags` exactly SIZE or exactly RANGE (both, neither or other bits refused); SIZE has `cbRequested` 8 and both positions 0. Encode of `Size` writes those fixed values. Positions are `nPositionLow` then `nPositionHigh` on the wire; file sizes in a descriptor are `fileSizeHigh` then `fileSizeLow` (the opposite order). The 4.5.4 dump confirms the descriptor order (size 0x2c sits in the second of the two size words). The request order rests on the 2.2.5.3 layout alone, because both 4.4.3 dumps have zero positions; `file_contents_request_field_order_derived` is therefore a DERIVED vector.
- File Contents Response decode requires OK or FAIL and a `streamId`; it does not require a FAIL response to be empty (3.1.5.4.7 says it MUST be) and keeps whatever data arrives. It cannot tell a size from a range response; `file_size_from_response` is for the caller who knows the request was SIZE.
- File list: `cItems` must match the data exactly (`4 + 592 * cItems`); shorter is `Truncated`, longer is `Invalid`, checked with overflow-safe arithmetic before any allocation. `reserved1` and `reserved2` are ignored on decode and written as zero. A name needs a terminator inside its 520 octets; the tail after it is not kept; unpaired surrogates are `Invalid`. Encode refuses a name of 260 or more UTF-16 units and a name containing a null. `flags` are not enforced against the fields they describe (an `FD_FILESIZE`-less descriptor still carries its size field).
- File names, sizes and times are untrusted. Names are kept as `String` and never split, normalised or checked for `..`, drive letters or device names; a consumer that writes files must do that itself. `CB_FILECLIP_NO_FILE_PATHS` is exposed as `ClipCaps::no_file_paths` but not applied to names.
- Capability gating is a sender-side helper, `ClipCaps::allows`: Lock and Unlock need `CB_CAN_LOCK_CLIPDATA`; File Contents PDUs need `CB_STREAM_FILECLIP_ENABLED`; a range request with offset 2^31 or above also needs `CB_HUGE_FILE_SUPPORT_ENABLED` (a SHOULD in 2.2.5.3, applied as a refusal). Decode never consults capabilities. Whether `clipDataId` presence in a request needs the lock flag was not found in the text and is not checked.
- `PackedMetafile` and the palette functions only split the fixed parts; the metafile bytes (MS-WMF) are not parsed.

## Inconsistencies and unverified points

- The 4.1.4 annotation prints the path in lower case (`c:\docume~1\...`), while the octets are upper case (`43 00` is `C`). The test follows the octets.
- 2.2.1 says `CB_ASCII_NAMES` is for "the Short Format Name variant of the Format List Response PDU"; 2.2.3.1 puts it on the Format List PDU. This crate follows 2.2.3.1 and the 4.x dumps' sense (it is a Format List flag).
- 4.1.1 and 4.1.3 label the flags field `capabilityFlags`, the structure page calls it `generalFlags`; same field.
- The 4.4.2 dump is printed from offset 0x10, as an excerpt of a larger capture; the header and body in it are complete.
- Whether the spec requires Format List to be decoded with the flags in effect at that moment (versus the flags of the sender's own General set) was not read (section 3.1.5.2.x); the caller supplies the boolean.
- The Short Format Names test vector is constructed, not taken from the specification.
- 4.5.1 annotates `dataLen` as `7a 00 00 00` while the octets and the sum are `2e 00 00 00` (46). The test follows the octets.
- 4.5.4 annotates `lastWriteTime` as 0x01ca55f32c305d09 (decimal 129,010,042,240,261,385) while the octets `08 5d 30 2c f3 55 ca 01` read 0x01ca55f32c305d08; the annotation's date ("25 October 2009, 21:17") is also a local time, not UTC (the octets are 2009-10-26 04:17 UTC). The test follows the octets. 4.5.4's heading says it is a Format Data Response "(section 2.2.5.1)"; it is 2.2.5.2.
- 4.5.4 labels the descriptor name `cFileName`; the structure page calls it `fileName`. Same field.
- 2.2.5.2.1 declares `xExt` and `yExt` unsigned 32-bit but describes negative values for an isotropic aspect ratio; the raw bits are kept.
- 2.2.5.3 says the request `lindex` is a "signed" index; negative values are accepted and kept, since no section read says they are invalid.
- 4.4.5 (metafile) and 4.4.6 (palette) are full-size dumps (2586 and 864 octets of data); they are used only as short prefixes in `metafile_and_palette_payloads`, not as full vectors. The 4.4.5 prefix there is not a complete PDU.
- Each of 2.2.4, 4.2, 4.3, 4.4.3, 4.4.4 returns "no text" or a caption from the corpus; children were read instead.
