# Notes: row `rdp.egfx` graphics pipeline PDUs (`src/egfx.rs`)

What was read, by reference. No specification text is held here. This file is a hand-off for whoever updates
`docs/sources.md` and `ROADMAP.md`; neither was edited.

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-RDPEGFX 2.1 | read | Channel name `Microsoft::Windows::RDS::Graphics`; server-to-client messages are wrapped in `RDP_SEGMENTED_DATA`, client-to-server are not; one wrapper yields one or more messages |
| MS-RDPEGFX 2.2.1.1 to 2.2.1.4 | read | `RDPGFX_POINT16` (i16 x, y), `RDPGFX_RECT16` (u16 left, top, right, bottom, right/bottom exclusive), `RDPGFX_COLOR32` (octets B, G, R, XA), `RDPGFX_PIXELFORMAT` (0x20 XRGB, 0x21 ARGB) |
| MS-RDPEGFX 2.2.1.5 | read | Header: u16 `cmdId`, u16 `flags` (MUST be zero), u32 `pduLength` including the 8 octets; command ids 0x0001 to 0x0013, 0x0015 to 0x0018 (0x0014 is not defined) |
| MS-RDPEGFX 2.2.1.6 | read | `RDPGFX_CAPSET`: u32 version, u32 `capsDataLength`, data; the ten version values |
| MS-RDPEGFX 2.2.2.1 to 2.2.2.23 | read | Every graphics command layout; carried in `Pdu` |
| MS-RDPEGFX 2.2.3.1 to 2.2.3.10 | read | Capability sets 8, 8.1, 10, 10.1, 10.2, 10.3, 10.4, 10.5, 10.6, 10.7: all but 10.1 are `capsDataLength` 4 plus u32 `flags`; 10.1 is length 16 of zero octets. Flag values THINCLIENT 1, SMALL_CACHE 2, AVC420_ENABLED 0x10, AVC_DISABLED 0x20, AVC_THINCLIENT 0x40, SCALEDMAP_DISABLE 0x80 |
| MS-RDPEGFX 2.2.5.1 to 2.2.5.3 | read | `RDP_SEGMENTED_DATA` (descriptor 0xE0 single / 0xE1 multipart, u16 count, u32 uncompressed size), `RDP_DATA_SEGMENT` (u32 size), `RDP8_BULK_ENCODED_DATA` (header: type nibble 4, 0x20 compressed) |
| MS-RDPEGFX 3.1.5.1, 3.1.9.1.1, 3.1.9.1.2.1, 3.1.9.1.2.2 | read | `pduLength` must match the data read; segment layout; an unflagged segment is copied unchanged |
| MS-RDPEGFX 3.2.5.19, 3.3.1.4, 3.3.5.1 | read | Server confirms the highest common capset; cache limits; wire-to-surface alpha handling |
| MS-RDPEGFX 4.2.1.1.1, 4.2.1.1.2, 4.2.1.1.4 | read | Bulk samples, used verbatim as vectors (4.2.1.1.3 and 4.2.1.1.5 read, not used) |
| MS-RDPBCGR 2.2.1.3.6.1 | read | `TS_MONITOR_DEF`: i32 left, top, right, bottom (inclusive), u32 flags, 20 octets |
| MS-RDPEGFX 2.2.4.x (codec streams), 3.1.8, 3.2.8, 3.3.8 | not read | ClearCodec, RemoteFX Progressive, AVC and alpha payloads are carried opaque; nothing decodes them |
| MS-RDPEGFX 3.1.9.1.2.3, 3.1.9.1.2.4, 4.2.1.2 | read (see clearcodec.md) | Huffman bit stream: decoded by `SegmentedData::into_bytes_with` with a caller-held `Rdp8Decompressor`; the stateless `into_bytes` still returns Unsupported |
| MS-RDPEGFX 3.2.x, 3.3.x state machines (surface, cache, frame bookkeeping) | not read | No state machine is implemented, only PDUs |
| MS-RDPEGDI, MS-RDPRFX, MS-RDPERP | not read | Referenced only by name |

## Decisions

- All integers are little-endian. The specification states no byte order in the pages read and shows no dump of a
  command PDU, so this is **unverified** for the command PDUs. The bulk-compression samples confirm it for the
  segmented wrapper (`03 00` is three segments, `2B 00 00 00` is 0x2B, `11 00 00 00` is 17).
- The input of `Pdu::decode` is one reassembled DVC message (or one PDU of it); the DVC layer is `crate::dvc`.
  `Pdu::decode` returns the length consumed so that several PDUs in one message can be walked, and
  `Pdu::decode_segmented` unwraps `RDP_SEGMENTED_DATA` first.
- `pduLength` must equal the size the structure needs (3.1.5.1 says an inconsistent length SHOULD drop the connection).
  The reset PDU is the exception: its length must be 340 and the trailing pad is ignored on input, zero on output.
- An unknown `cmdId` is `Error::Unsupported`, not `Invalid`: 3.1.5.1 says an unexpected message SHOULD be ignored,
  and `Header::decode` gives the length to skip it.
- Reserved fields that "MUST be set to zero" (`flags`, the `reserved` u16 of the map-to-output PDUs, the 16 reserved
  octets of capability set 10.1) are rejected when non-zero.
- Capability sets with an unlisted version are kept as `CapSet::Unknown` rather than rejected, because an advertise
  PDU may carry versions the receiver does not know (3.2.5.19 speaks of capability sets "not specified in 2.2.3").
  A known version with a `capsDataLength` other than the stated one is `Invalid`. `flags` are carried raw, not
  validated against the combinations 2.2.3.2 says it SHOULD use.
- `timestamp` of the start-frame PDU is a raw `u32`. The bitmask diagram lists milliseconds, seconds, minutes, hours
  in that order from bit 0 at the left; whether that is the most or the least significant end is not decided here.
- Allocations are bounded: every element count is multiplied by the element size and compared with the octets left
  before `Vec::with_capacity`, and byte-string lengths are only ever taken as slices of the input.
- `WireToSurface1::uncompressed_pixels` checks `(right - left) * (bottom - top) * 4` octets. This is **derived**:
  2.2.2.1 says only that pixels run left to right then top to bottom, and both pixel formats are 32bpp. It is a
  method, not a decode-time check, so a peer that sends something else still decodes.
- `WIRE_TO_SURFACE_PDU_1` rejects codec 0x0009 and `_PDU_2` accepts only 0x0009, as the two tables list.

## Inconsistencies in the specification

- 2.2.2.14 says the reset PDU is 340 octets and the monitor array has at most 16 entries; 8 + 12 + 16 * 20 is exactly
  340, so a full array leaves no padding. Consistent, noted because the pad is called "variable".
- 2.2.3.3 (version 10) lists only SMALL_CACHE and AVC_DISABLED, while 3.3.1.4 names THINCLIENT for the bitmap-cache
  size across several versions. The codec treats `flags` as opaque, so the difference does not matter here.
- 2.2.3.2 gives four SHOULD combinations of flags for version 8.1 but does not say what a receiver does with another.
- 2.2.2.16 limits `cacheEntriesCount` to under 5462 (0x1556); the codec enforces `<` on both encode and decode.
- No annotated dump exists for any command PDU in MS-RDPEGFX 4, so every command vector in the tests is hand-derived.

## Unverified

- Byte order of the command PDU fields (see above).
- The `uncompressed_pixels` length rule.
- That a `PACKET_COMPRESSED`-clear segment of type 4 is copied unchanged for every consumer: stated by 3.1.9.1.2.2 and
  shown by examples 2 and 4.
- Reserved high bits of the `RDP8_BULK_ENCODED_DATA` header: ignored on input, written as zero.
- Whether the multipart `uncompressedSize` is checked by real peers; the codec checks it when reassembling.

## Left out

Codec payload decoding (ClearCodec, RemoteFX, RemoteFX Progressive, AVC, alpha, planar), Huffman decoding of RDP 8.0
bulk compression and its encoder, the progressive context and bitmap cache state, frame acknowledgement bookkeeping,
the DVC channel plumbing, and the persistent cache.

## Figures and bit diagrams read (2026-12-02, second pass; finding D7)

The openspecs tool returned `[image: ...]` placeholders for the figures but did hold the sentence of 2.2, so that part needed no PDF. The bit diagrams and Figure 4 (ClearCodec decompression) were read from `D:\reference\msos\zips\windows.zip`, member `[MS-RDPEGFX].pdf` (v20260511); images extracted with pypdf, text with `pdftotext -layout`.

- **Byte order: settled.** 2.2 opens with the rule that all multi-byte fields are little-endian unless otherwise specified (`openspecs_read` of `MS-RDPEGFX§2.2` returns it; the earlier note missed it). The "Unverified: byte order" item is closed. No command PDU example exists in section 4 (it holds ClearCodec, progressive and bulk samples only), so command vectors stay derived.
- **`RDPGFX_COLOR32` (2.2.1.3):** the bit diagram places B at bits 0 to 7, G at 8 to 15, R at 16 to 23, XA at 24 to 31, so the wire octets are B, G, R, XA, as `Color32` writes them. Bit 0 is the left end of the diagram and the first octet on the wire, hence the least significant bit of the little-endian word.
- **`RDPGFX_HEADER`, `RDPGFX_POINT16`, `RDPGFX_RECT16`:** diagrams are cmdId, flags, pduLength (2, 2, 4 octets) and x, y / left, top, right, bottom as u16 in that order; matches the code.
- **Start-frame timestamp: settled by the diagram convention (derived).** The diagram lists milliseconds (10 bits), seconds (6), minutes (6), hours (10) from bit 0. Given bit 0 is the least significant bit (previous item), milliseconds are bits 0 to 9 up to hours in bits 22 to 31. Added `egfx::FrameTime` (`from_raw`, `to_raw`); the PDU keeps the raw `u32`, so nothing existing changed. Test `frame_timestamp_fields_follow_the_diagram_order` is DERIVED (no dump exists).
- **`uncompressed_pixels` length rule:** still derived; no figure addresses it.

## Second reading (2026-12-03, independent reader)

Read, in this order, before looking at the code: MS-RDPEGFX 2.2.1.1 to 2.2.1.6, 2.2.2.1 to 2.2.2.23 (including 2.2.2.16.1), 2.2.3.1 to 2.2.3.10, 2.2.5.1 to 2.2.5.3 (all through `openspecs_read`), and MS-RDPBCGR 2.2.1.3.6.1 for `TS_MONITOR_DEF`. Then compared against `src/egfx.rs`.

**Result: no mismatch.** Every command PDU, in field order and width: the `cmdId` table (0x0001 to 0x0013 and 0x0015 to 0x0018; 0x0014 is unassigned), `RDPGFX_HEADER`, `POINT16` (signed), `RECT16`, `COLOR32` (B, G, R, XA), pixel formats 0x20 and 0x21, codec ids, `WIRE_TO_SURFACE_PDU_1` and `_2`, delete-context, solid fill, surface-to-surface, surface-to-cache (`cacheKey` u64 before `cacheSlot`), cache-to-surface (`cacheSlot` before `surfaceId`), evict, create and delete surface, start frame (`timestamp` before `frameId`), end frame, frame acknowledge, reset graphics (340 octets, 20-octet monitor definitions, padding ignored), map-to-output and its scaled variant (2-octet reserved after `surfaceId`), cache import offer and reply, caps advertise and confirm, the ten capability sets (versions, `capsDataLength` 4, VERSION101 with 16 reserved zero octets), the flag values 0x01, 0x02, 0x10, 0x20, 0x40, 0x80, QoE acknowledge, map-to-window and its scaled variant (`windowId` u64), and the `RDP_SEGMENTED_DATA` wrapper (0xE0 single, 0xE1 multipart with `segmentCount` u16 and `uncompressedSize` u32, per-segment `size` counting the header octet, header octet 0x04 and 0x20).

**Test:** `tests/second_reader.rs` holds a byte-exact table with a distinct value in every field, one entry per PDU, each citing its section: `egfx_command_pdus_field_order_matches_ms_rdpegfx_2_2_2`, `egfx_reset_graphics_layout_matches_ms_rdpegfx_2_2_2_14`, `egfx_capability_set_versions_lengths_and_flags_match_ms_rdpegfx_2_2_3`, `egfx_enumerated_values_match_ms_rdpegfx_2_2`, `egfx_unlisted_cmd_ids_and_nonzero_flags_are_refused_per_ms_rdpegfx_2_2_1_5`. All vectors are DERIVED from the field tables (no command dump exists in the specification). Mutation: writing `surfaceId` before `cacheSlot` in the cache-to-surface encoder failed the table; reverted.

Observations, not defects:

- The 2.2.2.4 bit diagram draws `fillPixel` (4 octets) in one half-row; the text says 4 bytes and 2.2.1.3 gives B, G, R, XA, so the diagram is loose and the code follows the text.
- The start-frame `timestamp` packing (milliseconds in the low 10 bits) rests on the diagram convention argued above; the specification has no value to check it against, and this reading did not add one.
- Capability data is decoded strictly (length 4, or 16 for VERSION101); the specification says "MUST be set to" these lengths, so refusing others is a choice, not a quote.
