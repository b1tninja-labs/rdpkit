# Notes: row `rdp.capabilities`

Read through `openspecs_read` on 2026-12-02. No specification text is held here; facts are listed by reference.

| Section | Status | Facts taken |
| --- | --- | --- |
| MS-RDPBCGR 2.2.1.13.1.1.1 (`TS_CAPS_SET`) | read | Header is type (u16) then `lengthCapability` (u16), then data. The length counts the header itself. The type table was re-read for the round-two sets: 0x0004 Bitmap Cache rev 1, 0x0005 Control, 0x0007 Activation, 0x0008 Pointer, 0x0009 Share, 0x000A Color Cache, 0x000C Sound, 0x000E Font, 0x000F Brush, 0x0010 Glyph Cache, 0x0011 Offscreen Cache, 0x0012 Bitmap Cache Host Support, 0x0013 Bitmap Cache rev 2, 0x0015 DrawNineGrid, 0x0016 Draw GDI+, 0x0017 RAIL, 0x0018 Window, 0x0019 Comp Desk, 0x001A Multifragment Update, 0x001B Large Pointer, 0x001C Surface Commands, 0x001D Bitmap Codecs, 0x001E Frame Acknowledge. Compression Host, Bitmap Cache v3 and Monitor are not in the table (see below). |
| MS-RDPBCGR 2.2.1.13.1.1 (Demand Active PDU data) | read | The set list is `numberCapabilities` (u16), `pad2Octets` (u16), then that many sets; `lengthCombinedCapabilities` counts those three. Used only for the list container. |
| MS-RDPBCGR 2.2.7.1.1 General | read | 24 octets, field order and widths as coded. Fields the spec says are zero or ignored are written as zero. |
| MS-RDPBCGR 2.2.7.1.2 Bitmap | read | 28 octets; `highColorFlags` and `drawingFlags` are one octet each. |
| MS-RDPBCGR 2.2.7.1.3 Order | read (re-read in round two) | 88 octets; `orderSupport` is 32 octets. `terminalDescriptor`, `pad4octetsA/B`, `pad2octetsA/C/D/E` and `textFlags` are all "ignored"/"MUST be ignored", so they are dropped on decode and zero on encode. The unused `orderSupport` indices 0x05, 0x06, 0x0A, 0x0C-0x0E, 0x17, 0x1C-0x1F are also "ignored" but are kept in the array. |
| MS-RDPBCGR 2.2.7.1.4.1 Bitmap Cache rev 1 | read | 40 octets: six 4-octet pads (ignored), then three (entries u16, max cell size u16) pairs. Entry limits (200, 600, 65535) are stated but not enforced. |
| MS-RDPBCGR 2.2.7.1.4.2, 2.2.7.1.4.2.1 Bitmap Cache rev 2, cell info | read | 40 octets: `CacheFlags` u16, `Pad2` u8, `NumCellCaches` u8 (max 5), five u32 cell infos, 12 octets `Pad3`. Cell info is 31 bits of entry count with `k` in the top bit (4.1.13: 0x800009fb is 2555 entries, persistent). Cells past `NumCellCaches` are "not valid" and are zeroed. Per-cache entry limits are stated but not enforced. |
| MS-RDPBCGR 2.2.7.1.5 Pointer | read | 10 octets; the final `pointerCacheSize` may be absent (8-octet set). |
| MS-RDPBCGR 2.2.7.1.6 Input | read (re-read) | 88 octets; `imeFileName` is 64 raw octets; flag table in the next section. |
| MS-RDPBCGR 2.2.7.1.7 Brush, 2.2.7.1.8 Glyph Cache, 2.2.7.1.9 Offscreen Cache, 2.2.7.1.11 Sound | read | Brush 8, Glyph Cache 52 (ten cache definitions, fragment cache, level, pad), Offscreen 12, Sound 8. |
| MS-RDPBCGR 2.2.7.1.8.1 `TS_CACHE_DEFINITION` | read (second pass) | `CacheEntries` u16 then `CacheMaximumCellSize` u16; maxima stated (254 entries, 2048 octets), not enforced. Test `cache_definition_is_entries_then_cell_size`. |
| MS-RDPBCGR 2.2.7.1.10 Virtual Channel | read | 8 octets, or 12 with the optional `VCChunkSize`. |
| MS-RDPBCGR 2.2.7.2.1-2.2.7.2.9 | read | Host Support 8, Control 12, Window Activation 12, Share 8, Font 8, Multifragment Update 8, Large Pointer (see below), Comp Desk (2-octet level, 6 octets), Surface Commands 12 (`cmdFlags` u32 and a reserved u32 that MUST be zero). |
| MS-RDPBCGR 2.2.7.2.10, 2.2.7.2.10.1, 2.2.7.2.10.1.1, 2.2.7.2.10.1.1.1 Bitmap Codecs | read | `bitmapCodecCount` u8, then entries of GUID (16), `codecID` u8, `codecPropertiesLength` u16, properties. GUID components are u32, u16, u16, then 8 octets; the 4 GUIDs and their values are the page's. The wire order of the GUID (first three components little-endian) is the page's field widths applied to the little-endian rule, not a captured example: the vector is marked DERIVED. |
| MS-RDPEGDI 2.2.1.1 Color Table Cache, 2.2.1.2 DrawNineGrid, 2.2.1.3 Draw GDI+ | read | 8, 12 and 40 octets. The sub-structure sections 2.2.1.3.1 to 2.2.1.3.3 were read in the second pass: entries 5 x u16 (10 octets), chunk sizes 4 x u16 (8), image cache 3 x u16 (6), in the order the code uses; maxima stated and not enforced. Test `draw_gdiplus_substructure_widths_and_order`. |
| MS-RDPRFX 2.2.1.3 Frame Acknowledge | read | 8 octets, one u32. |
| MS-RDPBCGR 4.1.12 (Server Demand Active dump) | read | Vector of `capability_sets_round_trip`: 13 sets, 337 octets. The Font set in it is 4 octets (the page calls it a bug); it decodes as `Font` with no flags. Windowing is 11 octets, so sets are not aligned. |
| MS-RDPBCGR 4.1.13 (Client Confirm Active dump) | read in full | Vector of `confirm_active_dump_4_1_13_round_trips`: the 18 annotated sets, taken one by one (the combined `lengthCombinedCapabilities` of 470 is reproduced from them). The raw encrypted PDU and the decrypted hex block were not copied; the per-set hex of the annotations was. |
| MS-RDPERP 2.2.1.1.1, 2.2.1.1.2 (RAIL, Window List capability sets) | not read | The server reported the document catalogued but not downloaded. These stay `Unknown`. |
| MS-RDPNSC, MS-RDPRFX 2.2.1.1/2.2.1.2 (codec property structures) | read in the codec pass below | Typed in `caps.rs`; the `BitmapCodec.properties` field itself stays raw bytes. |
| Compression Host, Bitmap Cache v3, Monitor, Monitor Layout/Remote as capability sets | not found | No type value for them appears in the 2.2.1.13.1.1.1 table, and searches of MS-RDPBCGR found no capability set of those names. Not implemented and not guessed; the Monitor and Monitor Layout structures are GCC and PDU data, not capability sets. Bitmap Cache v3 is a secondary order, advertised by `orderSupportExFlags` 0x0002 in the Order set. |
| MS-RDPBCGR 2.2.8.1.1.1.1 (Share Control Header), T.128 8.4.x | not read | Not needed for the list. |

## Settled by re-reading

- **Input flag 0x0010.** The normative table (2.2.7.1.6, updated 2025-04-07) names it `INPUT_FLAG_UNICODE`; the 4.1.12 and 4.1.13 annotations call the same bit `INPUT_FLAG_VKPACKET`. They are one bit with two names, the annotations being older prose. The code exports `INPUT_FLAG_UNICODE` and says so; `input_flags` stays a raw `u16`.
- **Non-zero padding in the 4.1.12 dump.** The earlier note said the Order and Input sets there are non-zero. Re-reading shows: Order has non-zero `pad4octetsA/B`, `pad2octetsC` and `textFlags`, all of which the text says to ignore, so dropping them is conformant. Input is exact: the non-zero octets are the uninitialised `keyboard*` and `imeFileName` fields, which the struct keeps. Share has a non-zero `pad2octets` (0xe2dc), ignored. The test now compares the re-encoded set to the dump with exactly those ignored ranges zeroed (`masked`) for every set, instead of skipping Order and Input.
- **Strict sizing of typed sets.** The specification text read states no rule for extra trailing data in any set. Fixed-size sets are therefore decoded only at their stated length; an inbound set of another length is `Error::Invalid`. Two sets are exceptions because the text or a dump shows two lengths: Pointer (8 or 10, since `pointerCacheSize` may be absent) and Font (4 in the 4.1.12 dump, 8 by the text). Virtual Channel already took 8 or 12. Whether a real peer sends other lengths is not checked, and no capture was used.
- **Large Pointer width.** The 2.2.7.2.7 text says `largePointerSupportFlags` is 2 octets, but the figure draws a 32-bit box and the flags are written as 32-bit values. The crate follows the text (6-octet set). Second pass: the 4.1.12 and 4.1.13 pages contain no Large Pointer set (searched for type 0x001B / `1b 00`; the only `1b 00` found, in 4.1.3, is GCC data), and no other MS-RDPBCGR page read carries a dump of it, so the dump route cannot settle it. Still unresolved; the text's 2 octets stand, a set of another length is rejected (`large_pointer_is_six_octets_by_the_text`). A capture from a real peer would settle it.
- **Surface Commands and Desktop Composition lengths.** Their `lengthCapability` descriptions omit "including the header". The crate assumes the same convention as every other set.

## Unverified or noted

- `protocolVersion`, `cacheVersion` and similar MUST values are kept as fields and not checked.
- Per-cache entry maximums (Bitmap Cache rev 1 and 2, Glyph, FragCache) are not enforced.
- Direction rules (client only, server only, "MUST be set") are not enforced.
- A typed set re-encodes to the same octets only if its ignored fields were zero; the specific ranges are listed in `tests/caps.rs` (`ignored`).

## Left out

- Demand Active and Confirm Active PDU bodies (share ID, source descriptor, lengths, session ID) and the Share Control Header.
- RAIL and Window List sets, NSCodec and RemoteFX property structures, Compression Host, Bitmap Cache v3 as a capability set, Monitor sets.
- Flag and enum names beyond raw integers, except the Input flags and the codec GUIDs.

## Figures pass, 2026-12-02 (re-synced `openspecs`, bit diagrams as tables, and `windows.zip` PDFs)

- **Large Pointer width settled.** The `openspecs` transcription of the 2.2.7.2.7 bit diagram puts `largePointerSupportFlags` at row 2, bits 0 to 15, matching the text; the earlier "32-bit box" reading was wrong. The set is 6 octets (`large_pointer_is_six_octets_by_the_text`, comment updated; no assertion changed). The PDF figure itself is vector art with no raster, so the transcription is the source.
- **`TS_CACHE_DEFINITION`** (MS-RDPBCGR 2.2.7.1.8.1): diagram `CacheEntries` and `CacheMaximumCellSize`, 16 bits each, maxima 254 entries and 2048 octets. Glyph Cache set diagram: `GlyphCache` 40 octets, `FragCache` 4, `GlyphSupportLevel` 2, `pad2octets` 2. Matches the code.
- **GDI+** (MS-RDPEGDI 2.2.1.3 to 2.2.1.3.3): diagram widths `GdipCacheEntries` 10 octets (five `u16`), `GdipCacheChunkSize` 8 (four `u16`), `GdipImageCacheProperties` 6 (three `u16`), set length 40. Matches `DrawGdiPlus`. Unchanged.
- **Demand Active header form** is settled by 2.2.1.13.1 (Basic header at `ENCRYPTION_LEVEL_LOW`, non-FIPS for methods 40, 56 and 128 bit, FIPS for method 0x10, none at level and method none); applied in `session.rs`, not here.

## Codec pass, 2026-12-02 (`NsCodecProperties`, `RfxCapsContainer`, `Order::supporting`)

| Section | Status | Facts taken |
| --- | --- | --- |
| MS-RDPNSC 2.2.1 (`TS_NSCODEC_CAPABILITYSET`) | read | Three octets: `fAllowDynamicFidelity`, `fAllowSubsampling` (each FALSE 0 or TRUE 1) and `colorLossLevel` (1 to 7). The specification has no dump of this structure (section 4 is the bitmap stream), so the tests are DERIVED from the field table: `nscodec_properties_are_three_octets_in_the_field_order`. A flag other than 0 or 1, or a level outside 1 to 7, is refused on both encode and decode (a reading of the value tables, not a stated rule). |
| MS-RDPRFX 2.2.1.1 (`TS_RFX_CLNT_CAPS_CONTAINER`) | read | `length`, `captureFlags` (`CARDP_CAPS_CAPTURE_NON_CAC` 0x01), `capsLength`, then `TS_RFX_CAPS`. |
| MS-RDPRFX 2.2.1.1.1, 2.2.1.1.1.1, 2.2.1.1.1.1.1 | read | `TS_RFX_CAPS`: `CBY_CAPS` 0xCBC0, `blockLen` 8, `numCapsets` 1. `TS_RFX_CAPSET`: `CBY_CAPSET` 0xCBC1, `blockLen` (13 plus the icaps), `codecId` 1, `capsetType` `CLY_CAPSET` 0xCFC0, `numIcaps` and `icapLen` both 16 bits. `TS_RFX_ICAP`: version 0x0100, tile 0x0040, `flags` (`CODEC_MODE` 0x02), colour conversion 1, DWT 1, `entropyBits` RLGR1 1 or RLGR3 4. Verified byte for byte against the 49-octet capture of MS-RDPRFX 4.2.1 (`rfx_caps_container_matches_the_4_2_1_capture`). That test found a real bug in the first draft (`icapLen` coded as one octet instead of two) before anything else ran. |
| MS-RDPRFX 2.2.1.2 (`TS_RFX_SRVR_CAPS_CONTAINER`) | read | All octets zero, `codecPropertiesLength` of them; nothing to decode, so a server entry is `Invalid` for `rfx_properties`. |
| MS-RDPBCGR 2.2.7.2.10, 2.2.7.2.10.1.1 | read again | `NSCodec` `codecID` MUST be 1 and 1 MUST NOT be any other codec's; the client chooses the other IDs (this crate uses 3 for `RemoteFX`, an arbitrary pick). `CODEC_GUID_IMAGE_REMOTEFX` entries carry the same container (read-back accepts it; nothing builds it). |
| MS-RDPBCGR 2.2.7.2.9 | read again | Surface Commands flags 0x02, 0x10, 0x40; the client MUST set `FASTPATH_OUTPUT_SUPPORTED` with them. |
| MS-RDPBCGR 2.2.7.2.7, 2.2.7.2.6 | read again | Large Pointer needs Multifragment Update with `MaxRequestSize` of at least 38,055 (96x96) or 608,299 (384x384). |
| MS-RDPBCGR 2.2.7.1.1, 2.2.7.1.6, 2.2.7.1.10 | read again | `FASTPATH_OUTPUT_SUPPORTED` 0x0001; `INPUT_FLAG_FASTPATH_INPUT2` 0x0020 (a client without it cannot use fast-path input with RDP 5.2 and later servers); `VCChunkSize` is ignored when the client sends it and is 1600 to 16256. |

`caps::Order::supporting(indices)` builds an Order set from negotiation indices with the other values of the 4.1.13 dump; it is
a convenience, not a new reading. The profile builder that uses these (`session::CapabilityProfile`) is described in
`docs/notes/session.md`.
