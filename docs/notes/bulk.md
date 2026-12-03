# Notes: bulk compression beyond RDP 8.0 and the EGFX wiring (`src/bulk.rs`, `src/egfx.rs`, `src/clearcodec.rs`)

What was read, by reference, through `openspecs_read` on 2026-12-02. No specification text is held here. Hand-off for
whoever updates `docs/sources.md` and `ROADMAP.md`; neither was edited.

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-RDPEGDI 2.2.2.4.1, 2.2.2.4.1.1 | read | `RDP61_COMPRESSED_DATA` (L1 flags, L2 flags, optional match count, match details, literals) and `RDP61_MATCH_DETAILS` (u16 length, u16 output offset, u32 history offset) |
| MS-RDPEGDI 3.1.8.2.1, 3.1.8.2.2.2, 3.1.8.2.3, 3.1.8.2.3.1, 4.7 | read | 2,000,000-octet zero-filled level-1 history, blocks under 16,383, `L1_PACKET_AT_FRONT` resets to offset 0, decode procedure, two-packet example (verbatim vectors in `tests/bulk.rs`) |
| MS-RDPEGDI 3.1.8.1.1, 3.1.8.1.2, 3.1.8.1.3, 3.1.8.1.4, 3.1.8.1.4.1 to .4.4.2.1 | read | RDP 6.0: 64 KB history with slide-back, OffsetCache of four, Huffman length and code tables (293 literal/EOS/copy-offset codes, 32 length codes), copy-offset and length-of-match LUTs, decode formulas and examples |
| MS-RDPBCGR 3.1.8, 3.1.8.1, 3.1.8.2, 3.1.8.3 | read | History, `PACKET_FLUSHED/AT_FRONT/COMPRESSED`, copy-tuple meaning (copy-offset counts back from the byte being compressed), replicating copy |
| MS-RDPBCGR 3.1.8.4, .4.1, .4.2 (MPPC 8K and 64K) | searched, not readable as text | Figures only; nothing built |
| MS-RDPEGFX 2.2.2.1, 2.2.1.4, 2.2.4.1 (and the V-Bar, subcodec, RLEX triplet pages) | read | Pixel format is 32 bpp XRGB or ARGB with no stated octet order; every ClearCodec colour is a B, G, R triplet; sequence-number rule; example 4.1.1.1 |

## Built

- `egfx::SegmentedData::into_bytes_with` and `egfx::Pdu::decode_segmented_with`: a `PACKET_COMPRESSED` segment is
  decompressed with a caller-held `bulk::Rdp8Decompressor`. Every segment, flagged or not, passes through it so it
  enters the history. The stateless `into_bytes` / `decode_segmented` are unchanged (Unsupported for compressed).
  Vectors: 4.2.1.1.1 and 4.2.1.1.4 verbatim (decoded text checked), plus one DERIVED two-message sequence (an EndFrame
  PDU, then a compressed segment holding a single match into message one).
- `bulk::Rdp61Level1Decompressor` (RDP 6.1 level 1): `decompress` (flags plus data already level-2 decoded) and
  `decompress_packet` (the `RDP61_COMPRESSED_DATA` structure). Verified against the verbatim 4.7 / 3.1.8.2.3.1 example
  (two packets, final history offset 29).
- `clearcodec`: sequence rule and pixel order resolved, see below.

## Decisions

- **RDP 6.1 level 2.** Level 2 is RDP 5.0 bulk compression, not built, so a packet with `L1_INNER_COMPRESSION` and
  `PACKET_COMPRESSED` in the level-2 flags is `Unsupported`. The L2 octet is read always; it is ignored without
  `L1_INNER_COMPRESSION` (the structure says so). That the octet is present without the inner flag is read from the
  field table but has no dump: unverified.
- **Match source.** `MatchHistoryOffset` is an absolute offset into the level-1 history (the example agrees); the
  copy is byte by byte so a source that overlaps what it writes replicates. A source that leaves the 2,000,000
  buffer, an output offset behind the output, a block of 16,383 octets or more, or `L1_COMPRESSED` with zero matches
  is `Invalid`. Offsets and the output are bounded before any copy.
- **No wrap.** The specification resets the offset only through `L1_PACKET_AT_FRONT`; a block that would run past the
  end of the history without it is `Invalid`.
- **ClearCodec byte order.** Output stays B, G, R, A (A = 0xFF). Reason: all wire colours are B, G, R, and reading
  `PIXEL_FORMAT_XRGB_8888` / `ARGB_8888` as a little-endian 32-bit word (the convention of `RDPGFX_COLOR32`) gives
  B, G, R, X/A in memory. 2.2.1.4 does not state the octet order of the names: unverified. `clearcodec::bgra_to_rgba`
  converts.
- **ClearCodec sequence number.** The rule is "first MUST be 0, then previous plus one, wrapping". The four 4.1.1
  examples carry 195, 13, 223 and 11, which are neither first messages nor consecutive, so a decoder that insisted on
  0 could not decode the specification's own examples. Default changed: a new decoder accepts any first value and
  enforces +1 from then on. `set_strict_start(true)` gives the literal reading; `set_expected_seq` still pins it.
  Whether a reset-graphics PDU restarts the counter is still not stated in the pages read.

## Inconsistencies in the specification

- 2.2.4.1 (first seqNumber MUST be 0) versus the four examples of 4.1.1.
- MS-RDPEGDI 3.1.8.1.4.2 lists LoMBitsLUT / LoMBaseLUT entries 28 and 29 as 14 bits with base 2 for both, while the
  length table has 32 codes (30 and 31 have no LUT row).
- MS-RDPEGDI 3.1.8.1.4 says multi-byte fields are little-endian "with the most significant bit of each byte in the
  first position", while the code table of Table 2 is the bit-reversed form of the canonical Huffman codes (checked by
  hand for the length-5 codes and index 0).

## Not built (and why)

- **RDP 4.0 / 5.0 (MPPC 8K / 64K).** MS-RDPBCGR 3.1.8.4.x holds figures only; no code table or pseudo-code readable. Not built.
- **RDP 6.0 (NCRUSH).** The Huffman length and code tables and the LUTs are readable (3.1.8.1.4.1, .4.2), but three
  points needed for a decoder are not stated in the pages read, so no decoder was written rather than guess: (1) the
  bit order of the stream (the tables are LSB-first style, the text says "most significant bit ... first"); (2) whether
  the decoded `CopyOffset` (base + bits - 1, so 0 is possible) is the distance back or the distance minus one; (3) the
  update rule of the four-entry OffsetCache (codes 289 to 292) and whether a cache hit also takes a length-of-match
  code. No end-to-end vector exists either; the examples give only code-to-value steps. The tables would still need
  transcription of 293 lengths, to be checked by a Kraft sum and the spot values the pages quote (code 0 is
  `000100` in 6 bits, code 131 is `1010100111`, code 263 is `0x0034`).
- Level-2 (RDP 5.0) chaining for RDP 6.1, any encoder, the RDP 6.0 slide-back.

## Unverified

- ClearCodec output octet order against a consumer (see above); the presence of the L2 octet without the inner flag;
  all RDP 6.1 error rules beyond the example (they are the decoder's own bounds).
- Self-consistency only (derived by hand, not from a specification vector): the two-message EGFX history test, the
  RDP 6.1 malformed-match tests, the ClearCodec sequence tests, `bgra_to_rgba`.

## Independent review follow-up (2026-12-02, finding D4)

MS-RDPEGFX 3.1.9.1.2.4 says the last octet gives the number of unused bits (0 to 7) and that its five high-order bits are reserved; it does not say they MUST be zero. The sample code of 4.2.1.2 subtracts the whole octet from `8 * (cbEncoded - 1)`, so a trailer above 7 would make it drop more bits than the text allows. Decision: keep `trailer & 7` and ignore the reserved bits (the usual rule for a reserved field), and say so in the source; rejection would refuse a segment the text does not call invalid. Test `trailer_reserved_high_bits_are_ignored` pins it, and also that the low three bits still count.
