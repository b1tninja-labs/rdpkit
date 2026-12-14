# Notes: bulk compression beyond RDP 8.0 and the EGFX wiring (`src/bulk.rs`, `src/egfx.rs`, `src/clearcodec.rs`)

What was read, by reference, through `openspecs_read` on 2026-12-02. No specification text is held here. Hand-off for
whoever updates `docs/sources.md` and `ROADMAP.md`; neither was edited.

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-RDPEGDI 2.2.2.4.1, 2.2.2.4.1.1 | read | `RDP61_COMPRESSED_DATA` (L1 flags, L2 flags, optional match count, match details, literals) and `RDP61_MATCH_DETAILS` (u16 length, u16 output offset, u32 history offset) |
| MS-RDPEGDI 3.1.8.2.1, 3.1.8.2.2.2, 3.1.8.2.3, 3.1.8.2.3.1, 4.7 | read | 2,000,000-octet zero-filled level-1 history, blocks under 16,383, `L1_PACKET_AT_FRONT` resets to offset 0, decode procedure, two-packet example (verbatim vectors in `tests/bulk.rs`) |
| MS-RDPEGDI 3.1.8.1.1, 3.1.8.1.2, 3.1.8.1.3, 3.1.8.1.4, 3.1.8.1.4.1 to .4.4.2.1 | read | RDP 6.0: 64 KB history with slide-back, OffsetCache of four, Huffman length and code tables (293 literal/EOS/copy-offset codes, 32 length codes), copy-offset and length-of-match LUTs, decode formulas and examples |
| MS-RDPBCGR 3.1.8, 3.1.8.1, 3.1.8.2, 3.1.8.3 | read | History, `PACKET_FLUSHED/AT_FRONT/COMPRESSED`, copy-tuple meaning (copy-offset counts back from the byte being compressed), replicating copy |
| MS-RDPBCGR 3.1.8.4, .4.1, .4.2 (MPPC 8K and 64K) | first pass: not found; read later | See the 2026-12-02 and 2026-12-13 updates below |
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
- **The restart clears what was written, not the whole buffer (2026-12-04).** 3.1.8.2.3 says `L1_PACKET_AT_FRONT`
  means the history "MUST be reinitialized (by filling it with zeros)", and 3.1.8.2.1 that the whole buffer is regarded
  as valid afterwards, so a match may name any octet of the 2,000,000 and read a zero. The decompressor used to
  `fill(0)` all 2,000,000 octets for every such packet (a constant cost, some 30,000 times a 64-octet packet:
  `docs/notes/robustness-6.md`). It now clears `history[..offset]`. That is observably the same buffer: every write is
  `history[offset] = c` followed by `offset += 1`, `offset` returns to 0 only in this clear, and the buffer starts all
  zero, so from `offset` to the end it is always zero already, after an error as well (the offset advances with each
  octet written, before a later check can fail). `tests/audit_bulk.rs` proves it against the earlier behaviour kept as a
  reference in the test: a match over the octets a first fill wrote reads zeros after the restart, over six runs of 700
  random packets (restarts, errors, matches into written history, the unwritten rest and the last octet) the result,
  the output and `HistoryOffset` are equal after every packet, and 400 restarts of a 48-octet packet cost under a
  quarter of 400 full fills of the same buffer. The sender's restart (`server_session`) already cleared only up to its
  high-water mark.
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

- **RDP 4.0 / 5.0 (MPPC 8K / 64K).** Listed here by the first pass as figures only; built since (see the updates below).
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

## Update 2026-12-02: MPPC, RDP 6.0 and the level-2 chain

Where the figures and tables were found. The `openspecs_*` tools and `D:/reference/openspecs/sections.sqlite` carry
`[image: caption]` placeholders only. The MPPC code tables of MS-RDPBCGR 3.1.8.4.1.1, .1.2.1, .1.2.2, .2.1, .2.2.1 and
.2.2.2 are text tables in the page JSON under `D:/reference/openspecs/pages/MS-RDPBCGR/` (the earlier reader looked
for the section 3.1.8.4.1 page itself, which is an empty heading). The RDP 6.0 flow charts (Figure 8 encode, Figure 9
decode, MS-RDPEGDI 3.1.8.1.4.3 and 3.1.8.1.4.4) are embedded PNGs in `[MS-RDPEGDI].pdf` inside
`D:/reference/msos/zips/windows.zip` (PDF pages 134 and 137, extracted with pypdf and viewed). The pages
`MS-RDPEGDI/3.1.8.1.4.*.json` hold the Huffman and lookup tables.

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-RDPBCGR 3.1.8.4.1.1, 3.1.8.4.1.2.1, 3.1.8.4.1.2.2, 3.1.8.4.2.1, 3.1.8.4.2.2.1, 3.1.8.4.2.2.2 | read (page JSON) | literal, copy-offset and length-of-match prefix codes of RDP 4.0 (8K) and RDP 5.0 (64K), the examples quoted in the tests |
| MS-RDPBCGR 3.1.8.2, 3.1.8.2.3, 3.1.8.3 | read | copy-offset counts back from HistoryPtr (`SrcPtr = HistoryPtr - CopyOffset`), replicating copy (`Xcd<2,4>YZ`), the tuple stream `for.whom...<16,15>.<40,4><19,3>e!`, flag order |
| MS-RDPEGDI 3.1.8.1.4.1 to .4.4.2.1, Figures 8 and 9 | read (tables as text, figures as images) | Tables 1 to 6, encode and decode algorithms, offset-cache flow |
| MS-RDPEGDI 2.2.2.4.1 | read | level-2 flags and the chain |

### Built

- `bulk::MppcDecompressor` (`MppcKind::Rdp4` and `Rdp5`): caller-held history, flags `PACKET_FLUSHED`, `PACKET_AT_FRONT`,
  `PACKET_COMPRESSED`, output bounded by the history, copy-offset 0 or reaching before the buffer refused. Bit order is
  most significant bit first (the examples print the stream in order). The stream has no end marker; decoding stops when
  fewer than eight bits remain, which is derived (the shortest symbol is eight bits) and not stated.
- `bulk::Rdp61Level1Decompressor::decompress_packet` now runs the level-2 stage (a 64K `MppcDecompressor`) when
  `L1_INNER_COMPRESSION` is set, so a level-2 compressed packet is no longer `Unsupported`. The level-2 history is kept
  across packets. A packet whose level-2 stage is not compressed passes through (its flush and front flags still apply).
- `bulk::Rdp6Decompressor` (NCRUSH) with `Rdp6BitOrder`.

### The three rules the earlier reader could not find

1. Copy-offset: the decoded `CopyOffset` is the distance, not distance minus 1. MS-RDPBCGR 3.1.8.2 gives
   `SrcPtr = HistoryPtr - CopyOffset`, 3.1.8.1.2 and 3.1.8.1.3 of MS-RDPEGDI say the RDP 6.0 coding follows those
   principles, and the 3.1.8.2 text example `<16,15>` at HistoryPtr 24 reads from 8. The decoder refuses 0. No RDP 6.0
   compressed stream exists in the pages to confirm it end to end.
2. OffsetCache (Figure 8): a copy-offset not in the cache shifts all entries back one slot and goes to the head; a hit
   swaps the matched entry with the head and is coded 289 plus its index. Figure 9 shows a decoder that stores a decoded
   offset in the cache and, for codes 289 to 292, takes the entry at index value minus 289; it does not draw the swap.
   The decoder applies the encoder's swap (the two ends must hold the same cache). A cache hit is followed by a
   length-of-match code like any copy (both figures). Unverified against a real peer.
3. Bit order: NOT resolved. Reading the printed tables as strings in print order is not prefix free (231 violations for
   Table 2, 50 for Table 5); reading each table value least significant bit first is prefix free and equals the canonical
   code of the table's lengths, so on the wire the first bit of a Huffman code is the least significant bit of the
   table value. What the pages do not say is whether the octets are filled from bit 0 or bit 7 and whether the extra-bit
   fields have their first bit as the least or most significant. 3.1.8.1.4 says "most significant bit of each byte in the
   first position". `Rdp6BitOrder::LsbFirst` and `MsbFirst` implement the two readings and the caller must name one; the
   tests run every stream in both from one logical bit sequence. No default is offered. Confirm with a real RDP 6.0
   server capture before the ROADMAP row is flipped.

### Also unresolved

- Slide back (`PACKET_AT_FRONT` for RDP 6.0): the text says the history slides back by half and the offset becomes
  32768; it does not say that the upper half is moved to the lower half. That is what the decoder does (`copy_within`),
  and the offset cache is kept. Unverified.
- Length-of-match codes 28 to 31 are refused with `Unsupported`: Table 6 lists rows 28 and 29 as 14 bits with base 2,
  and has no rows 30 and 31 (already listed above as a specification inconsistency).
- Whether an uncompressed packet (no `PACKET_COMPRESSED`) enters the history: 3.1.8.3 stores only decompressed data, and
  that is what is built. 3.1.8.1 says the sender inserts all data it compresses.
- No RDP 4.0 or 5.0 bit stream from a real peer; the verbatim vectors are the tuple stream and the encodings in the
  text. Whole bit strings in the tests are DERIVED from the tables.

## Review follow-up (2026-12-02, finding H12)

`Rdp61Level1Decompressor::decompress` bounded a match with `hist + len > L1_HISTORY_SIZE`, where `hist` is a 32-bit `MatchHistoryOffset` widened to `usize` and `len` a 16-bit `MatchLength`. On a 32-bit target that sum can wrap past `usize::MAX` and pass the check (in a release build; a debug build panics), so the sum is now `checked_add` and a wrap is the same `Error::Invalid("MatchHistoryOffset")`. The cut-off `lit + gap` index uses `checked_add` too. Honest limit: **the failure cannot be reproduced on this 64-bit host**, where `u32::MAX + 0xFFFF` fits a `usize`, so the test `rdp61_match_history_offset_near_the_top_of_the_range_is_refused` (forged offsets `u32::MAX` and `u32::MAX - 0xFFFE` with lengths 1 and 0xFFFF) passes before and after and pins the refusal, not the wrap; it was not run on a 32-bit target.

## Update 2026-12-03: MPPC compressor, and what the specification still does not pin

Re-read MS-RDPEGDI 3.1.8.1.4, .4.3.x, .4.4.x and the PNGs of Figures 8 and 9 (PDF pages 134 and 137). Nothing new settles
the three NCRUSH rules, so they stay caller choices or live-peer items:

- **Bit order.** 3.1.8.1.4 says only "most significant bit of each byte in the first position" for multi-byte fields; the
  pseudo-code's `OutputBits` is "in the appropriate order". Not pinned: `Rdp6BitOrder` stays a mandatory caller parameter.
- **Copy-offset base.** The encoder (3.1.8.1.4.3.1) looks up `CopyOffset + 1` in the base table and the decoder
  (3.1.8.1.4.4.1) returns `Base + Bits - 1`, so the two agree and a value of 0 is representable. Whether the history
  distance is that value or that value plus one is not stated; the distance reading (MS-RDPBCGR 3.1.8.2) is kept and 0 is
  refused. Live-peer.
- **OffsetCache.** Figures 8 and 9 re-read: encoder shifts and inserts at the head on a miss, swaps with the head on a hit
  and codes 289 plus the index; the decoder figure stores a decoded offset and reads index minus 289 and draws no swap.
  Whether a decoder must mirror the swap is not stated; the swap is applied. Live-peer.

Built: `bulk::MppcCompressor` (RDP 4.0 8K and RDP 5.0 64K). Greedy, one candidate per three-octet hash, minimum match 3,
`PACKET_AT_FRONT` when the packet would pass the end of the history, `PACKET_FLUSHED` on request, every packet
`PACKET_COMPRESSED` (an uncompressed packet would not enter the receiver's history in this decoder, and the section is
ambiguous about it). Evidence: its output for the 3.1.8.2.3 text is bit-identical to that specification's tuple stream
encoded with the 3.1.8.4.1 tables; exact-bit tests for every offset class (6, 8, 11 and 13 or 16 bits) and the length codes;
a 60-packet round trip through `MppcDecompressor` with wrap and flush. The tests' encoder of the tables is the test-local
one from the decoder tests, so table and compressor share the readings of 3.1.8.4 (tables themselves are cited, not
confirmed against a peer). Mutation check: changing the 64 to 319 offset base by one fails
`mppc_compressor_emits_the_table_code_of_each_offset_class`.

Not built: an NCRUSH encoder (would only round-trip against our own guess of the three rules), RDP 6.1 level-2 compression
on the send side. Known limit: one candidate per hash slot, so far matches are lost to slot overwrites; correct, not tight.

## Update 2026-12-03 (second pass): the NCRUSH compressor

Re-read MS-RDPEGDI 3.1.8.1.4, 3.1.8.1.4.3.1 (+ example .1.1) and 3.1.8.1.4.3.2 (+ example .2.1) through
`openspecs_read`. What is new and what is not:

- **New, and consistent with the decoder.** The encoder looks up `CopyOffset + 1` in the base table and outputs
  `CopyOffset & (2^n - 1)` as the extra bits; the examples give extra bits 0 for 8 and 3 for 11 in index 6. In every row
  of Table 3 `Base - 1` is a multiple of `2^n`, so that equals `CopyOffset + 1 - Base`, and the decoder's
  `Base + Bits - 1` returns the same `CopyOffset`. The value coding is therefore closed; the distance reading (0 refused)
  is unchanged. Length-of-match extra bits are `(LoM - 2) & (2^n - 1)`; in every row `Base - 2` is a multiple of `2^n`,
  so that equals `LoM - Base`.
- **Not new.** `OutputBits` "in the appropriate order"; the examples print `OutputBits(0x0034, 6) = bin:110100` and
  `OutputBits(0x01df, 9) = bin:111011111`, i.e. the numeric value in binary, which agrees with the table values but says
  nothing about which end goes on the wire first. The paragraph of 3.1.8.1.4 ("little-endian ... most significant bit of
  each byte in the first position") concerns multi-byte fields. No stream bit order, no distance-versus-minus-one
  statement, no cache rule beyond the figures.

Built: `bulk::Rdp6Compressor` (new with an `Rdp6BitOrder`, `flush`, `compress(data, out) -> flags`).

- Huffman codes are not copied a second time: they are derived as the canonical codes of the length tables (the same
  assignment the decoder uses) and the test `ncrush_compressor_emits_the_table_codes_and_the_offset_cache` compares the
  output bit for bit with the test-local encoder built from the specification's printed code tables, so the derivation is
  checked against Tables 2 and 5 independently.
- The four-entry cache follows Figure 8 as read: miss, insert at the head and push back; hit, swap with the head, code
  289 plus the slot, then a length-of-match code. A cached distance may match from two octets (hash candidates from
  three).
- Bounded: 64 KiB history, matches up to 769 (code 27 is the last the decoder accepts, so 28 to 31 are never emitted),
  one candidate per hash slot, no allocation beyond the history, hash table and output.
- History: a packet that would pass the end slides the history back by half (`PACKET_AT_FRONT`, the decoder's reading of
  3.1.8.1.1) and keeps the cache; a packet over 32,768 octets that does not fit is sent after a `PACKET_FLUSHED` (history
  zeroed, offset 0, cache emptied) because no slide leaves room. `flush()` sends `PACKET_FLUSHED` alone. A packet over
  65,536 octets is `Invalid`. Every packet is `PACKET_COMPRESSED` and ends with code 256.
- Evidence: round trips through `Rdp6Decompressor` in both packings across 80 packets with slides and a flush, far
  distances, long runs, an empty packet; offset and cache of the two ends compared after each packet; corrupted and
  truncated streams (every truncation, every single-bit flip, noise) never panic in either packing.
  Mutation check: removing the cache swap on a hit fails three round-trip tests.

What stays open (live peer), the exact questions a real RDP 6.0 server capture (a compressed `PACKET_COMPR_TYPE_RDP6`
packet whose plain text is known) must answer:

1. Is the stream packed LSB-first or MSB-first (`Rdp6BitOrder`)? Decode the first packet in both; the one that reaches the
   end-of-stream code (256) at the last bit with the known text is the answer.
2. Is the copy-offset value the distance or the distance minus one? A first copy of a repeated pair at a known distance
   decides it (a value of 0 decodes only under the second reading).
3. Does a peer swap on a cache hit (as the compressor and decoder here do) or leave the order unchanged, and does a hit
   carry a length-of-match code? Two consecutive copies at the same distance, then a copy at an older cache slot, decide it.
4. What `PACKET_AT_FRONT` does to the history and the cache, and what a flushed RDP 6.0 packet's flags are.

Until those are answered the compressor is correct against our decoder and against the specification's tables and
examples, not against a peer. `Rdp6Compressor` is therefore not a statement that a server accepts its output.

## Update 2026-12-03 (third pass): the RDP 8.0 Lite compressor

Source: MS-RDPEDYC 2.2.3.3, 2.2.3.4, 3.1.5.1.3, 3.1.5.1.4, 4.3.3 (`openspecs_read`); the token table is that of MS-RDPEGFX
3.1.9.1.2.4, already in `TOKENS` and read by the decoder's pass. The framing, the manager's use of it and the evidence are
in `dvc.md` (last section).

Built: `bulk::Rdp8LiteCompressor` (`new`, `reset`, `history_len`, `compress(block) -> RDP_SEGMENTED_DATA`). It is the sender
side of `Rdp8Decompressor::new_lite`: type 6, history and distance 8,192, a block of 1 to 8,192 octets (anything else is
`Invalid` and changes nothing), one single-segment `0xE0` descriptor out, never more than two octets longer than the block.

- Match search: the latest position of a three-octet hash (4,096 buckets, stream positions that wrap, every candidate
  range-checked and compared octet by octet, so a stale entry costs a missed match and nothing else), plus distance 1
  tried first so that a run is one match; the longer of the two wins, the nearer on a tie. Matches stop at the end of the
  block (a block is one segment). The last two octets of a block are hashed at the start of the next call.
- Encoding: a short literal token where the table has one (looked up in the decoder's own `TOKENS`, so the two cannot
  disagree), else `0` and eight bits; a distance in the six classes of the table (a test covers both sides of every class
  boundary and 8,192, and checks that 8,193 is not emitted); a length of 3 as one `0` bit, else `1`, `k` ones, `0`, then
  `k + 2` bits of `length - (4 << k)`, with `k` at most 13 (the decoder's bound; 8,191 needs 10).
- The trailer is the unused bit count of the last octet (0 to 7), as the decoder reads it.
- A block whose compressed segment would not be shorter is sent unflagged (type octet 0x06) and still enters the history,
  which is what the decoder does with an unflagged segment.
- Evidence (`tests/bulk.rs`): the two verbatim dumps of 4.3.3 and 4.3.4 are reproduced octet for octet; a 400-block stream
  of fresh bytes, copies of recent output, runs and repeated text (the history wraps) round-trips through
  `Rdp8Decompressor::new_lite` in lockstep with equal history lengths and under half the plain size; every distance class
  boundary; random octets stay within +2; edge sizes 1, 2, 3, 256 and 8,192; `reset`. Mutation check: moving one class
  base (672 to 673) fails three of the five tests, the dump test still passes since the dumps use distance 1 only.
- Not verified: a live peer's acceptance. The two dumps, the only specification vectors, use distance 1 matches only; the
  other distance classes are checked against our decoder, which reads the same table.

## Update 2026-12-04: the decompressors and the MPPC compressor in the session

Nothing in `src/bulk.rs` changed. `Session` now uses `MppcDecompressor` (8K and 64K), `Rdp6Decompressor`,
`Rdp61Level1Decompressor::decompress_packet` and `MppcCompressor` (RDP 4.0) for static channel chunks
(`docs/notes/channel-host.md`). Facts about the existing code that the wiring relied on and the tests pin: `MppcCompressor`
emits every packet as `PACKET_COMPRESSED` and does not set `PACKET_AT_FRONT` on the first one (the session leaves that as it is);
`MppcCompressor::flush` restarts with an empty history and the next packet carries `PACKET_FLUSHED`, which the session uses
after a chunk that did not shrink; a plain chunk does not enter the receiver's history (`MppcDecompressor::decompress`), which
matches the session sending an expanding chunk plain and flushing. The RDP 6.0 bit order is still the caller's
(`Session::set_rdp6_bit_order`); no default is offered, as before.

## Update 2026-12-05: what a real server said

MPPC (RDP 4.0 and 5.0) match sources wrap around the history; RDP 6.0 length-of-match codes 28 and 29 carry 14 extra bits on
a base of 2; the RDP 6.0 stream is read least significant bit first. Details and numbers in `docs/notes/live-pixels.md`.

### The RDP 6.0 slide-back (same day, second pass)

The "Also unresolved" item above (what `PACKET_AT_FRONT` does to the RDP 6.0 history) is answered by the capture: the lower
half becomes the 32,768 octets that END AT THE WRITE OFFSET (`history[offset - 32768 .. offset]`), not the upper half of
the buffer, and the offset becomes 32,768. The two differ by the unwritten tail of the buffer (3,277 octets at the first
at-front packet), which the first reading carries down as a zero gap. The offset cache is kept across the slide (the
captured run needs it). The decoder and the compressor (`slide_back` in `src/bulk.rs`) apply it, and a slide at an offset
below 32,768 (which a sender has no reason to send) puts zeros in front of what was written. Why only a capture shows it:
the text says "slides back by half" and a test that fills the history to its last octet cannot tell the readings apart,
which is what the earlier tests did. The three rules of the earlier list that stood the live test unchanged: copy distance
(`base + bits - 1`), the cache (miss inserts at the head, hit swaps with it), LSB-first bits.

## Update 2026-12-13: MS-RDPBCGR 3.1.8 re-read from the pinned PDF; expansion, input size, level 2 on the send side

Read: `[MS-RDPBCGR].pdf` (v20260309) from `D:/reference/msos/zips/windows.zip`, PDF pages 260 to 269 with
`pdftotext -layout`, and the one image of those pages, Figure 6 (page 263), extracted with pypdf and viewed. The tables of
3.1.8.4 are selectable text (pages 267 to 269), not figures; they agree with `MppcDecompressor` and `MppcCompressor`
(literals, the three and four copy-offset classes, lengths up to 8,191 and 65,535). Also read: MS-RDPEGDI 2.2.2.4.1,
3.1.8.2.1 and 3.1.8.2.2 (`openspecs_read`; its Figures 10 to 12 were not seen).

Changed:

- **Expansion (3.1.8.2.1, Figure 6).** Compressed data MUST NOT be larger than the original. `MppcCompressor` used to send
  every packet `PACKET_COMPRESSED`. It now sends the source bytes under `PACKET_FLUSHED` (no `PACKET_AT_FRONT`, which goes
  only with `PACKET_COMPRESSED`) and restarts its history. This also answers the earlier worry about whether an
  uncompressed packet enters the history: a conforming sender flushes, so it does not matter. The audit digest of the
  compressor parse was re-pinned; with the new branch switched off the earlier digest still comes out.
- **Input size (3.1.8.1).** Data MUST be smaller than the history: exactly 8,192 or 65,536 octets is now `Invalid`.
- **Fast-path pieces.** `FastPathBuilder` with RDP 4.0 and a PDU limit above about 9 KB cut pieces larger than the
  history and `build` failed. Pieces are now capped under the history.
- **RDP 6.1 level 2, send side (3.1.8.2.1).** The server's level-1 sender chains a 64K `MppcCompressor` (see the second
  2026-12-13 update for the flags). Not checked against a real client.

Text that disagrees with itself, and what is not done:

- 3.1.8.2 says output that is "not smaller" is flushed; 3.1.8.2.1 says output of equal size may still be compressed, and
  Figure 6 tests "larger". The latter two are followed.
- 3.1.8.2.1 names the first packet as a case for `PACKET_AT_FRONT`; step 13 of the 3.1.8.2.3 example adds only
  `PACKET_COMPRESSED` to its first packet, and Figure 6 sets the flag only when the data does not fit. The compressor
  still does not set it on the first packet.
- The sections state no end-of-stream rule or padding value; the decoder's "fewer than eight bits left" stays derived.
- `Rdp6Compressor` was left as it was in this pass (closed by the next one).

## Update 2026-12-13 (second): RDP 6.0 expansion and input size; Figures 8 to 12 seen

Read: MS-RDPEGDI 3.1.8.1.1 to .1.3, 3.1.8.1.4.3, 3.1.8.2.2.2, 3.1.8.2.3, MS-RDPBCGR 3.1.8.2 and 3.1.8.2.1
(`openspecs_read`); `[MS-RDPEGDI].pdf` (the text says v20240423) from `D:/reference/msos/zips/windows.zip`, its text and
the images of Figures 8, 9, 10, 11 and 12 (PDF pages 134, 137, 141, 142, 143), extracted with pypdf and viewed.

Changed:

- **RDP 6.0 expansion.** MS-RDPEGDI states no rule of its own; 3.1.8.1.2 takes over the principles of MS-RDPBCGR
  3.1.8.2, so `Rdp6Compressor` now does what `MppcCompressor` does: output larger than the source is replaced by the
  source under `PACKET_FLUSHED` alone (no `PACKET_AT_FRONT`), with history, hash table and offset cache emptied. Equal
  size stays compressed. An empty packet is therefore sent as nothing under `PACKET_FLUSHED`. `FastPathBuilder` needs no
  check of its own. No peer has been seen to send or take a flushed RDP 6.0 packet.
- **RDP 6.0 input size (3.1.8.1.1).** Data MUST be smaller than the history: 65,536 octets is now `Invalid`.
- **RDP 6.1 `L1_INNER_COMPRESSION`.** 3.1.8.2.2.2 says it MUST be set if a level-2 compressor is called, and 3.1.8.2.1
  says that on expansion `PACKET_COMPRESSED` is not set, the data goes unencoded and the next compressed packet carries
  `PACKET_FLUSHED`. The sender now sets the inner flag and writes `PACKET_FLUSHED` and the type at level 2 for such a
  block, instead of omitting the flag and writing zero.

Figures against the code:

- **Figure 8 (encode)** agrees with `Rdp6Compressor`: miss shifts and inserts at the head, hit swaps with the head and is
  coded 289 plus the index, both followed by the length-of-match code.
- **Figure 9 (decode)** agrees except that it draws no swap on a hit and only says to store a decoded offset. The decoder
  keeps the swap (Figure 8, and the live capture).
- **Figure 10 (chained compression)** agrees on the 16,382 bound and on level 2 running over either the level-1 output or
  the original. It also skips level 1 for data under 50 octets; the sender does not (a 40-octet block can still carry a
  match). Either form is legal to a receiver by the flags of 3.1.8.2.2.2. Its test for falling back (match details plus
  literals plus 2 larger than the original) cannot fire here: a match is at least 16 octets and costs 8.
- **Figure 11** agrees with `Rdp61Level1Decompressor::decompress_packet`.
- **Figure 12 (level 1)** agrees on the restart at offset 0 with `L1_PACKET_AT_FRONT` and on the order of matches and
  literals. Its search box says "excluding SearchOffset to HistoryOffset", which does not say whether a match source may
  run into the block being encoded. The sender lets it overlap (a replicating copy, MS-RDPBCGR 3.1.8.2; 3.1.8.2.1 allows
  data "realized earlier within the same block"). Unverified against a real client.

Still unstated after the figures and the examples: the stream bit order (the examples print `OutputBits` values as
numbers), whether the copy-offset value is the distance (the examples close the value coding only), whether a decoder
mirrors the swap, and what an uncompressed or flushed RDP 6.0 packet does at a real peer.
