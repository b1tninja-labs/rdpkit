# Notes: RDP 8.0 bulk decompression and ClearCodec (`src/bulk.rs`, `src/clearcodec.rs`)

What was read, by reference, through `openspecs_read` on 2026-12-02. No specification text is held here. This file is a
hand-off for whoever updates `docs/sources.md` and `ROADMAP.md`; neither was edited.

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-RDPEGFX 3.1.9.1.2.3 | read | Bit stream is read most significant bit first |
| MS-RDPEGFX 3.1.9.1.2.4 | read | Trailer octet = number of unused bits; token table (literals, 11 distance tokens, short literal codes); match length prefix table; distance zero = unencoded run with a 15-bit count then octet alignment; a segment MUST NOT produce more than 65,535 octets |
| MS-RDPEGFX 4.2.1.2 | read | Sample decompressor: 2,500,000-octet ring history, token table with three more 9-bit match tokens, length decoding loop, history shared across segments |
| MS-RDPEGFX 4.2.1.1.1 to 4.2.1.1.5 | read | Examples 1 to 4 used verbatim; example 5 prints only its head (derived payload) |
| MS-RDPBCGR 3.1.8.3 | read | RDP 4.0/5.0 flag handling (`PACKET_FLUSHED` zero-fills the history; `PACKET_AT_FRONT`; `PACKET_COMPRESSED`) |
| MS-RDPBCGR 3.1.8.4, 3.1.8.4.1, 3.1.8.4.2 | read, empty | The pages hold only figures; the 8 KB / 64 KB code tables are not available as text |
| MS-RDPEGDI 3.1.8.x (RDP 6.0 and 6.1 bulk compression) | searched, not read | Not built |
| MS-RDPEGFX 2.2.4.1, 2.2.4.1.1, 2.2.4.1.1.1(.1) | read | Stream header, composite payload, residual run segments |
| MS-RDPEGFX 2.2.4.1.1.2, 2.2.4.1.1.2.1, 2.2.4.1.1.2.1.1 and its three header forms | read | Bands, V-Bars, VBAR_CACHE_HIT, SHORT_VBAR_CACHE_HIT, SHORT_VBAR_CACHE_MISS |
| MS-RDPEGFX 2.2.4.1.1.3, 2.2.4.1.1.3.1, 2.2.4.1.1.3.1.1 (.1, .2) | read | Subcodec rectangle, raw / NSCodec / RLEX, palette, segments |
| MS-RDPEGFX 3.3.1.9 to 3.3.1.13, 3.3.8.1, 3.3.8.1.1 | read | 4,000 glyph slots of at most 1,024 pixels; 32,768 V-Bars; 16,384 Short V-Bars; cursors start at 0 |
| MS-RDPEGFX 4.1.1.1 to 4.1.1.5 | read | Examples 1 to 4 used verbatim; example 5 is prose about glyph shapes |
| MS-RDPEGFX 3.3.5.x (WireToSurface1 handling), 2.2.2.1 | not read here | The caller supplies the rectangle size; what happens with the pixels afterwards is `egfx` business |

## Built

- `bulk::Rdp8Decompressor`: `decompress_segment` (one segment body, header octet included), `decompress` (a whole
  `RDP_SEGMENTED_DATA`, single or multipart, with a caller-supplied output bound), `reset`, `history_len`. The history
  is the caller's state; it grows to 2,500,000 octets and wraps. Matches are checked against the octets actually in the
  history; a distance beyond is `Invalid`.
- `clearcodec::ClearCodec`: stream header, glyph index / hit / cache reset, residual, bands (V-Bar hit, Short V-Bar hit,
  Short V-Bar miss, both caches and cursors), subcodecs raw, NSCodec (through `crate::nscodec::decode`) and RLEX, the
  sequence number. Output is B, G, R, 0xFF per pixel (the little-endian XRGB/ARGB layout); `nscodec::decode` returns R, G,
  B, A, so NSCodec output is swapped.

## Decisions

- **V-Bar header bit order.** The three forms in 2.2.4.1.1.2.1.1.x are drawn as bit diagrams. Reading the first-listed
  field as the high bits makes the hit forms ambiguous (a 1-bit and a 2-bit tag that both end in 1); reading it as the
  low bits of a little-endian `u16` separates them by the top bits (`1`, `01`, `00`). The dumps confirm it: `0xd0c5` is
  a hit on `0x50c5` (4.1.1.3) and `00 0f` is a miss with YOn 0, YOff 15 (4.1.1.4). The Short V-Bar hit (index in 14 low
  bits, tag `01` above them, then the YOn octet) has no dump: DERIVED by elimination.
- **RLEX suite.** The text of 2.2.4.1.1.3.1.1.2 is ambiguous about whether the suite includes `stopIndex` and whether the
  run precedes it. The dump of 4.1.1.2 settles both: a run of `runLength` pixels of `startIndex = stopIndex - suiteDepth`,
  then the suite `startIndex..=stopIndex` (depth + 1 pixels). The 78 x 17 dump decodes to exactly 1,326 pixels.
- **A match before the start of the history** is refused. The sample decompressor reads zero-initialised memory there;
  the specification gives no rule, so it is not copied. (MS-RDPBCGR 3.1.8.3 zero-fills only the older compressors.)
- **Reserved 9-bit literal encodings** (a `0` prefix followed by a value that has a short code) are accepted: the
  specification says they MUST NOT be used but not what a decoder does.
- **Three extra 9-bit match tokens** appear in the sample code of 4.2.1.2 and not in the table of 3.1.9.1.2.4. Their
  distances are above the 2,500,000 history, so a stream that uses them is refused as a distance beyond the history.
- **Length prefix** longer than 15 bits (above 65,535 octets) is `Invalid`, which also bounds the loop.
- **Trailer octet**: only the low three bits are used (the five high bits are reserved); a value larger than the bits
  available is `Invalid`.
- **Sequence number (revised, see bulk.md).** A new decoder now accepts any first value, then enforces +1; `set_strict_start` restores "first MUST be 0". The
  examples of 4.1.1 carry other values (195, 13, 223, 11), so tests call `set_expected_seq`. Whether a reset-graphics
  PDU restarts the sequence is not stated in the pages read.
- **Run length zero** in the residual layer is `Invalid` (the field text says it MUST be greater than zero). In RLEX a zero
  is legal (the dump uses it).
- **Glyph hit** checks that the slot holds exactly `width * height` pixels (4.1.1.5 says only the area has to match).
  `GLYPH_INDEX` on a bitmap over 1,024 pixels is `Invalid`, as the flag text says.
- **Bands.** A band taller than 52 rows, outside the bitmap, or a cached V-Bar of another height is `Invalid`. A hit does
  not move either cursor; a Short V-Bar hit stores the composed V-Bar and advances only the V-Bar cursor; a miss stores
  into both. The cursors wrap at 32,768 and 16,384.
- **Uncovered pixels** stay zero; the specification does not say. Trailing octets after a layer or after the composite
  payload are `Invalid`.
- **Failure leaves state partly updated** (caches, sequence). The caller drops the channel.
- **Allocation.** The output is bounded by `max_pixels` (default 2^24; the wire allows 65,535 x 65,535) before it is
  allocated; layer lengths are slices of the input; the caches hold at most what the stream stored. A new `ClearCodec`
  allocates about 4,000 + 32,768 + 16,384 empty slots.
- **Test hooks.** `store_vbar` and `store_glyph` put data in the caches as "a previous packet" would; 4.1.1.1, 4.1.1.3
  and 4.1.1.4 refer to such entries without showing them, and the tests seed derived contents.

## Inconsistencies in the specification

- 3.1.9.1.2.4 lists 11 distance tokens; the sample of 4.2.1.2 has three more (9-bit prefixes 380 to 382).
- 4.2.1.1.5 says the unencoded run holds 1,000 octets and the input 1,002; the head matches (`88 01 F4 00`), the payload is
  omitted from the page, so the test's payload is derived.
- 2.2.4.1.1.3.1.1.2 describes `suiteDepth` as the count of indexes in the suite, while the examples show depth + 1 pixels.
- 2.2.4.1.1.3.1.1 gives the stop-index width as `floor(log2(paletteCount - 1)) + 1`, which is undefined for a palette of
  one entry; the decoder uses zero bits there (decided 2026-12-03, below), and refuses a count of zero.
- 4.2.1.1.3 (example 3) and 4.2.1.1.4 are consistent with the sample code; 4.2.1.1.1's decoded-bit lines match too.

## Not built

- RDP 4.0 and 5.0 bulk compression (MS-RDPBCGR 3.1.8): the pages in the tool are figures only, so the 8 KB and 64 KB
  encodings could not be read. RDP 6.0 and 6.1 bulk compression (MS-RDPEGDI 3.1.8) were not read.
- Any encoder (bulk or ClearCodec).
- Wiring `bulk` into `egfx` is done: `SegmentedData::into_bytes_with`; see `docs/notes/bulk.md`.
- NSCodec as a ClearCodec subcodec is routed to `nscodec::decode` but no ClearCodec test exercises it; the NSCodec decoder
  has its own spec example. The NSCodec subcodec's `bitmapDataByteCount <= 3 * w * h` check is applied before it.
- Handling of the decoded rectangle (the surface, `destRect`, alpha) and the glyph / V-Bar storage reset on a
  reset-graphics PDU.

## Unverified

- Output pixel order and alpha for the ClearCodec result (B, G, R, 0xFF) as the consumer wants it.
- The Short V-Bar hit header form (derived).
- That uncovered pixels are zero; that a first stream with a sequence number other than 0 is an error in practice.
- One-entry RLEX palettes: decided as zero bits, no observable difference (see the 2026-12-03 decision).

## Decision on the one-entry RLEX palette (2026-12-03, finding D7)

Decided: a palette of one entry has a zero-bit stop index, and the suite depth takes all eight bits. 2.2.4.1.1.3.1.1 gives floor(log2(paletteCount - 1)) + 1, which for counts of 2 and more is the number of bits that hold the largest index, `paletteCount - 1` (2 gives 1, 3 gives 2, 5 gives 3, 0x7F gives 7, the stated maximum of 7). For one entry the largest index is 0, which needs no bits, and 2.2.4.1.1.3.1.1.2 allows a suiteDepth of up to 8 bits, reachable only with a zero-bit stop index. The code computes `usize::BITS - (paletteCount - 1).leading_zeros()`, which agrees with the formula for every count of 2 and more. There is no wire-observable difference from the earlier one-bit reading: either width accepts only the segment octet 0x00 (stop 0, depth 0) and rejects every other octet. `one_entry_rlex_palette_accepts_only_the_zero_segment_octet` pins that behaviour and cannot fail on the width alone (checked: forcing one bit leaves it green), so the width is not a live-peer question for output.

## Figures read (2026-12-02, second pass; finding D7)

Figure 4 of MS-RDPEGFX (3.3.8.1.2) and the 2.2.4.1.1.x bit text were read from `D:\reference\msos\zips\windows.zip`, member `[MS-RDPEGFX].pdf` (v20260511); the openspecs tool still had only the placeholder. Behaviour did not change.

- **Alpha and output order: settled.** Figure 4: read the flags; with the glyph-index flag read `glyphIndex`; a glyph hit copies the pixels from glyph storage to the output and finishes; otherwise read the composite header, decompress the residual layer, then the bands layer, then the subcodec layer, each only when its byte count is above zero, then "Set alpha channel in output bitmap to fully opaque (0xFF)", then, when the glyph-index flag is set, copy the decoded bitmap into the glyph slot. That is the order of `decode` and its `A = 0xFF`. The pixel octets are B, G, R in the V-Bar and subcodec text ("blue in the first byte"), and RDPGFX_COLOR32 is B, G, R, XA (2.2.1.3), so the B, G, R, 0xFF output is the 32bpp wire form of surface formats 0x20 and 0x21; `bgra_to_rgba` stays a convenience.
- **One-entry RLEX palette: still open, but no observable difference (decided as zero bits on 2026-12-03, see below).** The width formula is `floor(log2(paletteCount - 1)) + 1`, undefined for one entry; the worked example computes 4 bits for 14 entries by that formula. `stopIndex` is "maximum 7 bits" (0x7F entries gives 7) and `suiteDepth` "maximum 8 bits", which only a zero-bit stop index can reach, so the likely reading is zero bits for one entry. Both readings accept only the octet 0x00 for a one-entry palette (stop 0, depth 0) and reject every other octet (zero bits: depth above stop; one bit: stop 1 beyond the palette), so the code keeps one bit.
- **Test vectors:** 4.1.1.x are already verbatim where the page prints the bytes; the figures supply none further (Figures 10 to 13 are glyph pixel layouts with no bytes).
