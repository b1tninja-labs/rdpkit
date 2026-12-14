# Notes: RemoteFX (MS-RDPRFX), framing and the first half of the tile decoder

Read through `openspecs_read` on 2026-12-02. No specification text is held here; facts are listed by reference.

| Section | Status | Facts taken |
| --- | --- | --- |
| 2.2.2.1.1 `TS_RFX_BLOCKT` | read | `blockType` (2), `blockLen` (4, includes the header). The page lists only six types; the others come from 2.2.2.1.2. |
| 2.2.2.1.2 `TS_RFX_CODEC_CHANNELT` | read | Block header, then `codecId` (MUST be 1) and `channelId` (0xFF for context, 0 otherwise). Types 0xCCC3 to 0xCCC7. |
| 2.2.2.1.3 to 2.2.2.1.6 | read | Channel (id 1, width 2, height 2, signed), codec version (id 1, version 2), quant (ten 4-bit fields, 6 to 15), rect (four u16). |
| 2.2.2.2.1 to 2.2.2.2.4 | read | Sync (magic 0xCACCACCA, version 0x0100), codec versions, channels, context (tile size 0x40, `properties` bit field). |
| 2.2.2.3.1 to 2.2.2.3.4.1 | read | Frame begin, frame end, region (rects, `regionType` 0xCAC1, `numTilesets` 1), tileset (subtype 0xCAC2, properties, quants, tiles), tile (three quant indices, `xIdx`, `yIdx`, three lengths, three data runs). |
| 3.1.8.1.7.3.1 RLGR1/RLGR3 decode | read | The full pseudo-code, ported in `rlgr_decode`. |
| 3.1.8.1.6, 3.1.8.2.1 to 3.1.8.2.3 | read | Band order HL1, LH1, HH1, HL2, LH2, HH2, HL3, LH3, HH3, LL3; LL3 differential coding; dequantisation. |
| 4.2.2, 4.2.3 | read | Annotated captures; used verbatim as test vectors. |
| 4.2.4.1, 4.2.4.2.1, 4.2.4.3.1.1, 4.2.4.3.1.2, 4.2.4.3.1.5, 4.2.4.3.1.7, 4.2.4.3.3.7, 4.2.4.4 | read | A tileset with one tile, then the entropy-decoded Y component, the LL3 and HL3 sub-bands, L2, LL2, the reconstructed Y plane and the final XRGB tile. |
| 2.2.1 (capability messages), 2.2.3 (frame acknowledge), 3.1.8.3 (stream sequencing), 1.7 | not read | Capability blocks are `Error::Unsupported`. |
| 3.1.8.1.3, 3.1.8.1.4, 3.1.8.1.5, 3.1.8.2.4, 3.1.8.2.5 | read, equations are figures | The lifting equations, the colour matrix and the quantisation scale are images (Figures 5, 6, 8, 14, 15); the tool returns only the surrounding prose. |
| MS-RDPBCGR 2.2.7.2.10 (bitmap codec capability), the surface and frame-marker plumbing | not read | The caller delivers the encode messages. |

## What is built

- `parse_message`, `parse_messages`: every block of 2.2.2.2 and 2.2.2.3. The tileset must be exactly its tiles, `tilesDataSize` must equal the tile octets, each tile block must equal its header plus the three lengths, and the quantisation indices must exist. Allocation is bounded by the octets present.
- `rlgr_decode`, `decode_subbands`, `decode_tile_subbands`: RLGR1 and RLGR3, the LL3 differential decode and dequantisation to 11.5 fixed point, one tile at a time.

## What is not built

- Levels 2 and 1 of the inverse DWT (level 3 is built, see below), the YCbCr to RGB conversion and the function that turns a tileset into positioned pixels. `Vec<DecodedTile{x,y,pixels}>` is therefore absent; `decode_tile_subbands` stops at the dequantised sub-bands and carries `x`, `y` (`xIdx * 64`, `yIdx * 64`).
- The 12.4 fixed-point format (RDP 8.1); the spec dumps it beside the 11.5 one, and nothing read says how a decoder is told which to use.
- Region clipping (3.1.8.2.6), frame acknowledgement, the capability messages.

## Why the DWT and colour stages stopped

A prototype (scratch Python, not kept) reproduced the specification's own dumps in three steps: RLGR decoding of the Y component of 4.2.4.1 matches the 4.2.4.2.1 dump at every row checked; dequantised LL3 and HL3 match 4.2.4.3.1.1 and 4.2.4.3.1.2; one 5/3 inverse lifting level (even `L - ((Hprev + H) >> 1)`, odd `2 * H + ((x[2n] + x[2n+2]) >> 1)`, boundary by mirroring, horizontal then vertical) reproduced LL2 (4.2.4.3.1.7) on the rows compared and the first row of the reconstructed Y plane (4.2.4.3.3.7). After that the prototype was off by one in some positions of other rows (for example row 63 odd columns), and no single floor, truncate or ceiling convention for the halving fixed it (several hundred combinations of per-pass, per-level, multiplier and rounding choices were tried). The colour matrix could not be read, and a fit of constants to the final XRGB dump (4.2.4.4) was off by one in about a quarter of the pixels with the usual ICT constants. A transform that is "close" is not shipped as the codec: it would pass a loose test and be wrong by a unit in 11.5 fixed point somewhere on every tile. The next step is a source that carries the equations (the figures), or the dumps of the level-2 and level-1 intermediate bands (4.2.4.3.2.x, 4.2.4.3.3.x) compared band by band instead of on the final plane.

## Second attempt (2026-12-02): level-3 inverse DWT verified, the rest not

Sources tried again: 3.1.8.2.4, 3.1.8.2.5, 3.1.8.1.3, 3.1.8.1.4 (the equations are still only Figures 5, 6, 14 and 15; no alt text or prose carries them), and the dumps 4.2.4.3.1.7 (LL2), 4.2.4.3.2.2 (HL2), 4.2.4.3.2.7 (LL1), 4.2.4.3.3.7 (LL0, the Y plane), 4.2.4.3.5 and 4.2.4.3.6 (Cb, Cr planes) and 4.2.4.4 (XRGB). No third-party implementation was consulted.

Built and proven: `inverse_dwt_ll2`, one 5/3 level (horizontal on `LL3|HL3` and `LH3|HH3`, then vertical; even `L - ((Hprev + H + 1) >> 1)`, odd `2 * H + ((x[2n] + x[2n+2]) >> 1)`, mirrored ends) reproduces all 256 values of the LL2 dump (test `level3_inverse_dwt_matches_every_value_of_the_spec_ll2_dump`; changing the odd shift makes it fail). The `+ 1` in the even step is NOT pinned: the LL2 values are multiples of 4, so with or without it passes, and so does truncating instead of flooring the odd halving. Do not read that test as proof of those two roundings.

Not built: levels 2 and 1, the colour conversion, the tileset-to-pixels function. Applying the same lifting to level 2 gives LL1 (4.2.4.3.2.7) that differs from the dump by one at a few odd-row, odd-column positions (checked on the first three rows: floor halving is off at row 1, columns 15, 17 and 19; truncating the odd halving fixes those and breaks column 13). The full Y plane then has 581 mismatches of 4096 (392 with truncation), all of one unit; Cb and Cr likewise. Eighteen variants (horizontal or vertical first, three even and three odd roundings) were tried against the Y plane; none is exact. Because the outcome at equal-parity positions differs, the rule is not a function of the halved sum alone; the next thing to read is the level-2 band dumps (HL2 above matches the layout, LH2 and HH2 not compared) and a per-position diff of L1/H1 against the intermediate buffers, which the spec does not dump. The colour matrix was not attempted.

Read: LL2, HL2, LL1 (first three rows compared), Y, Cb, Cr (all 4096 parsed and compared to the DWT output). Unread/uncompared: LH2, HH2, LH3.., the 12.4 dumps, XRGB beyond viewing.

## Third attempt (2026-12-02): figures found, inverse DWT exact, colour conversion within one

Where the figures are: the `openspecs` tool and `sections.sqlite` still return `[image: caption]` placeholders (the running server was stale or the re-sync did not carry them), but `D:\reference\msos\zips\windows.zip` holds `[MS-RDPRFX].pdf` (v20240423) with the figures as embedded PNGs. Extracted with pypdf (page images of Figures 14, 15, 8; 0-based PDF pages 44, 45, 34) and read by eye; nothing was copied from a third-party implementation. The bit-diagram pages `openspecs/pages/MS-RDPRFX/*.json` carry every dump (with the 11.5 and 12.4 variants as blocks 2 and 4), including the intermediate bands L2, H2, L1, H1, L0, H0 that earlier attempts did not compare.

Facts read from the figures: Figure 14, even `X[2n] = L[n] - floor((H[n-1] + H[n] + 1) / 2)`, odd `X[2n+1] = 2 * H[n] + floor((X[2n] + X[2n+2]) / 2)`; Figure 8, scale value `1 << (quantization_factor - 6)` (the 11.5 left shift by factor minus one already built); Figure 15, `[R G B] = [Y Cb Cr] * [[1.0, 1.0, 1.0], [0.0, -0.343730, 1.769905], [1.402525, -0.714401, 0.000013]]` with Y shifted up by 128.

Result. The lifting with the figure's floor does not reproduce the dumps. Comparing band by band (rows first: `LL3|HL3` to `L2`, `LH3|HH3` to `H2`, then columns to `LL2`, and so on) fixed it: the even step is the figure's floor, exact at every position of every dump; the odd step must halve towards zero, and in a different form in the two directions: in the row pass `trunc((a + b) / 2)`, in the column pass `trunc(a / 2) + trunc(b / 2)` (a, b the two even neighbours). Fitted on 2048 row-pass and 2560 column-pass odd samples of the dumps, zero exceptions; floor, ceiling, truncating the sum in the column pass, and truncating the even step each fail somewhere. With that rule `inverse_dwt` reproduces L2, H2, LL2, L1, H1, LL1, L0, H0 and LL0 (the Y plane), and the Cb and Cr planes (4.2.4.3.5, 4.2.4.3.6), all values, from the tileset bytes of 4.2.4.1 (tests `inverse_dwt_matches_every_value_of_the_spec_y_plane_and_ll1`, `inverse_dwt_matches_every_value_of_the_spec_cb_and_cr_planes`; the column-pass rule was changed to the sum and both fail). This contradicts the figure's floor; whether Windows decoders floor is unverified, so interoperability on real streams is not established, only agreement with the specification's own example.

Colour conversion, NOT exact. `ycbcr_to_xrgb` applies the Figure 15 matrix (16-bit fixed-point constants, round to nearest, clamp). Against the 4096 pixels of 4.2.4.4 it gives 3439 exact pixels; the other 657 differ by one in one channel (all channel differences are 0, +1 or -1, nearly all +1). Searches that did not reach 4096: float matrix with every floor, round or trunc; a constant offset before the floor (the feasible interval is empty, so no constant works); integer constants at scales 2^6 to 2^20 with four offsets; per-term rounding in 11.5 units; the planes first reduced to 0 to 4 fractional bits with three roundings; the 12.4 planes. The same input values give different outputs (a sum of 223.574 rounds up in one pixel, 217.549 rounds down in another), so no function of the three dumped integers reproduces the dump: it was probably produced from planes with sub-11.5 precision. The test `tileset_decode_is_within_one_of_the_spec_pixels` pins the bound and the count 3439; `tileset_decodes_to_the_spec_pixels` stays an `#[ignore]` stub.

Built now: `inverse_dwt` (three levels), `inverse_dwt_ll1`, `inverse_dwt_ll2`, `ycbcr_to_xrgb`, `DecodedTile { x, y, pixels: Vec<u32> }` (`0x00RRGGBB`), `decode_tile`, `decode_tileset`. Not built: the 12.4 format, region clipping, frame acknowledgement, capability messages. The older "What is not built" and "Why the DWT and colour stages stopped" sections above are superseded by this one.

## Decision (2026-12-03): is an exact integer colour formula stated?

Re-read `MS-RDPRFX` 3.1.8.1.4, 3.1.8.2.5, 4.2.4.3 and 4.2.4.4 through `openspecs_read`/`openspecs_search`. No: the conversion is Figure 15, a floating-point matrix, and 4.2.4.4 says the 11.5 planes "[are] converted to floating-point representation before using the transform matrix", adding that the matrix "can be appropriately modified to handle fixed-point data" without giving the modification. 4.2.4.3 says RDP 7.1 and 8.0 use 11.5 fixed point "for IDWT and color conversion" and RDP 8.1 uses 12.4, with no rounding rule. The DWT lifting is Figure 6 (and 14), also a figure; the quantisation scale is Figure 8. So there is no stated integer formula to make `ycbcr_to_xrgb` exact from, and it stays documented inexact (3439 of 4096 pixels, one unit in one channel, pinned by `tileset_decode_is_within_one_of_the_spec_pixels`). The `[open]` ROADMAP row and the `#[ignore]` stub `tileset_decodes_to_the_spec_pixels` are not flipped.

Added `all_dc_tile_is_flat_after_three_level_inverse_dwt`: for every LL3 constant from -2048 to 2048 (11.5 units), an even constant gives a perfectly flat 4096-sample plane after the three-level inverse DWT, and an odd constant stays within one unit of itself (the odd lifting step halves towards zero, so an odd constant cannot return exactly; measured worst deviation is 1). This is a property of the fitted rule, not a claim about the specification; mutation check: turning the shared halving into a floor leaves this test green (it only moves odd constants by one in the other direction) and is caught by the dump tests, so the dump tests, not this property, pin the rounding.

## Spec inconsistencies

- 4.2.3, `TS_RFX_REGION`: the annotation gives `regionFlags` as `0d`; the dump holds `cd`. Bit 0 (`lrf`) is set in both, nothing else is defined; the parser keeps the octet.
- 4.2.3, `TS_RFX_TILESET`: the annotation gives `tilesDataSize` as `df 03 00 00` (991); the dump holds `be 03 00 00` (958), which equals the tile block length and `blockLen` minus the tileset header. The parser follows the dump.
- 4.2.3, `TS_RFX_FRAME_END`: the annotation says `blockLen = 14`; the dump has `08 00 00 00` and the block is 8 octets.
- 3.1.8.1.7.3.1 pseudo-code: it names `kpr`, `UpGR`, `DnGR`, `UqGR`, `DqGR` where it defines `krp`, `UP_GR`, `DN_GR`, `UQ_GR`, `DQ_GR`; the RLGR3 comments ("raise k ... if both terms nonzero") contradict the arithmetic, which lowers `kp` for two nonzero terms and raises it for two zeros (the code is followed, and the example decodes with it). `GetMinBits` is described as `ceil(log2(val))`; the example decodes only if it is the bit length (1 gives one bit, 2 gives two), and a test pins that.
- 2.2.2.1.5 and 2.2.2.2.4: the bit packing is not stated. The examples fix it: the fields run from the least significant bit of the little-endian word (`properties`) and from the low nibble (`quantVals`). Tests pin both.
- 4.2.4.2: the entropy dump lists the bands in the order HL, LH, HH per level, which is not the order of the fields of `TS_RFX_CODEC_QUANT` (LL3, LH3, HL3, HH3, LH2, HL2, HH2, LH1, HL1, HH1). `Band` follows the dump; `Quant::factor` maps it.
- 4.2.4.3.1.1: dequantisation is a left shift by the factor minus one (11.5 fixed point); the text says "multiplied by a scale value and rounded" and shows the scale only as a figure. The shift reproduces the LL3 and HL3 dumps.

- Figure 14 (3.1.8.2.4) gives floor for the odd step; the dumps need the truncating forms described under the third attempt.
- 4.2.4.4: the XRGB dump cannot be reproduced exactly from the 11.5 Y, Cb and Cr dumps with the Figure 15 matrix.
- 4.2.4.3.2.7: the LL1 dump ends with a stray 33rd row (`00000400 +0 +128 +0 ...`) beyond the 32 x 32 band.

## Decisions

- A quantisation factor outside 6 to 15 is `Invalid` (the page says MUST). `codecId` other than 1, the wrong `channelId`, a tile size other than 64 and a region that does not announce one tileset are `Invalid`; fields the page says the decoder SHOULD ignore (`ctxId`, `idx`, `tileSize` of the tileset, `cct`, `xft`, `qt`, `lt`) are kept or skipped, not checked. The tileset's `et` selects the entropy coder (the context's is ignored, as the page says).
- RLGR: a zero run or value pair that reaches past the output is cut; octets left after the last coefficient are ignored; a magnitude over 0x1FFFF or a coefficient outside 16 bits is `Invalid`; running out of octets is `Truncated`.
- Test vectors: the three captures are verbatim. The two `..._derived` RLGR tests are worked from the pseudo-code by hand and say so; no specification vector exists for them.

## Review follow-up (2026-12-02, findings H1 to H4)

- **H1, confirmed and fixed.** `GetGRCode` in 3.1.8.1.7.3.1 counts leading ones in a bare `for` loop with no bound, and `kr` can be 0 (a `vk = 0` code lowers `krp` and `kr`), so a magnitude of `vk` itself is legal for any `vk`. The decoder had refused more than 32 ones with "RLGR code too long". The cap is gone; what bounds the loop is the input length (each one is a bit that must be present, so it ends in `Truncated`) and the `MAX_GR` magnitude bound (0x1FFFF, "RLGR magnitude out of range"), both kept. `update_param` saturates its add so a huge `vk` cannot overflow. Tests `golomb_rice_prefix_has_no_bound_of_32` (32, 33, 40, 400 ones at `kr` = 1), `golomb_rice_prefix_over_32_with_kr_zero` (33, 40, 400 at `kr` = 0, both signs) and `golomb_rice_magnitude_and_length_bounds_remain`; all three fail on the old code.
- **H2, confirmed and fixed.** Reproduced: `inverse_dwt` over a plane of `i32::MAX` (and the crafted stream below) panicked with "attempt to add with overflow" in a debug build. The stream is all 4096 coefficients at 16 895 with every factor 15: the LL3 running sum reaches about 1.08 million and the `<< 14` leaves 32 bits. Now `decode_subbands` saturates the running sum and does the dequantising shift in 64 bits, saturating to `i32`; the lifting steps run in 64 bits and store saturated (`sat32`), so the result of a crafted input is defined and a conforming stream is untouched (every dump-exact test passes unchanged). `u32::from(quant) - 1` with a factor of 0 (the fields are public) is now an `Error::Invalid` from `decode_subbands`, which validates 6..=15 (as `Quant::parse` always did). Tests `crafted_stream_with_maximal_coefficients_does_not_overflow` (a test-side RLGR1 encoder builds the stream; it is checked by a round trip against the decoder) and `decode_subbands_validates_quant_factors`.
- **H3, confirmed and fixed.** `numTiles` is 16 bits, and a 31-octet tile (19 header, three 4-octet components of escapes) decodes to 16 KiB of pixels, about 530 times its size. New: `DEFAULT_MAX_TILES` (8192, one 7680 x 4320 frame is 8160 tiles, 128 MiB of pixels), `decode_tileset_with_limit(tileset, max_tiles)` and `decode_tileset_iter(tileset)` (lazy, one tile per `next`). `decode_tileset` keeps its signature and applies the default cap, checked before any tile is decoded. The cap is the caller's obligation: a caller that knows its frame size passes a smaller one, or iterates and drops each tile. `tileset_amplification_is_capped` pins the amplification, the default cap, a caller cap and the lazy iterator. (The parser already bounds the tile list by the octets present, so `parse_message` itself never allocates more than the message justifies.)
- **H4, investigated only; the fitted rule is unchanged.** All 50 combinations of the even-step rounding (floor or truncate of `(H[n-1] + H[n] + 1) / 2`) with the odd-step rounding in the row pass and in the column pass (floor, truncate or ceiling of the sum, and floor or truncate applied to each operand) were run against the dumps that are in the tests: LL2 (256 values), LL1 (1024), and the Y, Cb and Cr planes (4096 each). Mismatches, "even, row, column":

  | variant | LL2 | LL1 | Y | Cb | Cr |
  | --- | --- | --- | --- | --- | --- |
  | floor, trunc sum, trunc each (the fitted rule) | 0 | 0 | 0 | 0 | 0 |
  | floor, floor sum, floor sum (the figure's floor) | 0 | 16 | 581 | 811 | 1328 |
  | floor, floor sum, trunc each | 0 | 0 | 107 | 209 | 422 |
  | floor, trunc each, trunc each | 0 | 0 | 106 | 104 | 127 |
  | floor, trunc sum, trunc sum | 0 | 8 | 392 | 289 | 342 |
  | floor, trunc sum, floor each | 0 | 16 | 235 | 484 | 997 |
  | floor, ceil sum, trunc each | 0 | 0 | 440 | 329 | 136 |
  | every variant with a truncating even step | 163 to 206 | 799 to 966 | 3144 to 3965 | 3013 to 3921 | 3021 to 4002 |

  Reading: the even step must floor (truncating it fails LL2 already, in every combination). LL2 does not constrain the odd step at all (all 25 floor-even variants give 0). LL1 pins the column pass to "truncate each operand" (with it every row rule gives 0 on LL1; with any other column rule LL1 fails); the Y, Cb and Cr planes then pin the row pass to "truncate the sum" (the only one with 0 on all three). Exactly one of the 50 variants is exact, so the rule is determined by the dumps and not by taste, but it is a different rounding in each direction and it is not the figure's floor. That says the dumps were produced by an implementation whose two passes round differently (one that halves each operand before adding in the column direction, one that halves the sum in the row direction); it does not say which implementation, and the figure does not describe it. What it does NOT show: whether Windows decoders agree on every real stream. The difference between the rules is at most one unit of the 11.5 format (1/32 of a grey level) on an odd sample, so a decoder that floors would differ from this one by about 0.03 of a grey level before the colour conversion, which changes an 8-bit pixel only occasionally (the 581 Y mismatches of the figure's floor are all one unit in 11.5). Whether the 3439 of 4096 exact XRGB pixels of the colour stage have a related cause is not known. Interoperability on real streams stays unverified. The variants were run by a scratch crate outside the repository, not kept.

## Second decision (2026-12-03): the rounding and the colour constants, read from the pinned PDF as well

Re-read through `openspecs_read` and through `pdftotext -layout` of `[MS-RDPRFX].pdf` (v20240423): 3.1.8.1.3, 3.1.8.1.4, 3.1.8.2.3, 3.1.8.2.4, 3.1.8.2.5, 4.2.4.3 and 4.2.4.4, and, for the progressive codec, MS-RDPEGFX 3.3.8.2.2 and 3.3.8.2.3 (v2026-05-11). A search of the PDF text for "round", "floor", "truncat" and "shift" finds only: 3.1.8.1.5 and 3.1.8.2.3 ("multiplying it with this scale value and rounded"; the scale is the Figure 8 formula), the RLGR pseudo-code, and the level shifts of 128. There is no pseudo-code for the DWT or the colour conversion, 4.2.4.3 and 4.2.4.4 say only that the example uses 11.5 and "is converted to floating-point representation before using the transform matrix", and RDP 8.1 is said to use 12.4 without a rule. No text fixes the odd-step rounding, the fixed-point constants or the rounding of the final channel. The row stays `[open]` and `ycbcr_to_xrgb` stays documented inexact; no variant was added to make a count reach 4096.

What a live-peer capture must decide, stated so one measurement settles it:

1. **Lifting rounding.** A tile whose Y, Cb and Cr dequantised bands are known (for instance one an RDP 7.1 or 8.0 server encodes from a synthetic gradient, with the entropy-decoded coefficients printed from the same capture) and whose decoded pixels are read back from the peer's own framebuffer. If an odd-valued 11.5 plane value changes any 8-bit pixel between the figure's floor and the fitted truncating rule, the capture picks one; the two rules differ by at most one 11.5 unit before the colour matrix.
2. **Colour constants and the last rounding.** Whether the peer computes in float from the 11.5 planes or in integers, and whether the channel is rounded, truncated or biased. The dump of 4.2.4.4 cannot settle it because no function of its three dumped integers reproduces it (the same triple of planes gives both outcomes), so the example's XRGB was most likely produced from planes with more than 5 fractional bits, or from the source image.
3. **12.4.** Whether a client is told to use 12.4 (the 8.1 capability) and whether the dequantisation shift is then the factor minus 2.

Until then the exported path is exact for the three-level inverse DWT against the dumps and within one in one channel for colour.

## The encoder (added 2026-12-04)

Built as the inverse of the decoder above, so that a server (and a round-trip test) can produce what the decoder reads. Read through `openspecs_read` this session: 3.1.8.1.7.2 (the encoder and decoder Golomb-Rice mode of RLGR3), 3.1.8.1.7.3.2 (the RLGR encode pseudo-code) and 2.2.2.3.4 (the tileset `properties` word: `lt` bit 0, `flags` bits 1 to 3, `cct` 4 to 5, `xft` 6 to 9, `et` 10 to 13, `qt` 14 to 15, which is not the packing of the context word that `parse_context` reads). Not read, because the equations are figures the tool does not return: 3.1.8.1.3 (the forward colour matrix, Figure 5), 3.1.8.1.4 (the forward lifting), 3.1.8.1.5 (quantisation).

| Piece | What it is | Status |
| --- | --- | --- |
| `rlgr_encode` | The pseudo-code of 3.1.8.1.7.3.2, with the bit length of the sum in RLGR3 (the same reading the decoder needs). The pseudo-code never ends; the end of the input is ours: trailing zeros become zero-run chunks only (the decoder stops when full) and an odd RLGR3 pair takes a zero. | The spec's own Y, Cb and Cr components, decoded and re-encoded, equal the captured octets except the last four (the capture's encoder ended the stream differently); `rlgr_decode` reads both to the same coefficients. |
| `xrgb_to_ycbcr` | The matrix of Figure 5 as printed, each constant the coefficient times 2^21, rounded to nearest in 11.5. | Checked against the figure in `f64` over some 36,000 pixels; the figure states no rounding. The round trip through `ycbcr_to_xrgb` is within one per channel. |
| `forward_dwt` | Columns first, then rows, for three levels, with Figure 6: `H[k] = floor((X[2k+1] - floor((X[2k] + X[2k+2]) / 2)) / 2)` and `L[k] = X[2k] + floor((H[k-1] + H[k]) / 2)`, the samples mirrored at the ends. | Figure 6 is not the exact inverse of Figure 14 (no `+ 1` in the low step): the plane error through three levels and back is measured at 13 units of 11.5 and pinned there. A test states the equations a second time and compares every band of random planes. |
| `quantize_subbands` | Divide by `2^(factor-1)` rounding to nearest (half up), saturate to 16 bits, difference LL3. | Exact against the decoder: `decode_subbands(encode_subbands(x))` equals the dequantised quantised values, checked on random bands and tables. A rounding other than to nearest is a choice; the specification states none that was readable. |
| Builders | `build_sync`, `build_codec_versions`, `build_channels`, `build_context`, `build_frame_begin`, `build_frame_end`, `build_region`, `build_tileset` (with the context flags the tileset must repeat), `build_header_messages`, `build_frame`, `encode_tile`, `EncodedTile`. | The 4.2.2 and 4.2.3 messages and the 4.2.4.1 tileset are rebuilt byte for byte from their parse. The context example's bit 15 (set in the capture, owned by no field) is not written. |

Bounds: `rlgr_encode` takes at most 65,536 coefficients; a coded component longer than 65,535 octets (what the tile header can describe) is an error, though no input of 4096 coefficients can reach that; a frame has at most 65,535 tiles and 255 quantisation tables. Nothing is random, nothing reads a clock, nothing panics on 32-bit extremes (a test feeds xorshift values, 32-bit extremes included, to every entry point).

What stays open: whether a Windows client draws the encoder's tiles as the source image (the roundings of the matrix and of the quantiser are not stated, and the client's inverse is not known to be Figure 14 as printed), `rfx::encoder_output_decodes_to_the_source_image_on_a_live_peer`.

## The figures, read as page images (2026-12-13)

The pages of `[MS-RDPRFX].pdf` (v20240423, from `D:\reference\msos\zips\windows.zip`) were rendered to PNG with the Windows PDF renderer and read by eye. This section supersedes the "not read" statements above about the forward figures.

| Figure | States | Code before | Now |
| --- | --- | --- | --- |
| 5 (3.1.8.1.3) | `[Y Cb Cr] = [R G B] M`, `M` rows `0.299 -0.168935 0.499813`, `0.587 -0.331665 -0.418531`, `0.114 0.50059 -0.081282`; Y shifted down by 128 | the numeric inverse of Figure 15, constants off in the fourth or fifth place | the figure's constants |
| 6 (3.1.8.1.4) | `H = floor((X[2n+1] - floor((X[2n] + X[2n+2]) / 2)) / 2)`, `L = X[2n] + floor((H[n-1] + H[n]) / 2)`; whole-sample mirroring; vertical first | `+ 1` in `L`; the decoder's fitted truncating halves in `H` | the figure, in both DWT methods |
| 7 (3.1.8.1.5) | the band layout; vertical filtering, then horizontal | same | unchanged |
| 8 (3.1.8.1.5) | `Scale_value = 1 << (quantization_factor - 6)` | shift of factor - 1 (the same with 11.5's five fraction bits) | unchanged |
| 14 (3.1.8.2.4) | `X[2n] = L[n] - floor((H[n-1] + H[n] + 1) / 2)`, `X[2n+1] = 2 H[n] + floor((X[2n] + X[2n+2]) / 2)` | even step as printed, odd step fitted | unchanged: the dumps contradict the printed odd step |
| 15 (3.1.8.2.5) | rows `1.0 1.0 1.0`, `0.0 -0.343730 1.769905`, `1.402525 -0.714401 0.000013`; Y shifted up by 128 | same | unchanged |

Two consequences. Figures 6 and 14 are not inverses of each other: the decoder's even step adds one that the encoder's low step does not, so an even sample returns one unit of 11.5 low when `H[n-1] + H[n]` is odd. With Figure 6's floors the 32nd high sample of the Reduce-Extrapolate level 1 is exactly zero, as MS-RDPEGFX 3.2.8.1.2.2 says (the previous column rule did not always give zero).

A correction to the third attempt above: it says the same input values give different outputs in the 4.2.4.4 dump. A check of the 4,096 pixels finds no two pixels with identical plane values and different output in any channel. What the dump does show is that no `floor(exact + c)` with one constant `c` fits (the spread of output minus exact value exceeds one unit in each channel), which excludes a uniform rounding of the printed matrix, not every function of the three planes.
