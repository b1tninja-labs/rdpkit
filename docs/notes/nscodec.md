# Notes: MS-RDPNSC (NSCodec) decoder (`src/nscodec.rs`)

Read through `openspecs_read` on 2026-12-02. No specification text is held here; facts are listed by reference. This file is a hand-off for whoever updates `docs/sources.md` and `ROADMAP.md`; neither was edited.

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-RDPNSC 2.2.1 (`TS_NSCODEC_CAPABILITYSET`) | read | Three octets: `fAllowDynamicFidelity`, `fAllowSubsampling`, `colorLossLevel` (1 to 7). Not implemented; `caps.rs` business. |
| 2.2.2 (`NSCODEC_BITMAP_STREAM`) | read | Four `u32` plane byte counts (luma, orange, green, alpha), `ColorLossLevel` (1 to 7), `ChromaSubsamplingLevel` (0 or 1), 2 reserved octets, then the four planes. Luma, orange and green counts MUST be non-zero; alpha count zero means no alpha plane. A count equal to the expected raw size means raw; a smaller count means RLE; a larger count is forbidden. Width and height come from the encapsulating Extended Bitmap Data (MS-RDPBCGR 2.2.9.2.1.1, not read). |
| 2.2.2 plane geometry | read | Without subsampling every plane is width by height. With subsampling luma is `roundup8(width)` by height, each chroma plane is `roundup8(width)/2` by `roundup2(height)/2`; alpha is always width by height. |
| 2.2.2.1, 2.2.2.2.1, 2.2.2.2.2 (RLE segments, run, literal) | read | Segments then four raw `EndData` octets (the last four of the plane). Run: value, the same value again, `RunLengthFactor1`; below 0xFF the length is factor + 2, at 0xFF a `u32` length follows. Literal: one octet, never followed by an equal octet unless it is the last segment. |
| 3.1.8.1 (RLE description) | read | Two string examples (`AAAABBCCCCCD` and a 27-character one); not used as vectors (character strings, not planes). |
| 3.1.8.2 (padding) | read | Padded plane geometry as above; padded-area values are unspecified. |
| 3.1.8.3, 3.1.8.4 (compress, decompress flowcharts) | read (text) | The figures are images and were not seen. Decode order from the text: RLE per plane, shift chroma by `ColorLossLevel`, super-sample chroma, inverse AYCoCg to ARGB, combine planes. |
| MS-RDPNSC 4 (example) | read | The 15 by 10 dump: 158-octet stream and 600-octet result. Used verbatim by `decodes_spec_example`. |
| MS-RDPEGDI 3.1.9.1.1 to 3.1.9.1.4 | read | Plane split/combine; the inverse matrix (R = Y + Co/2 - Cg/2, G = Y + Cg/2, B = Y - Co/2 - Cg/2); 9-bit two's complement chroma; clamp to 0..255; the mandatory B/R swap after the inverse transform; 2 by 2 chroma super-sampling with smaller edge blocks; colour loss recovery is a left shift by the level (other schemes allowed). |
| MS-RDPNSC 3.1.1.x, 3.1.5.x | read | Capability bookkeeping; errors while decoding SHOULD drop the connection (the caller's decision; the decoder returns `Error`). |
| MS-RDPNSC 1.x, 5, 6 | not read | Introduction, security and product-behaviour sections beyond the outline. |

## Output convention

`decode(stream, width, height)` returns `width * height * 4` octets, top-down, **R, G, B, A** per pixel, with the MS-RDPEGDI B/R swap applied. The octets of the worked example (`ff 3f 0f ff`) are this order: after the swap R is 0xFF, G 0x3F, B 0x0F. Applying the swap or omitting it only changes the label of the first octet (B,G,R,A without the swap); the pixel octets are the same, and the colour-sensitive test fails if the order is changed.

## Decisions and unverified points

- **Colour loss recovery.** The matrix of MS-RDPEGDI 3.1.9.1.2 needs Co and Cg as 9-bit values. The decoder shifts the stored octet left by `ColorLossLevel`, wraps to 9 bits two's complement, and uses half. Written as `(stored << (level - 1))` truncated to a signed octet. The worked example only comes out right with the wrap (stored 0x22 and 0x37 at level 3 are negative after the wrap); the specification text does not say "wrap" in so many words, the example does. A reader without the example would get 8-bit-unsigned or unwrapped values and wrong pixels.
- **Alpha absent.** Alpha count zero gives alpha 0xFF. The specification says the field MUST NOT be present at zero; the value to assume is inferred from MS-RDPEGDI 3.1.9.1.1 ("the alpha mask for each pixel is assumed to be 0xFF").
- **EndData versus a trailing literal.** A run needs two output octets, so when exactly one remains before `EndData` the octet is taken as a literal even if `EndData` starts with an equal octet. The specification states the literal rule but not this boundary.
- **Run length zero or one via the 32-bit form.** Accepted (the specification only says it SHOULD NOT be used below 256); a run longer than the octets left before `EndData` is `Invalid`.
- **A plane of four octets or fewer** cannot be RLE (it would be all `EndData`); a count different from the raw size is `Invalid`.
- **Trailing octets** after the alpha plane are ignored; the specification does not say. Unverified.
- **Subsampling flag values** other than 0 and 1 are `Invalid`; the specification lists only those two.
- **Reserved** octets are ignored (the example calls them "ignored").
- **Size cap.** `width * height` is limited to 2^24 (not from the specification) so a stream of tiny runs cannot ask for an unbounded allocation; planes are sized from the declared dimensions before any run is applied.
- **Test status.** `decodes_spec_example` is a real specification vector (section 4). The remaining tests are DERIVED by hand from the layouts and the colour steps. The example is a subsampled image with colour loss level 3 and RLE on every plane; it does not exercise the 32-bit run length, an uncompressed plane, an absent alpha plane or odd dimensions, which the derived tests cover.
- **Not built:** (the encoder was built on 2026-12-04, see the Encoder section) the capability set structure, the Extended Bitmap Data wrapper, any surface or cache handling.

## Decision on the B/R swap (2026-12-03, finding D7)

Re-read MS-RDPEGDI 3.1.9.1.2, MS-RDPNSC 3.1.8.4 and section 4. The swap is applied to every NSCodec stream: MS-RDPEGDI says client decoders MUST swap B and R after the inverse transformation, and Figure 6 of MS-RDPNSC has no path that skips the transformation (the stream header carries only a colour loss level, a subsampling flag and four plane lengths). The worked example's output `ff 3f 0f ff` is the swapped result read as R, G, B, A (computed R 15, G 63, B 255 before the swap), so the verbatim vector `decodes_spec_example` pins the octets, and `colour_conversion_order_and_swap` pins that the first octet is the computed blue with Co non-zero. Both fail when the swap is removed (checked once by emitting `red, green, blue`, then reverted). Whether a peer ever sends a stream whose source needed no swap is not stated: live-peer question, behaviour follows the MUST. The row direction of the output is also unstated by MS-RDPNSC (`nscodec::decode` returns top-down) and the Set Surface Bits text carries no bottom-up statement either, so that stays unverified.

## Figures read (2026-12-02, second pass; finding D7)

The openspecs tool still returned `[image: ...]` for Figures 1 to 6; they were read from `D:\reference\msos\zips\windows.zip`, member `[MS-RDPNSC].pdf` (v20240423), images extracted with pypdf and viewed, text with `pdftotext -layout`. MS-RDPEGDI Figures 14 and 17 are recorded in `display.md`. Behaviour did not change.

- **Figure 6 (3.1.8.4, decompress):** per plane "byte count < expected raw size" chooses RLE, else raw; the alpha plane is read only when its count is above zero and "Create fully opaque Alpha plane" otherwise (settles the "alpha absent gives 0xFF" inference); then "Bit shift all of the Co and Cg plane values by ColorLossLevel", then super-sample Co and Cg only if the chroma subsampling level is above zero, then convert to RGB, then combine. The decoder's order is the figure's order (the shift is per sample, so before or after the expansion is the same).
- **Figure 5 (3.1.8.3, compress):** with subsampling the R, G, B planes are padded to a multiple of 8 wide and 2 high before the AYCoCg conversion, the chroma planes are subsampled, then colour loss is applied; each plane is RLE encoded only if the result is shorter. Alpha is never converted.
- **Figure 4 (3.1.8.2, padding):** 3 by 3 and 4 by 3 planes become 8 by 4; the padding repeats the last column and last row of the image area except cells marked "U" (unspecified). The decoder's geometry is the text's: luma `roundup8(w)` by `h` (2.2.2 states the luma height is the image height), chroma `roundup8(w)/2` by `roundup2(h)/2`, alpha `w` by `h`.
- **Figure 3 (3.1.8.1.1, RLE encode flowchart):** the run length is counted only over positions before the last four octets, a run of one is a literal, 2 to 256 a short run (factor = length - 2), above 256 a long run (0xFF then a 32-bit length), and the last four octets are copied. This settles the "EndData versus a trailing literal" boundary: an octet alone before `EndData` is a literal even when `EndData` starts with the same value, which is what `decode_plane` does.
- **Colour loss reading: settled (agrees with the code).** The "shift left by ColorLossLevel" wording of Figure 6 defers to MS-RDPEGDI 3.1.9.1.4, which reduces by shifting toward zero with zeros in the high-order bits of a 9-bit two's complement value. Recovery is `(stored << level) & 0x1FF` read as signed nine bits, exactly `half_chroma`. The two readings agree once the 9-bit width is applied, and the worked example needs it. The planar decoder in `display.rs` was the one that disagreed and was fixed.
- **B/R swap:** applied for every NSCodec stream, which always goes through the YCoCg path; Figure 6 has no non-converting path.
- Figures 1 and 2 (encapsulation, server state diagram) hold no layout. Section 4 holds the only PDU example and it is already the verbatim test `decodes_spec_example`; no further full-PDU example exists, so the derived tests stay derived.

## Encoder (2026-12-04)

`nscodec::encode(pixels, width, height, &EncodeParams)` inverts `decode`. Read through `openspecs_read` on 2026-12-04: MS-RDPEGDI 3.1.9.1.2 (forward matrix, ranges, the B/R swap), 3.1.9.1.3 (2 by 2 average, edge handling), 3.1.9.1.4 (shift toward zero with zeros in the high-order bits, CLL 1 to 7). MS-RDPNSC 2.2.2 and the Figure 3, 4, 5 flows were read on 2026-12-02 (above) and not re-read; the encoder follows the notes of that pass.

- **Input order.** The octets `decode` returns (R, G, B, A labels, the swap in effect): the third octet feeds the matrix red, the first the matrix blue. `colour_conversion` in the decoder tests and `channel_order_matches_the_decoder` for the encoder pin the same direction.
- **RLE.** Figure 3 as noted above: the body is every octet but the last four, a run of one is a literal, 2 to 256 is a short run (factor = length - 2), longer takes the 32-bit form; `EndData` is copied. A plane is stored RLE only when strictly shorter than the raw plane (the decoder tells them apart by length, and an RLE length equal to the raw size would read as raw).
- **Planes.** Subsampled: luma padded to `roundup8(width)` by repeating the last column, chroma 2 by 2 averages of the clamped (edge-repeating) plane into `roundup8(width)/2` by `roundup2(height)/2`; unsubsampled planes are `width * height`. Alpha is its own plane, absent when `alpha` is false.
- **Colour loss.** The stored octet is the nine-bit two's complement chroma shifted right by the level with zeros entering at the top (a logical shift of the nine bits). The specification's own stream (section 4) stores `0x22` for the orange plane where an arithmetic shift would store `0xE2`; both recover to the same value, and the logical form is the one in the dump, so it is the one used. Found by comparing the re-encoded planes with the dump; the arithmetic form failed that test.

### Verified against the specification

- Every plane of the section 4 stream, decoded to octets and encoded again, is byte for byte the dump's plane (`spec_example_planes_re_encode_to_the_specification_bytes`): the RLE flow is canonical.
- The 600-octet decoded bitmap, encoded with level 3, subsampling and alpha, gives the dump's orange chroma, green chroma and alpha planes **byte for byte** (averaging, rounding half up, the shift and the padding all agree). The luma plane is one octet longer (114 against 113): the decoder clamped some channels at 255, so the bitmap holds a luma that is one step lower than the server's. The decoded bitmap round-trips through the decoder exactly except on those clamped pixels, where it is one step off (`spec_example_bitmap_survives_an_encode_decode_round_trip`).

### Chosen readings (unverified against a real decoder)

- Luma is `(R + 2G + B + 2) >> 2` (nearest). The specification gives the matrix, not the rounding; with exact multiples of four the choice is invisible. `luma_rounds_to_nearest` pins the choice.
- Chroma averages round half up; `Cg` is kept doubled until the shift so the half is not lost before colour loss.
- A decoder cannot recover chroma bits lost to the level, so round trips are exact only for greys and for colours whose chroma is a multiple of `2^level`; other images are tested against a bound of `2^level + 2` per channel.

### Not built

- A choice of colour loss level or subsampling by the encoder (the caller passes both); the capability set (2.2.1); the live-peer questions in the `ROADMAP.md` open row.
