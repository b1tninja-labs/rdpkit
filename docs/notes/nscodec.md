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
- **Not built:** the encoder, the capability set structure, the Extended Bitmap Data wrapper, any surface or cache handling.
