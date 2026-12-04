# Notes: RDP 6.0 planar encoder (`src/planar.rs`, `tests/planar.rs`)

The decoder notes live in `display.md`; this file covers the encoder added 2026-12-04. Read through `openspecs_read` on 2026-12-04. No specification text is held here; facts are listed by reference.

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-RDPEGDI 2.2.2.5.1 (`RDP6_BITMAP_STREAM`) | read | `FormatHeader` bits (CLL 0 to 2, CS bit 3, RLE bit 4, NA bit 5, two reserved), plane order alpha, luma or red, orange chroma or green, green chroma or blue, one pad octet only when RLE is 0. CS requires CLL above 0. |
| 2.2.2.5.1.2 (`RDP6_RLE_SEGMENT`) | read | Control byte, `nRunLength` low nibble, `cRawBytes` high nibble, MUST be non-zero. `nRunLength` 1 and 2 carry 16 + and 32 + `cRawBytes` with no RAW values (a RUN is at least three values). |
| 3.1.9.2 (RLE description) | read | RAW/RUN components, the first scan line absolute and later ones deltas against the line above, a RUN of at least three, longer runs split into sub-segments, a missing RAW means the base value zero. The `AAAABBCCCCCD` and 10..60 examples. |
| 3.1.9.2.2 (hundred `A`) | read through the decoder tests | `0x1F 0x41 0xF2 0x52`: 16 + 47 + 37. |
| 3.1.9.2.3 (6 by 3 example) | read | The 19 octets and the delta fold (odd `e`: 255 - (e >> 1), even `e`: e >> 1). |
| MS-RDPEGDI 3.1.9.1.2, 3.1.9.1.3, 3.1.9.1.4 | read | Forward matrix (Y = (R + 2G + B) / 4, Co = R - B, Cg = (2G - R - B) / 2), 9-bit chroma, the B/R swap that a decoder applies; chroma subsampling is a 2 by 2 average with 2 by 1, 1 by 2 and no averaging at odd edges; colour loss is a shift toward zero by CLL with CLL 1 to 7. |

## What is built

- `planar::encode(bgra, width, height, &EncodeParams)`: an `RDP6_BITMAP_STREAM` for 32 bpp pixels. `EncodeParams` carries `color_loss_level` (0 is ARGB, exact; 1 to 7 is AYCoCg), `chroma_subsampling`, `rle` and `alpha`.
- `planar::encode_rle_plane(plane, width, height)`: the scan-line compressor.
- Segments: up to 15 RAW values, then a RUN of at least three of the last RAW value (control byte `raw << 4 | run`); a run of 16 to 47 or more continues in run-only segments (`nRunLength` 1 and 2), the remainder never being left at one or two; a run-only segment at the start of a scan line only for a value that encodes as zero (the base the specification assumes there).

## Row order (documented, as in the decoder)

The input is `width * height * 4` octets, B, G, R, A per pixel, rows **in stream order**: the first row passed is the first row written to the stream. The specification does not say whether that is the top or the bottom of the bitmap for this codec; the Bitmap Update path and the graphics pipeline treat it as the bottom (`display.md`), so a caller holding a top-down image reverses its rows first. The encoder does not flip, exactly as the decoder does not flip. `rows_are_written_in_the_order_given` pins that.

## Verified against the specification

- The 6 by 3 plane of 3.1.9.2.3 encodes to its 19 octets, byte for byte (`rle_plane_encodes_the_specification_example_byte_for_byte`).
- A hundred equal octets encode to `1F 41 F2 52` (`rle_plane_encodes_a_hundred_octet_run_as_the_specification_splits_it`).
- The string example and the 10..60 delta example of 3.1.9.2 encode to the segments the text lists (`rle_plane_encodes_the_string_and_delta_examples_of_3_1_9_2`).

## Chosen readings (unverified against a real decoder)

- Luma is the floor of `(R + 2G + B) / 4`; chroma is averaged (rounding half up) before the shift; `Cg` is kept doubled until the final shift so the half is not lost early; the reduction is the nine-bit two's complement value shifted right with zeros entering at the top (the form the NSCodec stream of MS-RDPNSC 4 stores, see `nscodec.md`; an arithmetic shift recovers to the same value but stores different octets). The specification gives the matrix and the shift, not the rounding.
- Because Microsoft decoders swap B and R after the inverse transform (3.1.9.1.2), the forward matrix takes the first octet (blue in B, G, R, A order) as its red and the third as its blue; this is the exact inverse of `decode`. Whether a peer's own encoder does the same for a 32 bpp source is the open point of `display.md`.
- A RUN of 16 or more continues in run-only segments that repeat "the last RAW value"; the specification shows this form but says nothing about a run-only segment in the middle of a scan line; the decoder here repeats the last value on the line.
- Planes are never padded (the planar format has no padding, unlike `NSCodec`); chroma planes are `ceil(w / 2)` by `ceil(h / 2)`.
- A complete planar stream has no specification vector, so whole-stream tests are round trips through `planar::decode`; lossy modes are tested by an error bound (`2^CLL + 2`) and by cases whose chroma is exactly representable.

## Not built

- A choice between RLE and raw per bitmap (the format has one RLE bit for all planes, `rle: bool` is the caller's choice).
- Anything that needs a real peer: whether a server or client accepts the stream (`ROADMAP.md`, the open encoder row).
