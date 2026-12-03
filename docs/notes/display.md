# Notes: row `rdp.screenshot` (framebuffer and provenance)

Read through `openspecs_read` on 2026-12-02. No specification text is held here; facts are listed by reference.

| Section | Status | Facts taken |
| --- | --- | --- |
| MS-RDPBCGR 2.2.9.1.1.3.1.2 (`TS_UPDATE_BITMAP`) | read | Share data header, then the bitmap data; `pduType2` is `PDUTYPE2_UPDATE`. The caller strips the share data header. |
| 2.2.9.1.1.3.1.2.1 (`TS_UPDATE_BITMAP_DATA`) | read | `updateType` (2, MUST be 1), `numberRectangles` (2), then the rectangles. |
| 2.2.9.1.1.3.1.2.2 (`TS_BITMAP_DATA`) | read | Eight u16 fields (`destLeft`, `destTop`, `destRight` inclusive, `destBottom` inclusive, `width`, `height`, `bitsPerPixel`, `flags`), `bitmapLength` (2), optional 8-octet header, stream. Flags 0x0001 compressed, 0x0400 no compression header. Uncompressed rows are bottom-up, whole-octet pixels, each row a multiple of four octets. Compressed non-32 bpp is Interleaved RLE; compressed 32 bpp is RDP 6.0 (MS-RDPEGDI 2.2.2.5.1). |
| 2.2.9.1.1.3.1.2.3 (`TS_CD_HEADER`) | read | `cbCompFirstRowSize` (MUST be 0), `cbCompMainBodySize`, `cbScanWidth` (pixels, divisible by 4), `cbUncompressedSize`. |
| 2.2.9.1.1.3.1.2.4 (`RLE_BITMAP_STREAM`) | read | Order families, code identifiers, run-length forms (regular 5 bit, lite 4 bit, MEGA_MEGA 2 octets LE), the initial white foreground, first-line rules, the one-pixel foreground insertion between back-to-back background runs. |
| 3.1.9 (Interleaved RLE pseudo-code) | read | The full `RleDecompress`, run-length extractors, `WriteFgBgImage`, `WriteFirstLineFgBgImage`, black and white per depth (15: 0x7FFF, 16: 0xFFFF, 24: 0xFFFFFF). `src/display.rs` follows it order by order. |
| 2.2.9.1.2.1.2 (`TS_FP_UPDATE_BITMAP`) | read | Fast-path wrapper (`updateHeader`, optional `compressionFlags`, `size`) around the same bitmap data. The caller strips it; fast-path compression is not handled. |
| 2.2.9.1.1.3.1 (update types) | partly read | Only `UPDATETYPE_BITMAP` (1) is used. Palette, synchronize and orders updates are not decoded. |
| 2.2.7.1.1 (General capability set: header-less compressed bitmaps) | not read | The `NO_BITMAP_COMPRESSION_HDR` flag is honoured per rectangle; the capability that enables it is `caps.rs` business. |
| MS-RDPEGDI 2.2.2.5.1, 3.1.9 (RDP 6.0 bitmap compression) | not read | Compressed 32 bpp is `Error::Unsupported`. |
| MS-RDPNSC 3.1.8, MS-RDPRFX 3.1.8, MS-RDPEGFX 3.3.8.1 | intro read | Sizing below. Nothing implemented. |

## What the test is, and is not

MS-RDPBCGR section 4 has no Bitmap Update dump (the outline lists 4.1 to 4.11 only: connection, disconnection, save session info, virtual channel, redirection, fast-path input, crypto samples). The pseudo-code of 3.1.9 has no worked example. So:

- `display::framebuffer_matches_recorded_session` is **not** a recorded real-server session and uses **no** specification vector. Its updates are hand-built from the layouts and the order semantics, and the expected pixels were computed on paper from the pseudo-code (the test file says so). It proves the decoder follows the pseudo-code on the orders exercised and that updates compose into a screen; it proves nothing about interoperability with a Windows server. The row stays honest only with that wording; a real capture (or an RDPBCGR-conformant server's output) is still needed to close the "recorded session" claim.
- Orders exercised: regular color run, regular color image, lite dithered run, regular background run, lite set-foreground run, lite set-foreground fg/bg image (spanning two scanlines), `MEGA_MEGA` color run, special order 1, white, black, back-to-back background runs (foreground insertion), the first-line rules, a header-less stream, uncompressed padded rows, 32 bpp uncompressed. Not exercised: extended (+32/+16/+1) regular run forms, other `MEGA_MEGA` forms, special order 2, 15 and 24 bpp compressed. Those paths follow the same code but have no test vector.

## Spec inconsistencies and unverified points

- The pseudo-code's single-octet orders (special 1 and 2, white, black) never advance `pbSrc`, so read literally it would loop on the same octet. Treated as an omission; the decoder consumes the one octet.
- The color image order's byte count is `runLength * GetColorDepth()`, but `GetColorDepth()` is described as returning bits (8, 15, 16, 24) in one place and the comment says bytes in another. The decoder uses the run in pixels times the pixel size (2 octets at 15 and 16 bpp, 3 at 24), which is what `GetPixelSize()` returns.
- `ExtractCodeId` and `AdvanceOverOrderHeader` are declared, not defined. The decoder derives them from the identifier tables: octets 0x00 to 0x9F are regular codes 0 to 4, 0xC0 to 0xEF are lite codes 0xC to 0xE, 0xF0 to 0xFF are whole-octet codes. Octets 0xA0 to 0xBF and the unassigned 0xF5, 0xFB, 0xFC, 0xFF are `Error::Invalid`. Unverified against a real stream.
- The pseudo-code lists no depth for 32 bpp in `GetPixelSize`; uncompressed 32 bpp is taken as four octets per pixel (the page says only "a whole number of bytes").
- 8 bpp needs the palette update (not read) and is `Unsupported`.
- `width` versus `destRight - destLeft + 1`: the spec states both and does not say they must match. The bitmap is `width` by `height`; only the part inside the inclusive destination is copied. Unverified against real servers.
- A compressed row's stride is `width * pixel size` (no padding); with `cbScanWidth` required to equal `width`. The spec says `cbScanWidth` is the bitmap width and divisible by 4 but not how rows of a headerless stream are laid out.

## Decisions

- A rectangle outside the framebuffer is `Invalid`, not clipped. A rectangle whose depth differs from the framebuffer's is `Unsupported`; there is no conversion.
- A compressed stream that does not fill the bitmap exactly, or writes past it, is `Invalid`. The pseudo-code does not say; a lenient decoder would hide a decoding bug.
- `apply_bitmap_update` decodes every rectangle first and writes only if all succeed.
- The framebuffer stores the wire octets (little-endian, no color conversion). Converting to RGB for a PNG is the caller's; 15 and 16 bpp are 5-5-5 and 5-6-5 per the pseudo-code's comments only.

## Provenance (`src/provenance.rs`)

`PLAN.md` ("trust what the guest draws") is the only source; no specification applies. `Captured<T>` has private fields and one constructor, which always marks the content untrusted; the marking is a one-variant enum, so there is no value that means trusted. There is no `into_payload` or setter. Rendering (`Display` and `Debug` are the same text) opens and closes with fixed marker lines, prints the provenance with the session name debug-escaped, and prints text payload lines escaped and prefixed with `> `, so guest text cannot forge the close marker or start a line that looks like part of the frame. Pixels are described, never dumped. Two `compile_fail` doctests pin that the struct cannot be built by literal and has no consuming accessor. The capture time is a caller-supplied `u64`. This is a guard against accidental promotion in this crate's API and its text rendering; it cannot stop a caller from copying `payload()` content into a trusted prompt.

## Follow-up: other display codecs (sizing from the introductions only)

- RDPNSC (MS-RDPNSC 3.1.8): used at 32 bpp session depth; ARGB to AYCoCg, per-plane compression, chroma subsampling, color loss reduction, with the plane techniques defined in MS-RDPEGDI 3.1.9.1 and an RLE stage (MS-RDPNSC 2.2.2.1). Needs the Bitmap Codec capability exchange (MS-RDPBCGR 2.2.7.2.10) and MS-RDPEGDI first. Small to medium: one decoder, but two documents.
- RDPRFX (MS-RDPRFX 3.1.8): tile-based, 64x64 tiles, DWT, quantization, RLGR entropy coding; the wire is a message sequence (sync, context, channels, frame begin, region, tileset, frame end). Medium to large: RLGR, inverse DWT and color conversion each need bit-exact work and test vectors, which the spec may not supply.
- RDPEGFX (MS-RDPEGFX 3.3.8.1 and the PDU list): a dynamic virtual channel pipeline with surfaces, caches, frame acknowledgement and several codecs (ClearCodec with residual, bands and subcodec layers; planar; RFX; AVC). Needs `dvc.rs` first. Large: a surface model on top of the codecs, and AVC would need an H.264 decoder, which a no-dependency crate cannot supply.
- RDP 6.0 bitmap compression (MS-RDPEGDI 2.2.2.5.1, 3.1.9): required for compressed 32 bpp rectangles in the plain Bitmap Update; not read.
