# Screen assembly (`src/screen.rs`, `tests/screen.rs`)

Row: the screenshot piece of "connect, authenticate, get a screenshot, send input"
(`docs/notes/hyperv-transport.md`, step 7). `Screen` consumes the typed `session::Event`s and keeps a canvas, a pointer
store, a dirty rectangle and a list of what it did not draw. No I/O, no clock.

## Decisions

- **One canonical canvas.** 32 bpp, top-down, tight rows, octets B, G, R, A (A always 0xFF; alpha is never composited).
  Every source is converted on the way in. Reason: `Framebuffer::apply_rect` refuses a rectangle whose depth differs
  from the framebuffer's, so a `Framebuffer` would need the depth the server really sends, which is unknown until the
  first update. The canvas never needs it. Each Bitmap Update rectangle is decoded by a temporary `Framebuffer` of the
  rectangle's own size and depth (so every existing decoder is reused unchanged) and converted pixel by pixel.
  `server_depth()` (Demand Active) and `last_bitmap_depth()` are informational only.
- **Creation and resize.** The canvas is created from the `desktopWidth`/`desktopHeight` of the Bitmap capability set in
  `Event::ServerCapabilities`, or by `set_desktop_size`. A reactivation with the same size keeps the content; a new size
  replaces the canvas with a cleared one and marks it all dirty. EGFX `ResetGraphics` also replaces the canvas.
  `Event::DeactivateAll` only sets `awaiting_reactivation()`.
- **Atomic bitmap updates.** All rectangles of a Bitmap Update decode before any is drawn. Surface Commands, EGFX
  messages and RemoteFX sequences are not atomic across commands (earlier commands stay applied); a RemoteFX sequence
  decodes all its tiles before writing.
- **Snapshots.** `Screenshot` can only be built from a `Framebuffer`, so `snapshot` fills a 32 bpp `Framebuffer` with
  one uncompressed rectangle (bottom-up rows) and calls `Screenshot::from_framebuffer`. The result is a `Capture`:
  the screenshot (untrusted, with the caller's provenance) plus `unrendered_orders` and the `unsupported` list, because
  `Pixels` has no field for them. `Capture::is_complete()` is false when anything was counted.
- **Bounds.** Edge at most 16384 (`MAX_DIMENSION`), canvas at most 256 MiB, EGFX surfaces together 256 MiB and 1024 of
  them, EGFX cache 64 MiB, pointer cache 256 entries. None of these numbers is from a specification. Errors are
  `Error`, never panics (truncation sweep and garbage in the tests).
- **Dirty rectangle.** One bounding box (`Rect`, exclusive right and bottom) of everything drawn since `take_dirty`.
- **Graphics pipeline channel.** Recognised by its `DYNVC_CREATE_REQ` name, then its reassembled `DvcMessage`s go through
  `Pdu::decode_segmented_with` with a screen-owned `Rdp8Decompressor`. The caller still sends the replies
  (capabilities advertise, frame acknowledge, create response).
- **Surface codec ids** are client-assigned (MS-RDPBCGR 2.2.9.2.1.1, `codecID`), so `set_surface_codec_ids(nscodec,
  remotefx)` names them; the default is NSCodec = 1 (the value MS-RDPBCGR 2.2.7.2.10.1.1 requires, per `caps.rs`) and no
  RemoteFX. `default_capabilities` advertises neither, so a default session never receives Surface Commands.

## Rendered

Bitmap Update (uncompressed, interleaved RLE, planar at 8, 15, 16, 24, 32 bpp); Palette Update for pixels drawn after
it; Set and Stream Surface Bits with NSCodec (`nscodec::decode`, R, G, B, A swapped into the canvas) or RemoteFX
(complete message sequence through `rfx::parse_messages` and `rfx::decode_tileset`); EGFX create, delete, reset, map
surface to output, solid fill, surface to surface, surface to cache, cache to surface, evict, wire to surface 1 with
Uncompressed, ClearCodec and RemoteFX (CAVIDEO). Pointer updates (position, hidden, default, colour, new, large,
cached) into a store of RGBA shapes.

## Not rendered, and how it is reported

`Screen::unsupported()` lists `(Unsupported, count)`; `unrendered_orders()` is the sum of the drawing-order kinds.

- **Drawing orders.** Decoded by `orders`, not rendered: no ROP semantics were read from MS-RDPEGDI for this change, so
  not even OpaqueRect or ScrBlt is drawn. Primary orders count `PrimaryOrder`; switch-surface, offscreen and stream
  bitmap orders `OffscreenOrder`; nine-grid and GDI+ `NineGridOrGdiPlusOrder`; cache and unknown secondary orders
  `CacheOrder` (not a drawing operation, so not in `unrendered_orders`). Frame markers draw nothing and are not counted.
  Consequence: a server that draws with orders produces a stale picture and a non-zero counter.
  The default capabilities advertise no order support, so a default session should not see them.
- Surface Bits with an unknown `codecID` (`SurfaceBitsUnknownCodec`) or `codecID` 0 (`SurfaceBitsUnencoded`:
  MS-RDPBCGR 2.2.9.2.1.1 says the data "can be used without decoding" but does not state its row order or stride).
- EGFX: Wire To Surface 2 and `CAPROGRESSIVE` (`EgfxProgressive`), AVC420/444/444v2 (`EgfxAvc`), planar and alpha
  (`EgfxPlanarOrAlpha`), map to window and scaled output (`EgfxMapWindowOrScaled`), and a command naming a surface or
  cache slot that does not exist (`EgfxUnknownTarget`). NSCodec is not an EGFX codec id (only a ClearCodec subcodec).
- `PaletteAfterDraw`: a palette is global, so a Palette Update should recolour pixels already drawn at 8 bpp; the
  canvas stores converted colours and does not, and says so.
- `PointerNotStored` (cache index of 256 or more, a Cached Pointer naming an empty entry, an XOR depth other than 1, 16,
  24 or 32) and `PointerInvertPixels`.
- No pointer compositing into the canvas, no multi-monitor layout, no offscreen surfaces from orders.

## Verification status

Read for this change: MS-RDPBCGR 2.2.9.2.1 (destination rectangle, exclusive right and bottom, SHOULD be ignored) and
2.2.9.2.1.1 (`bpp`, `codecID`, width and height); 2.2.9.1.1.4.4 (colour pointer: 24 bpp bottom-up XOR, 1 bpp AND, two
octet padding); MS-RDPEGDI 2.2.2.2.1.1.1.8 (`TS_COLOR`); MS-RDPRFX 3.1.8.2.6 (tiles clipped against the region
rectangles) and 2.2.2.1.6; MS-RDPEGFX 2.2.2.4 (solid fill), 2.2.2.5 (surface to surface), 2.2.2.15 (map surface to
output: origin of the surface's top-left corner), 3.3.5.14 (reset: resize the output buffer), 3.3.5.2.

UNVERIFIED rules in the code (each is also in a comment or the module documentation):

1. 15 and 16 bpp channel layout (5-5-5 and 5-6-5 with red in the high bits): taken from the pseudo-code comments only,
   as in `docs/notes/display.md`. 24 and 32 bpp read as little-endian `0x00RRGGBB` (octets B, G, R).
2. Palette entries are red, green, blue (`Framebuffer::palette` documents it).
3. RemoteFX tile and region rectangle coordinates are relative to the Set Surface Bits destination (or, in EGFX, to the
   `destRect` origin). MS-RDPRFX says "screen tile grid" and MS-RDPBCGR does not say; offsetting by the destination is
   the reading that lets a sub-rectangle update land where it was asked to. Pixel values are those of
   `rfx::ycbcr_to_xrgb`, which reproduces the 4.2.4.4 dump to within one (3439 of 4096 exact, `docs/notes/rfx.md`).
4. EGFX pixel octet order for XRGB/ARGB 8888 is B, G, R, X/A (the `RDPGFX_COLOR32` convention; `clearcodec.rs` makes the
   same inference). Alpha is ignored. A reset keeps the existing surfaces and mappings; the specification text read
   says only "resize the Graphics Output Buffer". Mapped surfaces are copied to the canvas when they change, not when
   the output is reset.
5. Pointer masks: AND bits are read most significant bit first; AND 0 means opaque XOR colour; AND 1 with XOR 0 is
   transparent; AND 1 with a non-zero XOR "inverts the screen", which RGBA cannot express, so it is rendered
   transparent and counted. For 32 bpp XOR, a mask with any non-zero alpha octet uses the alpha and ignores the AND
   mask; one with all alpha zero falls back to the AND mask. A new pointer update sets the pointer current.
6. `ClearCodec` state is never reset by this screen (the same open point as `clearcodec.rs`).

Test vectors: MS-RDPEGDI 4.2.2 (RLE, 16 bpp, compared against the `Framebuffer` decoder and an independent 5-6-5
reading), MS-RDPNSC section 4 (stream and bitmap), MS-RDPRFX 4.2.3 (message sequence with a 64 by 64 region), MS-RDPEGDI
4.1.10 (Mem3Blt order). Derived: every other event. No test runs a `Session`; the events are built as `Session` emits
them, and `tests/session_flow.rs` already pins the `Session` side. The mutation check swapped the bottom-up row index
of the pointer converter (`pointer_shapes_are_stored_converted_and_selected` failed) and the 16 bpp channel order
(three tests failed); both reverted.

## Suggested `ROADMAP.md` row

Existing `rdp.screenshot` is "first half framebuffer, second half provenance". Suggested additional rows (grammar
`Status | Obligation | Anchor | Test`):

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | A screen assembles a 32 bpp canvas from Bitmap Updates of any supported depth, created from the Demand Active desktop size, and keeps pixels across a same-size reactivation | MS-RDPBCGR 2.2.9.1.1.3.1.2, 2.2.7.1.2; `screen::Screen::apply_bitmap_update` | `tests/screen.rs::uncompressed_updates_at_every_depth_become_bgra`, `::interleaved_rle_spec_vector_matches_the_framebuffer_decoder`, `::capabilities_create_the_canvas_and_reactivation_resizes_it` |
| [ok] | Surface Commands with NSCodec and RemoteFX payloads are decoded into the canvas at the destination, RemoteFX clipped to its region | MS-RDPBCGR 2.2.9.2.1; MS-RDPRFX 3.1.8.2.6 (origin rule unverified) | `tests/screen.rs::nscodec_surface_bits_land_at_the_destination`, `::remotefx_sequence_is_decoded_and_clipped_to_the_region` |
| [ok] | EGFX surfaces, fills, copies, cache and output mapping compose into the canvas | MS-RDPEGFX 2.2.2.4, 2.2.2.5, 2.2.2.15 | `tests/screen.rs::egfx_surfaces_fill_copy_cache_and_map_to_the_output` |
| [ok] | Content that is not drawn is counted, and a screenshot carries the count | none (design) | `tests/screen.rs::orders_are_counted_as_unrendered_and_the_screenshot_says_so`, `::surface_bits_with_other_codecs_are_counted_not_dropped` |
| [ok] | Hostile sizes and updates are refused without panic and without a partial draw | none (design) | `tests/screen.rs::failing_updates_leave_the_canvas_untouched`, `::desktop_size_bounds`, `::egfx_allocation_is_bounded` |
| [--] | Drawing orders (OpaqueRect, PatBlt, ScrBlt, MemBlt, bitmap cache) are rendered | MS-RDPEGDI 2.2.2.2.1.1 (ROP semantics not read) | none yet |
| [--] | A real server's screen reproduces through the screen assembly | validation, owner decision D4 | none yet |

Pointer store, snapshot and the dynamic channel routing are covered by `::pointer_shapes_are_stored_converted_and_selected`,
`::snapshot_is_untrusted_32bpp_bgra_with_provenance` and `::egfx_messages_arrive_through_the_dynamic_channel_events`.
Check the status markers the matrix grammar actually uses before pasting; the table above follows the wording of the
existing rows, not a parsed grammar.

## `docs/sources.md` lines to add

MS-RDPBCGR 2.2.9.2.1 and 2.2.9.2.1.1 (read); 2.2.9.1.1.4.4 (read); MS-RDPEGDI 2.2.2.2.1.1.1.8 (read); MS-RDPRFX 3.1.8.2.6
and 2.2.2.1.6 (read); MS-RDPEGFX 2.2.2.4, 2.2.2.5, 2.2.2.15, 3.3.5.14, 3.3.5.2 (read). Pixel layouts of 15 and 16 bpp
and the pointer mask bit order: not read, marked unverified.

## `docs/layout.md` and `lib.rs`

`screen` belongs in the Session driver or a new "Assembly" row; `lib.rs` already lists it under Support.
