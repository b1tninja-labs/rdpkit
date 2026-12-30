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
- **Bounds.** Edge at most 32766 (`MAX_DIMENSION`, MS-RDPEGFX 2.2.2.14; it was 16384 before the fifth review), canvas at most 256 MiB, EGFX surfaces together 256 MiB and 1024 of
  them, EGFX cache 64 MiB, pointer cache 256 entries. None of these numbers is from a specification. Errors are
  `Error`, never panics (truncation sweep and garbage in the tests).
- **Dirty rectangle.** One bounding box (`Rect`, exclusive right and bottom) of everything drawn since `take_dirty`.
- **Graphics pipeline channel.** Recognised by its `DYNVC_CREATE_REQ` name, then its reassembled `DvcMessage`s go through
  `Pdu::decode_segmented_with` with a screen-owned `Rdp8Decompressor`. The caller still sends the replies
  (capabilities advertise, frame acknowledge, create response).
- **Surface codec ids** are client-assigned (MS-RDPBCGR 2.2.9.2.1.1, `codecID`), so `set_surface_codec_ids(nscodec,
  remotefx)` names them; the default is NSCodec = 1 (the value MS-RDPBCGR 2.2.7.2.10.1.1 requires, per `caps.rs`) and RemoteFX = 3
  (since the fifth review; the id `CapabilityProfile::with_bitmap_codecs` advertises). `default_capabilities` advertises neither, so a default session never receives Surface Commands.

## Rendered

Bitmap Update (uncompressed, interleaved RLE, planar at 8, 15, 16, 24, 32 bpp); Palette Update for pixels drawn after
it; Set and Stream Surface Bits with NSCodec (`nscodec::decode`, R, G, B, A swapped into the canvas) or RemoteFX
(complete message sequence through `rfx::parse_messages` and `rfx::decode_tileset`); EGFX create, delete, reset, map
surface to output, solid fill, surface to surface, surface to cache, cache to surface, evict, wire to surface 1 with
Uncompressed, ClearCodec and RemoteFX (CAVIDEO). Pointer updates (position, hidden, default, colour, new, large,
cached) into a store of RGBA shapes.

## The driver route (2026-12-03)

`Screen::apply_egfx_client(&EgfxClient)` makes an EGFX session paint the same canvas and dirty rectangle as the Bitmap
Update path. The driver (`src/egfx_client.rs`) is the decoder: it keeps the surfaces, the cache and the progressive tile
state, and copies the mapped surfaces to its output buffer at each end-frame. The screen only copies that buffer.

- **Size.** The canvas is replaced by a cleared one when the output size differs (a `ResetGraphics` to a new size), all of
  it dirty, and the whole output is copied. A same-size reset is a whole-output damage rectangle, so it also repaints the
  whole canvas: pixels drawn by another route before the call are overwritten, which is right when EGFX is the only
  source and wrong if it is mixed with Bitmap Updates *over the same area* (the test draws the bitmap update after the
  call). Nothing in MS-RDPEGFX 3.3.5.14 says what the unmapped output holds; the driver clears it (`egfx-client.md`).
- **Damage.** Each rectangle of `take_damage` (clipped to the output) is extracted and drawn with alpha forced opaque and
  marked dirty; when the damage list covers at least the whole output the output is copied once. The list is taken after
  a resize, and left in the driver when the call fails (`Error::Unsupported` for an output above the canvas bounds).
- **Counts.** `Screen::count_egfx_events(&[egfx_client::Event])` adds `EgfxAvc` for AVC420/444/444v2, `EgfxPlanarOrAlpha`
  for the alpha codec and `EgfxProgressive` for a progressive tile the driver could not turn into pixels. Planar and
  progressive content the driver paints is not counted, so a `Capture` of such a session is complete. The caller passes
  the events it took from the driver; the screen does not take them itself, so the caller's own use of them is not
  disturbed.
- **The own route** (`apply_egfx_message`, `on_event`) decodes the channel with the screen's own surfaces. Planar and alpha
  stay counted as unsupported there (`egfx_wire_to_surface_uncompressed_and_unsupported_codecs` and the robustness sweep); Wire
  To Surface 2 is decoded since 2026-12-04, below. Use one route per session: a screen fed by both has two surface stores.

## Progressive on the own route (2026-12-04)

`Pdu::WireToSurface2` is no longer counted `Unsupported::EgfxProgressive` by `Screen::apply_egfx`. It keeps a
`progressive::Decoder` per `(surface id, codec context id)` (the driver's key), created on first use with the driver's
default limits (`EgfxLimits::default()`: 8 contexts, 512 tile contexts each; a ninth context is `Error::TooLong`), and
paints each tile the decoder applied.

- **One implementation of the clipping.** `egfx_client::progressive_clip` (the regions between a frame begin and end),
  `egfx_client::tile_mask` (which pixels of a tile lie inside them, and what finding out costs) and
  `egfx_client::tile_bgra` (a tile's pixels as B, G, R, 0xFF) are `pub(crate)` and used by both routes, so the two paint
  the same pixels. `rfx.rs` and `progressive.rs` and the tile-to-pixel arithmetic are untouched. Only the write differs
  because the stores differ: `Surface::blit_masked` writes the kept pixels of a tile and returns the clipped tile cut
  down to the kept pixels' bounding box, which is the dirty rectangle the driver reports (`tile_mask`'s `bounds`).
- **State lifetime**, as in the driver: `DeleteEncodingContext` drops that context, `DeleteSurface` and a `CreateSurface`
  over an existing id drop the surface's contexts. `ResetGraphics` keeps them (the driver does too; only a new capability
  confirmation clears them there, and the screen has no such moment).
- **Work.** The cost of a stream is the sum over its applied tiles of 4096 pixels plus one unit per row of every region
  rectangle that touches the tile (the driver's formula), charged to the message budget *before the first tile is written*:
  a stream that does not fit is `Error::TooLong` and draws nothing. The decoder has already advanced its tile state by then
  (the driver does the same when it drops a stream for the budget). The driver drops the stream with an event; the own route
  returns the error, as it does for a fill.
- **Counts.** An unknown surface counts `EgfxUnknownTarget`; a tile with a zero quantisation factor draws nothing and counts
  `EgfxProgressive` (the driver reports it as `Unsupported`); a stream the decoder refuses is the decoder's `Error`.
  `CAPROGRESSIVE` inside Wire To Surface 1 is still counted `EgfxProgressive` (the driver also treats it as unsupported).
- **Verification.** No new specification text: the rules are those the driver already cites (MS-RDPEGFX 2.2.2.2, 2.2.2.3,
  2.2.4.2.1.5, 3.3.5.2, 3.3.5.3). Tests: `client_route::own_progressive::*` in `tests/screen.rs` (a first pass and an upgrade
  of one tile, clipped to a sub-rectangle, give the driver route's canvas and dirty rectangle at each step; the dirty
  rectangle; context isolation, `DeleteEncodingContext`, re-creation and deletion of the surface; unknown surface and a tile
  beyond the surface; the budget) and `tests/progressive.rs::wire_to_surface_2_renders_through_the_screen` (a full-quality tile
  through `apply_egfx`). Mutations, each caught by the test that names it: context not dropped on `DeleteEncodingContext`,
  on `DeleteSurface`, on re-creation; no budget charge; no region clip (three tests); dirty rectangle not cut to the kept
  pixels (two); Wire To Surface 2 ignored (`wire_to_surface_2_renders_through_the_screen`).
- **Verification.** Nothing new from the specification: the copy is plain. Tests: `client_route::*` in `tests/screen.rs`
  (same canvas and same dirty rectangle as the own route for a fill, a surface copy and two mappings; shared canvas with a
  Bitmap Update; resize; progressive clipped on the canvas and not counted; AVC and alpha counted). Mutations caught: no
  resize, no dirty mark, always-whole damage, alpha not forced.

## Not rendered, and how it is reported

`Screen::unsupported()` lists `(Unsupported, count)`; `unrendered_orders()` is the sum of the drawing-order kinds.

- **Drawing orders.** Decoded by `orders`, not rendered: no ROP semantics were read from MS-RDPEGDI for this change, so
  not even OpaqueRect or ScrBlt is drawn. Primary orders count `PrimaryOrder`; switch-surface, offscreen and stream
  bitmap orders `OffscreenOrder`; nine-grid and GDI+ `NineGridOrGdiPlusOrder`; cache and unknown secondary orders
  `CacheOrder` (not a drawing operation, so not in `unrendered_orders`). Frame markers draw nothing and are not counted.
  Consequence: a server that draws with orders produces a stale picture and a non-zero counter.
  The default capabilities advertise no order support, so a default session should not see them.
- Surface Bits with an unknown `codecID` (`SurfaceBitsUnknownCodec`) or `codecID` 0 at a depth other than 32 bpp
  (`SurfaceBitsUnencoded`: the row stride is not stated). At 32 bpp `codecID` 0 is drawn, see "Unencoded surface bits".
- EGFX: `CAPROGRESSIVE` in Wire To Surface 1 and, on the own route, a progressive tile with a zero quantisation factor
  (`EgfxProgressive`; Wire To Surface 2 itself is decoded, see above), AVC420/444/444v2 (`EgfxAvc`), planar and alpha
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
| [ok] | Drawing orders are rendered (see "Drawing orders" below) | MS-RDPEGDI 2.2.2.2.1; T.128 8.16 | `tests/screen_orders.rs` |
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

## Fifth review, findings I1 to I3 and I7 (2026-12-02)

All confirmed by test. None of the numbers below is from a specification.

- **I1, a Bitmap Update's decoded size.** The geometry of every rectangle is validated, and the sum of `width x height` is
  bounded by `UPDATE_CANVAS_FACTOR` (2) times the canvas, *before the first rectangle is decoded*; beyond it the update is
  `Error::TooLong` and nothing is drawn. Each rectangle was already limited to the canvas size, which bounds a compressed
  rectangle that has no `cbUncompressedSize` (its decoded size is `width x height`; the decoder allocates exactly that).
  The decoded pixels are held until the update is drawn (the all-or-nothing rule), so the retained memory is at most
  twice the canvas plus one rectangle in flight. Two canvases, not one, because rectangle widths are padded and a full-screen
  update may legitimately sum to a little over the canvas. Test: `bitmap_update_decoded_size_is_capped_before_decoding` (the
  review's four full-canvas rectangles on 4096 x 4096 in under 4,000 octets, which used to peak at 288 MiB).
- **I2, EGFX work.** One graphics pipeline message (`apply_egfx_message`) or one direct `apply_egfx` call has a budget of
  `EGFX_WORK_FACTOR` (4) times the larger of the canvas and the biggest surface, in pixels touched by solid fills, surface
  copies (one extraction plus one blit per destination point), cache stores and cache copies, each rectangle costing at least
  one. A command that would exceed it is refused as a whole with `Error::TooLong` before it changes anything; the copy of a changed
  region to the output is charged after the fact (the budget may be overdrawn by one surface, and the next command then
  refuses). Allocation has its own allowance per message (the pixel count of the canvas and surface byte caps together), charged
  by `CreateSurface` and `ResetGraphics`; creating a surface raises the fill budget to at least four times its size, so a message
  may create a surface and fill it. A command carries at most `MAX_EGFX_RECTS` (8192) rectangles or destination points. Earlier
  commands of a refused message stay applied, as for any error. Tests: `egfx_solid_fill_work_is_budgeted`,
  `egfx_rectangle_count_is_capped_even_when_each_is_cheap`, `egfx_copies_are_budgeted_and_refused_whole`,
  `egfx_message_budget_spans_its_commands_and_surface_creation_is_budgeted`.
- **I3, 32-bit arithmetic.** `w x h x 4` goes through a checked helper in `Surface::new`, `blit`, `extract`, the size check, the
  Create Surface byte cap, the bitmap-update allocation and the pointer conversion; the 64-bit tests cannot overflow, but
  `desktop_sizes_up_to_the_egfx_maximum_are_accepted_within_the_byte_cap` runs the products at 32766 x 32766 through the
  checked path. Not run on a 32-bit target.
- **I7, limits and defaults.** `MAX_DIMENSION` is now 32766, the maximum of MS-RDPEGFX 2.2.2.14 (read); the byte caps still
  bound the allocation (a 32766 x 32766 canvas is refused, 32766 x 2048 is the tallest canvas of that width that fits 256 MiB).
  `apply_pointer` checks the dimensions itself: Color and New Pointer at most `update::MAX_POINTER_DIM` (96), Large Pointer at
  most `update::MAX_LARGE_POINTER_DIM` (384), the values `update.rs` read from MS-RDPBCGR, as `Error::Invalid` before the masks are
  converted (the review's 65535 x 256 1-bpp pointer would otherwise store 63 MiB). `Screen::new` now expects RemoteFX under codec
  id 3 (`DEFAULT_RFX_CODEC_ID`, shared with `caps::CODEC_ID_REMOTEFX`, which is the id
  `CapabilityProfile::with_bitmap_codecs` advertises) and NSCodec under 1 (`DEFAULT_NSCODEC_ID`), so the documented defaults line
  up; `screen.rs` imports the constants from `caps`, not from `session`. Existing assertion changed:
  `surface_bits_with_other_codecs_are_counted_not_dropped` called an id of 3 "unknown because RemoteFX was not configured"; it
  now calls `set_surface_codec_ids(Some(1), None)` first, and `default_codec_ids_agree_with_the_capability_profile` asserts the
  new default. Tests: `desktop_sizes_up_to_the_egfx_maximum_are_accepted_within_the_byte_cap`,
  `pointer_dimensions_are_limited_before_conversion`.
- Mutation done once for each cap (budget comparison, rectangle cap, pointer limit): the test that names it failed; reverted.

## Drawing orders

`Screen::apply_orders` paints DstBlt, PatBlt, OpaqueRect, ScrBlt, MemBlt, Mem3Blt, MultiDstBlt, MultiPatBlt,
MultiOpaqueRect, MultiScrBlt and SaveBitmap, and keeps what they need from the Cache Bitmap (1 to 3), Cache Color Table,
Cache Brush (1 bpp), Create Offscreen Bitmap and Switch Surface orders. Everything else is counted in
`Screen::unsupported`, and so is an order that names a missing entry or surface. A block that reaches past its source is
painted as far as the source goes and counted.

Stated by the specifications and followed as written:

- ROP3: the index is applied bit by bit to destination, pattern and source. Bit replication commutes with a bitwise
  operation, so the expanded 32 bpp canvas gives the same result as the 15 or 16 bpp pixels for pixel operands.
- All rectangles are inclusive (T.128 clause 5), so bounds include their right and bottom edges.
- Mono pattern: `BrushHatch` is the bottom row, `BrushExtra` goes upwards, column 0 is the most significant bit (the
  worked 45-degree example of MS-RDPEGDI 2.2.2.2.1.1.2.3 fixes it). One bits take the background colour and zero bits
  the foreground colour (T.128 8.16.22.1); the pattern's top left pixel is at the brush origin (8.16.22.2).
- Save and restore are a last-in first-out stack (T.128 8.16.17): a save at a position drops what was at or beyond it.
  The saved rectangles hold at most 480 by 480 pixels.
- ScrBlt reads the primary surface whatever the current drawing surface is.

Readings and choices, none of them checked against a server's picture:

1. `nYSrc` of MemBlt and Mem3Blt. MS-RDPEGDI gives `ActualYSrc = (SourceBitmapHeight - nHeight) - nYSrc` and does not
   say from which edge `ActualYSrc` counts. It is read as a row counted from the bottom, the order the cached data is
   stored in, so the top row of the block is `nYSrc` rows below the top of the bitmap. The tool renderer of the live run
   in `docs/notes/live-pixels.md` used `nYSrc` that way and matched. The other reading differs only when the block is
   shorter than the bitmap and `2 * nYSrc + nHeight` is not the bitmap's height.
2. The colour of a `TS_COLOR` at 15 and 16 bpp is taken as 8-bit red, green and blue and is not reduced to the session
   depth, so a filled colour may differ in the low bits from what the server holds, and a later raster operation on it
   carries that difference.
3. The rectangles of a Multi order are cut to the order's own rectangle and the bounds. MultiScrBlt is one screen copy:
   every rectangle reads the screen as it was before the order.
4. In a palettized session only `0x00`, `0xCC`, `0xF0` and `0xFF` are executed, `0x00` and `0xFF` as palette entries 0
   and 255.
5. A null brush paints nothing where the code reads the pattern.
6. The caches survive a Deactivate All; the current surface returns to the screen and the Save Bitmap is emptied.
7. A new offscreen surface is opaque black.

Not painted, and why: the pixels a line, polygon or ellipse covers are not stated; the hatched patterns exist only as
figures at a scale that does not give the 8 by 8 tile (rendered and looked at); the pixel order of colour brushes is not
stated; the layout of unencoded Cache Bitmap 3 data is not stated; NineGrid, GDI+ and stream bitmap orders are
not built (the glyph orders are, see "Glyph orders").

Bounds: `OrderLimits` (defaults 64 MiB of bitmap cache and 32 MiB of offscreen surfaces), `ORDER_WORK_FACTOR` and
`MIN_ORDER_WORK` for the pixels one call may touch. The session advertises no offscreen or brush cache capability, so a
server sends those orders only to a caller that advertises them.

## Glyph orders (2026-12-16)

`src/screen/glyph.rs`; tests `tests/screen_glyph.rs`. GlyphIndex, FastIndex and FastGlyph are painted, and Cache Glyph
revisions 1 and 2 and the FastGlyph glyph data fill the glyph caches (MS-RDPEGDI 2.2.2.2.1.1.2.13 to 2.2.2.2.1.1.2.15,
2.2.2.2.1.2.5.1, 2.2.2.2.1.2.6.1, 3.1.1.1.2, 3.2.5.1.1.1.13 to 3.2.5.1.1.1.15, 3.2.5.1.2.1.4, the dumps 4.1.13.1,
4.1.13.2, 4.1.14.1, 4.1.15 and the bitmap 4.6.1). Stated by the text and used as stated: cache ids 0 to 9, one fragment
cache of 256 entries, `BackColor` is the text colour and `ForeColor` the opaque rectangle's colour, a redundant opaque
rectangle (GlyphIndex) is not filled, the brush fields are ignored (a solid brush is mandatory), a delta byte follows an
index only when `ulCharInc` is 0 and `SO_CHAR_INC_EQUAL_BM_BASE` is clear, a delta above 127 is `0x80` and a
little-endian 16-bit distance, `ADD` ends the field with a fragment index and a size that does not count those three
octets, and a FastGlyph with a one-octet `VariableBytes` names a cached glyph while a longer one carries the glyph and
is stored once drawn.

Chosen readings, not checked against a server's picture (each is a CHOSEN comment in the code):

1. A set bit of the 1 bpp bitmap takes the text colour; a clear bit leaves the pixel alone. The text gives the bitmap
   and never says what a bit means. The most significant bit of an octet is the left pixel (the "h" of 4.1.15 lists
   `0x80` as `X.....`).
2. The glyph's top left pixel is the glyph origin plus the glyph's own `(x, y)`. The wording of 2.2.2.2.1.2.5.1 is
   literally the inverse: it says `(x, y)` is the origin of the character within the bitmap whose top left is `(0, 0)`,
   which would put the bitmap's top left at the order's origin minus `(x, y)`. The examples contradict that reading: they
   give `y` as minus the height (the "d" of 4.6.1 is 9 high with origin `(0, -9)`; the "h" of 4.1.15 has `y` -10 and is
   10 high), and the glyph then sits on the baseline only if top left = origin plus `(x, y)`, which is the reading
   chosen (the 4.1.15 pixel numbers match it).
3. The opaque rectangle's right and bottom edges are exclusive (a GDI `RECTL`). The text names four coordinates and
   gives no edge rule; T.128 rectangles are inclusive but this field is not a T.128 one. The order's bounds stay
   inclusive and clip both the rectangle and the glyphs. The text background rectangle (`BkLeft`...) is used only to
   resolve the absent values; it is neither filled nor a clip.
4. The delta (or the fixed pitch) moves the position before its glyph is placed. The text says the delta is the distance
   between two consecutive glyphs; every dump (4.1.13.1, 4.1.13.2, 4.1.14.1) starts with a delta of 0, which fits only a
   delta that precedes its glyph. A fixed pitch moves before every item but the first.
5. `SO_VERTICAL` moves along the y axis, otherwise along x, and `SO_REVERSED` negates the distance (the text names the
   directions and not how a delta applies to them). `SO_FLAG_DEFAULT_PLACEMENT` and the other accelerator flags are not
   read.
6. A fragment is the `size` octets of the field before the `ADD` byte. `USE` applies its own delta (or pitch) to reach
   the beginning of the fragment and walks the stored octets from there. The stored fragment's first delta was the
   distance from whatever preceded it when it was added (0 in every dump, which is the start of the order); the text is
   silent on it, so it is read and not applied on replay (chosen; a fragment added mid-order starts at its `USE`). With
   delta bytes the position then returns to the beginning of the fragment, because the text measures the delta of the
   next fragment or glyph from the beginning of the previous one ("from the beginning of the first fragment to the
   beginning of the next", 2.2.2.2.1.1.2.13; the first revision of this code left the position on the last glyph of the
   fragment, which the text contradicts). With a fixed pitch there is no such distance and the text gives none: the
   position stays on the last glyph of the fragment and the next item is one pitch on (chosen). An empty fragment (`ADD`
   with size 0) is still an item: the walk is no longer at its first. Fragments may use fragments to a depth of 4, which
   the text does not bound.
7. The glyph caches share the bitmap cache's byte budget of `OrderLimits` (an entry costs its octets and 64).

Bounds on a walk: the fragment cache lets an order name a fragment that names fragments, so a few 255-octet orders could
expand to billions of placements (83 uses of 83 uses of 83 uses of 83 uses of a 126-glyph fragment). Nothing is collected:
each glyph is drawn as the walk meets it, and every placement (drawn, clipped away or missing) is charged at least one
pixel of the call's work budget, so an order that runs the budget out is counted and stops there. The number of `USE`
operations one order may expand is also capped (16384), which bounds the time of a walk of empty fragments. Neither
number is from the text.

Counted, not drawn: `ulCharInc` 0 with `SO_CHAR_INC_EQUAL_BM_BASE` set has no delta bytes and no stated advance, so
every glyph after the first is counted (the first is drawn); a glyph or fragment the order names and the screen does not
hold; an `ADD` that is not last or whose size is larger than the octets before it; a FastIndex whose opaque rectangle
flags leave the top or bottom without a value (only 0x0F and 0x0D are defined); a cache id above 9 (the text requires 0 to 9 and says nothing about what a client does with the rest of such an order; the
opaque rectangle is still filled, which is left as it was and stays open with the rung 2 comparison). The order is
counted as `PrimaryOrder` (the rest of it is still painted); a Cache Glyph entry that does not fit is `CacheOrder`.
The cache capability (`GlyphCache` of MS-RDPBCGR 2.2.7.1.8) is not consulted, so an index past the negotiated size is
stored all the same. Nothing else on this screen's picture of a glyph (anti-aliasing, a font's sub-pixel placement) is
modelled: the 1 bpp bitmap is all the protocol carries.

## Unencoded surface bits (2026-12-29)

MS-RDPBCGR 2.2.9.2.1.1 says that with `codecID` 0 the data is not encoded and needs no decoding; it states no pixel
order, row order or stride. Chosen reading, at 32 bpp only: `width x height x 4` octets, B, G, R and one unused octet a
pixel, the bottom row first, as an uncompressed Bitmap Update is laid out (2.2.9.1.1.3.1.2.2). A length other than that
is an error. A scratch client with this reading showed a Weston desktop the right way up (the `hypervkit` vGPU run,
2026-12-29, reported by that session; this code has not been run against it). No Windows server has been seen to send
`codecID` 0, so the reading is unverified against Windows. Other depths stay counted as `SurfaceBitsUnencoded`.
