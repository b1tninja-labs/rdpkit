# Notes: row `rdp.orders` (MS-RDPEGDI drawing orders)

Read through `openspecs_read` on 2026-12-02. No specification text is held here; facts are listed by reference. Code: `src/orders.rs`, tests: `tests/orders.rs`. Decode only; there is no encoder.

| Section | Status | Facts taken |
| --- | --- | --- |
| MS-RDPEGDI 2.2.2.1, 2.2.2.2 (slow-path and fast-path Orders Update) | read | Slow path: `updateType` 0, pad, `numberOrders`, pad, then orders (caller strips the Share Data Header). Fast path: `numberOrders` then orders (caller strips header and size). |
| 2.2.2.2.1 (`DRAWING_ORDER`) | read | Class from the low two control bits: 01 primary, 11 secondary, 10 alternate secondary. |
| 2.2.2.2.1.1.2 (primary header) | read | Control flags, `orderType` only with `TS_TYPE_CHANGE`, field-flag octets `ceil((n + 1) / 8)` LE with the top 1 to 3 octets droppable via the 2-bit zero count, bounds description byte (absolute 2 octets or delta 1 octet per component, delta wins), initial type PatBlt, initial bounds and fields zero. |
| 2.2.2.2.1.1.1.1 to .5, .8 (Coord, VARIABLE1/2, delta points, delta rectangles, `TS_COLOR`) | read | 15-bit and 7-bit packed signed values (sign extension checked against the examples). |
| 2.2.2.2.1.1.1.6, .7, .9 (ROP2, ROP3 index, fill mode) | not read | Kept as raw octets. |
| 2.2.2.2.1.1.2.1 to .22 (all 22 primary orders) and 4.1.1 to 4.1.22 | read | Field lists, field counts and every annotated dump. |
| 2.2.2.2.1.2.1.1 to .4, .2 to .8 (secondary header, varints, Cache Bitmap 1/2/3, Color Table, Glyph 1/2, Brush) and 4.2.1 to 4.2.6 | read | See below. 4.2.7 (Cache Bitmap 3 example), 2.2.2.2.1.2.7.1 (compressed colour brush) not read. |
| 2.2.2.2.1.3.1.1, .2, .3, .4, .5, .6.x, .7 (alternate secondary) and 4.3.1, 4.3.2 | read | 4.3.3 to 4.3.11 not read: those orders have no spec vector here. |
| 3.2.1.1, 3.2.5.1.1.1 (history, processing) | read | History = last type, current bounds, last value of every field per type. |
| Order Capability Set negotiation numbers, MS-RDPBCGR 2.2.9.2.1.1 (Extended Bitmap Data), MS-EMFPLUS, MS-RDPERP, MS-RDPEDC | not read | Rev3 bitmap data and EMF+ records are opaque; windowing and composition orders return `Unsupported`. |

## Decisions

- `OrderDecoder` holds per-type history; after any error the stream is desynchronised and the decoder must be dropped.
- Delta rectangles: left and top accumulate, width and height are absolute (4.1.2, 4.1.4, 4.1.6, 4.1.8 show this). A zero-flagged width or height keeps the previous rectangle's value: inferred from the page's wording, no example exercises it.
- Field-flag bits at or above the field count are ignored (lenient).
- Cache Glyph Revision 1: Unicode string presence is decided by the octets left, because of the flag conflict below.
- `GlyphIndex` background and opaque rectangles are plain 16-bit fields (4.1.13.1 shows `BkRight` as two octets under `TS_DELTA_COORDINATES`); `FastIndex` and `FastGlyph` use Coord fields (4.1.14.2).
- Counts are bounded before allocating: order count against remaining octets, delta rectangles at 45, secondary lengths and glyph, index and block sizes against remaining data.

## Second pass: the short dumps

The field pages state `Maximum encoded field length`: ScrBlt 13 (2.2.2.2.1.1.2.7), OpaqueRect 11 (.5), DrawNineGrid 10 (.21). ScrBlt's 13 is four Coords, the one-octet `bRop` and two Coords, and DrawNineGrid's 10 is four Coords and the two-octet `bitmapId`; the 4.1.22 dump shows `bitmapId` as `a4 00`. So the last octet of the 4.1.7 and 4.1.21 dumps is lost by the dump (both lack a trailing 00 high octet; the 4.1.7 annotation itself prints "8e 00"), not a field the decoder misses. Test `field_lengths_match_the_stated_maximum_encoded_length`. 4.1.5 is different: three colour octets follow the dimensions although flags 0x3c select four fields; a flags octet of 0x7c would explain all of it, but the page cannot say whether the flags or the data is wrong, so the decoder follows the flags and the existing test keeps that. ROP2/ROP3/FillMode pages, 4.2.7 and 4.3.3 to 4.3.11 were not read in this pass (stopped on request); no typed enumerations were added.

## Inconsistencies in the page (code follows the octets and the field lists)

- 4.1.5 OpaqueRect: flags 0x3c select width, height, red, green only, yet the annotation lists blue and red 0x74 where the dump has 0x73; the dump has one leftover octet (flags 0x7c would fit).
- 4.1.7 ScrBlt dump lacks the last octet of `nYSrc` ("8e 00" in the annotation). 4.1.21 DrawNineGrid dump has a one-octet `bitmapId` where the field is two octets. Both dumps decode as `Truncated` as printed.
- 4.1.21: left bound printed 0x0393 for octets 39 03 (0x0339); bottom printed 0x9b for 0x11e + 0x7d (0x19b); "-131" for 0x7d. 4.1.22: top printed 0xfec7 for 7c fe (-388).
- 4.1.9, 4.1.10, 4.1.15 annotations: control byte printed as 0x19 or with 0x80 for 0x49 / 0x0d; order type names "..._R2_ORDER". 4.1.10 dump runs on past the order. 4.1.20: bounds flags b0 printed "0x29", `BrushStyle` 0x02 called BMF_4BPP (it is `BS_HATCHED`). 4.1.15 lists the glyph padding twice.
- Cache Glyph Revision 1: the field page says `CG_GLYPH_UNICODE_PRESENT` is 0x0100; the example (4.2.4) uses extraFlags 0x0010.
- 4.2.3: the colour table annotation labels the columns R, G, B; `TS_COLOR_QUAD` is blue, green, red (index 1 is 00 00 80, red 0x80).
- 2.2.2.1: the diagram rows do not add up to the stated 18-octet Share Data Header. 2.2.2.2.1.3.1.1: `TS_ALTSEC_GDIP_CACHE_FIRST` is described as "Draw GDI+ First". Cache Bitmap Rev2 bit fields are taken low-bit-first (checked by 4.2.2).
- Vector status: spec vectors are verbatim except where a test says DERIVED (history priming for orders whose annotation quotes earlier state; filler data in the Cache Bitmap 2 and Color Table orders; all stream bitmap, NineGrid bitmap, GDI+ and frame marker vectors).

## Not built

- Encoder (stateful primary encoding, secondary and alternate secondary writing).
- Order Capability Set negotiation index mapping, and checking an order against the negotiated set.
- Windowing (MS-RDPERP) and desktop composition (MS-RDPEDC) alternate secondary orders; unknown primary types (`Unsupported`).
- Interpretation of opaque data: bitmap streams and Rev3 extended bitmap data, compressed colour brushes, EMF+ records, glyph `VariableBytes` ADD/USE programs of `GlyphIndex`/`FastIndex`.
- Validation of cache ids, indices and field values against capabilities; ROP and fill-mode enumerations.
- Section 4.2.7, 4.3.3 to 4.3.11, 4.4 to 4.6 vectors; 3.x server-side construction rules.
