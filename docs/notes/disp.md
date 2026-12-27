# Notes: row `rdp.disp`

MS-RDPEDISP (display control virtual channel extension) read through `openspecs_read`. No specification text is held here.

| Source | Status | Facts confirmed |
| --- | --- | --- |
| 2.1 | read | Dynamic channel, name `Microsoft::Windows::RDS::DisplayControl` (null-terminated ANSI on the wire; the constant omits the NUL). Framing is MS-RDPEDYC. |
| 2.2.1.1 | read | Header: `Type` u32, `Length` u32 counting the 8 header bytes. Types: caps 5, monitor layout 2. |
| 2.2.2.1 | read | Caps PDU: header, `MaxNumMonitors`, `MaxMonitorAreaFactorA`, `MaxMonitorAreaFactorB` (all u32); area limit is the product of the three. 20 bytes. |
| 2.2.2.2 | read | Layout PDU: header, `MonitorLayoutSize` (MUST be 40), `NumMonitors`, then the monitors. Whole layout every time. Area MUST NOT exceed the caps limit. |
| 2.2.2.2.1 | read | Ten u32 fields, `Left`/`Top` signed. Width 200..=8192 and not odd; height 200..=8192. Physical size, orientation, scale factors: "MUST be ignored" when out of range. Primary flag 0x1; primary is (0, 0). |
| 1.3 | read | The messages are strictly sequential: after the channel is opened the server sends its capabilities, to which the client must adhere in the layout it sends. |
| 3.1.5.1 | read | The capabilities PDU is populated as 2.2.2.1 describes; no further rule. |
| 3.1.5.2 | read | Server applies a layout (SHOULD) only if fields valid, no overlap, each monitor adjacent to another (a single point counts). |
| 3.2.1.1, 3.2.1.2, 3.2.1.3, 3.2.5.1, 3.2.5.2 | read | Client stores the three caps fields; layout area must not exceed their product. |
| 1.7, 3.1.3, 4, 5.1 | read | Each is "None". Section 4 has no examples, so there are no specification vectors. |
| 1.x other, 3.1.1, 3.1.2, 3.1.4, 3.1.6, 3.1.7, 3.2.2-3.2.4, 3.2.6, 3.2.7, 5.2, 6, 7, 8 | not read | Not needed for the layouts (6 holds only product notes). |

## Decisions

- All vectors in `tests/disp.rs` are DERIVED from the field tables.
- Decode takes exactly one message: trailing bytes after `Length` are `Invalid`, fewer are `Truncated`.
- Out-of-range physical size, orientation and scale factors are decoded as received, not rejected (the specification says ignore); `Monitor::physical_size`, `orientation` and `scale_factors` return `None` for them.
- Width/height range, odd width, `MonitorLayoutSize`, count/length agreement, primary at (0, 0) are enforced on decode and encode.
- Overlap, adjacency, count and area limits are explicit calls (`check_geometry`, `CapsPdu::check_layout`), not run by decode: they depend on state (caps) or are only a server SHOULD.
- `NumMonitors` is checked against `Length` before the vector is built.

## Unverified (decisions the text does not settle)

- Whether more than one primary monitor is invalid: 2.2.2.2.1 says "the" primary; the code refuses two.
- Whether exactly one primary is required: not stated; a layout with none is accepted.
- Whether `NumMonitors` of zero is valid: accepted.
- Whether the layout "area" in 2.2.2.2 and 3.2.5.2 is the sum of monitor areas or a bounding box: the sum is used.
- Whether `Flags` bits other than 0x1 must be zero: carried as received.
- Whether the `Height` rule has an even-value requirement: only `Width` says "not odd".

## Inconsistencies in the specification

1. `Width` must be even; `Height` has no such rule although the field descriptions are otherwise parallel.
2. The `MAY`-less "MUST be ignored" fields use "percent" for scale factors without stating the unit of the stored value; the code treats 100 as 100 percent.

## Suggested ROADMAP rows

Grammar `Status | Obligation | Anchor | Test`; the anchors name the sections above.

```
| [ok] | rdp.disp.caps: DISPLAYCONTROL_HEADER and CAPS_PDU encode and decode, max area | MS-RDPEDISP 2.2.1.1, 2.2.2.1 | tests/disp.rs::caps_roundtrip_and_bytes |
| [ok] | rdp.disp.layout: MONITOR_LAYOUT_PDU with monitors, derived vectors | MS-RDPEDISP 2.2.2.2, 2.2.2.2.1 | tests/disp.rs::layout_two_monitors_negative_left |
| [ok] | rdp.disp.validity: width/height/odd/primary rules enforced both ways | MS-RDPEDISP 2.2.2.2.1 | tests/disp.rs::dimension_limits_enforced_both_ways |
| [ok] | rdp.disp.bounds: truncation and hostile NumMonitors rejected before allocation | MS-RDPEDISP 2.2.1.1, 2.2.2.2 | tests/disp.rs::huge_monitor_count_is_rejected_without_allocating |
| [ok] | rdp.disp.limits: layout count and area against the caps; overlap and adjacency | MS-RDPEDISP 3.1.5.2, 3.2.5.2 | tests/disp.rs::check_layout_against_caps |
```

Check the exact row-identity rule in `ROADMAP.md` before adding; the ids above follow `rdp.<module>.<topic>`.

## Figures pass (2026-12-02): nothing changed

Where looked: `openspecs_read` still serves the old pages, so the pinned PDF `[MS-RDPEDISP].pdf` (v20240423, member of `D:\reference\msos\zips\windows.zip`) was read with `pdftotext -layout`; its one image (page 6) is a sequence chart, server caps PDU then client layout PDUs, nothing about validity. The bit diagrams are text tables identical to what was read. Re-read 2.2.2.2 and 2.2.2.2.1: "the primary display monitor" and "the upper-left corner of the primary monitor is always (0, 0)", `NumMonitors` bounded above only by `MaxNumMonitors`, "area" of the layout compared with the product of the three caps fields with no definition of how the area is computed. Primary-monitor count rules, `NumMonitors` of zero and the meaning of area are therefore all still undecided by the sources; behaviour unchanged and every Unverified item above stays open.