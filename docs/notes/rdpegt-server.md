# Notes: geometry tracking, server side (`src/rdpegt_server.rs`, `tests/rdpegt_server.rs`)

Rows `Geometry tracking server, ...` in `ROADMAP.md`. Read on 2026-12-04 through `openspecs_read` (MS-RDPEGT). The PDU
is that of `rdpegt` (`rdpegt.md`); this file records the sender and its model. No specification text is held here.

## What was read

| Source | Status | Facts taken |
| --- | --- | --- |
| 1.3, 1.5 | read | The server sends geometry (a list of rectangles) with an identifier; the protocol is message based, no fragmentation, no loss; the visible regions of all geometries are assumed not to overlap |
| 2.2.1.1 | read | Every field of the message again: `MappingId` unique across the server's active mappings (a repeated id updates), `TopLevelId` the window handle in window tracking and zero otherwise, rectangles relative to the tracked rectangle, an `RGNDATA` with no rectangle or none inside `rcBound` MUST be ignored |
| 3.1.1, 3.1.2, 3.1.3 | read | Window tracking, arbitrary region (the tracked rectangle is the width and height, the top-level rectangle controls the position), clear (intent to send no more updates for the id) |
| 3.1.4, 3.1.6, 3.1.7, 3.1.8.1 | read | No abstract data model; no initialization (each message is self-contained); no higher-layer events; validate length, timing and content |
| 3.3.1, 3.3.3, 3.3.4, 3.3.5, 3.3.7 | read | Server details defer to 3.1 or are "None" |
| 4.1, 4.1.1, 4.2 | read | The dumps, which the server's octets must equal |

## Which rules the text states and which are chosen

| Rule | Source |
| --- | --- |
| The server's octets for an update and a clear equal the dumps of 4.1 and 4.2 (121 and 73 octets, `cbGeometryData` one below, the `Reserved` octet written) | stated by the dumps; the length reading is `rdpegt.md` |
| `rcBound` is the tracked rectangle's extent from the origin (width and height of the tracked rectangle) | read from 4.1.1 (0, 0, 480, 244 for a tracked rectangle of 480 by 244); other windows' values are the reading |
| The mapping id is the caller's; an id in use is an update; `new_mapping_id` gives the lowest unused one | chosen (the uniqueness duty is stated) |
| A window update needs a non-zero `TopLevelId`; a region update sends zero and a tracked rectangle from the origin | stated for the field values (2.2.1.1); refusing a zero handle is chosen |
| Visible rectangles must be non-empty, inside the tracked rectangle and not overlap each other | chosen from 1.5 and 2.2.1.1 |
| A region the client MUST ignore (no visible rectangle) is refused instead of sent | chosen |
| A clear is sent only for a mapping the server tracks | chosen (an unknown id would only be ignored, 3.1.3) |
| Nothing is sent while the channel is not open; closing the channel drops every mapping on both ends | chosen (the client drops them, `rdpegt.md`) |
| Anything the client sends is ignored with an event | stated (3.2.5 "None": the client has no message) |
| The bounds of `GeometryServerLimits` (mappings 1024, rectangles 4096, queue 256, events 256) | chosen |

## What stays unverified

- Everything chosen above is unconfirmed against a real Windows client; no capture exists (row `Geometry tracking server
  against a real client`, ignored stub `rdpegt_server::live_client_exchange`).
- Overlap between different mappings, and the relation of the tracked rectangle, the top-level rectangle and the visible
  region on screen (Figures 1 and 2), are not modelled: the figures are images and were not read.
- Which window a `TopLevelId` names and how it joins the windowing orders of MS-RDPERP is not examined.
