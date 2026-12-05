# Notes: geometry tracking (`src/rdpegt.rs`)

Rows `Geometry tracking PDU`, `Geometry tracking client store` and `Geometry tracking against a live server` in
`ROADMAP.md`. Read on 2026-12-04 through `openspecs_read` (MS-RDPEGT; in the store, change table: Windows Server 2025 added
to Appendix A). The owner's direction of 2026-12-04 put every redirection channel in scope. No specification text is
held here.

## What was read

| Source | Status | Facts confirmed |
| --- | --- | --- |
| MS-RDPEGT 1.3, 1.4, 1.7, 2.1 | read | Server sends geometry (a list of rectangles) to the client; dynamic channel `Microsoft::Windows::RDS::Geometry::v08.01`; no negotiation beyond opening the channel; reliable, ordered |
| 2.2.1.1 | read | The one message, `MAPPED_GEOMETRY_PACKET`: 18 fields then `pGeometryBuffer` and one `Reserved` octet; `Version` 1, `Flags` 0, `GeometryType` 2, `UpdateType` 1 or 2, the `RGNDATA` rules (ignored when `nCount` is zero or nothing intersects `rcBound`; `rcBound` ignored outside window tracking) |
| 3.1, 3.1.1, 3.1.2, 3.1.3, 3.1.4 | read | Update for a window, update for an arbitrary region, clear (delete all geometry for the id, ignore an unknown id); no abstract data model |
| 3.1.8.1, 3.2.3, 3.2.5 | read | Validate length, timing and content; no initialization; no client message handling is specified ("None") |
| 4.1, 4.1.1, 4.2 | read | The dumps used as vectors in `tests/rdpegt.rs`: a 480x244 update with its `RGNDATA` and a clear |
| 1.1, 1.2, 1.5, 1.6, 1.8, 1.9, 3.1.5 to 3.1.7, 3.1.9, 3.1.10, 3.2.1, 3.2.2, 3.2.4, 3.2.6, 3.2.7, 3.3, 5, 6; Figures 1 and 2 | not read | Figures are images; the tracked-rectangle geometry in desktop coordinates is therefore not derived |

## Which rules the text states and which are chosen

| Rule | Source |
| --- | --- |
| One message type; update creates a mapping or replaces the geometry of a known `MappingId`; clear deletes it and an unknown id is ignored | stated (2.2.1.1, 3.1.3) |
| `Version` must be 1, `Flags` 0, `GeometryType` 2 on an update; a violation is an invalid message | stated as MUST (2.2.1.1); refusing on decode is chosen (3.1.8.1 asks for content validation) |
| A clear checks only `MappingId`, `Version` and `cbGeometryData` | stated (2.2.1.1) |
| `cbGeometryData` is the length of the message | stated, but both dumps count one octet less than they hold (120 for 121, 72 for 73); the decoder accepts both lengths and the encoder writes the `Reserved` octet |
| The `RGNDATA` is a 32-octet header (`dwSize` 32, `iType` 1, `nCount`, `nRgnSize`, `rcBound`) and `nCount` rectangles | the field names and values are the 4.1.1 example; the GDI structure document is not in the store; `nRgnSize` is not checked (the example writes 0 with one rectangle) |
| An `RGNDATA` with octets after the last rectangle is invalid | chosen |
| An ignorable region (zero rectangles, or none intersecting `rcBound`) is reported by `Region::is_ignorable` and the store keeps the update as sent | stated that it "MUST be ignored"; what a client then displays (the whole tracked rectangle is the reading) is unverified |
| A clear (or the channel closing) removes the mapping; closing a channel drops the mappings that channel sent (several channels may be open, up to 16, each mapping owned by the channel that last updated it) | the clear is stated (3.1.3); dropping on close, the ownership and the bound are chosen; the concurrent channels were seen on Windows Server 2025 (`live-dvc2.md`) |
| An invalid message is dropped with an event; sixteen of them close the channel | chosen |
| Bounds: 4096 rectangles per region, 1024 mappings (a new id beyond the bound is rejected, a known id is still replaced), 256 events | chosen |
| The client sends nothing | stated ("None", 3.2.5) |

## Where the specification disagrees with itself

The 4.1 annotation of `TopLevelTop` spells the octets `71000000` and `TopLevelBottom` `CA010000`, while the raw dump holds
`72000000` and `CA020000`; the values it gives (114 and 714) are those of the raw dump, which the test uses. The
annotated hex of those two fields (and its "0x71 = 114", since 0x71 is 113) is the typo.

## What stays unverified

- Everything chosen above is unconfirmed against a real Windows server; no capture exists (row `Geometry tracking against
  a live server`, ignored stub `rdpegt::live_server_exchange`).
- The relation of the tracked rectangle, the top-level rectangle and the visible region (Figures 1 and 2) was not read; the
  crate carries the fields and does not combine them.
- Which window the `TopLevelId` names, and how it joins the windowing orders of MS-RDPERP, is not examined.
