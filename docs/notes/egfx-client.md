# Notes: the graphics pipeline client driver (`src/egfx_client.rs`)

Rows `EGFX client driver, ...` in `ROADMAP.md`. Read on 2026-12-03 through `openspecs_read`: MS-RDPEGFX 2.2.2.13,
2.2.2.19, 2.2.3.1 to 2.2.3.6, 2.2.3.10, 3.2.5.12, 3.2.5.13, 3.2.5.18, 3.2.5.19, 3.3.1.4, 3.3.1.14, 3.3.3, 3.3.5.1 to
3.3.5.15, 3.3.5.18, 3.3.5.19. Read in the second pass (2026-12-03): MS-RDPEGFX 2.2.2.1, 2.2.2.16, 2.2.2.16.1, 2.2.2.17, 2.2.2.20 to 2.2.2.22, 3.3.1.5, 3.3.1.15,
3.3.5.16, 3.3.5.17, 3.3.5.19 (the re-advertise paragraph), 3.3.5.20 to 3.3.5.23. Not read: 5.1. No specification text is held here.

## Which rules the text states and which are chosen

| Rule | Source |
| --- | --- |
| An acknowledgement follows every end-frame unless the client opted out | stated (2.2.2.13, 3.3.5.12) |
| `frameId` of the acknowledgement is the end-frame's | stated (3.3.5.13 says "most recently processed logical frame"; the end-frame's id is the reading used) |
| The mapped surfaces are copied to the output buffer, then the acknowledgement is sent | stated (3.3.5.12) |
| `queueDepth` is 0 (unavailable), a byte count of unprocessed buffered data, or 0xFFFFFFFF (stop acknowledging); opting back in is an acknowledgement after an end-frame | stated (2.2.2.13) |
| Which of those the client sends, and what "buffered bytes" means for a driver that gets whole messages | chosen: `QueueDepthPolicy`; `PendingBytes` is the octets of the decompressed message left after the end-frame |
| After a suspend acknowledgement none is sent until the policy changes | chosen (follows the opt-out wording) |
| `totalFramesDecoded` | chosen: frames with every command applied, wrapping at 2^32; "decoded by the client since the connection was initiated" is all the text says |
| A frame holding an unapplied command is acknowledged and flagged `complete: false` | chosen (`with_ack_undecoded`, default true, because a server never acknowledged stalls) |
| End-frame without a start-frame, or with a different id, still acknowledged by the end-frame's id | chosen (3.2.5.12 says the ids SHOULD be identical) |
| Commands outside a frame are applied; the output copy waits for the next end-frame | chosen |
| Capability sets: each type once; confirmation is the highest common set | stated (3.3.5.18, 3.2.5.19) |
| The confirmation must be an advertised version, carry no flag that was not advertised, and not enable AVC (flag absent on 10 and later, `AVC420_ENABLED` on 8.1) or scaled mapping | chosen (the text says only that the confirmed set is stored and adhered to) |
| A mismatch ends the driver | chosen (the handler cannot return an error) |
| The advertisement forces `AVC_DISABLED` (version 10 and later) and `SCALEDMAP_DISABLE` (10.7) and refuses 10.1 | chosen: 10.1 has no flags; "never claim a codec we do not decode" |
| Cache: one-based slots, 16 MiB and 4096 slots with `THINCLIENT`, `SMALL_CACHE` or version 10.3, else 100 MiB and 25,600 | stated (3.3.1.4) |
| RGB only is copied for wire-to-surface bitmaps; destination alpha stays (XRGB surfaces are always 0xFF) | stated as SHOULD for a surface not mapped to a window (3.3.5.1) |
| Solid fill, surface and cache copies are plain copies | stated (R2_COPYPEN, SRCCOPY) |
| A reset resizes (and here clears) the output buffer; mappings stay and are copied again at the next end-frame | stated resize (3.3.5.14); clear and recopy chosen |
| Overlapping mappings are copied in ascending surface id order | chosen (the text gives no order) |
| Every cap in `EgfxLimits` | chosen |
| The offer lists the persistent cache by key and byte length, fewer than 5462 entries; the reply's first N entries go to the slots it names, each within the negotiated slot count and cache size | stated (2.2.2.16, 3.3.5.16, 3.3.5.17, 3.3.1.4) |
| The offer is sent right after each confirmation | chosen (the text is silent on when) |
| A persistent bitmap is `width * height * 4` octets B, G, R, A and `bitmapLength` is that count | chosen, unverified against a live peer |
| A reply with no offer behind it, or naming more entries than offered, is ignored with an event | chosen |
| After a 10.3 to 10.7 confirmation the caller may re-advertise; the channel state is reset and server messages are ignored until the next confirmation | stated (3.3.5.19); that the caller triggers it (`readvertise`) is the API |
| The persistent cache of the configuration survives the reset and is offered again | chosen (it is offline storage, 3.3.1.5) |
| QoE acknowledgement: `frameId` of the end-frame, after the frame acknowledgement, never unless a version 10, 10.2 or later set is confirmed | stated (2.2.2.21, 3.3.5.21) |
| QoE `timestamp` is the caller's clock at the start-frame, `timeDiffSE` the clock difference at the end-frame (0 above 65535 ms), `timeDiffEDR` is 0 | timestamp origin and 0 above 65 s stated (2.2.2.21); the clock source and `timeDiffEDR` 0 are chosen (a sans-I/O driver cannot see render time) |
| QoE is off by default (`with_qoe`) | chosen (the text calls it optional) |
| Map-to-window and map-to-scaled-window are recorded by window id (one mapping per window, a new one for the same window replaces it); the surface must exist | stated effect (3.3.5.20, 3.3.5.23); keying and the cap (`max_surfaces`) chosen |
| Scaled output mapping: the whole surface is scaled to `targetWidth` by `targetHeight` at the origin, nearest neighbour, redrawn whole when the surface changes; a zero target is refused | stated effect (3.3.5.22); filter chosen |
| The advertisement still sets `SCALEDMAP_DISABLE` on 10.7, so a conforming server sends no scaled mapping; the driver applies one if it arrives | chosen, unverified against a live server |
| Planar rows are bottom-up in a surface as on the Bitmap Update path; RGB is copied, alpha stays | direction is the `display.md` assumption (the text is silent, live-peer question); RGB only is 3.3.5.1 |

## Pixels

Painted: planar (`planar::decode`, flipped bottom-up; test `planar_wire_to_surface_paints_the_surface` uses a hand-built uncompressed 2 by 2 stream, the RLE and color-loss paths are `tests/display.rs`), uncompressed, ClearCodec (`ClearCodec` kept per channel; the 4.1.1.2 stream is the test vector), RemoteFX
(`rfx::decode_tileset`, region-clipped, the same method as `Screen`; no test of its own in this file, `tests/rfx.rs`
covers the decoder), RemoteFX Progressive (`progressive::Decoder` per surface and codec context, tiles painted from
`TileState::pixels`).

Not painted, reported as `Event::Unsupported`: alpha, AVC420, AVC444 and AVC444v2, a Reduce-Extrapolate progressive
tile, an unlisted codec id.

Unverified: the progressive tile-to-pixel path (`progressive.md`), and whether a progressive tile is to be painted
whole or only inside the region rectangles (the driver paints whole tiles).

## Follow-ups outside this file

- Done 2026-12-03: `DvcHandler` gained `initial_messages` (sent after the create response) and `close_requested`
  (polled after the initial messages and after each `message`; true makes the manager close the channel after the
  replies), both with defaults, so existing handlers are unchanged. `EgfxClient::handler_with_initial_messages` uses
  them; `EgfxClient::handler` keeps the old behaviour (the advertisement waits in `take_outgoing`). Tests:
  `dvc_manager::a_handler_can_send_first_and_ask_the_manager_to_close`,
  `egfx_client::the_initial_handler_advertises_and_asks_for_the_close`. A close request resets the driver, so
  `is_failed` is false afterwards; the `CapsMismatch` or `Failed` event is the record.
- `Screen` has its own EGFX surface store. It can adopt this driver by reading `EgfxClient::with_output` and
  `take_damage`, or keep its own; `screen.rs` was not edited.
- The planar decoder is now `planar` (public); `display` re-exports `decode_rle_plane`.
- Item 4 of the hardening list (a pixel cap on `Framebuffer::new`) was already in the tree at the base commit:
  `MAX_FRAMEBUFFER_BYTES`, `MAX_FRAMEBUFFER_PIXELS`, `Framebuffer::with_limit` and `framebuffer_allocation_is_capped`.
- `egfx.rs`: nothing needed changing.
- Still open: Progressive tile pixels (another owner), AVC and alpha, a live-peer check of the planar row order and the
  persistent bitmap format.
