# Notes: the graphics pipeline client driver (`src/egfx_client.rs`)

Rows `EGFX client driver, ...` in `ROADMAP.md`. Read on 2026-12-03 through `openspecs_read`: MS-RDPEGFX 2.2.2.13,
2.2.2.19, 2.2.3.1 to 2.2.3.6, 2.2.3.10, 3.2.5.12, 3.2.5.13, 3.2.5.18, 3.2.5.19, 3.3.1.4, 3.3.1.14, 3.3.3, 3.3.5.1 to
3.3.5.15, 3.3.5.18, 3.3.5.19. Not read: 3.3.1.5 (persistent cache), 3.3.5.16, 3.3.5.17, 3.3.5.20 to 3.3.5.23, 3.3.1.15,
5.1. No specification text is held here.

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

## Pixels

Painted: uncompressed, ClearCodec (`ClearCodec` kept per channel; the 4.1.1.2 stream is the test vector), RemoteFX
(`rfx::decode_tileset`, region-clipped, the same method as `Screen`; no test of its own in this file, `tests/rfx.rs`
covers the decoder), RemoteFX Progressive (`progressive::Decoder` per surface and codec context, tiles painted from
`TileState::pixels`).

Not painted, reported as `Event::Unsupported`: planar and alpha (the planar decoder is private in `display.rs`), AVC420,
AVC444 and AVC444v2, map-to-window, scaled mappings, a Reduce-Extrapolate progressive tile, an unlisted codec id.

Unverified: the progressive tile-to-pixel path (`progressive.md`), and whether a progressive tile is to be painted
whole or only inside the region rectangles (the driver paints whole tiles).

## Follow-ups outside this file

- `DvcHandler::open` returns only a bool, so the advertisement waits in `EgfxClient::take_outgoing` and the caller must
  send it after the create response. Letting `open` return initial messages would remove that step (`dvc_manager.rs`).
- A handler cannot report failure to the manager, so a framing error or capability mismatch ends the driver and the
  caller must call `DvcManager::close`. A `DvcHandler` method returning a close request would fix it.
- `Screen` has its own EGFX surface store. It can adopt this driver by reading `EgfxClient::with_output` and
  `take_damage`, or keep its own; `screen.rs` was not edited.
- Exposing the planar decoder of `display.rs` publicly would turn the planar row on.
- `egfx.rs`: nothing needed changing.
