# Notes: the graphics pipeline server driver (`src/egfx_server.rs`)

Rows `EGFX server driver, ...` in `ROADMAP.md`. Read on 2026-12-04 through `openspecs_read`: MS-RDPEGFX 2.1, 2.2.2.1 to
2.2.2.9, 2.2.2.11 to 2.2.2.22, 2.2.3.1 to 2.2.3.10, 3.1.5.1, 3.2.1, 3.2.1.1, 3.2.1.2, 3.2.2 to 3.2.4, 3.2.5.1 to 3.2.5.23,
3.2.6, 3.2.7, 3.3.1.4, 3.3.1.6, 3.3.5.19. Not read: 2.2.2.10, 2.2.2.23 (taken from `docs/notes/egfx.md`), 3.2.8
(the progressive encoder, not this module), 5.1. No specification text is held here.

The crate has no DVC **server** manager: `dvc_manager::DvcManager` is the client end of MS-RDPEDYC. The tests therefore
use a thin server end (`Link` in `tests/egfx_server.rs`) in front of a real client-end `DvcManager`, the client driver
`EgfxClient` and the new `EgfxServer`. `EgfxServer` also implements `DvcHandler` (so a `DvcManager` that accepts the
channel can host it and `handler_as_mut::<EgfxServer>` reads it back); that path is tested in
`a_dvc_manager_can_host_the_server_and_close_the_channel_when_nothing_is_common`.

## Which rules the text states and which are chosen

| Rule | Source |
| --- | --- |
| Drawing commands (wire to surface 1 and 2, solid fill, surface to surface, surface to cache, cache to surface) are part of a start/end frame; target and source surfaces exist; a cache slot read holds a bitmap | stated (3.2.5.1, 3.2.5.2, 3.2.5.4 to 3.2.5.7) |
| Create, delete, map, evict, reset and the caps confirmation are not frame bound | chosen from the absence of the sentence in 3.2.5.3, 3.2.5.8 to 3.2.5.10, 3.2.5.14, 3.2.5.15, 3.2.5.19 to 3.2.5.23 (3.2.5.3 and 3.2.5.8 state other conditions) |
| A new surface id must not collide; delete needs an existing surface; map commands need an existing surface | stated (3.2.5.9, 3.2.5.10, 3.2.5.15, 3.2.5.20, 3.2.5.22, 3.2.5.23) |
| Delete encoding context needs both the surface and the context | stated (3.2.5.3) |
| A progressive context exists once a wire-to-surface-2 used it; the count of contexts is capped | chosen (3.2.5.2 says "a valid ID that is associated with a bitmap that is being progressively transferred") |
| Frames are not nested; the end-frame id is the open frame's | stated SHOULD NOT and SHOULD (3.2.5.11, 3.2.5.12), enforced here |
| The end of a frame adds its id to the unacknowledged frames; an acknowledgement removes it | stated (3.2.5.12, 3.2.5.13) |
| `SUSPEND_FRAME_ACKNOWLEDGEMENT` clears the list and ends the wait; a later acknowledgement with another depth opts back in | stated (3.2.5.13, 2.2.2.13) |
| While suspended an end-frame is not added to the list | chosen (it would never be removed; 3.2.5.13 says the server must not block on unacknowledged frames) |
| A `queueDepth` of 1 to 0xFFFFFFFE is how far the client lags and the server may throttle; the unacknowledged-frame cap and what happens at it | the throttling is stated as SHOULD (3.2.5.13); the cap (default 8) and the two policies (`Refuse`, `ForgetOldest`) are chosen |
| An acknowledgement for a frame not in the list is tolerated with an event | chosen |
| The confirmation carries the highest supported capability set of the advertisement; none supported closes the channel | stated (3.2.5.19; the close is a SHOULD, done by `should_close`/`close_requested`) |
| "Highest" is the numerically largest version value | chosen (the ten values of 2.2.3 increase with the version name) |
| The confirmation echoes the client's flags masked to the flags the version defines; AVC is switched off (`AVC_DISABLED` set on 10 and later, `AVC420_ENABLED` cleared on 8.1, `AVC_THINCLIENT` cleared) unless the caller enabled it; 10.7 gets `SCALEDMAP_DISABLE` when the caller disallows scaled mapping | chosen (3.2.5.19 says only "the highest supported capability set"; `AVC_THINCLIENT` with `AVC_DISABLED` is forbidden by 2.2.3.6) |
| A second advertisement after a 10.3 or later confirmation resets the protocol (surfaces, cache, mappings, contexts, frames, unsent PDUs) and is confirmed again; before 10.3 it is ignored with an event | stated for the reset (3.2.5.18); the ignore before 10.3 is chosen |
| The compression history and the messages already wrapped survive that reset | chosen (the client's decompressor is per channel, not per protocol state) |
| Cache size and slots: 16 MiB and 4096 slots with `THINCLIENT`, `SMALL_CACHE` or version 10.3, else 100 MiB and 25,600; slots are one-based; the bytes of all entries stay within the cache | stated (3.3.1.4, read for the server's model) |
| A slot is `width * height * 4` octets for a surface-to-cache entry and `bitmapLength` for an imported one | chosen |
| Surface-to-cache updates the Bitmap Cache Map with key and slot; evict removes the pair | stated (3.2.5.6, 3.2.5.8) |
| A key lives in one slot only | chosen from "each key uniquely identifies a bitmap" (3.2.1.1) |
| Cache import offer: the first N offered entries go into slots, the reply names them, and a reply always follows a valid offer | stated (3.2.5.16, 3.2.5.17, 2.2.2.17) |
| Which entries the server imports | chosen: the caller's `CacheImportPolicy` (reject, or the first N as far as slots and cache size allow, ending at the first entry that does not fit, because "the first N" is a prefix) |
| An offer before the confirmation is not answered | chosen |
| QoE acknowledgements are informational; they must not arrive on 8.0, 8.1 or 10.1 | stated (3.2.5.21, 2.2.2.21); the ignore-with-event on those sets is chosen |
| AVC420 on 8.1 needs `AVC420_ENABLED`; AVC420 and AVC444 on 10 and later need `AVC_DISABLED` clear; AVC on 8.0 and 10.1 is not sent | stated for the flags (2.2.3.2, 2.2.3.3, 2.2.3.7); AVC444 and 8.0 and 10.1 are readings (10.1 has no flag at all) |
| On 8.0 and 8.1 with `THINCLIENT` the server must use the RemoteFX codec in place of Progressive | stated (2.2.3.1); refusal of wire-to-surface-2 is the enforcement |
| Scaled output and scaled window mappings need a confirmed 10.7 set without `SCALEDMAP_DISABLE` | stated (2.2.3.10) |
| Window mapping (non-scaled) is not gated by the capability set | chosen (no sentence read) |
| Wire-to-surface destination rectangle lies inside the surface and is non-empty; the uncompressed payload is `4 * width * height` octets | derived (`egfx.md`) |
| Fill and source rectangles lie inside the surface | derived |
| The fill pixel matches the surface's format | stated (3.2.5.4), not enforced (a `Color32` has no format) |
| Reset graphics: width and height 1 to 32766, at most 16 monitors | stated (2.2.2.14), zero excluded as derived |
| Start-frame timestamp: the caller's value, fields in range, zero when none | stated (2.2.2.11) |
| Frame ids count from 0 and wrap | chosen |
| Every message is one `RDP_SEGMENTED_DATA`; a PDU is never split across wrappers; a frame may span wrappers | stated (2.1: graphics messages are not spanned across wrappers) |
| Uncompressed content over 65,535 octets is a multipart wrapper of 65,535-octet segments | chosen (3.1.9.1.2.4 caps a compressed segment's output at 65,535; the same cap is applied to an unflagged one) |
| Client messages are not wrapped | stated (2.1) |
| An unknown command is skipped; a framing error (pduLength beyond the data, flags non-zero, pduLength below 8) ends the driver | stated SHOULD (3.1.5.1) |
| Every bound in `ServerLimits` | chosen |

## Compression

`ServerConfig::with_compression(true)` runs every block of at most 8,192 octets through `bulk::Rdp8LiteCompressor` and
rewrites the segment header from compression type 6 to type 4 (`PACKET_COMPR_TYPE_RDP8`, 2.2.5.3). The token table of
3.1.9.1.2.4 is the same for both; the Lite compressor's matches reach back at most 8,192 octets, which is inside the 2.5 MB
history of the RDP 8.0 decoder, so the stream is valid RDP 8.0 data. The client's `Rdp8Decompressor` (type 4, full
history) decodes it in `compressed_messages_decode_in_the_client_and_history_carries_across_messages`, over three
messages whose history depends on the earlier ones. A block that does not shrink is sent unflagged; either way it enters
the history, as the decoder's does. The compressor is the channel's only: it is reset when the channel opens or closes
and never otherwise, so the messages must be delivered in order.

Not tested: an encoder using the full 64 KB-distance token set (this one never emits a distance above 8,192), and any
decoder other than this crate's.

## Unverified

- Every command vector is DERIVED from the field tables (no dump of a command PDU exists in the specification).
- That a real client accepts the type-4 relabelled Lite stream, accepts the confirmation flags as masked here, and
  accepts 65,535-octet unflagged segments (only this crate's decoder was run).
- That a real client wants the flags of the confirmation to equal its own for the bits it set (the text does not say).
- AVC on 8.0, 8.1 without the flag and 10.1 is never sent (a reading); AVC444 on 8.1 is never sent.
- Window mappings and QoE need no capability gate in this driver beyond the QoE one stated in 2.2.2.21.
- The bitmap cache size of an imported entry is `bitmapLength` (the persistent bitmap format is the client's, `egfx-client.md`).
- The frame-id start (0) and the default unacknowledged cap (8).

## Left out

Codec encoders (the caller supplies payloads), the RemoteFX Progressive server-side encoder state (3.2.8), a DVC server
manager and the session wiring of the channel, any transport, and a live-peer check.
