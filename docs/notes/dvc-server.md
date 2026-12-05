# Notes: the DVC server manager (`src/dvc_server.rs`, `tests/dvc_server.rs`)

Read on 2026-12-04 through `openspecs_read` (MS-RDPEDYC). No specification text is held here.

| Section | Status | Facts taken |
| --- | --- | --- |
| MS-RDPEDYC 3.3.1, 3.3.2, 3.3.3.1, 3.3.3.1.1 to 3.3.3.1.4 | read | The server sends the capabilities request of its highest version and adjusts to the client's answer; a ten-second timer; after it, no further Create Request |
| 3.3.3.2 | read | Create Request and Response; zero or positive status is success; the server MAY send a Close for a failed channel; the id is unique in the session and SHOULD be reused after failure or close; no priority processing is specified |
| 3.3.4, 3.3.5.1, 3.3.5.2 | read | Application events; data is symmetrical; the server's close is answered by the client, the client's unsolicited close is not answered |
| 3.3.5.3.1, 3.3.5.3.2, 3.1.5.3 | read | Soft-sync request rules (successful Initiate Multitransport Response first, flags, one list per tunnel, consistent routing afterwards); no tunnel reads before the response |
| 3.3.6, 3.3.7 | read | No timer events and no other local events |
| 3.1.5.1.1, 3.1.5.1.2, 3.1.5.2.1 to 3.1.5.2.4 | re-read | The sending and receiving rules shared with the client manager |
| 3.1.5.4, 3.1.5.4.1 to 3.1.5.4.5 (tunnelling static channels), the server side | read 2026-12-04 | Built; see the last section. `docs/notes/dvc.md` covers the client side |

## Decisions and readings (unverified against a live client)

- The Create Request is held until the capabilities response arrives (3.3.3.1.4 says no create after a timeout; sending before the
  response is not forbidden in the text read, but a version-2 `Pri` is meaningful only once the version is known). `Pri` is sent as
  the application gave it from version 2 on and as zero with version 1.
- A response above the offered version, zero, or a second one is a protocol error (3.1.5.2.4). A response after the caller's
  `capabilities_timeout` is ignored: the server already stopped.
- The caller owns the ten-second timer, as everywhere in this crate; `capabilities_timeout` is the event.
- A failed create: the handler is told, the id is freed, and the optional Close (3.3.3.2) is not sent.
- A server close keeps the id held until the client's Close arrives; the handler's `close` is called when the close starts.
  A Close that crosses ours is the reply. A client Close for a channel the manager no longer holds is ignored.
- Data for a closing or unknown channel is ignored; data for a channel whose Create Response has not arrived is out of sequence.
- A message over the cap closes the channel with a Close (not a protocol error), as the client manager does.
- Soft-sync: the request takes ready tunnels and open channels only, flags `SOFT_SYNC_TCP_FLUSHED` and (with lists)
  `SOFT_SYNC_CHANNEL_LIST_PRESENT`, and switches the server's writes at once. The response may list only requested tunnel types;
  the client's data for a switched channel then travels only on its tunnel, and a static-channel Data PDU for it is an error
  (this crate's reading of `SOFT_SYNC_TCP_FLUSHED`, as on the client side). Tunnel errors never end the manager.
- Compression: version 3 negotiated and `DvcServerLimits::compress`, per-channel Lite contexts, never on the lossy tunnel (plain
  data there), as in `dvc.md`. The client manager is the test peer; neither side has met a live implementation.
- No priority scheduling: 3.3.3.2 says none is specified.
- `ChannelId` and `CreationStatus` byte order stays the open question of `dvc.md`.

## Tests

`tests/dvc_server.rs` runs `DvcServerManager` against `DvcManager` with echo handlers on several channels: negotiation at every
version pair, fragmentation up to 70,000 octets both ways and interleaved, compressed data both ways, close from either side with id
reuse, a failed create, the timeout, soft-sync over a tunnel with its gating, the over-cap close, protocol errors, and a random-input
sweep. Each behaviour was broken once and the test named in `ROADMAP.md` failed.

## Static virtual channels over dynamic channels (2026-12-04)

The server end of what `DvcManager::register_static_channel` is the client end of. Read by reference: MS-RDPEDYC 3.1.5.4 and
3.1.5.4.1 to 3.1.5.4.5. The block type (`StaticChunk`) and its flags are the client manager's, reused.

| Text | Built |
| --- | --- |
| 3.1.5.4.1: both sides set `TRANSPORTTYPE_UDP_PREFERRED`; tunnelling "MUST NOT be used unless supported by both" | `enable_static_channel_tunnelling` is the caller's decision after reading both Multitransport Channel Data blocks (`static_channel_tunnelling_supported`); `create_static_channel` fails without it |
| 3.1.5.4.1: static channels are joined on the main connection; no data on them but `drdynvc` | the caller's: the manager sees only `drdynvc` |
| 3.1.5.4.2: a Create Request named after each static channel except DRDYNVC, which MUST stay static; all data over the dynamic channel; incoming data "SHOULD NOT be reassembled", each chunk "delivered as-is" | `create_static_channel(name, handler)` (refuses `drdynvc`, case-insensitively; the caller calls it once per name of the `channelDefArray`, after the joins); priority zero; `DvcServerHandler::chunk` instead of `message`; no reassembler, so no `max_message` and no allocation from an announced total; the handler's replies and `send` go out as ordinary DVC data |
| 3.1.5.4.3: before soft-sync the channel uses `drdynvc`, after it a reliable tunnel; the server "SHOULD" soft-sync all of them and "MUST" name a reliable transport | `soft_sync_request` refuses a list under `TUNNELTYPE_UDPFECL` naming a tunnelled channel (an `Err` before anything changes; the manager lives); naming them at all is the caller's (a SHOULD) |
| 3.1.5.4.4: no Channel PDU Header; FIRST is a Data First or a Data holding the whole message; LAST a Data that completes it; SHOW_PROTOCOL implementation-defined; PACKET_COMPRESSED not set | `StaticChunk` with FIRST and LAST only and the total (the Data First's `Length`, or the whole message's length); compressed blocks decompressed first. A Data First that already holds its whole total is flagged FIRST and LAST (unverified: the text names Data PDUs for LAST). A block past the total, or a Data First inside a message, is `Invalid` and ends the manager on the static channel |
| 3.1.5.4.5: the dynamic channel "SHOULD remain open"; after the application closes its static channel the manager "SHOULD silently discard" received data | `discard_static_channel(id)`: the channel stays open, data is dropped before it is decoded (so a compressed block's history is not advanced, as on the client side), `send` fails and `poll` skips the channel; a Close from either side still works |

Unverified, as for the whole manager: nothing was run against a live client; the Create Request for a name, the byte order
of `ChannelId`, and what a real client does for a Data First that holds its whole message. Follow-up outside this change:
`server_channel_host` (owned elsewhere) is where a server would call `create_static_channel` for each name of the client's
`channelDefArray` once it has both Multitransport Channel Data blocks; it does not yet.

Tests (`tests/dvc_server.rs`); eight mutations (FIRST flag dropped, LAST flag dropped, discard check, send-while-discarding check, lossy refusal, `drdynvc` check, enable check, blocks sent through the reassembler) each failed at least one of them: the flags and totals of short and long messages both ways,
the Create Request name, the over-cap message that is not closed, the `drdynvc` and not-enabled refusals, a client that did not
enable tunnelling and answers `E_FAIL`, the lossy-tunnel refusal with the reliable tunnel carrying blocks both ways and an
ordinary channel still allowed on the lossy one, discard mid-message, compressed blocks, and the overrun and nested-Data-First
errors.
