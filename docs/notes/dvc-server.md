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
| 3.1.5.4 (tunnelling static channels), the server side | not built | `docs/notes/dvc.md` covers the client side |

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
