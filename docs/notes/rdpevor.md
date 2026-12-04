# Notes: video optimized remoting (`src/rdpevor.rs`)

Rows `Video optimized remoting PDUs`, `Video optimized remoting client driver, ...` and `Video optimized remoting against
a live server` in `ROADMAP.md`. Read on 2026-12-04 through `openspecs_read` (MS-RDPEVOR, present in the store in its
current Learn revision). The owner's direction of 2026-12-04 (native first-party libraries, no third-party dependency,
every redirection channel in scope) applies. The sample is opaque octets: H.264 decoding is a separate later project
(its specification is not in the corpus). No specification text is held here.

## What was read

| Source | Status | Facts confirmed |
| --- | --- | --- |
| MS-RDPEVOR 1.3, 1.7 | read | The purpose; versioning is by channel name only |
| 2.1 | read | Two dynamic channels, `Microsoft::Windows::RDS::Video::Control::v08.01` (reliable) and `...::Data::v08.01` (may be lossy); everything but `TSMM_VIDEO_DATA` is on the control channel |
| 2.2, 2.2.1.1 to 2.2.1.6 | read | The header (`cbSize` of the whole message, `PacketType` 1 to 4) and the presentation request, response, client notification, frame rate override and video data layouts |
| 3.1, 3.1.5.1, 3.2.1, 3.2.3, 3.2.4, 3.2.5.1, 3.2.7, 3.3.5.1, 3.3.5.2 | read | One presentation at a time; validation rules (malformed ends the communication, valid but unexpected is ignored); the start/stop client rules; no acknowledgment of video data |
| 4.1 to 4.4 | read | The dumps used as vectors in `tests/rdpevor.rs` |
| 1.1, 1.2, 1.4 to 1.6, 1.8, 1.9, 3.1.1 to 3.1.4, 3.1.6, 3.1.7, 3.2.2, 3.2.6, 3.3.1 to 3.3.4, 3.3.6, 3.3.7, 5, 6 | not read | Mostly "none" or server-side pages; footnote 1 (the reliable or unreliable data channel) was not read |

## Which rules the text states and which are chosen

| Rule | Source |
| --- | --- |
| `cbSize` is the length of the whole message including the header; the message is exactly that long | stated (2.2.1.1) |
| The dumps of 4.1, 4.3 and 4.4 end in one octet beyond `cbSize`; the decoder ignores octets after `cbSize` | chosen reading of the dumps (the annotation "UINT32 Reserved - 00" names a field no layout has); `encode` writes exactly `cbSize` |
| A stop is the full 68-octet request with the other fields zero | stated by the 4.4 dump; 2.2.1.2 only says the other fields are not valid |
| A start in the Uninitialized state initialises the sink, then sends the 12-octet response and enters Streaming; in any other state it is ignored | stated (3.2.3, 3.2.5.1 "SHOULD") |
| A stop while Streaming terminates the presentation; otherwise ignored | stated (3.2.5.1); that the id must match the active one is chosen |
| A start the sink refuses sends no response | chosen (the response layout has no failure indication, and without a response the server "will not stream", 2.2.1.3) |
| `ScaledWidth` at most 1920 and `ScaledHeight` at most 1080; a start outside that, or with a zero size, is ignored | the maxima are stated (2.2.1.2), the zero rule and the ignoring are chosen ("valid but unexpected data is ignored", 3.1.5.1) |
| Malformed (wrong length for the type, `cbExtra` or `cbSample` that disagrees, a network error with data, a frame rate override of the wrong size, a truncated message) ends the communication: the driver asks the manager to close the channel | stated (3.1.5.1) |
| An unknown `PacketType`, a response or notification arriving at the client, and a request on the data channel or data on the control channel are ignored | chosen readings of "valid but unexpected" |
| Packets of one sample are taken in order from index 1; a missing, duplicate or out-of-order packet, a new sample starting before the previous completed, or a skipped sample number drops the partial sample and queues one Network Error notification | the notification on missing or out-of-order packets is stated (2.2.1.4 "SHOULD"); what counts as a loss is chosen |
| The timestamp, duration and flags of a sample are those of its first packet | chosen (the specification says only that a packet carries them) |
| Video data with no active presentation, for another presentation, or with an index of zero or beyond the packet count is ignored | chosen |
| The frame rate override notification: the unrestricted flag or the override flag (exclusive) with 1 to 30 frames; refused on encode otherwise | stated (2.2.1.5); sending it is a call on the driver (`request_frame_rate`) because the decoder's load is the caller's knowledge |
| A presentation stops when the control channel closes | chosen |
| The bounds of `VideoLimits` (sample 16 MiB, events 256, outgoing 64), `MAX_EXTRA` 64 KiB, `MAX_PACKET_SAMPLE` 16 MiB | chosen |

## Where the specification disagrees with itself

- The 4.3 annotation shows `Version` as 01 and then "0x03" (the octet is 01; 03 is the next field); the octets are used.
- The 4.1, 4.3 and 4.4 dumps carry one octet more than `cbSize` (see above).
- 2.2.1.3 names `B` "ResponseFlags" and the table row `B`; the field is reserved and zero either way.
- The 4.1 dump ends the extra data with 0x80 as the 37th octet; the final 00 is the stray octet.

## What stays unverified

- Everything chosen above is unconfirmed against a real Windows server; no capture exists (row `Video optimized remoting
  against a live server`, ignored stub `rdpevor::live_server_exchange`).
- The correlation of `GeometryMappingId` with the geometry channel (MS-RDPEGT) is not implemented: that document was not
  read. The value is carried.
- Footnote 1 (whether Windows uses a reliable or an unreliable data channel) was not read; the driver works on either, and
  its loss rule is what matters on an unreliable one.
- The color conversion of the decoded video (2.2.1.6, ITU-R BT.601) and the H.264 decoding are the caller's.
- The vector for the client notifications and the frame rate override is derived from the field tables (no dump).
