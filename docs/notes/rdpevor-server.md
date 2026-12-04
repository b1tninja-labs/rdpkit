# Notes: video optimized remoting, server side (`src/rdpevor_server.rs`, `tests/rdpevor_server.rs`)

Rows `Video optimized remoting server driver, ...` in `ROADMAP.md`. Read on 2026-12-04 through `openspecs_read`
(MS-RDPEVOR). The PDUs are those of `rdpevor` (`rdpevor.md`); this file records the server behaviour. The sample is opaque
octets. No specification text is held here.

## What was read

| Source | Status | Facts taken |
| --- | --- | --- |
| 3.3.1, 3.3.3, 3.3.4, 3.3.5.1, 3.3.5.2, 3.3.7 | read | The start message with a presentation id unique in the session, then the wait for the response before any data; a client that finds an error sends no response and the server MUST NOT send data; the stop with the id of the start; no acknowledgment of video data |
| 3.1.1, 3.1.3, 3.1.4, 3.1.5.1 | read | The presentation id model; validation of type, length, sequence and content: a malformed packet terminates communication, a valid unexpected one is ignored |
| 2.2.1.2, 2.2.1.4, 2.2.1.5, 2.2.1.6 | read again | The server's fields: ids unique across active presentations, scaled size at most 1920 by 1080, the stop's valid fields, Network Error asks for a keyframe, the frame rate override and its minimum interval, `NEW_FRAMERATE` on the first sample after an override, packet and sample numbering from 1 |
| 4.1 to 4.4 | read | The dumps the server's octets must equal (the start, response, head of the video data, stop) |

## Which rules the text states and which are chosen

| Rule | Source |
| --- | --- |
| Start, wait for the response, then data; stop with the id of the start | stated (3.3.3, 3.3.5.2) |
| No data before the response; a stop may be sent while the response is still awaited | stated for the data (3.3.3); the stop allowance is chosen |
| One presentation at a time | chosen (the client driver's reading of 3.1) |
| Ids are allocated as the lowest never used and never reused in the lifetime of the driver (at most 256 presentations); a chosen id must be unused | chosen reading of "unique to all video presentations in the current session" |
| The start refuses a zero or oversized scaled size (above 1920 by 1080) and a zero source size, and the extra data above 64 KiB | the maxima are stated (2.2.1.2); the zero rules are chosen |
| The stop is the full 68 octets with the other fields zero | stated by the 4.4 dump |
| `FrameRate` and `AverageBitrateKbps` of the start are the caller's and reserved | stated "MUST be ignored" (2.2.1.2); the 4.1 dump carries values |
| A sample is split into packets of at most `max_packet` (8 KiB) octets; each packet repeats the timestamp, duration and flags; at most 65,535 packets | the packet fields are stated (2.2.1.6); the size and the repetition are chosen |
| `SampleNumber` counts the samples sent from 1 in each presentation; a skipped sample takes no number | stated "first sample ... 1" (2.2.1.6); the skip rule is chosen so the client sees no gap |
| `HAS_TIMESTAMPS` when the caller gives a timestamp; `KEYFRAME` as the caller says | stated (2.2.1.6) |
| A Network Error notification sets "a keyframe is wanted" until a keyframe sample goes out; the server does not send the keyframe itself | stated "The server will then send an I-Frame" (2.2.1.4); the encoder is the caller's |
| A frame rate override of `n` skips a sample whose timestamp is less than 10,000,000 / `n` after the last one sent; a sample with no timestamp is never skipped; an unrestricted request lifts the cap; the first sample sent after either carries `NEW_FRAMERATE` | stated "not less than that interval" (2.2.1.5) and the flag (2.2.1.6); measuring by the caller's timestamps (the crate has no clock) is chosen |
| A response for another id, a notification for no active presentation, an unlisted notification type, an unlisted packet type, a start or video data from the client, and anything on the data channel are ignored with an event | stated for "valid but unexpected" (3.1.5.1); which messages count so is chosen |
| A malformed control message ends the communication: the handler asks the manager to close the channel and later messages are ignored | stated (3.1.5.1) |
| The control channel closing ends the presentation; the data channel closing only stops the data | chosen |
| The bounds of `VideoServerLimits` (packet 8 KiB, sample 16 MiB, queue 4096, events 256) | chosen |
| Samples are never in `Debug` or an event | chosen |

## What stays unverified

- Everything chosen above is unconfirmed against a real Windows client; no capture exists (row `Video optimized remoting
  server driver against a real client`, ignored stub `rdpevor_server::live_client_exchange`).
- The packet size a Windows server uses, and whether it sends on a reliable or an unreliable data channel (footnote 1 was
  not read).
- The client notifications' octets are derived from the field tables (no dump); the dumps 4.1, 4.3 and 4.4 each carry one
  octet beyond `cbSize`, which the encoder does not write (`rdpevor.md`).
- `GeometryMappingId` is carried; its correlation with MS-RDPEGT mappings is the caller's.
- The H.264 encoding and the colour conversion of the sample (2.2.1.6) are the caller's.
