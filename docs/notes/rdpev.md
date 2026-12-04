# Notes: video redirection (`src/rdpev.rs`)

Rows `Video redirection PDUs`, `Video redirection client driver, ...` and `Video redirection against a live server` in
`ROADMAP.md`. Read on 2026-12-04 through `openspecs_read` (MS-RDPEV, which the store holds in its current Learn
revision, and the interface query and release of MS-RDPEXPS 2.2.2, which MS-RDPEV 2.2.2 and 3.1.5 name). The owner's
direction of 2026-12-04 (native first-party libraries, no third-party dependency, every redirection channel in scope)
supersedes the earlier non-goal. Media is opaque: the format block and the sample are octets, and H.264 or WMA decoding
is a separate later project (its specification is not in the corpus). No specification text is held here.

## What was read

| Source | Status | Facts confirmed |
| --- | --- | --- |
| MS-RDPEV 2.1 | read | Dynamic channel named `TSMF` |
| 2.2.1 | read | Header: InterfaceId (30-bit value plus 2-bit mask), MessageId, FunctionId (absent in responses); the function id table of every interface |
| 2.2.2, MS-RDPEXPS 2.2.2.1.1, 2.2.2.1.2, 2.2.2.2, 3.1.5.2.1.2, 3.1.5.2.2.2 | read | Query Interface (a GUID), its response (id optional, omitted means unsupported), Release (one way) |
| 2.2.3, 2.2.3.1, 2.2.3.2 | read | Interface 2, mask none; the RIM request and response |
| 2.2.4.1, 2.2.4.2 | read | Playback acknowledgment (two 64-bit counters) and client event notification, interface 1 |
| 2.2.5.1.1 to 2.2.5.1.3, 2.2.5.2.1 to 2.2.5.2.10, 2.2.5.3.1 to 2.2.5.3.5, 2.2.5.4.1 to 2.2.5.4.5, 2.2.5.5.1, 2.2.5.5.2, 2.2.5.6.1, 2.2.5.6.2 | read | Every server data interface message and the three responses; all on interface 0 with mask proxy |
| 2.2.6 to 2.2.15 | read | `TSMM_CAPABILITIES`, `TS_AM_MEDIA_TYPE`, `TS_MM_DATA_SAMPLE` with the extension bits, the platform cookies and capability constants, `GEOMETRY_INFO` (44 or 48 octets), the window flags, `TS_RECT`, the client events, the audio support values |
| 1.3.1, 1.3.1.1, 1.3.2, 1.3.3.1, 1.3.4 | read | One control channel and one channel per stream, all inside the `TSMF` name; Set Channel Parameters assigns a presentation and a stream id |
| 3.1.1.1, 3.1.5.1, 3.1.5.2 | read | Defer to MS-RDPEXPS 3.1.1, 3.1.5.1 and 3.1.5.2 (of those only 3.1.5.2.1.2 and 3.1.5.2.2.2 were read) |
| 3.3.1, 3.3.3, 3.3.5.1, 3.3.5.2.1, 3.3.5.2.2, 3.3.5.3.1.1 to 3.3.5.3.1.3, 3.3.5.3.2.1 to 3.3.5.3.2.10, 3.3.5.3.3.1, 3.3.5.3.4.3 to 3.3.5.3.4.5, 3.3.5.3.5.2, 3.3.5.4.1 | read | Client behaviour: replies, the "no other message between request and response" rule, error storing for the topology response, shutdown ignores later messages, flush drops queued samples, the source rectangle is ignored at capability type 2 or lower |
| 4.1.1 to 4.1.6, 4.2, 4.3 | read | The dumps used as vectors in `tests/rdpev.rs` |
| 6 | read | Footnotes: MF sends the capability exchange once per channel and playback messages per stream, DirectShow once; Set Allocator only with DirectShow; Remove Stream is never sent by Windows; the Windows 7 capability data is four octets, later eight; default sample durations |
| 1.1, 1.2, 1.4 to 1.9, 2.2.5 (heading), 2.2.5.x headings, 3.1.1 to 3.1.4, 3.1.6, 3.1.7, 3.2 (server), 3.3.2, 3.3.4, 3.3.5.3.2.x "Sending" pages, 3.3.5.3.3.2 to 3.3.5.3.3.5, 3.3.5.3.4.1, 3.3.5.3.4.2, 3.3.5.3.5.1, 3.3.5.3.6.x, 3.3.5.4.2, 3.3.6, 3.3.7, 5 | not read | The server section mirrors the client one; the unread client pages are for messages whose layout 2.2 states |

## Which rules the text states and which are chosen

| Rule | Source |
| --- | --- |
| A response has no `FunctionId`; request and response are matched by interface and message id | stated (2.2.1) |
| The RIM request is interface 2, mask none; the response echoes interface and message id with mask none and no function id | stated 2.2.3.1, 2.2.3.2; the missing function id is read from the 4.3 dump |
| Every data interface message is interface 0 with mask proxy; the responses are mask stub with the request's ids | stated (2.2.5.x), dumps |
| The client answers a capability request with version 2, the platforms from the caller and the audio value; unrecognised server capabilities are ignored | stated (2.2.6, 3.3.5.3.1.2); the audio capability being always present and the latency one only when configured are chosen |
| Capability data is carried as octets; four or eight octets read as a number | stated (6 footnote 4) |
| A Check Format Support Response is `FormatSupported` 1 with `MF` or `DShow`, or 0 with platform 0 | stated (2.2.5.2.3); platform 0 on a refusal is chosen (the text says the field "MUST be set only when" supported) |
| Errors from New Presentation and Add Stream are stored and made the Set Topology Response; an unknown presentation is `E_FAIL` | stored errors stated (3.3.5.3.1.1, 3.3.5.3.2.1, 3.3.5.3.2.4); a duplicate stream id, a stream beyond the bound and an unknown presentation counting as errors, and `E_FAIL` (MS-ERREF 2.1.1, read) as the code, are chosen |
| Shutdown removes the presentation, calls the backend once and always gets a response; later messages for it are ignored | stated (3.3.5.3.2.8); the response to a second shutdown of an unknown presentation is chosen |
| A playback acknowledgment goes on the channel the sample arrived on, with `ThrottleDuration` and `cbData` of the sample | stated (2.2.4.1, 3.3.5.2.1) |
| The acknowledgment is sent when the backend says the sample was played; a flush drops the queued acknowledgments | the "played" trigger is stated; the flush rule is chosen (a flushed sample is not played) |
| A start-completed event follows On Playback Started and a stop-completed one follows On Playback Stopped, StreamId 0 | the events are stated (2.2.14, 3.3.5.2.2); StreamId 0 is the 4.2 dump; sending one per start message (MF sends one per stream, footnote 12) is chosen |
| The end-of-stream and monitor-change events are raised by the caller through `notify_event` and go on the presentation's owning channel | events stated; the channel is chosen |
| Set Source Video Rectangle reaches the backend only when the advertised version is above 2 | the text says the client "MUST ignore" it when its capability type "is 0x00000002 or lower"; reading that as the advertised version value, and the default of 2 (2.2.6 says the data MUST be 2) making it never delivered by default, is an unverified reading |
| A presentation is shut down when the channel it was announced on closes | chosen (the text says nothing about a channel closing) |
| An interface query is answered with the failure form; a release is silent | stated "SHOULD" (MS-RDPEXPS 3.1.5.2.1.2) and one way (2.2.2.2); the driver has no interface of its own to offer |
| Undecodable messages are dropped with an event, the channel is not closed | chosen (MS-RDPEXPS 2.2.1 says an invalid interface id terminates the channel; the driver does not track interface ids) |
| The bounds of `VideoLimits` (channels 16, presentations 8, streams 32, sample 8 MiB, queued acknowledgments 1024, events 256, outgoing 256), `MAX_FORMAT` 64 KiB, `MAX_SAMPLE_DATA` 16 MiB, 64 capabilities of 4096 octets, 4096 rectangles, 64 KiB event blob | chosen |

## Where the specification disagrees with itself

- 2.2.5.2.10 says the Set Source Video Rectangle `FunctionId` MUST be `REMOVE_STREAM (0x00000116)`; the table of 2.2.1
  names `SET_SOURCE_VIDEO_RECT` as 0x116 and `REMOVE_STREAM` as 0x115 (which the dump 4.1.2 confirms). 0x116 is used.
- The 4.1.3 On Playback Rate Changed dump has a four-octet field (annotated StreamId) between the presentation id and
  `NewRate`; the field table of 2.2.5.3.5 has only `NewRate`. The decoder accepts both by length and keeps the extra
  field in `stream_id`.
- The 4.1.5 Set Video Window dump has MessageId 1 in its octets and 0 in its annotation; the octets are used.
- The `TSMF,N` sizes in the dump headers are not always the octets listed (4.1.3 On Playback Started lists 40 octets under
  a 36); the octets and the field table agree and are used.

## What stays unverified

- Everything chosen above is unconfirmed against a real Windows server; no capture exists (row `Video redirection
  against a live server`, ignored stub `rdpev::live_server_exchange`).
- How the control channel and the stream channels are opened and ordered by a real server, and whether a stream channel
  sends its own exchange capabilities request (footnote 7 says the MF platform does), was not examined beyond the answer
  being given on every channel.
- The server section (3.2) was not read; the client behaviour of 3.3 is what the driver follows.
- The vectors for messages without a dump (Set Source Video Rectangle, the field-table rate change, Query Interface,
  Release, the padded geometry, the Set Topology and Shut Down responses beyond their dumps) are derived from the field
  tables.
- The media is not examined: the format block and the sample are octets in the platform's own structures (a
  `WAVEFORMATEX` in the 4.1.2 dump); decoding is out of scope.
