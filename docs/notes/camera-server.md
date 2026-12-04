# Notes: video capture device redirection, server side (`src/camera_server.rs`, `tests/camera_server.rs`)

Rows `Camera server driver, ...` in `ROADMAP.md`. Read on 2026-12-04 through `openspecs_read` (MS-RDPECAM). The
owner's direction of 2026-12-04 (a native first-party counterpart of every client driver, for test peers and lab tools)
applies. The PDUs are those of `camera` (`camera.md`); this file records the server behaviour. No specification text
is held here.

## What was read

| Source | Status | Facts taken |
| --- | --- | --- |
| 3.3, 3.3.1, 3.3.3, 3.3.4, 3.3.5, 3.3.7 | read | The server's abstract data model, initialization and message processing defer to 3.1.1, 3.1.3 and 3.1.5; no higher-layer events; no other local events |
| 3.3.5.1, 3.3.5.2 | read | The server answers the Select Version Request with the smaller of the client's version and its own highest, and the response MUST carry the maximum the server supports that is not above the client's |
| 3.3.5.3, 3.3.5.4 | read | Device Added: the display name for applications, the channel name to connect to the device channel; Device Removed: applications are told the device is gone |
| 3.3.5.5, 3.3.5.21 | read | Activate Device starts every sequence; one Deactivate Device Request MUST follow each successful Activate Device Request |
| 3.3.5.6, 3.3.5.8, 3.3.5.10, 3.3.5.12, 3.3.5.15, 3.3.5.16, 3.3.5.18, 3.3.5.20 | read | Each of these requests MUST be sent only after a successful Activate Device Request and before any Deactivate Device Request |
| 3.3.5.13 | read | The Sample Request MUST be sent only after a successful Start Streams Request and before any Stop Streams Request |
| 3.3.5.7, 3.3.5.9, 3.3.5.11, 3.3.5.14, 3.3.5.17, 3.3.5.19, 3.3.5.22 to 3.3.5.24 | read | What the server does with each response: stores the information for applications; the sample size is the message size minus the header and the stream index; the error codes SHOULD be passed to applications |
| 3.1.5, 1.3.4, 1.3.5 | read | Malformed and out-of-sequence messages MUST be discarded by both ends; the order of the device initialization and video capture sequences |
| 3.2.5.2 to 3.2.5.24 | not re-read | Client behaviour, which `camera.md` records and the test peer follows |

## Which rules the text states and which are chosen

| Rule | Source |
| --- | --- |
| The selected version is the smaller of the client's and the server's maximum | stated (3.3.5.1, 3.3.5.2) |
| Requests after Activate only after its Success Response, Sample Request only after a successful Start Streams, no Sample Request after a Stop Streams, one Deactivate per successful Activate | stated as MUST (3.3.5.5 to 3.3.5.21); counting a request as "successful" only when its response arrived is the reading of "successful" |
| After a Stop Streams Request is sent, Sample Requests are refused although its answer is awaited; the last Deactivate Request sent ends streaming at once | chosen (the text says "before any Stop Streams Request" and "before any Deactivate Device Request": the request, not its answer, is the boundary) |
| A refusal is an `Error` and sends nothing | chosen |
| Property requests need version 2 | stated for the messages (2.2.1, 2.2.3.16 to 2.2.3.20); refusing on the server is chosen |
| A second Start Streams Request while streams are started or one is in flight is refused | chosen (the text is silent; the client answers `InvalidRequest`) |
| A Sample Request names a stream that an accepted Start Streams Request listed | chosen |
| Answers to requests other than Sample Requests are matched in order: the response has no request id, so the first outstanding request is the one answered; a typed response (stream list and so on) must be the one the first outstanding request asks for | chosen (the layouts carry no id; the client answers every request once and in order) |
| A Sample Response or Sample Error Response is accepted only for a stream with an outstanding Sample Request | chosen reading of "out-of-sequence" (3.1.5) |
| A Success or Error Response with no outstanding request, a message of the wrong header version, an undecodable one and a message the client does not send are discarded with an event | stated (3.1.5, 3.3.5) |
| Device Added after the version negotiation only; a duplicate channel name and a device beyond the bound are discarded | the order is stated (1.3.1, 1.3.2); the duplicate and bound rules are chosen |
| After a Device Removed the server refuses requests for the device and has the manager close its channel; a device whose channel never opened is forgotten at once | stated "stops using the channel" (1.3.3); closing the channel is chosen |
| The enumerator channel closing removes every device and resets the negotiation | chosen |
| A device channel closing (by the client or the manager) deactivates the device, forgets queued requests and lets the caller make a new channel for it | chosen |
| The caller creates the device channels the driver hands out (a driver cannot create a channel), under the announced channel name with priority 0 | chosen |
| The bounds of `CameraServerLimits` (devices 16, outstanding sample requests 8, sample 8 MiB, events 256, queued requests 64) | chosen |
| Samples are never in `Debug` or an event | chosen (video is private) |

## What stays unverified

- Everything chosen above is unconfirmed against a real Windows client; no capture exists (row `Camera server driver
  against a real client`, ignored stub `camera_server::live_client_exchange`).
- The vectors of the header-only and one-octet requests are derived from the field tables (`camera.md`): the dumps 4.4.1
  to 4.4.3, 4.4.5, 4.4.7, 4.4.9, 4.5.4 and 4.6.1 were not read. The Select Version pair, the Start Streams request
  (4.5.1) and the Sample Request (4.5.2) follow dumps read for the client.
- Whether a Windows server opens device channels strictly after the notification, and at which priority, was not
  examined.
- The codec content of a sample is not examined.
