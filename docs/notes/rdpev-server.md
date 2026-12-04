# Notes: video redirection, server side (`src/rdpev_server.rs`, `tests/rdpev_server.rs`)

Rows `Video redirection server driver, ...` in `ROADMAP.md`. Read on 2026-12-04 through `openspecs_read` (MS-RDPEV). The
PDUs are those of `rdpev` (`rdpev.md`); this file records the server behaviour. Media is opaque. No specification text
is held here.

## What was read

| Source | Status | Facts taken |
| --- | --- | --- |
| 3.2, 3.2.1, 3.2.3, 3.2.4, 3.2.7 | read | Abstract data model and initialization defer to 3.1; no higher-layer events or other local events |
| 3.2.5.1.1, 3.2.5.1.2 | read | The playback acknowledgment is the trigger for sending more data when the server controls the rate; the client events (end of stream, stop completed, start completed, monitor changed) are passed to the media platform |
| 3.2.5.2.1.1 | read | Set Channel Parameters MUST be sent for every new channel, after the Interface Manipulation Exchange Capabilities messages; only one channel has `StreamId` 0; all streams use their own channels, with their `StreamId` |
| 3.2.5.2.1.2, 3.2.5.2.1.3 | read | Exchange Capabilities Request SHOULD follow Set Channel Parameters, MAY be sent only for the control channel, MUST include the version capability; the server uses the client's platform capability and ignores capabilities it does not recognise |
| 3.2.5.2.2.1 to 3.2.5.2.2.10 | read | New Presentation (unique GUID, platform preference), Check Format Support (any number of times, a false answer means no playback messages), Add Stream for every stream (SHOULD verify the format first), Set Topology Request after all streams and before any playback or data message, its response, Remove Stream (MAY), Shut Down Presentation Request as the last message of a presentation, its response (the server cleans up whatever the result), Set Source Video Rectangle (SHOULD, when the capability type is 3 or higher) |
| 3.2.5.2.3.1 to 3.2.5.2.3.5 | read | Playback started (after a seek too), paused, restarted, stopped, rate changed: each MUST be sent when the presentation does it |
| 3.2.5.2.4.1 to 3.2.5.2.4.5 | read | Set Allocator (MAY), Notify Preroll (MUST when data precedes playback), On Sample, On Flush, On End Of Stream (no more samples without a new On Playback Started) |
| 3.2.5.2.5.1, 3.2.5.2.5.2 | read | Set Video Window MUST be sent for a presentation with video, before On Playback Started; Update Geometry MUST follow it and be sent for every change |
| 3.2.5.2.6.1, 3.2.5.2.6.2 | read | Volume messages |
| 3.2.5.3.1, 3.2.5.3.2 | read | The Interface Manipulation Exchange Capabilities Request MUST be sent when the channel is connected, before the channel setup messages; the response confirms the minimum |
| 2.2.1, 2.2.5.1.1, 2.2.5.1.2, 2.2.3.1, 4.1.1, 4.1.2 | read | Header rules (a message id pairs a request with its response), the Set Channel Parameters and capabilities layouts, the dumps used as octet vectors |
| 3.1.3, 3.1.5.1, 3.1.5.2, 1.3.1, 1.3.3.1 | read | The channel is established first; header and interface rules defer to MS-RDPEXPS; one control channel and one channel per stream inside one named channel |

## Which rules the text states and which are chosen

| Rule | Source |
| --- | --- |
| RIM request when the channel opens; Set Channel Parameters and the Exchange Capabilities Request after its answer | stated order (3.2.5.3.1, 3.2.5.2.1.1, 3.2.5.2.1.2); sending the second pair when the answer arrives (rather than at once) is chosen, and gives the message ids of the 4.1.1 dump |
| A client answer without `RIM_CAPABILITY_VERSION_01` or with an error result closes the channel | chosen (3.2.5.3.2 says the server confirms the minimum) |
| The control channel's Set Channel Parameters carries a presentation GUID the caller names | chosen (the 4.1.1 example has one; which a real server puts there was not read) |
| Message ids: the lowest id not outstanding on the channel | chosen (2.2.1: an id pairs a request with its response; the dumps all show 0) |
| Capabilities: version 2, platform Media Foundation, plus the caller's; also on stream channels unless the caller turns it off | the 4.1.1 dump; the stream-channel default is chosen (the text allows either) |
| Which channel carries which message: presentation, playback, geometry, volume and Set Source Video Rectangle on the control channel, allocator, preroll, sample, flush and end of stream on the stream's channel | chosen (the text says streams use their own channels for data transfer) |
| The stream's channel is requested from the caller when the stream is added; Set Topology needs every stream channel ready | chosen |
| Playback, data and Set Source Video Rectangle messages need a topology the client answered ready; a failed topology only reports an event | stated "before any playback or data message" for the request (3.2.5.2.2.5); requiring the answer is chosen |
| Playback state machine: started from stopped (or after a seek from any), paused from started, restarted from paused, stopped from started or paused; the rate change in any state | chosen |
| Set Video Window before On Playback Started for a presentation the caller declared to have video; geometry only after the window | stated (3.2.5.2.5.1, 3.2.5.2.5.2); the caller's flag stands for "contains a video stream" (the video media type GUID was not read) |
| Set Source Video Rectangle only to a client whose version capability is above 2, inside the unit square, non-empty | stated "SHOULD ... CapabilityType 3 or higher" (3.2.5.2.2.10); the reading of that phrase as the advertised version is the client note's |
| Nothing after Shut Down Presentation Request; the client's answer removes the presentation and has its stream channels closed | stated (3.2.5.2.2.8, 3.2.5.2.2.9) |
| No sample after On End Of Stream until playback starts again | stated (3.2.5.2.4.5) |
| At most `max_unacked_samples` samples per stream; an acknowledgment on the stream's own channel frees one; a flush resets the count | chosen (3.2.5.1.1: the acknowledgment is the trigger for sending more) |
| A Set Topology or Shut Down answer is matched to the oldest presentation waiting for one | chosen (the answers carry no presentation id; the control channel is ordered) |
| Events name the channel they arrived on; a control-channel event does not tell the presentation | the messages carry a stream id only (2.2.4.2) |
| The control channel closing drops every presentation and has the stream channels closed; a stream channel closing refuses its data | chosen |
| Undecodable messages and answers matching no request are discarded with an event | chosen (as the client driver) |
| The bounds of `VideoServerLimits` (presentations 8, streams 32, sample 8 MiB, unacknowledged samples 1024, queue 256, events 256) | chosen |
| Samples are never in `Debug` or an event | chosen |

## What stays unverified

- Everything chosen above is unconfirmed against a real Windows client; no capture exists (row `Video redirection server
  driver against a real client`, ignored stub `rdpev_server::live_client_exchange`).
- The message ids, the control channel's presentation GUID, which messages travel on which channel, and whether Windows
  sends the capabilities exchange on every channel.
- Check Format Support is not tied to a presentation and the platform consistency rule (3.2.5.2.2.3: one platform for all
  streams) is left to the caller, who sees each `Event::FormatSupport`.
- Interface queries and releases are not sent by the server.
- The Set Source Video Rectangle rule rests on the same reading of "CapabilityType" as the client.
