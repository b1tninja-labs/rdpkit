# Notes: video capture device redirection (`src/camera.rs`)

Rows `Video capture redirection PDUs`, `Camera client driver, ...` and `Camera channels against a live server` in
`ROADMAP.md`. Read on 2026-12-04 through `openspecs_read` (MS-RDPECAM). The owner's direction of 2026-12-04 (native
first-party libraries, no third-party dependency, camera redirection no longer a non-goal) supersedes the "cameras until
a consumer needs one" line of `PLAN.md`. No specification text is held here.

## What was read

| Source | Status | Facts confirmed |
| --- | --- | --- |
| MS-RDPECAM 2.1 | read | Runs on dynamic channels; one enumeration channel named `RDCamera_Device_Enumerator`, one channel per device, name an ANSI NUL-terminated string of at most 256 characters |
| 2.2.1 | read | Two-octet header: Version (1 or 2), MessageId; ids 0x01 to 0x18; 0x14 to 0x18 are version 2 only |
| 2.2.2.1 to 2.2.2.4 | read | Select Version Request and Response (header only), Device Added (UTF-16LE name, ANSI channel name, both NUL-terminated), Device Removed (channel name) |
| 2.2.3.1 to 2.2.3.20 and the structures 2.2.3.6.1, 2.2.3.8.1, 2.2.3.11.1, 2.2.3.17.1, 2.2.3.19.1 | read | Every layout; stream description 5 octets, media type 26, start stream info 27, property description 19, property value 5; 1 to 255 streams and start entries, 1 or more media types, 0 or more properties; error codes 1 to 10 |
| 1.3.1, 1.3.2, 1.3.3, 1.3.5 | read | Order of the sequences; the client sends the Select Version Request first with its highest version and supports every lower version; devices are announced right after the negotiation and when found later; after a removal the server stops using the channel |
| 3.1.1, 3.1.3, 3.1.5 | read | The three device states and the activation count; the negotiated version in every later header; malformed and out-of-sequence messages are discarded |
| 3.2.3, 3.2.4, 3.2.5, 3.2.5.1 to 3.2.5.6, 3.2.5.8, 3.2.5.10, 3.2.5.12 to 3.2.5.16, 3.2.5.18, 3.2.5.20, 3.2.5.21, 3.2.5.23, 3.2.5.24, 3.2.7 | read | Client behaviour: success or error per request; a failed Sample Request is a Sample Error Response, every other failure an Error Response; a malformed device-channel request SHOULD get `InvalidMessage` |
| 4.1.1, 4.1.2, 4.2.1, 4.3.1, 4.4.4, 4.4.6, 4.4.8, 4.5.1 to 4.5.3, 4.6.2 to 4.6.4, 4.7.1, 4.8 | read | The dumps used as vectors in `tests/camera.rs` |
| 5.1 | read | Says only that the traffic is secured by the core RDP |
| 1.1, 1.2, 1.4 to 1.9, 2.3, 3.3 (server), 3.2.5.7, 3.2.5.9, 3.2.5.11, 3.2.5.17, 3.2.5.19, 3.2.5.22, 4.4.1 to 4.4.3, 4.4.5, 4.4.7, 4.4.9, 4.5.4, 4.6.1 | not read | The server section mirrors the client one; the unread sending sections and dumps are for messages whose layout 2.2.3 states |

## Which rules the text states and which are chosen

| Rule | Source |
| --- | --- |
| The client sends Select Version Request first with its highest version; every later header carries the negotiated version | stated (2.2.2.1, 1.3.1, 3.1.1) |
| A response version above the client's, or zero, ends the protocol | stated for "does not match one supported" (3.2.5.2); the range 1 to the client's maximum is the reading of "all versions less than the highest" (1.3.1) |
| Device Added after the negotiation; later devices when found; Device Removed when one goes | stated (1.3.2, 1.3.3, 3.2.5.3, 3.2.5.4) |
| Device channel handlers are registered by the caller before the notification is sent | chosen (the driver cannot register with the manager; the text only says the client "creates" a channel, which for a dynamic channel is a listener) |
| A device channel cannot be opened before the negotiation, twice at once, or after removal | chosen |
| Messages on the enumeration channel other than the first Select Version Response are discarded with no answer | stated for out-of-sequence messages (3.1.5); that no Error Response goes out on the enumerator is chosen (3.2.5 asks for one on a device channel only) |
| A deactivated device fails everything but Activate with `NotInitialized`; Activate counts, Deactivate must be repeated as often | stated (3.1.1) |
| A Sample Request outside Streaming fails with a Sample Error Response: `NotInitialized` when deactivated (stated 3.1.1, 3.2.5.24), `InvalidRequest` when only activated (code chosen) | mixed |
| A Sample Request for a stream index that exists but was not started: `InvalidRequest`; one that does not exist: `InvalidStreamNumber` | codes chosen |
| A malformed request, a header version other than the negotiated one, a message type the server never sends, a version 2 message under version 1: Error Response `InvalidMessage` | SHOULD for malformed (3.2.5); the rest is the reading of the code's description ("the protocol version or message type is unexpected") |
| Start Streams: each index must exist (`InvalidStreamNumber`), each format must equal an entry of the stream's list including its flags (`InvalidMediaType`), no index twice (`InvalidRequest`); a second Start while Streaming is `InvalidRequest` | the format rule is stated (3.1.1, "MUST include a stream format from this list"); the codes and the duplicate and second-start rules are chosen |
| The started format becomes the Current Media Type of its stream and marks it Selected | chosen |
| Stop Streams while only Activated succeeds | chosen (idempotent; the text defines the Streaming to Activated transition only) |
| Deactivate while Streaming stops the streams first, then releases the backend; a closed channel does both | stated that the client SHOULD free resources (3.2.5.21); the stop on close is chosen |
| A Sample Request the backend cannot answer yet is held until the caller pushes a sample or fails it; a bounded count are held | stated "when a new sample is ready" (2.2.3.14); the holding and its bound are chosen |
| Property list, value and set: version 2 only; a property is found by set and id in the caller's list: `SetNotFound` when no property of that set is listed, `ItemNotFound` otherwise | version 2 stated; which code for which miss is chosen (the descriptions say "does not support the requested property" and "property set") |
| Set Property Value: Manual needs the manual capability and a value in `[MinValue, MaxValue]`, Auto needs the auto capability and ignores the value; a violation is `OperationNotSupported` (capability) or `InvalidRequest` (range, unknown mode) | Auto ignoring the value is stated (2.2.3.20); the rest is chosen |
| Property descriptions accepted by `add_device`: set 1 with ids 1 to 6, set 2 with ids 1 to 5, capabilities 1 to 3, `MinValue` not above `MaxValue` | ids and sets stated (2.2.3.17.1); the capability and range checks are chosen |
| A list must hold a whole number of elements and the stated count; octets after the last field are an error | stated for the count derivation (3.2.5.12); the rest is chosen |
| `Selected` and `CanBeShared` other than 0 or 1 are refused on decode | chosen (the text says "MUST be set to 1 ... otherwise 0") |
| Unlisted `Format` values and unknown flag bits are carried, not refused, by the decoder; the driver rejects an unlisted format in Start Streams through the list match | chosen |
| Channel names are ASCII only (the field is "ANSI") | chosen |
| The bounds of `CameraLimits` (devices 16, streams 16, media types 512, properties 64, held requests 8, sample 8 MiB, events 256, queue 64), the 512-unit device name bound and the 256-character channel name bound (whether the NUL counts is open) | chosen |

## Where the specification disagrees with itself

The annotations of 4.2.1 and 4.3.1 write the channel name as `Camera_Device_0` and `Camera_Device_1` while the octets spell
`RDCamera_Device_0` and `RDCamera_Device_1`; the test uses the octets. The Property List Request section (2.2.3.16) calls
its own message a "Stream List Request" in the text; its MessageId (20) and the 3.2.5.16 text say property list.
`DefaultValue` is described in 2.2.3.17.1 as "the step value that SHOULD be used"; the 4.6.2 dump (default 128 for a
brightness of 0 to 255 with step 1) reads as a default value, and that is how the field is documented here.

## What stays unverified

- Everything chosen above is unconfirmed against a real Windows server; no capture exists (row `Camera channels against
  a live server`, ignored stub `camera::live_server_exchange`).
- Section 3.3 (the server) was not read; the client behaviour of 3.2 is what the driver follows.
- The vectors for the header-only and one-octet messages (Success, Activate, Deactivate, Stream List Request, Media Type
  List Request, Current Media Type Request, Stop Streams, Sample Error, Property List Request) are derived from the field
  tables, not from a dump (4.4.1 to 4.4.3, 4.4.5, 4.4.7, 4.4.9, 4.5.4 and 4.6.1 were not read).
- The codec content of a sample is not examined: the crate carries opaque octets (H.264 start codes and SPS/PPS per
  2.2.3.8.1 are the caller's business).
- Whether Windows servers open the device channels strictly after the notification, and at which priority, was not examined.
- Additive, 2026-12-04: the handlers implement `DvcHandler::as_any` and `CameraClient::from_handler` reads a clone of the
  client back from a `DvcManager` (`dvc.md`); nothing else changed. Test: `camera::a_camera_client_is_read_back_from_a_registered_handler`.
