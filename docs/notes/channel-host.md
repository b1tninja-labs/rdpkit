# Notes: static channels in the `Session` and the `ChannelHost` (`src/session.rs`, `src/channel_host.rs`, `tests/session_channels.rs`)

Written 2026-12-04, owner direction of the same day: native first-party libraries, no third-party dependency. The channel
modules (`clip_session`, `rdpsnd`, `rdpdr`, `rail`, `dvc_manager`) were each built against their own PDUs; this change makes
the `Session` host them. No specification text is held here.

## What was read

Through `openspecs_read` on 2026-12-04 unless noted.

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-RDPBCGR 2.2.1.3.4, 2.2.1.3.4.1 | read | `CS_NET` is a `channelCount` (at most 31) and that many `CHANNEL_DEF`; the name is eight octets, seven ANSI characters and a NUL; the options table: `INITIALIZED`, `ENCRYPT_*` unused and ignored by the server, `PRI_HIGH`/`PRI_MED`/`PRI_LOW` ("MUST be sent with ... MCS priority"), `COMPRESS_RDP` ("if RDP data is being compressed"), `COMPRESS` ("regardless"), `SHOW_PROTOCOL` ignored by the server, `REMOTE_CONTROL_PERSISTENT` |
| MS-RDPBCGR 2.2.1.4.4 | read | `channelIdArray` corresponds in position to the requested channels; the I/O channel id comes first; the pad rule |
| MS-RDPBCGR 2.2.6.1 | read | The Virtual Channel PDU: security header present only when level and method are both non-zero, non-FIPS header for client to server with methods 40, 56 and 128 bit, FIPS header for FIPS; `virtualChannelData` at most 1600 octets unless `VCChunkSize` says more |
| MS-RDPBCGR 2.2.6.1.1 | read | `CHANNEL_PDU_HEADER`: `length` is the whole uncompressed length; the flags `FIRST`, `LAST`, `SHOW_PROTOCOL` (0x10, "the header MUST be visible to the application endpoint"), `SUSPEND` and `RESUME` ("only valid in server-to-client", ignored client to server), `SHADOW_PERSISTENT` (ignored), the three compression bits and `CompressionTypeMask` with its four types; a chunk with neither `FIRST` nor `LAST` is from the middle of a sequence |
| MS-RDPBCGR 2.2.7.1.10 | read | `VCChunkSize`: from the server it is the maximum chunk; the client's value is ignored by the server; 1600 to 16256; flags `VCCAPS_COMPR_SC` and `VCCAPS_COMPR_CS_8K` |
| MS-RDPBCGR 3.1.5.2.1 | read | Sending: client to server compression is RDP 4.0 bulk compression and "SHOULD" precede encryption; with `VCChunkSize` absent from either set the data is at most 1600; with it in both, at most the server-to-client value; each chunk its own PDU; `FIRST` and `LAST` rules; chunked data MUST carry `SHOW_PROTOCOL` |
| MS-RDPBCGR 3.1.5.2.2 | read | Receiving: decompress after decryption; a chunk with neither flag and no sequence under way "can be dispatched" whole; with `SHOW_PROTOCOL` the Channel PDU Header "MUST also be dispatched to the endpoint"; chunked data follows 3.1.5.2.2.1 |
| MS-RDPECLIP 2.1 | read | The channel name is `CLIPRDR` |
| T.125 (02/98) Part 3 `DataPriority` (`pdftotext` on the pinned PDF; `itu_*` does not know T.125) | read | `top` 0, `high` 1, `medium` 2, `low` 3 |
| MS-RDPERP 3.2.5.1.3, 3.2.5.1.4, 3.2.5.1.5, 2.2.1.1.1, 2.2.1.1.2, 2.1 | read earlier (`docs/notes/rail.md`), not re-read | `INFO_RAIL`, `INFO_HIDEF_RAIL_SUPPORTED`, both capability sets, the icon-cache minimum, the channel name `RAIL` |
| MS-RDPBCGR 3.1.5.2.2.1, 3.1.8.x (compression), 2.2.1.11.1.1 (Client Info compression flags) | not read here | `channel.rs` cites 3.1.5.2.2.1; no compression is implemented |

## What the session does with a static channel

- **Requesting.** `Session::set_static_channels(&[(name, options)])` replaces the `CS_NET` block of the caller's Conference
  Create Request (or inserts one after the last core or security block) when the Connect Initial is sent. A name is one to
  seven printable ASCII characters without a space (the specification says "ANSI characters"; the narrower set is this
  crate's), compared exactly; at most 31; no repeats (not stated; two channels of one name could not be told apart).
  `CHANNEL_OPTION_COMPRESS` is refused with `Unsupported` because the session cannot compress; `COMPRESS_RDP` is accepted
  (it only applies when RDP compression runs, and none is negotiated). A request to a session whose GCC data does not decode
  is `Invalid`. Without the setter the channels of the caller's Connect Initial are used as before.
- **Learning and joining.** Unchanged: the Server Network Data ids are matched to the requested names by position
  (2.2.1.4.4), joined one at a time after the user and I/O channels (and the message channel), and the skip rule of 3.2.5.3.8
  still applies. New accessors: `static_channel_id(name)`, `static_channel_name(id)`, `static_channels()`.
- **Receiving.** Chunks are reassembled per channel (`channel::Reassembler`, 4 MiB) and arrive as `Event::ChannelData`. The
  event keeps its fields (`channel_id`, `data`): a `name` field would break every pattern that matches it (`src/trace.rs`,
  `tests/session_flow.rs`), so the name comes from `static_channel_name`, which `ChannelHost` uses.
  `Session::set_raw_dvc(true)` makes `drdynvc` arrive the same way instead of as `Event::Dvc` and `Event::DvcMessage`, for a
  caller that attaches the DVC manager.
- **Sending.** `send_channel(name, message)` chunks and encrypts as `send_static_channel` did and picks the chunk size and the
  priority below; `send_channel_chunks(name, chunks)` takes chunks the caller built (for example from
  `clip_session::encode_for_channel`), checks all of them first (header present, data not over the chunk size, no compression
  bit) and queues none when one fails.
- **Chunk size.** `Session::send_chunk_size()` is 1600 unless this end's Confirm Active (`Config.capabilities`, e.g. from
  `CapabilityProfile::with_virtual_channel_chunk`) and the server's Demand Active both carry a `VCChunkSize`, in which case it
  is the server's value when it lies in 1600..=16256 (3.1.5.2.1, 2.2.7.1.10). A server value outside the range is not used
  (1600), not an error. Re-read at every Demand Active. The client's own value only gates the use of the server's; the server
  ignores it.
- **Priority.** A channel's `CHANNEL_OPTION_PRI_*` selects the MCS `dataPriority` of what is sent on it: high 1, medium 2,
  low 3 (T.125); with none set it stays high (1), as every send did before. Receipt is not affected. The mapping of the three
  options to the T.125 names is this crate's reading ("MUST be sent with high MCS priority" and its siblings do not name the
  T.125 value).
- **Flags.** What is handled: `FIRST`, `LAST` and the middle (reassembly, ordering and length checks); `SHOW_PROTOCOL` is set on
  chunked data when sending (3.1.5.2.1) and ignored when receiving (see below); `SHADOW_PERSISTENT` ignored; `SUSPEND` and
  `RESUME`: a received chunk that carries one records it (`channels_suspended()`; RESUME wins when both are set) and a chunk
  with `length` zero and no data is control only and is not delivered. **The session does not hold back what the caller
  sends while suspended**: the text says "all virtual channel traffic MUST be suspended" without saying whose, so the flag is
  informational and the reading is unverified.
- **What is not handled.** Bulk compression: a chunk with `CHANNEL_PACKET_COMPRESSED`, `AT_FRONT` or `FLUSHED` is refused
  with `Unsupported` (so the session fails), no `VCCAPS_COMPR_*` flag is ever advertised, and `send_channel_chunks` refuses
  such a chunk. The Channel PDU Header is never dispatched to the endpoint when the server sets `SHOW_PROTOCOL` on a
  single-chunk message (3.1.5.2.2 says it MUST be): the endpoint gets the data only. Both are the `[open]` row
  `session_channels::static_channel_compression_and_show_protocol_headers`. The orphan-chunk dispatch of 3.1.5.2.2 stays the
  `Reassembler` option it was (`with_orphan_dispatch`, off).
- **Encryption.** Unchanged: under Standard RDP Security the chunks are protected with the non-FIPS or FIPS header
  (`docs/notes/session.md`, which already lists that no page read says it for channels specifically beyond 2.2.6.1). The tests
  run with no encryption (the headerless form of 2.2.6.1).

## RAIL on the session

`Session::set_remote_programs(RemoteProgramsCaps, WindowListCaps, hidef)`, before the Connect Initial:

- adds the channel `RAIL` (options `INITIALIZED | ENCRYPT_RDP`, no priority or compression; this crate's choice, both bits are
  ignored by the server) when the channel list has none, so a caller that sets the channel list or uses the host need not list
  it;
- sets `INFO_RAIL` in the Client Info the session sends (`set_client_info`), and `INFO_HIDEF_RAIL_SUPPORTED` when `hidef`
  (MS-RDPERP 3.2.5.1.3, 3.2.5.1.5 as read for `rail.md`); a caller that builds its own Client Info sets the flag itself;
- puts both capability sets in the Confirm Active, replacing any such set already in the list: the Remote Programs set as
  given, the Window List set as `WindowListCaps::confirm` computes it from the server's (3.2.5.1.4: the minimum of both for
  the icon caches; the level minimum is that function's choice, `rail.md`). The sets are sent whether or not the server
  advertised them (the sets 2.2.1.1.1 and 2.2.1.1.2 are the client's declaration; what a server does without them is not
  stated in the pages read);
- keeps the server's two sets (`server_remote_programs()`, `server_window_list()`, `None` when absent or when they do not
  decode: the 4.1.13 dump carries both with level zero) for the `rail::Policy::server_rail_level` of the client machine.

The `RailClient` is started by the host when the channels are joined, so its handshake timer, if any, runs from there.

## The host

`ChannelHost` keeps, per channel name, a `Box<dyn ChannelEndpoint>`. The trait is whole messages in, whole messages out
(`start`, `receive`, `drain`, plus `options` and the `Any` accessors). The five adapters wrap the drivers:

| Adapter | Name | Driver call | Notes |
| --- | --- | --- | --- |
| `SndChannel` | `RDPSND` | `SndClient::receive(msg, now_ms as u32)`; each `SndPdu` is encoded | events kept; the Wave PDU of a WaveInfo is its own channel message, as the driver expects |
| `DriveChannel<B>` | `RDPDR` | `rdpdr::Session::receive(msg)`; `Output::send` is already encoded | `queue(Output)` for the result of `add_drive` and the like |
| `RailChannel` | `RAIL` | `RailClient::start` at join, `receive(now, msg)`; each `ClientPdu` is encoded | `send(now, &ClientPdu)` checks and queues; `poll(now)` runs the timers |
| `ClipChannel` | `CLIPRDR` | `ClipSession::start` (a client sends nothing), `receive_bytes(msg)`; each `ClipPdu` is encoded | `send(&ClipPdu)` queues the result of `local_copy` and the like |
| `DvcChannel` | `drdynvc` | `DvcManager::handle(msg)`; `next_outbound` drained after every call | `queue_message(id, payload)`; tunnel-routed PDUs kept for `take_tunnel_outbound` |

Every adapter requests its channel with `DEFAULT_CHANNEL_OPTIONS` (0xC0000000). Errors of the drivers are rendered as text
(`EndpointError`); the caller decides what a failed channel means (the DVC manager is dead after an error, MS-RDPEDYC
3.1.5.2.4, and the caller ends the channel).

`handle_event` consumes `Event::ChannelData` of attached channels and starts the endpoints on `Event::ChannelsConnected`,
then pumps; output that cannot be sent (the session is before the joins or waiting for the client random) stays queued and
goes out with the next call that finds the session in `AwaitDemandActive`, `Finalizing` or `Active`.

## Hooks the drivers lack (follow-ups, nothing edited)

- `DvcManager` has no accessor for a registered handler, so the events of `egfx_client` and `camera` (handlers under the DVC
  manager) cannot be taken back through the host once registered; a handler that must report shares its state with the
  caller (a shared queue) or the manager gains `handler_mut(name)`.
- `RailClient::receive` returns `ClientPdu` values and `RailClient::send` returns bytes; the two shapes are bridged in the
  adapter, but a single `Output` of encoded octets (as `rdpdr::Output` has) would remove the encode step and its error path.
- `RailClient` has no hook for learning the server's `RailSupportLevel` after construction: `rail::Policy` carries
  `server_rail_level`, which is known only after the Demand Active (`Session::server_remote_programs`), so the policy must be
  built after it or the client rebuilt. A `set_server_rail_level` would let the host do it.
- No driver reports which `CHANNEL_DEF` options it wants; the adapters carry the default.

## Tests

`tests/session_channels.rs`: 17 tests (16 pass, 1 `#[ignore]` stub). The server stream is the 4.1.x dumps with the Server
Network Data replaced and the Demand Active's RAIL and Window List sets replaced; the peers of the drivers are this crate's
own (`ClipSession` as the server, the PDU encoders for RDPSND, DVC, RAIL and RDPDR), so they show that the ends agree, not
that Windows agrees. Mutation checks, each reverted: not rewriting `CS_NET`; ignoring the priority options; ignoring the
server's chunk size, and using it without the client's; ignoring raw DVC mode; not setting `INFO_RAIL`; not setting the HiDef
flag; not adding the capability sets; not confirming the window caps; not adding the RAIL channel; not tracking `SUSPEND`;
delivering a control chunk; not starting the endpoints; pumping before the session can send; allowing
`CHANNEL_OPTION_COMPRESS`; dropping the compression check of `send_channel_chunks`; not consuming the event; allowing
duplicate names; not enabling raw DVC from `configure`; sending by name at 1600 regardless. All failed at least one test.

Unverified: everything above that rests on the crate's own peers; the priority mapping; the suspend reading; the options
given to the `RAIL` channel; that a server accepts a Confirm Active with the RAIL sets when it did not advertise RAIL.
