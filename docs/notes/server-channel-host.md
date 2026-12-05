# Notes: the server channel host (`src/server_channel_host.rs`, `tests/server_channel_host.rs`)

Written 2026-12-04 on the owner's direction of the same day: native first-party libraries, no third-party dependency.
`ServerChannelHost` is the server-side counterpart of `ChannelHost` (`docs/notes/channel-host.md`): it routes the
static channel messages a `ServerSession` reassembles to attached server drivers and sends what they produce back
through `ServerSession::send_channel`. No specification text is held here.

## What was read

Nothing new. This change is behaviour over drivers that were each built against their own pages, and over the
`ServerSession` API; every protocol fact it relies on is cited where the driver was built:

| Driver | Where its readings are recorded |
| --- | --- |
| `clip_session::ClipSession` (server role) | `docs/notes/clip-session.md` (MS-RDPECLIP 3.3.5.1) |
| `rdpsnd::SndServer` | `docs/notes/rdpsnd.md` (MS-RDPEA 3.1.5, 3.3) |
| `rdpdr_server::Server` | `docs/notes/rdpdr.md` (MS-RDPEFS 3.1.3, 3.3) |
| `rail_server::RailServer` | `docs/notes/rail.md` ("The server": MS-RDPERP 3.3) |
| `dvc_server::DvcServerManager` | `docs/notes/dvc-server.md` (MS-RDPEDYC 3.3) |
| `egfx_server::EgfxServer` | `docs/notes/egfx-server.md` (MS-RDPEGFX 3.2) |
| `ServerSession` | `docs/notes/server-session.md` |

No `openspecs_*` page was read for this change.

## What the host does

- **Attach.** `attach(name, endpoint)` takes the same names the client host takes (one to seven printable ASCII
  characters, no repeat, at most 31). The names are the ones the client requests: `CLIPRDR`, `RDPSND`, `RDPDR`, `RAIL`,
  `drdynvc` (the constants of the adapters). The host does not choose channels: the client's Network Data does, and the
  session grants what it asked.
- **Granted or not.** An attached channel the session did not grant (the client did not request it) is never started and
  nothing is sent on it. `ungranted(&session)` lists them. Reading: this is a client choice, not an error.
- **Start.** An endpoint is started when `ServerEvent::ChannelsConnected` and `ServerEvent::Active` have both been
  seen, and its channel is granted. The client host starts at the join because a client may send on a joined channel;
  `ServerSession::send_static_channel` refuses before `Active`, so a server end that started at the join would have its
  first messages refused. Whether Windows servers wait for the same point is **unverified**; the two events arrive in
  that order in every connection the tests run, and the host does not depend on the order.
- **Observing the session.** `ServerEvent::ClientInfo` and `ServerEvent::ClientCapabilities` are offered to every
  endpoint (`observe`) before it is started. Only the RAIL adapter uses them: `INFO_HIDEF_RAIL_SUPPORTED` from the Client
  Info flags and the two RAIL capability sets from the Confirm Active, which it hands to `RailServer::confirm_active`
  (MS-RDPERP 3.3.5.1.3 to 3.3.5.1.5 as `rail.md` records them). No endpoint stores a credential; the Client Info event is
  read for one flag.
- **Routing.** `ServerEvent::ChannelData` of an attached channel is handed to its driver and consumed (`handle_event`
  returns `true`); of any other channel it is left to the caller (`false`). A driver error is returned as
  `HostError::Endpoint { channel, error }` (the type of the client host) and the message is dropped; everything else
  stays queued and the other channels keep working.
- **Pumping.** `pump` collects what the drivers queued by direct calls (`drain`) and sends everything, in order, through
  `send_channel`; while the session is not `Active` the messages stay queued and nothing fails. `poll(now_ms)` runs the
  timers of the started drivers (`SndServer::poll`, `Server::poll_timeouts`, `RailServer::poll`) and pumps.
- **No clock, no RNG.** `now_ms` is the caller's.

## The adapters

| Adapter | Starts with | Notes |
| --- | --- | --- |
| `ClipServerChannel` | the server's Capabilities and Monitor Ready (`ClipSession::start`) | events kept for `take_events` |
| `SndServerChannel` | the Server Audio Formats and Version PDU | `send_sample` queues the `WaveInfo` and Wave messages in order; UDP datagrams are kept for `take_udp` (the caller owns that transport) |
| `DriveServerChannel` | the Server Announce Request, then `user_logged_on()` | see below; `send_request` queues a Device I/O Request and returns its `CompletionId` |
| `RailServerChannel` | the Handshake or HandshakeEx | fails to start when the client did not send both RAIL sets |
| `DvcServerChannel` | the Capabilities Request | `create_channel`, `send`, `close` queue; handlers' `outgoing` is collected by `DvcServerManager::poll` at every pump; tunnel-routed PDUs are kept for `take_tunnel_outbound` |
| `EgfxServerHandler` | (a `DvcServerHandler`, not an endpoint) | wraps `EgfxServer`; `open` opens the driver, `message` feeds it and returns its output, `outgoing` returns what the caller drew since the last pump, `close_requested` is `should_close` |

## Readings chosen (each unverified unless said otherwise)

- **User logged on at start.** `DriveServerChannel` calls `Server::user_logged_on()` when the channel starts, so the
  Server User Logged On PDU follows the client's capabilities (MS-RDPEFS 3.3.5.1.5 says the PDU is sent when the user has
  logged on). A session that is `Active` has had its Client Info and licensing; this crate reads that as the user having
  logged on. `with_logged_on(false)` leaves the call to the caller (`server_mut().user_logged_on()` and `queue`).
- **RAIL needs the client's sets.** The server's own Remote Programs and Window List sets go into
  `ServerConfig::capabilities` (the caller builds them from `RailServer::demand_active_caps` as `CapabilitySet::Unknown`);
  the host cannot do it because the Demand Active is built inside `ServerSession::new`'s configuration. A client that
  sent no sets (it did not call `Session::set_remote_programs`) makes `start` fail with an error that says so, rather
  than letting `RailServer::start` report an unrelated state error.
- **Handler output goes out at the pump.** `DvcServerManager::poll` is called from `drain`, so a handler's `outgoing` (and
  the drawing a caller does through `EgfxServerHandler::server_mut`) is sent by the next `pump` or `handle_event`, not
  at the moment of the call.
- **Ordering.** Messages go out in the order the host collected them: start output, then received-message answers, then
  `drain` output of each endpoint in attach order. Two endpoints' messages are not ordered against each other beyond that.

## Follow-ups (nothing here edits `server_session.rs`)

1. **`VCChunkSize` (closed).** `ServerSession::send_channel` already follows the negotiated value
   (`ServerSession::send_chunk_size`, `server-session.md`): MS-RDPBCGR 3.1.5.2.1 (read 2026-12-04) says the data on the wire
   is at most 1,600 octets unless the server's Virtual Channel set carries `VCChunkSize` and the client's set carries the field
   too, then at most the server's value; 2.2.7.1.10 says the client's value is ignored by the server. So the client does not
   choose the size, the host needs no hook, and the host test
   `server_channel_host::server_output_uses_the_servers_chunk_size_when_the_client_sent_one_too` counts the packets for
   six server and client combinations through the host and the client `Session`. The session is unchanged.
2. **Session end (closed).** `ServerChannelEndpoint::ended` is called once on every started driver when the host sees
   `ServerEvent::Disconnected`, or finds the session `Disconnected` or `Failed` in `handle_event`, `poll` or `pump` (a local
   `disconnect` and a failure raise no event). The `rdpdr` adapter calls `Server::terminate` (outstanding requests are
   reported `Aborted` with `ChannelClosed`, MS-RDPEFS 3.1.5.1), the audio adapter calls `SndServer::close` and drops the Close
   PDU (the transport is gone), the `rail` adapter, whose driver has no end, refuses sends and receives itself; the clipboard
   and dynamic channel adapters keep the default (nothing). Afterwards the host starts, delivers, polls and sends nothing
   and clears what was queued. Tests: `drivers_are_terminated_when_the_session_ends` (three ways of ending),
   `the_remote_programs_driver_refuses_work_after_the_session_ends`. Whether a Windows server sends anything on a failed
   session is not read.
3. **Static channel compression and the Channel PDU Header on the server side** are the session's (`server-session.md`).
4. **Reactivation.** `ServerSession` does not reactivate, so the host never restarts an endpoint; when it does, a second
   `Active` must restart the drivers (or leave them), which is a decision for that change.
5. **Multitransport tunnels.** `DvcServerChannel` keeps tunnel-routed PDUs; nothing reads a tunnel on the server side yet.
   The static channel tunnelling below does not need one: it runs over `drdynvc` until the caller soft-syncs, and soft-syncing the tunnelled channels (a SHOULD, 3.1.5.4.3) is the caller's.

## Tests

`tests/server_channel_host.rs`: a `ServerSession` with a `ServerChannelHost` (audio server, clipboard server, drive server,
a dynamic channel "echo" created before the channel even starts) against the crate's client `Session` with a `ChannelHost`
(`SndClient`, clipboard client, the `rdpdr` client over an in-memory backend, a `DvcManager` echo handler), through the whole
connection sequence over a byte pipe with the TLS step stubbed, in both directions: an audio sample longer than a chunk is
played and confirmed and audio is closed, a clipboard copy and a 4000-octet data transfer each way, an announced drive is
opened and 5000 octets read through three chunks, a dynamic channel carries a 9000-octet message and a handler's
spontaneous output; the graphics server is created on `drdynvc` and its fill reaches the client's surface and is
acknowledged; RAIL handshakes and executes (and the HIDEF flag reaches the server). Hand-built tests cover the start
gating (the log of when `RDPSND` is started per event), an ungranted channel, an unattached channel, a driver error with
its channel named, output held before `Active`, name validation and the timers. Each behaviour was broken once and the
test that names it failed (20 mutations; the two that first survived, the RAIL start message and the HIDEF flag, got the
two assertions that now kill them).

Both ends share this crate's primitives and readings, so a misreading shared by both would pass; nothing here ran against a
Windows client.

## Static channels over dynamic channels (2026-12-04)

Read through `openspecs_read`: MS-RDPEDYC 3.1.5.4.1 (and 3.1.5.4.2 to 3.1.5.4.5 as recorded in `dvc-server.md`), MS-RDPBCGR
2.2.1.3.8 and 2.2.1.4.6 (the flag layouts: header and one 32-bit `flags`; 0x100 `TRANSPORTTYPE_UDP_PREFERRED`).

| Text | Built |
| --- | --- |
| 3.1.5.4.1: both blocks carry `TRANSPORTTYPE_UDP_PREFERRED`; MUST NOT be used unless both support it | `static_channel_tunnelling_supported(client, server)`: the client's flags are read from `ServerEvent::BasicSettingsExchanged` (its `CS_MULTITRANSPORT` block); the server's are `set_server_multitransport`, because `ServerSession` keeps its `multitransport` configuration private (a follow-up would be an accessor there) |
| 3.1.5.4.1: static channels stay joined; no data on them but `drdynvc` | data that arrives on a tunnelled channel is consumed and dropped; nothing is sent on it; the driver's `start`, `receive`, `poll` and `drain` output goes to the dynamic channel |
| 3.1.5.4.2: a Create Request per static channel except DRDYNVC | once, when the channels are connected and the session is active, before any endpoint starts: `enable_static_channel_tunnelling` and `create_static_channel(name)` for every attached, granted channel but `drdynvc`; without an attached, granted `DvcServerChannel` nothing is tunnelled |
| 3.1.5.4.2: incoming data is not reassembled | the handler the host creates reassembles the blocks into whole messages for the unchanged drivers: `FIRST` starts, `LAST` completes, and `MAX_TUNNELLED_MESSAGE` (16 MiB, the host's own bound, the manager has none) drops a larger message whole |

Readings (unverified): a client that refuses the Create Request leaves the channel unserved, with no fallback to the static
channel (`tunnel_refused`), since the text forbids data there; the channel's start message (for example the Server Audio Formats)
waits for the dynamic channel to open; a closed dynamic channel drops what the driver later queues; the tunnelled drivers run
before the `drdynvc` endpoint collects at each pump so their answers leave in the same pump. The client `ChannelHost` does not
register tunnelled channels itself: the test registers `DvcManager::register_static_channel` handlers by hand, and the client
side stays the caller's.

Tests (`tests/server_channel_host.rs`): the real audio driver negotiates and streams a sample over the tunnel into the real client
driver; 100,000 octets go up and 70,000 down with the FIRST and LAST flags and the total on each block; the client's three static
channels receive nothing and stray data on them is dropped without an error; a client without a handler gets a refusal; the four
flag combinations that lack the flag on one side tunnel nothing. Mutations (the static-data drop, the flag check, LAST handling, the
emit routing, the client flag read, the pump of the inbox, the `drdynvc` exclusion) each failed a test; clearing the partial
message at FIRST survives because the manager already ends on a FIRST inside a message (equivalent).
