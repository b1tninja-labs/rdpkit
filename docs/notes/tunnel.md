# Notes: rows `rdp.tunnel` and the tunnel parts of `rdp.dvc.manager` (`src/tunnel.rs`, `src/dvc_manager.rs`)

Read through `openspecs_read` on 2026-12-03; no specification text is held here, facts are listed by reference. The
owner decision D6 (`ROADMAP.md`) is whether to carry the UDP transports at all; nothing here opens a socket, runs a
timer or speaks DTLS. What is built is the codec and the state a caller needs to drive a tunnel it owns.

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-RDPEMT 1.3.1, 1.3.2 | read | A tunnel is created by the client sending Tunnel Create Request after the (D)TLS channel is up; the server answers; both then exchange data in message mode. TLS secures the reliable tunnel, DTLS the lossy one. With soft-sync the Initiate Multitransport Response goes to the server after each transport is created and the tunnels carry no DVC data until soft-sync completes. |
| MS-RDPEMT 2.2.1.1 | read | `RDP_TUNNEL_HEADER`: `Action` (4 bits, low nibble), `Flags` (4 bits, MUST be zero), `PayloadLength` (u16), `HeaderLength` (u8, includes the subheaders), then `SubHeaders`. Actions 0, 1, 2 |
| MS-RDPEMT 2.2.1.1.1 | read | `RDP_TUNNEL_SUBHEADER`: `SubHeaderLength` (u8, at least 2), `SubHeaderType` (0 request, 1 response), data. Request type covers Bandwidth Measure Start, Stop and Network Characteristics Result; response type the Bandwidth Measure Results |
| MS-RDPEMT 2.2.2.1, 2.2.2.2, 2.2.2.3 | read | Create Request (`RequestID`, `Reserved` = 0, 16-octet `SecurityCookie`), Create Response (`HrResponse`), Data (`HigherLayerData`) |
| MS-RDPEMT 3.1.5.1 to 3.1.5.5 | read | Message mode, `PayloadLength` excludes the header, `HeaderLength` is 4 on create PDUs and the payload offset on data PDUs; no data before a successful create response |
| MS-RDPEMT 3.2.5.1, 3.3.5.1 | read | Server matches `RequestID` and cookie; a client MUST disconnect on a failed `HrResponse` |
| MS-RDPEMT 4.1, 4.2 | read | The two dumps; both are vectors in `tests/tunnel.rs` |
| MS-RDPBCGR 3.2.5.14 | read in full | Start 0x0014 and 0x0114 clear and start, 0x0114 stores the sequence number; Stop 0x0429 answers over the reliable tunnel in a subheader; Stop 0x0629 answers over the lossy tunnel in a subheader only if the sequence number equals the store; the byte count after the tunnel header only |
| MS-RDPBCGR 3.2.1.17, 3.2.1.18, 3.2.2.2 | read | The stores are named and one line each; they say nothing about overflow or resolution |
| MS-RDPBCGR 2.2.14.1.1, 2.2.14.1.2, 2.2.14.1.4, 2.2.14.2.2 | read | Already implemented in `redirect`; re-read for the tunnel request types and the `responseType` 0x000B |
| MS-RDPEDYC 3.1.5.3, 3.1.5.4, 3.1.5.4.1 to 3.1.5.4.5, 3.2.5.3.1, 3.2.5.3.2, 3.3.5.3.1, 3.3.5.3.2, 2.2.5.1.1 | read | Soft-sync, per-channel switching, "consistently use either" a tunnel or the static channel after the PDU, no tunnel reading before the request, each tunnel type and channel id in at most one list |
| MS-RDPEMT 1.3.3, 1.4 to 1.9, 3.1.1 to 3.1.4, 3.2.1 to 3.2.4, 3.3.1 to 3.3.4, 5; MS-RDPEUDP; MS-RDPEUDP2 | not read | Termination, the server's connection store and the transports themselves |

## What is implemented

- `tunnel::TunnelPdu` (create request, create response, data with subheaders) and `Subheader` (auto-detect request,
  auto-detect response, unknown kept). One decode takes exactly one message.
- `tunnel::TunnelClient`: the client end of one tunnel, `Reliable` or `Lossy`. It builds the create request, waits for a
  successful response, hands data payloads out and answers the bandwidth measurement in subheaders: Start 0x0114 stores
  the sequence number and starts the timer, Stop 0x0629 answers only for the stored number; the reliable tunnel answers
  0x0014 and 0x0429. `now_ms` is the caller's clock; the crate has none.
- `dvc_manager`: `Route`, `Outbound`, `DvcManager::tunnel_ready`, `tunnel_closed`, `handle_routed`, `send_routed`, the
  `PriorityScheduler` and `queue_message` / `next_outbound`, compressed data PDUs. The notes on those are in `dvc.md`.

## Decisions

- A subheader *is* the auto-detect message. The auto-detect structures begin with `headerLength` and `headerTypeId`,
  which are the `SubHeaderLength` and `SubHeaderType` octets, and 2.2.1.1.1 says the subheader "conforms to" the
  structure; the lengths 6, 14 and 18 agree with a `SubHeaderLength` that counts its own two octets. The other
  reading (a subheader wrapping a whole structure, the type octet repeated) would add two octets. Unverified against a
  peer: it is the first thing to test on one.
- `PayloadLength` counts what follows the whole header, subheaders included; a data PDU is `HeaderLength + PayloadLength`
  octets exactly. The two dumps have no subheaders, so this is a reading of 3.1.5.2 to 3.1.5.4.
- Octets counted into the Byte Count store: the payload of every datagram that arrives while a measurement runs,
  including the datagram that carries the Stop, and not the datagram that carries the Start. 3.2.5.14 says "any data
  from the server ... only the data following the Tunnel PDU Header"; the Start-and-Stop datagrams carry no payload
  in practice, so the choice rarely matters.
- 0x0629 answers on a match and keeps the measurement running on a mismatch (the text says only "skip step 2"). The
  first answer stops the timer and freezes the count; a repeated Stop with the stored number is answered again with the
  same values, because the answer travels on a lossy channel and the server may ask again. The text says to stop the
  timer only for 0x0429; stopping it at the 0x0629 answer is a choice. 0x0429 is answered once; a second Stop is ignored.
- Requests for the other tunnel (0x0114 and 0x0629 on the reliable tunnel, 0x0014 and 0x0429 on the lossy one), a
  connect-time form, an RTT request, a payload-bearing message and a response in a request's place are errors, not
  ignored. A datagram error never ends a tunnel except a refused create response (3.3.5.1).
- `HrResponse` is read as an HRESULT: negative is a refusal.
- `Subheader::Unknown` keeps an undefined `SubHeaderType` so an extension is not lost; the client ignores it.
- The security cookie is redacted in `Debug` of `TunnelPdu`, as `redirect::SecurityCookie` is.

## Inconsistencies in the specification

- MS-RDPEMT 3.1.5.4 says Tunnel Data PDUs carry `Action` 0x3; 2.2.1.1 and 2.2.2.3 say 0x2 and the Action table has no
  0x3. The crate follows 2.2.1.1 and 2.2.2.3.
- The text of the 4.1 dump as extracted lost its first three octets (the line starts at `04`). The annotation gives
  them (action and flags 0x00, `PayloadLength` 0x0018) and the offsets of the second line fix the length at 28, so the
  vector in `tests/tunnel.rs` restores `00 18 00` in front.
- MS-RDPBCGR 3.2.5.14 gives 0x0014 two homes (a reliable tunnel and the main connection after the sequence); only the
  tunnel one is here, the main-connection one is the `Session`'s.

## The `Session` side (2026-12-03)

Read through `openspecs_read`: MS-RDPBCGR 2.2.15.1, 2.2.15.2, 3.2.5.15.1, 3.2.5.15.2 and 3.2.5.14 again in full. The
page 3.2.5.15 itself has no text in the store; the two sub-pages carry it.

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-RDPBCGR 2.2.15.1 | read | The client SHOULD create the channel, secure it, then MUST send the Tunnel Create Request carrying the `requestId` and `securityCookie` |
| MS-RDPBCGR 3.2.5.15.1 | read | The client MUST attempt the sideband channel; the response SHOULD be sent if it cannot start one; with `SOFTSYNC_TCP_TO_UDP` on both sides the response MUST be sent whether creation succeeded or failed |
| MS-RDPBCGR 2.2.15.2, 3.2.5.15.2 | read | `S_OK` only to a server that advertised soft-sync; `E_ABORT` for failure; after a failure response the client MUST NOT create the channel; `initiator` is the user channel, `channelId` the message channel |
| MS-RDPBCGR 3.2.5.14 (0x0114, 0x0629) | read | One Timer, Byte Count and Sequence Number store for the client; 0x0629 answers only for the stored number, "MUST be encapsulated in an RDP_TUNNEL_SUBHEADER ... over the lossy UDP multitransport channel" |

Implemented in `Session` (all additive): `multitransport_request`, `accept_multitransport` (builds the `TunnelClient` for the
requested protocol and the create request), `refuse_multitransport` and `finish_multitransport` (the response),
`set_multitransport_softsync`, `handle_tunnel_datagram` (a tunnel run on the session's stores through
`TunnelClient::handle_shared`) and `take_lossy_tunnel_datagrams`.

Decisions, none stated by the text, all unverified against a peer:

- Soft-sync is derived from the 2.2.1.3.8 and 2.2.1.4.6 blocks (both sides must carry `SOFTSYNC_TCP_TO_UDP`, see `session.md`),
  and `set_multitransport_softsync` overrides it. Off: a success sends nothing (the text asks for a response only on failure), a failure sends
  `E_ABORT`. On: `S_OK` after success, `E_ABORT` after failure.
- A request stays pending until `refuse_multitransport` or `finish_multitransport`; eight are remembered, the oldest is
  dropped, and a repeated `requestId` replaces the earlier request. A finished or refused id cannot be accepted: that is
  the MUST NOT of 3.2.5.15.2.
- `handle_tunnel_datagram` gives the tunnel the session's clock (`set_time_ms`), so both paths read one timeline.
- A 0x0629 that arrives on the main connection is answered as the text says for the lossy tunnel: a tunnel Data PDU with the
  Bandwidth Measure Results in a subheader, queued for `take_lossy_tunnel_datagrams`, never as a main-connection PDU (the text
  gives it no such form). A different sequence number leaves the measurement running; the timer stops at the first answer
  and a repeated Stop is answered again, as in `TunnelClient`. Answers are produced only when `set_autodetect_answers` is on.
- A 0x0114 on the main connection stores the sequence number (3.2.1.18); before this change the session dropped it.
- Not done: the Byte Count of a 0x0114 measurement does not count main-connection frames (only `TunnelClient` counts tunnel
  payloads); 0x0014 counting on the main connection is as before.

## Left out

- (Done, see "The `Session` side" above.) The `Session` used to end its measurement at a 0x0629 on the main connection
  without an answer and did not see the tunnel.
- RDP-UDP (MS-RDPEUDP, MS-RDPEUDP2), TLS and DTLS, tunnel creation timing, termination (1.3.3), the server's side.
- (Done, see `dvc.md`.) Static virtual channel traffic tunnelled over dynamic channels (MS-RDPEDYC 3.1.5.4) and an RDP 8.0 Lite compressor for sent DVC data are built in the DVC manager, with the choices and unverified points listed there.

## The server end (2026-12-04)

`tunnel::TunnelServer` (`src/tunnel.rs`, `tests/tunnel_server.rs`, `tests/server_session_transport.rs`), the mirror of
`TunnelClient`. Read through `openspecs_read` on 2026-12-04:

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-RDPEMT 3.2.1 | read | the Connection Store: the request id and cookie sent in the Initiate Multitransport Request and a reference to the main connection; an incoming Tunnel Create Request is matched on both fields, and on a match the connection is handed to the main one |
| MS-RDPEMT 3.2.5.1 | read | the server compares `RequestID` and `SecurityCookie` with the stored pair; on a match it MUST send a Create Response with a successful HRESULT; with none it "can either close the connection to the client or send" one with an unsuccessful HRESULT |
| MS-RDPEMT 3.2.3, 3.2.4, 3.2.6, 3.2.7, 3.1.4 | read | each says "None": no timers, no initialization, no higher-layer events, no local events |
| MS-RDPEMT 3.1.5.5 | read | the protocol begins with the Create Request from the client; the client MUST NOT send data until it has a successful response, and the server MUST NOT send any until it received the request, processed it and sent the successful response |
| MS-RDPEMT 1.3.3 | read | there is no termination protocol: both ends drop the transports when the main connection ends |
| MS-RDPBCGR 3.3.1.14, 3.3.5.15.1, 3.3.5.15.2 | read | the Multitransport Request Data store (id, protocol, cookie) and what the request and the response do (see `server-session.md`) |
| MS-RDPEUDP | not re-read | `udp::Connection` already has both roles (`Config::client`, `Config::server`; `docs/notes/udp.md`); nothing was added there. The tunnel test runs the tunnel PDUs over both roles, in both modes, with no (D)TLS between |

What is built:

- `MultitransportRequestData` (id, protocol, cookie; the cookie is redacted in `Debug`), `TunnelServer::new(kind, &store)`,
  `handle(datagram)` returning `TunnelServerOutput` (`events`, `replies`), `encode_data`, `bandwidth_start`,
  `bandwidth_stop`, `network_characteristics_result`, `is_open`, `request`, and `TunnelServerEvent` (`Opened`, `Refused`,
  `Data`, `BandwidthResults`).
- `ServerSession` keeps the store (`multitransport_requests`) and learns of a tunnel (`multitransport_tunnel_opened`).

Decisions, none stated by the text, all unverified against a peer:

- **A match is on the id, the cookie and the kind.** The cookie is compared without an early exit. 3.2.5.1 names only the
  id and the cookie; a request whose protocol does not belong to the tunnel (a reliable request presented on the lossy
  tunnel) is refused as well, because the client creates the transport the request named. Refusal is a Create Response with
  `E_ABORT` (the text asks for "an unsuccessful HRESULT" and names none); the caller closes the transport afterwards, and
  every later call fails.
- **Replay.** The tunnel does not remember what the main connection removed: the caller builds a `TunnelServer` from
  `ServerSession::multitransport_requests()`, which drops a request once `multitransport_tunnel_opened` was called for it
  or the client answered `E_ABORT`, so a second Tunnel Create Request with the same pair is refused.
- **The measurement is the mirror of the client's rules** (3.2.5.14 as the client implements it): Bandwidth Measure Start
  0x0014 on the reliable tunnel and 0x0114 on the lossy one, then data PDUs (the payload the client counts), then the
  Stop 0x0429 or 0x0629 with the sequence number of the Start (the lossy client answers a Stop only for the number it
  stored). One sequence counter numbers starts and Network Characteristics Results (from zero, wrapping).
- **Results.** Results for the measurement in progress become an event with `(byteCount * 8) / timeDelta` kilobits per
  second (3.3.5.14 step 3; `None` for a zero delta, saturating at `u32::MAX`); results with another sequence number, or
  with none started, are ignored (a lossy answer can be repeated or late); the connect-time form (`responseType` 0x0003)
  and an auto-detect request, which only a server sends, are errors. A datagram error does not end the tunnel.
- **No clock.** Nothing in the server's tunnel needs one: the client measures the time between the Start and the Stop.

Not built: the accept side of the (D)TLS session, the choice of cookies and ids, the hand-off of a tunnel to a DVC server
manager beyond the payload event, and any test against a Windows client.

Mutation checks (each break made once, the named tests watched fail, then reverted):

The cookie not compared, the id not compared, the kind not compared, the refusal code zero (`a_create_request_that_matches_nothing_is_refused`);
the rate without `* 8`, results accepted for any sequence number (`a_measurement_over_either_tunnel_ends_in_the_clients_results`,
`results_for_another_measurement_are_ignored_and_bad_ones_are_errors`, the UDP test); sending before the match
(`the_server_sends_nothing_before_the_create_request_matched`); the Stop with a wrong sequence number (the measurement tests).
