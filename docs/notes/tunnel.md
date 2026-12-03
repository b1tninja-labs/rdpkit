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

## Left out

- The `Session` does not see the tunnel. `session.rs` still ends its measurement at a 0x0629 on the main connection without an
  answer; handing it a tunnel's stores, or sending the Initiate Multitransport Response when a tunnel is made, is a
  follow-up in `src/session.rs`, which this change did not touch. The caller can run `TunnelClient` beside the `Session`
  today: each keeps its own stores, which is what 3.2.5.14 describes for the two paths.
- RDP-UDP (MS-RDPEUDP, MS-RDPEUDP2), TLS and DTLS, tunnel creation timing, termination (1.3.3), the server's side.
- Static virtual channel traffic tunnelled over dynamic channels (MS-RDPEDYC 3.1.5.4): read, not built. It needs the
  Channel PDU Header flags recovered from the DVC PDU kinds (3.1.5.4.4) and chunks delivered without reassembly
  (3.1.5.4.2), which changes what a `DvcHandler` receives; the owner has not asked for a static channel that rides a
  tunnel.
- A bulk compressor for sent DVC data (RDP 8.0 Lite). Nothing sends compressed PDUs.
