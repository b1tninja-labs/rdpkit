# Notes: rows `rdp.udp.*` and `rdp.udp2.*` (`src/udp.rs`, `src/udp2.rs`)

Read through `openspecs_read` on 2026-12-04; no specification text is held here, facts are listed by reference. Owner
direction of 2026-12-04: the aim is a complete set of native first-party libraries, no third-party dependency, and the
UDP transports are no longer out of scope (`ROADMAP.md` D6 is superseded by this work for the transports; TLS and DTLS
stay out and are a separate native sibling). Nothing here opens a socket, reads a clock, draws a random number or speaks
(D)TLS. Two instances of these state machines talking to each other prove only that both read the text the same way.

## What was read

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-RDPEUDP 1.3.1, 1.3.2.1, 1.3.2.2, 1.7 | read | Two modes: RDP-UDP-R (retransmits) and RDP-UDP-L (does not). The client sends SYN and chooses the mode; handshake datagrams are retransmitted persistently in both modes. Version 1, 2, 3 (3 uses MS-RDPEUDP2 for data). The version is the highest both support, 1 if either end names none. FEC is added after a block of up to 255 Source Packets, needs no acknowledgment and is never retransmitted |
| MS-RDPEUDP 2.1, 1.4, 1.5 | read | UDP over IPv4 or IPv6, server port 3389, one socket per client instance |
| MS-RDPEUDP 2.2.1.1 | read | `DATAGRAM_RECEIVED` 0, 1 and 2 reserved, `DATAGRAM_NOT_YET_RECEIVED` 3 |
| MS-RDPEUDP 2.2.2.1 | read | `RDPUDP_FEC_HEADER`: `snSourceAck`, `uReceiveWindowSize`, `uFlags`; the twelve flags and their values |
| MS-RDPEUDP 2.2.2.2 to 2.2.2.4 | read | FEC payload header (12 octets, `uRange` is last minus first), payload prefix (`cbPayloadSize`), source payload header (`snCoded`, `snSourceStart`) |
| MS-RDPEUDP 2.2.2.5 | read | SYN data: initial sequence number, two MTUs, each 1132 to 1232 |
| MS-RDPEUDP 2.2.2.6, 2.2.2.7, 2.2.2.7.1 | read | ACK-of-ACKs `snResetSeqNum` (SHOULD every 20 packets); the ACK vector: `uAckVectorSize`, at most 2048 octets, padded to a DWORD; elements are two state bits and a six bit length |
| MS-RDPEUDP 2.2.2.8, 2.2.2.9 | read | Correlation identifier (16 octets big-endian, first octet not 0x00 or 0xF4, no 0x0D, reserved 16 zeros); SYN extension: flags, version, `cookieHash` (SHA-256 of the `securityCookie` with each 4-octet word byte-reversed, as a Windows client sends it, captured 2026-12-05; the text puts it in a client SYN at version 3 only, the Windows client sends it at version 2 too) |
| MS-RDPEUDP 3.1.1, 3.1.1.1, 3.1.1.2, 3.1.1.3 | read | Transport modes, the out-of-order timer of the best-effort mode (SHOULD, no value), the independent Coded and Source sequence numbers, MTU negotiation |
| MS-RDPEUDP 3.1.1.4, 3.1.1.4.1, 3.1.1.5 | read | Only Source Packets are acknowledged; loss is declared after three later acknowledged datagrams; no retransmit method is specified |
| MS-RDPEUDP 3.1.1.6, 3.1.1.6.1 to 3.1.1.6.5 | read | GF(2^8), reduction 0x1D, the exp and log tables, `Mul`, `Div`, the encode matrix product, decode by solving for the missing packet, the coefficient `Div(1, fecIndex ^ (s & 0xff))`, the `fecIndex` update rule, the 2 octet length prefix. **Figures 5 to 12 are images and were not readable**; the pseudo-code carries the arithmetic |
| MS-RDPEUDP 3.1.1.7, 3.1.1.8, 3.1.1.9 | read | Window `CumAcked+1 .. CumAcked+uReceiveWindowSize`; NewReno-like control, CN and CWR rules, one reaction per RTT; 65 second silence is the end |
| MS-RDPEUDP 3.1.2, 3.1.3, 3.1.4.1 to 3.1.4.4, 3.1.7 | read | Three timers; server binds 3389; send only when Established |
| MS-RDPEUDP 3.1.5.1.1 to 3.1.5.1.5, 3.1.5.2 | read | Construction of SYN, ACK, SYN+ACK, ACK+Source, ACK+FEC datagrams; the connection sequence |
| MS-RDPEUDP 3.1.5.3 to 3.1.5.3.4, 3.1.5.4.1, 3.1.5.4.2 | read | Data phase for versions 1 and 2 only; when a Source Packet is sent; the receiver accepts only inside the window; the retransmit limit and the 65 second rule |
| MS-RDPEUDP 3.1.6.1 to 3.1.6.3 | read | Retransmit timer (minimum 500 ms v1, 300 ms v2, or twice the RTT), delayed ACK (200 ms v1; 50 ms or half RTT up to 200 ms v2; ACKDELAYED) |
| MS-RDPEUDP 4.1.1, 4.1.2, 4.2.1, 4.2.2, 4.2.2.1, 4.2.3 | read | The dumps; the FEC example with five payloads, coefficients [1 142 244 71 167] and the 22 octet FEC payload |
| MS-RDPEUDP 5.1.1 to 5.1.3, 6 | read | Validation rules; Appendix A notes 1 to 10 (product behavior, see below) |
| MS-RDPEUDP 3.1.5, 3.1.5.1, 3.1.5.4; MS-RDPEUDP2 3.1.1.2.4 | no text | These pages have no text in the store; their children carry it. The state diagram of 3.1.5 is an image |
| MS-RDPEUDP 1.1, 1.2, 1.6, 1.8, 1.9, 7, 8 | not read | Glossary, references, applicability, vendor-extensible fields, assignments, change tracking, index |
| MS-RDPEUDP2 1.3.1, 1.3.2 | read | v2 starts only after the MS-RDPEUDP handshake negotiated a version above 2; the sender is told how long the ACK may be delayed |
| MS-RDPEUDP2 2.2.1 to 2.2.1.3 | read | The packet layout and the order of the payloads; header flags and `LogWindowSize`; every optional payload; the `PacketPrefixByte` |
| MS-RDPEUDP2 3.1.1.1 to 3.1.1.1.5.2 | read | Peers, reliable only, no FEC; the header; 64 bit full sequence numbers with 16 bit expansion; 24 bit time stamps in units of 4 microseconds; the prefix swap and its examples |
| MS-RDPEUDP2 3.1.1.2 to 3.1.1.2.4.2, 3.1.1.3 | read | Sender window nodes (Pending, Received, Lost), receiver window, loss detection (a set amount of reordering or a time-out), the reliability controller (channel sequence numbers), keepalive 16 s |
| MS-RDPEUDP2 3.1.2, 3.1.3, 3.1.4, 3.1.5.1 to 3.1.5.7, 3.1.6, 3.1.7, 6 | read | Timers; the processing rules for every payload; default DelayAckInfo of 8 acknowledgments; Appendix A notes 1 to 3 |
| MS-RDPEUDP2 4.1.1, 4.2.1, 4.2.2, 4.3.1 to 4.3.4, 4.4.1 to 4.4.6 | read | The worked examples; the data example with its on-wire octets |
| MS-RDPEUDP2 4.1.2, 4.1.3, 4.2.3, 4.2.4, 1.1, 1.2, 1.4 to 1.9, 5, 7, 8 | not read | The remaining example steps and front and back matter |
| MS-RDPEMT 1.3, 1.3.1, 1.4, 5.1 (search snippets only) | read in part | The (D)TLS handshake and payload are embedded in the source payload of RDP-UDP; TLS for the reliable transport, DTLS for the lossy one; the rest of the document was read for `tunnel` (`tunnel.md`) |

## What is implemented

`udp` (MS-RDPEUDP):

- `Datagram`, `Header`, `SynData`, `SynEx`, `Payload` and their encode and decode; the ACK vector element packing; the FEC
  arithmetic (`fec_encode`, `fec_recover`, `fec_coefficient`, `fec_select_index`); `cookie_hash` (SHA-256 through the
  existing `credssp::crypto::sha256`, no new primitive).
- `Connection`: client and server handshake, version, MTU and mode negotiation; the version 1 and 2 data transfer with
  acknowledgment, retransmission, flow control, congestion notification, FEC, keepalive and the dead interval. The
  caller drives it with `handle_datagram`, `poll_transmit`, `poll_event`, `handle_timeout` and `next_timeout`, all in
  milliseconds on the caller's clock.

`udp2` (MS-RDPEUDP2): `Packet` and the payload types, `to_wire` and `from_wire` for the `PacketPrefixByte`,
`expand_seq16`, `expand_ts24`, `Ack::from_receive_times`, the coded acknowledgment vector, and `Connection` with the same
calling pattern in **microseconds**.

## The datagram hand-off to the tunnel and the DVC manager

Nothing in `tunnel.rs`, `dvc_manager.rs` or `session.rs` changed. The caller joins them like this (client side; the server
side mirrors it):

1. `Session` yields the Initiate Multitransport Request. The caller picks the tunnel (`TunnelKind::Reliable` for
   `TUNNELTYPE_UDPFECR`, `Lossy` for `TUNNELTYPE_UDPFECL`), opens a UDP socket to the server's port 3389, and builds a
   `udp::Connection` with `Config::client(initial_sn)`: `mode` `Reliable` for the reliable tunnel and `Lossy` for the
   lossy one, `correlation_id` from the connection's `RDP_NEG_CORRELATION_INFO`, `max_version` 2, or 3 with
   `cookie_hash = Some(udp::cookie_hash(&security_cookie))`.
2. Datagrams from the socket go to `Connection::handle_datagram(now_ms, d)`; every datagram from `poll_transmit(now_ms)`
   goes to the socket; `handle_timeout` runs at `next_timeout`.
3. On `udp::Event::Connected(n)`: if `n.version` is 1 or 2, the connection carries the data. If it is 3, the caller builds
   `udp2::Connection::new(udp2::Config::new(n.up_mtu.min(n.down_mtu)))` and routes every later datagram to it (the
   caller tells them apart by the negotiated version, there is no marker on the wire), with `now_us = now_ms * 1000` or a
   finer clock.
4. `Event::Data(bytes)` (either module) is ciphertext of the tunnel's secure channel: a chunk of the TLS stream for the
   reliable tunnel, one DTLS datagram for the lossy one. The caller's TLS or DTLS session consumes it; the plaintext is a
   tunnel PDU for `TunnelClient::handle`. The first plaintext the caller sends after the handshake is the create
   request from `TunnelClient::new`.
5. What `TunnelClient` hands out (`TunnelOutput.replies`, `TunnelClient::encode_data`) is plaintext: the caller encrypts
   it and passes the ciphertext to `Connection::send`. The data payloads of tunnel data PDUs go to
   `DvcManager::handle_routed`; what `DvcManager::send_routed` returns goes the other way. `DvcManager::tunnel_ready` is
   called when the create response has been accepted; `tunnel_closed` when `Event::Closed` arrives.
6. `udp::Connection::max_payload` and `udp2::Connection::max_data_len` bound one `send`. A reliable `udp` send is a
   stream and is cut; a best-effort `udp` send and every `udp2` send is one datagram and is refused when it is too long,
   so a DTLS record size must be chosen to fit (the caller's DTLS MTU).

The secure channel sits at step 4 and nowhere else in this crate.

## Decisions

- **Byte order.** `udp` is big-endian (the dumps of 4.1 and 4.2 show it); `udp2` is little-endian with the bit order
  inside a byte low bit first (the 4.4 example fits it; 2.2.1.1 numbers the flag bits 0-11 and `A` 12-15 and the example
  header is 0xc018 on the wire as `18 c0`).
- **ACK vector direction and run length (read from a Windows Server 2025, 2026-12-05, `docs/notes/live-udp.md`).** The text
  says the vector captures the receiver's queue from a start that is at least `snResetSeqNum`, and `snSourceAck` is the
  largest number seen. The first reading here (oldest first, the last position at `snSourceAck`, a run's length the six
  bits) was **wrong in two ways**: Windows writes the vector **newest first** (the first element is the position
  `snSourceAck`, later elements are older) and the six bits are the run length **less one** (`0x00` is one datagram, `0x01`
  two; a gap is `0x00 0xC0`). Both directions now follow it. The receiver's start still moves up with ACK of ACKs
  (`snResetSeqNum + 1`); a cut vector loses its oldest runs.
- **No vector on a SYN+ACK.** The 4.1.2 dump has flags 0x0005 and no vector, so `ACK` on a SYN does not mean a vector is
  present. Only a non-SYN `ACK` carries one. A Windows Server 2025 sent a SYN+ACK with flags 0x1005 (the SYN extension) and no
  vector either.
- **Cumulative start.** The first Source sequence number is the initial number plus one (3.1.5.1.4); the SYN+ACK's
  `snSourceAck` is the peer's initial number, so the cumulative acknowledgment starts there. The FEC section (3.1.5.1.5)
  says the first `snCoded` is the initial number itself; Source and FEC share one coded counter here and start at the
  initial number plus one.
- **MTU.** 3.1.1.3's equation adds "the maximum size of the `RDPUDP_ACK_VECTOR_HEADER`" to the minimum, which would leave the
  1132 to 1232 range that the same section and 2.2.2.5 require; it is not added. The MTU is the whole datagram (a SYN is
  padded to it, per 3.1.5.1.1 step 6 and 4.1.1). A data datagram reserves 92 octets for headers, so a Source payload is
  at most the MTU less 92 (what this end sends; what it accepts is the MTU less 16, because a Windows server fills the
  datagram: a 1,218 octet datagram carried 1,198 octets); the ACK vector in a data datagram is cut to 60 octets, oldest
  runs first.
- **Version choice.** The server answers with the lower of the client's version and its own maximum; a version 3 SYN
  without a matching cookie hash is answered with version 2 (3.1.5.1.1 step 5). A server without a configured hash
  accepts a hash it cannot check ("SHOULD confirm"). The client refuses a SYN+ACK that raises the version or an MTU.
- **Timers.** From the text: minimum retransmit time-out 500 ms (v1) and 300 ms (v2) or twice the RTT; delayed ACK 200 ms
  (v1) and 50 ms to 200 ms (v2); 65 second dead interval. From the product notes of Appendix A (Windows behavior, not
  normative): one ACK per two Source Packets (note 4), four keepalives per 65 s (note 5, so 16.25 s), three SYN
  retransmissions at 800 ms (notes 7, 8), five datagram retransmissions (note 9), time-out doubling up to 120 s (note 10);
  for `udp2`: keepalive 4 s (notes 2, 3), the channel sequence number 0 is skipped (note 1).
- **Retransmit in the best-effort mode.** None. A datagram unacknowledged for a retransmit time-out is released, so the
  window does not stall; the receiver's out-of-order timer (`Limits::lossy_reorder_ms`) is the crate's choice.
- **`udp2` sequence starts.** Neither side's first sequence number nor the first channel sequence number is given. Both
  default to 0 for the sequence and 1 for the channel (skipping every number whose low 16 bits are zero, a reading of note
  1), settable in `Config`.
- **`udp2` acknowledgments.** In-order packets accumulate into one ACK payload (SeqNum is the highest, the additions are the
  gaps between receive times, newest pair first, floored; the scale is the smallest that fits 255, as 4.4 chose). At a
  gap the receiver sends the cumulative ACK first and then the ACKVEC (4.2.1 step 5 and 6); the vector's base is the first
  missing number and the first position is the base. One vector per packet; more are sent as later acknowledgments.
  `sendAckTimeGap` and the vector's gap are floored milliseconds. The nibble order of the ACK payload's fourth octet
  (`numDelayedAcks` low, `delayAckTimeScale` high) is derived from the bit numbering and the example has both equal to 2,
  so it is **unverified**.
- **`udp2` loss.** By reordering a Pending packet 3 or more below the highest Received one is Lost, by time-out
  `max(250 ms, 2 x RTT)` plus the announced delayed-ACK time-out (1 s before any RTT sample), and every Pending packet below
  one declared lost is lost too (3.1.1.2.3). The numbers are the crate's choice. A lost packet is resent under a new
  sequence number with the same channel sequence number; a dummy packet is not. AckOfAcks goes on every packet until an
  acknowledgment passes it.
- **`udp2` window.** The sender is limited by the peer's announced window (`1 << LogWindowSize` packets), and, when
  `Config::congestion_control` is set (off by default), by the window of `udp2cc` as well (next section).
- **`PacketPrefixByte` length field.** 2.2.1.3 and 3.1.1.1.5 say 7 for a packet longer than 7 octets; both examples
  (3.1.1.1.5.1, 4.4.5) show 0. `LongLength` chooses what is sent (default 7); a receiver accepts both.
- **No credential in a log.** `SynEx`, `Config` and `Config::cookie_hash` print the hash as `<redacted>`, `Connection`
  prints no payload, and no error carries input data.

## Congestion control for RDP-UDP2 (`udp2cc`) and the chosen constants

Read through `openspecs_read` on 2026-12-05 (`openspecs_search` was broken that day: the index has schema 2 and the tool
reads 1; the outline and the reads by reference worked). Nothing below is a layout, so no vector exists; the tests are
simulations (`tests/udp2cc.rs`) and prove the algorithm does what it is chosen to do, not that a peer likes it.

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-RDPEUDP2 3.1.1.2.1 | read | The sender window's higher layers SHOULD include a Reliability Controller, a Congestion Controller "for inferring the runtime network conditions", and the consumers of the payload. No algorithm, no constant |
| MS-RDPEUDP2 3.1.1.2.3 | read | Loss by reordering (a set amount, fixed or variable) or by time-out (a set time, possibly variable); a lost packet also loses every lower Pending packet; an AckOfAcks SHOULD follow |
| MS-RDPEUDP 1.7 | read | Version 3 "improves performance on networks with inherent loss by using a delay-based rate control algorithm". That sentence is all there is |
| MS-RDPEUDP 3.1.1.8 | read | The sender MUST implement some form of congestion control, a NewReno variant is acceptable (RFC 3782, which `rfc_info` shows obsoleted by RFC 6582), it reacts to a loss at most once per round-trip time. CN, CWR and the 3.1.1.8 flags belong to version 1 and 2 |
| MS-RDPEUDP 3.1.1.1, 3.1.6.1 | read | The best-effort out-of-order timer is a SHOULD with no value; the retransmit time-out has a minimum (500 ms, 300 ms) but no congestion window anywhere |
| MS-RDPEUDP2 2.2.1.2.1 | read again | The table puts `numDelayedAcks` at bits 16-19 and `delayAckTimeScale` at bits 20-23 of the row, which is the crate's order; the open row stays open because the numbering convention is itself the reading |

### The controller

`udp2cc::Controller` is a window in packets, driven by three calls: `on_ack(now_us, acked, in_flight, rtt_us)`,
`on_loss(now_us, lost)` and `on_blackout(now_us)`. It holds no clock and no random source; a clock that goes backwards
stands still. `udp2::Connection` calls it when `Config::congestion_control` is set, from the acknowledgment and
acknowledgment vector handlers (newly Received nodes and a round-trip sample, the delay the peer reports subtracted), from
the reordering and time-out loss detection (the Pending packets that became Lost), and a time-out that takes **every**
outstanding packet is a blackout. `can_send_data` also asks the controller about the Pending count. It is off by default so
that the endpoint behaves as it did; turning it on is the caller's decision until a peer has seen it.

- **Estimate.** The base round trip is the smallest sample of the last one to two epochs. The queue this sender has built
  is `window x (latest - base) / latest` packets (a Vegas-style estimate; no specification stands behind it).
- **Per round** (one round trip, the last round's, or 100 ms before any sample): in slow start the window doubles while the
  estimate is under `GAMMA`; when it passes, or the window reaches the threshold, the window becomes what the pipe held
  (`window x base / latest`) plus `ALPHA`. After slow start, an estimate under `ALPHA` adds one packet, an estimate over
  `BETA` sets the window to the pipe plus `ALPHA` but by at most half. Neither grows the window unless three quarters of it
  was in flight at some point of the round (an application that sends little does not inflate the window).
- **Loss** reacts when the last judged round estimated at least `BETA` packets of queue (or none was judged yet), at most
  once per round trip, by 7/8; otherwise it is counted and ignored (the "inherent loss" reading of MS-RDPEUDP 1.7: delay is
  the signal, a loss alone is not). **Blackout** sets the window to the minimum and the threshold to half the old window.

### Findings from the simulation (all fixed in the controller; each is a test)

- Reacting to every loss by 7/8 once per round trip still held only 25 packets of a 400 packet pipe under 1% random loss:
  at 400 packets a round trip has several losses, so a cut every round trip beats the one packet of growth. Gating the
  reaction on the queue estimate fixed it (`random_loss_does_not_collapse_the_rate`, and `losses_ignored`).
- Judging a round by its **smallest** round-trip sample hides a queue that formed during the round and the window sat at
  3x the pipe; the latest sample is used.
- Falling by one packet per round from 1,250 packets to a pipe of 400 takes minutes; the fall goes to the estimated pipe.
- A mutation of the additive step (+2), of the once-per-round-trip guard, of the loss gating, of the half-bound, of the
  threshold and of the blackout/loss split each fail a test (`tests/udp2cc.rs`, mutated by hand and reverted).

### The constants

Every number is a **chosen reading** (named in `src/udp2cc.rs`, none read from a text or a peer):

| Constant | Value | Why this and not another |
| --- | --- | --- |
| `INITIAL_WINDOW` | 10 packets | The same ten as the RDP-UDP machine (`udp`), so the two endpoints start alike; a packet is at most 1,232 octets, so ten is at most 12 KB at once |
| `MIN_WINDOW` | 2 packets | With one packet in flight a receiver that acknowledges every second packet (note 4 of the product behavior of MS-RDPEUDP, not normative) would always wait for its delay timer; two avoid that |
| `MAX_WINDOW` | 32,768 packets | The largest receive window a peer can announce (`LogWindowSize` 15); the peer's window limits the sender anyway |
| `ALPHA`, `BETA`, `GAMMA` | 2, 4, 1 packets | The queue this sender tolerates is a few packets: small enough not to add delay, large enough that a one-millisecond clock does not flap the window |
| `LOSS_NUMERATOR` / `LOSS_DENOMINATOR` | 7 / 8 | A reaction that does not halve, for a path whose loss is "inherent"; a queue (the gate above) is what justifies a reaction at all |
| `BASE_RTT_EPOCH_US` | 10 s | The base follows a route change within 10 to 20 s and is not fooled by one long round trip |
| `FALLBACK_RTT_US` | 100 ms | The length of the first round, before a sample exists |
| `MIN_ROUND_US` | 1 ms | No round is shorter than the clock tick a caller is likely to have |
| `UTILISATION_NUM` / `DEN` | 3 / 4 | Growth only when the window is in use |

Not modelled: pacing (`pacing_rate_pps` gives a rate for a caller that paces; the endpoint sends in bursts up to the window),
ECN, a separate rate for the receiver's acknowledgments, and any interaction with the peer's own controller. The endpoint counts the Pending packets by a walk of the sender window each time it asks the controller
(linear in the window, only when the controller is on); a caller with windows of many thousands of packets should know.

### Chosen constants of the RDP-UDP machine (`udp`, versions 1 and 2)

These were in the code and in "Unverified" above; they are now pinned by tests (row `RDP-UDP chosen constants, named and
pinned`) so a change is a decision, not an accident:

| Constant | Value | Justification |
| --- | --- | --- |
| `INITIAL_CWND` | 10 packets | As above; the text gives no number (3.1.1.8 only says NewReno-like) |
| `MIN_CWND` | 2 packets | A timer retransmit sets the window to this and the threshold to half the old window (3.1.1.8 says CWR on a timer retransmit and reducing; not how far) |
| `lossy_reorder_ms` | 100 ms | 3.1.1.1: the out-of-order timer of the best-effort mode SHOULD exist, no value; 100 ms is a few round trips on the networks the protocol is for and well under a human-visible stall |
| `ACK_VEC_BUDGET` | 60 octets | A data datagram carries a vector too (3.1.5.1.4); 60 element octets (up to 3,840 positions as long runs) keep the datagram's own headers within `DATA_OVERHEAD`, and the cut drops the oldest runs because the vector is newest first |
| the datagram-loss rule | 3 later acknowledged datagrams | **The text's** (3.1.1.4.1), not a choice |

## Inconsistencies in the specification

- MS-RDPEUDP 4.1.2's table gives the flags as `02 01` and the raw dump gives `00 05`; the crate follows the dump and the
  flag names (SYN, ACK).
- MS-RDPEUDP 4.1.1's raw dump has three zero octets between the SYN data and the correlation identifier that its field
  table does not have; the crate follows the table.
- MS-RDPEUDP 4.2.2's table repeats the numbers of 4.2.1 (`snSourceAck` ending b8, `snCoded` ending e4) where its dump
  has `cb` and `fd`; the dump is followed.
- MS-RDPEUDP 3.1.5.1.4 starts the first `snCoded` at the initial number plus one and 3.1.5.1.5 at the initial number.
- MS-RDPEUDP 3.1.1.3 adds an ACK vector header size to a value it then bounds by 1232.
- MS-RDPEUDP2 4.4.2 gives the header as 0xc018 for a packet with ACK, OverheadSize, AckOfAcks and DATA, which the table of
  2.2.1.1 makes 0xc055 (ACK 0x001, DATA 0x004, AOA 0x010, OVERHEADSIZE 0x040). The payload octets of 4.4.4 and the wire
  octets of 4.4.6 are otherwise consistent with each other; the test `udp2::example_44_layout` uses 0xc055 and
  `udp2::example_44_on_the_wire` uses the printed octets, which exercise only the prefix swap.
- MS-RDPEUDP2 2.2.1.3 and 3.1.1.1.5 say `Short_Packet_Length` is 7 for long packets; the examples show 0.

## Unverified

- Every congestion and timer constant not read: the initial congestion window (10), the minimum (2), the slow-start and
  growth rule, the reaction to a timer retransmit (collapse to the minimum), the best-effort out-of-order timer (100 ms),
  the receiver's default acknowledgment delay before an RTT is known (25 ms), the `udp2` loss thresholds and time-outs,
  the data datagram's ACK vector budget.
- That a Windows peer reads the ACK vector as above, and that a SYN+ACK needs no vector.
- The first sequence numbers and the first channel sequence number of `udp2`, and the nibble order of its ACK payload.
- Whether version 3 carries the lossy tunnel (DTLS) at all: MS-RDPEUDP2 3.1.1.1 says only the reliable mode is supported.
- Which datagrams a server treats as RDP-UDP2 right after the handshake (the ACK of the SYN+ACK is the last RDP-UDP
  datagram here).
- Figures 5 to 12 of MS-RDPEUDP and the state diagram of 3.1.5 were images; nothing was taken from them.

## Open points

- A live Windows peer: handshake, a TLS tunnel over RDP-UDP-R and over RDP-UDP2, then DTLS over RDP-UDP-L (rows left
  `[open]` with `#[ignore]` stubs).
- `udp2cc` is a chosen reading of the congestion controller the text names without describing; no peer has run version 3,
  so nothing says a Windows peer is content with it (row `Congestion control for RDP-UDP2, what only a peer can settle`).
- Selective acknowledgment of more than one vector per packet at a very long gap is sent as later packets, not several in one
  flush.
