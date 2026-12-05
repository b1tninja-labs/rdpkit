# Notes: the RDP-UDP reliable transport against a real Windows server (2026-12-05)

`tools/rdpconnect --multitransport` against a Windows Server 2025 Datacenter Evaluation (build 26100) lab guest of one's own
(a throwaway Hyper-V VM; the guest was set to "Use both UDP and TCP", `SelectTransport` 0 in
`HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services`, with the `Remote Desktop - User Mode (UDP-In)` firewall rule
on, which it was, and `TermService` restarted; the policy was also removed once, and the server behaved the same). The
transport is the reliable one, RDP-UDP version 2 with TLS 1.3 above it and the MS-RDPEMT tunnel above that. Evidence is
the tool's `multitransport.txt` (times, lengths, flags, header words and the names of dynamic channel creates; no cookie,
key or payload), `pktmon` captures made in the guest (`UDP` port 3389, read as headers) and the guest's
`Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational` log. One server, one build, one run series: this settles nothing
about other servers.

## What worked, in the order of the connection

1. **The message channel needs a static channel.** The Initiate Multitransport Request travels on the MCS message channel
   only (MS-RDPBCGR 2.2.15.1), and the server creates that channel when the Connect Initial carries `CS_MCS_MSGCHANNEL`
   (2.2.1.3.7). With only that block, Core, Security and `CS_MULTITRANSPORT`, the Connect Response carried `SC_MCS_MSGCHANNEL`
   with `MCSChannelID` **0**, which 2.2.1.4.5 says must not be joined, and the server then logged (RdpCoreTS event 130) that
   it "initiated a multi-transport request to the client" that never arrived, ending in "UDP Handshake Timeout" (event 135
   reason 4, after about 6 s). With one static channel in the Client Network Data (`--audio`, or the ECHO probe's `drdynvc`) the
   message channel was 1005 and the request arrived. Why the server answers 0 without a static channel is not documented;
   `rdpconnect` therefore asks for the ECHO probe when `--multitransport` is given with no channel. (The library joins the
   message channel whenever its identifier is non-zero, as 3.2.5.3.8 says.) The tool also had to ask for the block at all:
   `connect_initial_blocks` adds `CS_MCS_MSGCHANNEL`.
2. **What the server offered.** `SC_MULTITRANSPORT.flags` was `0x0` for a client that asked for the lossy type only, `0x1`
   (`TRANSPORTTYPE_UDPFECR`) for reliable and `0x201` or `0x301` with `SOFTSYNC_TCP_TO_UDP` and `TRANSPORTTYPE_UDP_PREFERRED`
   set by the client. **The lossy type was never offered.** The log said, for the lossy tunnel, "transport type set to TCP:
   Reason Code: 2 (Forced by Server Configuration)". With and without the policy, with and without `--egfx`. The binaries
   hold a registry value `ForceDisableUDPL` and others (`UdpFecMode`, `UdpCongestionController`, ...), none of which exists in
   this guest; I did not find what enables lossy. So **no DTLS handshake was ever run against a Windows peer** and the
   best-effort mode of `udp` is untested live.
3. **The SYN.** 1,232 octets, flags `0x1801` (SYN, correlation identifier, SYN extension), `snSourceAck` `0xffffffff`, window
   1024, MTUs 1232 and 1232, the correlation identifier of the X.224 Connection Request (`RDP_NEG_CORRELATION_INFO`, flag
   `0x08` in the Connection Request; the server's RdpBase logs "UDP SYN with invalid correlationID ... Ignoring connection
   request", so the identifier is checked), the extension with version 2. The server answered at once: 1,232 octets, flags
   `0x1005` (SYN, ACK, SYN extension) without a vector or a correlation identifier, `snSourceAck` = our initial number,
   window **64**, MTUs 1232, extension version 2. `udp::Connection` accepted it unchanged. (It sends the first Source
   Packet at our initial number plus one and the server acknowledged that number, as the crate had read 3.1.5.1.4.)
4. **TLS over the stream.** TLS 1.3 (suite `0x1302`), the server's Remote Desktop certificate, the same one as on TCP (the same
   SHA-256), accepted by the same pin. The server's flight arrived as one 1,218-octet datagram (1,198 octets of payload) and
   one of 22: see "Defects" below. The ClientHello is 174 octets in one Source Packet.
5. **The tunnel.** The Tunnel Create Request of MS-RDPEMT 2.2.2.1 (28 octets, the cookie of the Initiate Request), answered
   by a Create Response with `HrResponse` 0 (action 1, payload 4, header 4). The server logged "accepted a new UDP connection"
   and "transport type set to UDP".
6. **What ran inside it.** With `SOFTSYNC_TCP_TO_UDP` on both sides (the client sent the Initiate Multitransport Response with
   `S_OK`): the Soft-Sync Request, then Data PDUs of the ECHO channel (10 octets each) answered by the manager on the tunnel (the
   guest log: "channel ECHO ... using transport tunnel: 1"), and with `--egfx` the graphics pipeline itself: 1,600-octet
   Data PDUs (Surface and cache commands, ClearCodec and Progressive, seven frames acknowledged) came over the tunnel and
   were decoded to the 1024x768 output. With `--connection-type 7` and the auto-detect early flag (`0x0080`) the server
   sent its auto-detect traffic in the tunnel: 24 subheader-only data PDUs with `HeaderLength` 10 (Bandwidth Measure Start
   `0x0014` and Stop `0x0429`), 5 with `HeaderLength` 18 and one with 22 (Network Characteristics Results: base and average
   round-trip time, bandwidth and average, all three), and the client answered 12 Bandwidth Measure Results (`HeaderLength` 18)
   on the same tunnel; the server then sent a result with the measured bandwidth. So the reading of MS-RDPEMT 2.2.1.1.1 that
   the auto-detect structure *is* the subheader, written as "unverified" in `src/tunnel.rs`, is the layout Windows uses.
7. **Keepalive.** The connection ran 45 s with a keepalive acknowledgment from the server every 15 s (flag `ACKDELAYED`,
   12 octets) and ours at the 16.25 s the crate chose; nothing was retransmitted in the steady state.

## Defects found and fixed (each has a regression test)

| # | What the server did | What the crate did | Fix |
| --- | --- | --- | --- |
| 1 | Sent a Source Packet datagram of **1,218 octets** (payload 1,198, a 4 octet vector) | refused it as "payload larger than the MTU allows": the limit was the MTU less this end's 92 octet send reserve, which is a choice for what *we* send, not a limit on what a peer may send | the receive limit is the MTU less the fixed header and the source payload header (16): `udp::a_source_packet_filled_to_the_mtu_is_accepted`. Without it the TLS flight lost its first datagram and the handshake could not finish |
| 2 | An ACK vector for one datagram is the element **`0x00`**, for two `0x01`: the six bits are the run length **less one** | read `0x00` as an empty run, so a lone acknowledged packet counted for nothing, and `0x01` as one position | decode adds one, encode subtracts one (`encode_ack_vector`, `decode_ack_vector`): `udp::ack_vector_anchoring_against_a_live_peer`. Without it our first Source Packet (the ClientHello) was sent again 4 times and the connection would have been closed on the fifth |
| 3 | A gap (our first Source Packet lost, the second received) came as `0x00 0xC0` at `snSourceAck` = the second: **the newest run first** | read the vector oldest first with the last position at `snSourceAck` | the first element is the position `snSourceAck`, the following ones are older; the encoder writes newest first and the 60-octet cut drops the oldest runs: `udp::a_windows_ack_vector_lists_the_newest_run_first`, `udp::our_ack_vector_is_newest_first_with_the_length_less_one`. Confirmed in both directions: after the fix a datagram dropped on purpose (`--mt-drop-rx 5`) was **retransmitted by the server, exactly that Source Packet**, about 860 ms later; before it the server never resent it, because it read our vector as acknowledging everything |
| 4 | Created and closed dynamic channels **on the tunnel** (Create Request for `Microsoft::Windows::RDS::Input`, priority 3; Close PDUs of 2 octets) once soft-sync had named it, and expects the answers there | `DvcManager::handle_routed` refused every PDU but data on a tunnel | `create_on_tunnel` and `close_on_tunnel` answer on the tunnel, the channel is then on that tunnel: `dvc_manager::a_create_and_a_close_on_the_tunnel_are_answered_on_the_tunnel`, `a_create_on_the_tunnel_for_an_unknown_name_is_refused_on_the_tunnel`. **This edit is in `src/dvc_manager.rs`, outside the transport modules; it was the only way to carry the Windows exchange** |

Defects 2 and 3 contradict the text and the example of MS-RDPEUDP 4.2.1 ("`0x04` ... length of the vector, 4 datagrams
received"); the octets of that dump decode and re-encode as before, the count a run stands for is the peer's reading.
Which of "less one" and "the newest position is implicit" the server means cannot be told apart for a single run (`0x00`,
`0x01`); the gap vector `0x00 0xC0` (one received, one missing, newest first) and the retransmission of exactly the lost packet
settle that runs are `n - 1` and that the order is newest first.

## The cookie hash: the real client as an oracle (2026-12-05)

MS-RDPEUDP 2.2.2.9 says `cookieHash` is "the SHA-256 hash of the data that was transmitted from the server to the client in
the securityCookie field of the Initiate Multitransport Request PDU", to be read "as an array of 8 4-byte unsigned integer
values where each value is transmitted in network byte order"; 3.1.5.1.1 step 5 repeats "a 32-byte SHA-256 hash of the
securityCookie field" and that an invalid hash resets the version to 2. That is all the text says about it (re-read by
reference on 2026-12-05), and it does not say whether the 16 octets, the request, or anything else enters the hash, nor how
the eight values map to octets. Thirteen readings sent to the server had all failed, so the real client was used to say it.

**Method.** The Remote Desktop ActiveX control (mstscax 10.0.26100, Windows Server 2025, a throwaway guest of its own
named `udp3guest`, driven as in `live-server.md`) connected to `tools/rdpserve` running in the same guest on 127.0.0.1:33890
(the host's firewall had a block rule for the new executable and could not be changed unelevated; the loopback also made
the UDP datagrams visible without a capture). With `RDPSERVE_MTLAB=<file>` set, `rdpserve` (`tools/rdpserve/src/mtlab.rs`, a
lab hook, additive) offers `TRANSPORTTYPE_UDPFECR`, sends an Initiate Multitransport Request with a request id and a
`securityCookie` of its own choosing, binds a UDP socket to the TCP address and appends every datagram it receives to the
file. The cookies are test values, 16 distinct octets; no credential is involved (the account is the tool's test account).

**What the client sent.** Within about 300 ms of the request, an RDP-UDP SYN datagram of 1,232 octets, and three
retransmissions (the server never answered), always the same octets: `snSourceAck` `0xffffffff`, window **64**, flags
`0x1801`, MTUs 1232 and 1232, correlation identifier (the one of its X.224 Connection Request) and 16 zero octets, then
the SYN extension with flags `0x0001` and **version 2**, then **a 32-octet hash although the version is 2**, then zeros.
The first 84 octets of both captures are vectors in `tests/udp.rs` (`WINDOWS_CLIENT_SYNS`; captured from Windows Server
2025 client, 2026-12-05):

| `securityCookie` I sent (request id) | the 32 octets after `uUdpVer` | SHA-256 of the cookie |
| --- | --- | --- |
| `0123456789abcdeffedcba9876543210` (`a1b2c3d4`) | `1d3f1d41 3fff9023 dfc82a48 8007734e 191a08bb 2f3d282f fd383137 fec81d10` | `411d3f1d 2390ff3f 482ac8df 4e730780 bb081a19 2f283d2f 373138fd 101dc8fe` |
| `00112233445566778899aabbccddeeff` (`00000007`) | `6aedfaa8 125cf3bb 406eb2a4 9db1fef6 04906d73 f9b9835c 8d631fa3 11683e32` | `a8faed6a bbf35c12 a4b26e40 f6feb19d 736d9004 5c83b9f9 a31f638d 323e6811` |

**The rule.** The field is the SHA-256 of the 16 octets of `securityCookie` **and nothing else** (not the request id, not
the protocol, no correlation identifier), with **each of the eight 4-octet words of the digest byte-reversed**: the
eight 32-bit values of the digest are written little-endian. (Both captures, the second with a different cookie and request
id, agree; the digest and the field have the same octets in reversed groups of four.) The earlier agent's trial of "the
digest with each word swapped" was this rule, and the field then did not make the server answer at version 3 either, so the
cause of that is elsewhere. **The server checks it:** with the client's rule, `rdpconnect` at version 2 and a hash got an
answer (SYN+ACK, version 2, window 64); with the same bytes and one octet changed it got none.

**What changed in the crate.** `udp::cookie_hash` returns this field (the digest with each word reversed), so the
client's SYN builder (`Connection::new`, role client) and the server's check (`on_syn`) use it, with the test vectors
above (`udp::cookie_hash_is_sha256_with_each_word_reversed`, `udp::the_cookie_hash_reproduces_the_one_a_windows_client_sent`). The
crate still encodes the hash at version 3 only (as the text says) although the Windows client sends it at version 2 as well;
the decoder ignores it there. `udp2.rs` takes no part: the hash is a handshake field of `udp`.

**The client never offered version 3** in any of the runs (control with `UseURCP` set, registry values set): its SYN was
always the one above. A version 3 client SYN has therefore not been seen, and whether the hash of a version 3 SYN is the same
field is a reading, not an observation.

## What this does not settle

- **Version 3 (RDP-UDP2).** Still not reached. The cookie hash is now known (next section) and a version 3 SYN
  carrying exactly that hash is **still silently dropped** (`rdpconnect --multitransport r|both --mt-version 3`,
  window 1024 and 64, four retransmissions at 800 ms, "UDP Handshake Timeout"; RdpCoreTS event 135 "Reason Code: 5
  (Unknown)" about 25 ms after the request, then reason 3 after 3 s, and no event 131 "accepted a new UDP connection",
  which the version 2 handshake does log). What is established about the server's rule: a SYN with **no** hash at version
  2 or 1 is answered; version 2 **with** the right hash is answered; version 2 with **one octet of the hash changed is
  dropped** (so the hash is checked whenever one is present, not only at version 3); version 3 with an **all-zero** hash is
  answered at version 2 (the "older client without cookieHash" path of the strings). So the hash is not what stops version
  3. Not found: what is. (The earlier run's other readings, all at version 3 and all dropped: the SHA-256 of the 24 octet
  request body, of the request id and the cookie in either order and byte order, of the cookie reversed, of its hex text
  in two cases, of its 16-bit widening and the digest hashed twice; the server's strings include "UDP connection cookieHash
  mismatch" and `CreateHashFromMTCookie`, a Windows crypto API hash of a structure it calls the "MT cookie".) Tried without effect: the receive window (64 as the Windows client sends it, against 1024), the
  client side of the Windows URCP switches (`UseURCP` as an extended property of the ActiveX control, which the control
  accepted, `UseURCP` and `UseURCPSupported` as DWORD values in `HKLM` and `HKCU` under `Software\Microsoft\Terminal Server
  Client`; the client still offered version 2) and `UseURCP` under `...\Terminal Server\WinStations\RDP-Tcp` and `...\Terminal
  Server` on the server with a `TermService` restart. Both binaries' strings say version 3 is "URCP" and loads
  `RdpNanoTransport.dll` ("Failed to loadLibrary RdpNanoTransport.dll for URCP. Fall back to UDP v2"); the file is in the
  guest. **`udp2` has therefore not run against a Windows peer**, and the rows stay open.
- **The lossy transport and DTLS** (see 2 above).
- **FEC**: the server sent none; no `snCoded` of an FEC datagram was seen.
- **Version 1**, the congestion and timer constants, and a longer loss run (one lost packet recovered).
- **Static virtual channels tunnelled over dynamic channels** (`TRANSPORTTYPE_UDP_PREFERRED` on both sides): the server's
  flags came back `0x301` and `0x3xx`, the flag was accepted, but the tool does not hand static channels to the manager.
- Other Windows versions, other clients, a NAT, IPv6.

## What a person repeats this with

    $env:RDP_USER = "Administrator"; $env:RDP_PASSWORD = "..."
    rdpconnect --host <guest> --out <dir outside the repository> --trust-fingerprint <sha256> --hold-s 15 `
        --multitransport r --mt-version 2 --mt-softsync --early-flags 0x0080 --connection-type 7 [--egfx]

`multitransport.txt` shows the datagrams (flags and header words), the TLS records, the tunnel PDUs and the manager's answers.
`--mt-drop-rx N` discards the Nth datagram received, `--mt-udp-only` stops after the RDP-UDP handshake, `--mt-version 3`
offers version 3 (and is dropped by this server).
