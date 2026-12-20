# Notes: the RD Gateway against a live Windows Server 2025 (`rdgprobe`, `rpcprobe`), 2026-12-06

What a real gateway did, read off the wire. The code is `tools/rdpconnect/src/gateway.rs` with the binary
`tools/rdpconnect/src/bin/rdgprobe.rs` (the HTTP transport and the RDGUDP side channel) and
`tools/rdpconnect/src/bin/rpcprobe.rs` (connection-oriented RPC to the endpoint mapper). The octets are in
`tests/tsgu.rs` (`live_gateway_wire_conventions`, `native_mode_gateway_refusals_of_the_authentication_experiments`),
`tests/rdgudp.rs` (`live_gateway_wire_conventions`) and `tests/rpce.rs` (`windows_capture_vectors`). No credential, cookie
or certificate is in the repository: the UDP authentication cookie of a channel response (1407 octets, a signed blob that
names the user) is replaced in the tests by zeros of the same length, and the traces stayed outside the tree.

## The lab

- A new guest `gwguest` (Windows Server 2025 Datacenter Evaluation, `10.0.26100`, a differencing disk over the prepared
  evaluation image, `hyperward`'s `scripts/new-guest-vm.ps1`, a sibling repository, not in this one), one NIC on the Default Switch. The host's Hyper-V WMI provider failed
  to load (`0x80041013`) for several minutes after the guest was created; it came back by itself.
- `Install-WindowsFeature RDS-Gateway -IncludeManagementTools` worked offline from the image: `Success True`, `RestartNeeded
  No`. Nothing needed a download or a licence step.
- A self-signed server certificate (`New-SelfSignedCertificate`, RSA 2048, SHA-256, DNS name and IP in the SAN, key not
  exportable), bound with `Set-Item RDS:\GatewayServer\SSLCertificate\Thumbprint`; one CAP (`Administrators@BUILTIN`,
  password) and one RAP (any network resource) through the `RDS:` provider; `TSGateway` restarted. The role opened its
  UDP 3391 rule but not 443 or 3388 for this profile; two firewall rules were added. RDP was enabled on the same guest, which was
  its own target. TSGateway listens on TCP 80, 443, 3388 and UDP 3391.
- The client is `rdgprobe`: TLS by `tlskit` (TLS 1.3, suite 0x1302 was chosen), the account from the environment, the
  certificate pinned by SHA-256.

## The HTTP layer (3.3.5.1, observed)

- The URL is `/remoteDesktopGateway/` (1.9.2). The first `RDG_OUT_DATA` request with `RDG-Connection-Id`, `Content-Length: 0`,
  no credentials, is answered `401 Access Denied` with `RDG-Auth-Scheme: SMARTCARD` and `WWW-Authenticate` lines for
  `Negotiate`, `NTLM`, `Digest` (a realm and nonce) and `Basic`, `Content-Length: 0`, `Server: Microsoft-HTTPAPI/2.0`.
  `SSPI_NTLM` is not among the schemes offered.
- NTLM goes through the usual two further requests on the same connection (a 401 with a 341 octet `text/html` body and the
  challenge, then the authenticate message). **The gateway requires channel bindings**: with no `MsvAvChannelBindings` the
  logon fails (its Security log shows event 4625, status `0xC000035B`, `STATUS_BAD_BINDINGS`) and the connection is reset
  after the authenticate request. With the `tls-server-end-point` binding of RFC 5929 (the SHA-256 of the certificate, packed
  as a `gss_channel_bindings_struct` and hashed by the crate's NTLM client) the exchange succeeds. `Authorization: NTLM`
  rather than Negotiate was used; Negotiate and Kerberos were not tried.
- The final answer to the OUT request is `200 OK` with only `Server` and `Date`: no `Content-Length`, no
  `Transfer-Encoding`; the body is read to the end of the connection. **Its first octets are ten octets `ab cd ab cd ab cd ab
  cd ab cd`, then the first packet** (3.3.5.1 step 4 says a 100 octet entity). The tool drops that preamble when it
  matches.
- The IN request is `RDG_IN_DATA` on a second connection, authenticated the same way with `Content-Length: 0`; the final request carries
  `Content-Length: 1073741824` and the gateway sends no response head for it while the channel lives. Packets are written
  straight into that body.
- The gateway's Operational log narrates a run: event 200 (CAP met, authentication `NTLM`, protocol `HTTP`), 300 (RAP
  met), 302 (connected) and 303 (disconnected), and for the UDP side 304 and 206.

## The RDGHTTP packets (2.2.10, observed)

All little-endian; `packetLength` counts the 8 octet header (`type` u16, `reserved` u16, `length` u32). Each line below is
what the gateway accepted from the client or sent.

| Packet | Octets |
| --- | --- |
| Handshake request, version 1.0, ExtendedAuth 0 | `01000000 0e000000 010000000000` |
| Handshake response, ExtendedAuth 7 | `02000000 12000000 00000000 0100 0000 0700` |
| Tunnel create, capsFlags 0x1f, no optional fields | `04000000 10000000 1f000000 0000 0000` |
| Tunnel response, `fieldsPresent` 3 | `05000000 1a000000 0000 00000000 0300 0000 01000000 1f000000` |
| Tunnel authorization, name `RDGPROBE` with terminator | `06000000 1e000000 0000 1200 5200...4500 0000` |
| Authorization response, `fieldsPresent` 3 | `07000000 18000000 00000000 0300 0000 00000080 00000000` |
| Channel create, one name with terminator, port 3389 | `08000000 30000000 01 00 3d0d 0300 2000 <name, UTF-16LE, NUL>` |
| Channel response, `fieldsPresent` 7 | `09000000 97050000 00000000 0700 0000 01000000 3f0d 7f05 <1407 octets>` |
| Data (X.224 Connection Request, then the Confirm) | `0a000000 1d000000 1300 <19 octets>` |
| Close, close response | `10000000 0c000000 00000000`, `11000000 0c000000 00000000` |

What this settles of the reading in `docs/notes/tsgu.md`: little-endian fields; `packetLength` counting the header; the
optional fields in the order the tables list them (tunnel response `tunnelId`, `capsFlags`; authorization response
`redirFlags`, `idleTimeout`; channel response `channelId`, `udpPort`, then the length-prefixed cookie); one `clientName` in
the authorization packet; the optional `fieldsPresent` bits as 2.2.5.3.x have them. The tunnel response carried no nonce,
certificate or consent message (no quarantine, no consent text configured), and the negotiated capabilities were all five
offered (0x1f). The authorization response's `redirFlags` was `HTTP_TUNNEL_REDIR_ENABLE_ALL` (0x80000000), `idleTimeout` 0.

**Two disagreements with the specification text, both fixed in the crate:**

1. **`clientName` and the resource names need their terminating NUL, counted in `cbClientName` and `cbLen`.** The 4.2.1 example
   has `cbClientName` 22 for the 11 characters `RDG-Client1` (no terminator); sending that shape the gateway answered the
   authorization with `E_UNEXPECTED` (0x8000ffff), and sent the channel create without the terminator it reset the
   connection. With the terminator both succeeded. `tsgu::utf16le_z` writes it; `Client::authorize_tunnel` and the channel
   create use it.
2. The 100 octet preamble is ten octets (above); the crate does not read it, the HTTP layer does.

Refusals seen: a handshake that asks for ExtendedAuth PAA (2) or NTLM (4) is answered `E_UNEXPECTED` in the handshake
response (the version and ExtendedAuth 7 fields as usual); the channel response `0x800759dd` (`E_PROXY_TS_CONNECTFAILED`, the
RDP port was closed) before RDP was enabled on the target.

## Experiments that did not settle a row

- **NTLM extended authentication (`SSPI_NTLM`).** An `Authorization: SSPI_NTLM` header on `RDG_OUT_DATA` is answered 401 (the
  scheme is not offered); the `AuthS=SSPI_NTLM` query alone resets the connection; asking for it in the handshake is
  `E_UNEXPECTED`. The end of the phase (the empty blob) was never reached.
- **Pluggable authentication.** The gateway is in native mode and cannot be put in PAA mode here. Against it: a tunnel create with a cookie and
  `fieldsPresent` 1 (cookie only) and one with `fieldsPresent` 3 (`reauthTunnelContext` 0 and the cookie) are both answered
  `E_PROXY_UNSUPPORTED_AUTHENTICATION_METHOD` (0x800759f9), and a create with `fieldsPresent` 2 and context 0 alone
  `E_INVALIDARG` (0x80070057). So bit 0x1 is the cookie and bit 0x2 the reauthentication context, as 2.2.5.3.6 has them; the
  reading of 3.7.5.2 step 1 (`fieldsPresent` 2 for PAA) is not what the gateway parses as a cookie. That is evidence, not the
  mode itself, so the row stays open.
- **Statement of health, consent, reauthentication, service messages, keep-alive:** not provoked (no NAP, no consent text, no
  timeout configured).

## RDGUDP (2.2.11, observed)

After the channel response (`udpPort` 3391, the cookie), `rdgprobe --udp` ran DTLS to that port. It is DTLS 1.2: the
`ClientHello` datagram is a record `16 fefd`, the `HelloVerifyRequest` carries the DTLS 1.0 version `feff`, then the usual
flight. The handshake completed with the same certificate (SHA-256 unchanged), 12 datagrams in all. The connect request went as two
`CONNECT_PKT_FRAGMENT` datagrams through the DTLS channel: 1132 octets (the first padded to `uUpStreamMtu - 100`) and 437, with
`uUpStreamMtu` 1232:

- fragment: `0500 ee03 | 0000 0200 e803 | <CONNECT_PKT>` (pktID 5, pktLen 1006, fragment 0 of 2, 1000 octets), the second
  `0500 b101 | 0100 0200 ab01`;
- the request: `0100 8f05 | 3d0d 7f05 d004 d004 01000000 ffffffff | <cookie>` (pktID 1, pktLen 1423, port 3389, cookie length 1407,
  the two MTUs, `fLossy` as four octets, `snSendISN` -1).

The gateway **parsed it**: its log names the user, says the CAP and RAP were met and that it "could not connect to resource" over
UDP with error 23005 (0x59dd), and the answer is `CONNECT_PKT_RESP` `0200 0c00 d004 d004 ffffffff dd590780` (with MTU 1100
proposed, `4c04 d004`: the up-stream value echoed, the down-stream capped at 1232). **`pktLen` is 12 and `result` is four octets**
(`0x800759dd`), not the eight of the text and of its example; `Packet::decode` now reads both. Why the gateway could not reach the
target over UDP (its own UDP 3389 and another guest's were both listening) was not found, so `DATA_PKT`, `DISC_PKT`, the
`discReason` width and the need for the padding were not seen; `--udp-mtu 1500` produced no DTLS traffic and `--udp-reliable` gave
the same refusal.

## RPC

- **RPC over HTTP (`ncacn_http`, MS-RPCH) is not built**, so `TsProxy*` over the gateway's RPC transport was not run. TSGateway
  listens on TCP 3388 (all addresses); a plain bind to the TSG interface there is answered with the 14 octets `ncacn_http/1.0`
  (the legacy server response of MS-RPCH 2.1.2.2.1) and nothing else, so that port speaks RTS PDUs and is not an
  `ncacn_ip_tcp` endpoint. Reaching the NDR layouts of `TSG_PACKET` needs an MS-RPCH client (CONN/A1 and B1 on `RPC_IN_DATA`
  and `RPC_OUT_DATA` at `/rpc/rpcproxy.dll`), an authenticated bind (NTLM at an integrity level, so a `rpce::Auth` this crate does not
  have) and the NDR of the calls. None was started.
- **Connection-oriented RPC against a Windows peer (`rpcprobe`).** The unauthenticated half was run against the endpoint mapper
  (port 135, interface `e1af8308-5d1f-11c9-91a4-08002b14a0fa` 3.0): the crate's bind (one context, NDR) was accepted; the
  bind_ack (secondary address `135`, one result, `max_xmit_frag` 5840, an association group) and the response PDU (header,
  `alloc_hint`, context id, cancel count, stub) decode; the request layout with its `alloc_hint` was accepted; with
  `bind_time_features` 3 the second context element (`6cb71c2c-9812-4540`, bitmask 3) was answered `negotiate_ack` with
  `reason` 3. That settles the C706 12.6 bodies for the unauthenticated case. The `sec_trailer` padding of an authenticated bind was not
  seen.

## Changes made because of it

- `tsgu`: `utf16le_z`; the client name and the resource names carry their terminator (tests changed from 22 to 24 octets).
- `rdgudp`: `CONNECT_PKT_RESP` reads a four-octet `result` as well as eight.
- `tools/rdpconnect`: `gateway.rs`, `rdgprobe`, `rpcprobe`; `tlschan.rs` ignores the `CertificateStatus` event the current
  `tlskit` can report (never requested here), which was the only thing keeping the tool from building against it.

## Not verified

The sequence of each of these was run once, against one server build, one account and one configuration: no quarantine, no
consent, no idle timeout, native authentication, a self-signed certificate. The UDP data path, the PAA and NTLM extended
authentication phases, reauthentication and the whole RPC transport remain unobserved.
