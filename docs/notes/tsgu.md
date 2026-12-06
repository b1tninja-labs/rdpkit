# Notes: rows `RD Gateway ...` (`src/tsgu.rs`)

Read through `openspecs_read` on 2026-12-04; no specification text is held here. MS-TSGU is in the store and defines
three transports: RPC over HTTP (2.2.9, 3.2, 3.6), HTTP (2.2.10, 3.3, 3.7) and UDP (2.2.11, 3.4, 3.8). Only the **HTTP
transport (RDGHTTP)** is built: its packets are plain binary structures with no NDR. TLS, DTLS and the HTTP layer are
not built; no third-party dependency.

## What was read

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-TSGU outline | read | The three transports and their sections |
| MS-TSGU 2.2.5.3.1 to 2.2.5.3.9 | read | Field-present flags for channel response, tunnel authorization, tunnel create, tunnel response; `HTTP_EXTENDED_AUTH_*`; `HTTP_PACKET_TYPE` (0x1 to 0xD, 0x10, 0x11); redirection flags; `HTTP_CAPABILITY_*` (0x1 to 0x20) |
| MS-TSGU 2.2.5.3.10 | read | Custom authentication scheme names (`SMARTCARD`, `PAA`, `CONNID`, `SSPI_NTLM`): HTTP-layer, hand-off only |
| MS-TSGU 2.2.10.1 to 2.2.10.23 | read | Every RDGHTTP structure: byte BLOB and Unicode string (2 octet `cbLen`), channel packet and variable part, channel response and optional part, data, extended authentication, keep-alive, header (`packetType`, `reserved`, 4 octet `packetLength`), handshake request and response, reauthentication, service message, tunnel authorization and optional part, authorization response and optional part, tunnel create and optional part, tunnel response and optional part, close |
| MS-TSGU 2.2.6.1, 2.2.6.3 | read | The HRESULTs the client names (`E_PROXY_QUARANTINE_ACCESSDENIED` 0x800759ED, `SEC_E_LOGON_DENIED` 0x8009030C, ERROR_SUCCESS); no code is specific to the HTTP transport |
| MS-TSGU 1.7.2 | read | Version handling: a higher version than supported is refused, a lower may be answered in kind; the client uses the same logic |
| MS-TSGU 3.3.5.1 | read | The HTTP connection setup (OUT before IN, `RDG_OUT_DATA` / `RDG_IN_DATA`, 401 exchange, 100 octet preamble): out of scope, hand-off |
| MS-TSGU 3.3.5.2, 3.3.5.3.2, 3.3.5.3.3, 3.3.5.4 | read | Post-handshake order; the NTLM extended authentication phase; data exchange |
| MS-TSGU 3.5.1, 3.7.1 | read | ADM elements (tunnel id, negotiated capabilities, idle timeout, cookie, ...); client name at most 513 octets including the terminator |
| MS-TSGU 3.7.5.1 to 3.7.5.4 | read | Client tunnel and channel creation steps 1 to 14, data transfer, client and server initiated close |
| MS-TSGU 4.2.1 | read | The HTTP normal scenario, including `cbClientName` 22 for `RDG-Client1` (11 characters, so no terminator) and the example field values |
| MS-TSGU 2.2.1.1 | read | `RESOURCENAME` (RPC type; the HTTP resource names are `HTTP_UNICODE_STRING`) |
| MS-TSGU 2.2.2, 2.2.3 (HTTP methods, headers, query parameters), 2.2.5.2, 2.2.7 to 2.2.9, 2.2.11, 3.1, 3.2, 3.4, 3.6, 3.8, 4.1, 4.3, 5, 6 | not read | RPC transport, UDP transport, server details, the HTTP-layer headers |

## What is implemented

`Packet` (all fifteen packet types, `encode`, `decode` returning the octets used, `peek_len`), the HTTP_BLOB and
Unicode-string helpers (`Opaque`, `utf16le`) and `Client` over the OUT and IN entity bodies:

`start` -> Handshake Request; the response is checked (error code, version not above the offered one, the NTLM bit when
NTLM was requested); NTLM phase (`send_extended_auth`, `Event::ExtendedAuth`, the server's empty success ends it) ->
Tunnel Create; `Event::TunnelCreated` carries tunnel id, negotiated capabilities, the statement-of-health nonce and
certificate and the consent message -> `authorize_tunnel` (the statement of health is sent only when
`HTTP_CAPABILITY_TYPE_QUAR_SOH` was negotiated) -> `Event::TunnelAuthorized` (idle timeout only when negotiated, SoH
response only when negotiated; `E_PROXY_QUARANTINE_ACCESSDENIED` is reported and then ends the protocol, 3.7.5.2 step
11) -> Channel Create with the configured resources -> `Event::ChannelCreated` (channel id, UDP port and cookie) ->
`send_data`, `keepalive`, service messages, reauthentication requests -> `close` or a server Close Channel.

## What is not built, exactly

- **RPC transport** (2.2.9, 3.2, 3.6): built in `src/tsgu_rpc.rs` over `src/rpce.rs` and `src/ndr.rs`
  (`docs/notes/tsgu_rpc.md`, `docs/notes/rpce.md`); the layouts are unverified against a gateway, an `[open]` row.
- **RDGUDP** (2.2.11, 3.4, 3.8): built in `src/rdgudp.rs` (`docs/notes/rdgudp.md`); DTLS is the caller's. This client still
  surfaces the UDP port and the authentication cookie from the channel response, which the RDGUDP client takes as its cookie.
- **HTTP layer**: the TLS connection, `RDG_OUT_DATA` and `RDG_IN_DATA`, the headers `RDG-Connection-Id`,
  `RDG-Correlation-Id`, `RDG-User-Id`, the query parameters, the 401 exchange with Negotiate, NTLM, Basic, Digest,
  `SMARTCARD` or `PAA`, the 100 octet preamble, the WebSocket variant mentioned in 3.3.5.3.1. The caller does these
  and hands the entity-body octets to `Client`. Authentication at this layer needs credentials the module never sees.
- **NTLM**: the extended authentication phase relays blobs; the NTLM exchange is the caller's (the crate's `credssp`
  NTLM client can produce them, but this module does not call it).
- **Statement of health**: obtaining and encrypting it is the caller's.
- **Timers**: keep-alive, idle timeout and session timeout (3.3.3, 3.5.2) are the caller's; `keepalive()` builds the
  packet.

## Chosen readings (unverified)

- All fields little-endian (the tables do not say).
- `packetLength` is the length of the whole packet including the 8 octet header; the tables do not say. `reserved`
  is written as zero and ignored on decode.
- Optional structures are present exactly when their `fieldsPresent` bit is set, in the order the table lists them:
  tunnel create `reauthTunnelContext` then `PAACookie`; tunnel response `tunnelId`, `capsFlags`, `nonce` with
  `serverCert` (one bit), `consentMsg`; authorization response `redirFlags`, `idleTimeout`, `SoHResponse`; channel
  response `channelId`, `udpPort`, `authnCookie` (the bit values are not in that order). The 4.2.1 example agrees for
  the combinations it shows.
- The Tunnel Authorization packet carries `clientName` once (after `cbClientName`), then the statement of health if
  its bit is set. 2.2.10.14 and 2.2.10.15 both list `clientName`.
- 3.7.5.2 step 1 says `fieldsPresent` is 2 for pluggable authentication with `reauthTunnelContext` zero, while
  2.2.5.3.6 gives the PAA cookie the value 0x1 and reauthentication 0x2. The client follows the constants: a PAA cookie
  sets 0x1 and only the cookie follows; a reauthentication context sets 0x2. Row `RD Gateway pluggable authentication`.
- A body that is shorter than its fields, or longer than them, is refused; the text gives no allowance for padding.
- Handshake: a server version above the offered one fails, equal or lower is accepted. The `clientVersion` and
  `serverVersion` fields are written as zero (MUST) and ignored on decode. An absent `capsFlags` in the tunnel
  response means no negotiated capability.
- The end of the NTLM phase is the server's `ExtendedAuth` packet with an empty blob and `ERROR_SUCCESS` (3.3.5.3.3
  gives that rule for the server's closing message); a non-empty blob is handed to the caller.
- Close Channel and its response carry `statusCode` 0 when the client builds them.
- `MAX_PACKET` (1 MiB) and the 513 octet client-name bound are this crate's limits.

## Open

See the `RD Gateway ...` rows with status `[open]` in `ROADMAP.md`: RPC transport and RDGUDP against a gateway, live wire
conventions, the PAA `fieldsPresent` reading.

## Against a real gateway (2026-12-06)

`docs/notes/live-gateway.md` records a run against the RD Gateway role of Windows Server 2025. It settles the little-endian
fields, `packetLength` counting the header, the table order of the optional fields and one `clientName`, and it changes two readings
above: the client name and the resource names are sent with their terminating NUL counted in `cbClientName` and `cbLen`
(`utf16le_z`; the 4.2.1 example's 22 octets for `RDG-Client1` is refused with `E_UNEXPECTED`), and the OUT body begins with a ten
octet preamble that the HTTP layer drops. The NTLM extended authentication phase and a gateway in pluggable authentication mode
were not reached.
