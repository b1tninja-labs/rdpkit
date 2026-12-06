# Notes: rows `RD Gateway UDP ...` (`src/rdgudp.rs`)

Read through `openspecs_read` on 2026-12-04; no specification text is held here. MS-TSGU's UDP transport (RDGUDP) carries the
RDP UDP transport (MS-RDPEUDP) through the gateway inside DTLS. `src/rdgudp.rs` holds the packets of 2.2.11 and a sans-I/O
client over the **plaintext** of the DTLS association. DTLS (RFC 4347) is the caller's: the caller runs the handshake, passes the
plaintext of each decrypted datagram to `Client::feed`, and encrypts every datagram the client returns. The cookie (the
`UDPAuthCookie` the HTTP transport's channel response carries) is opaque.

## What was read

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-TSGU 2.2.5.4.1 | read | `PKT_TYPE_CONNECT_REQ` 1, `CONNECT_RESP` 2, `PAYLOAD` 3, `DISCONNECT` 4, `CONNECT_REQ_FRAGMENT` 5; a client sends the connect request only as fragments |
| MS-TSGU 2.2.11.1 to 2.2.11.7 | read | `AASYNDATA` (12 octets), `AASYNDATARESP` (8), `CONNECT_PKT` (header, `usPortNumber`, `cbAuthnCookieLen`, `SynData`, the cookie), `CONNECT_PKT_RESP` (header, `SynResponse`, `result`), `DATA_PKT`, `DISC_PKT`, `UDP_PACKET_HEADER` (`pktID`, `pktLen` excluding the header) |
| MS-TSGU 2.2.11.8 | read | `AUTHN_COOKIE_DATA`: `szUserName` 1042 octets, `szPrimaryUDPAuthScheme` 42, `ftExpiryTime` 8, `szServerIP` 114, `szServerName` 520, `uTSPortNumber` 4 (1730 in all), strings in Unicode characters |
| MS-TSGU 2.2.11.9, 2.2.11.10 | read | `UDP_CORRELATION_INFO` (26 octets: reserved 0, signature 0x1DAA, the GUID, signature 0xAA1D, `uCbStruct` 26) appended to the first DTLS `ClientHello`; `CONNECT_PKT_FRAGMENT` (`usFragmentID` from 0, `usNoOfFragments`, `cbFragmentLength`, the fragment); both say multi-byte values are little-endian |
| MS-TSGU 3.4.1, 3.4.3.2 to 3.4.3.4 | read | Server: a non-`CONNECT_PKT` after the handshake ends the connection; the cookie signature is verified and the expiry compared; `S_OK` or `E_PROXY_TS_CONNECT_FAILED` (or `E_ACCESS_DENIED` for an expired cookie) is the result; data is forwarded; `DISC_PKT` ends. The state diagram is an image |
| MS-TSGU 3.8.1, 3.8.2, 3.8.3 | read | Client: set `authnCookie`, send the `CONNECT_PKT` reliably until a reply (a predetermined number of retries), a failed `result` ends the connection, fragments under the smaller MTU, `DATA_PKT` both ways, `DISC_PKT` ends; the fragmenting constants (1000, 96, 100, 4) and steps |
| MS-TSGU 4.3.1 | read | The example values (port 3389, `fLossy` 1, MTUs 1500 and 1386, ISNs -1, `result` `S_OK`); symbolic, no octets; used for the vectors |
| MS-TSGU 1.3.3, 1.7.3, 3.4.2, 3.4.3.1 | not read | Overview, versioning, DTLS handshake rules |
| MS-TSGU 3.5, 3.5.x | not read | Common client details (idle timer): the HTTP and RPC clients' |

## Chosen readings (unverified)

- **Byte order:** only 2.2.11.9 and 2.2.11.10 say little-endian. Every field of every structure is read little-endian,
  including `pktID`, `pktLen`, the MTUs, `fLossy` (a 32-bit Boolean) and the ISNs (signed 32-bit; the example sends -1).
- **`result` and `discReason`:** typed `LONG` (32 bits) and drawn eight octets wide in the tables (rows 4 and 5, and 2 and 3). The
  eight octets are kept whole (`u64`); `hresult()` is the low 32 bits and `succeeded()` is "high bit clear" (an `HRESULT`
  success, `S_OK` 0 or `S_FALSE` 1). The total `CONNECT_PKT_RESP` is 20 octets (`pktLen` 16).
- **`CONNECT_PKT` has no length field for the whole:** `pktLen` is the octets after the header (16 + the cookie); a request whose
  `pktLen` would exceed 65535 (a cookie over 65519 octets) cannot be sent.
- **Fragmenting** follows 3.8.3: `fragmentCount` is the encoded request (header included) over 1000, rounded up; each fragment
  is `CONNECT_PKT_FRAGMENT` with up to 1000 octets; the first datagram is extended with zero octets to
  `uUpStreamMtu - 100` when it is shorter. The padding lies after `4 + pktLen`, so a reader ignores octets there. The text's
  steps 4 to 7 compute `MaxUdpPacketSize` and `fragmentLen` in a way that does not say whether the padding is part of
  `pktLen`; the code leaves it outside.
- **Assembler:** fragments may arrive in any order and be repeated (an identical repeat is ignored, a different one is an
  error); the count must stay the same and no more than 70 (66 are needed for the largest request); the assembled request is
  bounded.
- **Client machine:** `start()` returns the fragments for the caller to encrypt and send; the caller's timer calls
  `on_timeout()`, which resends up to `max_attempts` (the "predetermined number of retries" is the caller's) and then fails the
  client. A `CONNECT_PKT_RESP` with a failed `result` fails it (3.8.2 step 6); success gives the two MTUs and `snRecvISN` and
  `fragment_limit()` is the smaller MTU (step 7). Any datagram that does not fit the phase fails the client; an undecodable
  datagram is an error and leaves a connecting client connecting (the next one may be good, step 5). `DISC_PKT` ends it.
- **`AUTHN_COOKIE_DATA`** is the decoded cookie a server reads; the signature (PKCS #7 of 3.4.3.2 step 2) is not handled. Each
  string is zero padded and must leave room for a terminator on encode; decode reads up to the first NUL.

## Not built

DTLS, the cookie signature, the server side (`AuthnCookieData` and `FragmentAssembler` are what a server needs), the
MS-RDPEUDP data transfer inside `DATA_PKT` (the `udp` and `udp2` modules are that layer), and the retransmission timer. A gateway
to confirm the readings above is the open row `RD Gateway UDP side channel against a gateway`.

## Against a real gateway (2026-12-06)

`docs/notes/live-gateway.md`: DTLS 1.2 and the two connect fragments were accepted by the RD Gateway role of Windows Server 2025,
and its `CONNECT_PKT_RESP` has a four octet `result` (`pktLen` 12), which `Packet::decode` now reads beside the eight octet form
of the text. The gateway could not reach its target over UDP, so the data path, `DISC_PKT` and the `discReason` width are unseen.
