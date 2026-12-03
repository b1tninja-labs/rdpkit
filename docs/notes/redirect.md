# Notes: row `rdp.redirect`

Read through `openspecs_read` on 2026-12-02. No specification text is held here; facts are listed by reference.
This file is a hand-off for whoever updates `docs/sources.md` and `ROADMAP.md`.

| Section | Status | Facts taken |
| --- | --- | --- |
| MS-RDPBCGR 2.2.13.1 (`RDP_SERVER_REDIRECTION_PACKET`) | read | `Flags` MUST be 0x0400, `Length` (whole packet), `SessionID`, `RedirFlags`, then the optional length-prefixed (32-bit) fields in the order: TargetNetAddress, LoadBalanceInfo, UserName, Domain, Password, TargetFQDN, TargetNetBiosName, TsvUrl, RedirectionGuid, TargetCertificate, TargetNetAddresses; optional 8-octet `Pad`. The sixteen `LB_*` flag values. |
| 2.2.13.1.1 and 2.2.13.1.1.1 | read | `TARGET_NET_ADDRESSES`: 32-bit `addressCount` then `TARGET_NET_ADDRESS` entries (32-bit length, Unicode text with terminator). |
| 2.2.13.1.2 and 2.2.13.1.2.1 | read | Target Certificate Container: a run of meta elements (`type`, `encoding`, `elementSize`, data, all 32-bit); only type 32 with encoding 1 matters. |
| 2.2.13.2.1 (Standard Security form) | read | Security header (flags MUST carry `SEC_REDIRECTION_PKT`) then the packet. The packet decodes with `ServerRedirectionPacket::decode`; the header and decryption are the caller's. |
| 2.2.13.3.1 (Enhanced Security form) | read | Share Control Header (type 10, `PDUVersion` MUST be zero), `pad2Octets` (2), packet, optional `pad1Octet` (1). |
| 4.5 and 4.6 (annotated dumps) | read | The decrypted 516-octet packet (4.5) and the 525-octet user data (4.6) are the vectors in `tests/redirect.rs`; both decode and re-encode byte for byte. |
| 2.2.14.1.1 to 2.2.14.1.5, 2.2.14.2.1 to 2.2.14.2.3 | read | Header lengths (6, 8, 0x0E, 0x12), `headerTypeId` 0 (request) and 1 (response), every `requestType` and `responseType` value. |
| 2.2.14.3 and 2.2.14.4 | read | The PDU wrappers: security header flags `SEC_AUTODETECT_REQ` (0x1000) and `SEC_AUTODETECT_RSP` (0x2000); MCS message channel only. |
| 2.2.15.1 and 2.2.15.2 | read | Request: `requestId` (4), `requestedProtocol` (2: 1 reliable, 2 lossy), `reserved` (2, MUST be zero), `securityCookie` (16). Response: `requestId`, `hrResponse` (`S_OK` 0, `E_ABORT` 0x80004004). Flags `SEC_TRANSPORT_REQ` (0x0002) and `SEC_TRANSPORT_RSP` (0x0004). |
| 2.2.1.3.8 and 2.2.1.4.6 | read | The two GCC blocks: header (type 0xC00A client, 0x0C08 server), 32-bit `flags` with 0x01, 0x04, 0x100, 0x200. |
| 2.2.16.1 (Heartbeat) | read | `reserved` (MUST be zero), `period`, `count1`, `count2`, one octet each; flag `SEC_HEARTBEAT` (0x4000). |
| 2.2.3.1.1 (Deactivate All) | read | Share Control Header (type 6, `PDUVersion` 1), `shareID`, `lengthSourceDescriptor`, `sourceDescriptor` (SHOULD be 0x00). |
| 3.2.5.13, 3.3.5.13, 3.2.5.14, 3.2.5.15, 3.3.5.15, 3.3.1.14, 2.2.17.2 | not read in full | Only the search snippets; state machines, the RDSTLS use of the password blob and the client Cluster Data reconnect field are out of scope. |
| 2.2.8.1.1.2.1 (security header flag table) | not read | The `SEC_*` values come from the PDU pages above, which quote them; the table itself was not opened. |
| MS-RDPEMT, MS-RDPEUDP, MS-RDPEDYC | not read | Referred to only; no multitransport tunnel is implemented. |
| MS-DTYP 2.3.4 (GUID), RFC 4648 section 4 (Base64) | not read | `RedirectionGuid` and `TargetCertificate` are Base64 text; they are kept as raw Unicode octets, not decoded. |

## What is implemented

- Server Redirection Packet, all eleven optional fields and the five modifier bits, enhanced PDU wrapper, certificate container parse and build, helpers for the Unicode text.
- Auto-Detect: five requests (RTT, bandwidth start, payload, stop, network characteristics result in its three forms) and three responses (RTT, bandwidth results, network characteristics sync).
- Initiate Multitransport request and response bodies, and both multitransport GCC blocks.
- Heartbeat body, Deactivate All PDU.

Vectors: 4.5 and 4.6 are the specification's own. Everything for auto-detect, multitransport, heartbeat and deactivate all is **DERIVED** from the field tables (no dump exists); a wrong reading of a table would pass these tests, so treat them as self-consistency, not as interop evidence.

## Spec inconsistencies and unverified points

- 2.2.15.2 says the userData of the Multitransport Response contains "a Control PDU Data structure (section 2.2.1.15.1)", but its own field table is `requestId` and `hrResponse` only. The field table is followed.
- The `TsvUrl` field is in the 2.2.13.1 layout and flag table (`LB_CLIENT_TSV_URL`, 0x1000) between `TargetNetBiosName` and `RedirectionGuid`, though the task list did not name it. It is implemented in that order. Flag 0x0400 is not a defined `RedirFlags` bit; the decoder refuses it (and any bit above 0x10000) as `Unsupported`, because an unknown bit could mean an unknown field and skipping it would mis-parse the rest.
- 4.6 shows `pad2Octets` as 5f 59 (garbage) and a trailing `pad1Octet` of 00; both are kept as fields so the dump re-encodes. 4.5 and 4.6 both end the packet with eight 0xC0 octets, the optional `Pad`.
- `Length` in the dumps (516) counts the packet from `Flags` through the `Pad`. The decoder treats leftover octets inside `Length` as the pad only when exactly 8; any other leftover count is `Invalid`. That strictness is a decision, not stated text.
- "SHOULD be set to 0x00" for `sourceDescriptor` is read as one octet of zero (`DeactivateAll::new`); a different descriptor is accepted on decode. A zero-length descriptor is also accepted.
- The connect-time Bandwidth Measure Stop requires `payloadLength` greater than zero (stated); the other two stop forms carry no length field. Payload contents are not checked.
- `S_OK` in the Multitransport Response is only valid toward a server that advertised `SOFTSYNC_TCP_TO_UDP`; that depends on negotiation state and is not checked by the codec.
- `INITITATE_REQUEST_PROTOCOL_*` is the specification's own spelling.
- The network characteristics result is not tied to a 4-octet header by `headerLength` alone: 0x0840 and 0x0880 are 0x0E and 0x08C0 is 0x12, which matches 6 plus the fields present, so both are enforced.

## Decisions

- Redaction: `Secret` (user name, password, load balance info, because the latter commonly carries the routing user name) and `SecurityCookie` print only a length. `ServerRedirectionPacket`'s `Display` prints the session id and flag word only. `tests/redirect.rs` uses distinctive values and checks no byte-list or text form leaks. `expose()` is the one way to the content.
- Allocations: every length-prefixed field is checked against the octets left in the packet before it is copied; the address count is checked against the remaining octets before `Vec::with_capacity`. A packet is at most 65535 octets by its 16-bit `Length`.
- Every entry point takes exactly one PDU or body; trailing octets are `Invalid`, short input `Truncated`.
- Unknown auto-detect `requestType` or `responseType` is `Unsupported`; known types with a wrong `headerLength` are `Invalid`.
- The multitransport block flags keep undefined bits. The `requestedProtocol` and `hrResponse` values outside the two listed are `Invalid`.

## Left out

- The security header, TPKT, X.224 and MCS framing, encryption, and the choice of Basic, Non-FIPS or FIPS header.
- Base64 decoding of `RedirectionGuid` and `TargetCertificate`, X.509 parsing, and the RDSTLS use of the password blob.
- MS-RDPEUDP and the transports. The MS-RDPEMT tunnel and the tunneled auto-detect framing were built later in `src/tunnel.rs` (`tunnel.md`); only the message bodies are here.
- The client and server state machines (3.2.5.x, 3.3.5.x) and any timers.
