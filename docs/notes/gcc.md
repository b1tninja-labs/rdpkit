# Notes: row `rdp.gcc` (GCC Conference Create Request/Response and the RDP data blocks)

What was read for `src/gcc.rs` and `tests/gcc.rs`, by reference. No specification text is held here.
This file is a hand-off for whoever updates `docs/sources.md`.

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-RDPBCGR 2.2.1.3.1 | read | `TS_UD_HEADER`: type and length (length includes the header), both 16-bit; the type values for client and server blocks |
| MS-RDPBCGR 2.2.1.3.2 | read | `TS_UD_CS_CORE` field order and widths, 128 octets fixed after the header, then the optional chain where each field requires its predecessor, up to `deviceScaleFactor` |
| MS-RDPBCGR 2.2.1.3.3 | read | `TS_UD_CS_SEC`: two 32-bit fields |
| MS-RDPBCGR 2.2.1.3.4, 2.2.1.3.4.1 | read | `TS_UD_CS_NET`: 32-bit `channelCount` (maximum 31) then `CHANNEL_DEF` (8-octet name, 32-bit options) |
| MS-RDPBCGR 2.2.1.4 | read | Response layout, block order may vary; `gccCCrsp` is PER `ConnectData` wrapping a `ConferenceCreateResponse` with one user-data set |
| MS-RDPBCGR 2.2.1.4.2, 2.2.1.4.3, 2.2.1.4.4 | read | `TS_UD_SC_CORE` (optional `clientRequestedProtocols`, then `earlyCapabilityFlags`), `TS_UD_SC_SEC1` (lengths present only when method or level is non-zero, `serverRandomLen` is 32), `TS_UD_SC_NET` (pad when the count is odd) |
| MS-RDPBCGR 4.1.3 | read | Client dump: the `userData` octets (307) are the decode and round-trip vector; the fixed GCC request pattern is taken from its octets and annotation |
| MS-RDPBCGR 4.1.4 | read | Server dump: `userData` (287 octets) is the decode vector; fixed GCC response pattern taken from it |
| MS-RDPBCGR 2.2.1.3 (request framing) | not read this pass | Only 4.1.3 and the 2.2.1.4 text were used for the request wrapper; the `userData` size caps are not enforced |
| MS-RDPBCGR 2.2.1.3.5 to 2.2.1.3.10, 2.2.1.4.6 | not read | Cluster, monitor, multitransport, monitor-ex, unused1 and the server multitransport block stay `UnknownBlock` |
| MS-RDPBCGR 2.2.1.3.7, 2.2.1.4.5 | read 2026-12-02 | `CS_MCS_MSGCHANNEL` (0xC006, one reserved `flags` word) and `SC_MCS_MSGCHANNEL` (0x0C04, one 16-bit `MCSChannelID`, zero means do not join). Still `UnknownBlock`; `gcc::requests_message_channel` and `gcc::server_message_channel_id` read them |
| MS-RDPBCGR 3.2.5.3.3, 3.2.5.3.4 | read 2026-12-02 | The client ignores every Conference Create Response field except `userData`; the receiver checks on the server blocks (SHOULD-level: `clientRequestedProtocols` echo, `serverRandomLen` 32, enough data for the channel IDs) |
| MS-RDPBCGR 2.2.1.3.2 (`serverSelectedProtocol`) | read 2026-12-02 | The field carries the `selectedProtocol` of the RDP Negotiation Response and MUST be present when a Negotiation Request was sent; `gcc::with_server_selected_protocol` rewrites it |
| ITU-T T.124 (2007-01, PDF via pdftotext) Part 3 | read in part | `ConnectData ::= SEQUENCE { t124Identifier Key, connectPDU OCTET STRING }`, `ConnectGCCPDU` choice order (request first, response second), `ConferenceCreateResponse` leads with `nodeID`, `tag`, `result` |
| ITU-T T.124 `ConferenceCreateRequest` and the PER rules (X.691) | not read | The PER bit pattern is not derived; see below |
| `itu_*` tools | unusable | `itu_search` failed with a stale index error (X.690 only) |

## What the wrapper is

The wrapper is **not** general PER. It is the fixed octet pattern the two dumps show, plus a PER length determinant
(one octet below 128; two octets `10xxxxxx xxxxxxxx` up to 16383; the fragmented `11` form is rejected).

- `ConnectData`: `00 05 00 14 7c 00 01` (Key choice `object`, length 5, OID `{0 0 20 124 0 1}`), then the `connectPDU` length.
- Request body: `00 08 00 10 00 01 c0 00`, key `Duca`, user-data length, blocks.
- Response body: `14`, `nodeID` minus 1001 as two big-endian octets, `01 tag`, `00` (result success), `01 c0 00`, key `McDn`, user-data length, blocks.

Verified: the `ConnectData` ASN.1 shape against T.124. Taken from the dumps without reading the PER rules: every
other fixed octet. The decoder compares them exactly and returns `Unsupported` on any difference, so a request with a
conference name, a password or a different presence bitmap is refused rather than misread.

## Decisions

- Block integers are little-endian (the dumps and the field tables agree); the PER `nodeID` and lengths are big-endian.
- `ClientCoreOptional` is a struct of `Option`s in wire order. Encoding rejects a `Some` after a `None`. Decoding stops at the end of the block; any octets past `deviceScaleFactor` are `Unsupported` (a newer client would be refused rather than truncated silently).
- `clientName`, `imeFileName` and `clientDigProductId` are kept as raw fixed arrays, so a dump round-trips byte-exact; `pack_utf16` builds them.
- `TS_UD_CS_NET` count above 31 is rejected on both encode and decode; the body length must equal the count exactly.
- `TS_UD_SC_SEC1`: both zero means no lengths and no body; otherwise `serverRandomLen` must be 32 and the lengths must account for the block exactly. The certificate is opaque. Since 2026-12-02 the decoder also skips two zero length words after a zero method and level (2.2.1.4.3 forbids them, but that binds the sender and 3.2.5.3.4 gives the receiver no such check); any other trailing data is `Invalid`. The encoder still writes the canonical form. Finding B4.
- `TS_UD_SC_NET`: the pad is written as zeros when the count is odd and not at all when it is even. Decoding takes `count` identifiers and then accepts nothing or exactly two spare octets whatever the count, ignoring their value (2.2.1.4.4: the pad is a sender obligation and its value MUST be ignored; the only receiver rule, 3.2.5.3.4, is that the block holds `count` identifiers). Any other amount is `Invalid`. A non-zero pad does not round-trip. Finding B3 (this was exact before).
- Unknown blocks keep their type and body. A type that is valid for the other side (a `CS_*` type in server data) is also kept as unknown.
- Only `result = success` is represented; other results fail decode as `Unsupported`. `tag` is written as one octet; decoding skips an INTEGER of one to four octets and keeps the low octet, because the client ignores everything but `userData` (3.2.5.3.4). Finding B5. A zero-length or longer tag is `Unsupported`. `nodeID`, `result` and the fixed octets are still compared, which is stricter than "ignores all fields"; the PER pattern is fixed by the dumps and a different one cannot be parsed without general PER.

## Inconsistencies

- The 4.1.4 dump gives `ConnectData::connectPDU` length `2a` (42). The real content is 15 octets of response header and 264 of blocks, 279, which needs the two-octet form `81 17`. The annotation says the client ignores this length. The decoder reads it and does not compare it; the encoder writes the true length. The response vector therefore decodes as given and re-encodes one octet longer, with only the length bytes different (tested).
- The 4.1.3 and 4.1.4 annotations show the `result` octet and the preceding octets as bit lists that do not line up with a PER reading of the field order (for example the extension-bit rows for `ConferenceCreateResponse`). Only the octets, not the bit commentary, were used.

## Unverified

- Anything about `ConferenceCreateRequest` and PER beyond what the two dumps show.
- Whether real servers send the optional tail of `TS_UD_CS_CORE` past `deviceScaleFactor` and what a client does with it.
- The user-data size caps of 2.2.1.3 (1024 and 4096 octets, per the MCS notes) are not checked.
- The `nodeID` lower bound of 1001 comes from the 4.1.4 annotation, not from T.124.

## Left out

Typed cluster, monitor, monitor-extended, message-channel, multitransport and unused1 blocks; the server certificate structures (proprietary and X.509 chain); results other than success; any other GCC PDU (query, join, invite).
