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
| MS-RDPBCGR 2.2.1.3.8, 2.2.1.4.6 | not read | The multitransport client block and the server multitransport block stay `UnknownBlock` |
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

## Figures pass, 2026-12-02 (re-synced `openspecs`, bit diagrams as tables, and `windows.zip` PDFs)

Sources: `D:\reference\itu\corpus\T.124-2007-01.pdf` (`pdftotext -raw`), `X.691-2021-02.pdf` (the running `itu_*` server still knew only X.690, so both were read as PDFs), MS-RDPBCGR 4.1.3 and 4.1.4.

- **The wrapper is general PER, derived.** T.124 Part 3 (`ConnectData`, `ConnectGCCPDU`) and Part 2 (`ConferenceCreateRequest`, `ConferenceCreateResponse`, `ConferenceName`, `Password`, `UserData`, `Key`, `UserID`) with X.691 11.5.7, 11.9, 12, 14, 19, 20, 22, 23, 24 and 30.5 give, bit by bit, the octets of the dumps: choice extension bit and 3-bit index, sequence extension bit and 8 optional bits (only `userData`), `ConferenceName` extension and text bits, `SimpleNumericString` (range-255 length as an 8-bit unaligned field, 4 bits per digit, aligned characters), three FALSE booleans, `TerminationMethod` (extension bit, one index bit), aligned `SET OF` count, `UserData` presence and `Key` choice bits, `H221NonStandardIdentifier` (range 252, 8-bit field, aligned octets), unconstrained lengths. The response likewise (`nodeID` range 64535 as two aligned octets, `tag` an unconstrained INTEGER, `result` extension bit plus 3 bits). The OBJECT IDENTIFIER octets are the BER contents of {0 0 20 124 0 1} behind a length (X.691 24). The dump's fixed bytes are consequences of the ASN.1, not a pattern.
- **Change.** `ConferenceCreateRequest::decode` and `ConferenceCreateResponse::decode` now read PER (a `Per` bit reader in `src/gcc.rs`): any numeric conference name, optional text, passwords, privilege sets, descriptions and other `UserData` sets are accepted (the `Duca` or `McDn` set is used); PER extension additions and a `result` other than success stay `Unsupported`. Encoder bytes are unchanged, except that a `tag` of 128 or more is written as a two-octet INTEGER (`02 00 xx`, X.691 13.2.4; before, `01 80` was INTEGER -128). Tests: `request_wrapper_is_the_x691_encoding_of_the_t124_asn1` and `response_wrapper_is_the_x691_encoding_of_the_t124_asn1` (an independent bit writer written from the clauses reproduces both dumps), `request_decoder_reads_general_per_not_a_pattern`, `request_decoder_refuses_what_it_cannot_read`, `response_tag_at_or_above_128_is_a_two_octet_integer`. No existing assertion changed. Mutation: reading digits in 3 bits failed four tests (reverted). A mutation of the H.221 length width (252 to 256) is not caught: for a four-octet key both forms give the same octets, so that clause is derived but the dumps cannot distinguish it.
- The 4.1.4 `connectPDU` length (`2a`) is confirmed wrong: the true length is 279 (two-octet form), as already tested.
- Still open: the user-data size caps of 2.2.1.3. The `nodeID` bound is now T.124's `DynamicChannelID` (1001..65535).

## Client cluster, monitor, monitor extended, message channel and unused1 blocks (2026-12-03)

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-RDPBCGR 2.2.1.3.5 | read | `TS_UD_CS_CLUSTER` (0xC004): `Flags` then `RedirectedSessionID`, both 32-bit. Flag bits `REDIRECTION_SUPPORTED` 0x1, `REDIRECTED_SESSIONID_FIELD_VALID` 0x2, version mask 0x3C (value shifted down two bits, 0 to 5 for versions 1 to 6), `REDIRECTED_SMARTCARD` 0x40 |
| MS-RDPBCGR 2.2.1.3.6, 2.2.1.3.6.1 | read | `TS_UD_CS_MONITOR` (0xC005): reserved `flags` zero, `monitorCount` (at most 16), then `TS_MONITOR_DEF` of five 32-bit fields (left, top, right, bottom signed, inclusive; flags with `TS_MONITOR_PRIMARY` 0x1). Virtual desktop union at most 32,766 and at least 200 on each axis; the primary monitor's upper-left is (0, 0) |
| MS-RDPBCGR 2.2.1.3.7 | read | `TS_UD_CS_MCS_MSGCHANNEL` (0xC006): one reserved `flags` word, zero |
| MS-RDPBCGR 2.2.1.3.9 | read | `TS_UD_CS_UNUSED1` (0xC00C): `pad2Octets`, values ignored |
| MS-RDPBCGR 2.2.1.3.10, 2.2.1.3.10.1 | read | `TS_UD_CS_MONITOR_EX` (0xC008): reserved `flags` zero, `monitorAttributeSize` 20, `monitorCount` equal to the monitor block's, then `TS_MONITOR_ATTRIBUTES` of five 32-bit fields (physical width and height in mm, orientation 0/90/180/270, desktop and device scale factor). Out-of-range values are to be ignored by the receiver |
| MS-RDPBCGR 4.1.3 | read | The cluster block `04 c0 0c 00 0d 00 00 00 00 00 00 00` is the one printed octet example; it decodes to flags 0x0D (supported, version value 3) and now types as `ClientBlock::Cluster` |

Decisions: all five are `ClientBlock` variants. Decode and encode share one validator, so what the encoder emits is what the
decoder accepts. Strict: reserved `flags` words must be zero, counts 1 to 16, lengths exact, the monitor and extended counts
equal (checked across the block list; an extended block without a monitor block is refused), undefined cluster flag bits and
versions above 5 refused, primary monitor must sit at the origin, the virtual desktop is measured in `i64` so `i32::MIN` and
`i32::MAX` coordinates cannot wrap. Attribute values outside their documented ranges are carried as read, with accessors that
return `None`, because the specification tells a receiver to ignore them rather than fail.
`gcc::requests_message_channel` accepts both the typed block and a hand-built `Unknown` 0xC006.

Unverified: the 2.2.1.3.9 table says `pad2Octets` is two octets while its text calls it a 32-bit integer; the code takes two
(header length 6) and refuses any other length. A peer that sends four would be refused. The spec does not say whether more
than one primary monitor is allowed, so that is not checked. `EXTENDED_CLIENT_DATA_SUPPORTED` gating (the server must
advertise it before a client sends these blocks) is a session concern and is not enforced in `gcc.rs`.

Follow-ups for the session owner (`src/session.rs` was not touched): a `Config` field for the monitor list and its scale
attributes, building `CS_MONITOR` and `CS_MONITOR_EX` only when the server's early capability flags allow extended client data,
a cluster block with `REDIRECTED_SESSIONID_FIELD_VALID` for session-ID reconnect, and `DISP`/`Screen` use of the primary monitor
size. Stub: `gcc_blocks::session_config_requests_multi_monitor_desktop` (ROADMAP row `[open]`).


## Session wiring, 2026-12-03

The follow-ups above are done in `src/session.rs`: `gcc::monitor_blocks`, `gcc::cluster_reconnect_block` and
`gcc::with_client_blocks` build, validate and place the blocks; `Session::set_monitors` and `Session::set_reconnect_session_id`
(setters, not a `Config` field; reasons in `docs/notes/session.md`) use them. Added in `gcc.rs`: exactly one monitor carries
`TS_MONITOR_PRIMARY` (this crate's reading of 2.2.1.3.6.1; the decoder still accepts a list with none). The `EXTENDED_CLIENT_DATA_SUPPORTED`
gate, read from 2.2.1.2.1, lives in the session. Not done: `DISP`/`Screen` use of the primary monitor size; the specification states
no overlap rule, so none is applied.

## Multitransport channel data (2026-12-03)

MS-RDPBCGR 2.2.1.3.8 (`CS_MULTITRANSPORT`, 0xC00A) and 2.2.1.4.6 (`SC_MULTITRANSPORT`, 0x0C08) were read through
`openspecs`: each is the 4-octet user data header followed by one 32-bit `flags` word (8 octets in all). The flag values
are `TRANSPORTTYPE_UDPFECR` 0x01, `TRANSPORTTYPE_UDPFECL` 0x04, `TRANSPORTTYPE_UDP_PREFERRED` 0x100 and
`SOFTSYNC_TCP_TO_UDP` 0x200 (constants in `redirect.rs`). `ClientBlock::Multitransport(u32)` and
`ServerBlock::Multitransport(u32)` keep the word whole, so bits the tables do not name survive a round trip; a body of any
other length is an `Error`, not a panic. 2.2.1.3.8 says the client block is an Extended Client Data Block that MUST NOT go
to a server that did not set `EXTENDED_CLIENT_DATA_SUPPORTED`; `Session::set_multitransport_request` honours that the way
`set_monitors` does (`multitransport_sent` tells what happened). The server flags are read in the Connect Response
(`server_multitransport_flags`). Soft-sync is in force when the caller declared it (`set_multitransport_softsync`, which
still wins) or, failing that, when this client sent the block with `SOFTSYNC_TCP_TO_UDP` and the server's block has it
(2.2.1.4.6: such a server MUST accept an `S_OK` Initiate Multitransport Response).
Unverified: against a peer; that a server sets `SC_MULTITRANSPORT` only when the client sent the block (the text read does
not say, so a block without a request is still recorded). The footnote <15> on `UDPFECL` was not followed up.
Tests: `gcc_blocks::multitransport_blocks_round_trip_and_keep_unknown_bits`,
`gcc_blocks::multitransport_blocks_reject_a_wrong_length_with_an_error`,
`gcc_blocks::session_sends_cs_multitransport_only_to_a_server_with_extended_client_data`,
`session_lifecycle::softsync_follows_both_sides_multitransport_flags_unless_the_caller_declares`.
