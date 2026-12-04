# Notes: rows `rdp.dvc` and static virtual channel framing (`src/channel.rs`, `src/dvc.rs`)

What was read, by reference. No specification text is held here. This file is a hand-off for whoever
updates `docs/sources.md` and `ROADMAP.md`; neither was edited.

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-RDPBCGR 2.2.6.1 | read | Virtual Channel PDU: after TPKT, X.224, MCS Send Data and optional security header comes the Channel PDU Header, then `virtualChannelData`; data at most `CHANNEL_CHUNK_LENGTH` (1600) unless `VCChunkSize` is agreed |
| MS-RDPBCGR 2.2.6.1.1 | read | `length` (u32) then `flags` (u32); flag values FIRST 1, LAST 2, SHOW_PROTOCOL 0x10, SUSPEND 0x20, RESUME 0x40, compression bits 0x00200000 / 0x00400000 / 0x00800000; neither FIRST nor LAST means a middle chunk; `length` is the total uncompressed length |
| MS-RDPBCGR 2.2.7.1.10 | read | `VCChunkSize` is at least 1600 and at most 16256, set by the server |
| MS-RDPBCGR 3.1.5.2.1 | read | Sender rules: single chunk carries both flags; first/last carry one each; chunked data carries `SHOW_PROTOCOL` on every PDU |
| MS-RDPBCGR 3.1.5.2.2, 3.1.5.2.2.1 | read | Receiver rules and the 2062 / 1000 worked example |
| MS-RDPBCGR 4.4 | read | Dump: decrypted channel data `08 00 00 00 03 00 00 00` + 8 octets; used as a byte-exact vector |
| MS-RDPBCGR 3.1.8.x compression | not read | Compression is not implemented |
| MS-RDPEDYC 2.2 | read | One-octet header; `cbId` 0/1/2 is 1/2/4-octet `ChannelId`, 3 invalid; `Cmd` values 1..9 |
| MS-RDPEDYC 2.2.1.1.x, 2.2.1.2 | read | Capabilities request V1 (4 octets), V2 and V3 (12 octets, four `PriorityCharge` u16); response (4 octets) |
| MS-RDPEDYC 2.2.2.1, 2.2.2.2 | read | Create request (`Pri` in the `Sp` bits, `ChannelId`, NUL-terminated name) and response (`ChannelId`, i32 HRESULT) |
| MS-RDPEDYC 2.2.3.1, 2.2.3.2 | read | Data First (`Len` code, `Length`, data) and Data |
| MS-RDPEDYC 2.2.4 | read | Close, request and response identical |
| MS-RDPEDYC 2.2.5.1, 2.2.5.1.1, 2.2.5.2 | read | Soft-sync request, channel list and response |
| MS-RDPEDYC 3.1.5.1.1, 3.1.5.1.2, 3.1.5.2.1 to 3.1.5.2.4 | read | Sender thresholds, reassembly, packet-error rule (terminate on malformed or out-of-sequence) |
| MS-RDPEDYC 4.1.1, 4.1.2, 4.2.1, 4.2.2, 4.3.1, 4.3.2, 4.4.1 | read | Dumps, all used as vectors |
| MS-RDPEDYC 2.2.3.3, 2.2.3.4, 3.1.5.1.3, 3.1.5.1.4, 3.1.5.2.5, 3.1.5.2.6, 4.3.3, 4.3.4 | read (2026-12-03) | Compressed data PDUs: layouts, the RDP 8.0 Lite changes, one context per channel, the dumps; see the last section |
| MS-RDPEDYC 3.1.5.3, 3.1.5.4.1 to 3.1.5.4.5, 3.3.5.3.1, 3.3.5.3.2, 3.2.3.1.2, 3.2.3.1.3, 3.1.1, 2.2.1.1.2, 2.2.2.1, 2.2.5.1.1 | read (2026-12-03) | Soft-sync, tunnelling of static channels (built 2026-12-03, second pass), priority charges; see the last two sections |
| MS-RDPEDYC 3.3.x other than the soft-sync pages | not read | Server details; this is a client manager |

## Decisions

- Header octet is `Cmd << 4 | Sp << 2 | cbId`. This bit order is taken from the annotated dumps (4.1.1 `58`,
  4.2.1 `10`, 4.3.1 `24`, 4.4.1 `40`); the field table alone does not say it.
- Multi-octet `ChannelId`, `Length`, `CreationStatus` and soft-sync fields are little-endian. Only `Length`
  (4.3.1, `7b 0c` = 3195) and `Version` (`02 00`) are shown in a dump; the others follow by analogy and are
  unverified. `CreationStatus` is shown only as zero.
- Several PDUs share a `Cmd` and differ by direction (capabilities, create, close). `DvcPdu::decode` takes a
  `Sender`. A Version 1 capabilities request is octet-identical to a response; the `Sender` decides.
- The encoder writes the narrowest `ChannelId` / `Length` width and zero in the reserved `Sp` bits.
  The decoder accepts any width and ignores `Sp` outside Create (`Pri`) and Data First (`Len`).

## Inconsistencies in the specification

- 4.1.1 (`Sp = 2`) and 4.3.2 (`Sp = 1`) put a non-zero value in a field that 2.2.1.1.2 and 2.2.3.2 call unused
  ("SHOULD be zero"). The decoder therefore ignores `Sp`; those two dumps re-encode with only the first octet
  different (`50` for `58`, `30` for `34`), and the tests say so.
- 2.2.3.2 and 3.1.5.1.1 say a message of at most 1,590 octets goes in a single Data PDU and a longer one starts with
  Data First, while 2.2.3.1 and 2.2.3.2 define the data size as 1,600 minus the header (the 4.3.2 dump carries
  1,598 data octets after a one-octet header and a one-octet id). `dvc::fragment` follows the header-based rule
  (single Data up to `max_pdu` minus its header). A peer that enforces 1,590 literally would see a Data PDU of
  1,591 to 1,598 data octets; whether any does is unknown.
- 3.1.5.2.2.1's worked example lists only FIRST / none / LAST flags and says "only relevant fields are listed",
  while 3.1.5.2.1 requires `SHOW_PROTOCOL` on every chunk of chunked data. `channel::encode_chunks` follows
  3.1.5.2.1; the reassembler accepts chunks with or without the flag.
- 3.1.5.2.2 says a chunk with neither FIRST nor LAST and no sequence in progress "can be dispatched" without
  reassembly. The reassembler rejects it instead (`Invalid`): after a lost start chunk it would otherwise hand
  the middle of a message to the application as a whole message. `Reassembler::with_orphan_dispatch()` selects
  the lenient reading for that one case (a chunk with neither flag, nothing in progress, data not longer than
  `length`); a chunk with `LAST` and no start stays an error. 2.2.6.1.1 calls the same chunk "from the middle of a
  sequence", so the two sections disagree and strict is the default (review finding E4).
- `CHANNEL_FLAG_SHADOW_PERSISTENT` (0x80, "unused, MUST be ignored") and `CompressionTypeMask` (0x000F0000) are
  exported constants (E7); the reassembler ignores both, as it never decompresses.
- Soft-sync: 2.2.5.1 and 3.3.5.3.1 say `SOFT_SYNC_TCP_FLUSHED` MUST be set, so encode and decode both refuse a
  request without it (E3). This tightens the earlier lenient reading.
- The 4.4 dump is sent with `SEC_ENCRYPT` under Standard RDP Security; the security header and encryption are
  not part of `channel`.

## Unverified

- Endianness of 2- and 4-octet `ChannelId` / `Length` in Data First and Create (see above).
- Whether `Pri` greater than 0 may appear with Version 1; the encoder does not check.
- The decoder's choice to reject a soft-sync request whose `NumberOfTunnels` is non-zero without the
  `SOFT_SYNC_CHANNEL_LIST_PRESENT` flag, and one whose `Length` disagrees with the PDU size.
- Soft-sync vectors are derived by hand from 2.2.5.1 and 2.2.5.2, not taken from a dump (none exists in
  MS-RDPEDYC 4).
- Data First: the decoder checks only that data is not longer than `Length`, not the exact 1600-minus-header
  rule, because `VCChunkSize` can change the chunk bound.
- The `Flags` field of the soft-sync request is read as a u16 (the table of 2.2.5.1 lists values `0x01`, `0x02`).

## Left out

The transports themselves, the static channel `drdynvc` name registration, MCS Send Data wrapping and security
headers. (Compressed data PDUs, soft-sync switching and priority scheduling were built on 2026-12-03, below; the
compressor for sent data and the tunnelling of static virtual channels in the second pass, last section.)

## Figures pass (2026-12-02)

Where looked: `openspecs_read` still serves the old pages, so the pinned PDF `[MS-RDPEDYC].pdf` (v20240423, member of `D:\reference\msos\zips\windows.zip`) was read with `pdftotext -layout` and its nine images were viewed. The images are layer diagrams (DVC over X.224/MCS, DVC over RDP-UDP/TLS/multitransport) and sequence charts (capability negotiation, channel creation, data, close); none is a bit diagram. The bit diagrams are text tables and read as before.

- 4.1.1 (V2 capabilities request) does show 16-bit values in a dump: `3d 0a` is annotated `0x0a3d` and `a7 04` is `0x04a7`, so `PriorityCharge` and `Version` are little-endian, as the existing test (`0x3333, 0x1111, 0x0a3d, 0x04a7`) already assumes. This is the only multi-octet field of the DVC PDUs with a non-palindromic value in a dump besides `Length` (4.3.1, `7b 0c` = 3195).
- `ChannelId` (2 and 4 octets), `CreationStatus` and the soft-sync fields have no multi-octet dump: every `ChannelId` in section 4 is one octet, `CreationStatus` is `00 00 00 00`, and there is no soft-sync example. MS-RDPEDYC itself states no byte order. MS-RDPBCGR 2.2 (v20260309, same PDF set) states "All multiple-byte fields within a message MUST be marshaled in little-endian byte order, unless otherwise specified" and MS-RDPEDYC is carried on the static channel transport of MS-RDPBCGR and states no other order, so little-endian is a reasonable default, but 2.2 of MS-RDPBCGR is not said to govern MS-RDPEDYC; this supports but does not prove the choice, and the items are no longer fully "by analogy". They stay marked unverified until a dump shows them.
- The soft-sync diagrams (2.2.5.1, 2.2.5.1.1, 2.2.5.2) were re-read against `encode_soft_sync_request` and the response encoder: header octet, pad octet, `Length` u32 (counting `Length`, `Flags`, `NumberOfTunnels` and the lists), `Flags` u16, `NumberOfTunnels` u16, then per list `TunnelType` u32, `NumberOfDVCs` u16, `ListOfDVCIds` u32 each; response `NumberOfTunnels` u32 then u32 tunnel types. All agree with the code; no change. The `Flags` width (u16) is confirmed by the diagram ("Flags (2 bytes)"), so that earlier "unverified" point is settled.

## Manager (2026-12-03, `src/dvc_manager.rs`)

Read through `openspecs_read`: MS-RDPEDYC 3.2.3.1, 3.2.3.1.4, 3.2.3.2.1, 3.2.5.1, 3.2.5.2, 3.2.5.3.1, 3.2.5.3.2, 3.1.5.2.3, 3.1.5.2.4, 2.2.2.1, 2.2.2.2, 2.2.5.2. The container pages 3.2.3, 3.2.3.2 and 3.2.5 return no text; their children were read. MS-ERREF 2.1.1 for `E_FAIL`. Not read: 3.3 (server details, this is a client manager), 3.1.5.4.

- Capabilities: the client "MUST respond with a DYNVC_CAPS_RSP indicating the highest version level supported" and sets 3 only if it supports compressed data (3.2.3.1). The manager answers the lower of the request and `DvcLimits::max_version`, default 2, because compressed data is refused.
- Create: a failed create is a negative `CreationStatus` and the id is not kept (3.2.3.2.1). The text read names no `NO_LISTENER` code; the manager sends `E_FAIL`. Whether a live server needs a particular code is unverified.
- Close: answered for an open channel, ignored for any other (3.2.5.2). Data for a channel that is not open is ignored (it can cross our own close); the specification does not say.
- Soft-sync: answered once with `NumberOfTunnels` zero, since no tunnel is used (3.2.5.3.2 says the response MUST list the tunnels the client will write on). A second request ends the manager (3.1.5.2.4, "multiples of packets that are supposed to be received only once"; this reading of soft-sync is unverified).
- Errors: unrecognized, malformed, out-of-sequence and repeated PDUs end the manager (3.1.5.2.4); the caller terminates the static channel. A message over the per-channel cap is a policy limit, not an error: the channel is closed.
- `ChannelId` and `CreationStatus` byte order: the text of 2.2.2.1, 2.2.2.2 and the search for a stated byte order was re-read and settles nothing. It stays the live-peer question above; the manager only uses the codec's little-endian choice.

## Tunnels, compressed data and priorities (2026-12-03, `src/dvc_manager.rs`, `src/dvc.rs`, `src/bulk.rs`)

Read through `openspecs_read`: MS-RDPEDYC 2.2.3.3, 2.2.3.4, 3.1.5.1.3, 3.1.5.1.4, 3.1.5.2.5, 3.1.5.2.6, 4.3.3, 4.3.4,
2.2.1.1.2, 2.2.2.1, 2.2.5.1, 2.2.5.1.1, 2.2.5.2, 3.1.1, 3.1.5.3, 3.1.5.4 and its five children, 3.2.3.1, 3.2.3.1.2,
3.2.3.1.3, 3.2.5.1, 3.2.5.3.1, 3.2.5.3.2, 3.3.5.3.1, 3.3.5.3.2, 1.3.1.2, 2.1; MS-RDPEMT is in `tunnel.md`.

**Compressed data PDUs.** `DvcPdu::DataFirstCompressed` (Cmd 6, `Len` as in Data First, `Length` is the total
*uncompressed* length) and `DataCompressed` (Cmd 7) carry an `RDP_SEGMENTED_DATA` as opaque octets. The manager decompresses
each block with a per-channel `bulk::Rdp8Decompressor::new_lite()` and feeds the plain block to the existing reassembler,
so a message may mix plain and compressed blocks (3.1.5.2.6 says a Data Compressed after a Data First is decompressed and
stored with it). RDP 8.0 Lite is the RDP 8.0 token table with compression type 6, an 8,192 octet history and match
distance, and at most 8,192 octets per segment (2.2.3.3). The decompressor change in `bulk.rs` is additive: a `lite`
flag, two constants, `new_lite()`. Rules the manager enforces: version 3 negotiated (3.2.3.1: the client answers 3 only
if it supports compressed data, so `DvcLimits::max_version` now defaults to 3), the single-segment descriptor 0xE0 (2.2.3.3
says "a single RDP8_BULK_ENCODED_DATA segment"), a reliable transport (2.2.3.3: UDP-R or TCP, so a compressed PDU on
the lossy tunnel is refused). A failed decompression on the static channel ends the manager like any packet error
(3.1.5.2.4); on a tunnel it is an error for that datagram only. Sending compressed data is the second pass, last section.

- 4.3.3 and 4.3.4 are the vectors (`tests/bulk.rs`, `tests/dvc.rs`). They decompress to 1,595 and 1,597 octets of `q`
  (a literal, then a match of distance 1, the second block reaching into the first's history), a total of 3,192, while
  the dump's `Length` says 3,195 (it repeats the 4.3.1 value). The reassembly test therefore sets `Length` to 3,192; the
  dump is otherwise unchanged. 4.3.3 labels the `Len` bits `Sp`; the octet `64` agrees with `Len` = 1 (the 2-octet length
  `7b 0c`).
- The "1,590 versus 1,598" inconsistency of 2.2.3.2 repeats in 2.2.3.3, 2.2.3.4 and 3.1.5.1.3/4; irrelevant on receive.

**Soft-sync and tunnels.** The client's answer lists the tunnels it will write on (3.2.5.3.2): a tunnel type the request names,
which the caller made ready (`tunnel_ready`, meaning the tunnel exists and the Initiate Multitransport Response with
`S_OK` went out, which 3.2.5.3.2 requires first), and that carries at least one *open* channel the request lists.
Those channels' data is then routed to the tunnel (`Route::Tunnel(tunnel_type)`), the rest stays on `drdynvc`
("consistently use either"). With no ready tunnel the answer is the empty list as before, so nothing changes for a caller
that does not use tunnels. Rules: the request is accepted once; a `TunnelType` or `ChannelId` in more than one list is
`Invalid` (2.2.5.1.1: "MUST NOT appear in more than one"); an unknown tunnel type in a list is ignored; the server's data
for a listed channel then arrives only on that tunnel, and a Data PDU for it on the static channel is `Invalid`
(`SOFT_SYNC_TCP_FLUSHED`: no more data over TCP for those DVCs), which is this crate's reading and ends the manager.
Tunnel datagrams enter through `handle_routed(Route::Tunnel(t), dvc_pdu)`; before the request they are a non-fatal
`Invalid` (3.2.5.3.1: no reading before the request; the caller keeps the datagram and offers it again), on a tunnel
the request did not name, for a channel of another transport, or any PDU other than the four data kinds likewise. A tunnel
datagram never ends the manager.

- A channel opened after the soft-sync request stays on the static channel; whether a server repeats the request for later
  channels is unknown, and a second request ends the manager as before.
- `tunnel_closed` marks a lost tunnel: its channels cannot send and their queued PDUs are dropped. The text does not say
  what a client does with them (no fallback to the static channel is attempted).
- `Close` and `Create` stay on the static channel; only data moves. The text of 3.1.5.3 is about data and 3.2.5.3.2 says the
  response goes on the static channel.
- Static virtual channel tunnelling (3.1.5.4) is built in the second pass, last section.

**Priority classes.** `PriorityCharge0..3` of a version 2 or 3 request, and the `Pri` of each create request, give the
class of a channel. `DvcManager::queue_message` fragments a message into its class queue and `next_outbound` pops the next
PDU; `send` and `send_routed` still send at once. The mechanism is a virtual-time scheduler (`PriorityScheduler`): a class's
share of octets is proportional to `1 / PriorityCharge`, which is the formula of 2.2.1.1.2 (a test checks 70, 20, 7 and 3
per cent for the specification's own example charges to within 0.6 points); a zero charge means sent immediately ahead of the
priced classes ("the priority formula is not used and the data is sent immediately"); a class that was idle rejoins at the
earliest clock of the others so idleness is not banked as credit (a standard weighted fair queueing rule, not in the
text). Within a class order is first in, first out. With version 1, or before capabilities, every channel is class 0. The
bound is `DvcLimits::max_queued` octets. Handler replies from `handle` are not queued: they go straight back, as before.

## Sending compressed data and tunnelling static virtual channels (2026-12-03, second pass: `src/bulk.rs`, `src/dvc.rs`, `src/dvc_manager.rs`)

Read through `openspecs_read` by this pass, none from memory: MS-RDPEDYC 3.1.5.4, 3.1.5.4.1, 3.1.5.4.2, 3.1.5.4.3,
3.1.5.4.4, 3.1.5.4.5 (the whole text of the tunnelling section, which is short), 3.1.5.1.3, 3.1.5.1.4, 3.1.5.2.5, 2.2.3.3,
2.2.3.4, 2.2.5.1.1 and 4.3.3 (re-read for the compressor's vector). The `0x3` against `0x2` of MS-RDPEMT is not in MS-RDPEDYC:
2.2.5.1.1 gives `TUNNELTYPE_UDPFECR` 0x1 and `TUNNELTYPE_UDPFECL` 0x3, which is what `dvc.rs` has. Not read: MS-RDPEDYC
footnote 11 (`CHANNEL_FLAG_SHOW_PROTOCOL` "depends on the implementation only"), MS-RDPBCGR 2.2.1.3.8 and 2.2.1.4.6 (the
Multitransport Channel Data blocks, whose flag values are taken from the 3.1.5.4.1 text only).

**The compressor** (`bulk::Rdp8LiteCompressor`, `DvcLimits::compress`, default off). 3.1.5.1.3 and 3.1.5.1.4: a message of
at most 1,590 octets is one Data Compressed PDU; a longer one starts with a Data First Compressed whose `Length` is the
uncompressed total and continues with Data Compressed; "each channel MUST use a dedicated compression context for sending
data"; "MUST be used only over a reliable transport (UDP-R or TCP) between two DVC managers that support version 3".
2.2.3.3 and 2.2.3.4: one `RDP8_BULK_ENCODED_DATA` segment in an `RDP_SEGMENTED_DATA`, at most 8,192 octets, distance at most
8,192, type 6, and an incompressible block is exactly two octets longer than the data. From these:

- `dvc::fragment_compressed` cuts a message into blocks of `max_pdu` less the header and those two octets (so a block that
  does not shrink still fits `max_pdu`, which is the specification's "1,598 bytes minus the fields"), at most 8,192; the
  one-PDU threshold is the smaller of that and 1,590 (the prose figure; the plain `fragment` has no such cut and the
  1,590 against 1,598 mismatch is the one noted above for Data). Blocks go through the closure in order.
- `Rdp8LiteCompressor::compress(block) -> RDP_SEGMENTED_DATA`: greedy, a hash of three octets to the latest position
  (4,096 buckets), a distance of 1 tried first so a run is one match, minimum match 3, distance at most 8,192, the
  token table of 3.1.9.1.2.4 (short literal tokens where the table has one; match distance classes from the table; match
  length 3 is one bit, longer is `1`, `k` ones, `0`, `k + 2` bits). The history is the last 8,192 octets sent, kept
  whether the block was compressed or sent as it is (the decoder does the same). A block whose compressed form is not
  shorter goes as an unflagged segment (header 0x06). The specification fixes the tokens, not the search, so any valid
  match choice conforms; this one is verified against the decoder and **reproduces 4.3.3 and 4.3.4 byte for byte**
  (`E0 26 38 C4 3F F4 74 01` for 1,595 `q`, then `E0 26 88 7F E8 F4 02` for 1,597 `q` with the first block's history),
  which also shows that the dump's sender takes distance 1 where the latest three-octet hash hit would give distance 3.
- The manager compresses when `DvcLimits::compress` is set and version 3 was answered (the lower of the request and
  `max_version`, so the server must have asked for 3), for a non-empty message, on the static channel and on
  `TUNNELTYPE_UDPFECR`; on `TUNNELTYPE_UDPFECL` it sends plain Data (the lossy-transport refusal, as on receipt). That plain
  fallback is this crate's choice: the text forbids compressed PDUs there and says nothing of a fallback.
- The context advances when a message is encoded. `send` and `send_routed` therefore take `&mut self` now (they took
  `&self`), and the PDUs returned for one message must all be sent in order, or the peer's context diverges (the
  specification has no resynchronisation). `queue_message` checks `max_queued` on the worst case (every block stored, two
  octets over) before it touches the context, so a refused message leaves the context alone; a mutation test shows the
  difference. A compressed PDU still queued when soft-sync moves its channel to the lossy tunnel is dropped by
  `next_outbound` (unverified what a real client does; the text says only "reliable transport").
- Unverified against a live peer: that a server accepts this stream; the compressor is correct against our decoder and
  the two dumps, which both use only distance-1 matches. The receiver side has the same limit.

**Static virtual channels over dynamic channels** (3.1.5.4). What the text states, and what was built for it:

| Text | Built |
| --- | --- |
| 3.1.5.4.1: both sides set `TRANSPORTTYPE_UDP_PREFERRED` (0x100); "SHOULD be set only if `SOFTSYNC_TCP_TO_UDP` (0x200) is also set"; tunnelling "MUST NOT be used unless supported by both" | constants and `static_channel_tunnelling_supported(client_flags, server_flags)`; `DvcManager::enable_static_channel_tunnelling` (the caller decides; a create request for a tunnelled name before it gets `E_FAIL`). A side that sets 0x100 without 0x200 is taken at its word (the SHOULD is the sender's) |
| 3.1.5.4.1: static channels are joined on the main connection; "Data MUST NOT be sent or received over these static virtual channels, with the exception of DRDYNVC" | the caller's: the manager sees no static channel but `drdynvc`; stated in the module docs |
| 3.1.5.4.2: the server sends a Create Request named after the static channel for all but DRDYNVC; the DVC managers use it for all data; incoming data "SHOULD NOT be reassembled", each chunk "delivered as-is" so the application reassembles | `register_static_channel(name, handler)` (refuses `drdynvc`, case-insensitively); `DvcHandler::chunk(channel, &StaticChunk)` instead of `message`; no reassembly buffer, so no `max_message` and an announced total of `u32::MAX` allocates nothing; what the handler returns is sent as ordinary DVC data |
| 3.1.5.4.3: before soft-sync the channel uses `drdynvc`, after it a reliable tunnel; the server "MUST specify a reliable transport" for these channels | the ordinary soft-sync path; a request that lists a tunnelled channel under `TUNNELTYPE_UDPFECL` breaks that MUST and ends the manager (this crate's reading: an `Invalid` like any protocol error) |
| 3.1.5.4.4: no Channel PDU Header; FIRST is Data First (compressed or not) or a Data holding the whole message; LAST is a Data (compressed or not) when the whole message has been received; SHOW_PROTOCOL implementation-defined; PACKET_COMPRESSED not set, other flags unusable | `StaticChunk { flags, total_length, data }` with FIRST and LAST only. `total_length` is the Data First's `Length`, or the Data's own length for a whole message: the application "MUST be given enough information to perform reassembly". A Data First that already holds the whole announced total is flagged FIRST and LAST (unverified; the text names Data PDUs for LAST). A block past the total, or a Data First inside a message, is `Invalid` as for ordinary channels. Compressed blocks are decompressed first; "static virtual channel bulk compression MUST NOT be used" is the caller's side of the line, and the manager's own DVC compression (above) applies to the replies |
| 3.1.5.4.5: the DVC "SHOULD remain open" for the connection; when the application closes the static channel the manager "SHOULD silently discard any received data" | `discard_static_channel(id)`: the channel stays open, data is dropped before it is decoded, nothing is sent, and `send`, `send_routed` and `queue_message` refuse; a server `DYNVC_CLOSE` is still answered |

Left out: the Channel PDU Header flags the text says cannot be recovered (compression, flow control); the
`SHOW_PROTOCOL` choice (never set); how a caller wraps what a handler returns back into the static channel's own message
format (it is the application's message, sent as DVC data); the Multitransport Channel Data blocks themselves (`gcc`, not
this pass's files).

## Reading a registered handler back (2026-12-04)

`DvcHandler` gained two provided methods, `as_any` and `as_any_mut`, both returning `None` by default so no handler breaks. The
manager gained `handler_names`, `handler(name)`, `handler_mut(name)`, `handler_as::<T>(name)` and `handler_as_mut::<T>(name)`.
A handler that returns `Some(self)` from `as_any` can be read back as its own type; one that does not is still borrowable as a
`dyn DvcHandler` (and can be driven with `open`, `message` and `closed`). This closes the "no accessor" gap listed in
`channel-host.md`. The handlers of `camera` opt in, and `CameraClient::from_handler(&dyn DvcHandler)` returns a clone sharing the
driver, so a host that kept no handle can take the camera events (`take_events`) through the manager. The `egfx_client` handler
shares its driver the same way (`Rc<RefCell>`) but lives in a file outside this change and does not opt in yet, so
`EgfxClient::take_events` still needs the caller's own handle (a follow-up: `as_any` on its `Handler` and an
`EgfxClient::from_handler`). No section of a specification is involved. Tests: `dvc_manager::a_registered_handler_can_be_read_back_and_downcast`,
`camera::a_camera_client_is_read_back_from_a_registered_handler`; mutation checks: the name match, and a handler that does not opt in.
