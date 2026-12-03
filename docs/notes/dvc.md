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
| MS-RDPEDYC 2.2.3.3, 2.2.3.4, 3.1.5.1.3, 3.1.5.1.4, 3.1.5.2.5, 3.1.5.2.6, 4.3.3, 4.3.4 | not read | Compressed data PDUs: decoding is `Error::Unsupported` |
| MS-RDPEDYC 3.1.5.3, 3.1.5.4, 3.2.x, 3.3.x (state machines, tunnelling, soft-sync processing) | not read | No state machine is implemented, only PDUs, a fragmenter and a reassembler |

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

Compressed data PDUs, DVC manager state machines (creation tracking, priority scheduling, soft-sync
sequencing, tunnelling over multitransport), the static channel `drdynvc` name registration, MCS Send Data
wrapping, security headers and bulk compression.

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
