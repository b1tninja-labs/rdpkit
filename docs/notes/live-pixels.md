# Notes: the pixel decoders against a real Windows server (2026-12-05)

Until today every pixel decoder (Interleaved RLE, planar, the orders decoder, MPPC, NCRUSH, RDP 6.1, ClearCodec,
Progressive) had been checked only against this crate's own encoders and the specification's dumps. This note records
what a real server, Windows Server 2025 build 26100 on a throwaway Hyper-V guest, said about them. Tool:
`tools/rdpconnect` with the new `--update-stats` (what arrived, by kind) and the switches that choose what the client
advertises. The reference is the real framebuffer of the RDP session, captured inside the guest with
`System.Drawing.Graphics.CopyFromScreen` from a scheduled task run as the logged-on user (a lossless 1024x768 PNG, not the
Hyper-V thumbnail, which shows the console session and, on this guest, failed at every size). Two captures a few seconds
apart mark the pixels that move (clock, tray, animation); only pixels equal in both and outside the bottom 68 rows (the
taskbar, which also shows the capture task's own window) are compared: 716,800 of the 786,432. One server, one account,
one desktop; it settles nothing about other Windows versions.

## What was read (through `openspecs_read` by reference; `openspecs_search` was broken)

MS-RDPBCGR 2.2.1.3.2 (Client Core Data: `highColorDepth`, `supportedColorDepths`, the `RNS_UD_CS_WANT_32BPP_SESSION`
flag, `RNS_UD_CS_VALID_CONNECTION_TYPE`), 3.1.8.2 and 3.1.8.3 (the history, the replicating copy, the meaning of
`PACKET_FLUSHED`, `PACKET_AT_FRONT` and `PACKET_COMPRESSED` for RDP 4.0 and 5.0); MS-RDPEGDI 3.1.8.1.1, 3.1.8.1.2
(RDP 6.0 history and slide-back), 3.1.8.1.4.2 (Tables 4 to 6: the length-of-match Huffman lengths, codes and the
`LoMBitsLUT`/`LoMBaseLUT` with their 30 entries), 3.1.8.1.4.3 and 3.1.8.1.4.3.2; MS-RDPRFX 1.7, 2.1, 3.1.5.1 (the
encoder picks one `TS_RFX_ICAP`; image mode is the `0x02` flag). The Windows policy names come from the guest's own
`TerminalServer.admx`.

## Results

Every row is a live run compared with the capture. "Exact" is bit-exact over the compared pixels.

| Path | What the server sent | Result |
| --- | --- | --- |
| Bitmap Update, 16 bpp, Interleaved RLE, 64x64 tiles | 7,355 rectangles, compressed, no compression header | exact against the 565 value of the real pixel (truncation `r >> 3`, `g >> 2`, `b >> 3`, expanded by bit replication, which is what the decoder does) |
| same, 24 bpp | 3,259 rectangles | exact, 716,800 pixels |
| same, 32 bpp (planar, RDP 6.0 bitmap compression) | 3,304 rectangles | exact, 716,800 pixels: rows are **bottom-up** in this path |
| Drawing orders (all primary orders advertised) at 16 bpp | MemBlt 3,078, ScrBlt 2, Cache Bitmap Revision 2 1,741 (and nothing else: no PatBlt, no glyph orders, no Rev 3) | decoded without error; through a tool-side renderer (`orderdraw.rs`: cache cells, MemBlt and ScrBlt with SRCCOPY, bounds) the picture is exact, 716,800 pixels; the stateful field decoding held over 3,100 orders |
| same at 32 bpp | MemBlt 3,343, ScrBlt 1, Cache Bitmap Rev 2 1,944 (planar compressed cells) | exact (in one run 11,520 pixels at the one ScrBlt the renderer skips, over 64 KB as an update, differed; the next run was exact) |
| RDP 5.0 bulk compression (MPPC 64K), Client Info type 1 | 161 to 168 compressed fast-path updates a run (541,872 to 1,177,356 octets, 569,432 to 1,237,521) | exact, after the fix below |
| RDP 6.1 (level 1 and 2), type 3 | 165 to 168 compressed updates a run (451,034 to 1,281,421 octets) | exact |
| RDP 6.0 (NCRUSH), type 2 | `PACKET_AT_FRONT` every second or third packet | every packet decodes after fault 5 (the slide keeps the octets that end at the write offset); a 70 second run at 16 bpp matched the real desktop within the 565 quantisation |
| Graphics pipeline, default quality | ClearCodec, RemoteFX Progressive (`WIRE_TO_SURFACE_PDU_2`), SolidFill, SurfaceToCache, CacheToSurface | ClearCodec, solid fills and cache copies: exact over 616,960 pixels (the Progressive tiles painted magenta in a diagnostic run and excluded); Progressive: see below |
| Graphics pipeline, policy "image quality: lossless" | planar only, 477 rectangles | exact over 716,800 pixels once the rows are read top-down |

The server never sent the classic RemoteFX codec (Set Surface Bits with the RemoteFX `codecID`) or NSCodec. The
client advertised each, and both, with Surface Commands, with the image-mode GUID, with 32 bpp, with Multifragment Update
and Large Pointer, with a LAN connection type, and with the policies `fEnableVirtualizedGraphics`,
`fEnableRemoteFXAdvancedRemoteApp`, `fEnableWddmDriver`, `ImageQuality` and `GraphicsProfile` set. The server's
Demand Active lists four codec GUIDs (NSCodec, RemoteFX, `CODEC_GUID_IGNORE`, image RemoteFX) and still chose RLE or
planar bitmaps. Its RdpCoreTS log says the session "uses display driver RDPUDD" and "the client supports RDP 7.1 or
lower protocol", and, with `fEnableVirtualizedGraphics`, "will use the RemoteFX guest mode module", which is the
virtual GPU path: no GPU, no classic RemoteFX. Offering only graphics pipeline capability version 8 did not stop the
server from sending Progressive. So the classic RemoteFX tile decoder and NSCodec have not met a real stream, and
this server cannot supply one without a vGPU. The default colour depth of the guest's `RDP-Tcp` winstation is 16
(`ColorDepth` 3): the first runs got 16 bpp whatever the client asked, and 24 and 32 needed that value set to 5.

## Faults found and fixed

1. **MPPC history is circular for the source of a match** (`bulk.rs`). The first match after a `PACKET_AT_FRONT` packet
   of RDP 5.0 had a distance of 37,412 at write offset 0 of the 65,536 octet history; the decoder refused a source
   before the start and the session ended with "invalid copy-offset outside the history". The source wraps to the
   end of the buffer (the octets the previous round left there); 3.1.8.2 says the offset counts backwards "towards the
   start of the buffer" and says nothing of this. Test `live_pixels::an_at_front_match_may_name_the_end_of_the_history`
   (hand-built on the 8 KB RDP 4.0 history, which follows the same rule here: unchecked against the server).
2. **Graphics pipeline planar rows are top-down** (`egfx_client.rs`). The driver flipped them as the Bitmap Update
   path does; the pipeline's surface came out upside down, exact when not flipped. The classic path really is bottom-up
   (exact with the flip). Test `egfx_client::planar_wire_to_surface_paints_the_surface`.
3. **Progressive difference tiles need the previous context's state** (`egfx_client.rs`). The server makes a new codec
   context for almost every update (the identifier passed 50 within 25 seconds), sends first-pass tiles flagged
   `RFX_TILE_DIFFERENCE` in it and deletes it afterwards. The driver started each context empty, so those tiles drew as
   the difference alone: a 64x52 grey block, a dark band of rows, a light block, wrong by up to 244 per channel, in 3
   of 5 live runs (the EGFX agent saw it too: "grey blocks over the taskbar, not reproduced"). A new context now
   starts from the state of the one its surface deleted last; 12 runs afterwards had no such block. The text read does
   not say this and the evidence is the runs: it is a reading, not a fact (the alternative, that the reference is the
   surface's own pixels, would give the same result when the last context's state is the surface's content).
   Test `egfx_client::a_new_codec_context_starts_from_the_one_the_surface_deleted`.
4. **NCRUSH length-of-match codes 28 and 29** (`bulk.rs`). Table 6 lists them with 14 extra bits and a base of 2; the
   decoder refused codes 28 to 31 and ended the session on the second packet. They are decoded as base plus 14 bits
   now (`live_pixels::two_windows_rdp6_packets_decode_to_the_updates`, two captured packets); 30 and 31 stay refused.
5. **NCRUSH slide-back keeps the octets that end at the write offset** (`bulk.rs`, `slide_back`). The first
   `PACKET_AT_FRONT` packet (the sixth of the run, after 62,259 octets of output) decoded to exactly the length of
   the update the server sends uncompressed (14,136 octets) and to the wrong octets, whatever write offset 0 to
   65,535 was tried. Method: the compressed updates of a run were dumped (`tools/rdpconnect/src/rawdump.rs`, nine
   updates, 44,087 octets, `tests/data/ncrush_win2025_20261205.bin`), tokenised with an independent Python decoder
   (the length tables and the canonical codes, LSB first, scratch) and replayed under variants of the history rule,
   with one oracle: the output of every packet must chain-parse as a Bitmap Update (16 bpp, rectangle headers, the
   `length` of each rectangle) and consume the update exactly. Under "copy the upper half of the buffer down, offset
   32,768" packets 1 to 5 parse (192, 20, 23, 10 and 15 rectangles) and 6, 8 and 9 do not (the sixth begins `00 00`:
   its first match, distance 34, reads the zero gap of 3,277 octets between the end of the written data at 62,259 and
   the end of the buffer). Under "the 32,768 octets that end at the write offset become the lower half, offset
   32,768" every packet parses and consumes exactly (11, 13, 3 and 4 rectangles in packets 6 to 9, the second
   slide at offset 60,145 included). Nothing else changed: the bit order, the cache rule (a miss inserts at the
   head, a hit swaps with it, the codes 289 to 292), the copy distance (`base + bits - 1`) and the 14 extra bits of
   the length codes 28 and 29 stood as before. A live run of 70 seconds at 16 bpp (40 compressed units in a
   shorter run and the session Active to the end) compared with the real session desktop, taken inside the guest
   with `sessionshot` (716,800 pixels outside the taskbar rows): maximum difference 7 (the 565 quantisation),
   0 pixels differing by more than 8. The compressor's slide now follows the same rule. Tests
   `live_pixels::rdp6_at_front_packets_of_a_real_server_decode_to_bitmap_updates` (the nine captured updates) and
   `bulk::ncrush_slide_back_keeps_the_octets_that_end_at_the_write_offset` (hand-built, two slides); each fails
   with the upper-half rule restored. MS-RDPEGDI 3.1.8.1.1 is silent on which half: the evidence is the capture.

## Progressive pixels: what the numbers say

99,840 of the compared pixels were painted last by Progressive tiles. Against the real framebuffer: 64.33% exact,
83.96% within 1, 89.86% within 2, 93.53% within 3, 98.85% within 8, 99.93% within 24, maximum 47; mean signed error
(R, G, B) = (+0.003, -0.002, -0.006); PSNR 42.4 dB. A wrong colour constant or a wrong inverse-DWT rounding would
show as a bias or as errors in flat regions; neither does. It does not prove them: the server's quantisation is lossy
(tiles first at a low quality, then upgraded to `progressiveQuality` 255, which is the region's quantisation, not
lossless), so the reference is not reachable by the decoder even when it is right, and the error that remains looks
like quantisation noise at edges. When the policy asked for lossless images the server sent planar, not Progressive.
The ROADMAP rows keep the lifting-rounding and colour-conversion questions `[open]` with these numbers.

## What stays open

- **RDP 6.0, what the slide-back fix does not cover.** `PACKET_FLUSHED` and an uncompressed packet inside a compressed
  run were not seen from this server; length-of-match codes 30 and 31 have no row in Table 6 and stay refused; the
  most significant bit first packing fails on the first packet and was not tried further. RDP 4.0 (type 0) was not
  re-run. One server, one desktop (wallpaper), 16 bpp.
- NSCodec and classic RemoteFX: no real stream (above).
- The classic Progressive question (lifting rounding, 12.4 fixed point): bounded, not decided.
- Slow-path compressed Share Data PDUs: the server sent fast-path output only.
- The Hyper-V thumbnail: `hyperward.get_thumbnail` failed ("size does not match its pixel data") at 160x120 to 640x480 on
  this guest, with and without a session; the in-guest capture replaced it.

## How a run was made

A guest of its own (`hyperward`'s `scripts/new-guest-vm.ps1`, a sibling repository, not in this one; then connect the NIC and enable its port by WMI, as the lab recipe says), RDP
enabled, `ColorDepth` 5, the Terminal Services policy values above set and `TermService` restarted between variants
(no reboot). `rdpconnect --update-stats --screen both --hold-s 40` with the variant's flags; two in-guest captures during
the hold; a std-only comparison script (scratch). The tool builds against a tlskit snapshot when the sibling junction
points at a newer tlskit than the tool follows (`tools/rdpconnect/docs/tlskit-gaps.md`).
