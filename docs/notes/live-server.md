# Notes: the server side against the real Windows client (2026-12-05)

Until today the server drivers (`ServerSession`, `licensing_server`, `update_server`, `egfx_server`) and `tools/rdpserve` had only
met this repository's own client. This is the first run against the Windows Remote Desktop client: `mstscax.dll` from Windows
Server 2025 (10.0.26100), in a throwaway guest of its own (`srvguest`, Hyper-V Default Switch), connecting to `rdpserve` on the host
(`192.168.128.1:33890`). No credential of the lab guest is involved: the account is a test account of the tool.

## How the client was driven

`mstsc.exe` itself starts, but its "publisher can't be identified" dialog did not take a UI Automation invoke from the guest's
scheduled-task session, so the **Remote Desktop ActiveX control** (`MsTscAx.MsTscAx.11`, the same `mstscax.dll` engine) is hosted in
a WinForms window by a PowerShell script (`AxHost`), started in the guest's live RDP session (held open by `rdpconnect --hold-s`) with
`schtasks /IT`. Properties set: server, port, user, `ClearTextPassword` (test value), `EnableCredSspSupport`, colour depth, desktop size,
compression, no redirection but the clipboard when asked. The client's own log is the event log
`Microsoft-Windows-TerminalServices-RDPClient/Operational` (ids 1024 to 1105, 226, 1401 to 1403); the screen is a
`CopyFromScreen` of the guest session (`Graphics.CopyFromScreen`, as `D:\temp\claude\rdplab\sessionshot` does), cropped to the control and
compared pixel for pixel with the PNG that `rdpserve --freeze-at N --screen-png F` writes of its own committed frame (new options, below).
The scripts live outside the repository (`D:\temp\claude\rdplab\srv`).

## What the real client did, and what it showed

| Step | Result |
|---|---|
| `enablecredsspsupport` false | the control asks for `PROTOCOL_RDP` only (`protocols requested Some(0)`); the TLS server answers `RDP_NEG_FAILURE` 0x1 (`SSL_REQUIRED_BY_SERVER`), as built. `--no-tls --allow-unauthenticated` is answered with Standard RDP Security (encryption none) and the session runs (below). |
| CredSSP on | requests `SSL \| HYBRID \| HYBRID_EX` (11); `rdpserve` selects HYBRID_EX, TLS 1.3 handshake completes, **CredSSP version 6 with NTLM under SPNEGO completes**, the Early User Authorization Result is accepted. |
| MCS and channels | the client asked for 4 static channels, joined 7 channels (the user channel, I/O, the message channel and the 4 static ones), sent the Client Info PDU. |
| Client Info PDU | **failed**: `truncated PDU`. The client's Extended Info Packet ends after `reserved2`: `cbAutoReconnectCookie` 0, `reserved1` 0x0064, `reserved2` 0, no `cbDynamicDSTTimeZoneKeyName`. The decoder required all of reserved1, reserved2 and the DST length together. Fixed in `src/info.rs` (each reserved field is optional on its own, the text says so), regression `info::extended_info_may_end_after_reserved2_as_the_windows_client_sends_it`. Also seen: `clientSessionId` is the client's own session id (2), `clientDir` is `...\mstscax.dll`, flags 0x1147bb. |
| Licensing, Demand Active, finalization | the valid-client licence message was accepted; the client's Confirm Active carried 18 capability sets and `fast-path output yes`; Synchronize, Cooperate, Request Control, Persistent Key List (none) and Font List were answered; Active. |
| Dynamic channels | the client answered the DRDYNVC version 3 capabilities request, created `Microsoft::Windows::RDS::Graphics` and advertised 8.0, 8.1, 10.0, 10.2, 10.3, 10.4, 10.5, 10.6 (all flags 0). |
| **Graphics pipeline, first try** | the client answered the capability confirmation with `GfxEventConfirmCapsFailed` (event 226, `E_FAIL`) and disconnected (reason 3334) **whatever the confirmed version (10.6 or 8.1) or flags**, having logged "software memory for the frame buffer" (event 1403). Cause found by elimination: the server's **Bitmap capability set said `preferredBitsPerPixel` 24**. With 32 the client logs "hardware memory" (1402) and "the server is using version 0xA0600 of the graphics protocol" (1401) and runs the pipeline (87 frames, 86 acknowledged in 15 s). The client's own colour depth (16, 24, 32) did not matter. `ServeOptions::bitmap_depth`, `server_capabilities`. |
| Pixels, graphics pipeline | **480,000 of 480,000 pixels equal** (`ClearCodec` residual payloads, version 10.6, `AVC_DISABLED` confirmation flags, uncompressed RDP_SEGMENTED_DATA with type-4 single segments), over TLS + CredSSP and over Standard RDP Security (no TLS), 800x600 desktop. |
| Bitmap Updates (`--no-egfx`), 24 bpp | with the `TS_CD_HEADER` on every compressed rectangle (the old behaviour) the client **disconnects without any log event** (reason 3334) on the first such rectangle that follows 100-odd others, in every combination tried (fast path and slow path, 16 and 24 bpp, 256x256 and 832x640 desktops); without the header (`NO_BITMAP_COMPRESSION_HDR` on the rectangle, which the client's General set offers) it does not disconnect. The cause of the first is not known. |
| Bitmap Updates, rectangles per update | the client draws **only the first rectangle of an update that carries two or more**, whatever the coding (raw or RLE), the size, the order, the distance between them or padding octets between them, over fast path and slow path; one rectangle per update draws the whole picture, **480,000 of 480,000 pixels equal** (RLE without the header at 24 bpp; raw strips; 32 bpp planar; 16 bpp within the RGB565 truncation, maximum difference 7). The octets parse as the specification says (this crate's decoder and an independent decoder written from MS-RDPBCGR 2.2.9.1.1.3.1.2.4 both decode 130 of 130 tiles). `bitmap_bodies` now sends one rectangle per update. The cause is not known. |
| 32 bpp Bitmap Updates | a client told 32 bpp in the Bitmap set and sent 24 bpp updates (the fall-back after a pipeline that was not confirmed) disconnects; at 32 bpp (planar, `Auto`) the fall-back is pixel-exact. The depth of the updates therefore follows the capability set, which follows the pipeline (`--depth` applies with `--no-egfx`). |
| Clipboard | the channel started and the session stayed up; nothing was copied (the control's clipboard redirection was on in one run). |
| Input | the client's fast-path input arrived and was counted (keys, pointer, synchronize). |

## Where the client stops, in the order it was found

1. Client Info (decoder), 2. graphics pipeline confirmation (Bitmap set at 24 bpp), 3. first compressed Bitmap Update rectangle
(`TS_CD_HEADER`), 4. rectangles beyond the first of an update (silently dropped), 5. 24 bpp updates under a 32 bpp set.

## Changes made for it

- `src/info.rs`: `ExtendedInfo` gains `reserved1` and `reserved2` (each optional, `reserved2` must be zero); the Dynamic DST fields keep
  their meaning and imply both.
- `tools/rdpserve`: `server_capabilities` (Bitmap set at 32 bpp when the pipeline is offered), `ServeOptions::bitmap_depth`,
  `bitmap_bodies(.., compression_header)` driven by the client's General set, one rectangle per Bitmap Update, `pattern::to_depth(32)`;
  `tlsserver.rs` builds again against the tlskit that is checked out beside it (`Signer + Send`; the tool did not compile before this
  change). New lab options: `--trace` (size and the first 14 octets of every PDU, never a payload: stops before the first octet of any
  Client Info body), `--egfx-version V`, `--freeze-at N`, `--screen-png F` (a stored-deflate PNG writer, `src/png.rs`, RFC 2083 and 1950).

## Not settled

The cause of the three silent behaviours above (header, second rectangle, 24 bpp under a 32 bpp set is explained by the set); mstsc.exe
itself (only the control was driven); other Windows client versions; RDP 6.0/5.0 bulk compression of server output; AVC; sealed
Standard RDP Security output (level `none` only); multiple monitors; the clipboard with real content; audio and drive redirection
against the real client; NLA with a domain account. The evidence files (`serve_*.log`, PNG pairs) are under `D:\temp\claude\rdplab\srv`.
