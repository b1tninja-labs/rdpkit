# Live run: the dynamic channel layer and the graphics pipeline against Windows Server 2025

Run on 2026-12-05 against the lab guest (Windows Server 2025 Datacenter Evaluation, build 26100, one local
Administrator account), with `rdpconnect` over TLS 1.3 and CredSSP/NTLM as in `docs/notes/live-nla.md`. The guest was
shared with other runs, so the desktop in the captures is whatever another run left open. Nothing below is from a
specification unless a section is cited; everything else was observed and is marked as captured.

## What failed, and why

The first run with `--egfx --audio` reached Active and printed `channels: RDPSND,drdynvc`, `egfx: confirmed false
frames_decoded 0`. `drdynvc` itself worked: a new `rdpconnect --dvc-trace` option records one content-free line per
server message on the dynamic channel (command, channel id, channel name, lengths). The server's opening, captured:

    caps_request V3 (priority charges 13107, 4369, 2621, 1191)
    create_request id=2  pri=2 Microsoft::Windows::RDS::CoreInput
    create_request id=8  pri=2 Microsoft::Windows::RDS::MouseCursor
    create_request id=9  pri=2 ECHO
    create_request id=10 pri=2 Microsoft::Windows::RDS::Video::Control::v08.01
    create_request id=11 pri=2 Microsoft::Windows::RDS::Video::Data::v08.01
    create_request id=12 pri=2 Microsoft::Windows::RDS::Geometry::v08.01

and later (priority 0 or 3, ids 11 to 15 re-used after each was refused and closed) `Notify`, `Input`, `DisplayControl`,
`Location`, `TextInput_ServerToClientDVC`, `Geometry::v08.01` again. The manager answered every one (version 3, failure
status for the names it has no handler for, no error) and stayed alive for a 20 second session. What never came was a
Create Request for `Microsoft::Windows::RDS::Graphics`. So the DVC manager was not at fault: the server did not offer
the graphics channel to this client.

Cause: the Client Core Data `earlyCapabilityFlags` lacked `RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL` (0x0100), which
MS-RDPBCGR 2.2.1.3.2 defines as "the client supports the Graphics Pipeline Extension Protocol" and says "requires that
the client support network characteristics detection" (`RNS_UD_CS_SUPPORT_NETCHAR_AUTODETECT`, 0x0080). `rdpconnect`
sent 0x0001. Nothing in the library set the flag either (the caller builds the Core block and `ChannelHost` only
replaced the network block). With 0x0100 set, the server created the graphics channel at once, ahead of the other
channels (id 7, priority 2).

## A second fault found on the way

With 0x0100 set and `supportedColorDepths` 7 (24, 16 and 15 bits per pixel), the server reset the TCP connection
straight after the Connect Initial (guest log: `TCP socket READ operation failed, error 1236`, no more detail; no TLS
alert, `closed_by_peer`, state `AwaitConnectResponse`). Bisected with a diagnostic `--early-flags HEX` option, all other
bytes unchanged:

| earlyCapabilityFlags added | supportedColorDepths | result |
| --- | --- | --- |
| 0x0080, 0x0040, 0x0200, 0x0800, 0x007f | 7 | Active |
| 0x0100 | 7 | connection reset |
| 0x0102, 0x0180, 0x01c0, 0x0900 | 7 | connection reset |
| 0x0100 | 8 (`RNS_UD_32BPP_SUPPORT` only) | Active |
| 0x0100 | 15 | Active |
| 0x0100 | 7, client version 0x0008000a | connection reset |

So this server refuses a client that claims the graphics pipeline without claiming 32 bits per pixel. The specification
text read (2.2.1.3.2) does not say so; it is an observation of this one server, kept as such (`connect_initial_with`
adds bit 0x0008 exactly when the graphics flag is present).

## What the server does once the channel is open

Captured with `--egfx --dvc-trace` and counted by `EgfxClient::command_counts`, runs of 6 to 25 seconds on an idle
desktop with a Run dialog open:

- Capability negotiation: the client advertised versions 10, 8.1 and 8 (AVC never claimed, version 10 with
  `AVC_DISABLED`); the server confirmed **version 10, flags 0x20 (`AVC_DISABLED`)**. It did not offer a list; the
  confirm is the single set it chose out of the advertisement.
- Transport: every graphics message arrives as an `RDP_SEGMENTED_DATA` with descriptor 0xE0 (single segment); large
  frames as Data First plus Data PDUs of 1,596 to 1,598 octets (about 1,600, the static channel's chunk size
  `vc_chunk_size=1600`). Our client's own acknowledgements went out as 14-octet static chunks each.
- Commands, one 25 second run: `ResetGraphics` x2, `CreateSurface` x2, `MapSurfaceToOutput` x2, `SolidFill` x2,
  `StartFrame`/`EndFrame` x53, `WireToSurface1/ClearCodec` x54, `WireToSurface2/CaProgressive` x4, `SurfaceToCache` x91,
  `CacheToSurface` x484, `DeleteEncodingContext` x2, `DeleteSurface` x1. No AVC420, AVC444, planar, uncompressed,
  alpha or `CaVideo` command was sent, and no `Unsupported`, `Dropped`, `Malformed` or `Protocol` event was raised.
- Every frame was acknowledged and every acknowledgement was accepted: the server kept sending (53 frames in 25
  seconds, `complete=true` for all), the session stayed up, and `ErrorInfo` stayed `ERRINFO_NONE`.
- The painted output (`--screen png`) is 1,024 by 768 and shows the desktop, the taskbar, the Run dialog with legible
  text, the wallpaper and, in other runs, Notepad with Unicode text (taken by another run in the shared session). A
  Bitmap Update run (no `--egfx`) and an EGFX run of the same session differ in the wallpaper gradient (progressive is
  lossy, the Bitmap path in this tool is 16 bits per pixel) and agree in the text and icons; the one run (`g2`) that
  showed grey blocks over the start button was not reproduced in four later runs and was most likely a transient state
  of the guest's taskbar (not established).

AVC is therefore not the problem on this guest: the server was told AVC is unavailable and used ClearCodec and RemoteFX
Progressive, which the library decodes. Whether a policy change (`AVC444ModePreferred`, `bEnumerateHWBeforeSW`,
`fEnableVirtualizedGraphics`) changes what the guest offers was not needed and was not tried: those values were not read
from a Microsoft page here and are unverified names.

## Changes made

- `ChannelHost::early_capability_flags` (and the constants `RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL`,
  `RNS_UD_CS_SUPPORT_NETCHAR_AUTODETECT`): the flags a caller's Connect Initial must carry when the dynamic channel
  manager holds the graphics handler; `ChannelHost::configure` turns on `Session::set_autodetect_answers` then.
- `rdpconnect`: with `--egfx` the Core block carries 0x0180 and `supportedColorDepths` gets `RNS_UD_32BPP_SUPPORT`.
- `rdpconnect`: `--dvc-trace`, `--early-flags HEX` (diagnostics) and the summary lines `egfx_command:` and `egfx_event:`.
- `EgfxClient::command_counts`: per command and codec counts of what the server sent.
- `rdpconnect` follows tlskit's `Send` random-source bound and `LockedStore` (`tlskit-io`): two compile errors after tlskit
  moved (checked out at 4693de3), no behaviour change.

## Not settled

- Pixel exactness against the guest's real screen: the guest's screen cannot be sampled through the Hyper-V thumbnail
  (it shows the console session, the RDP session is another). The comparison above is visual and between two protocol
  paths of the same session.
- Other graphics versions (the server confirmed the highest we offered; 10.1 and later are not offered by this client),
  AVC (needs a decoder rdpkit does not have), the persistent bitmap cache and QoE acknowledgements (not exercised: the
  client offered no persistent entries and QoE is off by default), scaled output.
- The `ECHO`, `Video::Control`, `Video::Data`, `Geometry`, `DisplayControl`, `Location`, `TextInput` channels were only
  seen as create requests and refused.
