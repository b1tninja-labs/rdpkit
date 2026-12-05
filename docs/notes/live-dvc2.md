# Live run: geometry, video and echo channels against Windows Server 2025

Run on 2026-12-05 against the lab guest (Windows Server 2025 Datacenter Evaluation, build 26100), `rdpconnect --geometry
--video --echo --dvc-trace --hold-s 30..70` over TLS 1.3 and CredSSP/NTLM, as in `live-dvc.md`. The guest is shared:
two runs ended early with `ERRINFO_DISCONNECTED_BY_OTHERCONNECTION` (0x5) because another agent logged on (not a
protocol fault). Everything below is observed unless a section is cited; no payload content was recorded, only lengths and
ids.

## Tool

`rdpconnect --geometry`, `--video` and `--echo` (new, `tools/rdpconnect/src/liveprobe.rs`) attach `GeometryClient`,
`VideoClient` (control and data handlers, a counting sink that accepts a start) and `EchoClient` to the `drdynvc`
manager, and write `geometry:`, `geometry_event:`, `geometry_mapping:`, `video:`, `video_event:`, `video_presentation:`,
`echo:` and `echo_lengths:` lines. `--dvc-trace` now also names the channel on a Close and on data.

## What the server did

- **Opening burst** (t = 36 ms, all priority 2, all accepted): `CoreInput` (2) and `MouseCursor` (8) refused, `ECHO` (9),
  `Video::Control` (10), `Video::Data` (11), `Geometry` (12) accepted. **Within 1 to 5 ms the server sent a Close for 10, 11
  and 12.** With no handler for them (an `--egfx` control run) no Close came: the server closes the three channels because
  they were accepted, then goes on. `ECHO` stays open.
- **Geometry again**, priority 0, ids 11 and 12 (and 13), 0.9 to 1.4 seconds after the session started, with a Close for
  some of them a few milliseconds later and another instance open at the same time. The old handler refused every create
  after the first, so the second instance was refused. Fixed: `GeometryClient` now allows several open channels
  (`GeometryLimits::max_channels`, default 16), keeps each mapping with the channel that sent it and, on a Close, drops
  only that channel's mappings.
- **No `MAPPED_GEOMETRY_PACKET` arrived** in any run. Notepad, Calculator and Paint were started in the RDP session
  (through the guest agent, with `WTSQueryUserToken` and `CreateProcessAsUser` on session 2) and Edge opened a local mp4 and
  played it for the rest of a 60 second run; no data was ever received on a Geometry channel and no Video channel was
  created after the first burst. So `PRESENTATION_REQUEST` was never seen: Video Optimized Remoting did not engage for
  Edge in this session (cause unknown; a policy, a missing hardware-encode path or Edge not using it are all possible).
- **ECHO round-trips**: 8-octet requests (19 in the first run's 3.6 s, 255 in a 60 s run), usually 20 to 40 ms apart
  in bursts, gaps up to 19 s; each was returned with its own length; `channel_errors: 0`; the session stayed up.
  Whether the server needs the answers was not tested.
- **Other names created** (all refused): `Notify` (pri 3), `Input` (pri 3), `DisplayControl` (pri 0), `Location` (pri 0),
  `TextInput_ServerToClientDVC` (pri 2, twice).

## The names against the catalogue (`openspecs_read`, section 2.1 of each)

| Channel name | Document | rdpkit |
| --- | --- | --- |
| `Microsoft::Windows::RDS::CoreInput` | MS-RDPECI Core Input | specified, no driver |
| `Microsoft::Windows::RDS::MouseCursor` | MS-RDPEMSC Mouse Cursor | specified, no driver |
| `Microsoft::Windows::RDS::Input` | MS-RDPEI Input (touch; "SHOULD NOT be opened by the client if a touch digitizer is not present") | `src/touch.rs`, not registered here; refusing is what the text asks of a client without a digitizer |
| `Microsoft::Windows::RDS::Location` | MS-RDPEL Location | specified, no driver |
| `TextInput_ServerToClientDVC` (and `TextInput_ClientToServerDVC`) | MS-RDPETXT Text Input | specified, no driver |
| `Microsoft::Windows::RDS::DisplayControl` | MS-RDPEDISP | another agent's (`src/disp.rs`) |
| `Microsoft::Windows::RDS::Notify` | none found: not in the 2.1 sections read (MS-RDPECI, MS-RDPEMSC, MS-RDPEI, MS-RDPEL, MS-RDPETXT, MS-RDPET, MS-RDPEDC, MS-RDPCR2, MS-RDPEAR, MS-RDPADRV); `openspecs_search` is broken, so not every document was checked | undocumented as far as read; left refused, nothing reverse engineered |

The documented ones without a driver stay refused; nothing here wrote one.

## Not settled

- The geometry payload, `RGNDATA` length and ignorable-region readings: no packet seen.
- The Video channels: no start, no sample.
- Why the server closes Video and Geometry right after accepting them. It might be a capability probe; the text read
  (MS-RDPEGT 2.1, MS-RDPEVOR 2.1) does not say.
- Whether withholding the echo responses changes the server's behaviour.
