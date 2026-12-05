# Live run of the static channel drivers against Windows Server 2025

2026-12-05, one guest (the lab's Windows Server 2025 evaluation image, TLS 1.3, CredSSP version 6, the local
Administrator account), `tools/rdpconnect` with `--clipboard-in`, `--clipboard-out`, `--share-dir`, `--audio` and the new
`--channel-trace`. The clipboard (`CLIPRDR`), audio output (`RDPSND`) and drive redirection (`RDPDR`) drivers had only ever
talked to this crate's own server side before. Octets below are from `--channel-trace` (header words only, no payload),
the guest's own view (a scheduled task in the interactive session running `cmd`/PowerShell) and the guest's event log.
Nothing here is a capture of file or clipboard content.

The guest was shared with other agents that reconnected to the same Administrator session every few seconds, so a run
lasted from a few seconds to a few tens of seconds before the session was taken over (`closed_by_peer`, session
disconnect reason code 5 in `Microsoft-Windows-TerminalServices-LocalSessionManager`). Every result below is from a run
that stayed up long enough to show it; the failures that looked like contention were told apart by that log.

## What the server showed, and what changed

### 1. Chunk flags: `CHANNEL_FLAG_SHOW_PROTOCOL` on the chunks a client sends

Two faults, one cause. MS-RDPBCGR 3.1.5.2.1 says every chunk of chunked data MUST carry `CHANNEL_FLAG_SHOW_PROTOCOL`, and
2.2.1.3.4.1 says the server ignores `CHANNEL_OPTION_SHOW_PROTOCOL`: the flag on each chunk decides whether the server
hands the 8-octet Channel PDU Header to the channel's application. The two applications differ:

- `RDPDR`: a read completion of 65 556 octets (and any completion over 1600 octets) was sent as chunks with the flag.
  The server logged `Channel rdpdr has been closed between the server and the client` (RdpCoreTS, event 148) within the
  same second, the command in the guest failed (`I/O device error`, then `The device is not connected` for everything
  after). Completions of 1540 octets or less, a single chunk without the flag, were served. The same completions sent
  without the flag on the chunks were served: files of 1700, 3000, 9000 and 1 500 000 octets copied with
  `copy \\tsclient\rdpshare\...` and the SHA-256 of the 1.5 MB copy equals the host file's.
- `CLIPRDR`: with every client message a single chunk without the flag, the server sent its Clipboard Capabilities and
  Monitor Ready and then answered nothing, ever: no Format List Response to the client's Format List, no Format List when
  the guest's clipboard changed (about fifteen runs of variations: temporary directory, other capability flags, one Format List
  instead of an empty one and a second, a delay before replying, `CHANNEL_OPTION_SHOW_PROTOCOL` and `COMPRESS_RDP` in the
  channel definition alone, a restarted `rdpclip.exe`). With the channel requested with
  `CHANNEL_OPTION_SHOW_PROTOCOL` **and** the flag on every chunk, single chunks included, the very next run got
  `CB_FORMAT_LIST_RESPONSE` with `CB_RESPONSE_OK` for both Format Lists and the whole exchange below.

Change: `channel::encode_chunks_with` (the old `encode_chunks` keeps the specification's reading, the server session
uses it), `Session::send_static_channel` puts the flag on all chunks of a channel requested with
`CHANNEL_OPTION_SHOW_PROTOCOL` and on none otherwise (what `mstsc` and FreeRDP do; the option is only the client's own
switch, the server ignores it), and `ClipChannel` requests `CLIPRDR_CHANNEL_OPTIONS` (`0xC0200000`). Tests:
`session_channels::the_show_protocol_flag_follows_the_channel_option`, the changed expectation in
`session_channels::send_channel_chunks_by_name_and_reassembles_what_the_server_sends`, mutation-checked (the option test
forced true, the single-chunk flag dropped, the clipboard options reverted: each failed a test).

### 2. Drive name: `DeviceData` is read as 8-bit octets

The announce carried `PreferredDosName` `rdpshar` and `DeviceData` the full name as the null-terminated UTF-16 string
MS-RDPEFS 2.2.3.1 describes (the server's Core Capability Request offered the drive set at version 2, as the spec requires
for a full name). The share appeared as `\\tsclient\r`, and with a test name `Xyzzy` as `\\tsclient\X`: the first octet of
the Unicode string. With `DeviceData` as `Xyzzy` and one NUL, 8-bit, it appeared as `\\tsclient\Xyzzy` and `rdpshare` as
`\\tsclient\rdpshare` (`net use` shows `\\TSCLIENT\rdpshare Microsoft Terminal Services`). With no `DeviceData` the server
refused the device (`accepted false`). So the server reads the name as an 8-bit string although the page says Unicode.

Change: `DeviceAnnounce::drive` writes an ASCII full name as 8-bit octets with a NUL and only a name with a non-ASCII
character as UTF-16 (not tried against a server: no code page is known here); `DeviceAnnounce::full_name` decodes both.
Test `rdpdr::drive_full_name_goes_out_as_8_bit_octets_when_ascii`, mutation-checked.

### 3. `FileAttributeTagInformation` (class 35)

`copy` from the redirected drive asks `IRP_MJ_QUERY_INFORMATION` for class 4 (basic), 5 (standard) and then 35. The
`ReadOnlyDir` backend answered `STATUS_NOT_SUPPORTED` (the trait's default) and the server ended the channel as in 1. The
default `DriveBackend::query_attribute_tag` now answers from `query_basic` (the attributes, no reparse tag). Test
`rdpdr::the_attribute_tag_class_is_answered_from_the_basic_information`, mutation-checked.

### 4. What the server starts, and when (observations, no change)

- `RDPDR` and `RDPSND` of this server start only when both are in the client's channel list: `--share-dir` alone (4 runs),
  `--share-dir` with `--clipboard-*` (2), `--audio` alone (3) and `--audio` with `--clipboard-*` (1) got no server message
  on the channel at all; `--share-dir --audio` (several) and all three started both. The cause is unknown.
- `RDPSND` formats arrive when something plays in the session: with no sound the channel stayed silent for the whole run,
  with a sound playing in the interactive session (`System.Media.SoundPlayer` on `C:\Windows\Media\Alarm01.wav`) the
  formats came within the first seconds of the connection. `Audiosrv` and `AudioEndpointBuilder` were running by default; no policy was
  changed.
- Reconnecting to a disconnected session: `rdpclip.exe` was running from the first logon and sent its capabilities and
  Monitor Ready to the new connection.

## What was verified

**Audio output** (`RDPSND`, `--audio --share-dir`, a sound playing): the server's Audio Formats and Version PDU (`SNDC_FORMATS`,
0x07, 844 octets, 30 formats, version 8) arrived first; the client answered with its Client Audio Formats (42 octets, one
format, flags 0x3, version 8) and Quality Mode (0x0C, mode 0); a Training PDU (0x06, pack size 1024) was answered with a
Training Confirm (0x06, pack size 1024); then Wave2 PDUs (0x0D, 32 784 octets each, format number 0, block numbers 0, 1, 2
and on, so no WaveInfo and Wave PDUs at version 8), each answered at once with a Wave Confirm (0x05, the same block
number; 40 of 40 logged lines match), and now and then a Training PDU with pack size 0 answered the same way. 30 to 92
blocks and 1 to 3 MB per run. No `Wave Encrypt` PDU: under TLS the server did not use it, so the open ROADMAP row about its
keying has no new evidence. The samples were counted and dropped, never played.

**Clipboard** (`CLIPRDR`, `--clipboard-in`, `--clipboard-out`, long format names negotiated, the server's capability flags
`0x3e`, ours `0x2`): Format List from the guest (6 in the run), Format Data Request for `CF_UNICODETEXT` (13), Format Data
Response; our announced text (35 UTF-16 units with `é`, Japanese and an emoji as a surrogate pair) was read back in the guest
by `Get-Clipboard` unchanged, code unit for code unit; the guest's 20-unit text with the same kinds of characters and a
42 000-unit text were captured by `--clipboard-out`, the long one as one 84 010-octet Format Data Response, 53 chunks, and
the file equals the text (42 000 characters, byte-exact UTF-8). One Format Data Response with `CB_RESPONSE_FAIL` (0x2)
arrived when the clipboard changed between the list and the request; the driver took it without error. The file-copy format
was not tried.

**Drive** (`RDPDR`, `--share-dir` with files of 17, 1000, 1540, 1700, 3000, 9000 and 1 500 000 octets and a subdirectory):
`dir`, `type`, `copy` and `Get-FileHash` through `\\tsclient\rdpshare` gave the right names, sizes, contents and hash;
`IRP_MJ_CREATE`, `CLOSE`, `READ` (lengths 0x200, 0x1000, 0x10000), `QUERY_INFORMATION` (classes 4, 5, 35),
`QUERY_VOLUME_INFORMATION` and `DIRECTORY_CONTROL` (`IRP_MN_QUERY_DIRECTORY`, class 2) were all answered `STATUS_SUCCESS`
except the end of a directory (`STATUS_NO_MORE_FILES`, 0x80000006). Refused as designed: writing, deleting, `mkdir` and
renaming (`Access is denied`, the read-only drive), a missing file (`The system cannot find the file specified`), a `..`
path (`The system cannot find the path specified`). Counters from the final run: opens 38, refused 6, reads 377, 3 256 226
octets read, write attempts 0.

## What stays open

- File copy through the clipboard (`FileGroupDescriptorW`, file contents requests), clipboard locking, other formats
  (bitmaps, HTML) and a Format Data Response over the policy limit.
- `Wave Encrypt` (Standard RDP Security, not reachable here), RDPSND versions below 8 (WaveInfo/Wave), audio formats other
  than PCM, and the audio input channel.
- `RDPDR`: writes (the drive is read-only by design), notifications, locks, a long-running session with several
  directories, a non-ASCII drive name.
- Why the server starts `RDPDR` and `RDPSND` only together.
- The channel behaviour above was read on one server version; the specification pages for 3.1.5.2.1 and 2.2.3.1 stay as
  written and the contradictions are recorded here, not resolved.

## Tool changes

`tools/rdpconnect --channel-trace` writes `channel-trace.txt`: one line per static-channel message in both directions with
the channel, the length and the header words (clipboard message type, flags and format ids; `RDPDR` component, packet id,
device, file and completion ids, major and minor function, the information class, read length and offset, the I/O status,
and the capability types and versions; `RDPSND` message type, counts, format and block numbers). No payload, name or
content is written, and at most 40 lines per kind of message (a completion status is part of the kind). The library hook is
`ChannelHost::set_send_tap`.
