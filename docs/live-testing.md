# Live testing against a Windows server

How the crate has been run against a real Windows Server, what to do to repeat it, what the server did that the
specification text does not say, and what has not been tested. Measured at commit `1400d0b`, 2026-12-05. Everything here
comes from the per-run notes (`notes/live-nla.md`, `live-dvc.md`, `live-dvc2.md`, `live-input.md`, `live-channels.md`,
`live-std-security.md`, `live-pixels.md`, `live-udp.md`); where this page and a note disagree, the note is the record. The dated list of
findings is [`history.md`](history.md); what is built and what is open is [`../ROADMAP.md`](../ROADMAP.md).

**Scope of the claim.** One server product and build: Windows Server 2025 Datacenter Evaluation, build 26100. One client:
`tools/rdpconnect`. Over TCP port 3389 to a Hyper-V guest, not over the Hyper-V socket transport (which is still the open
row of `ROADMAP.md`, D4). A pass settles that this server accepted what the crate sent and sent what the crate decodes; it
settles nothing about other Windows versions, domain accounts, Kerberos or any other server. The crate's server side
(`server_session` and the other server drivers, `tools/rdpserve`) has been run against this repository's own client only.

## 1. How the lab works

- **The guest.** A throwaway Hyper-V virtual machine created by `hyperward`'s `scripts/new-guest-vm.ps1`: a differencing
  disk over a prepared image, a guest agent that answers over a Hyper-V socket, no guest credentials needed for creation
  (the script's own header says so). The notes add the steps after it: connect the network adapter and enable its port by
  WMI, enable Remote Desktop, one local Administrator account, the Remote Desktop certificate self-signed and pinned by
  SHA-256 (`notes/live-nla.md`, `notes/live-pixels.md`, "How a run was made"). I did not re-read the hyperward scripts beyond
  the header of `hyperward`'s `scripts/new-guest-vm.ps1` (`D:\code\hyperward`); the recipe is `hyperward`'s, not this repository's.
- **A guest of one's own.** The first lab guest was shared with other agents, whose connections take over the one
  Administrator session: a run then ends with Set Error Info `0x5` (`ERRINFO_DISCONNECTED_BY_OTHERCONNECTION`) or a
  `closed_by_peer` after a few seconds to a few tens of seconds (`notes/live-input.md`, `notes/live-channels.md`). The input,
  Standard Security and pixel runs used a guest of their own for that reason. A session that was disconnected, not logged off,
  stays on the server and the next run reconnects to it, windows included.
- **The client.** `tools/rdpconnect` (section 3), with `tlskit` for TLS. The runs followed tlskit commits `3cf9123`
  (offers `psk_key_exchange_modes` by default) and `4693de3` (engines are `Send`); tlskit moves, so pin the commit you test
  (`tools/rdpconnect/README.md`, "Where tlskit is found").
- **Evidence that does not come from the crate's own decoders.** The client's picture and counters are not proof that the
  server drew what the client shows. The input and pixel runs asked the guest instead: a screenshot of the interactive
  session taken with `CopyFromScreen` by a scheduled task that runs in that session (`schtasks /IT`, no stored password);
  the cursor position, window titles and clipboard text of that session; files typed into Notepad read back as octets; the
  `Microsoft-Windows-TerminalServices-LocalSessionManager` log (disconnect reason codes), and `Microsoft-Windows-RdpCoreTS/Operational`
  (switched on with `wevtutil sl <log> /e:true`) for the server's own account of a channel closing or a protocol error. A
  script step `pause NAME` creates `at-NAME` in the output directory and waits for `go-NAME`, which is how a second program
  inspected the guest at a known moment (`notes/live-input.md`). The helper programs for this (guest screenshot, state probe,
  pixel comparison) were scratch scripts outside the repository and are not part of the crate.
- **What did not work as evidence.** The Hyper-V thumbnail (`hyperward.get_thumbnail`): it shows the console session, not
  the RDP session, and on this guest it failed with a size that did not match its pixel data at every size tried
  (`notes/live-pixels.md`, `notes/live-input.md`).

## 2. Cautions

- **No credential in output.** Credentials come from the environment (`RDP_USER`, `RDP_DOMAIN`, `RDP_PASSWORD`, or the
  variable named by `--password-env`) or `--credentials prompt` on standard input; `rdpconnect` refuses `--password`,
  `--user`, `--domain` and `--pass`. Unset the variable after the run. The tool writes no credential, host name or address
  into `summary.txt`, the traces or its standard output; keep it that way in anything you paste into a note: say "the lab
  guest".
- **The guest's password stays outside the repository.** Not in a file of the tree, a script, a note, a test, a commit message
  or a scheduled-task definition (the in-guest screenshot task used `schtasks /IT` so that no password is stored). Where
  you keep it is outside the scope of this repository; the point is that nothing here may need to hold it.
- **Never commit capture files.** `--out` must be outside any git repository (the tool refuses unless `--allow-inside-repo`;
  do not use it for a real run) and must not already hold the output files. What lands there is evidence, not source:
  `trace.txt`, `trace.json`, `summary.txt`, `wire-trace.txt`, `channel-trace.txt`, `update-stats.txt`, `events.txt`,
  screenshots (a picture of the guest desktop shows account names, host names and whatever was open), clipboard files. A
  screenshot or a clipboard file is guest data and, in the crate's own terms, untrusted. The one place a capture is held
  in the tree is `tests/live_pixels.rs`: two RDP 6.0 packets (1,010 and 418 octets) that decompress to wallpaper, reviewed
  before they went in. Write scratch output outside the repository (`AGENTS.md`); a later `git add -A` commits whatever is there.
- **Lab-only switches.** `--insecure-trust-any` accepts any certificate (the handshake signature is still verified; prefer
  `--trust-fingerprint`), `--allow-weak-keys` accepts 40-bit and 56-bit RC4, `--lenient-ntlm` and `--allow-no-ems` loosen checks. Standard RDP Security has no TLS: do not run it across a network you do not control.
  `tools/rdpserve` has no rate limit and no lockout: do not expose it.
- **Guest-side changes are the lab's.** The runs changed registry values of the `RDP-Tcp` listener, group-policy values and
  event-log switches on throwaway guests (`notes/live-std-security.md`, `notes/live-pixels.md`); none of that is a
  recommendation for any other machine, and the value names there are marked as the author's knowledge, not specification text.
- **A pass is not a proof.** Several rows below were read off one packet or one run. The notes say which; copy that habit.

## 3. `tools/rdpconnect` by scenario

Build and run from `tools/rdpconnect` (it needs `tlskit` found by path, `README.md` there). In the examples `rdpconnect`
stands for `cargo run --release --`, `HOST` for the guest, `DIR` for an output directory outside any repository that does not
yet hold the output files (a fresh one per run), and `FP` for the certificate's SHA-256 fingerprint. A first run with neither
`--trust-fingerprint` nor `--insecure-trust-any` stops after the handshake and prints the fingerprint. The flags are read
from `tools/rdpconnect/src/cli.rs` (the `USAGE` constant) at `1400d0b`; the tool was not rebuilt for this page.

    $env:RDP_USER = "..."; $env:RDP_PASSWORD = "..."; $env:RDP_DOMAIN = "..."      # PowerShell; unset afterwards

| Scenario | Command line | Notes |
|---|---|---|
| Connect, TLS 1.3 and CredSSP NTLM | `rdpconnect --host HOST --out DIR --trust-fingerprint FP --screen png --hold-s 10` | The default. TLS 1.3 needs `psk_key_exchange_modes`, which `--no-tls-tickets` would remove: Schannel then ends the connection (`notes/live-nla.md`) |
| Diagnose a failure | `... --wire-trace --tls-max 1.2` | `wire-trace.txt` has TLS record types and lengths and the DER skeleton of every `TSRequest`, no secret; `--tls-max 1.2` and `--tls-compat` change the hello; `--credssp-version N`, `--no-spnego` narrow a CredSSP fault |
| Standard RDP Security | `... --security rdp --encryption 128 --churn 700 --refresh 3500 --screen png` | No TLS, no NLA: the guest must be set to the RDP Security Layer (`notes/live-std-security.md`). `--encryption` is what the client offers (`40`, `56`, `128`, `fips`, `low`, `compat`, `high`, `all`); a 40 or 56-bit pick needs `--allow-weak-keys`; `--churn` and `--refresh` pass the 4,096-packet key update; an X.509 server certificate needs `--insecure-trust-any` |
| Graphics pipeline | `... --egfx --dvc-trace --screen png --hold-s 25` | Sets the Client Core flags the server needs for the graphics channel and the 32-bpp bit (section 4); `egfx_command:` and `egfx_event:` lines in `summary.txt` count what the server sent; `--egfx-caps 10\|81\|8` offers one version |
| Static channels | `... --clipboard-in IN.txt --clipboard-out OUT.txt --share-dir DIR2 --audio --channel-trace` | The drive is read-only and named `rdpshare`. On this server `RDPDR` and `RDPSND` start only when both were requested (`--share-dir` and `--audio` together); `RDPSND` sends formats only when something plays in the session; `--channel-trace` writes header words, never payload |
| Dynamic channel probes | `... --geometry --video --echo --dvc-trace --hold-s 60` | Count-only drivers (`tools/rdpconnect/src/liveprobe.rs`); `--dvc-trace` lists each server `drdynvc` message with its channel name and lengths |
| Scripted input and resize | `... --script SCRIPT.txt --screen png --hold-s 5` | Steps run once active; see the sample below and `tools/rdpconnect/src/script.rs`; writes `events.txt` |
| Classic output paths | `... --update-stats --bpp 32 --compression 3 --screen both --hold-s 40` | `update-stats.txt` counts update kinds, codec ids, orders and bulk units by type; `--orders`, `--render-orders`, `--codecs none\|rfx\|rfx-image\|nsc\|both`, `--surface-commands`, `--connection-type N`, `--rdp6-order lsb\|msb`, `--no-fast-path-output` choose what is advertised. The guest's `RDP-Tcp` colour depth was 16 by default; 24 and 32 bpp needed it raised (`notes/live-pixels.md`) |
| Pointer shapes | `... --script SCRIPT.txt --large-pointer 384` | Advertises the Large Pointer set; this server stayed with ordinary New Pointer shapes (`notes/live-input.md`) |
| Disconnect behaviour | script steps `shutdown`, `disconnect`, `close` | A Shutdown Request was answered with Shutdown Request Denied; the Ultimatum and a bare close leave the session disconnected, not logged off |

A sample script (US-layout ASCII for `keys`, any Unicode for `text`; `#` starts a comment; times are milliseconds):

    pace 5
    wait 1000
    move 700 300
    click left 261 744
    keys notepad
    wheel -120
    resize 1280x800
    screenshot after-resize
    disconnect

**Pacing (input).** Windows Server 2025 lost, repeated and reordered input sent in a burst, on both the slow and the fast path,
in Notepad, the Run box and a console that logged every key it read; every event was sent and the connection stayed up, so
the loss is on the server side (`notes/live-input.md`). The same text with the PDUs spaced was exact:

| Spacing | Slow path | Fast path |
|---|---|---|
| none (64 events per PDU) | lost or garbled | lost or garbled |
| 5 ms between PDUs of 16 events | exact | exact |
| 20 ms, 60 ms | exact | not run |

`--script` spaces input PDUs by 5 ms (`pace MS` changes it; `pace 0` sends everything at once). The library has no clock
for input and cannot pace: the caller must (`Session::send_input` and `send_fast_path_input` say so in their docs).

## 4. Specification text against the observed server

Rows are what the text read says (cited as the note cites it) against what this one server did. "Fixed" means the crate now
follows the observation; none of these is a claim about another server. Where the text and the server differ, the specification
is not edited here: both are recorded.

| Topic | Specification text (as the note reads it) | Observed on Windows Server 2025 | Note |
|---|---|---|---|
| TLS 1.3 hello | RFC 8446 4.2.9: `psk_key_exchange_modes` is required only with `pre_shared_key` | Schannel ends a TLS 1.3 connection after a successful handshake when the hello lacks the extension (alert `InternalError`); with it, NLA passes. `rdpconnect` asks for tickets with an empty store (`--no-tls-tickets` turns it off); tlskit now offers it | `live-nla.md` |
| Save Session Info, Logon Info Version 2 | MS-RDPBCGR 2.2.10.1.1.2 ends the structure at `UserName` | 562 zero octets follow `UserName`; the decoder accepts trailing zeros and refuses any non-zero octet | `live-nla.md` |
| Graphics channel | MS-RDPBCGR 2.2.1.3.2: `RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL` (0x0100) requires network characteristics detection (0x0080) | Without 0x0100 in `earlyCapabilityFlags` the server never creates `Microsoft::Windows::RDS::Graphics`; `ChannelHost::early_capability_flags` and `--egfx` set 0x0180 | `live-dvc.md` |
| Colour depths with the graphics flag | the text read does not say | With 0x0100 and `supportedColorDepths` 7 the server reset the TCP connection after the Connect Initial; adding `RNS_UD_32BPP_SUPPORT` (0x0008) fixes it, and the crate adds it exactly when the flag is present | `live-dvc.md` |
| Static channel chunk flag | MS-RDPBCGR 3.1.5.2.1: every chunk of chunked data carries `CHANNEL_FLAG_SHOW_PROTOCOL`; 2.2.1.3.4.1: the server ignores `CHANNEL_OPTION_SHOW_PROTOCOL` | `RDPDR` closed the channel when a multi-chunk completion carried the flag and served it without; `CLIPRDR` answered nothing until it was requested with the option and every chunk, single ones included, carried the flag. `Session::send_static_channel` follows the option; the server session keeps the text's reading | `live-channels.md` |
| Drive name | MS-RDPEFS 2.2.3.1: `DeviceData` is a null-terminated Unicode string | Read as 8-bit octets: the Unicode name appeared as its first octet. An ASCII name now goes out as 8-bit with a NUL; non-ASCII stays UTF-16 and was not tried | `live-channels.md` |
| Drive information classes | not recorded in the note | `FileAttributeTagInformation` (class 35) is asked for on `copy`; answering `STATUS_NOT_SUPPORTED` ended the channel | `live-channels.md` |
| FIPS packet path | MS-RDPBCGR 5.3.6.2 reads as an IV per packet | The CBC chain runs across packets (only the first packet of a direction starts at the fixed IV); `padlen` can be 8 for aligned data; the encryption count includes the licensing PDU | `live-std-security.md` |
| Encryption level and method | 5.3.1 names four levels and says the level is the server's setting; no registry value | Server's `encryptionLevel` 1 to 4 for `MinEncryptionLevel` 1 to 4 (the value names are the author's knowledge); the proprietary certificate form at every level; the salted MAC never set | `live-std-security.md` |
| Confirm Active size | MS-RDPBCGR 2.2.7.1.2: the Bitmap capability's width and height are the desktop in the session | The client sent 1024x768 whatever the Demand Active said and the server accepted it; fixed to follow the text | `live-input.md` |
| Licensing | licence messages are defined in MS-RDPELE (not re-read for this run) | None started: one valid-client alert 11 to 14 ms after Client Info. The request, new licence and platform challenge answers are unverified | `live-input.md` |
| Input arrival | (no rate stated) | Bursts lost or reordered; spaced PDUs exact (section 3) | `live-input.md` |
| MPPC history | MS-RDPBCGR 3.1.8.2: the offset counts back towards the start of the buffer | After a `PACKET_AT_FRONT` packet a match source may name octets near the end of the history (circular); fixed in `bulk` | `live-pixels.md` |
| NCRUSH length-of-match | MS-RDPEGDI 3.1.8.1.4.2 Table 6 lists codes 28 and 29 (14 extra bits, base 2) | The decoder had refused them; now accepted. 30 and 31 stay refused | `live-pixels.md` |
| Pipeline planar rows | not recorded in the note | Top-down in the graphics pipeline, bottom-up in the Bitmap Update path | `live-pixels.md` |
| Progressive difference tiles | the text read does not say | A new codec context sees first-pass tiles flagged as differences; starting it from the state of the context its surface deleted removed the grey blocks (a reading, not a fact) | `live-pixels.md` |
| What the server offers | Demand Active lists four codec GUIDs | It still chose RLE or planar bitmaps; no classic RemoteFX (Set Surface Bits) and no NSCodec stream appeared in any variant | `live-pixels.md` |
| Dynamic channel names | the text read (MS-RDPEGT 2.1, MS-RDPEVOR 2.1) does not say why | The server accepts Video and Geometry channels and closes them within 1 to 5 ms; creates Geometry channels two at a time (the client now keeps several open); sent no geometry or presentation packet | `live-dvc2.md` |
| Which channels start | (not stated) | `RDPDR` and `RDPSND` started only when both were in the client's list; cause unknown | `live-channels.md` |

## 5. What could not be tested

Against any Windows peer, none of the following has run (some are not reachable on this guest, some were not tried):

- **Everything on the server side.** `server_session`, `credssp_server`, `egfx_server`, `dvc_server`, `licensing_server`,
  `rdpdr_server`, `rail_server`, `update_server`, `server_channel_host` and `tools/rdpserve` have only the crate's own client
  as a peer in this section's measurement (`1400d0b`); since then `ServerSession` and `tools/rdpserve` have run once against the Windows client engine `mstscax.dll` (`notes/live-server.md`), and nothing was tried against FreeRDP.
- **Kerberos** (a KDC and a domain account), `HYBRID_EX`, RDSTLS and RDS AAD: in progress as of `1400d0b` for Kerberos; none run.
- **A real licence exchange** (a Remote Desktop licensing server), **auto-reconnect** with the cookie (needs the client random
  as 32 zero octets under Enhanced RDP Security and a second connection; in progress as of `1400d0b`), **server redirection**.
- **Codecs the server did not send:** classic RemoteFX (Set Surface Bits), NSCodec, AVC (`--avc420-record` captures AVC420 payloads and has not been run; painting needs a decoder the crate does not
  have); the server needs a virtual GPU for the first. Progressive pixels are within 47 of the real framebuffer at worst
  (64.33% exact, PSNR 42.4 dB over 99,840 compared pixels) but lossy; the lifting-rounding and colour questions stay open.
- **RDP 6.0 (NCRUSH) beyond the first packets:** the first `PACKET_AT_FRONT` packet decodes to the right length with wrong
  content (the slide-back rule did not match the sender's history); in progress as of `1400d0b` (`notes/live-pixels.md`,
  "What stays open").
- **Channels:** file copy through the clipboard, clipboard locking, bitmap and HTML formats; `Wave Encrypt` and RDPSND
  versions below 8; audio input; writes to a redirected drive, notifications and locks; Remote Programs, cameras, smart cards,
  printers, serial and parallel ports, Plug and Play, XPS, USB, WebAuthn; the data of geometry tracking and video optimized
  remoting (the server never sent any); the other dynamic channels it creates (`CoreInput`, `MouseCursor`, `Input`, `Location`,
  `TextInput`, `Notify`) have no driver and are refused.
- **Input:** the extended mouse buttons and the horizontal wheel were accepted but no application reacted; a user-initiated
  logoff inside the session was not seen; fast-path input at 20 ms and 60 ms spacing.
- **Transports:** the Hyper-V socket transport (D4), RDP-UDP version 3 and RDP-UDP2, the lossy transport and DTLS (the
  server never offered it), the Remote Desktop Gateway. The reliable RDP-UDP transport at version 2 with TLS and the
  multitransport tunnel ran against Windows Server 2025 on 2026-12-05 (`notes/live-udp.md`).
- **Other servers and versions:** other Windows builds, Windows client editions, xrdp, FreeRDP's server, and the X.509 server
  certificate form under Standard RDP Security (Windows sent the proprietary form at every level).
- **Pixel exactness of the Windows desktop beyond one desktop:** one account, one wallpaper, 716,800 of 786,432 pixels
  compared (the bottom 68 rows and pixels that moved between two captures are excluded).

## 6. Repeating a run

1. Make a guest (section 1), give it an Administrator account, keep its password out of the tree, note its certificate
   fingerprint out of band.
2. Build `tools/rdpconnect` with the tlskit commit you mean to test and write that commit in your run notes.
3. Run one scenario from section 3 into a fresh directory outside the repository; a failed run still writes its evidence.
4. Look at `summary.txt` first (state, TLS version and suite, the `channels:` and `egfx:` lines, `tls_alert_received`), then
   `events.txt` (a `--script` run), then the traces. The Error Info code and the disconnect reason code tell a protocol fault
   from another session taking the guest over.
5. When the server contradicts the text, record both in a note under `docs/notes/live-*.md`, add or change a `ROADMAP.md`
   row only with a test that would fail if the behaviour regressed (`AGENTS.md`, invariant 1), and cite the section you read
   in `sources.md`.
