# History of the live findings

What running the crate against a real Windows Server taught, by commit, newest last. Every entry is a commit on `main` of
this repository (`git log --format='%h %ad %s' --date=format:'%Y-%m-%d %H:%M'`, read 2026-12-05 at `1400d0b`); the
commit date is the date git recorded, and the note says when the run was made where that differs. All runs were against one
Windows Server 2025 Datacenter Evaluation guest, build 26100, through `tools/rdpconnect`
([`live-testing.md`](live-testing.md) says how and what that does and does not settle). The per-run record is the note
named in each entry. Before 2026-12-05 nothing in the crate had met a real Windows peer (the README and the guide said so
until this page).

## 2026-12-05 (runs of 2026-12-04 and 2026-12-05)

| Commit | Time | Finding | Note |
|---|---|---|---|
| `871004d` | 00:00 | First run against a real Windows server (run made 2026-12-04): reached `Active` and drew the desktop over TLS 1.3 and CredSSP version 6 with NTLM. Fault 1: Schannel ended the connection after the handshake because the TLS 1.3 hello had no `psk_key_exchange_modes`; worked round in `rdpconnect` (empty ticket store), tlskit asked to change. Fault 2: Save Session Info Logon Info v2 followed by 562 zero octets was refused; zeros after `UserName` are now accepted. New: `--wire-trace`, `--tls-max`, `--tls-compat`, `--no-tls-tickets`; the alert that ends CredSSP is in `summary.txt` | `notes/live-nla.md` |
| `6550d40` | 00:15 | rdpconnect's TLS 1.3 hello test follows tlskit `3cf9123`, which offers `psk_key_exchange_modes` on every TLS 1.3 hello. No live finding | `tools/rdpconnect/docs/tlskit-gaps.md` (item 7) |
| `4e03de3` | 00:39 | First live run of the dynamic channel layer and the graphics pipeline: the server created no graphics channel until the Client Core Data carried `RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL` with the network characteristics flag; with it and `supportedColorDepths` 7 the server reset the TCP connection until `RNS_UD_32BPP_SUPPORT` was added. Then version 10 confirmed (`AVC_DISABLED`), ClearCodec and Progressive frames decoded and every frame acknowledged (53 frames in 25 s). New: `ChannelHost::early_capability_flags`, `--dvc-trace`, `--early-flags`, `EgfxClient::command_counts` | `notes/live-dvc.md` |
| `1acf0c3` | 00:56 | Standard RDP Security live at levels 1 to 4 (40, 56, 128 bit and FIPS): `Active` and a drawn screen at each; key update past 4,096 packets in both directions. The FIPS packet path was wrong twice and is fixed (CBC chained across packets; `padlen` may be 8). New: `--security rdp`, `--encryption`, `--allow-weak-keys`, `--churn`, `--refresh` | `notes/live-std-security.md` |
| `7ddcbd7` | 01:06 | `rdpconnect --script`: scancode, Unicode and sync keyboard events, mouse positions, buttons and vertical wheel verified against the guest's own state; input must be paced (a burst is lost, repeated and reordered); Display Control resize with Deactivate All and reactivation, Shutdown Request Denied, Error Info codes, licensing (valid-client alert only), auto-reconnect cookie seen but not used. Fault fixed: the Confirm Active named a fixed desktop size, not the session's. Extended mouse buttons and the horizontal wheel not verified | `notes/live-input.md` |
| `da63b81` | 01:09 | Lint allowance after the merge of three option sets in rdpconnect. No finding | |
| `ac11710` | 01:10 | Geometry, video and echo dynamic channels: ECHO answered (255 eight-octet requests in a minute); the server creates Geometry channels two at a time (the client now keeps several open); it closes Video and Geometry within milliseconds of accepting them and sent no geometry or presentation packet in any run, Edge playing a video included. New `rdpeeco` client driver; `--geometry`, `--video`, `--echo`. The other channel names it creates are matched to specifications or left refused | `notes/live-dvc2.md`, `notes/rdpeeco.md` |
| `738baa6` | 01:14 | Lint allowance on `Channels::new`. No finding | |
| `8ddad27` | 01:45 | Clipboard, audio and drive drivers: three server-visible faults fixed. `CHANNEL_FLAG_SHOW_PROTOCOL` on the chunks a client sends (the drive channel closed on it, the clipboard channel answered nothing without it), the drive name read as 8-bit octets, `FileAttributeTagInformation` (class 35). Verified: audio formats, Wave2 and confirms; clipboard text both ways, 84,010 octets one way; a read-only drive with files to 1.5 MB (SHA-256 equal). New: `--channel-trace` | `notes/live-channels.md` |
| `9d65b51` | 01:48 | Merge repair: the live channel rows go back into the obligation table. No finding | |
| `9bbd1c6` | 02:30 | The pixel decoders against the real session desktop: Bitmap Update RLE (16 and 24 bpp), planar (32 bpp), drawing orders, MPPC and RDP 6.1 exact over 716,800 compared pixels; ClearCodec, solid fills and cache copies exact; Progressive 64.33% exact, within 47 at worst. Four decoder faults fixed: MPPC history is circular for a match source, pipeline planar rows are top-down, Progressive difference tiles need the previous context's state, NCRUSH length-of-match codes 28 and 29. Open: RDP 6.0 slide-back; no classic RemoteFX or NSCodec stream from this server. New: `--update-stats`, `--bpp`, `--codecs`, `--compression`, `--orders`, `--render-orders` and related switches | `notes/live-pixels.md` |
| `1400d0b` | 02:35 | rdpconnect handles tlskit's TLS 1.0 and 1.1 variants (never allowed here) and allows the line-count lint on `real_main`. No live finding | |

## What these commits did to the matrix

Counted by `grep` on `ROADMAP.md` at `1400d0b`: 20 lines name one of the seven live notes; 11 of them are `[ok]` rows (a
behaviour a live run showed, with a test that fails if it regresses) and 9 are `[open]` rows (what the run did not settle).
Every live-peer row that asks for more than one server, one build or one run stays `[open]`.

## In progress as of `1400d0b`

Work by other agents on the same tree is not part of the record above and is not described here: NCRUSH beyond the first
packets (slide-back), auto-reconnect, `tools/rdpserve`, and Kerberos. Check `git log` before relying on a statement in this
repository about them.
