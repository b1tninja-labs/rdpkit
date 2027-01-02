# Changelog

All notable changes to `rdpkit` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the crate is `0.x`, so any release may change the public API.
The evidence behind a "live" entry is a note under [`docs/notes/`](https://github.com/b1tninja-labs/rdpkit/tree/main/docs/notes)
in the repository; every live run was against one Windows Server 2025 build (26100) and settles nothing about another server.

## Unreleased

- `avc420` (new): AVC420 in the graphics pipeline. `Avc420Stream` (the metablock and H.264 byte stream), the `Avc420Decoder` trait (`Send + Sync`) the caller implements (the crate has no H.264 code), the BT.709 step, and `EgfxClient::with_avc420_decoder` / `EgfxDriver::with_avc420_decoder`, which offer version 8.1 with `AVC420_ENABLED` and no version 10 set. `EgfxConfig::advertise_exactly` sends the caller's sets unchanged. Breaking: `egfx_client::Event` has the new variants `CapsWarning` and `Avc420Failed`. Without a decoder nothing on the wire changes. Never run against a server.
- `scard`: `SmartCardBackend` gains `call_pending` and `call_abandoned`, both defaulted, and `ScardDevice::completion_of` names the request held under a token. `ScardClient::abandon` now tells the backend.
- `rdpkit-pcsc` (new, in the repository, not published): the system PC/SC readers for smart card redirection, over `pcsckit`.
- `rdpconnect-pcsc` (new, in the repository, not published): `rdpconnect` with `--host-smartcard` served by `rdpkit-pcsc`. Not run with a card or against a server.
- `rdpwin`: `--weston` (off by default) takes the graphics pipeline, RemoteFX surface commands at 32 bpp and audio, and joins `cliprdr` without sharing through it (`ChannelOptions::clipboard_join` in `rdpconnect`), for a Weston (FreeRDP) server. Run against `rdpserve` on loopback only.
- Tools: `labrun` is removed; `rdpconnect --security rdp` does its work. New `--allow-no-encryption` (`Options::allow_no_encryption`); `--accept-unverified-x509` is `--insecure-trust-any` there, and the screen is written with `--screen ppm`.
- Tools: built against the current `tlskit`, whose random source is fallible in every engine; CI also checks out `certpath`, which `tlskit-pki` now takes by path.
- Static channel names: the driver names `cliprdr`, `rdpsnd`, `rdpdr` and `rail` are now lower case, as in the Connect Initial of MS-RDPBCGR 4.1.3, because a Weston/FreeRDP server did not find the upper-case ones. This changes the octets on the wire and the values of `CLIPRDR_NAME` and the three `CHANNEL_NAME` constants. The sessions, both channel hosts and tunnelled static channels compare names without regard to ASCII case, a tunnelled channel is created under the name the client requested, and `Session::static_channel_name` returns the name as requested, so a caller that compares it with `"CLIPRDR"` needs the constant. Not run again against a Windows peer.
- `Screen` paints 32 bpp Set and Stream Surface Bits with `codecID` 0 (bottom row first, a chosen reading in `docs/notes/screen.md`) instead of counting them as unsupported.
- `rpce`: at packet integrity or privacy without header signing, the last fragment of a request now carries the verification trailer of MS-RPCE 2.2.2.13 (`VerificationTrailer`, with `find` and `verify` for a server). This changes the octets on the wire against such a server, and a fragment size too small for the trailer is now an error. `Auth::supports_header_signing` and `Client::call_without_verification_trailer` are new; `tsgu_rpc` uses the latter for the receive pipe and send-to-server calls. Not run against a Windows peer.
- `rdpwin`: `--reconnect` (off by default) retries a live session lost to the network, at most five times with backoff, pinned to that session's certificate and without asking anything; a server's own disconnect, a refused sign-in, another certificate, Disconnect and closing the window end it. `rdpconnect::Outcome` has a new field, `link_lost`, and `TlsChannel::peer_said_goodbye` is new. An Auto-Reconnect Status discards the cookie (MS-RDPBCGR 3.2.5.6.1; new field `Outcome::cookie_refused`). Run against `rdpserve` and test servers on loopback only.
- Security: `NtlmClient` (and so `CredSsp` and `rpce_auth`) no longer echoes a server's `MsvAvChannelBindings` or `MsvAvTargetName` under the NTLMv2 proof, clears the server's `MsvAvFlags` bits 0x2 and 0x4, and sends one `MsvAvFlags` pair at most. A relay could use these to pass Extended Protection. A `TargetInfo` with nothing to drop or add is still echoed byte for byte; a malformed one is now refused even when the policy adds nothing.

- `rdpvm`: a loopback test now follows a Wave2 PDU through `Console::take_audio` to the Wave Confirm the server receives, on both transports, and checks its `cConfirmedBlockNo` and `wTimeStamp`.
- `rdpvm`: `Console::take_audio` returns the audio it copied even when sending the confirm fails (the failure comes with the next call), and a Wave Confirm refused by a full DVC send queue stays owed and is sent again instead of being dropped.
- `rdpvm_ffi`: `rdpvm_connect` no longer returns `RDPVM_OK` for a handle that `rdpvm_disconnect` closed while the connect was finishing; it returns `RDPVM_E_CANCELLED` (or `RDPVM_E_STATE`). The header now says that a poll or copy cut short by `rdpvm_interrupt` loses what it had taken.
- `Screen` paints the GlyphIndex, FastIndex and FastGlyph orders and keeps the glyph and fragment caches (Cache Glyph revisions 1 and 2); the placement and pixel rules the specification does not state are chosen readings listed in `docs/notes/screen.md`, and an advance it does not state is counted.
- `rdpvm`: `Canceller::cancel` (and so `rdpvm_interrupt`, and a disconnect that has to cut the socket) now shuts down the connection's own socket instead of a duplicate of it. On Windows the duplicate of a socket that had only just connected could report "not connected", and the cut then did nothing: the server never saw the connection end until the handle was freed.

## 0.2.0 - 2026-12-14

Metadata and documentation, and the changes below under `src/`. Some can affect an existing caller: new `FsctlRequest`
and `FsctlReply` variants and the new `ErrorKind::ResponseTooBig` break an exhaustive match, the drive session answers a
newly typed code with malformed input itself (`STATUS_INVALID_PARAMETER`) and passes the new queries to a read-only
drive's backend, the `sec_trailer` of RPC requests and responses moved, and the compressors and the RemoteFX encoder put
different octets on the wire.

- `rpce_auth` (new): NTLM and Kerberos as security providers of an authenticated RPC bind, at connect, packet integrity
  and packet privacy. Run in memory only; no Windows peer has seen it.
- `rpce`: the `sec_trailer` of a request or response is aligned from the stub data, not from the end of the common header.
  `Auth::header_signing` is new and has a default. An `alter_context_resp` with no token, or with bind-time features
  offered, is now accepted.
- `rdpdr`: typed MS-FSCC structures for reparse points, USN, retrieval pointers, statistics, NTFS volume data, SIS copy,
  find files by SID, encryption, pipe transceive and link tracking.
- `progressive` and `rfx`: an encoder that holds a tile's reference and writes difference tiles, and the forward
  Reduce-Extrapolate DWT. No peer has decoded what it writes.
- `share` and `session`: the client Persistent Key List PDU. `Session::set_persistent_keys` advertises the keys in the
  Confirm Active and sends the list during finalization to a server with Bitmap Cache Host Support. No server has seen it.
- `orders` and `session`: the client bitmap cache, offscreen, DrawNineGrid and GDI+ error PDUs, with
  `Session::send_drawing_error`.
- `kerberos`: `AsExchange` and `TgsExchange` follow cross-realm client and server referrals (RFC 6806) with a hop limit
  and loop refusal, move to TCP on `KRB_ERR_RESPONSE_TOO_BIG` and correct the clock once per realm from
  `KRB_AP_ERR_SKEW`. Not run against a KDC.
- Fixed: `rpce::Client` refuses a protected response whose `sec_trailer` names another `auth_type`, `auth_level` or
  `auth_context_id` than the request's. `Debug` of `rpce::Output` prints the length of `send`, not its octets, which can
  hold the NTLM AUTHENTICATE message.
- `bulk` (RDP 4.0 and 5.0): data that would expand is now sent uncompressed with `PACKET_FLUSHED`; input of the history
  size or more is refused; `MppcCompressor::kind` is new.
- Fixed: `FastPathBuilder` failed with RDP 4.0 compression when the PDU limit allowed pieces larger than the 8 KB history.
- Server RDP 6.1 output now chains RDP 5.0 level-2 compression when that shrinks the level-1 output.
- RemoteFX encoder: the forward colour matrix is MS-RDPRFX Figure 5 and the forward DWT (both methods) is Figure 6, so
  output coefficients differ slightly from before and its own round trip is off by up to one unit more.
- RemoteFX Progressive encoder: a pass too long for a tile block is refused without changing the reference; SRL streams
  now cover trailing zeros and end with the zero octet of MS-RDPEGFX 3.1.8.1.5.
- `screen`: drawing orders are now executed (DstBlt, PatBlt, OpaqueRect, ScrBlt, MemBlt, Mem3Blt, their multi forms,
  SaveBitmap, and the bitmap, colour table, brush and offscreen caches), bounded by the new `OrderLimits`.
  `Screen::count_orders` is renamed to `apply_orders`, and `unrendered_orders` counts only what was not painted.
  No server's picture has been compared with it.
- `kerberos`: `AsPolicy::min_s2k_iterations` (new field, default 4096) refuses a password hint with a lower PBKDF2 count,
  and `AsExchange` checks hints before taking them. With `canonicalize`, an AS-REP that changes the server name is
  refused. A grant after a clock correction takes its offset from the reply's `authtime`. An `AsPolicy` struct literal
  without `..Default::default()` no longer compiles.
- `rpce`: `ClientConfig::require_header_signing` (new field, off by default) fails a bind that does not agree header
  signing; a bind answer under another `auth_type` or `auth_context_id` is refused; `Client::feed` is linear.
- Fixed: the RDP 6.0 compressor no longer marks expanded output as compressed (it sends the data under
  `PACKET_FLUSHED`) and refuses a packet of 65,536 octets. The RDP 6.1 sender sets `L1_INNER_COMPRESSION` even when
  level 2 passes the data on uncompressed.

- The crates.io description, which still said "Offline RDP codec ... X.224, MCS, MS-RDPBCGR PDUs", now says what the crate is.
- README rewritten for crates.io: what has and has not met a real server, a minimal example, the module map by area, the safety
  and privacy rules. The longer status tables moved to `docs/status.md`.
- `examples/`: five offline examples (X.224 negotiation, a client `Session` against a `ServerSession` to Active, a fast-path
  update painted into `Screen`, a clipboard paste, a dynamic channel echo), run by `tests/examples_smoke.rs`. They and this
  file are in the package.
- Category `encoding` added.
- `udp2cc`: a deterministic, sans-I/O delay-based congestion window for the RDP-UDP2 sender, a chosen reading (the specification
  names the component and gives no algorithm or constant), used by `udp2::Connection` only when `Config::congestion_control`
  is set (a new field, `false` in `Config::new`). Constants named and justified in `docs/notes/udp.md`; tested over simulated
  bottlenecks. No peer has run RDP-UDP2.
- `rdsaad`: `authentication_result` is now strict: `"--5"`, `"+5"` and `"0x+5"` were accepted as 5 and are refused.
- Tests only: the chosen constants of RDP-UDP are pinned, and RDSTLS and RDS AAD Auth have hostile-input tests (every prefix,
  length lies, corruption).
- `credssp`: `ContextCredSsp` and the `SecurityContext` trait let a host sign in with its own security context (SSPI, for
  example) without giving the crate a password; `TsCredentials::empty_password()` builds the empty form.
- `session` and `server_session`: the Direct Approach (MS-RDPBCGR 5.4.2.2), opt-in: `Session::set_direct_approach` sends
  the pre-connection PDU in clear, leaves TLS and CredSSP to the caller, then runs X.224 and the rest inside them;
  `ServerSession::expect_direct_approach` and `take_direct_surplus` are the server side.
- `tools/rdpvm` (new, Windows, not published): a Hyper-V VM console on TCP 2179 as the current Windows user, over a safe
  wrapper of SSPI `Negotiate` with hand-written `secur32` declarations. Observed reaching the active state, basic and
  enhanced, on one Windows Server 2025 VM ([`live-rdpvm.md`](docs/notes/live-rdpvm.md)).
- `tools/rdpvm-ffi` (new, not published): a C ABI over that console, `rdpvm_ffi.dll` with the header `include/rdpvm.h`.
- `tools/rdpvm` and `rdpvm_ffi.dll`: opt-in audio playback (`Options::audio`, `RDPVM_OPTION_AUDIO`, `rdpvm_copy_audio`,
  `rdpvm --audio`), added within ABI version 1. On a Windows Server 2025 VM, PCM arrived in the enhanced session after a
  user signed in to the guest.
- `tools/rdpvm`: Set Error Info with `ERRINFO_NONE` no longer ends the session.
- `tools/rdpvm`: the first `poll` counts drawing that arrived while connecting; `tools/rdpconnect`: a socket failure names
  the system's error code.
- `tools/rdpvm` and `rdpvm_ffi.dll`: audio formats are checked before they are offered (a PCM format whose `block_align` is not
  channels times bytes per sample, or with no rate or channels, is not accepted); `rdpvm_copy_audio` with no destination and capacity 0
  now answers with the flags, counts and format of what waits, as the header said; two negotiated formats that look alike are not
  joined in one copy; after a server's error info the next poll reports the console ended. `rdpvm.h` documents that
  `rdpvm_disconnect` can wait for a running SSPI call, and what the first poll's `drawing` counts.

## 0.1.0 - 2026-12-05

The first release, published to crates.io on 2026-12-05 (20:43 UTC, from `main` at `17aa6cd`).

- A sans-I/O, `no_std` plus `alloc` codec for the Remote Desktop Protocol with no dependencies and no `unsafe`, built from the
  Microsoft Open Specifications (and the X.224, T.12x, X.690 and RFC texts they cite): transport framing, connection PDUs,
  Standard RDP Security, fast-path and slow-path updates, drawing orders, the bitmap codecs, virtual and dynamic channels and the
  channel protocols built on them, CredSSP with NTLM and Kerberos, RDP-UDP, and the Remote Desktop Gateway packets.
- Client and server connection drivers (`session`, `server_session`) as state machines, client drivers for the channels, and
  server counterparts for test peers.
- The client paths were run against Windows Server 2025 and the server side against the Windows client engine once
  (`docs/live-testing.md`, `README.md`); the gateway transports, the Hyper-V socket transport and most redirections had met
  only this crate's own peer.

Changes since the state of 2026-12-04 (`83f83f4`) that a user of the library can see. Entries that name a note were found by
running the crate against a real Windows peer.

### Added

- `Session::set_reconnect_cookie` and `info::arc_security_verifier` / `ArcCsPrivate::derive`: automatic reconnection with the
  auto-reconnect cookie (MS-RDPBCGR 5.5). Live: a second connection came back to the same logged-on session
  (`docs/notes/live-reconnect.md`).
- Kerberos under CredSSP against a real domain controller: AES-256, AES-128 and RC4-HMAC session keys, `PROTOCOL_HYBRID` and
  `PROTOCOL_HYBRID_EX`, a KDC clock-skew retry (`docs/notes/kerberos-live.md`).
- `rdpeeco`, the ECHO dynamic channel client driver (live: answered).
- Server side: connect-time auto-detect hold, multitransport initiation, heartbeat, fast-path and RDP 6.1 compressed output,
  `TunnelServer`, fast-path output sealed under Standard RDP Security (`OutputPdu::protect`, `FastPathBuilder::with_protection`,
  `build_arrays`, `build_sealed`), RDP 6.0 planar bitmap compression at 32 bpp, `SlowPath::shutdown_denied`.
- `ServerChannelHost` tunnels static channels over dynamic channels (MS-RDPEDYC 3.1.5.4) when both Multitransport Channel Data
  blocks allow it, and ends the started drivers when the session disconnects or fails. `DvcServerManager` gains
  `enable_static_channel_tunnelling`, `create_static_channel` and `DvcServerHandler::chunk`.
- RAIL client: Server Move/Size End moves the local window (`LocalWindows::move_size_end`) and desktop hit testing across the
  Z-order list (`hit_test_desktop`).
- `channel::encode_chunks_with`, `Session::bulk_stats`, `ExtendedInfo::reserved1` and `reserved2`.

### Fixed (each found against a real Windows peer unless marked)

- Standard RDP Security FIPS packet path: CBC is chained across packets and `padlen` may be 8 (`docs/notes/live-std-security.md`).
- Static channel chunks: the client session now sets `CHANNEL_FLAG_SHOW_PROTOCOL` on every chunk of a channel requested with
  `CHANNEL_OPTION_SHOW_PROTOCOL` and on none otherwise; the server closed the drive channel and ignored the clipboard channel
  otherwise. Redirected drive names go out as 8-bit octets when ASCII. `FileAttributeTagInformation` is answered
  (`docs/notes/live-channels.md`).
- Pixel decoders (`docs/notes/live-pixels.md`): MPPC match sources wrap around the history; graphics pipeline planar rows are
  top-down; a Progressive codec context made after another was deleted starts from its tile state; RDP 6.0 length-of-match
  codes 28 and 29 are accepted; the NCRUSH slide-back keeps the octets that end at the write offset (NCRUSH beyond the first
  packets is still open).
- Kerberos CredSSP: the GSS framing OID is always the standard one, and the sealed Wrap token uses EC 0 and RRC 28
  (`docs/notes/kerberos-live.md`).
- Smart card calls are served on a file nobody created, and a length-only list call is answered with the data; the serial
  `GET_CHARS` and `SET_CHARS` codes were swapped against the table (`docs/notes/live-devices.md`).
- RDP-UDP: a Source Packet filled to the MTU was refused; an ACK vector element is the run length less one, newest run first;
  the server retransmits a datagram lost on purpose. The DVC manager answers create and close PDUs that arrive on a tunnel
  (`docs/notes/live-udp.md`).
- Dynamic geometry channels: several may be open at once, as the server creates them two at a time.
- Save Session Info Logon Info v2 followed by zero octets is accepted; the Confirm Active names the session's desktop size.
- Server side against the real Windows client: the Client Info tail may end after `reserved2`, the Bitmap capability set says
  32 bpp when the graphics pipeline is offered, and one rectangle goes in each Bitmap Update without the compression header
  (`docs/notes/live-server.md`).
- Found by review, not by a live peer: Progressive state of deleted codec contexts was kept for every surface and copied for
  every new context, and is now bounded by `max_codec_contexts`; `build_sealed` left the compressor ahead of the peer when it
  refused a PDU (`docs/notes/robustness-7.md`). Default capability sets and the RDP 6.1 level-1 restart were pinned against the
  field tables.

### Documentation and tests

- `docs/live-testing.md` and `docs/history.md` record the live runs; mutation audits of the codec, connection, security,
  authentication and channel modules added tests only.
