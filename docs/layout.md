# Crate layout

A single crate: `Cargo.toml`, `src/lib.rs`, `tests/`, `docs/`, plus the test-only helper `testsupport/alloc_counter`.

- Library code lives under `src/`, one flat module per file. `lib.rs` holds the crate documentation (the layering, the
  module map and the doctests), the module declarations and the re-export of `Error`; no code.
- One module has a child file: `src/screen/glyph.rs` (the glyph orders of `screen`, tested by `tests/screen_glyph.rs`), kept out
  of `src/screen.rs` to hold its size down.
- Integration tests live in `tests/`, about one file per module with the same name, and use only the public API. Unit
  tests sit beside the code in `#[cfg(test)]` modules.
- Lints are configured in the manifest (`[lints]`), not with `#![...]` attributes scattered in files.
- `ROADMAP.md` is the obligation matrix, `docs/sources.md` the specification spine, `docs/notes/<module>.md` the
  per-module reading record, `docs/guide.md` how to use the crate and the tools, `docs/index.md` every public module with its
  specification, role, status and notes file (keep the table in step when a module is added).

## Modules

The list grows with the matrix; the crate documentation in `src/lib.rs` is the map with the layering.

| Layer | Modules |
|---|---|
| Transport framing | `preconnect`, `x224`, `mcs`, `gcc` |
| Connection PDUs | `share`, `info`, `caps`, `redirect` |
| Standard RDP Security | `security`, `x509` |
| Session drivers | `session`, `server_session` |
| Updates | `fastpath`, `update`, `orders`, `display`, `input`, `touch`, `update_server` |
| Codecs | `nscodec`, `planar`, `rfx`, `progressive`, `clearcodec`, `bulk`, `avc420`, `egfx` |
| Channels, clients and hosts | `channel`, `channel_host`, `dvc`, `dvc_manager`, `tunnel`, `egfx_client`, `clip`, `clip_session`, `disp`, `webauthn`, `usb`, `rdpsnd`, `rdpdr`, `rail`, `camera`, `rdpeai`, `rdpeeco`, `rdpegt`, `rdpedc`, `rdpev`, `rdpevor`, `scard`, `rdpepc`, `rdpesp`, `rdpepnp`, `rdpexps` |
| Channels, servers | `server_channel_host`, `dvc_server`, `egfx_server`, `rdpdr_server`, `rail_server`, `camera_server`, `rdpeai_server`, `rdpegt_server`, `rdpev_server`, `rdpevor_server`, `scard_server`, `rdpepc_server`, `rdpesp_server`, `rdpepnp_server`, `rdpexps_server` |
| Datagram transport | `udp`, `udp2`, `udp2cc` |
| Authentication | `credssp`, `credssp_server`, `spnego`, `kerberos`, `rdstls`, `rdsaad`, `licensing_server` |
| Gateway | `tsgu`, `tsgu_rpc`, `rpce`, `rpce_auth`, `ndr`, `rdgudp` |
| Support | `error` (private; `Error` is re-exported), `provenance`, `screen`, `trace` |

## Tests

`tests/<module>.rs` for each module (same name), plus `tests/transport.rs`, `tests/session_flow.rs` and
`tests/session_lifecycle.rs` for the session over split streams and whole flows, `tests/server_session.rs` for the
server driver against the client `Session`, `tests/session_channels.rs` for static channels and the channel host
through the session, `tests/server_channel_host.rs` for the server channel host against the client's,
`tests/gcc_blocks.rs`, `tests/input_extra.rs` and `tests/kerberos_credssp.rs` for parts of a module that outgrew its
file, `tests/second_reader.rs` and `tests/second_reader_2.rs` to `tests/second_reader_15.rs`
(`docs/notes/second-reader.md`), `tests/roadmap_rows.rs` (`docs/notes/roadmap-rows.md`), and the robustness sweeps:
`tests/robustness.rs` over every public decoder, `tests/robustness_2.rs` over the stateful modules,
`tests/robustness_3.rs` over the channel drivers, transports and gateway clients added after it, and
`tests/robustness_4.rs` over the server drivers, the encoders and the gateway RPC layers added after that
(`docs/notes/robustness-4.md`), and `tests/robustness_5.rs` over the server channel host, the server session features
(reactivation, monitor layout, compression, redirection, the pre-connection PDU), the dynamic channel and `RDPDR` device
servers and the RAIL window table added after that (`docs/notes/robustness-5.md`), and `tests/robustness_6.rs` over the
server's multitransport initiation, connect-time hold, heartbeat, tunnel and compressed output, and the client's readers
of compressed slow-path and fast-path output (`docs/notes/robustness-6.md`), and `tests/robustness_7.rs` over the code of the live-server stretch (FIPS chaining, sealed fast-path output, the MPPC wrap, the RDP 6.0 length codes, static channel flags, tunnelled static channels, `ECHO`, geometry, progressive context seeding; `docs/notes/robustness-7.md`); `tests/audit_live.rs` holds the tests for the mutants of that code that nothing else killed (`docs/notes/robustness-7.md`); `tests/audit_codecs.rs` (with `tests/audit_codecs/corpus.rs`) holds the tests that the mutation audit of the codecs added for the mutants no earlier test killed (`docs/notes/audit-codecs.md`). `tests/audit_conn.rs` holds the tests written for the mutants of the connection, security and authentication modules that the existing suites let survive (`docs/notes/audit-conn.md`); some were added to the module test files instead. `tests/audit_chan.rs` holds the tests that kill the mutants the channel-driver mutation audit found alive (`docs/notes/audit-chan.md`); the audit's other new tests sit in the module test files they extend. `tests/audit_caps.rs` pins every set of the client's `default_capabilities` against the MS-RDPBCGR field tables (`docs/notes/audit-conn.md`); `tests/audit_bulk.rs` proves the RDP 6.1 level-1 restart clear equal to the full fill it replaced and bounds its cost (`docs/notes/bulk.md`); the tests of the `dvc`, `tunnel` and `dvc_server` re-sample sit in `tests/dvc.rs`, `tests/tunnel.rs` and `tests/dvc_server.rs` (`docs/notes/audit-chan.md`).

## The test-only helper crate

`testsupport/alloc_counter` is a separate crate, used as a dev-dependency only, with no `[lints]` table. It holds a
per-thread counting global allocator for `tests/robustness.rs`. A `GlobalAlloc` implementation is `unsafe`, and `rdpkit`
forbids `unsafe` in every target it owns, tests included, so the one `unsafe` the project needs sits here and the codec
never links it. Do not put other helpers there without the same reason.

## Notes files

`docs/notes/` is the per-module reading record (what was read, what was not, decisions, open points). Most files are
named after a module; some cover several modules, a row or a research question. `tools/provenance/` holds the scripts
that reproduce tables and vectors the crate embeds (not part of the crate or CI; see its `README.md`); `tools/labrun/` is
a separate std-only crate, outside any workspace, that runs the library against a lab VM (`docs/notes/lab-runner.md`). `tools/rdpconnect/` is the sibling for a real server: TLS by `tlskit` (a path dependency), CredSSP and NTLM, a PNG or PPM of the screen (`docs/notes/rdpconnect.md`). `tools/rdpserve/` is its mirror, a lab RDP server: TCP, `ServerSession`, TLS by `tlskit`'s server roles, CredSSP with NTLM, a moving test pattern by Bitmap Updates or EGFX, clipboard echo (`docs/notes/rdpserve.md`). `tools/rdpvm/` is a Hyper-V VM console client for Windows (`docs/notes/rdpvm-sspi.md`, `docs/notes/live-rdpvm.md`), `tools/rdpvm-ffi/` a C ABI over it, `tools/rdpkit-pcsc/` the smart card backend over the system PC/SC service (it needs a `pcsckit` checkout beside this one), `tools/rdpconnect-pcsc/` `rdpconnect` with that backend behind `--host-smartcard` (a package of its own so that `rdpconnect`, and what depends on it, need no `pcsckit`), and `tools/rdpwin/` a native Windows window around `rdpconnect`'s session (its `README.md`). The generic extension host for WebAssembly in a local browser is not here: it is `wasihost`, a sibling project beside this repository (<https://github.com/b1tninja-labs/wasihost>), and `tools/rdpweb/` is its first user: the client with TLS and CredSSP compiled to wasm32, and the loopback host that relays its TCP connection (`tools/rdpweb/README.md`).

Every file in `docs/notes/`, one line each (checked against the directory on 2026-12-19; keep it in step when a
notes file is added):

- `audit-codecs.md`: the mutation audit of the codec modules (`nscodec`, `planar`, `clearcodec`, `rfx`, `progressive`, `bulk`, `display`, `egfx`): method, counts, the tests it added and the mutants that are equivalent.
- `audit-conn.md`: the mutation audit of the connection, security and authentication modules (`tests/audit_conn.rs` and the additions to the module test files).
- `audit-chan.md`: the mutation audit of the channel drivers and transports: method, counts, equivalent mutants, tests added.
- `avc420.md`: AVC420 in the graphics pipeline: the framing, the decoder trait, the colour step, what is unverified (`avc420`).
- `bulk.md`: bulk compression beyond RDP 8.0 (MPPC, NCRUSH, RDP 6.1) and the EGFX wiring.
- `camera.md`: video capture device redirection, the MS-RDPECAM PDUs and the client driver (`camera`).
- `camera-server.md`: the video capture server driver, the MS-RDPECAM 3.3 rules the text states and which are chosen (`camera_server`).
- `caps.md`: capability sets (`caps`), typed and opaque.
- `clearcodec.md`: RDP 8.0 bulk decompression and ClearCodec.
- `channel-host.md`: static channels in the `Session` (the `CS_NET` request, chunk size, priority, RAIL capability and Client Info side) and the `ChannelHost` that attaches the channel drivers (`channel_host`).
- `clip.md`: the MS-RDPECLIP clipboard PDUs (`clip`).
- `clip-session.md`: the clipboard channel state machine, which transitions the text states and which are chosen (`clip_session`).
- `credssp.md`: CredSSP `TSRequest` and the NTLMv2 client, and the no-credential-leak rule (`credssp`).
- `coverage-audit-2026-12-03.md`: which parts of the MS-RDP* family have no matrix row and no module, outline-verified only.
- `credssp-server.md`: the CredSSP server side: NTLM, SPNEGO with mechanism fallback, Kerberos AP-REQ acceptance (`credssp_server`).
- `disp.md`: display control (MS-RDPEDISP, `disp`).
- `display.md`: the framebuffer, bitmap, planar and interleaved RLE codecs and provenance (`display`, `provenance`).
- `dvc.md`: static channel framing (`channel`), the dynamic channel PDUs (`dvc`) and the manager (`dvc_manager`).
- `egfx.md`: the graphics pipeline PDUs (`egfx`).
- `egfx-client.md`: the graphics pipeline client driver, which acknowledgement and cache rules the text states and which are chosen (`egfx_client`).
- `egfx-server.md`: the graphics pipeline server driver, which rules the text states and which are chosen, and the segmented-data compression reuse (`egfx_server`).
- `fastpath.md`: fast-path input and output headers and update framing (`fastpath`).
- `gcc.md`: GCC Conference Create and the client and server data blocks, and the later general-PER reading (`gcc`).
- `hyperv-transport.md`: research for owner decision D4: reaching a guest over Hyper-V, with the quality of each source; nothing was run.
- `info.md`: security headers, Security Exchange, Client Info, licensing envelope and the typed MS-RDPELE messages (`info`).
- `input.md`: slow-path and fast-path input events (`input`).
- `kerberos-interop.md`: research note on Kerberos interoperability of the CredSSP client with a Windows KDC and acceptor; includes the MS-KILE 4.5 RC4 reproduction.
- `kerberos.md`: the Kerberos client (`kerberos`): RFC 4120 messages, encryption types, GSS tokens.
- `live-nla.md`, `live-dvc.md`, `live-dvc2.md`, `live-input.md`, `live-channels.md`, `live-std-security.md`, `live-pixels.md`, `live-rail.md`: the per-run records of the 2026-12-04 and 2026-12-05 runs against a Windows Server 2025 (TLS and CredSSP, the graphics pipeline, geometry, video and echo, input and resize, the clipboard, drive and audio drivers, Standard RDP Security, the pixel decoders, RemoteApp, audio input, desktop composition and the Session Host licensing); the overview is `../live-testing.md` and the findings by commit are `../history.md`.
- `dvc-server.md`, `licensing-server.md`, `planar.md`, `update-server.md`: the notes of `dvc_server`, `licensing_server`, `planar` and `update_server` (these four were missing from this list until 2026-12-05).
- `mcs.md`: MCS Connect-Initial and Connect-Response and the domain PDUs (`mcs`).
- `native-stack-plan.md`: plan only: what exists in the portfolio for TLS, DTLS, primitives and H.264, the gap to a real server, options and open owner questions.
- `nscodec.md`: the NSCodec decoder (`nscodec`).
- `orders.md`: drawing orders, decoder and primary-order encoder (`orders`).
- `preconnect.md`: the MS-RDPEPS pre-connection PDU (`preconnect`).
- `progressive.md`: RemoteFX Progressive blocks, the first and upgrade passes and the 4.1.2 example (`progressive`).
- `rdpev.md`: video redirection on the `TSMF` channel (MS-RDPEV): the PDUs, the client driver, what was read and the unverified readings (`rdpev`).
- `rdpev-server.md`: the video redirection server driver, the channel setup, presentation and playback rules and the chosen readings (`rdpev_server`).
- `rdpevor.md`: video optimized remoting (MS-RDPEVOR): the control and data channel PDUs, the client driver and its packet-loss rule, the unverified readings (`rdpevor`).
- `rdpevor-server.md`: the video optimized remoting server driver, the start, packetising, notification and frame-rate rules and the chosen readings (`rdpevor_server`).
- `rdpepc.md`: printer redirection (MS-RDPEPC): the printer device data, the printer cache and the print job client over the `RDPDR` PDUs (`rdpepc`).
- `rdpepc-server.md`: the server side of printer redirection (MS-RDPEPC 3.3): print jobs over `rdpdr_server`, the XPS mode and the cache PDUs (`rdpepc_server`).
- `rdpepnp.md`: Plug and Play device redirection (MS-RDPEPNP): the PNPDR and FileRedirectorChannel PDUs and the client driver (`rdpepnp`).
- `rdpepnp-server.md`: the server side of Plug and Play redirection (MS-RDPEPNP 3.3): the control and I/O channel handlers on `dvc_server` (`rdpepnp_server`).
- `rdpesp.md`: serial and parallel port redirection (MS-RDPESP): the port announce, the IOCTL table and the port client over the `RDPDR` PDUs (`rdpesp`).
- `rdpesp-server.md`: the server side of port redirection (MS-RDPESP 3.3): the requests, the control code table check and the typed baud rate reply over `rdpdr_server` (`rdpesp_server`).
- `rdpexps.md`: the XPS print channels (MS-RDPEXPS): the Printer Ticket and Printer Driver interface PDUs and the client driver (`rdpexps`).
- `rdpexps-server.md`: the server side of the XPS print channels (MS-RDPEXPS 3.3): the ticket and driver interfaces on `dvc_server`, the order, `InterfaceId` and `MessageId` rules and the dialog callbacks (`rdpexps_server`).
- `rdpsnd.md`: the audio output channel (MS-RDPEA) PDUs and client state machine, what was read and the unverified readings (`rdpsnd`).
- `rdpdr.md`: the device redirection channel (MS-RDPEFS, `RDPDR`): PDUs, the MS-FSCC information classes it names, and the drive client (`rdpdr`).
- `scard.md`: smart card redirection (MS-RDPESC): the NDR 2.0 subset, the call and return structures, the client over a PC/SC backend trait, what was read and the unverified readings (`scard`).
- `scard-server.md`: the call-sending side of smart card redirection (MS-RDPESC 3.2): typed calls through `rdpdr_server`, the pairing of replies, the buffer-too-small retransmission and the context bookkeeping (`scard_server`).
- `rail.md`: Remote Programs (MS-RDPERP): the channel PDUs, the windowing orders, the two capability sets and the client handshake and execute machine (`rail`).
- `rdpeai.md`: audio input redirection, the MS-RDPEAI PDUs and the client driver (`rdpeai`).
- `rdpeai-server.md`: the audio input server driver, the initialization, Open, format change and violation rules (`rdpeai_server`).
- `rdpedc.md`: desktop composition remoting, the MS-RDPEDC alternate secondary orders and the client surface model (`rdpedc`).
- `rdpeeco.md`: the echo channel (MS-RDPEECO) and the client driver (`rdpeeco`).
- `rdpegt.md`: geometry tracking, the MS-RDPEGT PDU and the client mapping store (`rdpegt`).
- `rdpegt-server.md`: the geometry tracking server driver and its tracked-window model, the validation rules and the chosen readings (`rdpegt_server`).
- `rdsaad.md`: RDS AAD Auth (`PROTOCOL_RDSAAD`) JSON messages, the RDP Assertion and the client (`rdsaad`).
- `rdstls.md`: RDSTLS PDUs and the client (`rdstls`).
- `redirect.md`: redirection, auto-detect, multitransport and heartbeat PDUs (`redirect`).
- `review-2026-12-02.md`: the independent review rounds, with each finding and what was done about it.
- `rfx.md`: RemoteFX framing, RLGR, the inverse DWT and the colour step (`rfx`).
- `roadmap-ids.md`: how a `ROADMAP.md` row id is derived, and how to retire a stale issue after a row is renamed.
- `roadmap-rows.md`: the matrix check `tests/roadmap_rows.rs` and the rules it enforces.
- `robustness.md`: the robustness sweep (`tests/robustness.rs`) over every public decoder and its allocation bounds.
- `robustness-2.md`: the stateful sweep (`tests/robustness_2.rs`) over the clipboard session, EGFX driver, `CredSSP` server,
  DVC manager and tunnel, with its knobs.
- `robustness-3.md`: the sweep of the later modules (`tests/robustness_3.rs`): drive redirection and its extensions, `rdpsnd`, RAIL,
  camera, the UDP transports, smart card, the DVC drivers, RDSTLS, RDS AAD, the gateway and static channel traffic, with its knobs and
  the one finding.
- `robustness-4.md`: the sweep of the server drivers, the codec encoders, the server-side encoders and the gateway RPC
  layers (`tests/robustness_4.rs`): `server_session`, `licensing_server`, `dvc_server`, `egfx_server`, `update_server`, the
  NSCodec, planar, ClearCodec, RemoteFX and progressive encoders, `rdpdr_server`, `rail_server`, `rdpsnd::SndServer`, `rpce`,
  `ndr`, `tsgu_rpc`, `rdgudp`, the FSCTL and notify decoders, with its knobs and findings.
- `robustness-5.md`: the sweep of the server channel host and the later server drivers (`tests/robustness_5.rs`):
  `server_channel_host`, the `server_session` features and the client `Session`'s compression and `SHOW_PROTOCOL` paths,
  `camera_server`, `rdpeai_server`, `rdpegt_server`, `rdpev_server`, `rdpevor_server`, `rdpepnp_server`, `rdpexps_server`,
  `scard_server`, `rdpepc_server`, `rdpesp_server`, `rdpdr` with devices attached, `rail::LocalWindows` and the window table,
  with its knobs and findings.
- `robustness-6.md`: the sweep of the server's multitransport initiation, connect-time hold, heartbeat, `TunnelServer` and
  RDP 6.1 sender, and of the client `Session`'s compressed slow-path and fast-path readers (`tests/robustness_6.rs`), with
  its knobs and findings.
- `robustness-7.md`: the hostile-input sweep and the mutation audit of the code the live-server stretch changed (`tests/robustness_7.rs`, `tests/audit_live.rs`, `tests/second_reader_15.rs`), with its knobs, findings and equivalent mutants.
- `screen.md`: screen assembly from session events: canvas, pointer store, dirty rectangle and the unsupported count (`screen`).
- `second-reader.md`: the second independent reading of derived vectors and constants (`tests/second_reader*.rs`).
- `security.md`: Standard RDP Security: certificates, RSA, RC4, MACs, DES and Triple DES, the FIPS packet path (`security`).
- `server-channel-host.md`: the `ServerChannelHost` that attaches the server drivers to the static channels of a `ServerSession`, its adapters and the follow-ups it records (`server_channel_host`).
- `server-session.md`: the sans-I/O server `ServerSession`: the connection sequence from the server side, the readings chosen and what stays unverified (`server_session`).
- `session.md`: the sans-I/O client `Session` and its stream handling (`session`).
- `share.md`: share headers, Demand and Confirm Active and finalization (`share`).
- `spnego.md`: SPNEGO-wrapped NTLM tokens (`spnego`, `CredSsp::with_spnego`).
- `touch.md`: the MS-RDPEI touch and pen extension and the contact tracker (`touch`).
- `update.md`: update PDU bodies and error info codes (`update`).
- `usb.md`: MS-RDPEUSB device channel messages (`usb`).
- `udp.md`: the RDP-UDP and RDP-UDP2 transports (MS-RDPEUDP, MS-RDPEUDP2), the datagram hand-off to the tunnel and the DVC manager (`udp`, `udp2`).
- `webauthn.md`: MS-RDPEWA WebAuthn redirection (`webauthn`).
- `x224.md`: TPKT, X.224 Connection Request and Confirm and the Data TPDU header (`x224`).
- `lab-runner.md`: the standalone lab runner `tools/labrun` (plain TCP, Standard RDP Security), how the owner runs it against a lab VM and what becomes a test vector.
- `rdpconnect.md`: the standalone connection tool `tools/rdpconnect` (X.224 negotiation, TLS by tlskit, CredSSP with NTLM, trust by fingerprint, trace and PNG), what its loopback proves and what no real server has confirmed.
- `rdpserve.md`: the standalone lab server `tools/rdpserve` (TLS 1.3 and 1.2 by tlskit's server roles, a generated or loaded certificate, CredSSP with NTLM, a test pattern by Bitmap Updates or EGFX, clipboard echo), what its loopback proves, the tlskit gaps found and what no real client has confirmed.
- `rdpvm-sspi.md`: the Windows SSPI wrapper of `tools/rdpvm` (`Negotiate` with the current user's credentials), what was read, what the loopback showed and the Hyper-V console SPN.
- `live-rdpvm.md`: `tools/rdpvm` against a Hyper-V VM console on TCP 2179 (basic and enhanced), the stages observed and what is not verified.
- `trace.md`: the redacted trace recorder for lab captures, its redaction rules and the lab procedure (`trace`).
- `tsgu.md`: the Remote Desktop Gateway HTTP transport packets and client (MS-TSGU, `tsgu`).
- `rpce.md`: connection-oriented RPC PDUs and client (MS-RPCE, `rpce`) and the NDR primitives (`ndr`); C706 is not in the store.
- `tsgu_rpc.md`: the Remote Desktop Gateway RPC transport, the `TSG_PACKET` family and `TsProxyClient` (MS-TSGU, `tsgu_rpc`).
- `rdgudp.md`: the Remote Desktop Gateway UDP transport packets and client (MS-TSGU 2.2.11, `rdgudp`); DTLS is the caller's.
- `tunnel.md`: the MS-RDPEMT tunnel PDUs and the auto-detect answers inside them, and the tunnel parts of the DVC manager (`tunnel`, `dvc_manager`).
- `x509.md`: X.509 server certificate chains for Standard RDP Security (`x509`).

- `kerberos-live.md`: the Kerberos CredSSP client against a real Windows KDC and acceptor (2026-12-05).
- `live-devices.md`: the printer, smart card, serial and parallel port and Plug and Play drivers against Windows Server 2025.
- `live-gateway.md`: the RD Gateway against a live Windows Server 2025 (`rdgprobe`, `rpcprobe`, 2026-12-06).
- `live-hvsocket.md`: RDP to a Windows guest over a Hyper-V socket (ROADMAP rung 0, D4); no Hyper-V socket service of the guest carried RDP.
- `live-reconnect.md`: automatic reconnection (`rdpconnect --reconnect`) against a real Windows server.
- `live-server.md`: the server side (`rdpserve`, `ServerSession`) against the real Windows client engine `mstscax.dll`.
- `live-udp.md`: the RDP-UDP reliable transport (`rdpconnect --multitransport`) against a real Windows server.
- `ok-row-audit-2026-12-16.md`: a mutation audit of 30 `[ok]` rows: does the test a row names fail when the behaviour breaks.

`provenance` and `error` have no notes file.

## Adding a module

1. **Placeholder commit.** Add `src/<name>.rs` holding only a `//!` line saying it is a placeholder, and the
   `pub mod <name>;` line in `src/lib.rs` (alphabetical), in a commit of their own so parallel work does not collide
   on the declaration.
2. **Matrix row.** Add a `ROADMAP.md` row in the `Status | Obligation | Anchor | Test` grammar, `[open]` until the
   test it names exists and would fail if the behaviour regressed.
3. **Ignored stub tests.** Add `tests/<name>.rs` with an `#[ignore]` stub for each unbuilt row. Fill the stubs in; never
   delete them.
4. **Notes file.** Write `docs/notes/<name>.md` with a table of what was read and what was not (`Source | Status |
   Facts confirmed`, status `read` or `not read`), the decisions taken and the open points. Cite sections, do not copy
   specification text.
5. **Sources entry.** Add the documents and sections to `docs/sources.md` in the same change, read through
   `primarysource` (or the pinned PDF under `D:\reference` when the tool does not know the document, saying so).
6. **Crate docs.** Add the module to the layers and the module map in `src/lib.rs`, and to the table above.
7. **Gates.** Run the commands in `AGENTS.md`; the doctests and `cargo doc` with `-D warnings` must pass.

A `//!` comment at the top of the module names the layouts it implements by section, what it refuses and where the
vectors come from.
