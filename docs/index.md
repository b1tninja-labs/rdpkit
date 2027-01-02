# Module index

Every public module of the crate (the `pub mod` lines of `src/lib.rs`), one line each. The crate is `no_std` with `alloc`;
for how to drive the modules see [`guide.md`](guide.md), for what is built and what is open see
[`../ROADMAP.md`](../ROADMAP.md), for the layering see the crate docs (`cargo doc --open`) and [`layout.md`](layout.md).

This table is written by hand from the module docs and counted from the matrix; keep it in step when a module or a matrix
row is added (a throwaway script that checks every module appears and every link resolves is described at the end).

Module count re-measured 2026-12-19 at `86e2796`: 86 `pub mod` lines in `src/lib.rs`, 86 rows below (none missing, none twice). The Status
and Rows cells were last recomputed from `ROADMAP.md` on 2026-12-05 at `1400d0b`; they were not recomputed on 2026-12-19.

**Role.** `client`: the end that connects. `server`: the end that accepts, for lab servers and test peers. `both`: wire
layouts or a codec that either end uses (decoder and encoder). `support`: not a protocol role.

**Specification.** The documents the module's own docs name (MS-* are Microsoft Open Specifications, RFC and ITU-T as
written). Sections are in the module docs and in `notes/`; none is repeated here.

**Status.** Counted from the `ROADMAP.md` rows (`[ok]` / `[open]`) that name the module's source file `src/<module>.rs` in
their Anchor or Test cell, or whose Test cell is a test path of the module (`module::name`) (a row that names several modules counts for each). `built`: at least one `[ok]` row and no `[open]`
row. `partly`: both. `open`: no `[ok]` row. "Partly" is mostly "no live-peer check yet": the `[open]` rows of the driver
modules are almost all "against a real peer". The column is a count of rows, not a statement about live evidence: a `built` module may be one that only
this crate's own peer has exercised, and the live runs of 2026-12-05 covered the client side against one Windows Server 2025 only
(`README.md`, "What has been checked against a real server"; `live-testing.md`). **Rows** is `ok / open`.

| Module | What it is | Specification | Role | Status | Rows | Notes |
|---|---|---|---|---|---|---|
| [`bulk`](../src/bulk.rs) | Bulk compression: RDP 8.0 decompressor, MPPC and NCRUSH and RDP 6.1 codecs with compressors | MS-RDPEGFX; MS-RDPBCGR; MS-RDPEGDI | both | partly | 11 / 1 | [`bulk.md`](notes/bulk.md) |
| [`camera`](../src/camera.rs) | Video capture device redirection: PDUs and client driver over `dvc_manager` | MS-RDPECAM | client | partly | 4 / 1 | [`camera.md`](notes/camera.md) |
| [`caps`](../src/caps.rs) | Capability sets: generic framing and the typed sets | MS-RDPBCGR | both | built | 3 / 0 | [`caps.md`](notes/caps.md) |
| [`channel`](../src/channel.rs) | Static virtual channel framing: Channel PDU Header, chunking, reassembly | MS-RDPBCGR | both | built | 2 / 0 | [`dvc.md`](notes/dvc.md) |
| [`channel_host`](../src/channel_host.rs) | Routes static channel traffic between a `Session` and attached channel drivers | MS-RDPBCGR | client | built | 4 / 0 | [`channel-host.md`](notes/channel-host.md) |
| [`clearcodec`](../src/clearcodec.rs) | ClearCodec bitmap decoder and encoder | MS-RDPEGFX | both | partly | 2 / 1 | [`clearcodec.md`](notes/clearcodec.md) |
| [`clip`](../src/clip.rs) | Clipboard channel PDUs, including lock and file contents | MS-RDPECLIP | both | built | 3 / 0 | [`clip.md`](notes/clip.md) |
| [`clip_session`](../src/clip_session.rs) | Clipboard channel state machine, both roles | MS-RDPECLIP | both | built | 7 / 0 | [`clip-session.md`](notes/clip-session.md) |
| [`credssp`](../src/credssp.rs) | CredSSP `TSRequest` and the NTLM client, optional SPNEGO and Kerberos mechanisms | MS-CSSP; MS-NLMP | client | partly | 8 / 2 | [`credssp.md`](notes/credssp.md) |
| [`credssp_server`](../src/credssp_server.rs) | CredSSP server side: NTLM, SPNEGO with fallback, Kerberos AP-REQ acceptance | MS-CSSP; MS-NLMP; MS-SPNG; MS-KILE | server | built | 2 / 0 | [`credssp-server.md`](notes/credssp-server.md) |
| [`disp`](../src/disp.rs) | Display control channel PDUs: capabilities and monitor layout | MS-RDPEDISP | both | built | 1 / 0 | [`disp.md`](notes/disp.md) |
| [`display`](../src/display.rs) | Bitmap Update, `Framebuffer`, RLE and planar painting | MS-RDPBCGR; MS-RDPEGDI | both | partly | 6 / 1 | [`display.md`](notes/display.md) |
| [`dvc`](../src/dvc.rs) | Dynamic virtual channel PDUs and their fragmentation | MS-RDPEDYC | both | built | 3 / 0 | [`dvc.md`](notes/dvc.md) |
| [`dvc_manager`](../src/dvc_manager.rs) | `drdynvc` client manager: capabilities, channel handlers, soft-sync, compressed data | MS-RDPEDYC | client | built | 8 / 0 | [`dvc.md`](notes/dvc.md) |
| [`dvc_server`](../src/dvc_server.rs) | `drdynvc` server manager: capabilities, create, data, close, soft-sync | MS-RDPEDYC | server | partly | 5 / 1 | [`dvc-server.md`](notes/dvc-server.md) |
| [`avc420`](../src/avc420.rs) | AVC420 framing, the caller's H.264 decoder trait and the BT.709 step (no H.264 here) | MS-RDPEGFX | client | partly | 1 / 1 | [`avc420.md`](notes/avc420.md) |
| [`egfx`](../src/egfx.rs) | Graphics pipeline PDUs, capability sets and the segmented-data wrapper | MS-RDPEGFX | both | built | 2 / 0 | [`egfx.md`](notes/egfx.md) |
| [`egfx_client`](../src/egfx_client.rs) | Graphics pipeline client driver: surfaces, caches, painting, acknowledgements | MS-RDPEGFX | client | partly | 14 / 2 | [`egfx-client.md`](notes/egfx-client.md) |
| [`egfx_server`](../src/egfx_server.rs) | Graphics pipeline server driver: negotiation, surfaces, frames, accounting, cache import | MS-RDPEGFX | server | partly | 7 / 1 | [`egfx-server.md`](notes/egfx-server.md) |
| [`fastpath`](../src/fastpath.rs) | Fast-path input and output PDU headers, update framing, fragment reassembly | MS-RDPBCGR | both | built | 3 / 0 | [`fastpath.md`](notes/fastpath.md) |
| [`gcc`](../src/gcc.rs) | GCC Conference Create and the client and server data blocks (real PER) | ITU-T T.124; X.691; MS-RDPBCGR | both | built | 5 / 0 | [`gcc.md`](notes/gcc.md) |
| [`info`](../src/info.rs) | Security headers, Security Exchange, Client Info, licensing envelope and typed licence messages | MS-RDPBCGR; MS-RDPELE | both | built | 4 / 0 | [`info.md`](notes/info.md) |
| [`input`](../src/input.rs) | Slow-path and fast-path input events | MS-RDPBCGR | both | built | 2 / 0 | [`input.md`](notes/input.md) |
| [`kerberos`](../src/kerberos.rs) | Sans-I/O Kerberos 5 client: messages, keys, GSS tokens, `EncTicketPart` | RFC 4120; RFC 4121; RFC 3962; MS-KILE | client | built | 7 / 0 | [`kerberos.md`](notes/kerberos.md) |
| [`licensing_server`](../src/licensing_server.rs) | Licensing server state machine and the licensing key schedule and MAC | MS-RDPELE | server | partly | 4 / 1 | [`licensing-server.md`](notes/licensing-server.md) |
| [`mcs`](../src/mcs.rs) | MCS Connect-Initial and Connect-Response and the domain PDUs | ITU-T T.125; X.690; MS-RDPBCGR | both | built | 1 / 0 | [`mcs.md`](notes/mcs.md) |
| [`ndr`](../src/ndr.rs) | NDR 2.0 primitives shared by `tsgu_rpc` | MS-RPCE; C706 | both | built | 1 / 0 | [`rpce.md`](notes/rpce.md) |
| [`nscodec`](../src/nscodec.rs) | NSCodec bitmap decoder and encoder | MS-RDPNSC | both | partly | 2 / 1 | [`nscodec.md`](notes/nscodec.md) |
| [`orders`](../src/orders.rs) | Drawing orders: Orders Update framing, primary-order decoder and encoder, secondary and alternate secondary, client error PDUs | MS-RDPEGDI | both | built | 6 / 0 | [`orders.md`](notes/orders.md) |
| [`planar`](../src/planar.rs) | RDP 6.0 planar bitmap codec | MS-RDPEGDI | both | partly | 2 / 1 | [`planar.md`](notes/planar.md) |
| [`preconnect`](../src/preconnect.rs) | Pre-connection PDU (V1 and V2), before the X.224 Connection Request | MS-RDPEPS | client | built | 1 / 0 | [`preconnect.md`](notes/preconnect.md) |
| [`progressive`](../src/progressive.rs) | RemoteFX Progressive blocks, tile decoder, encoder and builders | MS-RDPEGFX | both | partly | 7 / 2 | [`progressive.md`](notes/progressive.md) |
| [`provenance`](../src/provenance.rs) | `Captured<T>`: screen data marked untrusted, never an instruction | this crate (`PLAN.md`) | support | built | 1 / 0 | [`display.md`](notes/display.md) |
| [`rail`](../src/rail.rs) | Remote Programs PDUs, windowing orders, capability sets and client state machine | MS-RDPERP | client | partly | 23 / 1 | [`rail.md`](notes/rail.md) |
| [`rail_server`](../src/rail_server.rs) | Remote Programs server state machine | MS-RDPERP | server | partly | 7 / 1 | [`rail.md`](notes/rail.md) |
| [`rdgudp`](../src/rdgudp.rs) | Remote Desktop Gateway UDP side channel packets and client (DTLS is the caller's) | MS-TSGU | client | partly | 3 / 1 | [`rdgudp.md`](notes/rdgudp.md) |
| [`rdpdr`](../src/rdpdr.rs) | Device redirection (`RDPDR`) PDUs, MS-FSCC information classes and the drive client with a backend trait | MS-RDPEFS; MS-FSCC; MS-RDPEPC | client | partly | 28 / 1 | [`rdpdr.md`](notes/rdpdr.md) |
| [`rdpdr_server`](../src/rdpdr_server.rs) | `RDPDR` server role: announce, capabilities, device list, I/O requests and completions | MS-RDPEFS | server | built | 6 / 0 | [`rdpdr.md`](notes/rdpdr.md) |
| [`rdpeai`](../src/rdpeai.rs) | Audio input redirection PDUs and client driver | MS-RDPEAI | client | partly | 2 / 1 | [`rdpeai.md`](notes/rdpeai.md) |
| [`rdpedc`](../src/rdpedc.rs) | Desktop composition alternate secondary orders and client surface model | MS-RDPEDC | client | partly | 3 / 1 | [`rdpedc.md`](notes/rdpedc.md) |
| [`rdpeeco`](../src/rdpeeco.rs) | Echo channel client: the `ECHO` dynamic channel, every request returned | MS-RDPEECO | client | partly | 1 / 1 | [`rdpeeco.md`](notes/rdpeeco.md) |
| [`rdpegt`](../src/rdpegt.rs) | Geometry tracking PDU and client mapping store | MS-RDPEGT | client | partly | 3 / 1 | [`rdpegt.md`](notes/rdpegt.md) |
| [`rdpepc`](../src/rdpepc.rs) | Printer redirection: device data, printer cache, print job client over `RDPDR` | MS-RDPEPC | client | partly | 6 / 1 | [`rdpepc.md`](notes/rdpepc.md) |
| [`rdpepnp`](../src/rdpepnp.rs) | Plug and Play device redirection PDUs and client driver | MS-RDPEPNP | client | partly | 7 / 1 | [`rdpepnp.md`](notes/rdpepnp.md) |
| [`rdpesp`](../src/rdpesp.rs) | Serial and parallel port redirection over `RDPDR` | MS-RDPESP | client | partly | 9 / 2 | [`rdpesp.md`](notes/rdpesp.md) |
| [`rdpev`](../src/rdpev.rs) | Video redirection on the `TSMF` channel: PDUs and client driver | MS-RDPEV | client | partly | 2 / 1 | [`rdpev.md`](notes/rdpev.md) |
| [`rdpevor`](../src/rdpevor.rs) | Video optimized remoting: control and data PDUs and client driver | MS-RDPEVOR | client | partly | 2 / 2 | [`rdpevor.md`](notes/rdpevor.md) |
| [`rdpexps`](../src/rdpexps.rs) | XPS print channels: Printer Ticket and Printer Driver interfaces and client | MS-RDPEXPS | client | partly | 8 / 1 | [`rdpexps.md`](notes/rdpexps.md) |
| [`rdpsnd`](../src/rdpsnd.rs) | Audio output channel (static and dynamic forms) PDUs and client state machine | MS-RDPEA | client | partly | 10 / 1 | [`rdpsnd.md`](notes/rdpsnd.md) |
| [`rdsaad`](../src/rdsaad.rs) | RDS AAD Auth (`PROTOCOL_RDSAAD`) JSON messages, assertion and client | MS-RDPBCGR | client | partly | 6 / 1 | [`rdsaad.md`](notes/rdsaad.md) |
| [`rdstls`](../src/rdstls.rs) | RDSTLS redirection credential PDUs and client | MS-RDPBCGR | client | partly | 5 / 1 | [`rdstls.md`](notes/rdstls.md) |
| [`redirect`](../src/redirect.rs) | Server Redirection, auto-detect, multitransport bootstrap, heartbeat, Deactivate All | MS-RDPBCGR | both | built | 3 / 0 | [`redirect.md`](notes/redirect.md) |
| [`rfx`](../src/rfx.rs) | RemoteFX framing, RLGR, inverse DWT, colour step, tile encoder and message builders | MS-RDPRFX | both | partly | 6 / 3 | [`rfx.md`](notes/rfx.md) |
| [`rpce`](../src/rpce.rs) | Connection-oriented RPC PDUs and a bind-and-call client | MS-RPCE; C706 | client | partly | 9 / 1 | [`rpce.md`](notes/rpce.md) |
| [`rpce_auth`](../src/rpce_auth.rs) | NTLM and Kerberos as security providers of an authenticated RPC bind | MS-RPCE; MS-NLMP; MS-KILE; RFC 4121 | client | partly | 6 / 1 | [`rpce.md`](notes/rpce.md) |
| [`scard`](../src/scard.rs) | Smart card redirection: NDR call and return structures and a client over a PC/SC backend trait | MS-RDPESC | client | partly | 12 / 1 | [`scard.md`](notes/scard.md) |
| [`screen`](../src/screen.rs) | `Screen`: assembles session events into a canvas, pointer store and dirty rectangle | this crate (reads MS-RDPBCGR, MS-RDPEGFX output) | client | built | 6 / 0 | [`screen.md`](notes/screen.md) |
| [`security`](../src/security.rs) | Standard RDP Security: certificate, RSA, RC4, MACs, Triple DES and the FIPS packet path | MS-RDPBCGR | both | partly | 3 / 1 | [`security.md`](notes/security.md) |
| [`server_session`](../src/server_session.rs) | Server connection driver: X.224 to the Active state, input, channels and output | MS-RDPBCGR | server | built | 28 / 0 | [`server-session.md`](notes/server-session.md) |
| [`session`](../src/session.rs) | Client connection driver: X.224 to the Active state, static channels, events | MS-RDPBCGR | client | built | 31 / 0 | [`session.md`](notes/session.md) |
| [`share`](../src/share.rs) | Share control and data headers, Demand and Confirm Active, finalization, Persistent Key List | MS-RDPBCGR | both | built | 3 / 0 | [`share.md`](notes/share.md) |
| [`spnego`](../src/spnego.rs) | SPNEGO tokens, strict DER, around NTLM and Kerberos | RFC 4178; MS-SPNG | both | built | 1 / 0 | [`spnego.md`](notes/spnego.md) |
| [`touch`](../src/touch.rs) | Touch and pen input channel PDUs and contact tracker | MS-RDPEI | both | built | 2 / 0 | [`touch.md`](notes/touch.md) |
| [`trace`](../src/trace.rs) | Redacted structural capture of a `Session` run for lab use | this crate | client | built | 1 / 0 | [`trace.md`](notes/trace.md) |
| [`tsgu`](../src/tsgu.rs) | Remote Desktop Gateway HTTP transport packets and client | MS-TSGU | client | partly | 8 / 2 | [`tsgu.md`](notes/tsgu.md) |
| [`tsgu_rpc`](../src/tsgu_rpc.rs) | Remote Desktop Gateway RPC transport: `TsProxy*` calls and client | MS-TSGU; MS-RPCE | client | partly | 3 / 1 | [`tsgu_rpc.md`](notes/tsgu_rpc.md) |
| [`tunnel`](../src/tunnel.rs) | Multitransport tunnel PDUs and the auto-detect answers inside them | MS-RDPEMT; MS-RDPBCGR | both | partly | 5 / 1 | [`tunnel.md`](notes/tunnel.md) |
| [`udp`](../src/udp.rs) | RDP-UDP datagrams, handshake and version 1 and 2 data transfer | MS-RDPEUDP | both | partly | 11 / 3 | [`udp.md`](notes/udp.md) |
| [`udp2`](../src/udp2.rs) | RDP-UDP2 version 3 data transfer | MS-RDPEUDP2 | both | partly | 7 / 3 | [`udp.md`](notes/udp.md) |
| [`udp2cc`](../src/udp2cc.rs) | Delay-based congestion window for the RDP-UDP2 sender (a chosen reading, opt-in) | MS-RDPEUDP2; MS-RDPEUDP | both | partly | 1 / 1 | [`udp.md`](notes/udp.md) |
| [`update`](../src/update.rs) | Update PDU bodies: pointer, error info, keyboard, monitor layout, surface commands | MS-RDPBCGR; MS-RDPEGDI | both | built | 2 / 0 | [`update.md`](notes/update.md) |
| [`update_server`](../src/update_server.rs) | Server update encoders: bitmap, pointer, surface commands, slow-path and fast-path builders | MS-RDPBCGR | server | partly | 15 / 2 | [`update-server.md`](notes/update-server.md) |
| [`usb`](../src/usb.rs) | USB redirection channel messages | MS-RDPEUSB | client | partly | 2 / 1 | [`usb.md`](notes/usb.md) |
| [`webauthn`](../src/webauthn.rs) | WebAuthn redirection request and response messages | MS-RDPEWA | client | built | 1 / 0 | [`webauthn.md`](notes/webauthn.md) |
| [`x224`](../src/x224.rs) | TPKT and X.224 Connection Request and Confirm, Data TPDU header | ITU-T T.123; X.224; MS-RDPBCGR | both | built | 4 / 0 | [`x224.md`](notes/x224.md) |
| [`x509`](../src/x509.rs) | X.509 server certificate chains for Standard RDP Security | MS-RDPBCGR; RFC 5280; X.509 | client | built | 1 / 0 | [`x509.md`](notes/x509.md) |
| [`server_channel_host`](../src/server_channel_host.rs) | Server-side host: routes `ServerSession` static channels to the server drivers and hosts the DVC server manager | (behaviour over the drivers) | server | built | 6 / 0 | [`server-channel-host.md`](notes/server-channel-host.md) |
| [`camera_server`](../src/camera_server.rs) | Video capture device redirection, server side | MS-RDPECAM | server | partly | 4 / 1 | [`camera-server.md`](notes/camera-server.md) |
| [`rdpeai_server`](../src/rdpeai_server.rs) | Audio input redirection, server side | MS-RDPEAI | server | partly | 3 / 1 | [`rdpeai-server.md`](notes/rdpeai-server.md) |
| [`rdpegt_server`](../src/rdpegt_server.rs) | Geometry tracking, server side: packet builders and a tracked-window model | MS-RDPEGT | server | partly | 3 / 1 | [`rdpegt-server.md`](notes/rdpegt-server.md) |
| [`rdpev_server`](../src/rdpev_server.rs) | Video redirection (TSMF), server side | MS-RDPEV | server | partly | 4 / 1 | [`rdpev-server.md`](notes/rdpev-server.md) |
| [`rdpevor_server`](../src/rdpevor_server.rs) | Video optimized remoting, server side: packetising samples | MS-RDPEVOR | server | partly | 3 / 1 | [`rdpevor-server.md`](notes/rdpevor-server.md) |
| [`scard_server`](../src/scard_server.rs) | Smart card redirection, server side: typed calls and the matching returns | MS-RDPESC | server | partly | 5 / 1 | [`scard-server.md`](notes/scard-server.md) |
| [`rdpepc_server`](../src/rdpepc_server.rs) | Printer redirection, server side | MS-RDPEPC | server | partly | 4 / 1 | [`rdpepc-server.md`](notes/rdpepc-server.md) |
| [`rdpesp_server`](../src/rdpesp_server.rs) | Serial and parallel port redirection, server side | MS-RDPESP | server | partly | 3 / 2 | [`rdpesp-server.md`](notes/rdpesp-server.md) |
| [`rdpepnp_server`](../src/rdpepnp_server.rs) | Plug and Play device redirection, server side | MS-RDPEPNP | server | partly | 3 / 1 | [`rdpepnp-server.md`](notes/rdpepnp-server.md) |
| [`rdpexps_server`](../src/rdpexps_server.rs) | XPS print channels, server side | MS-RDPEXPS | server | partly | 2 / 1 | [`rdpexps-server.md`](notes/rdpexps-server.md) |

`error` is a private module; its `Error` type is re-exported as `rdpkit::Error`. It has no row and no notes file.

Matrix rows that name no module by that rule (2 `[ok]` and 7 `[open]` at 2026-12-05: the crate-wide robustness sweep, the
no-credential rule, the Hyper-V transport, the real-server capture and similar) are not in the Rows column. Totals over the
whole matrix at 2026-12-19, `86e2796`: 410 `[ok]` and 71 `[open]` rows, 481 in all (`grep -c '^| \[ok\]' ROADMAP.md` and
`grep -c '^| \[open\]' ROADMAP.md`). The per-module counts add up to more than the total because a row that names several modules counts for each.

## Not modules

| What | Where |
|---|---|
| Lab runs over plain TCP with Standard RDP Security | `rdpconnect --security rdp`, [`notes/lab-runner.md`](notes/lab-runner.md) |
| Connection tool, TLS and CredSSP | `tools/rdpconnect`, [`notes/rdpconnect.md`](notes/rdpconnect.md) |
| Lab server on `ServerSession` | `tools/rdpserve`, [`notes/rdpserve.md`](notes/rdpserve.md) |
| Native Windows window around `rdpconnect`'s session; the client in a browser | `tools/rdpwin` (its `README.md`), `tools/rdpweb` (its `README.md`) |
| Running against a Windows server: the lab, a flag per scenario, specification text against the observed server, what was not tested | [`live-testing.md`](live-testing.md) |
| Publishing to crates.io with Trusted Publishing: the one-time setup, a release by tag, the family order | [`publishing.md`](publishing.md) |
| Status by layer, the caveats and the 2026-12-02 review (moved out of the README for crates.io) | [`status.md`](status.md) |
| Offline examples (`cargo run --example <name>`), run by `tests/examples_smoke.rs` | `examples/` ([`../README.md`](../README.md)) |
| Release history | [`../CHANGELOG.md`](../CHANGELOG.md) |
| The live findings by commit, 2026-12-05 | [`history.md`](history.md) |
| Per-run live notes | [`notes/live-nla.md`](notes/live-nla.md), [`notes/live-dvc.md`](notes/live-dvc.md), [`notes/live-dvc2.md`](notes/live-dvc2.md), [`notes/live-input.md`](notes/live-input.md), [`notes/live-channels.md`](notes/live-channels.md), [`notes/live-std-security.md`](notes/live-std-security.md), [`notes/live-pixels.md`](notes/live-pixels.md), [`notes/live-rail.md`](notes/live-rail.md), [`notes/live-rdpvm.md`](notes/live-rdpvm.md), [`notes/live-devices.md`](notes/live-devices.md), [`notes/live-reconnect.md`](notes/live-reconnect.md), [`notes/live-udp.md`](notes/live-udp.md), [`notes/live-server.md`](notes/live-server.md), [`notes/live-gateway.md`](notes/live-gateway.md), [`notes/live-hvsocket.md`](notes/live-hvsocket.md), [`notes/kerberos-live.md`](notes/kerberos-live.md) |
| Hyper-V VM console host side (Windows) and its C ABI DLL | `tools/rdpvm`, [`notes/rdpvm-sspi.md`](notes/rdpvm-sspi.md), `tools/rdpvm-ffi/include/rdpvm.h` |
| Scripts that reproduce embedded tables and vectors | `tools/provenance/` (see its `README.md`) |
| Test-only counting allocator | `testsupport/alloc_counter` ([`layout.md`](layout.md)) |
| Specification spine and where each document was read | [`sources.md`](sources.md) |
| Research and review notes that belong to no one module | [`notes/native-stack-plan.md`](notes/native-stack-plan.md), [`notes/hyperv-transport.md`](notes/hyperv-transport.md), [`notes/review-2026-12-02.md`](notes/review-2026-12-02.md), [`notes/second-reader.md`](notes/second-reader.md), [`notes/coverage-audit-2026-12-03.md`](notes/coverage-audit-2026-12-03.md), [`notes/kerberos-interop.md`](notes/kerberos-interop.md), [`notes/ok-row-audit-2026-12-16.md`](notes/ok-row-audit-2026-12-16.md) |

## Checking this page

The check is a throwaway script kept outside the repository: it reads `pub mod` names from `src/lib.rs`, fails if a module is
missing from the table or listed twice or not in `lib.rs`, resolves every relative link in this file and in `guide.md`
against the file system, and recomputes the Rows column from `ROADMAP.md`. Rerun it after a module or row is added; a table
that is not checked drifts.
