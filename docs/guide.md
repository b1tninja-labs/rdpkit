# Using rdpkit

A guide for someone who has not read the code. It says how the crate is meant to be driven, then walks through the
common flows with snippets. Every snippet names the test or tool source it was taken from, so it can be checked and
kept in step: where a snippet is a simplification (the tests `unwrap`, these use `?`) it says "adapted from". Where a
flow is assembled from two tests and is not itself a test, it says so.

What is built and what is not is decided by [`ROADMAP.md`](../ROADMAP.md), not by this page. Every module, its
specification, its role and its status is in [`index.md`](index.md). **The client side has been run against one real Windows server** (Windows Server 2025, through
`tools/rdpconnect`, 2026-12-04 and 2026-12-05; [`live-testing.md`](live-testing.md)); **the server side has met a real Windows client once, the client engine `mstscax.dll` in a lab guest**
([`notes/live-server.md`](notes/live-server.md), 2026-12-05), and every end-to-end flow below that is a test runs the crate's own client against the crate's own server (`README.md`, "Against a
real Windows server" and "Caveats"). A passing test means the code agrees with our reading of the specifications.

## 1. The sans-I/O model in one page

`rdpkit` owns no socket, timer, thread, random source or TLS. Every driver is a state machine with the same shape:

| You do | The driver does |
|---|---|
| `feed(&octets)` whatever the transport delivered, in any split (one octet, several PDUs, a PDU cut anywhere) | reassembles TPKT frames and advances its state |
| `poll_transmit()` until `None`, and write each item to the transport | hands back the octets it wants sent |
| `poll_event()` until `None` | hands back what happened: a state change, a decoded update, a channel message |
| call the `*_done` or `provide_*` method when you finished a step it cannot do | continues from there |

The things the caller owns, and the method that takes each:

- **Sockets.** The caller moves octets. The crate has no `Read` or `Write`.
- **TLS (and DTLS).** A server that selects `PROTOCOL_SSL`, `PROTOCOL_HYBRID` or `PROTOCOL_HYBRID_EX` makes the driver
  stop in `State::AwaitSecurityUpgrade` (`ServerState::AwaitSecurityUpgrade` on the server). The caller runs the
  handshake on the same stream, then calls `Session::security_upgrade_done()`. After that the driver's octets travel
  inside the TLS stream. For CredSSP the caller runs `credssp::CredSsp` over the decrypted stream (`tools/rdpconnect/src/nla.rs`
  is the worked example) before calling `security_upgrade_done()`.
- **Time.** No driver reads a clock. Where one needs the time the caller passes it: `Session::set_time_ms(now_ms)`,
  the `now_ms` of `ChannelHost::handle_event`, the RAIL `poll(now_ms)`.
- **Randomness.** Standard RDP Security needs a 32-octet client random, supplied with `Session::provide_client_random`
  (or `provide_client_random_wiping`). The server random lives in `server_session::StandardSecurity`. The crate never
  generates one.
- **Credentials.** They arrive per connection from the caller, are redacted in `Debug`, `Display` and errors, and are
  never read from the environment by the library. The tools read them from the environment (section 9).

Errors are `rdpkit::Error` (`Truncated`, `Invalid`, `Unsupported`, `TooLong`), carry static names and never input data. A
malformed input is an error, never a panic.

**Where `tlskit` and the portfolio fit.** `tlskit` (`D:\code\tlskit`) is the portfolio's native sans-I/O TLS 1.2 and 1.3
library. It is not a dependency of the crate: the core stays `no_std`, dependency-free and `unsafe`-free. Only the
standalone tools in `tools/` depend on it, by path (section 9). `berkit` and `x509read` are its DER siblings. The plan for
what a real server also needs (DTLS, H.264) is `docs/notes/native-stack-plan.md`.

The loop every example below shares is the pump of `tests/server_session.rs` (`Pair::run`); a real caller replaces the
two `feed` calls with socket reads and writes:

```rust
// adapted from tests/server_session.rs, `Pair::run`
loop {
    let mut moved = false;
    while let Some(p) = client.poll_transmit() {
        moved = true;
        server.feed(&p)?;
    }
    while let Some(p) = server.poll_transmit() {
        moved = true;
        client.feed(&p)?;
    }
    if !moved { break; }
}
```

## 2. A client connection to Active (`session::Session`)

The inputs are a `Config` (the X.224 Connection Request, the MCS Connect Initial with its GCC blocks, optional capability
sets, the source descriptor) and a Client Info packet. `tools/rdpconnect/src/driver.rs` builds a complete `Config` in
`connect_initial` and `config`, and the session in `new_session`; `tests/server_session.rs` (`client_config`) builds one
from the MS-RDPBCGR 4.1.3 dump.

```rust
// adapted from tools/rdpconnect/src/driver.rs (`config`, `new_session`) and tests/server_session.rs (`Pair::with`)
use rdpkit::info::Password;
use rdpkit::session::{client_info, Config, SecurityPolicy, Session, State, Event};
use rdpkit::x224::{ConnectionRequest, NegReq};
use rdpkit::server_session::{PROTOCOL_HYBRID, PROTOCOL_SSL};   // the protocol flag constants live here

let config = Config {
    connection_request: ConnectionRequest {
        src_ref: 0,
        routing: Vec::new(),               // a cookie would put the user name on the wire before TLS
        neg_req: Some(NegReq { flags: 0, requested_protocols: PROTOCOL_SSL | PROTOCOL_HYBRID }),
        correlation_id: None,
    },
    connect_initial,                       // driver::connect_initial(width, height) in rdpconnect
    capabilities: Vec::new(),              // empty: the library's default bitmap-only profile
    source_descriptor: b"MYCLIENT\0".to_vec(),
};
let mut session = Session::new(config)?;
session.set_security_policy(SecurityPolicy {
    require_encryption: true,
    allow_weak_keys: false,
    require_requested_protocol: true,
})?;
session.set_client_info(client_info("DOMAIN", "alice", Password::new(password)))?;

loop {
    session.set_time_ms(now_ms());
    while let Some(octets) = session.poll_transmit() {
        socket.write_all(&octets)?;
    }
    while let Some(event) = session.poll_event() {
        match event {
            Event::Bitmap(body) => { /* a Bitmap Update body; screen::Screen applies it */ }
            Event::Active => { /* the connection is finalized */ }
            _ => {}
        }
    }
    if session.state() == State::AwaitSecurityUpgrade {
        run_tls_and_credssp(&mut socket)?;       // yours (tlskit, section 9)
        session.security_upgrade_done()?;
        continue;
    }
    let n = socket.read(&mut buf)?;
    session.feed(&buf[..n])?;
}
```

Notes that come from the tests, not from this page's imagination:

- `Session::feed` gives the same states and events for the same stream however it is split (`tests/server_session.rs`,
  `the_connection_is_the_same_whatever_the_split_of_the_stream`).
- A server that selects Standard RDP Security (`PROTOCOL_RDP`) puts the session in `State::AwaitClientRandom` after the
  channel joins; call `provide_client_random` then (`tests/session_flow.rs`, the Standard Security tests; `tools/labrun`).
- To see the picture, pass each `Event` to a `screen::Screen` (`Screen::on_event`): it keeps a 32 bpp canvas, a pointer store
  and a dirty rectangle, and counts what it could not draw (`tools/rdpconnect/src/driver.rs`, `drain_events`;
  `docs/notes/screen.md`). Its output is wrapped in `provenance::Captured<T>`: data from the guest, never an instruction.
- A lab run records a redacted `trace::Trace` beside the session (`docs/notes/trace.md`).

## 3. The server side (`server_session::ServerSession`)

`ServerSession` mirrors `Session`: it consumes the octets a client sent, produces the octets to send back, runs the basic
connection sequence to Active, then delivers the client's input and channel data and queues the server's output. It is for
test peers and lab tools; the plan records that a production server is a non-goal (`PLAN.md`, "Non-goals"). The tests drive
it against the crate's own client:

```rust
// adapted from tests/server_session.rs (`Pair::with`, `through_security_upgrade`,
// `tls_connection_reaches_active_and_delivers_the_client_info`)
use rdpkit::server_session::{ServerConfig, ServerEvent, ServerSession, ServerState, PROTOCOL_SSL};

let mut server = ServerSession::new(ServerConfig::default())?;  // SSL | HYBRID | HYBRID_EX, no Standard Security
// ... pump octets as in section 1 until both ends report the Connection Confirm ...
assert_eq!(server.state(), ServerState::AwaitSecurityUpgrade);
// the caller runs TLS on the stream, then:
server.security_upgrade_done()?;
// ... pump again ...
assert_eq!(server.state(), ServerState::Active);

while let Some(event) = server.poll_event() {
    match event {
        ServerEvent::ClientInfo(info) => { /* info.user_name, info.domain, info.password.expose() */ }
        ServerEvent::SlowPathInput(_) | ServerEvent::FastPathInput(_) => { /* the client's keys and mouse */ }
        ServerEvent::ChannelData { channel_id, name, data } => { /* a whole static channel message */ }
        ServerEvent::Active => {}
        _ => {}
    }
}
server.send_channel("cliprdr", &message)?;      // chunked with the Channel PDU Header
```

What the server config decides (`ServerConfig`): which external protocols it will run (`enhanced_protocols`), whether it
answers `PROTOCOL_RDP` and with what `StandardSecurity` (certificate, key, `server_random`), the first channel id, the
message channel, multitransport, whether the Channel Join exchange may be skipped, the capability sets of the Demand
Active. Licensing is a policy trait (`LicensingPolicy`, default `ValidClientLicensing`); `licensing_server::LicensingServer`
is the full MS-RDPELE state machine. For CredSSP, build a `credssp_server::CredSspServer` over a caller-supplied
`NTOWFv2` lookup and give it to `ServerSession::attach_credssp`, then pass each client `TSRequest` to `credssp_receive`
(`tests/server_session.rs` imports `CredSspServer`, `CredSspServerConfig`, `CredentialLookup`, `NtlmServerConfig`; the
CredSSP tests are in `tests/credssp_server.rs`).

The server's reading of each MS-RDPBCGR step and what stays unverified is `docs/notes/server-session.md`.

## 4. Static channels and the channel host

A static virtual channel is requested in the Client Network Data, granted by the server with an MCS channel id, and carries
whole messages cut into chunks with a Channel PDU Header. The session does the chunking and reassembly
(`Session::send_channel(name, &message)`, `Event::ChannelData`; `tests/session_channels.rs`,
`send_channel_chunks_by_name_and_reassembles_what_the_server_sends`). Request channels with
`Session::set_static_channels(&[("rdpdr", options), ...])` before the Connect Initial goes out.

The channel drivers (`rdpsnd`, `rdpdr`, `rail`, `clip_session`, `dvc_manager`) are state machines over whole messages and
know nothing of the connection. `channel_host::ChannelHost` attaches them to the channels a `Session` requests and routes the
traffic both ways:

```rust
// adapted from tests/session_channels.rs (`host_of_three`, `H::settle`, `H::pump`,
// `two_static_channels_and_a_dynamic_channel_run_end_to_end_through_the_host`)
use rdpkit::channel_host::{ChannelHost, ClipChannel, DvcChannel, SndChannel};

let mut host = ChannelHost::new();
host.attach("RDPSND", Box::new(snd_client()))?;     // SndChannel::new(SndClient::new(rdpsnd::Policy { .. })?)
host.attach("CLIPRDR", Box::new(clip_client()))?;   // ClipChannel::new(ClipSession::new(Role::Client, policy)?)
host.attach("drdynvc", Box::new(dvc_client()))?;    // DvcChannel::new(DvcManager::new(DvcLimits::default()))
host.configure(&mut session)?;                      // the CS_NET request, and raw `drdynvc` hand-out

// in the event loop, before your own handling:
while let Some(event) = session.poll_event() {
    let consumed = host.handle_event(&mut session, now_ms, &event)?;
    if !consumed { /* an event the host does not handle: yours */ }
}
host.pump(&mut session)?;      // send what a driver queued locally (a copy, a RAIL execute)
```

Reach a driver with `host.endpoint_mut::<ClipChannel>("CLIPRDR")` to act locally and `take_events()` on the adapter to read
what it saw. Limits, stated by the module: a driver error is returned and the host does nothing else; tunnel traffic of the
DVC manager is handed back by `DvcChannel::take_tunnel_outbound` for the caller's tunnel; `docs/notes/channel-host.md`.

**Server side.** `server_channel_host::ServerChannelHost` is the server counterpart of `ChannelHost`: attach the server
drivers (`ClipServerChannel`, `SndServerChannel`, `DriveServerChannel`, `RailServerChannel`, `DvcServerChannel` hosting
`dvc_server` and `egfx_server`), feed it the `ServerEvent`s of a `ServerSession`, and pump its output back through
`ServerSession::send_channel`; an endpoint starts only when the channels are connected and the session is Active
(`tests/server_channel_host.rs`, `docs/notes/server-channel-host.md`). A driver can also be driven by hand, the way
`tests/server_session.rs` and each driver's own test file do it: take `ServerEvent::ChannelData { name, data }`, give `data`
to the driver and send what it returns with `ServerSession::send_channel(name, &out)`.

## 5. A dynamic channel and the EGFX client

Dynamic virtual channels ride on the `drdynvc` static channel. `dvc_manager::DvcManager` is the client end: it answers the
capabilities request, routes a Create Request by channel name to a registered `DvcHandler`, fragments and reassembles data and
handles soft-sync and compressed data. A handler is three methods:

```rust
// from tests/session_channels.rs, the `Reverse` handler
use rdpkit::dvc_manager::{DvcHandler, DvcLimits, DvcManager};

struct Reverse;
impl DvcHandler for Reverse {
    fn open(&mut self, _channel_id: u32, _priority: u8) -> bool { true }
    fn message(&mut self, _channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        let mut v = data.to_vec();
        v.reverse();
        vec![v]                                  // replies, each sent on this channel
    }
    fn closed(&mut self, _channel_id: u32) {}
}
let mut manager = DvcManager::new(DvcLimits::default());
manager.register(b"testdvc", Box::new(Reverse))?;
```

The graphics pipeline client is a handler that shares its state with a handle you keep, because a registered handler cannot be
reached again through the manager:

```rust
// adapted from tests/egfx_client.rs (`config`, `rig`) and tests/session_channels.rs (`dvc_client`);
// the two are not combined in one test
use rdpkit::egfx::{self, CapSet, CAPS_FLAG_SMALL_CACHE};
use rdpkit::egfx_client::{EgfxClient, EgfxConfig};

let cfg = EgfxConfig::new(vec![CapSet::V81(CAPS_FLAG_SMALL_CACHE), CapSet::V10(0)])?;
let client = EgfxClient::new(cfg);
let mut manager = DvcManager::new(DvcLimits::default());
manager.register(egfx::CHANNEL_NAME, client.handler())?;
host.attach("drdynvc", Box::new(DvcChannel::new(manager)))?;   // section 4

// later, from the same `client` handle:
let frames = client.frames_decoded();
let damage = client.take_damage();          // OutputRect list: what changed in the output buffer
for ev in client.take_events() { /* Event::CapsConfirmed, Event::FrameAcknowledged, ... */ }
```

Without an `AVC420` decoder the driver advertises the sets you chose (with `EgfxConfig::new` AVC is never claimed: `AVC_DISABLED` is forced; `advertise_exactly` sends them as written), answers every frame with an
acknowledgement, paints solid fills, surface copies, the cache, uncompressed, planar, ClearCodec and RemoteFX Progressive payloads
into surfaces, and counts what it could not paint (AVC payloads are then an event, not pixels). `screen::Screen::apply_egfx_client`
turns its output into the same canvas as the Bitmap Update path. Its rules are `docs/notes/egfx-client.md`; the server
counterpart `egfx_server::EgfxServer` (surfaces, frames, acknowledgement accounting, cache import, optional bulk compression)
is `docs/notes/egfx-server.md`, and is tested against this client (`tests/egfx_server.rs`).

**AVC420.** The crate decodes no H.264. Implement `avc420::Avc420Decoder` (a byte stream in, borrowed 4:2:0 planes out) and
make the client with `EgfxClient::with_avc420_decoder(config, Box::new(decoder))`: it then offers version 8.1 with
`AVC420_ENABLED` instead of any version 10 set, converts the planes and writes the region rectangles of each command.
Never run against a server; `docs/notes/avc420.md` lists what is inferred.

## 6. The clipboard

`clip_session::ClipSession` is the MS-RDPECLIP state machine for either role: `Role::Client` or `Role::Server`. It takes whole
PDUs in (`receive`, or `receive_bytes` for the channel's octets) and returns an `Output { send, events }`. Wire it to the
channel host with `ClipChannel::new(session)` (section 4), or drive it directly as the tests do:

```rust
// adapted from tests/clip_session.rs (`connected`, `copy_and_paste_both_ways`)
use rdpkit::clip::{LongFormatName, CB_USE_LONG_FORMAT_NAMES};
use rdpkit::clip_session::{ClipSession, Event, Policy, Role};

let policy = Policy { general_flags: CB_USE_LONG_FORMAT_NAMES, ..Policy::default() };
let mut client = ClipSession::new(Role::Client, policy)?;
// initialization: the server's capabilities and Monitor Ready go in through `receive`,
// the client's answers come out in `Output::send`; the channel is active after Monitor Ready.

// copy on this side: announce the formats, then answer the peer's request for the data
let list = client.local_copy(&[LongFormatName { format_id: 13, name: String::new() }])?;
//   ...send `list`; later an Event::DataRequested { format_id: 13 } arrives...
let reply = client.respond_data(13, Some(b"hi".to_vec()))?;

// paste: ask for what the peer announced; the answer arrives as Event::Data { format_id, data }
let request = client.request_data(13)?;
```

Policy caps bound the format count, outstanding requests, locks and data sizes; clipboard bytes and file names are untrusted
and never interpreted as paths; the bytes never appear in `Debug` output (`tests/clip_session.rs`,
`debug_output_never_shows_clipboard_bytes`). `docs/notes/clip-session.md` lists which transitions the text states and which
this crate chose.

## 7. Drive redirection with a backend

`rdpdr::Session<B>` is the client of the `RDPDR` static channel (MS-RDPEFS). The crate performs no file I/O: you implement
`rdpdr::DriveBackend`, and the session calls it for every request that passed the path-traversal checks. A minimal backend
implements `open`, `close`, `read` and `write`; the methods with a default answer `STATUS_NOT_SUPPORTED`.

```rust
// adapted from tests/rdpdr.rs (`MemFs`, `spec`, `policy`) and tests/session_channels.rs
// (`device_redirection_answers_the_server_announce_through_the_host`)
use rdpkit::channel_host::DriveChannel;
use rdpkit::rdpdr::{self, DriveBackend, DriveSpec, NtStatus, OpenRequest};

struct MyFs { /* your files */ }
impl DriveBackend for MyFs {
    type Handle = MyHandle;
    fn open(&mut self, r: &OpenRequest) -> Result<MyHandle, NtStatus> {
        // r.path.to_backslash_string(), r.create_disposition, r.is_directory() ...
    }
    fn close(&mut self, h: MyHandle, delete: bool) -> Result<(), NtStatus> { /* ... */ }
    fn read(&mut self, h: &mut MyHandle, offset: u64, length: u32) -> Result<Vec<u8>, NtStatus> { /* ... */ }
    fn write(&mut self, h: &mut MyHandle, offset: rdpdr::WriteOffset, data: &[u8]) -> Result<u32, NtStatus> { /* ... */ }
    // the query_* and set_* methods (basic, standard, directory listing, volume information) are optional
}

let drives = vec![DriveSpec { device_id: 3, name: "Share".into(), read_only: false }];
let policy = rdpdr::Policy { computer_name: "CLIENT".into(), client_id: 7, ..rdpdr::Policy::default() };
let session = rdpdr::Session::new(MyFs { /* .. */ }, policy, drives)?;
host.attach("RDPDR", Box::new(DriveChannel::new(session)))?;
```

A request that would escape the share, a write to a `read_only` drive and a message over the policy caps are refused before
your backend sees them. The server role is `rdpdr_server` (announce, capabilities, device list, I/O requests and matched
completions). Printers, serial and parallel ports and smart cards are devices on the same `RDPDR` channel, each with its own
backend trait: `rdpepc::PrinterBackend`, `rdpesp::PortBackend`, `scard::SmartCardBackend` (`tools/rdpkit-pcsc` implements it with this computer's readers, and `tools/rdpconnect-pcsc` is a lab client that uses it). Plug and Play devices and the XPS
print channels are dynamic channels with their own drivers over `dvc_manager`: `rdpepnp::PnpBackend`, `rdpexps::XpsBackend`.
Notes: `docs/notes/rdpdr.md`.

## 8. The encoders and `update_server`

The decoders for what a server draws are in `display`, `update`, `orders`, `fastpath`, `rfx`, `progressive`, `nscodec`,
`planar` and `clearcodec`; the **encoders are the inverses** and are tested by round trip through those decoders. For a
server that sends graphics, `update_server` builds the output half of MS-RDPBCGR 2.2.9:

```rust
// adapted from tests/update_server.rs
//   `uncompressed_bitmap_rects_round_trip_through_the_framebuffer` (bitmap_rect, show),
//   `server_updates_build_fast_path_pdus` (ServerUpdate), and tests/server_session.rs (send_fast_path_update)
use rdpkit::fastpath::UpdateCode;
use rdpkit::update_server::{bitmap_rect, BitmapCoding, FastPathBuilder, ServerUpdate};

// pixels: top-down, little-endian octets, exactly width * height * bytes-per-pixel
let rect = bitmap_rect(&pixels, w, h, 16, left, top, BitmapCoding::Uncompressed)?;
//   BitmapCoding::Auto { compression_header: true } picks Interleaved RLE when it is smaller

// into a ServerSession (it adds security under Standard RDP Security and fragments at 16000 octets):
let update = ServerUpdate::bitmap(&[rect.as_rect()])?;
let (code, body) = update.fast_path()?;             // (UpdateCode::Bitmap, body)
server.send_fast_path_update(code, &body)?;         // only if the client advertised fast-path output
// or, slow path:  server.send_slow_path_update(&slow_body)?  (updateType and update, 2.2.9.1.1.3)

// without a ServerSession, to write PDUs to a transport yourself (no encryption: Enhanced RDP Security):
let mut builder = FastPathBuilder::new(4000)?;
let pdus: Vec<Vec<u8>> = builder.build_updates(&[ServerUpdate::Synchronize])?;
```

What else is there: `tile_bitmap` and `pack_bitmap_updates` for images larger than one rectangle, pointer builders
(`color_pointer_from_bgra`, `new_pointer_from_bgra`, `check_pointer` against the client's limits), surface command builders
(`set_surface_bits`, `stream_surface_bits`, `framed_surface_commands`), `ex_bitmap`, optional MPPC or RDP 6.0 compression
of fast-path updates (`FastPathBuilder::with_compression`), the drawing-order encoder in `orders`, and the RemoteFX,
Progressive, NSCodec, planar and ClearCodec encoders in their modules. Not built (`ROADMAP.md`): slow-path compression,
fast-path MAC and encryption inside `FastPathBuilder`, a Shutdown Denied PDU, and an RDP 6.0 planar surface payload. The
readings the sections leave open are listed in `docs/notes/update-server.md`.

## 9. The tools

All three are standalone crates: an empty `[workspace]` table, `publish = false`, never built by `cargo test` in the repository
root, never a dependency of the library, std only apart from path dependencies. Their gates (`cargo fmt --check`, clippy,
`cargo test`, `cargo doc`) run from their own directory.

### The junction convention for `tlskit`

`rdpconnect` and `rdpserve` name `tlskit` by **path**, never from a registry: `tlskit = { path = "../../../tlskit" }`. From
the main checkout `D:\code\rdpkit\tools\rdpconnect` that resolves to `D:\code\tlskit`. A checkout at another depth (a worktree
under `.claude\worktrees\<name>`) resolves the same relative path to a different directory. Cargo cannot override a path
dependency from a config file (`paths` and `[patch]` work for registry and git sources only), so link the expected place to
the real one, outside any repository, and remove the link with `Remove-Item` on the link (that does not touch the target):

    # PowerShell: for a worktree D:\code\rdpkit\.claude\worktrees\NAME the link goes next to it
    New-Item -ItemType Junction -Path D:\code\rdpkit\.claude\worktrees\tlskit -Target D:\code\tlskit
    # Unix
    ln -s /path/to/tlskit /path/to/the/directory/above/the/checkout/tlskit

`rdpserve` also needs `tlskit-io` and `tlskit-pki` (members of the tlskit workspace) and the first-party `pemkit` and `x509kit`
(`../../../pemkit`, `../../../x509kit`), which in turn need `berkit` beside them; from a worktree link `pemkit`, `x509kit` and
`berkit` the same way. `rdpweb` also needs `wasihost`. `tlskit` takes its primitives from `cryptokit` on crates.io, so no
`cryptokit` checkout is needed. tlskit moves: pin the commit you tested in your run notes.

### Credential rules (all three tools)

- **No password on a command line, ever.** The flag set has no `--password`; passing `--password`, `--user`, `--domain` or
  `--pass` to `rdpconnect` is an error (its tests check this).
- Credentials come from the environment: `RDP_USER`, `RDP_DOMAIN`, `RDP_PASSWORD` for `labrun` and `rdpconnect`
  (`rdpconnect` also accepts `--password-env NAME` and `--credentials prompt`, three lines on standard input; a terminal
  echoes the password, so pipe it). `rdpserve` reads its account from `RDPSERVE_USER`, `RDPSERVE_DOMAIN` and
  `RDPSERVE_PASSWORD` (or the variables named by `--user-env`, `--domain-env`, `--password-env`).
- Unset the variables after the run (`Remove-Item Env:RDP_PASSWORD`). Output holds no credential, no host name and no
  address; each tool's loopback test searches its output files for the secrets.
- `--out` must be outside a git repository (`labrun` refuses it unless `--allow-inside-repo`) and must not already hold the
  output files. A failed run still writes its evidence.

### `tools/labrun`: plain TCP, Standard RDP Security

What it is: a lab runner for a throwaway VM that is configured for the legacy security layer. It requests `PROTOCOL_RDP`
only, so there is no TLS and no CredSSP, drives `Session` to Active, renders the `Screen`, records a `Trace` and writes
`trace.txt`, `trace.json`, `summary.txt` and `screen.ppm`. Build and run from `tools/labrun`:

    $env:RDP_USER = "labuser"; $env:RDP_PASSWORD = "..."          # PowerShell; RDP_DOMAIN optional
    cargo run --release -- --host 192.0.2.10 --out D:\captures\run1 --hold-s 5

Other flags: `--width`, `--height`, `--connect-timeout-s`, `--allow-no-encryption`, `--accept-unverified-x509` (the
`X509Trust` default is to refuse a server certificate), `--allow-inside-repo`. Exit 0 is a clean run, 1 a run that stopped
early (the files are still written), 2 a usage or environment error. The Windows-side server settings it needs are in
`docs/notes/lab-runner.md` ("Steps for the owner"). It has passed a scripted loopback test only.

### `tools/rdpconnect`: TLS and CredSSP against a server

What it is: the connection tool for a server that wants TLS and CredSSP/NTLM, which is every current Windows server, and for
one that is set to Standard RDP Security. TLS by `tlskit`, CredSSP with NTLM inside SPNEGO (version 6 by default), then
`Session` to Active, optional channels, scripted input and measurement switches, a redacted trace and, on request, the screen
as PNG or PPM. It has run against one Windows Server 2025 guest (2026-12-04 and 2026-12-05): see
[`live-testing.md`](live-testing.md) for the lab, an example command line per scenario, what the server did that the
specification text does not say and what was not tested, and [`history.md`](history.md) for the findings by commit. The flags
below are those of `tools/rdpconnect/src/cli.rs` (the `USAGE` constant) at `1400d0b`, which is what a bad command line prints;
the tool was not rebuilt to write this page. What is still unverified is listed in `tools/rdpconnect/docs/unverified.md` and the design is
`docs/notes/rdpconnect.md`. Build and run from `tools/rdpconnect`:

    $env:RDP_USER = "alice"; $env:RDP_PASSWORD = "..."; $env:RDP_DOMAIN = "LAB"
    cargo run --release -- --host 192.0.2.10 --out D:\captures\run1

`--host HOST[:PORT]` and `--out DIR` are required. `--out` must be outside a git repository (unless `--allow-inside-repo`)
and must not already hold the output files. Its `cargo test` takes about a minute because every case runs a TLS handshake and
an NTLM exchange.

**Trust flags.** The certificate is judged by the tool, not by TLS defaults:

1. With neither flag the tool stops after the TLS handshake, records the certificate's SHA-256 fingerprint and refuses. Check
   the fingerprint out of band.
2. `--trust-fingerprint AB:CD:...` accepts a certificate with that fingerprint (it can be given more than once).
3. `--insecure-trust-any` accepts any certificate. It excludes `--trust-fingerprint`. The server's handshake signature is
   still verified against the leaf's key. Under Standard RDP Security it is also what allows an X.509 server certificate chain
   (not validated); the proprietary certificate is always checked against the published key.

**Flags by group.**

| Group | Flags |
|---|---|
| Credentials (never on the command line) | `--credentials env\|prompt` (default `env`), `--password-env NAME` (default `RDP_PASSWORD`) |
| Security layer | `--protocols LIST` (`ssl`, `hybrid`, `hybrid-ex`; default `ssl,hybrid`), `--security rdp\|tls\|nla` (`rdp` is Standard RDP Security with no TLS; `tls` is ssl only; `nla` is hybrid only) |
| Standard RDP Security | `--encryption LIST` (`40`, `56`, `128`, `fips`, or `low`, `compat`, `high`, `all`; default `all`), `--allow-weak-keys` (accept a 40-bit or 56-bit pick), `--churn N` (fast-path mouse moves once active), `--refresh N` (Refresh Rect PDUs; both are needed to pass the 4,096-packet key update) |
| TLS and CredSSP | `--server-name NAME`, `--credssp-version 2..6`, `--no-spnego`, `--lenient-ntlm`, `--allow-no-ems`, `--tls-max 1.2`, `--tls-compat`, `--no-tls-tickets` (Windows Server 2025 ends the connection without `psk_key_exchange_modes`) |
| Session | `--screen none\|png\|ppm\|both`, `--width N`, `--height N` (default 1024x768), `--connect-timeout-s N` (default 30), `--hold-s N` (keep reading once active; default 5), `--large-pointer 96\|384` |
| Scripted input | `--script FILE`: `wait`, `pace`, `path`, `key`, `keys`, `text`, `move`, `click`, `down`, `up`, `xclick`, `wheel`, `hwheel`, `sync`, `resize WxH`, `screenshot NAME`, `pause NAME`, `shutdown`, `disconnect`, `close` (the table is in `tools/rdpconnect/src/script.rs`). Input PDUs are spaced 5 ms apart by default because a Windows server lost and repeated input sent in a burst. Writes `events.txt` |
| Channels (each opt-in) | `--clipboard-out FILE`, `--clipboard-in FILE`, `--share-dir DIR` (one read-only drive, path traversal refused), `--audio`, `--egfx` (the graphics pipeline, painted into the screenshot), `--avc420-record DIR` (offer AVC420 and write the undecoded payloads, which hold screen content), and the count-only probes `--geometry`, `--video`, `--echo` |
| Diagnostics | `--wire-trace` (`wire-trace.txt`: TLS record framing and CredSSP structure, contents elided), `--dvc-trace` (one line per server `drdynvc` message), `--channel-trace` (`channel-trace.txt`: header words of static channel messages, no payload), `--early-flags HEX` (extra `earlyCapabilityFlags`), `--egfx-caps 10\|81\|8` (offer one graphics version) |
| Classic output measurement | `--update-stats` (`update-stats.txt`: counts by kind), `--codecs none\|rfx\|rfx-image\|nsc\|both`, `--surface-commands`, `--orders`, `--render-orders` (another spelling of `--orders`; the library paints the orders), `--bpp 16\|24\|32`, `--connection-type N`, `--compression 0..3` (the Client Info level), `--rdp6-order lsb\|msb`, `--no-fast-path-output` |

**Output.** `trace.txt`, `trace.json`, `summary.txt` (state, TLS version and suite, certificate fingerprints, CredSSP version, the
`channels:`, `clipboard:`, `drive:`, `audio:`, `egfx:` and `standard_security:` lines when they apply: counts and lengths only,
never clipboard text, file contents or an audio octet), the picture, and `wire-trace.txt`, `channel-trace.txt`,
`update-stats.txt` and `events.txt` when asked for. None holds a credential, a host name or an address; all of it is lab evidence and
stays out of the repository (`live-testing.md`, section 2).

**Channels.** They are hosted by `ChannelHost`. `--egfx` also sets `RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL` and the network
characteristics detection flag in the Client Core Data and `RNS_UD_32BPP_SUPPORT` in `supportedColorDepths`: Windows Server 2025
creates no graphics channel without the first and resets the connection when the first comes without the last. On that server
`RDPDR` and `RDPSND` started only when both were requested.

### `tools/rdpserve`: a lab server

What it is: a lab RDP server built from `ServerSession`, `credssp_server`, `egfx_server` and `clip_session` with tlskit's server
roles. It listens on TCP and serves a synthetic moving test pattern to a client: `rdpconnect`, mstsc or FreeRDP, over Bitmap
Updates or EGFX frames, with clipboard echo. One client at a time, no rate limit, no lockout: **do not expose it to a network
you do not control.**

**Status of this section.** `tools/rdpserve` is in the tree with `docs/notes/rdpserve.md` and its own `README.md`; the
tool's README is the authority for its options. It is in progress as of `1400d0b`. It has run once against the Windows client engine `mstscax.dll` (`docs/notes/live-server.md`); nothing has been tried against FreeRDP.

    $env:RDPSERVE_USER = "alice"; $env:RDPSERVE_PASSWORD = "..."
    cargo run --release -- --generate-cert --listen 127.0.0.1:3389

- Without an account the server refuses to start unless `--allow-unauthenticated` is given; `--no-tls` (no encryption, for
  loopback tests only) needs both flags. With an account only CredSSP is offered.
- `--generate-cert` makes a self-signed ECDSA P-256 certificate and prints its SHA-256 fingerprint at start, which is what
  `rdpconnect --trust-fingerprint` takes. `--cert chain.pem --key key.pem` serves your own.
- Other options: `--tls-min`/`--tls-max`, `--size WxH`, `--depth`, `--fps`, `--frames`, `--no-egfx`, `--egfx-codec`,
  `--no-clipboard`, `--audio-tone` (a generated tone on `RDPSND`), `--share` and `--share-read PATH` (list the client's drives
  and print the length and checksum of one file, never its contents), `--once`, `--quiet`. Its channels are hosted by
  `ServerChannelHost`; only a channel the client requested and this run enables is attached.
- Apart from one run against the Windows client engine `mstscax.dll` (`docs/notes/live-server.md`), nothing was tried against a real client or FreeRDP: the only peer in its tests is this repository's own client.

## 10. Where to go next

- [`index.md`](index.md): every public module with its specification, role, status and notes file.
- [`live-testing.md`](live-testing.md): running `rdpconnect` against a Windows server, the cautions, and where the server departed from the text; [`history.md`](history.md): the live findings by commit.
- `docs/notes/<module>.md`: per module, which sections were read, which were not, the readings chosen.
- `docs/sources.md`: the specification spine, with where each document was read.
- `ROADMAP.md`: the obligation matrix and the open owner decisions. `PLAN.md`: the design and the ladder.
- `docs/layout.md`: how the crate is laid out and how to add a module.
- `cargo doc --open`: the crate docs carry the layer list, the module map and short doctests.
