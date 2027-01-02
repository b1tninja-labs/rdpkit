# rdpkit

A sans-I/O Remote Desktop Protocol (RDP) library for Rust, built from the Microsoft Open Specifications. It encodes and decodes
the PDUs of both ends of a connection and runs the client and the server connection sequences, and the channel protocols on top
of them, as state machines. It owns no socket, timer, thread, clock or random number generator: the caller moves the octets,
runs TLS, supplies the time and the random bytes.

- `no_std` with `alloc`, no dependencies, `unsafe` forbidden by the lint table.
- 86 public modules, from X.224 and MCS framing to the graphics pipeline, clipboard, drive, printer and smart card redirection,
  CredSSP with NTLM and Kerberos, RDP-UDP and the Remote Desktop Gateway packets.
- Every layout was read from the specification (through a document store, not from memory) and cited in the repository's
  [`docs/sources.md`](https://github.com/b1tninja-labs/rdpkit/blob/main/docs/sources.md). No specification text is held here, and
  no third-party RDP implementation is wrapped or copied.
- Version 0.2: the API is not stable.

## What has been checked against a real server

Read this before relying on the crate. Almost every test vector is either an example printed in a specification or derived from
the layouts, so a passing test means the code agrees with our reading of the text. The only evidence that a Windows server
accepts the bytes comes from the live runs, which were made on 2026-12-05 against **one** server product and build (Windows
Server 2025 Datacenter Evaluation, build 26100) with the lab tool `tools/rdpconnect` from the repository.

| Against Windows Server 2025 | Result |
|---|---|
| Client: X.224, TLS 1.3, CredSSP with NTLM | `Active`, desktop drawn |
| Client: Kerberos under CredSSP against a domain controller, `HYBRID` and `HYBRID_EX` | `Active` (one domain, one account) |
| Client: Standard RDP Security, 40, 56, 128 bit and FIPS | `Active` at each level, key update past 4,096 packets |
| Client: bitmap paths (RLE, planar, drawing orders, MPPC, RDP 6.1), ClearCodec, graphics pipeline | Exact against the real framebuffer over the compared pixels |
| Client: RemoteFX Progressive | Within 47 per channel, 64% of pixels exact (it is lossy) |
| Client: clipboard text, a drive, audio output, Display Control resize, ECHO, auto-reconnect | Worked; input must be paced |
| Client: printer, smart card, serial and parallel port redirection | Announced and served; Plug and Play never started on the server |
| Client: RDP-UDP version 2 with the multitransport tunnel | Reached the tunnel; version 3 and DTLS not reached |
| Server side: `ServerSession` against the Windows client engine (`mstscax`) | Reached `Active`; pixel-exact graphics pipeline output |

Not checked against any real peer: the CredSSP server side, most server drivers and encoders, classic RemoteFX, NSCodec, AVC,
the gateway transports, the Hyper-V socket transport (no Hyper-V socket service of the guest carried RDP), other Windows
versions, other server products, and the redirections for WebAuthn, USB, Remote Programs, cameras, audio input and video.
A pass on this list settles nothing about another server. The records are
[`docs/live-testing.md`](https://github.com/b1tninja-labs/rdpkit/blob/main/docs/live-testing.md) (how the lab works and what could
not be tested), [`docs/history.md`](https://github.com/b1tninja-labs/rdpkit/blob/main/docs/history.md) and the per-run notes
under [`docs/notes/`](https://github.com/b1tninja-labs/rdpkit/tree/main/docs/notes) (`live-*.md`, `kerberos-live.md`); where the
overview and a note disagree, the note is the record.
[`ROADMAP.md`](https://github.com/b1tninja-labs/rdpkit/blob/main/ROADMAP.md) lists every obligation as built or open.

## A minimal example

Encode an X.224 Connection Request and decode it again:

```rust
use rdpkit::x224::{ConnectionRequest, NegReq};

fn main() -> Result<(), rdpkit::Error> {
    let request = ConnectionRequest {
        src_ref: 0,
        routing: b"Cookie: mstshash=user\r\n".to_vec(),
        neg_req: Some(NegReq { flags: 0, requested_protocols: 0x0000_0003 }),
        correlation_id: None,
    };
    let bytes = request.encode()?;
    assert_eq!(ConnectionRequest::decode(&bytes)?, request);
    Ok(())
}
```

A connection is driven the same way. Feed the octets that arrive, send what the session hands back, and react to its events:

```rust,ignore
let mut session = Session::new(config)?;
session.set_client_info(client_info(domain, user, Password::new(password)))?;
loop {
    while let Some(bytes) = session.poll_transmit() { socket.write_all(&bytes)?; }
    while let Some(event) = session.poll_event() { /* Event::Active, Event::Bitmap, Event::Dvc, ... */ }
    if session.state() == State::AwaitSecurityUpgrade { /* run TLS, then: */ session.security_upgrade_done()?; }
    session.feed(&read_from_socket()?)?;
}
```

Runnable, offline, deterministic programs are in
[`examples/`](https://github.com/b1tninja-labs/rdpkit/tree/main/examples) (`cargo run --example <name>` in a checkout):

| Example | What it shows |
|---|---|
| `x224_negotiation` | The X.224 Connection Request and Confirm, encoded, decoded, and a truncated packet refused |
| `session_loopback` | A client `Session` against a `ServerSession` through in-memory buffers, to the Active state |
| `screen_fastpath` | A fast-path Bitmap Update sent by a `ServerSession`, decoded by the client and painted into a `Screen` |
| `clipboard_paste` | The clipboard channel: a copy on one end and a paste on the other |
| `dvc_echo` | A dynamic virtual channel: capabilities, create, a message and its echo |

## Module map

The crate documentation (docs.rs) has the full map with links; by area:

| Area | Modules |
|---|---|
| Transport framing | `preconnect`, `x224`, `mcs`, `gcc` |
| Connection | `share`, `info`, `caps`, `redirect`, `session` (client), `server_session` (server) |
| Security | `security` (Standard RDP Security), `x509`, `credssp`, `credssp_server`, `spnego`, `kerberos`, `rdstls`, `rdsaad`, `licensing_server` |
| Updates and input | `fastpath`, `update`, `orders`, `display`, `input`, `touch`, `update_server`, `screen` |
| Codecs | `nscodec`, `planar`, `rfx`, `progressive`, `clearcodec`, `bulk`, `avc420`, `egfx` |
| Channels | `channel`, `channel_host`, `dvc`, `dvc_manager`, `dvc_server`, `tunnel`, `clip`, `clip_session`, `disp`, `egfx_client`, `egfx_server`, `rdpsnd`, `rdpdr`, `rail`, `camera`, `scard`, `rdpepc`, `rdpesp`, `rdpepnp`, `rdpexps`, and more |
| Datagram and gateway | `udp`, `udp2`, `tsgu`, `tsgu_rpc`, `rpce`, `ndr`, `rdgudp` |
| Support | `provenance`, `trace` |

Each module's documentation names the specification sections it was checked against. A server counterpart of a channel driver
(`*_server`) exists for test peers and lab servers; none of those has been tried against a Windows client except
`server_session`'s basic path (above).

## Safety and privacy

- **No credential in a log or an error.** Credentials arrive per connection from the caller. Types that hold a password, key or
  security cookie redact it in `Debug` and `Display`, and no error carries input data: errors are static names.
- **Malformed input is an error, never a panic**, and the decoders do not allocate on the strength of a forged length (a test
  with a counting allocator checks the ones it covers).
- **No `unsafe`**, no clock and no randomness inside the crate: time and random bytes are arguments.
- **Captured screen data is untrusted.** `provenance` marks it so, and the hand-written big-integer path used for the RSA
  private operation of Standard RDP Security is not side-channel hardened.
- Standard RDP Security is weak by design. The default `session::SecurityPolicy` still accepts a server that selects no
  encryption, to keep older behaviour; a caller that has no reason to talk in the clear sets `require_encryption`.

## Building

Rust 1.85 or newer (edition 2024). The crate builds for `no_std` targets; it needs `alloc`.

```text
cargo build
cargo test        # runs the doctests and builds the examples
```

The repository also holds lab tools under `tools/` (`rdpconnect`, `rdpserve`, `labrun`, `rdpvm`, `rdpvm-ffi`, `rdpwin`, `rdpweb`). They are separate crates that are not
published (`publish = false`); `rdpconnect` and `rdpserve` name a TLS library of the same author by path, so they are not part of this package.
How to use the library and the tools: [`docs/guide.md`](https://github.com/b1tninja-labs/rdpkit/blob/main/docs/guide.md);
every module with its specification and status:
[`docs/index.md`](https://github.com/b1tninja-labs/rdpkit/blob/main/docs/index.md); the longer status by layer and the list of
caveats: [`docs/status.md`](https://github.com/b1tninja-labs/rdpkit/blob/main/docs/status.md); the release history:
[`CHANGELOG.md`](https://github.com/b1tninja-labs/rdpkit/blob/main/CHANGELOG.md);
contributing: [`CONTRIBUTING.md`](https://github.com/b1tninja-labs/rdpkit/blob/main/CONTRIBUTING.md).

## Licence

Apache-2.0. See `LICENSE`.
