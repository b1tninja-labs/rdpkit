# wasmbridge

A small **extension host** for WebAssembly applications that run in a browser on this machine. A page cannot open a TCP
socket or read a directory; a native process can. `wasmbridge` is the generic part between them: the process serves the
page on loopback and offers the wasm module named, versioned **capabilities** over one WebSocket, each limited to what
the process was started with. It knows nothing of what the application does.

Working name, `publish = false`. No dependency of any kind, `unsafe` forbidden, nothing outside this directory: it can
move to a repository of its own by copying it. The design is in [DESIGN.md](DESIGN.md). Its first user is the browser
RDP client in `rdpkit`'s `tools/rdpweb`.

## What is in it

| Part | Where | Needs |
| --- | --- | --- |
| Protocol messages | `src/proto.rs` | `no_std` + `alloc` |
| Client state machine for a wasm module | `src/client.rs` | `no_std` + `alloc` |
| Host: HTTP, WebSocket, static files, `Capability` trait | `src/host/` | feature `host` (default) |
| Capability `tcp.connect` (allowlisted targets) | `src/host/tcp.rs` | |
| Capability `fs.read` (one directory, read-only) | `src/host/fsread.rs` | |
| Page glue | `js/wasmbridge.js`, served by the host as `wasmbridge.js` | |

## Using it

Host side (the token must come from a secure generator; `std` has none, so the caller supplies it):

```rust
use wasmbridge::host::{FsRead, Host, TcpConnect};

let running = Host::new(token) // [u8; 16], fresh each run
    .static_dir("web") // index.html, your script, your .wasm
    .capability(TcpConnect::new(vec!["127.0.0.1:3389".into()]))
    .capability(FsRead::new("docs", "C:/some/dir")?)
    .start(0)?; // always 127.0.0.1
println!("{}", running.url());
running.wait();
```

Module side: depend on it with `default-features = false`, drive `client::Client`, and export the `wb_*` functions that
`js/wasmbridge.js` documents. Page side:

```html
<script src="wasmbridge.js"></script>
```

```js
const bridge = await wasmbridge.start({ wasm: "app.wasm" });
bridge.call((exports, stage, out) => { /* your exports */ });
```

The host's Content-Security-Policy allows no inline script or style and nothing from another origin.

## Commands

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo build --no-default-features --target x86_64-unknown-none   # the no_std part

## What it guards against, and what it does not

Guarded: other web sites (token, `Host` and `Origin` checks, loopback bind, frame ancestors), a hostile or broken
client (bounded heads, frames, messages, channels, connections and windows), and escapes from a shared directory.
**Not** guarded: another process or account on the same machine that learns the URL (it then has what was granted), and
a local process that rearranges a shared directory while it is being read. There is no TLS between browser and host;
the octets do not leave the machine. An application that needs secrecy from the host must encrypt inside the module, as
`rdpweb` does.

The WebSocket framing follows RFC 6455; SHA-1 (RFC 3174) and base64 (RFC 4648) are written here only for the opening
handshake. Tested with this crate's own tests and one Chromium-based browser pane; no other browser has been tried.
