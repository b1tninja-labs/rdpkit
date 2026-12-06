# wasmbridge design

## The model

The shape is that of an extension host (the idea behind running WebAssembly in an editor: the module sees ordinary host
services, proxied by a process that has them). No code or protocol was taken from any such project.

```
browser tab                                         host process (127.0.0.1)
+---------------------------+                       +------------------------------+
| page JS + wasmbridge.js   |   one WebSocket       | HTTP: static files           |
| wasm module               | <===================> | session: channels            |
|   client::Client          |   proto messages      |   Capability "tcp.connect" --+--> TCP targets
|   application logic       |                       |   Capability "fs.read" ------+--> one directory
+---------------------------+                       +------------------------------+
```

Two rules:

1. **Nothing is granted that the command line did not grant.** A capability is a value the host program builds from its
   arguments. A client chooses among the grants; it cannot add to them.
2. **The host does not interpret application data.** Secrets stay in the module. If the application's protocol is
   encrypted end to end, the host relays ciphertext.

## Protocol, version 1

One message per WebSocket binary message. The table of types is the documentation of `src/proto.rs`.

* **Hello and welcome.** The client sends its protocol version. The host answers with the version and the capabilities
  it was started with: name, version, grants. A version the host does not speak ends the connection with a typed error.
* **Channels.** The client opens a channel per use of a capability, naming it and its version. Identifiers are chosen
  by the client and only grow, so a late message for a closed channel is recognised and dropped without a handshake.
  A message for a channel never opened ends the connection.
* **Streams and flow control.** `Data` goes both ways. Each direction of a channel starts with a window of 256 KiB;
  `Credit` returns it as the receiver deals with the octets. The host stops reading its source (for TCP, the socket)
  when it has no credit, so back-pressure reaches the far end. A client that sends without credit is disconnected.
* **Requests.** `Request` carries an identifier and a method number; `Response` or `Error` answers with the same
  identifier. `Cancel` gives one up.
* **Close and cancel.** `Close` ends a channel from either side. A `Close` before `Opened` cancels the open.
* **Errors.** A code (protocol, version, unknown capability, not granted, bad request, limit, io, not found,
  unsupported) and fixed text that says nothing about the host.

Bounds: 32 KiB per payload, 64 KiB per message, 16 channels per connection, 32 connections.

## Adding a capability

A new module in `src/host/` (or in the application's host crate: the trait is public) with two types:

```rust
pub trait Capability: Send + Sync {
    fn name(&self) -> &'static str;       // "udp.connect"
    fn version(&self) -> u16;
    fn grants(&self) -> Vec<String>;      // what the command line gave
    fn open(&self, params: &[u8], sink: Sink) -> Result<Box<dyn Channel>, Fault>;
}

pub trait Channel: Send {
    fn data(&mut self, data: Vec<u8>) -> Result<(), Fault>;                       // streams
    fn request(&mut self, method: u16, payload: &[u8]) -> Result<Vec<u8>, Fault>; // requests
    fn cancel(&mut self, id: u32);
}
```

`Sink` is the way back: `opened`, `data` (blocks while there is no credit), `grant`, `close`, `fail`. Register it with
`Host::capability`. Neither the session loop nor the protocol changes.

Checklist for a new one:

* the constructor takes the grant; `open` refuses everything else, and uses the stored value, not the client's;
* names and paths from the client are judged before anything is looked up (`safepath` for files);
* channel methods run on the connection's reading thread: anything that can block goes to a thread of its own;
* every buffer has a bound; a datagram source drops when it has no credit instead of queueing;
* tests for each refusal.

## Kinds of capability and how they would fit

Only `tcp.connect` and `fs.read` exist. The others are a statement that the protocol has room, not a promise.

| Kind | Shape | Grant on the command line | What needs care |
| --- | --- | --- | --- |
| datagrams (`udp.connect`) | one `Data` message per datagram, both ways | `host:port` list | message boundaries are kept by the protocol; drop, never block, without credit |
| files, writable | requests as `fs.read`, plus create, write, rename, delete | a directory and the verbs | a separate name (`fs.write`), never a flag on `fs.read`; link races matter more |
| clipboard | request to read, request to write, `Data` for change notices | on or off, each direction apart | the person's clipboard often holds secrets |
| printer | `Data` for the job, request to start and end it | a printer name or an output directory | size bound per job |
| smart card | requests mapping the PC/SC calls | reader names | needs the operating system's API, so `unsafe` or a dependency: a separate crate, not this one |
| audio | `Data` of PCM frames | on or off, playback and capture apart | the browser can often do this itself; capture needs consent |

An asynchronous request (one that answers later) would need `Channel::request` to return "pending" and a way to answer
through `Sink`. Neither is built, since no capability needs it; the wire format already allows it.

## Not done

* No client-to-host acknowledgement of `Response` size, so a client can ask for many answers without reading them; the
  host then blocks on its socket and drops the connection after the write timeout.
* No per-capability rate limit.
* One idle timeout only (the HTTP head); an open WebSocket may stay idle.
