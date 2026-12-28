# rdpweb design

`rdpweb` is the first user of `wasihost`, a sibling project checked out beside this repository, whose `DESIGN.md` has
the host's design and the capability trait and whose `docs/protocol.md` has the wire format. This file is the RDP side.

## Who holds what

| | wasm module (`client/`) | host (`host/`) |
| --- | --- | --- |
| RDP session, screen, input | yes | no |
| TLS (tlskit), certificate pin | yes | no |
| CredSSP and NTLM, password | yes | never |
| TCP socket | no | yes, only to `--target` |

The host sees the X.224 negotiation (no cookie, so no user name) and then TLS records. The module imports nothing:
randomness and time are handed in by the page through `wasihost.js`. An empty or short entropy pool fails the
connection.

## Trust

The browser trusts the host that serves its code: a host that lies can serve a different module. What the split buys is
that the honest host never handles credentials and has no RDP parser exposed to the server.

A sign-in is two connections. The first has no credential in it: the handshake runs to the server's certificate, the
certificate is refused and its SHA-256 fingerprint shown. The module takes a password only for the target and
fingerprint of that probe, and the second connection accepts only that certificate with a valid handshake signature.

## Shared with `rdpconnect`

`rdpconnect/src/view/input.rs` (the key mapping and input state), `rdpconnect/src/trust.rs` (the pin
authenticator), `rdpconnect/src/dispchan.rs` (the Display Control endpoint and layout) and `rdpconnect/src/resize.rs`
(the size rules and the debounce) are compiled into the module by `#[path]`, so there is one copy, and the tests inside those files run
here too (`dispchan.rs` has none: its endpoint and layout are tested by `rdpconnect`'s `script.rs`). The rest of `rdpconnect`'s driver is blocking `std` code; `client/src/rdp.rs` is its sans-I/O counterpart.

## What later capabilities would give the RDP client

| RDP feature (library module) | Host capability | In the module |
| --- | --- | --- |
| RDP-UDP side channels (`udp`, `udp2`) | `udp.connect` to the same target | DTLS and the tunnel, as `rdpconnect`'s `multitransport.rs` |
| Drive redirection (`rdpdr`) | `fs.read`, later `fs.write` | an `rdpdr` backend that turns IRPs into requests |
| Clipboard (`clip_session`) | none for text: the browser's clipboard API | the channel host |
| Printer (`rdpepc`) | a printer capability, or a download by the page | the print job client |
| Smart card (`scard`) | a PC/SC capability in its own crate | the `scard` client over a request backend |
| Audio (`rdpsnd`, `rdpeai`) | none: Web Audio | the channel drivers |

None of these is built. `fs.read` exists and is tested in `wasihost`, but `rdpweb-host` does not offer it, since
nothing in the module would use it.
