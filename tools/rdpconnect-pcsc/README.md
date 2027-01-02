# rdpconnect-pcsc

[`rdpconnect`](../rdpconnect/README.md) with this computer's smart card readers. It is the same program, with the same
options, and one of them now works: **`--host-smartcard`** redirects the readers to the server through
[`rdpkit-pcsc`](../rdpkit-pcsc) and the system PC/SC service (`WinSCard` on Windows, `pcsc-lite` on Linux).

Two things have to be chosen before a server can touch a card: building this package, and giving the option.

**With `--host-smartcard` the server uses your cards.** It can see the readers and cards, connect to them and send them
any command, a PIN among them, for as long as the run lasts; a card already unlocked by another program may be usable
without one. Use it only with a server you trust, and take out the cards it does not need.

Which server counts as trusted is your choice, and the program refuses no combination. Pinning the certificate
(`--trust-fingerprint`) is the strongest. With `--insecure-trust-any`, add `--security nla`: the server then has to pass
the `CredSSP` sign-in and prove which TLS key is its own. Without that, whoever intercepts the connection can choose TLS
with no sign-in, pose as the server and use your cards; the program warns you. A PIN typed
on the server travels to your card through this program.

## Build

Needs a [`pcsckit`](https://github.com/b1tninja-labs/pcsckit) checkout beside this repository, the other sibling
checkouts `rdpconnect` needs, and on Linux `libpcsclite-dev` and a running `pcscd`.

    cargo build --release

It is not published: `rdpkit-pcsc` and `pcsckit` are not, and `rdpconnect` does not depend on them.

## Run

    rdpconnect-pcsc --host HOST --out DIR --trust-fingerprint FP --host-smartcard --hold-s 120

A run ends `--hold-s` seconds (default 5) after the session is active, and the cards with it; give it the time the work
on the server needs, or use `--view`. Without `--host-smartcard` nothing reaches the PC/SC service.
`--host-smartcard` excludes the fake reader of `--smartcard` and `--smartcard-atr`.

## What is forwarded, and what is logged

The calls `rdpkit-pcsc` forwards, with its limits left on: `SetAttrib` is refused, and `Control` passes only the
feature request and the PIN entry codes it lists. The calls that would change this computer's reader database are
refused.

`device-trace.txt` (`--device-trace`) names each smart card call with its lengths and status and writes
`(withheld)` for its buffers, which can hold a PIN or card data. `summary.txt` counts the calls.

## Limits

- A card call is made on the connection's own thread: while a `Transmit` is slow, the session waits. Status changes and
  transactions that block wait on threads of the backend, and their answers are collected on the next turn of the
  connection loop (100 ms at most).
- The smart card device is announced after the server says the user logged on, as this library announces every device.
- **Not verified:** no run with a real reader or card, with `WinSCard` or `pcsc-lite`, and none against a Windows
  server. The tests drive a loopback server with a made-up backend (in `rdpconnect`), and here check that the system
  backend is the one attached, with a call it answers without the service.
