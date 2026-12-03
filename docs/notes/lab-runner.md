# Notes: the lab runner (`tools/labrun`)

Written 2026-12-03. The runner is a separate crate outside the library's dependency graph. It exists so that the open
`ROADMAP.md` row "A capture of a real server session rendered to a framebuffer" can be worked on **without choosing the
TLS or transport dependency** (owner decisions D3 and D4 stay open). It is built and tested against a scripted loopback
server only. **No real server has been run**, and the row stays `[open]`.

## What it is

`tools/labrun` is its own package: `Cargo.toml` with an empty `[workspace]` table (so it is not a member of any
workspace and `cargo test` in the repository root never builds it), `publish = false`, one dependency, `rdpkit` by path,
and no third-party crate. Everything else is `std`: the socket, the clock, the OS randomness, the files. `unsafe` is
forbidden in it as in the library.

It opens a plain TCP socket to a lab host and drives `rdpkit::session::Session` with **Standard RDP Security**: the
Connection Request asks for `PROTOCOL_RDP` only (no cookie, so no user name on the wire in clear before the Client
Info), there is no TLS and no `CredSSP`. It feeds every read into `Session::feed`, writes every `poll_transmit` item,
supplies the client random with `provide_client_random_wiping`, applies the events to a `screen::Screen`, and records a
`trace::Trace` (`set_tick` from the monotonic millisecond clock, `record_tx` per packet, `record_rx` per read,
`record_event`, `record_state` on every change, `record_error`, `record_unsupported`). When the session is `Active` it
keeps reading for `--hold-s` seconds (default 5) so the first screens arrive, then closes.

The session is configured by `labrun::config`: a Connect Initial with the domain parameters, selectors and the core and
security block values of the MS-RDPBCGR 4.1.3 dump (read through `tests/session_flow.rs`, which carries that dump), the
desktop size from `--width` and `--height`, **no static virtual channel** (the lab session needs none, and the Network
block is omitted), and the library's default capabilities (a 1024x768 bitmap-only profile with fast-path both ways).
The security policy is `require_encryption` (unless `--allow-no-encryption`), `require_requested_protocol`, weak keys
allowed (a lab server may select 56 bit), X.509 server certificates refused (unless `--accept-unverified-x509`).

### Time and randomness

- **Time.** The caller owns the clock. `main` uses `std::time::Instant` and passes `run` a closure returning
  milliseconds since the start; that value is the trace tick. The library never reads a clock.
- **Randomness.** `labrun::os_random32()` returns 32 octets. On Unix it reads `/dev/urandom`. On Windows std has no
  direct call, so it uses `std::collections::hash_map::RandomState`: each `RandomState::new` is keyed from the operating
  system's generator (std documents the keys as randomly seeded; it uses the platform's secure generator), and a keyed
  `SipHash` of a counter turns each key into eight octets. This is adequate for the throwaway client random of a lab
  session against a throwaway guest and is **not** a vetted CSPRNG interface. Do not reuse it in the library or a
  product. `run` wipes its copy of the random after use.

### Credentials

`RDP_USER`, `RDP_PASSWORD` and optionally `RDP_DOMAIN` come from the environment and nowhere else (no argument, no
file). `Options` has a hand-written `Debug` that shows `<redacted>`, the runner prints no credential and no host name,
error text is built from `io::ErrorKind` and static strings, and the trace stores no payload octet. The loopback test
searches every output file for the password, user name and domain. Unset the variables after the run (`Remove-Item
Env:RDP_PASSWORD`).

### Output

`--out DIR` is required, is created, and is **refused if it is inside a git repository** (any ancestor holding `.git`)
unless `--allow-inside-repo` is given. Existing files are never overwritten (`create_new`), so each run needs a new
directory. Files:

| File | Content |
|---|---|
| `trace.txt` | `Trace::render()`: entries, facts, counters, checkpoint; deterministic, so two runs can be compared with a text diff |
| `trace.json` | `Trace::render_json()`, one entry per line |
| `summary.txt` | final state, whether `Active` was reached, why the run stopped, screen size, the checkpoint line, the `Screen`'s unsupported counters. No host, address or credential |
| `screen.ppm` | the rendered framebuffer as binary PPM (`P6`), written only if a canvas was ever created |

Exit code 0 is a clean run, 1 a run that stopped early (the files are still written: a failed run is evidence), 2 a
usage or environment error.

## Steps for the owner

1. **Throwaway guest.** Build it as `docs/notes/hyperv-transport.md` section 5 says: a new local account with a lab
   password never reused anywhere else, no domain membership, nothing on the desktop worth keeping (the screen is saved).
   The guest must be a Windows edition that hosts Remote Desktop (Pro, Enterprise or Server; not Home).
2. **Server settings** (Windows administration, **not** protocol facts and not checked against a specification here; use
   the Local Group Policy editor, `gpedit.msc`, under Computer Configuration, Administrative Templates, Windows
   Components, Remote Desktop Services, Remote Desktop Session Host, Security):
   - "Require use of specific security layer for remote (RDP) connections": Enabled, **RDP** (not Negotiate, not SSL).
   - "Require user authentication for remote connections by using Network Level Authentication": **Disabled**
     (equivalently, clear "Allow connections only from computers running Remote Desktop with Network Level
     Authentication" in System Properties, Remote).
   - "Set client connection encryption level": Enabled, Client Compatible or High (Low sends the share PDUs in the
     clear, which the trace deliberately treats as encrypted and names no further).
   - Run `gpupdate /force` and restart the Remote Desktop Services service, or reboot. Allow the account in "Remote
     Desktop Users" and TCP 3389 through the guest's firewall; the host reaches the guest over a private switch only.
   - If the guest's certificate is the X.509 form the session refuses it (`Error::Unsupported`, recorded). Repeat with
     `--accept-unverified-x509` for the throwaway guest and say so when you send the trace back.
3. **Build and run** from the host, outside the repository for the output:

   ```powershell
   cd D:\code\rdpkit\tools\labrun
   cargo build --release
   $env:RDP_USER = "labuser"; $env:RDP_PASSWORD = "<lab password>"      # $env:RDP_DOMAIN optional
   .\target\release\labrun.exe --host <guest-ip>[:3389] --out D:\temp\rdp-lab\run1 --hold-s 10
   Remove-Item Env:RDP_PASSWORD
   ```

   Use a fresh `--out` directory for every run. Try `--width 1280 --height 720` once to see the size reach the Bitmap
   capability and the canvas.
4. **Read `summary.txt` first.** `reached_active: true` and `error: none` is the target. Read the `checkpoint:` line:
   `unframed` above 0, `overflow` above 0 or any `dropped` means the record is incomplete (`docs/notes/trace.md`).
   `license_pdu_seen: true` means the server sent a licensing PDU the runner does not answer (the library holds no
   MS-RDPELE logic); on a plain Windows guest the server normally sends the valid-client alert directly.
5. **Look at `screen.ppm`** (any image viewer that reads PPM, or `magick screen.ppm screen.png`). A login screen or a
   desktop that is not mostly black is the first real evidence for the row. A black or partial canvas is a finding too:
   read the `unsupported:` lines of `summary.txt` and the `Screen` counters in `trace.txt` (orders are counted, not
   drawn, and no codec beyond what `Screen` decodes is advertised, so the server should send bitmap updates).
6. **Failure modes and what they mean.** `the server selected TLS or CredSSP` (or a policy error at the Connection
   Confirm): the security layer is not RDP, or NLA is still required. `the server closed the connection` straight after
   the Connection Request: NLA or a TLS-only listener. A `session error:` line with the library's static message: the
   first real disagreement with the assembled streams; keep the files, that is the evidence.

## What to send back

Send the whole output directory of the best run and of the first failed run, if any: `trace.txt`, `trace.json`,
`summary.txt` and `screen.ppm`, plus these values the runner cannot see, written by hand: the Windows edition and build,
whether the guest's certificate was X.509 (`--accept-unverified-x509` needed), the three policy settings above as set, and
the guest's local time of the run. Do **not** send the password, the guest's address, a pcap or a screen recording.
Review `screen.ppm` before it leaves the machine: it is a picture of the guest's desktop.

## How a trace becomes a test vector, and what it cannot be

The redaction rules are those of `docs/notes/trace.md` ("Redaction rules"): **no payload octet is stored**. Not the
handshake, not the pre-connection PDU, not the Client Info, not anything under Standard RDP Security (length only), and
not the randoms or the certificate. The consequences are the honest limit of this runner:

- A trace is **not replayable**. It cannot be fed back to `Session::feed`, so it cannot by itself be the body of
  `display::recorded_server_session_renders` (which needs the server's octets). The row stays open for that reason as
  well as for want of a run; a replayable capture needs a decision the owner has not made: a raw-capture mode for a
  throwaway guest only (the server's decrypted stream cannot be reproduced without the session keys, which derive from
  a random the runner would then have to keep). This runner does not write one.
- What a trace **does** yield, and how each becomes a test, with the vector cited by what it is (a lab observation, not
  a specification example):
  1. **Facts** (`cap.*`, `encryption.*`, `protocol.selected`, `channel.*`, `state.final`): numbers and flags. Copy the
     value list, not the file, into the notes of the matching module and turn each into an assertion in the existing
     assembled stream, e.g. an expected `server_fastpath_input` or capability value in `tests/session_flow.rs`, or in
     `docs/notes/caps.md` as an "observed against Windows <build>" line. Each such line says it came from one lab run.
  2. **The PDU kind sequence** (`frames` in `trace.txt`): where the real order departs from the assembled order. Diff
     `trace.txt` against a `trace.txt` produced the same way from the assembled stream (`compare` in `src/trace.rs`
     does the same in code), and write each difference as a finding under the row. A differing order becomes a test
     that feeds the library's assembled stream in the real order.
  3. **The screen**: `screen.ppm` is evidence that the framebuffer path works, not a vector. A vector from it is a
     small set of observed pixel values at named coordinates (for example the top-left pixel and one known rectangle
     of the logon screen), recorded as numbers in the note with the guest build; the file itself is not committed
     (it shows the guest's desktop).
  4. **A new decoder bug**: a `session error:` with a static message names the PDU class and the check that failed.
     Reproduce it by hand-assembling the smallest PDU the layout in the specification allows that trips the same check,
     read from the specification through `primarysource` (invariant 2 of `AGENTS.md`), never from the lab octets.
- Commit only the value list. Per `AGENTS.md` and `docs/notes/hyperv-transport.md`, trace files stay outside the
  repository and are deleted after review.

## What the test proves, and what it does not

`tools/labrun/tests/loopback.rs` runs the runner against an in-process server on `127.0.0.1`. The library has no server
side, so the server is a **script**: one write of a pre-assembled stream built from the same specification vectors as
`tests/session_flow.rs` (4.1.2, 4.1.4 with the security block set to none and the static channel list emptied, 4.1.7,
4.1.8.x, 4.1.11, 4.1.12 and 4.1.19 to 4.1.22, and the derived Bitmap Update). It checks that the runner reaches
`Active`, that the screen is the Demand Active's 1280x1024 with the bitmap at the origin, that the PPM has the right
header and size, that the trace has no dropped, unframed or error entries, that every file is written once and a second
write is refused, that the password, user name and domain appear in no output file and not in `Debug`, and that a
server that closes at once or selects TLS ends the run with an error instead of a panic. Mutation of 2026-12-03: the
call that applies events to the screen was replaced by a no-op and the test failed on the screen size; the call was
restored.

It does **not** exercise Standard RDP Security (level none is scripted because there is no server-side key exchange to
script), the encrypted path, X.509 certificates, licensing, fast-path output, or any server behaviour that the
assembled streams did not already contain. Those are what the real run is for.

## Running the checks

From `tools/labrun`: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo build`.
The repository root's `cargo test` is unaffected: the package is not a workspace member and nothing in the root
manifest refers to it. Its `target/` directory is ignored by `.gitignore`.

## Not done

- A baseline mode (writing the trace of the assembled stream with the same wiring) and a `compare` command: the text
  diff of two `trace.txt` files stands in until the owner has a lab trace to compare.
- Sending input (a pointer move, a key) after `Active`. Step 4 of the trace lab procedure asks for it; this runner only
  watches the first screens.
- Answering licensing, auto-detect or multitransport PDUs; static virtual channels; Hyper-V transport or the
  pre-connection PDU (`Session::set_preconnection` exists, the runner does not use it); TLS and `CredSSP`.
