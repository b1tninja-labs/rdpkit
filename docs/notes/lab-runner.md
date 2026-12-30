# Notes: Standard RDP Security lab runs

Written 2026-12-03 for a separate crate, `tools/labrun`; rewritten 2026-12-29, when that crate was folded into
`tools/rdpconnect`. The runs exist so that the open `ROADMAP.md` row "A capture of a real server session rendered to a
framebuffer" can be worked on without TLS.

## What it is

`rdpconnect --security rdp` opens a plain TCP socket to a lab host and drives `rdpkit::session::Session` with **Standard
RDP Security**: the Connection Request asks for `PROTOCOL_RDP` only, and there is no TLS and no `CredSSP`. The security
policy requires encryption (unless `--allow-no-encryption`), accepts 40-bit and 56-bit keys only with
`--allow-weak-keys`, and refuses an X.509 server certificate (unless `--insecure-trust-any`, which uses its key without
validating the chain). The rest of the tool is in `docs/notes/rdpconnect.md`.

What `labrun` did and where it is now:

| `labrun` | `rdpconnect` |
|---|---|
| (always Standard RDP Security) | `--security rdp` |
| `--allow-no-encryption` | the same |
| `--insecure-trust-any` | `--insecure-trust-any` |
| weak keys always accepted | `--allow-weak-keys` |
| `screen.ppm` always written | `--screen ppm` |
| `--host`, `--out`, `--width`, `--height`, `--connect-timeout-s`, `--hold-s`, `--allow-inside-repo` | the same |
| `RDP_USER`, `RDP_PASSWORD`, `RDP_DOMAIN` | the same |

It differs in that `rdpconnect` answers licensing PDUs and takes its randomness from `tlskit`.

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
     `--insecure-trust-any` for the throwaway guest and say so when you send the trace back.
3. **Build and run** from the host, with the output outside the repository:

   ```powershell
   cd D:\code\rdpkit\tools\rdpconnect
   cargo build --release
   $env:RDP_USER = "labuser"; $env:RDP_PASSWORD = "<lab password>"      # $env:RDP_DOMAIN optional
   .\target\release\rdpconnect.exe --security rdp --host <guest-ip>[:3389] --out D:\temp\rdp-lab\run1 --hold-s 10 --screen ppm
   Remove-Item Env:RDP_PASSWORD
   ```

   Use a fresh `--out` directory for every run. Try `--width 1280 --height 720` once to see the size reach the Bitmap
   capability and the canvas.
4. **Read `summary.txt` first.** `reached_active: true` and `error: none` is the target. Read the `checkpoint:` line:
   `unframed` above 0, `overflow` above 0 or any `dropped` means the record is incomplete (`docs/notes/trace.md`).
   `license_pdu_seen: true` means the server sent a licensing PDU; `rdpconnect` answers it.
5. **Look at `screen.ppm`** (any image viewer that reads PPM, or `magick screen.ppm screen.png`). A login screen or a
   desktop that is not mostly black is the first real evidence for the row. A black or partial canvas is a finding too:
   read the `unsupported:` lines of `summary.txt` and the `Screen` counters in `trace.txt` (orders are counted, not
   drawn, and no codec beyond what `Screen` decodes is advertised, so the server should send bitmap updates).
6. **Failure modes and what they mean.** A policy error at the Connection
   Confirm): the security layer is not RDP, or NLA is still required. `the server closed the connection` straight after
   the Connection Request: NLA or a TLS-only listener. A `session error:` line with the library's static message: the
   first real disagreement with the assembled streams; keep the files, that is the evidence.

## What to send back

Send the whole output directory of the best run and of the first failed run, if any: `trace.txt`, `trace.json`,
`summary.txt` and `screen.ppm`, plus these values the runner cannot see, written by hand: the Windows edition and build,
whether the guest's certificate was X.509 (`--insecure-trust-any` needed), the three policy settings above as set, and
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

`standard_security_over_plain_tcp_reaches_active_only_as_allowed` in `tools/rdpconnect/tests/loopback.rs` runs the tool's
driver against an in-process **script** on `127.0.0.1`, assembled from the same specification vectors as
`tests/session_flow.rs`. It checks that encryption level none reaches `Active` only with the flag, that the screen has the
Demand Active's size, and that a server answering with TLS ends the run.

It does **not** exercise the key exchange, the encrypted path, X.509 certificates or any server behaviour that the script
does not contain. Those are what the real run is for.

## Running the checks

From `tools/rdpconnect`: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`.

## Not done

- A baseline mode (writing the trace of the assembled stream with the same wiring) and a `compare` command: the text
  diff of two `trace.txt` files stands in until the owner has a lab trace to compare.
