# Notes: the lab trace recorder (`src/trace.rs`, `tests/trace.rs`)

Written 2026-12-02. No specification text is held here and no protocol value was taken from memory: the trace reads
the crate's own decoders and constants (`x224`, `mcs` through `session::McsPdu`, `gcc`, `caps`, `share`, `update`,
`fastpath`, `info`). The one place it parses by hand, the MCS Send Data header, is checked against `McsPdu::decode`
by `tests/trace.rs::the_send_data_header_agrees_with_the_decoder`, and its three X.224 TPDU codes by
`the_x224_codes_agree_with_the_encoder`. Nothing here has been run against a real server; the recorder is the tool
for the run (`docs/notes/hyperv-transport.md` section 5 names the values worth keeping).

## Why

Every layer of the crate was tested against streams the crate itself assembled. The owner's lab capture is the first
contact with a real peer, and the first thing a real peer will do is differ from the assembled stream in a place
nobody expected. A capture that is safe to keep and to diff is the evidence. A capture of the byte stream is not
safe: it holds the password, the randoms, the certificate, the cookie and the VM GUID. So the recorder keeps a
*redacted structural summary* from the start, instead of a pcap that someone has to scrub afterwards.

## Design

`Trace` is sans-I/O. It owns no clock, file or socket. The caller feeds it:

| Call | Meaning |
|---|---|
| `record_rx(&[u8])`, `record_tx(&[u8])` | octets of the byte stream after TLS decryption, in any split (one `poll_transmit` item per `record_tx` is the natural use) |
| `record_event(&Event)`, `record_state(State)` | what the session produced; `record_state` also steers the redaction |
| `record_preconnection(len)` | a pre-connection PDU was sent; length only |
| `record_error(&Error)` | `Error` holds static strings only |
| `record_unsupported(..)`, `record_capture(&Capture)` | the `Screen` counters of unsupported content |
| `set_tick(u64)` | the caller's monotonic tick; a tick that goes backwards is ignored and counted. Without it no entry has a time |

Each stream direction has a framer. It finds frames with `x224::decode_tpkt_header` and `fastpath::pdu_length`
(fast-path framing is accepted only after a TPKT frame was seen in that direction), keeps the leading octets of the
frame in one buffer, classifies the frame, stores a summary and overwrites the buffer. A frame that cannot be framed
(a first octet that is neither a TPKT version nor a fast-path header, a TPKT length below 7) puts the direction in
the *unframed* state: from then on every chunk is a length, until `record_state` resets the framing.

The output is `Entry` records (sequence number, tick and tick delta, class `rx` `tx` `event` `state` `note`, a kind
such as `x224.connection_confirm`, `mcs.send_data.io`, `sec.client_info`, `share.data.update`, `event.Active`, a
length, numeric fields) plus two tables that survive the record bound: the *facts* (`protocol.selected`,
`encryption.method`, `channel.name.1004`, `cap.Bitmap.desktop_width`, `state.final`, ...) and the *counters* (per
kind, per fast-path update code).

Output forms: `render()` is line oriented with a stable order (entries, facts, counters, the checkpoint);
`render_json()` is one hand-written JSON document, one entry per line, keys in a fixed order, so a script or a text
diff can compare runs. `checkpoint()` is a hash-free set of counts (frames and octets per direction, events, states,
errors, facts, dropped entries, the final state) that two runs can be compared on by eye.

`compare(&Trace, &Trace)` lists where two runs differ: the sequence of frame kinds (direction and kind, equal
neighbours collapsed), of event names and of states, each as a longest-common-subsequence edit script; every fact
that differs; a counter present on one side only. Lengths, ticks and counts are not compared, so a lab capture can be
set against the crate's assembled stream (record the assembled stream the same way and call `compare`) and the
differences that remain are the real ones: a missing PDU, an extra one, a different order, a different capability
value or flag. Each sequence is compared to its first 1024 collapsed tokens.

## Redaction rules

No payload octet is stored in any mode. The octets a frame is classified from live in a buffer of at most 8192
octets per direction (64 for most frames) that is overwritten when the frame is complete; between `record_*` calls
only the frame in progress is held.

| Content | Rule |
|---|---|
| pre-connection PDU (VM GUID) | `record_preconnection(len)`. Should the octets be passed anyway, the first octet is not a TPKT or fast-path header, the stream is unframed and only lengths are kept (`tests/trace.rs`, trace `misuse`) |
| TLS and `CredSSP` handshake | while `State::AwaitSecurityUpgrade` is current every chunk is one `handshake` entry with a length |
| Connection Request | `routing_len`, the requested protocols and flags. The cookie, which holds the user name, is never read |
| Connection Confirm | selected protocol and flags, or the failure code |
| Connect Initial | the requested channel names (sanitised to `[A-Za-z0-9_.-]`), their options, the client's encryption methods. The client name and the rest of the core block are not recorded |
| Connect Response | encryption method and level, the lengths of the server random and certificate, the channel ids, the message channel id, the echoed protocols. The random and the certificate are decoded transiently and overwritten before the copies are dropped |
| Security Exchange, Client Info, licensing, redirection | named from the plaintext security header flags (`sec.exchange`, `sec.client_info`, `sec.licensing`, `sec.redirection`); length only |
| anything once Standard RDP Security is negotiated (Connect Response with a non-zero method and level, or `Event::EncryptionEstablished`) | length only; share PDU types are not read (`sec.encrypted`) |
| share PDUs without Standard Security (none or TLS) | share control type and, for Data PDUs, `pduType2` and the update type, from the plaintext headers; nothing of the bodies |
| static and dynamic channel data, bitmaps, palettes, the body of every event | lengths and counts (`Event::ChannelData` gives a channel id and a length) |
| fast-path output, plaintext | the update codes are counted from the headers; the data is not read |
| fast-path, encrypted | header flags and length |
| errors | the variant and the static message |

Facts hold only numbers, static names and short sanitised text. Text values are printable ASCII, at most 96
characters; channel names are further limited to `[A-Za-z0-9_.-]`.

*Raw mode* (`TraceConfig::with_raw_headers(n)`, lab only, at most 16 octets) stores the leading octets of a frame's
framing header: TPKT, X.224, the MCS Send Data header, the fast-path length. It never stores an octet past the
header (for a Connection Request that is 11 octets, before the cookie), never for a handshake, unframed or
pre-connection chunk, and once TLS or Standard RDP Security is in force only the 4 TPKT octets (the 2 or 3 fast-path
header octets). `tests/trace.rs::a_full_standard_security_session_leaves_no_secret_in_the_trace` checks this against
the frames the test sent.

## What the test proves, and the mutation

`a_full_standard_security_session_leaves_no_secret_in_the_trace` runs a complete Standard Security session (the
fixture is a trimmed copy of `tests/session_flow.rs`, with a distinctive password and fixed randoms) with the
pre-connection PDU of a VM GUID, whole, one octet at a time and in odd cuts, with raw mode off and on. It searches
the trace's stored octets, `render()`, `render_json()` and the `Debug` output for: the password (ASCII and UTF-16LE),
the user name and domain, the client and server random, the certificate and its modulus, the VM GUID (ASCII,
UTF-16LE, binary), the cookie, and every fourth 12-octet window past the first 16 octets of every packet in both
directions (which covers the RSA-encrypted client random, the encrypted Client Info and licensing, the Connect
Response), each also as lowercase hex. The mutation of 2026-12-02: the line that limits the raw store to the frame's
header was changed to store the first 16 octets of any frame; both this test and
`fast_path_updates_are_counted_from_their_headers` failed (a stored `window 20 of packet 27`; the fast-path raw store
longer than its two header octets); the line was restored.

## What a determined caller can still leak (limits)

- **Misclassification by the caller.** The trace trusts `record_state`. If the caller never records
  `AwaitSecurityUpgrade` and passes handshake octets, the first octet (a TLS record type) is not a TPKT header, so the
  direction goes unframed and only lengths are kept. A TLS record whose first octet is 3 would not be caught, but still
  stores nothing but a length and the header-derived kind. Octets handed in the wrong direction are framed like any
  other.
- **Memory.** The frame in progress is held, and the decoders make transient copies (the Connect Response random
  and certificate are overwritten; a decoded Connection Request keeps its cookie until dropped). The trace is not
  `Zeroize`-clean after the fact: a heap snapshot of the process can show them. Between complete frames the buffers are
  zeroed (`pending_octets()` is 0).
- **Facts and names are numbers and text the server chose.** The channel names come from the client's own Connect
  Initial; error messages are static. A server cannot put text into a fact beyond the sanitised channel names.
- **Sizes and timing are side information.** Lengths and tick deltas of encrypted PDUs reveal activity. They are
  evidence by design. A Client Info length bounds the length of the user name and domain.
- **Raw mode** stores octets of the framing header, including the MCS initiator and channel ids of a plain
  session. They are not secrets, but they are octets of the wire. Do not enable it for a capture that is kept.
- **The renderings are only as private as the caller's file.** The trace says nothing about where `render()` is
  written; per `docs/notes/hyperv-transport.md`, store traces outside the repository and commit only the value list.
- **Event bodies are not scanned.** A caller that formats an `Event` itself (rather than `record_event`) can print a
  redirection cookie or clipboard data. `Debug` for those types is redacted where the crate controls it.
- **Truncated updates.** Frames larger than 8192 octets are classified from their first 8192; a fast-path frame with
  many updates beyond that is counted only as far as the prefix. The length is exact.
- **Bounds.** At most `max_records` entries (default 4096, 16 to 65536) are retained; dropped entries are counted
  (`Checkpoint::entries_dropped`) and the sequence comparison then lacks the oldest ones. The fact table has 2048
  slots and the counter table 1024; overflow is counted (`table_overflow`). At most 64 capability sets and 32 channels
  are recorded per exchange.

## Lab procedure for the owner (8 steps)

1. Build a throwaway guest as `docs/notes/hyperv-transport.md` section 5 says (new local account, lab password never
   reused). Write the trace files outside the repository from the start.
2. In the driver, create `Trace::with_config(TraceConfig::new())`. Leave raw mode off for any capture you keep; turn it
   on (`with_raw_headers(16)`) only for a throwaway first run when you need the TPKT and MCS header octets.
3. Wire every I/O call: `trace.set_tick(now)` with your own monotonic clock before each call; `record_tx(&packet)` for
   each `poll_transmit` item as it is sent; `record_rx(chunk)` for each read after TLS decryption, before `feed`;
   `record_preconnection(len)` instead of `record_tx` for the pre-connection PDU; after each `feed` and each
   `poll_transmit` loop, `record_event` for every `poll_event` item and `record_state` whenever `state()` changes
   (always record `AwaitSecurityUpgrade`, so the handshake is length only). `record_error` for every `Err` the session
   returns.
4. Run the connection to `State::Active`. Move one pointer and press one key on the guest console and note whether it
   arrived. Do the same for the exit criteria in the hyperv note.
5. After a few screens, call `trace.record_capture(&capture)` (or `record_unsupported(&screen.unsupported())`) so the
   unsupported counters are in the trace. Record the final state.
6. Write `trace.render()` and `trace.render_json()` to files outside the repository. Read `trace.checkpoint()` first: a
   non-zero `unframed_octets` or `table_overflow`, or any `entries_dropped`, says the record is incomplete.
7. Produce the baseline by recording the assembled stream of `tests/session_flow.rs` (or a lab-less `Session` run)
   with the same wiring, then call `compare(&lab, &baseline)` and read the list: the first `frames` line is where the
   PDU sequence first departs; `facts` lines are capability values, flags, encryption, channels, the final state. Each
   difference is a finding to write in the matching `ROADMAP.md` row, which stays `[open]`.
8. Review the rendered files for anything that should not leave the machine (the host name is not recorded; the
   channel names, protocol and capability values are), commit only the redacted value list to the repository, and
   delete the files.

## Suggested `ROADMAP.md` row

For `ROADMAP.md` (the parent owns the file; the anchor and the test names exist in this change):

```
| [ok] | A sans-I/O `Trace` recorder for lab runs: frames summarised by structural decoding with no payload octet stored (handshake, pre-connection, Client Info, licensing, Security Exchange, encrypted data and the randoms and certificate never appear), events and states, the server capability values, channel names and ids, unsupported counters, a deterministic text and JSON rendering, a hash-free checkpoint, a bounded record count, and `compare` of two runs by PDU sequence, facts and capability values (rung 2) | `docs/notes/trace.md`; `docs/notes/hyperv-transport.md` section 5; `src/trace.rs` | `trace::a_full_standard_security_session_leaves_no_secret_in_the_trace`; `trace::render_is_deterministic_and_ticks_appear_only_when_given`; `trace::compare_lists_exactly_where_two_session_variants_differ`; `trace::the_record_bound_drops_old_entries_and_counts_them`; `trace::random_streams_never_panic_and_never_exceed_the_bounds` |
```

The row says nothing about a real server: the recorder is built, no lab run has been made, and the `rdp.transport`
row (`transport::stream_reaches_active_session_over_hv_socket`) stays as it is. `docs/layout.md` needs `trace` in the
Support layer next to `provenance` and `screen`, and its notes list needs one line for this file: "`trace.md`: the lab
trace recorder, its redaction rules and limits, and the lab procedure (`trace`)."

## Not done

- Reading a TLS certificate's key algorithm and size, the TLS version and the cipher suite, and the `CredSSP`
  `TSRequest` version: those live in the transport host, not in the sans-I/O core. The caller records them in its own
  value list.
- Pre-connection PDU key names: the trace keeps a length, and the key names are not read.
- Level Low (Standard Security with nothing encrypted): share PDU types are not named after the Connect Response
  because the trace conservatively treats every PDU as encrypted. The events still show the sequence.
- A pcap export, and recording of the Windows `GuestCommunicationServices` registry values or the TCP 2179 owner;
  those are not wire data.
