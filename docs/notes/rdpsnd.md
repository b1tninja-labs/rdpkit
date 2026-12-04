# Notes: audio output channel (`rdpsnd`)

Read through `openspecs_read` on 2026-12-04 (owner direction of the same day: a complete set of native first-party libraries, no third-party dependency; audio is no longer a non-goal). No specification text is held here. All of MS-RDPEA was read except sections 1.1 to 1.6, 1.8, 1.9, 3.1.6, 3.1.7, 3.2.2, 3.2.4, 3.2.6, 3.3.2 to 3.3.4 beyond the product notes, 3.3.5.1.1.3 to 3.3.5.1.1.6, 3.3.5.2.1.6, 3.3.5.2.1.7, 3.3.5.3.x, 3.3.6, 3.3.7, 4.3.2, 5.2 and 7 (server-side details and change tracking; not needed by the client).

## What was read

| Source | Status | Facts confirmed |
| --- | --- | --- |
| MS-RDPEA 2.1 | read | Three transports: static channel `RDPSND`; dynamic channels `AUDIO_PLAYBACK_DVC` (reliable) and `AUDIO_PLAYBACK_LOSSY_DVC` (unreliable UDP); UDP datagrams to a port the client advertises. Negotiation, settings and control MUST use virtual channels |
| 2.2.1 | read | Header: `msgType`, `bPad` (ignored), `BodySize`; thirteen `msgType` values; for `SNDC_WAVE` `BodySize` is explained at 2.2.3.3 |
| 2.2.2.1, 2.2.2.1.1 | read | Server formats: unused `dwFlags`, `dwVolume`, `dwPitch`, `wDGramPort`; `wNumberOfFormats`, `cLastBlockConfirmed` (the first `cBlockNo` follows it), `wVersion`; `AUDIO_FORMAT` is the 18-octet `WAVEFORMATEX` plus `cbSize` octets |
| 2.2.2.2 | read | Client formats: capability flags `ALIVE`/`VOLUME`/`PITCH`, initial volume and pitch, `wDGramPort` **big-endian**, format list a subset of the server's |
| 2.2.2.3, 2.2.2.4 | read | Quality Mode (three values, only when both versions are at least 6); Crypt Key (4 reserved, 32-octet seed) |
| 2.2.3.1 to 2.2.3.10 | read | Training and confirm, WaveInfo and Wave, Wave Encrypt (signature only when both versions are at least 5), UDP Wave with the 1- or 2-octet `cFragNo`, `AUDIO_FRAGDATA` (8-octet signature then data), UDP Wave Last, Wave Confirm, Close, Wave2 |
| 2.2.4.1, 2.2.4.2 | read | Volume (needs `TSSNDCAPS_VOLUME`), Pitch (client MUST ignore) |
| 3.1.1.1, 3.1.1.2, 3.1.1.4, 3.1.1.5, 3.1.3, 3.1.4.1, 3.1.2 | read | Quality only for both at least 6; the format list is kept for the whole protocol and `wFormatNo` indexes the client's list, zero-based; UDP is attempted only after a UDP Training round trip and a Crypt Key; no common timers |
| 3.1.5 | read | The server's state diagram (22 arrows) and: malformed, unrecognized and out-of-sequence packets MUST be ignored by both ends |
| 3.2.5.1.1.1 to 3.2.5.1.1.6 | read | Server formats are first; client acknowledges with a subset; wDGramPort 0 forces virtual channels; Quality Mode right after; Training MAY come at any time once versions were exchanged and the confirm echoes `wTimeStamp` and `wPackSize` on the same transport; Crypt Key only over virtual channels |
| 3.2.5.2.1.1 to 3.2.5.2.1.7 | read | WaveInfo + Wave form a sample (first four octets prepended); a lost block is abandoned when a later block is built; Wave Confirm on the same channel, `cConfirmedBlockNo` equals `cBlockNo`, timestamp is the sample's plus the milliseconds from receipt to sending; no confirm owed on an unreliable transport (MS-RDPEUDP); after Close nothing after it is rendered, only Training and a new Server Formats PDU may follow |
| 3.2.5.3.1.1, 3.2.5.3.1.2 | read | Volume applied; Pitch does nothing |
| 3.3.5.1.1.1, 3.3.5.1.1.2, 3.3.5.2.1.1, 3.3.5.2.1.2, 3.3.5.2.1.3 to 3.3.5.2.1.5, 3.3.5.2.1.8 | read | The server's first message is Server Formats; `cBlockNo` is the previous plus one (255 then 0; the first is `cLastBlockConfirmed` plus one); WaveInfo `BodySize` is the sample plus 8 and the sample is over 4 octets; fragments are numbered from 0 |
| 4.1.1 to 4.1.4, 4.2.1 to 4.2.4, 4.3.1, 4.4.1 to 4.4.3 | read | The dumps used by `tests/rdpsnd.rs`; where a dump elides data, the test fills it and says so |
| 5.1 | read | UDP Wave is signed but not encrypted; Wave Encrypt uses RC4 and SHA-1 and the spec itself recommends virtual channels |
| 6 | read | Version values 2, 5, 6, 8; the codec table with the `wFormatTag` values; Windows 8 and later use the dynamic channel; AAC is used only when the client lists tag 0xA106 with 12000 average bytes per second; Windows 8 always uses virtual channels |
| RFC 2361 (the tag registry) | not read | `wFormatTag` values are taken from the 2.2.2.1.1 product notes and the 4.1.1 dump only |
| `[MSDN-AUDIOFORMAT]` (block alignment, WAVEFORMAT PCM layout) | not read | Not in the spine; see "PCM" below |

## What is this crate's choice (not stated)

- **Strict sizes on decode.** A headered PDU must be exactly `4 + BodySize` octets (`Invalid("BodySize")` if longer, `Truncated` if shorter) and, for the fixed-size types, `BodySize` must be the fixed size. Reading one PDU per channel message is how the static channel and the dynamic channel deliver; trailing octets are refused rather than skipped (**unverified**: the text says only that `BodySize` is the size of what follows).
- **WaveInfo.** Its `BodySize` also counts the Wave PDU that follows (2.2.3.3), so the message is checked as 16 octets and `BodySize` as at least 12. The sample length is `BodySize - 8`, the Wave's data `BodySize - 12`. The "sample over four octets" rule binds the sender (`encode_wave_pair` enforces it); a receiver accepts exactly four.
- **Wave has no header.** The client recognises it as the next message after a WaveInfo by its four zero octets (a `msgType` is never 0). A Wave whose `bPad` is not zero would be mistaken for a new PDU (**unverified**; the text says the sender MUST write zero).
- **One layout, two roles.** `SNDC_FORMATS` is one struct for both directions; `SNDC_TRAINING` is one struct for Training and Training Confirm (a Training with no data and a confirm are the same octets apart from `wPackSize`). `wDGramPort` is big-endian in both directions: the text says so for the client; the server's is unused (**unverified** for the server).
- **bPad and reserved fields** are written as zero and ignored on read, so a re-encode of a dump differs from it exactly in those octets (the tests mask them).
- **Quality Mode.** A value other than 0 to 2 is refused on decode (the text does not say what a receiver does; **unverified**).
- **Negotiation.** The client lists the formats of `Policy::formats` that equal (all seven fields and `data`) a format the server offered, in the client's order, and refuses with `NotAvailable("no common audio format")` if there are none (the text is silent). `cLastBlockConfirmed` in the reply is 0 (unused). `dwVolume` and `dwPitch` are sent only with the matching capability flag. A new Server Formats PDU at any time restarts the protocol: the unconfirmed list is cleared, a half sample is abandoned, and Close is lifted (3.2.5.2.1.7).
- **No UDP in the core.** The client always advertises port 0, which obliges the server to use the channel (3.3.5.1.1.2). A Wave Encrypt, UDP Wave or UDP Wave Last arriving on a channel is `Unexpected`. A Crypt Key is accepted and dropped (the key serves only the UDP path).
- **Error, not ignore.** 3.1.5 says malformed, unrecognized and out-of-sequence packets MUST be ignored. The session returns `Err` and leaves its state as it was (a PDU that arrives in place of a Wave drops the half sample first), so a caller can log and continue, which is the specification's reading.
- **Confirms.** Pending samples are held per `cBlockNo` (a second sample of a block still awaiting its confirm is `Duplicate`). `confirm(block, now)` returns the Wave Confirm with timestamp `wTimeStamp + (now - received) mod 2^16`. For a Wave2 the same rule is applied; 3.2.5.2.1.6 names only WaveInfo, Wave Encrypt and UDP Wave Last (**unverified** for Wave2). `Transport::DynamicLossy` owes no confirm (3.2.5.2.1.6 exempts an unreliable transport), so nothing is held.
- **Block numbers** are not checked for continuity: 3.3.5.2.1.1 binds the server. A caller wanting gap detection can see `block_no` in each sample.
- **Dynamic channels.** The specification names the two channels and gives no separate PDU set; the same PDUs run on them. The client accepts WaveInfo and Wave on any transport (the product notes say Windows 8 sends either them or Wave2 on its virtual channels; 2.2.3.3's "static virtual channels" is not enforced). The binding to `dvc_manager` is `SndDvc`, below.
- **Bounds.** `Policy` caps the server format list, the unconfirmed samples and the sample size. The specification states no limit; they are this crate's.
- **No clock, no RNG.** Timestamps come from the caller.

## PCM

`decode_pcm` reads 16-bit PCM as little-endian signed and 8-bit PCM as unsigned (the Windows `WAVEFORMAT` convention), and requires whole frames. The specification defers the layout to `[MSDN-AUDIOFORMAT]`, which is not in the spine, so the convention is **unverified**. Every other format's data is opaque and never touched: a lossy codec (ADPCM, GSM 610, G.723, MP3, AAC, TrueSpeech, Voxware) is not decoded here.

## UDP fragments

`UdpWaveAssembler` follows 3.2.5.2.1.5: fragments in `cFragNo` order, then the Last PDU's data, make the `AUDIO_FRAGDATA`. `wTotalSize` is read as the length of that whole structure including the 8-octet signature (the 4.4.2 dump has 0x2008 = 8 + 8192, which fits; **unverified** by an explicit statement). One block is held at a time; a fragment of another block discards the held one (3.2.5.2.1.4 says only that earlier blocks' fragments are disregarded once a sample was consumed; **unverified** beyond that). The signature is returned, not checked.

## Not modelled (rows in `ROADMAP.md`, `#[ignore]` stubs)

- **Wave Encrypt decryption and signature checks.** 3.3.5.2.1.3 keys RC4 with the SHA-1 of a 36-octet number "and the field data", and says the original (plain) audio is what is encrypted. Read literally the key then depends on the plaintext the receiver is trying to recover, so the text cannot be implemented as written; the same words are used for the signature. This is a finding to put to the owner, not something to guess at. The PDUs themselves decode and encode. SHA-1 and RC4 exist in the crate (`security::sha1`, `credssp::crypto::Rc4`), so no dependency would be added.
- **The UDP states of the server's diagram** are built (see "The server over UDP" below); the datagram socket, the timer durations and the Wave Encrypt keying are not.
- **UDP transport**, the datagram socket, the Training over UDP and the fallback timers (3.3.2 and the product notes give the Windows timeouts: 10 s for the client formats, 1 s with up to 10 retries for UDP training). The core owns no timer.

## The client on the `dvc_manager` channels (`SndDvc`)

Added 2026-12-04, no new section of the specification needed (2.1 names the two channels; 3.1.5 and 3.2.5.2.1.6 were read for
the client). `SndDvc::register(&mut DvcManager)` registers one handler under `AUDIO_PLAYBACK_DVC` and one under
`AUDIO_PLAYBACK_LOSSY_DVC` (`reliable_handler`, `lossy_handler` for a caller that registers them itself); both feed one
`SndClient`.

- The client is made when a channel opens, with `Policy::transport` set to `DynamicReliable` or `DynamicLossy` from the
  name, so a lossy channel owes no Wave Confirm (3.2.5.2.1.6) and a new channel starts the protocol afresh (3.2.5.2.1.7 lifts
  Close on a new Server Formats PDU; a new channel is the same restart). Choice: a second channel is refused while one is
  open (the text does not say what a client does when the server opens both; the server uses one at a time).
- A `DvcHandler` has no clock and no error return, so: the caller feeds the clock with `set_time_ms` before the manager
  handles a message (the clock the Wave Confirm elapsed time uses); a PDU the client refuses is *ignored* and counted
  (`ignored`, `last_error`; 3.1.5: malformed, unrecognized and out-of-sequence packets MUST be ignored), which is the reading
  `SndClient::receive` leaves to its caller; `Event`s queue for `take_events` (bounded, the oldest dropped, counted).
- A Wave Confirm is made by `confirm(block)` and queued for `take_outgoing`; the caller sends it on `channel_id()` with
  `DvcManager::queue_message`. The handler returns nothing for it because the played-time is the caller's.
- Closing the channel (by the peer or the manager) forgets the client and any queued confirms.

## The server (`SndServer`)

Added 2026-12-04 from MS-RDPEA 3.1.5 (the 22 arrows and the "MUST be ignored" sentence, read), 3.3.5.1.1.1 (the first message is
the Server Audio Formats and Version PDU) and 3.3.5.2.1.1 (`cBlockNo` one more than the last, 255 then 0, the first one
more than `cLastBlockConfirmed`; the sample over four octets; the PDUs MUST be sent over virtual channels), re-read here;
the earlier pass's reads of 3.2.5.1.1.x and 3.3.5.2.1.x stand. Sans-I/O, virtual-channel path only, caller clock.

| Arrow | Event | What `SndServer` does |
| --- | --- | --- |
| 1 | connected | `start` returns the formats PDU; `wDGramPort` 0, flags, volume and pitch unused |
| 2, 3 | client formats / timeout | `receive`; `formats_timeout_ms` (caller's) ends the protocol (`ServerEvent::Terminated`) |
| 4, 5, 6 | versions / quality / timeout | both versions at least 6 wait for Quality Mode; `quality_timeout_ms` goes on without it; otherwise Training at once |
| 7 to 16 | UDP | see "The server over UDP" below; with no `ServerPolicy::udp`, or a port of 0, arrow 8 and the virtual-channel arrows are taken |
| 17, 18, 19 | training | the Training PDU is sent; the confirm must echo `wTimeStamp` and `wPackSize`; `training_timeout_ms` ends the protocol |
| 20, 21 | data / confirm | `send_sample` returns the WaveInfo and Wave messages (block numbers as above); a confirm clears its block |
| 16, 22 | failure | `close` returns the Close PDU and ends the protocol (the failure to send is the caller's to detect) |

Choices (unverified against Windows): the client's format list must be non-empty, within `max_formats`, and every format must
equal one the server offered (2.2.2.2 says a subset); a refused input is an `Err` that leaves the state (3.1.5's ignore); the
Wave Confirm's `wTimeStamp` is reported and not checked; Wave2 is never sent (the text allows WaveInfo and Wave, or Wave2);
Quality Mode is accepted only in `AwaitQuality`; the timer durations are the caller's (3.3.2 and the product notes give
Windows' own, not read for this change). The Wave Encrypt keying contradiction stays an owner question; nothing here guesses
at it.

Tests (`tests/rdpsnd.rs`): `client_over_dvc_manager`, `lossy_channel_owes_no_confirm`,
`one_channel_at_a_time_and_garbage_is_ignored`, `events_are_bounded_and_the_oldest_goes`, `server_state_machine`,
`server_skips_quality_below_version_6_and_numbers_blocks_modulo_256`, `server_timers_follow_the_diagram`,
`server_and_client_agree_over_the_channel` (the two ends of this crate, so they show agreement, not Windows). Mutation checks,
each reverted and each failing a test: allowing a second channel, not setting the transport, not counting ignored PDUs, not
freeing the channel on close, not counting dropped events, no confirm bound, skipping quality only for the client, not
checking the offered formats, not checking the training echo, not advancing the block number, each of the three timers at
`>` instead of `>=`, the first block number, the format-number bound and not clearing a confirmed block.

## The server over UDP

Added 2026-12-04 from MS-RDPEA 3.1.5 (the arrows 7 to 16), 3.1.1.5, 3.3.5.1.1.4, 3.3.5.1.1.5, 3.3.5.1.1.6, 3.3.5.2.1.3,
3.3.5.2.1.4, 3.3.5.2.1.5, 2.2.3.6.1 and 2.2.3.7, all read through `openspecs_read`. Not read for this change: 3.3.2 and the
product notes with Windows' timeouts (the durations are the caller's), 3.3.5.2.1.6 to 3.3.5.2.1.8 again. Sans-I/O: the server
returns the datagrams (`ServerOutput::udp`, `send_sample_udp`, `send_sample_encrypted`) for the client's `wDGramPort`
(`client_udp_port`) and takes datagrams with `receive_udp`; the socket, MS-RDPEUDP and every timer are the caller's.

| Arrow | Event | What `SndServer` does |
| --- | --- | --- |
| 7, 8 | the Training step | `ServerPolicy::udp` is `Some` and the client's port is nonzero: the Training PDU goes in `ServerOutput::udp` and the state is `AwaitUdpTrainingConfirm`; otherwise it goes over the channel as before |
| 9, 10 | Training over UDP, confirm | `receive_udp` takes the confirm only if it echoes `wTimeStamp` and `wPackSize` (else `Err`, state kept); the Crypt Key PDU is queued in `ServerOutput::send` (the channel: 3.3.5.1.1.6 says only virtual channels) and `ServerEvent::UdpReady` is raised |
| 11 | timeout | `poll` sends the same Training PDU again for `training_retries` times ("additional Training PDUs ... several retries", 3.3.5.1.1.5), then trains over the channel with `ServerEvent::UdpFallback` |
| 12, 13 | Crypt Key sent / failed | state `ReadyUdp`; `crypt_key_failed` (caller reports the failure) falls back like arrow 11, allowed only before any sample went out |
| 14 | data | `send_sample_udp`: UDP Wave PDUs, `cFragNo` from 0, and a UDP Wave Last PDU (3.3.5.2.1.4; both versions at least 5, else `NotAllowed`); `send_sample_encrypted`: one Wave Encrypt PDU through the caller's `WaveCipher` |
| 15 | Wave Confirm | taken in `ReadyUdp` from `receive_udp` and from `receive` |
| 16 | failure | `close` as before |

Chosen, **unverified** readings:

- **A valid port** is any nonzero `wDGramPort` (the text does not define "valid"). The Training PDU is the same encoding over UDP as over the channel.
- **The `Audio FragData` signature** is the first 8 octets of SHA-1 over the 32-octet `Seed`, `cBlockNo`, three zero octets and the **audio data**
  (2.2.3.6.1 says "the same as" 3.3.5.2.1.3). For a UDP Wave the audio is not encrypted, so the "field data" in the hash is read as the audio and
  there is no circularity; `frag_signature` is the function. `wTotalSize` is the length of the whole `Audio FragData` including the signature
  (as for the assembler). A sample of at most 0xFFF8 octets fits; more is refused. `fragment_size` (default 1200) is this crate's.
- **The Wave Confirm over UDP** (arrow 15): 3.2.5.2.1.6 says the same channel the sample came on, and no confirm is owed on an unreliable transport,
  so a client may send none; the server accepts one from either path.
- **Retries** resend the first Training PDU unchanged so a confirm of any attempt matches; the number and the interval are the caller's.
- **The Wave Encrypt keying is still an owner question.** 3.3.5.2.1.3 hashes "the field data" into the RC4 key, and that data is the encrypted data
  it produces. The server therefore does not guess: `WaveCipher::seal(seed, block_no, audio)` returns the data and the signature, the server checks
  only that the length is unchanged, and sends the signature only when both versions are at least 5. No `WaveCipher` is shipped.
  Rows `rdpsnd::udp_wave_encrypt_decryption_and_signature` (the client side) stays open.
- **UDP is for samples only**: `send_sample` (WaveInfo and Wave) is refused in `ReadyUdp`, and a Training over UDP is only the initial one.

Tests (`tests/rdpsnd.rs`): `server_over_udp`, `server_udp_is_attempted_only_for_a_valid_port_and_a_policy`,
`server_crypt_key_failure_falls_back_to_the_channel`, `server_udp_wave_needs_versions_of_five_and_bounds_fragments`,
`server_wave_encrypt_goes_through_the_callers_cipher`. Mutation checks, each reverted and each failing a test: the port test, the retry
boundary, the retry count, the echo check on the UDP confirm, the Crypt Key not sent, the block number in the signature, each side of the
version-5 rule, the signature gate on Wave Encrypt, the cipher length check, `crypt_key_failed` after a sample, the last-fragment choice, a
Wave Confirm over UDP, not recording the port.
