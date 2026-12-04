# Notes: audio input redirection (`src/rdpeai.rs`)

Rows `Audio input redirection PDUs`, `Audio input client driver` and `Audio input channel against a live server` in
`ROADMAP.md`. Read on 2026-12-04 through `openspecs_read` (MS-RDPEAI; the document is in the store, and its change
table lists one change, Windows Server 2025 added to Appendix A). The owner's direction of 2026-12-04 (native
first-party libraries, every redirection channel in scope) put it on the ladder. No specification text is held here.

## What was read

| Source | Status | Facts confirmed |
| --- | --- | --- |
| MS-RDPEAI 2.1 | read | Dynamic channel `AUDIO_INPUT`, the name of the listener on the client |
| 2.2.1 | read | One-octet header, `MessageId` 1 to 7 |
| 2.2.2.1, 2.2.2.4, 2.2.4.1 | read | Version (u32, 1 or 2), Open Reply (`HRESULT`), Format Change (`NewFormat`): five octets each |
| 2.2.2.2 | read | Sound Formats: `NumFormats`, `cbSizeFormatsPacket` (arbitrary and ignored from the server; from the client the PDU size without `ExtraData`), the `AUDIO_FORMAT` array of MS-RDPEA 2.2.2.1.1, optional ignored `ExtraData`; PCM is the minimum |
| 2.2.2.3 and 2.2.2.3.1 | read | Open: `FramesPerPacket`, `initialFormat`, then the format fields; `WAVE_FORMAT_EXTENSIBLE` (0xFFFE) needs `cbSize` 22 and a `WAVEFORMAT_EXTENSIBLE` (valid bits, channel mask of the 18 speaker flags, PCM `SubFormat`) |
| 2.2.3.1, 2.2.3.2 | read | Incoming Data (header only) and Data (header and audio to the end of the message) |
| 1.3.1, 1.3.3, 1.7 | read | Initialization order; format change order; capability exchange by the Version PDU |
| 3.1.1, 3.1.4.1, 3.1.5.1, 3.1.5.2, 3.2.1, 3.2.3, 3.2.4 | read | Agreed list is zero-based; current format; device opened or not; the server speaks first; termination is the channel closing |
| 3.2.5.1.1 to 3.2.5.1.8, 3.2.5.2.1, 3.2.5.2.2, 3.2.5.3.1, 3.2.5.3.2 | read | Client behaviour: Version answered with Version; Incoming Data before the formats reply; the reply is a subset of the server's list; Format Change before Open Reply; Incoming Data before each Data; the confirming Format Change, which "MUST always succeed" |
| 3.3.5.1.7, 3.3.5.3.1 | read | The server side of the same exchanges, including the AAC remark (a client that advertised version 1 gets no Format Change for AAC) |
| 4.1.1 to 4.1.8, 4.2.1, 4.2.2, 4.3.1, 4.3.2, 5.1 | read | The dumps used as vectors in `tests/rdpeai.rs`; 5.1 only refers to the core RDP |
| 1.1, 1.2, 1.3.2, 1.4 to 1.6, 1.8, 1.9, 3.1.2, 3.1.3, 3.1.6, 3.1.7, 3.2.2, 3.2.6, 3.2.7, 3.3 (apart from 3.3.5.1.7 and 3.3.5.3.1), 5.2, 6 | not read | Glossary, references, the data transfer figure, timers and the server section; Appendix A (footnote 1 on PCM) |

## Which rules the text states and which are chosen

| Rule | Source |
| --- | --- |
| The server sends the Version PDU first; the client answers with its own, advertising its highest version (1 or 2) | stated (3.1.5.1, 3.2.5.1.1, 3.2.5.1.2); the advertised version being the client's maximum is chosen |
| Incoming Data PDU, then the client's Sound Formats PDU, a subset of the server's list; `cbSizeFormatsPacket` is the PDU size without `ExtraData`; the indices of Open and Format Change refer to this list | stated (3.2.5.1.4, 3.2.5.1.5, 2.2.2.2) |
| Subset means equal in every field including the extra data, in the caller's order | chosen |
| No format in common ends the channel with a violation event | chosen (the text says nothing; PCM is the only minimum) |
| `AudioInputClient::new` refuses a list without `WAVE_FORMAT_PCM` | stated "MUST, at a minimum, support" (2.2.2.2); enforced at construction is chosen |
| Open: a Format Change confirming `initialFormat`, then the Open Reply with the device's `HRESULT` | stated (3.2.5.1.7, 3.2.5.1.8) for the success path; sending the Format Change only on success is chosen |
| Open with an index outside the list, a `FramesPerPacket` of 0 or above `max_frames_per_packet`, or an invalid extensible format: Open Reply `E_INVALIDARG`, device not asked | chosen; `E_INVALIDARG` (0x80070057) was not read in MS-ERREF 2.1.1 (the table was not in the text returned) |
| A backend error code is sent as given; a code with its first bit clear is sent as `E_FAIL` | the HRESULT convention is stated (3.2.5.1.8); the substitution is chosen |
| A second Open while recording releases the device and opens again | chosen |
| A Format Change inside the list is confirmed with the same index; one outside it is ignored with no reply | the confirmation is stated (3.2.5.3.2); the out-of-range case is chosen |
| Each captured packet goes out as Incoming Data immediately followed by Data | stated (3.2.5.2.1, 3.2.5.2.2) |
| Anything but Version first, a second Version, Formats out of turn, a PDU only the client sends, an undecodable PDU, Version 0: the channel is closed and the device released | chosen (the text names no handling of an unexpected PDU) |
| Fixed-size messages (Version, Open Reply, Incoming Data, Format Change, Open) with octets after the last field are errors | chosen (this document states no validation rule); only `ExtraData` and `Data` are open-ended by the text |
| Bounds: 1024 formats on the wire, 256 in the driver, 1 MiB per Data PDU, 192000 frames per packet, 64 queued messages, 256 events | chosen |
| The audio is never in `Debug` or an event | chosen (a microphone stream is private) |

## What stays unverified

- Everything chosen above is unconfirmed against a real Windows server; no capture exists (row `Audio input channel
  against a live server`, ignored stub `rdpeai::live_server_exchange`).
- The 4.1.5 vector is the 4.1.3 body with the size field the text states and zero `ExtraData` to the 0x400 octets of the
  dump (the dump elides its zeros).
- Whether a Windows server accepts a client that replies with an empty or reordered list was not examined.
- `expected_packet_len` (channels times 2 times `FramesPerPacket`, 2.2.2.3) is exposed and not enforced: whether it holds
  for a format that is not 16-bit PCM is unknown.
- `E_INVALIDARG` and `E_FAIL` come from MS-ERREF 2.1.1, whose table was not in the text returned by the store.
- The codec content of the audio is not examined.
