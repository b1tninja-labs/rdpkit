# Notes: audio input redirection, server side (`src/rdpeai_server.rs`, `tests/rdpeai_server.rs`)

Rows `Audio input server driver, ...` in `ROADMAP.md`. Read on 2026-12-04 through `openspecs_read` (MS-RDPEAI). The PDUs
are those of `rdpeai` (`rdpeai.md`); this file records the server behaviour. No specification text is held here.

## What was read

| Source | Status | Facts taken |
| --- | --- | --- |
| 3.3.1, 3.3.3, 3.3.4, 3.3.6, 3.3.8 | read | Defer to 3.1.1, 3.1.3, 3.1.4 and 3.1.5.2 (termination); nothing local |
| 3.3.5.1.1 | read | The Version PDU MUST be the first PDU the server sends |
| 3.3.5.1.2, 3.3.5.1.3 | read | The server stores the client's version; it MUST send a Sound Formats PDU after processing the client's Version PDU |
| 3.3.5.1.4, 3.3.5.2.1 | read | The Incoming Data PDU is diagnostic, before the client's Sound Formats PDU and before each Data PDU |
| 3.3.5.1.5 | read | The server MUST store the client's list; it is the final list of the session |
| 3.3.5.1.6, 3.2.5.1.6 | read | The Open PDU after the format exchange; `InitialFormat` is the encoding format, the other fields the capture format (SHOULD) |
| 3.3.5.1.7, 3.3.5.1.8 | read | The client's Format Change PDU confirms the initial format before the Open Reply; an error reply means no audio, and the server MAY send another Open PDU |
| 3.3.5.2.2 | read | The server decodes Data PDUs by the current format and gives the audio to applications |
| 3.3.5.3.1, 3.3.5.3.2 | read | The server picks a new format from the agreed list, keeps decoding in the old one until the client's confirmation, then sets the current format; the AAC remark for clients that advertised version 1 |
| 3.1.1, 3.1.4.1, 3.1.5.1 | read | The agreed list is zero-based; the server starts the initialization when an application records; the first PDU is the Version PDU |

## Which rules the text states and which are chosen

| Rule | Source |
| --- | --- |
| Version PDU first, then the Sound Formats PDU after the client's Version PDU, then the client's list is final | stated |
| `cbSizeFormatsPacket` of the server's Sound Formats PDU is zero | chosen (arbitrary from the server, 2.2.2.2; the 4.1.3 dump has 0x80000000) |
| The client's list is stored as it is, even when it holds a format the server did not offer or is empty | stated (it is "the final list"); no subset check is chosen |
| `open_capture` needs the exchange finished, an index in the agreed list, a positive frame count and a valid extensible format, and no Open PDU awaiting its reply | chosen (the extensible rules are 2.2.2.3.1, checked by `rdpeai::Open::extensible`) |
| A second Open PDU while the device is open is a restart: the driver treats the device as not open until the reply | chosen (the client releases the device first) |
| An HRESULT with the severity bit clear is a success | chosen (MS-ERREF 2.1.1 was not read) |
| A Format Change PDU from the client confirms either the pending change or the initial format of the Open PDU; any other is ignored with an event | stated for the two confirmations (3.3.5.1.7, 3.3.5.3.2); ignoring the rest is chosen |
| One format change at a time | chosen |
| Audio is delivered with the index and format of the current format, which stays the old one until confirmation | stated (3.3.5.3.1, 3.3.5.3.2) |
| A Data PDU with no preceding Incoming Data PDU is delivered with an event; one while the device is not open, or over the bound, is dropped with an event | chosen (the Incoming Data PDU is "for diagnostic purposes", 3.3.5.2.1) |
| A client PDU that is out of sequence, one only the server sends, an Open Reply with no Open PDU outstanding, a repeated Version or Sound Formats PDU, version 0, and an undecodable PDU are violations: the handler asks the manager to close the channel and later PDUs are ignored | chosen (3.1.5 names no handling) |
| The AAC rule for Format Change PDUs is not enforced | not built: the format tags were not read |
| The bounds of `AudioInputServerLimits` (formats 256, Data PDU 1 MiB, queue 64, events 256) | chosen |
| Audio is never in `Debug` or an event | chosen |

## What stays unverified

- Everything chosen above is unconfirmed against a real Windows client; no capture exists (row `Audio input server driver
  against a real client`, ignored stub `rdpeai_server::live_client_exchange`).
- The Version and Open octets follow dumps read for the client (4.1.1, 4.1.6); the server's Sound Formats PDU is derived
  from the field table with the size field zero.
- Whether a Windows client sends its Format Change PDU before the Open Reply when the server's initial format differs from
  the client's preference was not examined.
- The `HRESULT` severity reading.
