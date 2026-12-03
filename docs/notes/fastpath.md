# Notes: row `rdp.fastpath`

Sections of MS-RDPBCGR read through `openspecs_read`, and what was taken from each. No spec text is held here.

| Section | Status | Facts taken |
| --- | --- | --- |
| 2.2.8.1.2 | read | Input PDU header: `fpInputHeader` (action low 2 bits, `numEvents` 4 bits, flags top 2 bits), `length1`/`length2`, optional FIPS info, optional 8-octet `dataSignature`, optional `numEvents` octet after the signature when the nibble is zero, then events. Flag values 0x1 secure checksum, 0x2 encrypted. |
| 2.2.8.1.2.1 | read | FIPS information: `length` (2) MUST be 0x0010, `version` (1), `padlen` (1). |
| 2.2.9.1.2 | read | Output PDU header: action, 4 reserved bits MUST be zero, flags; same length forms; FIPS info and signature in the same order. |
| 2.2.9.1.2.1 | read | `updateHeader` (code low 4 bits, fragmentation bits 4-5, compression top 2 bits), optional `compressionFlags`, `size` (2), data. Code and fragmentation tables. Compression value 0x2 is the only one listed. |
| 2.2.9.1.2.1.1, 2.2.9.1.2.1.2 | read | Palette and bitmap fast-path updates: the body is the same `Palette Update Data` / `Bitmap Update Data` as the slow path, which `display.rs` decodes. |
| 3.2.5.9.3.1 | read | Valid fragment sequences (FIRST, LAST or FIRST, NEXT..., LAST), reassembly in arrival order, deviation SHOULD disconnect, all fragments share `updateCode` and compression. |
| 3.3.5.9.3 | read | Enhanced RDP Security means no FIPS info or signature; with Standard RDP Security the data after the signature may be encrypted; updates over 50 octets SHOULD be compressed. |
| 5.3.8 | read | Layout figures only (images); no text facts beyond the above. |
| 4.7 | read | The one annotated fast-path dump: input PDU `c4 11`, signature, 7 ciphertext octets; used verbatim in `tests/fastpath.rs`. A search for output dumps in section 4 found none. |
| 2.2.9.1.2.1.3 to .11 | not read | Per-update pages (sync, pointer position, hidden, default, color, new, cached, surface commands, large pointer). Their bodies are carried opaque; the code values come from the 2.2.9.1.2.1 table. |
| 2.2.8.1.1.1.2 | not read | The `compressedType` flag values `compressionFlags` reuses. |
| 5.3.6 | not read | MAC and encryption; nothing is implemented. |

## Unverified

- No section 4 dump covers an output PDU or a fragmented update; all output vectors are DERIVED from the field tables.
- Whether the optional `numEvents` octet is inside or outside the encrypted region is not stated; it is treated as clear, between the signature and the events.
- Whether `fipsInformation` can appear without the encrypted flag is not stated; the decoder follows the caller's `fips` argument, not the flags.
- Byte order of the FIPS `length` field is taken as little-endian from the general rule of 2.2, not from a dump.
- The undefined compression value 0x1 is rejected as `Invalid`; a lenient reader might ignore it.
- A fast-path input PDU with a header `numEvents` of zero and a separate octet of zero decodes with 0 events; encode refuses zero events.

## Decisions

- `length` accepts the full 15-bit range (0x7FFF); the specification's 16,383 is a SHOULD, exported as `RECOMMENDED_MAX_PDU_LENGTH` but not enforced. Encode uses the shortest length form; decode accepts a two-octet form for a small length.
- Decoders take the buffer of a stream and return the octets consumed; `pdu_length` reads only the length field so a reader knows how much to wait for.
- Slow-path action 0x3 is `Unsupported`, any other non-zero action `Invalid`.
- `Reassembler` takes a caller-chosen bound (`DEFAULT_MAX_REASSEMBLED` of 4 MiB is this crate's choice, not the specification's), grows only by octets that arrived, and returns to idle on any error. A `Single` inside a sequence is a deviation and rejected, as is a `First` inside one.
- Compressed updates (compression field set) are `Unsupported` in the reassembler even if `compressionFlags` might mark the payload uncompressed; framing still parses them.
- Encrypted PDUs keep `fpInputEvents` / `fpOutputUpdates` as opaque octets; `decoded_events` and `parse_updates` return `Unsupported`. The MAC is never checked.

## Left out

- Encryption, MAC generation and verification, compression, the update bodies other than the bitmap and palette hand-off, and the FIPS padding.
- Capability gating (General and Multifragment Update capability sets), and the Multifragment maximum request size.

## Figures pass, 2026-12-02 (re-synced `openspecs`, bit diagrams as tables, and `windows.zip` PDFs)

Sources: MS-RDPBCGR 2.2.8.1.2 (bit diagram), 3.2.5.8.1.2, and Figures 11 and 12 of 5.3.8 (the non-FIPS and FIPS fast-path packet layouts). `openspecs` carries only `[image: ...]` placeholders for them; the PNGs were read from `[MS-RDPBCGR].pdf` in `D:\reference\msos\zips\windows.zip`.

- **The `numEvents` octet is encrypted.** The 2.2.8.1.2 diagram puts the optional `numEvents` after `dataSignature`; 3.2.5.8.1.2 says the data following the optional `dataSignature` can be encrypted; the figures draw header, length, [FIPS information,] MAC signature as unencrypted and one grey "Data" box as encrypted, with nothing between the signature and the data. So the count octet is inside the encrypted region. Change: for an encrypted PDU `InputPdu::decode` no longer reads a clear count octet (header count 0 gives `num_events` 0 and all octets after the signature in `events`); `encode` of an encrypted PDU writes no separate octet, accepts `num_events` 0 to 15 and refuses more. Test: `encrypted_event_count_octet_is_part_of_the_ciphertext` (fails before: the count octet was taken out of the ciphertext). No existing assertion changed. This rests on figure plus text, not a dump (4.7 has one event).
- Still open: FIPS `length` byte order (little-endian by the general rule), `fipsInformation` without the encrypted flag, compression value 0x1, output-PDU vectors (no dump exists).
