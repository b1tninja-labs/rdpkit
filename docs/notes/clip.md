# Notes: row `rdp.clipboard` (MS-RDPECLIP PDUs)

Read through `openspecs_read` on 2026-12-02. No specification text is held here; facts are listed by reference.
Hand-off for whoever updates `docs/sources.md`.

| Section (MS-RDPECLIP) | Status | Facts taken |
| --- | --- | --- |
| 2.2.1 (`CLIPRDR_HEADER`) | read | `msgType` (2), `msgFlags` (2), `dataLen` (4, body size after the header); msgType values 1 to 0xB; flags `CB_RESPONSE_OK` 1, `CB_RESPONSE_FAIL` 2, `CB_ASCII_NAMES` 4 |
| 2.2.2.1, 2.2.2.1.1, 2.2.2.1.1.1 (Capabilities) | read | `cCapabilitiesSets` (2), `pad1` (2, ignored), sets of type (2) + `lengthCapability` (2, includes those 4 octets); only General (type 1, 12 octets: version, `generalFlags`); flags 0x02, 0x04, 0x08, 0x10, 0x20; absent General set means flags 0 |
| 2.2.2.2 (Monitor Ready) | read | Header only, flags 0 |
| 2.2.2.3 (Temporary Directory) | read | Header plus 520-octet null-terminated UTF-16 `wszTempDir`, tail SHOULD be null |
| 2.2.3.1, 2.2.3.1.1(.1), 2.2.3.1.2(.1) (Format List) | read | Short entry: `formatId` (4) + 32-octet name (ASCII 8 or UTF-16, truncated, zeros if unnamed); long entry: `formatId` (4) + null-terminated UTF-16 name (a single null if unnamed); form chosen by `CB_USE_LONG_FORMAT_NAMES` in the General set; `CB_ASCII_NAMES` for short ASCII lists |
| 2.2.3.2 (Format List Response) | read | Header only, OK or FAIL flag MUST be set |
| 2.2.5.1, 2.2.5.2 (Format Data Request / Response) | read | Request: `requestedFormatId` (4), flags 0. Response: OK or FAIL flag, body is generic, packed metafile or packed palette data |
| 4.1.1 to 4.1.6, 4.4.1, 4.4.2 | read | Vectors in `tests/clip.rs`; each round-trips byte for byte |
| 1.7 (versioning), 3.x (sequencing, who sends what, when the flag is considered negotiated) | not read | The form of Format List is an argument to `decode`; the state machine is not modelled |
| 2.2.4 (Lock / Unlock), 2.2.5.3, 2.2.5.4 (File Contents), 2.2.5.2.1 to 2.2.5.2.3 (metafile, palette, file list payloads), 4.2, 4.3, 4.4.3 to 4.4.6, 4.5 | not read | Those msgTypes decode as `ClipPdu::Opaque`; payloads stay opaque bytes. File-list descriptors are not implemented |
| 5 (Security) | not read | The untrusted-data warning in the module docs is this crate's own statement, not taken from that section |

## Decisions

- The buffer must be exactly one PDU. Shorter than `dataLen` is `Truncated`; longer is `Invalid`. Reassembly is `channel`'s job.
- Unknown or undecoded `msgType` is `ClipPdu::Opaque` (flags and body kept), not an error, and re-encodes exactly. Chosen so a relay or a later row can handle them.
- Flags the text fixes are enforced on decode (`MUST` be 0 for Monitor Ready, Capabilities, Temp Directory, Format Data Request; exactly one of OK or FAIL on the three response PDUs, so both or neither is `Invalid`; Format List flags only `CB_ASCII_NAMES`, and not with long names). A peer that sends otherwise is refused.
- `pad1` of the Capabilities PDU is dropped and written as zero. Unknown capability set types are kept as `Unknown`. A General set whose length is not 12 is `Invalid`.
- The Temporary Directory tail after the first null is neither checked nor kept; a non-zero tail therefore does not round-trip. Encode needs at most 259 UTF-16 units.
- Strings must be valid UTF-16 (unpaired surrogates are `Invalid`); long names with no terminator are `Invalid`. Short names are raw 32-octet blocks and are not interpreted.
- Format Data Response bytes are never interpreted, and the module documents them as untrusted.

## Inconsistencies and unverified points

- The 4.1.4 annotation prints the path in lower case (`c:\docume~1\...`), while the octets are upper case (`43 00` is `C`). The test follows the octets.
- 2.2.1 says `CB_ASCII_NAMES` is for "the Short Format Name variant of the Format List Response PDU"; 2.2.3.1 puts it on the Format List PDU. This crate follows 2.2.3.1 and the 4.x dumps' sense (it is a Format List flag).
- 4.1.1 and 4.1.3 label the flags field `capabilityFlags`, the structure page calls it `generalFlags`; same field.
- The 4.4.2 dump is printed from offset 0x10, as an excerpt of a larger capture; the header and body in it are complete.
- Whether the spec requires Format List to be decoded with the flags in effect at that moment (versus the flags of the sender's own General set) was not read (section 3.1.5.2.x); the caller supplies the boolean.
- The Short Format Names test vector is constructed, not taken from the specification.
