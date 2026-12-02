# Notes: row `rdp.capabilities`

Read through `openspecs_read` on 2026-12-02. No specification text is held here; facts are listed by reference.

| Section | Status | Facts taken |
| --- | --- | --- |
| MS-RDPBCGR 2.2.1.13.1.1.1 (`TS_CAPS_SET`) | read | Header is type (u16) then `lengthCapability` (u16), then data. The length counts the header itself. The type table lists 0x0001 General, 0x0002 Bitmap, 0x0003 Order, 0x000D Input, 0x0014 Virtual Channel, and the other types, which stay opaque. |
| MS-RDPBCGR 2.2.1.13.1.1 (Demand Active PDU data) | read | The set list is `numberCapabilities` (u16), `pad2Octets` (u16), then that many sets; `lengthCombinedCapabilities` counts those three. Used only for the list container. |
| MS-RDPBCGR 2.2.7.1.1 General | read | 24 octets, field order and widths as coded. Fields the spec says are zero or ignored (compression types, update flag, unshare flag, compression level, pad) are written as zero. |
| MS-RDPBCGR 2.2.7.1.2 Bitmap | read | 28 octets; `highColorFlags` and `drawingFlags` are one octet each. |
| MS-RDPBCGR 2.2.7.1.3 Order | read | 88 octets; `orderSupport` is 32 octets. `terminalDescriptor`, `textFlags` and pads are dropped on decode and zero on encode. |
| MS-RDPBCGR 2.2.7.1.6 Input | read | 88 octets; `imeFileName` is 64 raw octets. |
| MS-RDPBCGR 2.2.7.1.10 Virtual Channel | read | 8 octets, or 12 with the optional `VCChunkSize`. |
| MS-RDPBCGR 4.1.12 (Server Demand Active dump) | read | Used as the vector in `tests/caps.rs`: the decrypted combined capabilities, 13 sets, 337 octets. Byte order is little-endian, taken from the dump. The Font set in it is 4 octets (the page says this is a bug); it decodes as `Unknown` with empty data. Windowing is 11 octets, so sets are not aligned. |
| MS-RDPBCGR 4.1.13 (Client Confirm Active dump) | read in part | Only the first paragraph was returned by the read; the dump body was not read or used as a vector. |
| Every other capability set page (2.2.7.1.4-2.2.7.1.5, .7-.9, .11, 2.2.7.2.x, MS-RDPEGDI, MS-RDPERP, MS-RDPRFX sets) | not read | Carried as `Unknown`. |
| MS-RDPBCGR 2.2.8.1.1.1.1 (Share Control Header), T.128 8.4.x | not read | Not needed for the list. |

## Unverified or noted

- The Input flag at 0x0010 is `INPUT_FLAG_UNICODE` in the 2.2.7.1.6 table but `INPUT_FLAG_VKPACKET` in the 4.1.12 annotation. The code keeps raw `input_flags` and names neither.
- Typed sets other than Virtual Channel must have exactly the length of their layout, else `Error::Invalid`. Whether a real peer ever sends a longer General, Bitmap, Order or Input set was not checked; the spec text read does not mention extra trailing data.
- `protocolVersion` is kept as a field and not checked against 0x0200.
- Padding and ignored fields are not preserved, so a typed set re-encodes to the same bytes only when those were zero (the Order and Input sets in the 4.1.12 dump are not).

## Left out

- Demand Active and Confirm Active PDU bodies (share ID, source descriptor, lengths, session ID) and the Share Control Header.
- All capability sets other than the five above, including flag and enum names beyond the raw integers.
- Direction-specific rules (client versus server, "MUST be set") are not enforced.
