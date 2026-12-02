# Notes: row `rdp.input`

Sections of MS-RDPBCGR read through `openspecs_read`, and what was taken from each. No spec text is held here.

| Section | Status | Facts taken |
| --- | --- | --- |
| 2.2 (Message Syntax) | read in part (search hit) | Multi-byte fields are little-endian unless stated. |
| 2.2.8.1.1.3.1 | read | `numEvents` (2) then `pad2Octets` (2) after the 18-byte share data header; the padding is ignored by the receiver. |
| 2.2.8.1.1.3.1.1 | read | `eventTime` (4, ignored by server), `messageType` (2), data. Type codes for sync, unused, scancode, unicode, mouse, mouse-x, relative mouse. |
| 2.2.8.1.1.3.1.1.1 | read | Keyboard event: flags (2), keyCode (2), pad (2); flag values. |
| 2.2.8.1.1.3.1.1.2 | read | Unicode keyboard event: flags (2, only release defined), code (2), pad (2). |
| 2.2.8.1.1.3.1.1.3 | read | Pointer event: flags, x, y (2 each); flag values including the wheel mask. |
| 2.2.8.1.1.3.1.1.4 | read | Extended pointer: same layout, own flag values. |
| 2.2.8.1.1.3.1.1.5 | read | Sync: pad (2), toggleFlags (4); flag values. |
| 2.2.8.1.1.3.1.1.6 | read | Unused event is 6 octets of padding; only its type code and size are used. Not decoded. |
| 2.2.8.1.1.3.1.1.7 | not read | Relative mouse (type code known only from 2.2.8.1.1.3.1.1). Not decoded. |
| 2.2.8.1.2 | read | Header byte layout (action low 2 bits, numEvents, flags), length forms, FIPS info, signature, optional numEvents. Only the meaning of `numEvents` is used. |
| 2.2.8.1.2.2 | read | Event header: eventFlags in the low 5 bits, eventCode in the high 3; code values. |
| 2.2.8.1.2.2.1 to .5 | read | Keyboard (header + 1 octet), unicode (header + 2), mouse and mouse-x (header + 6, header flags zero), sync (header only, toggles in the 5 flag bits); flag values. |
| 2.2.8.1.2.2.6 | read | QoE timestamp: header + 4 octets. Not decoded (needs the Input Capability Set flag). |
| 2.2.8.1.2.2.7 | not read | Relative mouse. Not decoded. |
| 2.2.8.1.2.1 | not read | FIPS information. |
| 2.2.8.1.1.1, 2.2.8.1.1.2, 2.2.8.1.1.3 | not read | Share headers, security headers, the PDU wrapper. |
| 4.7 | read | The only annotated input dump in section 4: a fast-path mouse move, header byte 0xc4 (secure-checksum + encrypted, 1 event), decrypted event bytes `20 00 08 ab 02 6f 01`. The decrypted event is the test vector. |

Slow-path vectors: section 4 has no annotated slow-path input PDU (checked the outline and a search), so the slow-path test bytes are derived from the field tables, not from a dump.

## Unverified

- Slow-path event field order and widths come from the bit-layout tables; no dump confirms them. Little-endian is taken from 2.2 and confirmed for fast-path by 4.7.
- Decoding rejects nonzero fast-path mouse header flags (the spec says they MUST be zeroed) as `Invalid`. A lenient reader may prefer to ignore them.
- Whether a `numEvents` of 0 in the slow-path list is legal was not looked up; it is accepted.

## Left out

- Share control / share data headers, security headers (basic, non-FIPS, FIPS), TPKT/X.224/MCS wrapping.
- The fast-path PDU header: `fpInputHeader`, `length1`/`length2`, FIPS info, `dataSignature`, optional `numEvents`, and encryption. The event-array functions take and return already-decrypted event bytes and the count.
- Relative mouse event (slow and fast path), the unused event, and the fast-path QoE timestamp event; decode returns `Error::Unsupported`.
- Semantic rules (wheel events ignoring x/y, the PAUSE key sequence, capability gating).
