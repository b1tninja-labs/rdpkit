# Notes: row `rdp.share`

Read through `openspecs_read` on 2026-12-02. No specification text is held here; facts are listed by reference.

| Section | Status | Facts taken |
| --- | --- | --- |
| MS-RDPBCGR 2.2.8.1.1.1.1 (Share Control Header) | read | `totalLength` (2, counts the header), `pduType` (2: low 4 bits type, upper 12 bits `PDUVersion`), `pduSource` (2). Type values 1, 3, 6, 7, 0xA. `totalLength` 0x8000 may be a T.128 FlowPDU and is to be ignored. |
| MS-RDPBCGR 2.2.8.1.1.1.2 (Share Data Header) | read | 18 octets with the control header: `shareID` (4), `pad1` (1), `streamID` (1), `uncompressedLength` (2), `pduType2` (1), `compressedType` (1), `compressedLength` (2). The `pduType2`, stream and compression flag tables. |
| 2.2.1.13.1 and 2.2.1.13.2 (Demand and Confirm Active, whole PDU) | read | Only the TPKT, X.224, MCS and security header framing; the body is in the `.1` subsections. Not implemented here. |
| 2.2.1.13.1.1 (`TS_DEMAND_ACTIVE_PDU`) | read | Field order: header, `shareID`, `lengthSourceDescriptor`, `lengthCombinedCapabilities`, descriptor, count, pad, sets, `sessionId` (4, ignored by client). |
| 2.2.1.13.2.1 (`TS_CONFIRM_ACTIVE_PDU`) | read | As above with `originatorID` (2, MUST be 0x03EA) after `shareID`, and no `sessionId`. |
| 2.2.8.1.1.3 and 2.2.8.1.1.3.1 (Client Input Event PDU) | read | Share data header, `numEvents`, pad, events; `pduType2` 0x1C. The event list is `input::InputPduData`. |
| 2.2.1.14.1, 2.2.1.15.1, 2.2.1.18.1, 2.2.1.22.1 | read | Synchronize (`messageType` MUST be 1, `targetUser`), Control (`action` 1..4, `grantId` 2, `controlId` 4), Font List and Font Map (four u16 fields, SHOULD values). |
| 4.1.12, 4.1.13 (Demand and Confirm Active dumps) | read | Vectors in `tests/share.rs`: the decrypted PDUs, 359 and 492 octets. |
| 4.1.14, 4.1.15, 4.1.16, 4.1.18 to 4.1.22 | read | Vectors in `tests/share.rs`: client Synchronize, Cooperate, Request Control, Font List; server Synchronize, Cooperate, Granted Control, Font Map. They round-trip byte for byte. |
| 4.1.17 (Client Persistent Key List), 2.2.1.17.1 | read 2026-12-13 | `PersistentKeyList`; the 4.1.17 PDU is a vector |
| 2.2.1.19 to 2.2.1.21, 2.2.1.22 (outer), 2.2.2.x, 2.2.3.1 (Deactivate All), 2.2.13.3.1 (Server Redirection) | not read | The server Synchronize and Control PDUs use the same data layout as the client ones (the dumps show it); their own sections were not read. Deactivate All and Server Redirection are `Error::Unsupported`. |
| 2.2.8.1.1.2.x (security headers), Client Info PDU (2.2.1.11), licensing | not read | Out of scope: the caller strips the security header and passes the share PDU. |
| T.128 sections 8.3, 8.4, 8.5, 8.6, 8.12 | not read | The spec points to them for `uncompressedLength`, source descriptors and FlowPDU; not available through the tools used. |

## Spec inconsistencies and unverified points

- `uncompressedLength` is counted two ways. The client dumps (4.1.14 to 4.1.16) give 8 for a 4-octet body and 12 for an 8-octet body, which is the body plus the four octets from `pduType2` on. The server dumps (4.1.19 to 4.1.22) give 22 and 26, the whole PDU length. The Font List dump (4.1.18) has an uninitialised value (0xda3b), as the page itself says. The text of 2.2.8.1.1.1.2 says only "the uncompressed length of the packet". So the field is not checked on decode; `DataPdu.uncompressed_length` returns it raw, and `None` on encode writes body plus four. The "body plus four" reading is inferred from the dumps, not stated.
- `pad1` holds garbage in the server dumps (0x14, 0xb5, 0x12, 0x45) and `targetUser` is uninitialised in 4.1.19. Both are kept as fields, so those dumps re-encode exactly.
- The Server Synchronize dump (4.1.19) has `streamID` 0, which the text of 2.2.8.1.1.1.2 allows for that PDU only. Not enforced.
- The Share Data Header page says the `PDUVersion` MUST be 1; for the control header alone (2.2.8.1.1.1.1) it gives no value. Decoders of the three PDU kinds here require version 1; `ShareControlHeader::decode` itself does not.
- The `pduType` bit diagram lists `type` before `PDUVersion` across bits 0-3 and 4-15; the dumps (0x0013, 0x0017, 0x0011) confirm type in the low nibble. `tests/share.rs` fails if that or the byte order is wrong.
- The 4.1.13 dump's Input set annotation is printed twice and its `pad2octetsA` is 0x0020 although the field is padding; the 4.1.12 Font set is 4 octets (see `caps.md`). The typed sets drop padding, so the Confirm Active dump does not re-encode exactly inside the capability list; the test asserts the header, lengths and the General set exactly, and a second decode equal to the first.
- The Order set in 4.1.12 and 4.1.13 carries non-zero padding and `textFlags`; the same drop applies.
- `originatorID` is enforced as 0x03EA on both decode and encode because the text says MUST. A peer that sends something else is refused.

## Decisions

- Every entry point takes exactly one PDU, from the control header on. `totalLength` below the buffer is `Invalid`, above it `Truncated`, below 6 `Invalid`.
- Compression: any nonzero `compressedType` (the type nibble or `PACKET_COMPRESSED`, `PACKET_AT_FRONT`, `PACKET_FLUSHED`) is `Error::Unsupported`. A nonzero `compressedLength` with `compressedType` zero is `Error::Invalid`; the spec does not describe that case.
- Data PDUs with a `pduType2` this module does not model decode as `DataBody::Other` with the body undecoded.
- Fixed-size bodies (Synchronize, Control, Font List, Font Map) must be exactly their size.
- Font List and Font Map "SHOULD" values are not enforced.
- Demand Active requires the 4-octet `sessionId`; a PDU without it is `Truncated`.

## Left out

- The Client Info PDU, the security headers and everything below the share PDU (TPKT, X.224, MCS Send Data framing).
- Deactivate All, Server Redirection, and every Data PDU other than the five above.
- Bulk decompression (MPPC) and the compression-related capability negotiation.

## Figures pass, 2026-12-02 (re-synced `openspecs`, bit diagrams as tables, and `windows.zip` PDFs)

- Demand Active header: 2.2.1.13.1 text and diagram (`securityHeader` after `mcsSDin`): see `caps.md` of this pass. The caller strips it before `share`; nothing changes here.
- Uninitialised fields: `flagsHi` is uninitialised unless `SEC_FLAGSHI_VALID` (0x8000) is set (2.2.8.1.1.2.1 to .3); the 4.1.18 and 4.1.19 annotations mark `flagsHi`, `pad1` and `targetUser` as such. Already kept raw.
