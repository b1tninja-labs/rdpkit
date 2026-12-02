# Notes: row `rdp.mcs` (MCS Connect-Initial / Connect-Response)

What was read for `src/mcs.rs` and `tests/mcs.rs`, by reference. No specification text is held here.
This file is a hand-off for whoever updates `docs/sources.md`.

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-RDPBCGR 2.2.1.3 | read | Connect Initial is TPKT, 3-octet X.224 Data TPDU, BER `mcsCi` (T.125 11.1), then GCC data as `userData`; `userData` size caps (1024 / 4096) exist and are not enforced here |
| MS-RDPBCGR 2.2.1.4 | read | Connect Response is TPKT, X.224 Data TPDU, BER `mcsCrsp` (T.125 11.2), GCC data as `userData` |
| MS-RDPBCGR 4.1.3 | read | Client dump (416 octets): tag, field order, INTEGER widths; used as a decode vector. Only the BER part was used; the GCC and client data blocks are left opaque |
| MS-RDPBCGR 4.1.4 | read | Server dump (337 octets): used as a byte-exact round-trip vector |
| ITU-T T.125 (02/98) clause 7, ASN.1 | read in part (PDF via pdftotext) | Field order of `Connect-Initial` (APPLICATION 101) and `Connect-Response` (APPLICATION 102); `Result` enumeration values 0..15. The `DomainParameters` block extracts garbled, so its field order comes from the 4.1.3 and 4.1.4 annotations |
| ITU-T T.125 clause 11.1, 11.2 | not read | Only referenced by MS-RDPBCGR |
| ITU-T X.690 (02/2021) 8.1.3, 8.2, 8.3, 8.4 | read (PDF; `itu_read` index was stale) | Definite short/long length forms, indefinite form and 0xFF excluded, BOOLEAN true is any non-zero octet, minimal two's-complement INTEGER, ENUMERATED as INTEGER |
| ITU-T X.690 8.7, 8.9 | read in part | Primitive OCTET STRING; SEQUENCE is constructed. Constructed OCTET STRING is not accepted |
| ITU-T X.224 13.7 | not read | The Data TPDU `02 f0 80` is taken from the 4.1.3 dump only |
| ITU-T T.124 / GCC | not read | `userData` is opaque |

## Decisions

- The packet includes TPKT and the X.224 Data TPDU, as in the dumps. `unframe` requires the buffer to be exactly one TPKT.
- `maxChannelIds` and the other fields are held as `u32`. Larger values are `Unsupported`.
- Dump inconsistency: 4.1.3 writes 65535 as `02 02 ff ff` (unsigned), 4.1.4 writes 65528 as `02 03 00 ff f8` (X.690 form). The decoder reads INTEGERs as unsigned and rejects a redundant leading zero. The encoder writes the X.690 form. The Connect Initial vector therefore decodes, and re-encodes five octets longer; the Connect Response vector is byte-exact. Whether real servers accept the padded form in a Connect Initial is unverified.
- BOOLEAN encodes as `ff`/`00`; any non-zero decodes as true.
- Application tag is the two-octet high-tag form `7f 65` / `7f 66`, as in the dumps; other tag spellings are rejected.

## Unverified

- The X.224 Data TPDU bytes (no read of X.224 13.7).
- Behaviour on a `Result` other than successful: the decoder returns the PDU; MS-RDPBCGR guidance on that was not read.
- The `userData` size limits of 2.2.1.3 are not checked.

## Left out

Connect-Additional and Connect-Result (RDP does not use them, not read for this row), GCC/T.124 and the client/server data blocks, the PER-encoded MCS PDUs (Erect Domain, Attach User, Channel Join, Send Data), and the 4.1.3 / 4.1.4 sections beyond the BER part.
