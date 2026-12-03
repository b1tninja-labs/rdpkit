# Notes: row `rdp.mcs` (MCS Connect-Initial / Connect-Response)

What was read for `src/mcs.rs` and `tests/mcs.rs`, by reference. No specification text is held here.
This file is a hand-off for whoever updates `docs/sources.md`.

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-RDPBCGR 2.2.1.3 | read | Connect Initial is TPKT, 3-octet X.224 Data TPDU, BER `mcsCi` (T.125 11.1), then GCC data as `userData`; `userData` size caps (1024 / 4096) exist and are not enforced here |
| MS-RDPBCGR 2.2.1.4 | read | Connect Response is TPKT, X.224 Data TPDU, BER `mcsCrsp` (T.125 11.2), GCC data as `userData` |
| MS-RDPBCGR 4.1.3 | read | Client dump (416 octets): tag, field order, INTEGER widths; used as a decode vector. Only the BER part was used; the GCC and client data blocks are left opaque |
| MS-RDPBCGR 4.1.4 | read | Server dump (337 octets): used as a byte-exact round-trip vector |
| ITU-T T.125 (02/98) clause 7, ASN.1 | read (PDF via `pdftotext`; the `itu_*` server did not know T.125 on 2026-12-02) | `Connect-Initial` is `[APPLICATION 101] IMPLICIT SEQUENCE` (callingDomainSelector, calledDomainSelector, upwardFlag, targetParameters, minimumParameters, maximumParameters, userData); `Connect-Response` is `[APPLICATION 102]` (result, calledConnectId, domainParameters, userData). `DomainParameters` is eight `INTEGER (0..MAX)` in the order the code uses: maxChannelIds, maxUserIds, maxTokenIds, numPriorities, minThroughput, maxHeight, maxMCSPDUsize, protocolVersion. Layout-mode extraction garbles that block; `pdftotext -raw` gives it cleanly, which replaces the earlier reliance on the 4.1.3/4.1.4 annotations. `Result` is `ENUMERATED` 0 (rt-successful) to 15 (rt-user-rejected) with no extension marker in the BER type |
| ITU-T T.125 clause 9 | read | Connect MCSPDUs use BER in every protocol version; they are "unlimited in size" (so the 1024/4096 caps on `userData` are MS-RDPBCGR's, not T.125's) |
| ITU-T T.125 clauses 11.1, 11.2 | read | Table 11-1 and 11-2 contents match the ASN.1 fields. Selectors are octet strings and may be empty; the target parameters shall lie between minimum and maximum (not checked by the codec); `userData` is an arbitrary octet string that may be empty; a provider may answer an unacceptable Connect-Initial with a Connect-Response carrying a failure `Result`, which is why the decoder returns non-successful results |
| ITU-T X.690 (02/2021) 8.1.2.4, 8.1.3, 8.2, 8.3, 8.4 | read (`itu_read`) | High-tag-number identifier for tag numbers of 31 or more, definite short/long length forms, indefinite form and 0xFF excluded, BOOLEAN true is any non-zero octet, minimal two's-complement INTEGER (8.3.2, 8.3.3), ENUMERATED as INTEGER |
| ITU-T X.690 8.7, 8.9 | read in part | Primitive OCTET STRING; SEQUENCE is constructed. Constructed OCTET STRING is not accepted |
| ITU-T X.224 (11/1995) 13.7 | read (PDF) | The Data TPDU `02 f0 80` is confirmed: LI 2, code 1111 000y with ROA 0, EOT 1 and TPDU-NR 0. See `docs/notes/x224.md` |
| ITU-T T.124 / GCC | not read | `userData` is opaque |

## Decisions

- The packet includes TPKT and the X.224 Data TPDU, as in the dumps. `unframe` requires the buffer to be exactly one TPKT.
- `maxChannelIds` and the other fields are held as `u32`. Larger values are `Unsupported`.
- Dump inconsistency, settled: 4.1.3 writes 65535 as `02 02 ff ff`, 4.1.4 writes 65528 as `02 03 00 ff f8`. T.125 clause 7 declares every `DomainParameters` field `INTEGER (0..MAX)`; X.690 8.3.3 makes the contents a two's-complement number, so `ff ff` is -1 (outside the type), and 8.3.2 makes `00 ff ff` the only shortest form of 65535. The 4.1.3 spelling is therefore non-canonical (and, strictly, out of range), and the 4.1.4 spelling is the conforming one. Decision: the decoder accepts the unsigned reading of `ff ff` (and of any one-octet value with bit 8 set, such as `02 01 ff` = 255) for interoperability with the 4.1.3 form and still rejects a redundant leading zero; the encoder always writes the X.690 form, so the Connect Initial vector decodes and re-encodes five octets longer, while the Connect Response vector is byte-exact. Tests: `integer_65535_dump_form_is_accepted_and_x690_form_is_written`, `integer_padding_follows_x690_8_3_2`. Whether real servers accept the padded form in a Connect Initial is unverified; MS-RDPBCGR says nothing about it in the sections read.
- The Data TPDU is `x224::DATA_TPDU_HEADER`; a Data TPDU with EOT clear (a TSDU split over several TPDUs) is rejected, not reassembled.
- BOOLEAN encodes as `ff`/`00`; any non-zero decodes as true.
- Application tag is the two-octet high-tag form `7f 65` / `7f 66`, as in the dumps; other tag spellings are rejected.

## Review follow-up, 2026-12-02 (finding B2)

- **A padded INTEGER (`02 04 00 00 ff ff`) is not BER and stays rejected.** The finding assumed BER allows what DER forbids.
  X.690 8.3.2 sits in clause 8 (the basic encoding rules, which BER, CER and DER share) and says the first contents octet and
  bit 8 of the second shall not be all zeros or all ones, with a note that the value is always encoded in the fewest octets.
  The only place clause 8 grants a sender's option to use more octets than necessary is the long-form length (8.1.3.5 note 2),
  not INTEGER. T.125 clause 9 selects BER for connect PDUs, so a padded INTEGER is not a valid encoding of T.125 either. The
  decoder therefore keeps rejecting it. The one deliberate leniency remains the unsigned reading of `ff ff` (and of a
  single octet with bit 8 set), which exists because the MS-RDPBCGR 4.1.3 dump spells 65535 that way; no source seen spells a
  padded form. If a peer that pads is ever found, tolerance would be a documented interop choice, not a reading of X.690.
  The encoder writes the minimal form. Test: `padded_integer_is_not_ber_and_stays_rejected` (the existing
  `integer_padding_follows_x690_8_3_2` is unchanged).

## Unverified

- Behaviour on a `Result` other than successful: the decoder returns the PDU; MS-RDPBCGR guidance on that was not read.
- The `userData` size limits of 2.2.1.3 are not checked.

## Left out

Connect-Additional and Connect-Result (RDP does not use them, not read for this row), GCC/T.124 and the client/server data blocks, the PER-encoded MCS PDUs (Erect Domain, Attach User, Channel Join, Send Data), and the 4.1.3 / 4.1.4 sections beyond the BER part.

## Figures pass, 2026-12-02 (re-synced `openspecs`, bit diagrams as tables, and `windows.zip` PDFs)

Source: `T.125-1998-02.pdf` (`pdftotext -raw`), clauses 7, 9 and 11; MS-RDPBCGR 4.1.5 to 4.1.8.x annotations. The PER domain PDUs are encoded in `session.rs`, not in this module; this is the check of that layout.

- T.125 clause 9, version 2: connect PDUs are BER and all domain MCSPDUs are "the ALIGNED variant of BASIC-PER" applied to `DomainMCSPDU` of clause 7. Clause 7 (the `[APPLICATION n] IMPLICIT SEQUENCE` module, no extension markers) is what RDP uses; the `...`-bearing modules belong to version 3. That is why the dumps have no CHOICE extension bit and no sequence extension bits.
- Derived layouts, each equal to its dump: `DomainMCSPDU` is a 6-bit index (`erectDomainRequest` 1, `attachUserRequest` 10, `attachUserConfirm` 11, `channelJoinRequest` 14, `channelJoinConfirm` 15, `sendDataRequest` 25, `sendDataIndication` 26); optional components are bits right after the index (`AttachUserConfirm.initiator`, `ChannelJoinConfirm.channelId`); `Result` is `ENUMERATED` of 16 values in 4 bits; `UserId` is `INTEGER 1001..65535` as two aligned octets less 1001; `ChannelId` `INTEGER 0..65535` as two aligned octets; `DataPriority` 2 bits, `Segmentation` a 2-bit string, then an aligned unconstrained `userData` length (`70` is high plus begin and end); `ErectDomainRequest` fields are `INTEGER (0..MAX)`: an aligned length octet then the value. The first octets `04`, `28`, `2e`, `38`, `3e`, `64`, `68` follow. The 4.1.7 and 4.1.8.1.2 annotations show the same bit rows.
- X.224 `02 f0 80` was already settled (`docs/notes/x224.md`). No code change here; `session.rs` agrees with all of the above and is not mine to edit.
- Still open: whether real servers accept a padded INTEGER in a Connect Initial.
