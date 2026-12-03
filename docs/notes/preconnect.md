# Notes: row `rdp.preconnect` (MS-RDPEPS pre-connection PDU)

What was read for `src/preconnect.rs` and `tests/preconnect.rs`, by reference. No specification text is held here.
This file is a hand-off for whoever updates `ROADMAP.md` and `docs/sources.md`.

Source access, 2026-12-02: the page JSON under `D:\reference\openspecs\pages\MS-RDPEPS` (one file per section, read
whole; the openspecs MCP tools were not used). The document's title is "[MS-RDPEPS]: Remote Desktop Protocol: Session
Selection Extension". The published-version table on its landing page lists revision 17.0 dated 4/23/2024, class Major.
The document is short: its only message is the pre-connection PDU (one PDU, two versions). It says it lets a TCP/IP
listener hand a connection to the process that implements the "RDP source", and it is "a minor enhancement" to
MS-RDPBCGR (1.3, 1.4).

## Read versus unread

| Section | Status | Facts confirmed |
| --- | --- | --- |
| Landing page (title, revision table) | read | Title and scope as above; revision 17.0 of 2024-04-23. Patent status not on the page (D5 stays open) |
| 1.1 Glossary, 1.2 References | read | "RDP source" and "RDP source ID" defined; normative references are MS-RAI, MS-RDPBCGR, RFC 2119; no informative references |
| 1.3, 1.4, 1.5, 1.6 | read | Overview, relationship, precondition (the client already holds the values for the PDU), applicability (several processes accept on one TCP/IP port). The PDU is sent before any MS-RDPBCGR PDU |
| 1.7 Versioning | read | Two versions, no negotiation on the wire: the version is agreed out of band, and `Id` and `wszPCB` hold what the server type expects, by convention |
| 1.8, 1.9 | read | No vendor-extensible fields, no standards assignments (so no port number is assigned here) |
| 2.1 Transport | read | "TCP/IP". Nothing about TPKT or X.224 framing of this PDU |
| 2.2.1 | read | Introduces both layouts |
| 2.2.1.1 V1 | read | `cbSize`, `Flags` (zero on send, ignored on receipt), `Version` (1 or 2, "SHOULD be ignored by the server"), `Id`; four 32-bit unsigned fields, 16 octets in all |
| 2.2.1.2 V2 | read | V1 header, then `cchPCB` (16-bit count of Unicode characters), then `wszPCB`; the string is "opaque to the protocol" |
| 3.1.2, 3.1.3, 3.1.5, 3.1.5.1, 3.1.5.2 | read | Client: 10 second window from TCP connect for the whole PDU; connect to the server's known address and port; the PDU comes before any MS-RDPBCGR PDU; V1 size is always 16; V2 size is 18 plus 2 * `cchPCB`, and with `cchPCB` 0 there is no `wszPCB` and `cbSize` MUST be 18; the worked example (5 characters, 28 octets) |
| 3.1.1, 3.1.4, 3.1.6, 3.1.7, 3.2.1, 3.2.4, 3.2.7 | read | "None." |
| 3.2.2, 3.2.3, 3.2.6 | read | Server: same 10 second timer (SHOULD for the receiver), listen on the address and port the client uses, disconnect on expiry |
| 3.2.5.1 | read | The receiver rules, implemented in `decode_size` and `PreconnectionPdu::decode_prefix`. Read the 4-octet `cbSize` first, read exactly that many octets and no more; 16 is V1; 18 or more is V2 and the size must be in the expected range; 17 or below 16 SHOULD be refused; `Version` V1 with `cbSize` above 16 SHOULD be refused; for V2, `cbSize` MUST be at least 16 + 2 + 2 * `cchPCB` |
| 4 Examples | read | Three dumps, used verbatim: V1 with `Id` 0xEEC699EB; V2 with the name "TestVM" (7 characters including the NUL, 32 octets); V2 for a Windows Server 2012 R2 VM (a 36-character GUID plus `;EnhancedMode=1` plus NUL, 52 characters, 122 octets). All three are little-endian and agree with the length formulas (checked: 18 + 14 = 32; 18 + 104 = 122) |
| 5 Security | read | The receiver must not wait indefinitely (the 10 second timer). No security parameters |
| 6 Appendix A, footnotes 1 to 10 | read | Windows behaviour. Footnote 1: Remote Assistance sends V1, `Id` from MS-RAI. Footnote 2 and 5: Hyper-V sends V2, `Id` zero, `wszPCB` the VM GUID in the bare `8-4-4-4-12` form, no braces, case-insensitive hexadecimal; the server overwrites the last character with NUL and does not check for one; no matching VM means disconnect. From Windows Server 2012 R2 the blob is `GUID;key=value;...`, no spaces, and `EnhancedMode` (value 1) is "the only supported key". Footnote 3, 4, 10: Windows checks the 10 second time stamp only when a connection is created or data arrives. Footnote 6, 7: Windows refuses a size of 17 or below 16, and a V1 `Version` with a size above 16. Footnote 8: Windows ignores the octets between the end of `wszPCB` and `cbSize`. Footnote 9: Remote Assistance accepts only V1, Hyper-V only V2 |
| Change tracking, index (sections 7, 8) | read in outline | Not used. Errata for MS-RDPEPS were not looked up (the `rfc_errata` tool is for RFCs); unverified that no erratum exists |

Nothing in MS-RDPEPS is unread apart from the errata question.

## Decisions

- **Not TPKT framed.** The specification gives the PDU its own size field and says it precedes every MS-RDPBCGR PDU
  (3.1.5); it never wraps it in TPKT. The module encodes the bare 16-or-more octets. The X.224 Connection Request
  follows on the same stream, so the stream reader reads `decode_size` octets here and then switches to
  `x224::decode_tpkt_header`.
- **Byte order.** The prose never says "little-endian"; the three dumps are the evidence (`10 00 00 00` is 16). This is an
  inference from the examples, consistent with the rest of MS-RDPBCGR.
- **Kind by size.** 3.2.5.1 decides V1 and V2 by `cbSize`, and says `Version` should be ignored; yet it also says a V1
  `Version` with a larger size should be refused. The module follows both: other `Version` values are ignored, `Version` 1
  with a size above 16 is `Invalid`, and `Version` 2 with a size of 16 is a V1 PDU.
- **Terminator.** `cchPCB` counts the terminating NUL in all three dumps and the Windows server overwrites the last
  character with NUL (footnote 5). Encode appends one NUL (none for an empty blob, whose `cchPCB` is 0 per 3.1.5.2);
  decode removes one trailing NUL if present and refuses a NUL anywhere else. A blob sent without a terminator is read
  as it stands; a decoded blob therefore does not tell whether it had one. A non-conforming peer's last character is
  not overwritten, unlike Windows.
- **"Unicode characters".** `cchPCB` counts UTF-16 code units in the module (an unpaired surrogate is refused; a
  non-BMP character is two units). The text says "Unicode characters" and the glossary names UTF-16 among the forms; the
  dumps are all ASCII. This is a reading, not a statement of the specification.
- **Excess octets.** `cbSize` larger than the computed size is accepted and the extra octets ignored (3.2.5.1 says "greater
  than or equal", footnote 8 says Windows ignores them). `cbSize` smaller than the computed size is `Invalid`.
- **Bounds.** `cbSize` is refused above 18 + 2 * 65535 = 131088, so a stream reader never buffers more than that on a
  forged size; the 16-bit `cchPCB` bounds the allocation of the decoded string by the octets already present.
- **Hyper-V builder.** `hyperv_pcb(guid, enhanced)` accepts only the bare `8-4-4-4-12` hexadecimal form (footnote 2: "No
  other form is allowed"), keeps the caller's case, and appends `;EnhancedMode=1` when asked (footnote 5). The 2012 R2
  and later products use that key; the earlier products send the GUID alone, which `enhanced = false` produces. The
  caller supplies the GUID as text; the crate does not look one up. Errors and `Debug` never show the GUID or blob.
- **Receiver profiles.** `decode_v2_only` (Hyper-V) and `decode_v1_only` (Remote Assistance) turn the other version into
  `Unsupported`, per footnote 9. The plain `decode_prefix` accepts both, since the specification says the version is agreed
  out of band.

## Inconsistencies and soft points in the specification

1. 2.2.1.1 says `cbSize` is the size "of the RDP_PRECONNECTION_PDU_V1, or for a version 2 packet, the size of an
   RDP_PRECONNECTION_PDU_V2 packet": the V2 type's size depends on `cchPCB`, which the V1 section does not define.
2. 3.2.5.1 lets the receiver treat a V2 `cbSize` as a minimum ("greater than or equal to"), while 3.1.5.2 has the sender
   write exactly 18 + 2 * `cchPCB`. The gap is closed only by footnote 8 (Windows ignores the excess).
3. `Version` is "SHOULD be ignored" (2.2.1.1) but a V1 `Version` with a larger size SHOULD be refused (3.2.5.1): the
   receiver does read it in that one case.
4. A size of 17 is called out explicitly as refused, but 16 with `Version` 2 is not mentioned; the size rule alone says V1.
5. 1.7 says the client "SHOULD" initialise `Version`, while 3.1.5.1 and 3.1.5.2 say it MUST.
6. The 3.2.2 timer is a SHOULD for the receiver and a MUST for the sender (3.1.2); 5.1 describes the receiver as if it
   did disconnect. Not a layout matter; the module has no timer.
7. 1.3 speaks of a "Server Preconnection PDU" and 2.2.1 of a "Server RDP Preconnection PDU", though it is sent by the
   client. Naming only.
8. Footnote 2 reads "the server will overwrite the last Unicode character with NULL"; with `cchPCB` 0 there is no last
   character. The specification does not say what a Windows server does then.

## What is not in the specification

- **The transport beyond "TCP/IP".** No port number, no mention of Hyper-V sockets, VMBus, `vmms` or any service id. The
  Hyper-V research note (`hyperv-transport.md`) takes TCP/2179 from one unverified blog; MS-RDPEPS does not state it.
- **How the client finds the string.** "By convention or by communicating with the server through other mechanisms"
  (3.1.5.2). The VM GUID's source (WMI, `Get-VM`) is outside it.
- **What `Id` means for a server that is not Remote Assistance.** Only "client-specific or server-specific".
- **Other keys in `wszPCB`.** Only `EnhancedMode` is named, and only for 2012 R2 and later; any other key is untested
  and the module neither adds nor rejects keys when decoding (the blob is opaque).
- **Interaction with TLS or CredSSP.** The PDU precedes the X.224 negotiation; the specification says nothing about
  whether the Hyper-V host terminates TLS or CredSSP.
- **The byte order in prose**, the character set of `wszPCB` beyond "Unicode", the behaviour for `cchPCB` 0 on Windows.
- **The 10 second rule is a behaviour note only here.** The crate has no clock; the caller starts the timer at TCP
  connect and drops the connection when it runs out (3.1.2, 3.2.2, 3.2.6).

## Suggested `ROADMAP.md` rows

Grammar `Status | Obligation | Anchor | Test`. The rows are `[ok]` because the named tests exist; the mutation check
(encoding `cchPCB` big-endian) failed four of them (`v2_testvm_example_round_trips`,
`v2_hyperv_example_round_trips_and_matches_the_builder`, `five_characters_give_size_28`, `units_are_utf16_little_endian`)
and was reverted.

```
| [ok] | MS-RDPEPS pre-connection PDU V1 (16 octets) and V2 (`cchPCB`, UTF-16 `wszPCB` with NUL), not TPKT framed; the three section 4 dumps round-trip byte-exact; decode refuses sizes below 16, 17 and above 131088, a `cchPCB` larger than `cbSize` allows, V1 `Version` with a V2 size, bad UTF-16 and interior NUL; `decode_size` reports the length from a four-octet prefix (rung 0) | MS-RDPEPS 2.2.1.1, 2.2.1.2, 3.1.5.1, 3.1.5.2, 3.2.5.1, 4; `src/preconnect.rs`; `docs/notes/preconnect.md` | `preconnect::v1_example_round_trips`; `preconnect::v2_testvm_example_round_trips`; `preconnect::v2_hyperv_example_round_trips_and_matches_the_builder`; `preconnect::bad_sizes_are_refused`; `preconnect::forged_cch_is_refused`; `preconnect::units_are_utf16_little_endian` |
| [ok] | Hyper-V personal-connection blob: the VM GUID as text in the bare `8-4-4-4-12` form plus `;EnhancedMode=1`, built from a caller-supplied GUID; V2-only and V1-only receiver profiles; no GUID in an error or in `Debug` (rung 0) | MS-RDPEPS Appendix A (section 6) footnotes 2, 5, 9; `src/preconnect.rs` | `preconnect::hyperv_blob_forms`; `preconnect::hyperv_guid_must_be_the_bare_form_and_errors_do_not_echo_it`; `preconnect::receiver_profiles_refuse_the_other_version` |
```

Suggested `docs/sources.md` entry: MS-RDPEPS (Remote Desktop Protocol: Session Selection Extension), revision 17.0 of
2024-04-23, sections 1.3 to 1.9, 2.1, 2.2.1, 2.2.1.1, 2.2.1.2, 3.1 to 3.2.7, 4, 5, 6, read in full from the
`D:\reference\openspecs\pages\MS-RDPEPS` page JSON; errata not checked. Also update `hyperv-transport.md` row 2 of its
section 3 (the encoder now exists) and the `rdp.transport` row's dependency on it. Suggested `lib.rs` map entry: layer
"Transport framing", module `preconnect`, "sent before `x224`, not TPKT framed".
