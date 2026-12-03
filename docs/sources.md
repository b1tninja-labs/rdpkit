# rdpkit sources: the specification spine

Updated 2026-12-02. **Read** means the text was read through `primarysource` (or, where noted, from the pinned PDF under
`D:\reference`) for this project; **catalogued** means the document is in `primarysource` but its text has not been read
here; **unverified** means a secondary source said so. Nothing here quotes a specification.

| Document | Used for | State |
|---|---|---|
| ITU-T T.123 (01/2007) | TPKT, the packet header that delimits TPDUs | **Read:** clause 8 and its Figure 11 (version octet, reserved octet, 16-bit length covering header and TPDU, minimum and maximum). Read with `pdftotext` on `D:\reference\itu\corpus\T.123-2007-01.pdf`, because the `itu_*` tool running on 2026-12-02 knew only the X.68x/X.690 family (`unknown edition 'T.123'`). Not read: the rest of the document. Implemented in `src/x224.rs` |
| ITU-T X.224 (11/1995) | Connection-oriented transport, the CR and CC TPDUs | **Read, same method:** 13.2.1 (length indicator), 13.3.1 to 13.3.3 (CR fixed part: code, CDT, DST-REF, SRC-REF, class and option) and 13.4.1 to 13.4.3 (CC fixed part). The structure figures are not extracted by the PDF reader as figures; their layout was taken from the text of 13.3.3, 13.4.3 and from the MS-RDPBCGR dump. **Not read:** 13.3.4 (variable part parameters), the other TPDUs, the procedures. Its front matter says the identical text is published as ISO/IEC 8073; **not compared** with the `iso` collection |
| ITU-T T.124 (01/2007), T.125 (02/1998), T.128 (06/2008) | Conference control, the multipoint channel layer | indexed 2026-12-02. **T.124 Part 3 read in part** by `pdftotext` (`ConnectData`, `ConnectGCCPDU`, the start of `ConferenceCreateResponse`); the `ConferenceCreateRequest` ASN.1 and the PER rules were not read, so every fixed octet of the GCC wrapper comes from the MS-RDPBCGR dumps. **Read in part:** T.125 §11.1 (Connect-Initial), first sentences only. The ASN.1 of clause 7 was read in part for `src/mcs.rs` (Connect-Initial, Connect-Response, DomainParameters, Result); 11.1 and 11.2 and clause 8 are not read. BER (X.690 8.1 to 8.4) was read from the PDF because the `itu_read` index was stale |
| ISO/IEC 8073 | The ISO twin of X.224 | in `primarysource`'s `iso` collection (`iso:8073@1997`); **not compared** with X.224 |
| MS-RDPBCGR | Connection sequence, capabilities, input, output | stored and indexed 2026-12-02 (623 of 623 pages). **Read:** 2.2.1.1 (Client X.224 Connection Request PDU: field list, cookie, routing token, correlation info), 2.2.1.1.1 (`RDP_NEG_REQ`: type, flags, length, `requestedProtocols`), 2.2.1.2 (Server X.224 Connection Confirm PDU: field list only), 4.1.1 (annotated dump, used as the test vector in `tests/x224.rs`). 2.2.1.1.2 (`RDP_NEG_CORRELATION_INFO`: type 0x06, length 36, 16-octet id, 16 reserved zero octets), 2.2.1.2.1 (`RDP_NEG_RSP`) and 2.2.1.2.2 (`RDP_NEG_FAILURE`), all implemented in `src/x224.rs`. 2.2.1.3 and 2.2.1.4 (MCS Connect Initial and Response), 4.1.3 and 4.1.4 (their dumps), 2.2.1.13.1.1 and 2.2.1.13.1.1.1 (Confirm Active body, capability list), 2.2.7.1.1 to 2.2.7.1.3, 2.2.7.1.6, 2.2.7.1.10 (capability sets), 4.1.12 (combined capabilities dump), 2.2.8.1.1.3.1 with its subsections and 2.2.8.1.2.2 with its subsections (input events), 4.7 (fast-path mouse dump). Per-section detail and the spec inconsistencies found are in `docs/notes/mcs.md`, `docs/notes/caps.md` and `docs/notes/input.md`. **GCC and share headers (2026-12-02, `docs/notes/gcc.md`, `docs/notes/share.md`):** 2.2.1.3.1 to 2.2.1.3.4.1, 2.2.1.4, 2.2.1.4.2 to 2.2.1.4.4 (GCC user-data blocks), 4.1.3, 4.1.4; 2.2.8.1.1.1.1, 2.2.8.1.1.1.2, 2.2.1.13.1, 2.2.1.13.2, 2.2.8.1.1.3, 2.2.1.14.1, 2.2.1.15.1, 2.2.1.18.1, 2.2.1.22.1 and dumps 4.1.12 to 4.1.16, 4.1.18 to 4.1.22. **Not read:** 2.2.1.3 as a page, 2.2.1.3.5 to 2.2.1.3.10, 2.2.1.4.5, 2.2.1.4.6, 4.1.17, 2.2.1.17.1, 2.2.1.19 to 2.2.1.21, 2.2.3.1, 2.2.13.3.1, the security headers, the Client Info PDU, the security and fast-path PDU headers, 2.2.7.1.4, .5, .7 to .9 and every other capability set, relative mouse input (2.2.8.1.1.3.1.1.7, 2.2.8.1.2.2.7), and everything else |
| MS-CSSP, MS-NLMP, MS-KILE, MS-SPNG | Network-level authentication | stored and indexed 2026-12-02. **Read:** MS-CSSP 2.2.1, 2.2.1.1, 2.2.1.2, 2.2.1.2.1, 3.1.5, 4; MS-NLMP 2.2.1.1 to 2.2.1.3, 2.2.2.1, 2.2.2.5, 2.2.2.7, 2.2.2.8, 2.2.2.10, 3.1.5.1.1, 3.1.5.1.2, 3.3.2, 3.4.5.1, 4.2.1 to 4.2.4.3; RFC 1320, 1321, 2202 (vectors). MS-NLMP 3.4 (sign and seal), 4.2.2 to 4.2.4.4, MS-CSSP 1.7, RFC 6234 8.2.2 and 8.5, and MS-SPNG 3.1.5.1 and 3.3.5.1 (read, not built). **Not read:** MS-CSSP 2.2.1.2.2, 2.2.1.2.3, MS-NLMP 3.4.4.3 and 3.4.7 to 3.4.9, MS-KILE. `docs/notes/credssp.md` |
| MS-RDPEDYC, MS-RDPEMT, MS-RDPEUDP, MS-RDPEUDP2 | Dynamic channels and multitransport | stored and indexed 2026-12-02. **MS-RDPEDYC read:** 2.2, 2.2.1.1.1-.3, 2.2.1.2, 2.2.2.1, 2.2.2.2, 2.2.3.1, 2.2.3.2, 2.2.4, 2.2.5.1, 2.2.5.2, 3.1.5.1.1, 3.1.5.1.2, 3.1.5.2.1-.4, 4.1.1, 4.1.2, 4.2.1, 4.2.2, 4.3.1, 4.3.2, 4.4.1; MS-RDPBCGR 2.2.6.1, 3.1.5.2 and 4.4 for the channel framing. Not read: 2.2.3.3, 2.2.3.4, 3.2, 3.3, MS-RDPEMT, MS-RDPEUDP, MS-RDPEUDP2. `docs/notes/dvc.md` |
| MS-RDPEWA | WebAuthn redirection | stored and indexed 2026-12-02. **Read:** 1.7, 2.1 (channel name), 2.2.1, 2.2.2, 2.2.2.1, 3.1.5, examples 4.1.1 to 4.3.2. Not read: the inner structures 2.2.1.1-2.2.1.3, 2.2.2.1.1, 2.2.2.1.2, 2.2.2.2, 2.2.2.3 and section 5. `docs/notes/webauthn.md` |
| MS-RDPEUSB | USB redirection | stored and indexed 2026-12-02. **Read:** 2.2.1 to 2.2.7.3, 2.2.9.1.1, 2.2.10.1.1, 2.2.11, 3.1.5.1, 3.3.5.1.2, 3.3.5.5.2, 4.1.1 to 4.1.5. Later pass: 2.2.6.1, 2.2.6.5, 2.2.6.6, 2.2.6.9, 2.2.8, 2.2.9.2 to 2.2.9.16, 2.2.10.2 to 2.2.10.5, 2.2.12, 2.2.13. The specification gives no numeric IO control codes (except 2.2.13.1) and no URB function numbers; those are in the driver-kit documents, not read. `docs/notes/usb.md` |
| MS-RDPECLIP | Clipboard | stored and indexed 2026-12-02. **Read:** 2.2.1, 2.2.2.1, 2.2.2.2, 2.2.2.3, 2.2.3.1, 2.2.3.2, 2.2.5.1, 2.2.5.2, 4.1.1 to 4.1.6, 4.4.1, 4.4.2. Not read: file-list descriptors, lock and file contents, 3.x. `docs/notes/clip.md` |
| MS-RDPNSC, MS-RDPRFX, MS-RDPEGDI, MS-RDPEGFX | Graphics codecs and the graphics pipeline | stored and indexed 2026-12-02. **MS-RDPNSC read:** 2.2.1, 2.2.2, 3.1.1.3, 3.1.5, 3.1.8, 4 (decoder in `src/nscodec.rs`; the 3.1.8 figures are images and were not seen). **MS-RDPEGDI read:** 2.2.2.5.1, 3.1.9 with its subsections (planar codec, in `src/display.rs`); 3.1.9.3 and 3.1.9.4 are figures only. **MS-RDPEGFX read:** 2.1, 2.2.1 to 2.2.3, 2.2.5, 3.1.5.1, 3.1.9.1, 3.2.5.19, 3.3.1.4, 3.3.5.1, 4.2.1.1.1 to 4.2.1.1.5; not read: the codec streams 2.2.4, 3.1.8, 3.2.8, 3.3.8 and the state machines (`src/egfx.rs`). **MS-RDPRFX read:** 2.2.2.1.1 to 2.2.2.3.4.1, 3.1.8.1.3 to 3.1.8.1.7.3.1, 3.1.8.2, 4.2.2 to 4.2.4 (framing and RLGR in `src/rfx.rs`); not read: 2.2.1, 2.2.3, 3.1.8.3, and the transform and colour-conversion equations, which are figures the tool does not return. The bitmap update and interleaved RLE come from MS-RDPBCGR 2.2.9.1.1.3.1.2 and 3.1.9. Notes: `docs/notes/{display,nscodec,egfx}.md` |
| MS-RDPEI, MS-RDPEDISP | Touch and display control | stored and indexed 2026-12-02; not read |
| MS-HVRS | Its title and scope have not been read for this project | stored and indexed 2026-12-02; **not shown to be relevant** |

The same sync also stored `MS-RDPEPS` and `MS-RDSOD`. Their scope has not been read, and they are not in the spine.

Things the codec fixes that were observed rather than looked up as a rule: `RDP_NEG_REQ` multi-octet fields
(`length`, `requestedProtocols`) are little-endian, as the 4.1.1 dump shows (`08 00`); TPKT and X.224 fields are
big-endian. The 4.1.1 page does not say so in words, so this is taken from the example.

## Later passes, 2026-12-02

Per-module read and unread tables are in `docs/notes/`: `fastpath.md` (MS-RDPBCGR 2.2.8.1.2, 2.2.9.1.2, 3.2.5.9.3.1,
4.7), `info.md` (2.2.8.1.1.2, 2.2.1.10 to 2.2.1.12, 4.1.9 to 4.1.11; MS-RDPELE not read), `redirect.md` (2.2.13 to
2.2.16, 4.5, 4.6), `caps.md` (2.2.7.1, 2.2.7.2, 4.1.12, 4.1.13; MS-RDPERP not read), `update.md` (2.2.5, 2.2.9, 2.2.11,
2.2.12, 4.3), `clearcodec.md` (MS-RDPEGFX 2.2.4.1, 3.1.9.1.2, 3.3.1.9 to 3.3.1.13, 4.1.1, 4.2.1; MS-RDPBCGR 3.1.8.3 and
3.1.8.4, figures only), `x224.md` and `mcs.md` (T.123 clause 8, X.224 13.2 to 13.7, T.125 clauses 7, 9, 11.1, 11.2, X.690
8.1.2.4 and 8.3, ISO/IEC 8073 13.2.1, 13.2.3, 13.3.4, 13.7.3). The T.123, T.125 and X.224 text was read with `pdftotext`
because the running `itu_*` server did not list them.

MS-RDPEGDI drawing orders (`docs/notes/orders.md`): the 22 primary order pages and their 4.1 dumps, the common types, the secondary and alternate-secondary headers and pages, 3.2, and the examples 4.2.1 to 4.2.6, 4.3.1, 4.3.2. Not read: the ROP2, ROP3 and FillMode pages, the compressed colour brush, 4.2.7, 4.3.3 to 4.3.11, 4.4 to 4.6, MS-RDPERP and MS-RDPEDC orders.

MS-SPNG 2.2.1, 2.2.2, 3.1.5.1, 3.1.5.5, 3.2.5.1, 3.3.5.1, 1.3.3, 4, RFC 4178 4.2 and 5, RFC 2743 3.1 (`docs/notes/spnego.md`; RFC 4178 Appendix A not read). MS-RDPEGDI 2.2.2.4.1, 3.1.8.1.x, 3.1.8.2.x, 4.7 and MS-RDPBCGR 3.1.8.1 to 3.1.8.3 for bulk compression (`docs/notes/bulk.md`; MS-RDPBCGR 3.1.8.4 is figures only). MS-RDPRFX 4.2.4.3 intermediate-band dumps compared for the inverse DWT (`docs/notes/rfx.md`).

Third round, 2026-12-02 (per-module tables in `docs/notes/`): `security.md` (MS-RDPBCGR 2.2.1.4.3, 5.3.3 to 5.3.8, 4.1.4, 4.1.9, 4.1.10, 4.8, 4.9; RFC 3174, 2202, 6229; 5.3.1, 5.3.2, 5.3.3.2, 5.4 not read), `session.md` (1.3.1.3, 3.2.5.5.1, 2.2.1.12.1.3 added), `orders.md` (the ROP2, ROP3 and fill-mode pages, 4.2.7, 4.3.3 to 4.3.11, 4.4 to 4.6, MS-RDPBCGR 2.2.9.2.1.1), `disp.md` (MS-RDPEDISP 2.1, 2.2.1.1, 2.2.2.1, 2.2.2.2, 3.1.5, 3.2.1, 3.2.5), `touch.md` (MS-RDPEI 1.7, 2.1, 2.2, 3.1.5.1, 3.2.5, 3.3.5, 4.1; the 3.1.1.1 diagram is an image), `clip.md` (MS-RDPECLIP 2.2.4, 2.2.5.2, 2.2.5.3, 2.2.5.4, 3.1.5.3, 3.1.5.4, 4.2 to 4.5), `robustness.md`. MS-EMFPLUS, MS-RDPERP, MS-RDPEDC and MS-RDPEMT/UDP are still not read.

Review round, 2026-12-02: `docs/notes/review-2026-12-02.md` lists what four independent reviewers re-read (the specification text came from `D:eference\openspecs\sections.sqlite` where the `openspecs` tools answered "catalogued but not downloaded", and from the pinned T.123, T.125 and X.224 PDFs) and what could not be verified without a real peer. MS-RDPECLIP section 6 (the Windows trailing-octet footnotes) and MS-RDPEDYC section 6 (the uninitialised `Sp` field) were read in that round.

## Not found

- **No official document of the Enhanced Session transport.** The catalogue's Hyper-V entries were listed by the
  `primarysource` review of 2026-12-02; none was shown to describe the management-service route or the guest service id a
  client would open. Microsoft's Hyper-V sockets documentation describes the mechanism in general and was not read for
  this project. Treat everything about reaching the guest without `mstsc` as open.

## Unverified

- The WebAuthn channel's name, and which commands exist in revision 3.0 (reported by one vendor blog).
- The management-service port and pre-connection blob (one personal blog).
- Whether a custom client can open the guest's RDP service directly over a Hyper-V socket.
