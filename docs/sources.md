# rdpkit sources: the specification spine

Written 2026-12-02. **Read** means the text was read through `primarysource` or on the publisher's page; **catalogued** means
the document is in `primarysource`'s catalogue but its text has not been read for this project; **unverified** means a
secondary source said so. Nothing here quotes a specification.

| Document | Used for | State |
|---|---|---|
| ITU-T X.224 (11/1995) | Connection-oriented transport, below RDP's connection request | `itu` collection, merged in `primarysource` PR 1; fetched, size-matched to ITU's listing, digest pinned and indexed 2026-12-02 (517 clauses). **Read in part:** §13.3 (Connection Request (CR) TPDU) was found by search 'CR TPDU' and its first sentences read; the figure of the CR-TPDU structure (§13.3.1) is not extracted, so read it in the PDF. Its front matter says the identical text is published as ISO/IEC 8073; **not compared** with the `iso` collection |
| ITU-T T.123 (01/2007), T.124 (01/2007), T.125 (02/1998), T.128 (06/2008) | Network stack, conference control, the multipoint channel layer | same; indexed 2026-12-02 (103, 210, 226 and 152 clauses). **Read in part:** T.125 §11.1 (Connect-Initial, from search 'connect-initial'), first sentences only; the ASN.1 of MCSPDUs sits in T.125 clause 8 and is not parsed. The rest not read |
| ISO/IEC 8073 | The ISO twin of X.224 | in `primarysource`'s `iso` collection (`iso:8073@1997`); not compared with X.224 |
| MS-RDPBCGR | Connection sequence, capabilities, input, output | stored and indexed in `openspecs` 2026-12-02 (623 of 623 pages); not read |
| MS-CSSP, MS-NLMP, MS-KILE, MS-SPNG | Network-level authentication | stored and indexed 2026-12-02; not read |
| MS-RDPEDYC, MS-RDPEMT, MS-RDPEUDP, MS-RDPEUDP2 | Dynamic channels and multitransport | stored and indexed 2026-12-02; revision table read (21.0) |
| MS-RDPEWA | WebAuthn redirection | stored and indexed 2026-12-02; revision table read (3.0, 2026-03-30) |
| MS-RDPEUSB | USB redirection | stored and indexed 2026-12-02; revision table read (19.0) |
| MS-RDPECLIP | Clipboard | stored and indexed 2026-12-02; not read |
| MS-RDPNSC, MS-RDPRFX, MS-RDPEGDI, MS-RDPEGFX | Graphics codecs and the graphics pipeline | stored and indexed 2026-12-02; not read |
| MS-RDPEI, MS-RDPEDISP | Touch and display control | stored and indexed 2026-12-02; not read |
| MS-HVRS | Its title and scope have not been read for this project | stored and indexed 2026-12-02; **not shown to be relevant** |

The same sync also stored `MS-RDPEPS` and `MS-RDSOD`. Their scope has not been read, and they are not in the spine.

## Not found

- **No official document of the Enhanced Session transport.** The catalogue's Hyper-V entries were listed by the
  `primarysource` review of 2026-12-02; none was shown to describe the management-service route or the guest service id a
  client would open. Microsoft's Hyper-V sockets documentation describes the mechanism in general and was not read for
  this project. Treat everything about reaching the guest without `mstsc` as open.

## Unverified

- The WebAuthn channel's name, and which commands exist in revision 3.0 (reported by one vendor blog).
- The management-service port and pre-connection blob (one personal blog).
- Whether a custom client can open the guest's RDP service directly over a Hyper-V socket.
