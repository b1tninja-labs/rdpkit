# rdpkit sources: the specification spine

Written 2026-12-02. **Read** means the text was read through `primarysource` or on the publisher's page; **catalogued** means
the document is in `primarysource`'s catalogue but its text has not been read for this project; **unverified** means a
secondary source said so. Nothing here quotes a specification.

| Document | Used for | State |
|---|---|---|
| ITU-T X.224 | Connection-oriented transport, below RDP's connection request | in the widened `itu` collection (`primarysource` branch `claude/rdp-collections`); T.123, T.124, T.125, T.128 and X.224 fetched, pinned and indexed 2026-12-02; not read |
| ITU-T T.123, T.124, T.125, T.128 | Network stack, conference control, the multipoint channel layer | same |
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
