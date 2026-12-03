# Notes: row `rdp.transport` (the sans-I/O half: `src/session.rs`, `tests/transport.rs`)

Read on 2026-12-02 through `openspecs_read` (MS-RDPBCGR) and `pdftotext -layout` on the pinned
`D:\reference\itu\corpus\T.125-1998-02.pdf` (the `itu_*` tools do not know T.125). No specification text is held
here. This file is a hand-off for whoever updates `docs/sources.md` and `ROADMAP.md`.

## What the row can and cannot be

The row asks for a byte stream to reach an active session over a Hyper-V socket. The socket, and the route that
reaches it, is a transport and cannot live in a no-I/O core; no official document of the Hyper-V route was found.
What is built is the half the core can own: `session::Session`, a client state machine that is fed received octets in
any split and yields packets to send plus events, up to `State::Active`. The socket half **stays open**:
`transport::stream_reaches_active_session_over_hv_socket` is still an `#[ignore]` stub, and the row must not be
marked `[ok]` on the strength of this work.

## Sources

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-RDPBCGR 1.3.1.1 | read | Phase order; the client sends Erect Domain then Attach User; joins user channel, I/O channel, static channels; older clients wait for each Join Confirm, newer batch them (the session waits); the client finalization order (Synchronize, Control Cooperate, Control Request Control, optional Persistent Key List, Font List); the server's (Synchronize, Cooperate, Granted Control, Font Map); Client Info and licensing PDUs always carry a security header |
| MS-RDPBCGR 2.2.1.13.1 | read | Demand Active is a Send Data Indication; the security header is present only if both the encryption level and method are non-zero |
| MS-RDPBCGR 4.1.2 | read | Connection Confirm vector (19 octets) |
| MS-RDPBCGR 4.1.3, 4.1.4 | read (earlier rows) | Connect Initial and Response vectors; the response is modified by the test (security block set to none) because the dump uses Standard RDP Security |
| MS-RDPBCGR 4.1.5, 4.1.6, 4.1.7 | read | Erect Domain Request, Attach User Request, Attach User Confirm byte vectors and their bit annotations |
| MS-RDPBCGR 4.1.8.1.1, 4.1.8.1.2, 4.1.8.2.2 | read | Channel Join Request (1007) and Confirm (1007, 1003) vectors. The 1003 request, and the 1004 to 1006 requests and confirms (4.1.8.2.1, 4.1.8.3.x to 4.1.8.5.x), were not read; the test builds those by the same encoder |
| MS-RDPBCGR 4.1.9 | read | Send Data Request header (choice 25, initiator, channelId, priority and segmentation octet, length) |
| MS-RDPBCGR 4.1.14, 4.1.19 | read | Send Data Request and Indication headers around a share PDU; the decrypted share PDUs |
| MS-RDPBCGR 4.1.12 | read in part | The page text could not be read past its heading; the decrypted Demand Active is the one already in `tests/share.rs` |
| MS-RDPBCGR 4.1.13 to 4.1.16, 4.1.18, 4.1.20 to 4.1.22 | taken from `docs/notes/share.md` | Not re-read this pass; vectors copied from `tests/share.rs` |
| ITU-T T.125 (02/98) clause 7 ASN.1, "Part 7" and the Attach/Join/Erect sections | read (PDF) | Field order and optionality of `ErectDomainRequest` (`subHeight`, `subInterval`), `AttachUserConfirm` (`result`, optional `initiator`), `ChannelJoinConfirm` (`result`, `initiator`, `requested`, optional `channelId`), `SendDataRequest` and `SendDataIndication` (`initiator`, `channelId`, `dataPriority`, `segmentation`, `userData`); the APPLICATION tags 1, 10, 11, 14, 15, 25, 26 |
| ITU-T T.125 clause 9 and ITU-T X.691 (the PER rules), X.224 clause 13.7 | not read | See below |
| MS-RDPBCGR 2.2.1.10, 2.2.1.11, 5.3, MS-RDPELE | not read | Security Exchange, Client Info, Standard RDP Security key derivation, licensing |
| MS-RDPBCGR 2.2.1.17 (Persistent Key List), 2.2.3 (Deactivate All and reactivation), 2.2.14 (auto-detection), 2.2.12 (Monitor Layout) | not read | Not driven |

## How the PER encoding was derived

Not from the PER rules (X.691 and T.125 clause 9 were not read) but from the section 4 dumps and checked against the
T.125 ASN.1. The dumps show: a 6-bit choice index (the same number as the T.125 APPLICATION tag), with no extension
bit; an optional-field presence bit directly after the index; `Result` as four bits; `UserId` as 16 bits holding the
value minus 1001; `ChannelId` as 16 bits; `DataPriority` as two bits (1 is high); `Segmentation` as two bits;
alignment to an octet before `userData`; a PER length determinant (one octet below 128, two with the `10` prefix
otherwise; the long form is shown only by the 4.1.3 and 4.1.4 GCC lengths, reused here); an unconstrained INTEGER as a
length octet plus minimal octets. `tests/transport.rs::mcs_pdus_match_the_dumps` pins every one of these to a dump
octet by octet; a wrong bit position fails it.

## Decisions

- `Session::feed` accepts any split. TPKT framing is by the 4-octet header (version 3, length including header).
  Octets are buffered until a whole TPKT is present, so a packet cut anywhere and several packets in one read both work.
  Fast-path output (first octet other than 3) is a failure, not skipped.
- Output is one `Vec<u8>` per TPKT from `poll_transmit`, so the replies do not depend on how the input was cut.
- A failed session stays failed: the first error is returned, later calls return `Invalid("session failed")`.
- `selectedProtocol` other than 0 (TLS, CredSSP) pauses in `State::AwaitSecurityUpgrade`; the caller runs the handshake
  and calls `security_upgrade_done`. Octets arriving before that are an error. The negotiation itself is not driven.
- A Connection Confirm without `rdpNegData` is treated as protocol 0. A `RDP_NEG_FAILURE` is an error.
- A Connect Response with a non-zero encryption method or level fails with `Unsupported("Standard RDP Security")`.
  Without the SC_SEC block the session assumes none.
- Channel Joins are sent one at a time, user channel, then I/O channel, then the static channels in the order of the
  server's `channelIdArray` (the order the 4.1.8 dumps show). A confirm that disagrees (result, initiator, requested,
  channelId) fails the session.
- After the joins the session waits for a Demand Active (`State::AwaitDemandActive`). A packet on the I/O channel that
  does not decode as a Demand Active in that state is handed out as `Event::GlobalChannelData`. This is a guess: a
  licensing PDU starts with a security header, a Demand Active (with encryption none) with a share control header, and
  the session tries the share decode first. Not verified against a server.
- The caller builds and sends the Client Info PDU itself with `send_channel_data`; the session does not know its layout.
- On a Demand Active the session queues Confirm Active (source `pdu_source` is the user channel, `originatorID`
  0x03EA, capabilities and descriptor from `Config`), then Synchronize (target 0x03EA), Control Cooperate, Control
  Request Control (both with zero `grantId` and `controlId`), Font List with the default values, all on the I/O channel
  with high priority and begin | end, as the dumps show. Sync, Cooperate and Granted Control may arrive in any order;
  the Font Map must follow all three or the session fails; it ends in `Active`.
- `send_input` is allowed from Finalizing on (the spec says input may be sent once the Confirm Active is sent).
- Deactivate All is reported as `Event::DeactivateAll` and the session returns to `AwaitDemandActive`. The reactivation
  sequence was not read; that is a guess.
- Packets on channels other than the I/O channel become `Event::ChannelData`; static channel framing is not parsed.

## Inconsistencies and unverified points

- The Font List dump (4.1.18) holds an uninitialised `uncompressedLength` (0xda3b, see `docs/notes/share.md`). The test
  expects the session's value (12, body plus four, as in the other client dumps) rather than the dump's octets.
- The decrypted share PDUs come from dumps taken with Standard RDP Security on. The test wraps them in Send Data
  PDUs with no security header, which is the case 2.2.1.13.1 describes for encryption none. That wrapping is assembled
  here, not a recorded packet, so no dump covers the server stream in its exact form. The Connect Response is the 4.1.4
  dump re-encoded with its security block replaced, so its GCC length also differs from the dump's (see `docs/notes/gcc.md`).
- T.125 ASN.1 for `DomainMCSPDU` contains an extension marker; the dumps encode the choice index in six bits with no
  extension bit. The session follows the dumps. Unreconciled without X.691.
- T.125 gives the `AttachUserConfirm` `initiator` as OPTIONAL; a non-successful result with no initiator is accepted by
  the decoder and then refused by the session.
- The X.224 Data TPDU `02 f0 80` is taken from the dumps (X.224 13.7 not read), as in `docs/notes/mcs.md`.
- The order of the server messages Synchronize, Cooperate, Granted Control relative to each other is not enforced; only
  the Font Map is required to come after all three. The text says the Granted Control answers the Request Control and the
  Font Map the Font List.
- Newer clients batch the Channel Join Requests (1.3.1.1); a server that expects a batch is not affected by waiting.

## Left out

Standard RDP Security (Security Exchange, key derivation, encrypted headers), the Client Info PDU, licensing, auto-detect,
multitransport bootstrapping, Monitor Layout, Persistent Key List, Server Redirection, fast-path output and input,
virtual channel PDU framing and every Data PDU past the Font Map except as opaque `Event::Share`.
The Hyper-V socket transport itself.
