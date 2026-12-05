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
| MS-RDPBCGR 2.2.1.10, 2.2.1.11, 5.3, MS-RDPELE | superseded | Read in the Standard RDP Security pass below (MS-RDPELE still not read) |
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
  Fast-path output (first octet with the low two bits zero) is framed by `fastpath::pdu_length` from `Finalizing` on; before that any first octet other than 3 is a failure.
- Output is one `Vec<u8>` per TPKT from `poll_transmit`, so the replies do not depend on how the input was cut.
- A failed session stays failed: the first error is returned, later calls return `Invalid("session failed")`.
- `selectedProtocol` other than 0 (TLS, CredSSP) pauses in `State::AwaitSecurityUpgrade`; the caller runs the handshake
  and calls `security_upgrade_done`. Octets arriving before that are an error. The negotiation itself is not driven.
- A Connection Confirm without `rdpNegData` is treated as protocol 0. A `RDP_NEG_FAILURE` is an error.
- A Connect Response with a non-zero encryption method or level used to fail with `Unsupported("Standard RDP Security")`; since
  2026-12-02 it runs Standard RDP Security, see "Standard RDP Security (2026-12-02)" below. Without the SC_SEC block the
  session assumes none.
- Channel Joins are sent one at a time, user channel, then I/O channel, then the static channels in the order of the
  server's `channelIdArray` (the order the 4.1.8 dumps show). A confirm that disagrees (result, initiator, requested,
  channelId) fails the session.
- After the joins the session waits for a Demand Active (`State::AwaitDemandActive`). A packet on the I/O channel that
  does not decode as a Demand Active in that state is handed out as `Event::GlobalChannelData`. Share PDU or security
  header is decided structurally, see "Review of 2026-12-02" below.
- The Client Info PDU is sent by the session when the caller supplied credentials with `set_client_info` (see "Driver additions"); otherwise the caller still sends its own with `send_channel_data`.
- On a Demand Active the session queues Confirm Active (source `pdu_source` is the user channel, `originatorID`
  0x03EA, capabilities and descriptor from `Config`), then Synchronize (target 0x03EA), Control Cooperate, Control
  Request Control (both with zero `grantId` and `controlId`), Font List with the default values, all on the I/O channel
  with high priority and begin | end, as the dumps show. The server's Synchronize, Cooperate, Granted Control and Font
  Map must arrive in that order, once each (1.3.1.1; changed 2026-12-02); the Font Map ends in `Active`.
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
- The order of the server messages Synchronize, Cooperate, Granted Control and Font Map is enforced since 2026-12-02,
  from the dependency list in 1.3.1.1. A server that interleaves them differently would be refused; no real server was
  seen.
- Newer clients batch the Channel Join Requests (1.3.1.1); a server that expects a batch is not affected by waiting.

## Driver additions (2026-12-02)

Read through `openspecs_read`: MS-RDPBCGR 1.3.1.3 (Deactivate All implies a drop or a capability re-exchange, which
re-runs Capability Exchange and Connection Finalization), 3.2.5.5.1 (after Deactivate All the client MUST disable its
graphics and input handlers and be ready for a re-exchange or a disconnect, possibly an MCS Disconnect Provider
Ultimatum first), 2.2.1.12.1.3 (error codes, `STATUS_VALID_CLIENT` is sent by the server, state transitions), 2.2.8.1.2
(fast-path input is advertised in the Input capability set; read in part), 2.2.7.1.1 and 2.2.7.2.9 (`FASTPATH_OUTPUT_SUPPORTED`
is the advertiser's bit). Everything else rests on the typed modules, which cite their own sections.

What the session now does:

- **Client Info.** `set_client_info(InfoPacket)` (before the channels are joined); the PDU goes out right after the last
  Channel Join Confirm, as `SEC_INFO_PKT` under a Basic header, no encryption (`Event::ClientInfoSent`). `client_info()`
  builds a packet with this crate's defaults (listed in its doc). The password is a `Password`, redacted in `Debug`, and
  no event repeats it. The test asserts the password text appears in no `Debug` output of the events or the session.
- **Licensing.** On the I/O channel a PDU that is not a share PDU is read as a Basic security header plus a licensing
  packet. `ERROR_ALERT` with `STATUS_VALID_CLIENT` gives `Event::LicensingComplete`; every other licensing message gives
  `Event::License(LicensePdu)` and the caller answers with `send_license_pdu`. MS-RDPELE was not read, so no reply is
  generated. Nothing requires licensing to precede the Demand Active, and a non-valid error code is not treated as fatal.
  Anything that does not decode (the old `LICENSING_LIKE` test packet is one) stays `Event::GlobalChannelData`.
- **Share PDU or security header?** Replaced 2026-12-02, see "Review of 2026-12-02". The first rule (first `u16`
  equals the length) misread a 128-octet licensing PDU and a 1024-octet standard redirection PDU.
- **Capabilities.** `Config.capabilities` empty means `default_capabilities(1024, 768)`: General, Bitmap, Order with no
  order support, Pointer, Input, Virtual Channel, Share, Color Cache, Sound, Font, Brush, Control, Window Activation,
  with values from the 4.1.13 dump (Input also gets `INPUT_FLAG_FASTPATH_INPUT2`). Whether a server accepts a list
  without bitmap cache sets is unverified. The Demand Active is typed (`Event::ServerCapabilities`); the Confirm Active
  does not adapt to it (desktop size and the like are the caller's list).
- **Updates.** From `Finalizing` on: slow-path Data PDUs `UPDATE` (orders, bitmap, palette, synchronize), `POINTER`, Set
  Error Info, Save Session Info, keyboard indicators and IME status, Play Sound, Monitor Layout and Auto-Reconnect Status
  become typed events; any other `pduType2` stays `Event::Share`. Fast-path output goes through `fastpath::Reassembler`
  and the same typed events (plus Surface Commands). One `OrderDecoder` serves both paths; it is not reset on
  reactivation (unverified whether it should be). Bitmap data is validated with `parse_bitmap_update` and handed out as
  the raw body for `Framebuffer::apply_bitmap_update`.
- **Compression.** `share::ShareDataHeader::decode` refuses a compressed Data PDU and the fast-path reassembler refuses
  compressed updates, so a connection that negotiated compression fails with `Unsupported`; wiring `bulk` in is open.
- **Redirection.** The enhanced form (share control type 0xA) and the standard form (`SEC_REDIRECTION_PKT` security
  header) become `Event::Redirect`; the secrets inside are redacted in `Debug`. The session does not reconnect.
- **Heartbeat, auto-detect, multitransport.** Surfaced as events, from the MCS message channel only (see "Review of
  2026-12-02"). No reply is automatic: the auto-detect reply rules (which request types, what to echo) were not read in
  this pass. `send_autodetect_response` queues a caller-built one, on the message channel.
- **Static and dynamic channels.** Static channel chunks are reassembled per channel (`channel::Reassembler`, 4 MiB cap);
  `Event::ChannelData` is now a whole message (it was a raw chunk). The `drdynvc` channel ID is found by matching the
  server's channel ID order to the names in the Connect Initial's GCC data. `drdynvc` messages are `DvcPdu::decode`d as
  server PDUs: non-data PDUs become `Event::Dvc`, data PDUs are reassembled into `Event::DvcMessage`. Nothing is answered
  automatically (the caller sends the Caps Response and Create Response with `send_dvc`). Sending always chunks at
  1600 octets; the server's `VCChunkSize` is not read back.
- **Deactivation-Reactivation.** Deactivate All gives `Event::DeactivateAll` and the state returns to `AwaitDemandActive`;
  the next Demand Active re-runs Confirm Active and finalization, ending in a second `Event::Active`. A Demand Active
  while `Active` without a Deactivate All fails the session. The optional MCS Disconnect Provider Ultimatum that may
  follow Deactivate All is not decoded (`McsPdu` refuses the choice), so it fails the session.
- **Input.** `send_fast_path_input` is allowed only when the server's Input set carried `INPUT_FLAG_FASTPATH_INPUT` or
  `INPUT_FLAG_FASTPATH_INPUT2` (2.2.7.1.6 read only through its search snippet); otherwise use `send_input`.

Tests: `tests/session_flow.rs`. The stream is assembled from spec dumps and derived PDUs (listed in the file header),
not captured from a server. It runs from the Connection Confirm through licensing, activation, typed slow-path and
fast-path updates, redirection, static and dynamic channels and a full reactivation, fed whole, one octet at a time and in
other cuts with identical events and replies.

Unread: MS-RDPELE, MS-RDPBCGR 2.2.14 and 3.2.5 auto-detect handling, 2.2.1.17 (Persistent Key List), the MCS Disconnect
Provider Ultimatum PDU layout, 3.2.5.9 beyond the fast-path reassembly the `fastpath` module cites.

## Left out

Licensing replies (MS-RDPELE), Persistent
Key List, automatic auto-detect and heartbeat handling, Disconnect Provider Ultimatum, compressed PDUs, `VCChunkSize`
negotiation and the Hyper-V socket transport itself. (Skipping the Channel Join exchange was left out here and is built
since 2026-12-02, see below.)

## Review of 2026-12-02 (findings A1 to A6 of `review-2026-12-02.md`)

Read through `openspecs_read`: MS-RDPBCGR 2.2.1.3.2 (`serverSelectedProtocol`), 2.2.1.3.7 (`CS_MCS_MSGCHANNEL`), 2.2.1.4.3,
2.2.1.4.4, 2.2.1.4.5, 3.2.5.3.3, 3.2.5.3.4, 3.2.5.3.8, 1.3.1.1 (finalization dependencies), 3.2.5.3.19 to 3.2.5.3.22 and
3.3.5.3.14 to 3.3.5.3.18 (the fields of the finalization PDUs are ignored), 2.2.8.1.1.1.1, 2.2.8.1.1.2.1, 5.3.8, 2.2.14.3,
2.2.15.1, 2.2.16.1, 2.2.1.1.1, 2.2.1.2.1, 3.2.5.3.1 and 2.2.7.1.1. All six findings were confirmed.

- **A1, confirmed.** 2.2.1.3.2 says `serverSelectedProtocol` carries the value returned in the RDP Negotiation Response
  and MUST be present when a Negotiation Request was sent. The Connect Initial was sent as pre-encoded. Now
  `gcc::with_server_selected_protocol` rewrites that field in the encoded user data and the session calls it from
  `send_connect_initial` for every selection (the caller's value is replaced; with PROTOCOL_RDP and GCC data that does not
  patch, the caller's octets are sent as given; with TLS or CredSSP selected a request that cannot be patched is an
  error). Tests: `transport::tls_selection_waits_for_the_caller` (its old assertion, that the sent octets equal the
  caller's, was wrong for TLS and is replaced), `gcc::server_selected_protocol_is_patched_in_encoded_user_data`.
- **A2, confirmed.** 3.2.5.3.8 lists the message channel in the join order (user, I/O, message when non-zero, static);
  2.2.1.4.5 says a zero identifier MUST NOT be joined; 2.2.8.1.1.2.1 says `SEC_TRANSPORT_REQ`, `SEC_AUTODETECT_*` and
  `SEC_HEARTBEAT` MUST NOT appear off the message channel (2.2.14.3, 2.2.15.1, 2.2.16.1 say "MUST only be sent over the
  MCS message channel"). Now the session joins it when the response grants a non-zero identifier and the Connect Initial
  carried `CS_MCS_MSGCHANNEL` (a grant the client did not ask for is ignored, the specification does not say; the block is
  read through `gcc::server_message_channel_id`), and reads the three PDU kinds from that channel only. Anything else on it
  is `Event::ChannelData` with the whole PDU. On the I/O channel the three flags are no longer routed (a behaviour change:
  the old test sent the heartbeat on the I/O channel and now sends it on the message channel). `send_autodetect_response`
  now goes out on the message channel (it was the I/O channel, which 2.2.8.1.1.2.1 forbids) and fails when none was
  granted. Tests: `session_flow::message_channel_is_joined_and_its_pdus_are_routed`, `message_channel_flags_on_the_io_channel_are_not_routed`,
  `message_channel_is_not_joined_when_absent_zero_or_unrequested`, and the main flow test now joins it.
- **A3, confirmed.** 5.3.8 and 2.2.1.13.1: with encryption none no security header is included except in the Client Info
  and licensing PDUs. The session refuses every other encryption, so on the I/O channel share PDUs are bare and licensing
  and the standard redirection PDU carry a Basic header. Nothing in the specification marks which is which, so the
  discriminator is structural: a share PDU has `totalLength` equal to the user data and a `type` in the specification's
  list of five; failing that, a PDU whose Basic header and payload decode in full as licensing (`wMsgSize` consistent) or as
  a standard redirection packet is a security PDU; a PDU that is neither stays a share PDU when its length matches (so a
  corrupt share PDU fails the session as before) and is otherwise handed out whole. A remaining collision needs a random
  `flagsHi` (2.2.8.1.1.2.1 allows it when `SEC_FLAGSHI_VALID` is clear) and a licensing body of exactly the right size; the
  share reading wins then. Tests: `session_flow::licensing_and_redirection_pdus_whose_flags_equal_their_length_are_not_share_pdus`
  (128-octet licensing, 1024-octet redirection; it fails with the old rule), `a_share_pdu_whose_length_is_a_security_flag_is_still_a_share_pdu`.
  The 4096-octet auto-detect PDU of the review is a message channel PDU and cannot be confused (tested in the A2 test).
- **A4, confirmed.** 1.3.1.1: Synchronize in response to the Confirm Active, Cooperate after Synchronize, Granted Control
  in response to the Request Control (which the client sends after its Cooperate), Font Map in response to the Font List.
  Now exactly that order, once each; an out-of-turn one fails the session. The values of the fields are ignored
  (3.2.5.3.19 to 3.2.5.3.22). Other Data PDUs may interleave. The count restarts after a Deactivate All. Tests:
  `transport::server_finalization_pdus_are_accepted_only_in_order_and_once`, `finalization_order_restarts_after_deactivate_all`.
- **A5, partly a defect.** (a) 3.2.5.3.4 says the Server Core Data `clientRequestedProtocols` is examined to contain the
  flags the client sent, absent meaning PROTOCOL_RDP, and the client SHOULD drop the connection otherwise: implemented.
  (b) "Selected protocol must be one of the requested ones" is not stated anywhere read (2.2.1.2.1 does not say it), so it
  is not enforced; the echo check in (a) is the specification's own tamper check. (c) 2.2.1.4.4 says each channel ID
  corresponds in position to a requested channel, so a `channelIdArray` of another length breaks that correspondence: the
  session now fails when the length differs from the number of channels in the Connect Initial's `CS_NET` (checked only when
  the Connect Initial's GCC data decodes). No MUST names the count; this is the positional rule read strictly. Tests:
  `transport::connect_response_is_checked_against_the_request`, `echoed_protocols_must_match_a_tls_request`.
- **A6, confirmed for one flag.** The General `extraFlags` default (the dump's 0x041d) advertised `ENC_SALTED_CHECKSUM`
  (2.2.7.1.1: salted MAC generation), which belongs to Standard RDP Security that the session refuses; it is removed
  (0x040d). The others are honoured: `FASTPATH_OUTPUT_SUPPORTED` (fast-path output decoded), `NO_BITMAP_COMPRESSION_HDR`
  (`display` reads bitmap data without the header), `LONG_CREDENTIALS_SUPPORTED` (the Save Session Info decoder takes
  `INFOTYPE_LOGON_LONG`) and `AUTORECONNECT_SUPPORTED` as far as the cookie reaching the caller in `Event::SessionInfo`;
  the session never reconnects itself. The doc of `default_capabilities` says so. Test:
  `session_flow::default_capabilities_do_not_advertise_salted_checksums`.

Still not covered: a message channel `SEC_ENCRYPT` PDU (no encryption is supported), the Multitransport Response
(`SEC_TRANSPORT_RSP`, no API), and whether any real server sends anything on the message channel in an order other than
the one the tests assume.

## Standard RDP Security (2026-12-02)

FIPS (method 0x10, level 4) was added later the same day: the same sequence runs with Triple DES in CBC mode, the 16-octet FIPS security
header (2.2.8.1.1.2.3) on every encrypted PDU, and `fipsInformation` plus `dataSignature` on fast-path PDUs in both directions (the events
are padded to 8 octets before encryption, so the size check of `send_fast_path_input` counts the padding). The readings the text does
not settle (padding octet, `padlen` of aligned data, IV restart per packet, the first `EncryptionCount`) are listed in
`docs/notes/security.md`. Tests: `session_flow::fips_session_uses_the_fips_header_form_on_every_encrypted_pdu`,
`fips_session_rejects_replay_stripped_flag_and_the_wrong_header_form`, the `(0x10, 4)` case of
`standard_security_runs_the_whole_sequence_for_every_method_and_split` and the FIPS part of `standard_security_negotiation_is_checked`.
The test server is again built from this crate's own primitives, so these tests show that the two ends agree, not that a Windows server does.

The session now runs the non-FIPS Standard RDP Security client side when the server selects `PROTOCOL_RDP` and a method and
level. The peer in the tests is built from this crate's own primitives (see "Provenance" below), so it shows that the
session and `security.rs` agree, not that a Windows server agrees.

Read through `openspecs_read`: MS-RDPBCGR 2.2.1.4.3 (Server Security Data), 5.3.1, 5.3.2 (negotiation; method zero iff level
zero), 5.3.6 (the level and method table; all client-to-server traffic except licensing, which has optional encryption, is
encrypted whenever the level is above zero), 5.3.6.1 and 5.3.6.1.1 (MAC and the salted MAC, dictated by capability flags in the
General Capability Set), 5.3.8 (a header in all packets after the Security Exchange when encryption is in force), 2.2.1.10 and
4.1.9 (Security Exchange: sent after all Channel Join Confirms, on the I/O channel, `SEC_LICENSE_ENCRYPT_SC` set in the dump),
2.2.1.12 (licensing header form and the optional encryption), 2.2.1.13.1 (Demand Active header: Basic at level Low, non-FIPS
above), 2.2.8.1.1.2.1 and 2.2.8.1.1.2.2 (flags; the Client Info must also be encrypted; the Redirection PDU is encrypted),
2.2.8.1.2 and 2.2.9.1.2 (fast-path headers, `dataSignature`), 3.2.5.3.11 (Client Info), 5.3.3.1.1 (the Terminal Services key,
whose private exponent the tests use to sign a certificate) and 2.2.7.1.1 (`ENC_SALTED_CHECKSUM` is "advertiser supports salted
MAC generation").

What the session does:

- **Connect Response.** The Server Security Data is checked (`setup_security`): both zero is no encryption; one zero and the
  other not is refused (5.3.2); level 4 only with FIPS, and level 3 only with 128-bit (the 5.3.6 table); the method must be among
  the `encryptionMethods` the Connect Initial's Client Security Data offered (checked when that block decodes); FIPS (0x10) is
  accepted at level 4 only and is not subject to `allow_weak_keys` (Triple DES, 168-bit keys); the proprietary certificate must parse (X.509 chains are `Unsupported` through
  `ProprietaryCertificate::parse`) and its signature must verify with the Terminal Services key. With TLS or CredSSP selected a
  non-zero method or level is refused (2.2.1.4.3: MUST be none under Enhanced RDP Security). The level-table and
  "method offered" checks are this crate's reading of 5.3.2 and 5.3.6, not a MUST for the client.
- **Client random.** The session calls no RNG. `Session::provide_client_random([u8; 32])` may be called any time before the
  exchange is due; otherwise the session goes to `State::AwaitClientRandom` after the last Channel Join Confirm, emits
  `Event::ClientRandomRequired` and holds received octets (unprocessed, unbounded) until the random arrives. The value is
  overwritten after use and is redacted in `Debug`.
- **Security Exchange and keys.** After the last join: Security Exchange on the I/O channel with `SEC_LICENSE_ENCRYPT_SC`
  always set (the session can read encrypted licensing), then `SecurityContext::new(Role::Client, ..)`, then
  `Event::EncryptionEstablished`, then the Client Info.
- **Client to server.** Every PDU after the exchange (Client Info with `SEC_INFO_PKT`, Confirm Active and the finalization
  PDUs, slow-path input, static channel chunks, the message channel auto-detect response) goes through `protect`: a non-FIPS
  header with `SEC_ENCRYPT`, MAC, RC4. Licensing replies from `send_license_pdu` stay in the clear under a Basic header
  (licensing encryption is optional, 2.2.1.12). `send_channel_data` still sends the octets as given; `send_protected(channel,
  flags, payload)` is the encrypting form for a PDU the caller builds. Fast-path input encrypts the events, lifts the MAC out of
  the header into `dataSignature` and sets `FASTPATH_INPUT_SECURE_CHECKSUM` from the context.
- **Server to client.** With keys, every PDU on the I/O channel and the static channels has a security header and goes through
  `unprotect_expecting`: `Required` at level 2 and above, except a licensing PDU on the I/O channel (optional encryption);
  `Optional` at level 1 (5.3.6: only client-to-server is encrypted at Low) and on the message channel (the pages read do not say
  whether heartbeat, auto-detect and multitransport PDUs must be encrypted, so a clear one is accepted at every level); a
  Redirection PDU (`SEC_REDIRECTION_PKT`) must be encrypted at every level. After the header is decoded the I/O-channel PDU is
  a licensing PDU, a redirection PDU or a share PDU by its flags, not by the structural guess used without encryption.
  Fast-path output with `dataSignature` is decrypted and verified through the same context; an unencrypted fast-path update is
  refused at level 2 and above and accepted at level 1.
- **Salted MAC.** This end signs salted from the Demand Active on when its own General capability set and the server's both carry
  `ENC_SALTED_CHECKSUM`; the default capabilities do not, so the default is unsalted. The Confirm Active is already signed
  salted in that case. Received packets follow their own flag (`set_strict_mac_form` is not used). Unverified reading.
- **Policy.** `SecurityPolicy` (set with `set_security_policy` before the negotiation): `require_encryption` refuses a server that
  selects method and level none with `PROTOCOL_RDP`, and `allow_weak_keys = false` accepts only 128-bit. The defaults accept
  both, to keep the behaviour from before this work; a network attacker who rewrites the Connect Response to level none gets a
  clear connection under the default policy, which is why the policy exists. It is a `Session` setter and not a `Config` field so
  that `Config` struct literals keep compiling.
- **Failure.** Any decryption or MAC failure fails the session (the RC4 stream is out of step). A send error after `protect` also
  fails it.

Provenance. `tests/session_flow.rs` (`standard_security_*`, `security_policy_*`) drives the whole sequence against `Srv`, a server
built here: a proprietary certificate over the 4.8 key pair signed with the 5.3.3.1.1 key, `decrypt_client_random`, and
`SecurityContext::new(Role::Server, ..)`; the decrypted share PDUs and licensing dump are the ones the other tests use. Nothing
is captured. A misreading shared by `security.rs` and the session (the 40 and 56 bit MAC key length, the `EncryptionCount`
handling, which half of the key blob is whose) would not show.

Unverified, or inconsistent:

- Whether static virtual channel PDUs carry a security header and are encrypted under Standard RDP Security: taken from 5.3.8
  ("all packets") and 5.3.6; no page read says it for channels specifically.
- In fast-path input the optional `numEvents` octet is left in the clear and only `fpInputEvents` is encrypted and signed; the
  text says the contents of the PDU are encrypted without naming the `numEvents` octet.
- The MAC of a fast-path PDU is taken over the decrypted update array (input: the event array), by the same routine as slow path.
- 2.2.1.13.1 names the non-FIPS header for the Demand Active at levels above Low but does not say `SEC_ENCRYPT` is set; this
  session requires it at level 2 and above (5.3.6: server-to-client traffic is encrypted from Client Compatible).
- Level 1 (Low) servers: a header with `SEC_ENCRYPT` is still decrypted if one arrives.
- `INFO_FORCE_ENCRYPTED_CS_PDU` is not set or interpreted. The certificate's `t` (temporary) bit is not acted on. Only the
  signature of the proprietary certificate is checked; no policy on the key size beyond the 512 to 2048 bits `security` accepts.
- The 40 and 56 bit MAC key size, still open in `docs/notes/security.md`.
- MS-RDPELE (licensing bodies) is not read; replies stay the caller's job.

## Determinism, held input, skipped joins and the Multitransport Response (2026-12-02)

Read through `openspecs_read`: MS-RDPBCGR 3.2.5.3.8 (Channel Join; the skip rule), 2.2.1.3.2 (`earlyCapabilityFlags`,
`RNS_UD_CS_SUPPORT_SKIP_CHANNELJOIN` 0x0800), 2.2.1.4.2 (`RNS_UD_SC_SKIP_CHANNELJOIN_SUPPORTED` 0x00000008), 2.2.15.2
(Initiate Multitransport Response: message channel only, `SEC_TRANSPORT_RSP`, `requestId`, `hrResponse`).

- **One error for octets before the security upgrade.** The same stream gave `octets after the Connection Confirm` when
  the octets arrived in the read that carried the confirm and `octets before the security upgrade is done` when they
  arrived later. They are one situation, so both paths now fail with `Invalid("octets before the security upgrade is
  done")` (`SECURITY_UPGRADE_OCTETS` in `session.rs`), whichever way the stream is cut. Test:
  `robustness::session_error_does_not_depend_on_how_the_stream_is_split` (exact error, steps 1 to 1000).
- **Bounded hold in `AwaitClientRandom`.** Octets that arrive while the session waits for `provide_client_random` are held
  unprocessed; the buffer is now capped at `MAX_HELD_AWAITING_CLIENT_RANDOM` = 131,070 octets (two maximal TPKTs, 2 x 65,535).
  The server has little to send before the Client Info, so more is not a waiting server. One octet over fails the session
  with `Error::TooLong("input held awaiting the client random")`, in one read or in pieces (the check is on the held
  total, so the split does not matter). The number is this crate's choice, not the specification's. Test:
  `session_flow::input_held_while_awaiting_the_client_random_is_bounded`.
- **Skipping the Channel Join exchange.** 3.2.5.3.8 says that when the client set the flag in the Client Core Data and the
  server set the flag in the Server Core Data, the Join Requests and Confirms SHOULD be skipped, all channels (user, I/O,
  message, static) SHOULD be considered joined on the Attach User Confirm, and the client SHOULD proceed to Security
  Commencement. The text is exact, so the session does it: the client side is read from the Connect Initial's decoded Client
  Core Data (`earlyCapabilityFlags` & 0x0800, so the caller opts in by setting it there), the server side from the Connect
  Response. With both set, the Attach User Confirm yields one `Event::ChannelJoined` per channel (the same list and order as
  the real joins), `Event::ChannelsConnected`, and the sequence continues as after the last Join Confirm (Client Info, or
  `ClientRandomRequired`). With one flag only, the joins run as before. A Connect Initial whose GCC data does not decode
  never skips. Test: `session_flow::channel_join_is_skipped_only_when_both_sides_set_the_flag`. Unverified: no real server was
  seen to omit the confirms, and the specification's SHOULD leaves a client free to join anyway.
- **Multitransport Response.** `Session::send_multitransport_response(&InitiateMultitransportResponse)` queues the PDU on the
  MCS message channel only (2.2.15.2), Basic header with `SEC_TRANSPORT_RSP` when unencrypted, protected like any client PDU
  under Standard RDP Security. Refused before the channels are joined and without a message channel. `S_OK` is for a server
  that advertised `SOFTSYNC_TCP_TO_UDP` in its multitransport block; the session does not check that. Nothing answers a
  request automatically. Test: `session_flow::multitransport_response_goes_out_on_the_message_channel`. Since 2026-12-03 the
  session also remembers each request and builds the response and the tunnel for the caller (`accept_multitransport`,
  `refuse_multitransport`, `finish_multitransport`, `set_multitransport_softsync`); see `docs/notes/tunnel.md`, "The
  `Session` side". Tests: `session_lifecycle::multitransport_request_becomes_a_tunnel_and_a_response`,
  `session_lifecycle::a_refused_multitransport_request_sends_e_abort_and_forbids_a_tunnel`.

## Second review round: findings F1 to F8 (2026-12-02)

Each finding was re-read against the specification (`openspecs_read` of 2.2.8.1.1.2.1, 2.2.13.2.1, 2.2.1.11.1.1, 2.2.1.2.1,
3.2.5.3.2, 3.3.5.3.2, 5.4.2.1 and the 4.5 dump) before anything was changed. The reviewer's probes became tests in
`tests/session_flow.rs` and `tests/security.rs`; each new test was seen to fail with its fix removed.

| # | Verdict | What changed | Tests |
| --- | --- | --- | --- |
| F1 | confirmed | `SEC_REDIRECTION_PKT` alone selects the encrypted non-FIPS header form, in `SecurityContext::unprotect_expecting` and so in the session. The other flags: only `SEC_ENCRYPT` and `SEC_REDIRECTION_PKT` say the body is encrypted (`SEC_INFO_PKT` is a MUST on the sender, not a statement about the header); nothing else was changed | `security::f1_sec_redirection_pkt_implies_the_encrypted_form_without_sec_encrypt`, `session_flow::f1_standard_redirection_without_sec_encrypt_is_read_as_the_encrypted_form` |
| F3 | confirmed | A PDU flagged licensing or redirection that came through the MAC check must decode as that or the session fails (`on_verified_security_pdu`); both flags together, and a licensing PDU after `STATUS_VALID_CLIENT` or once the state is Finalizing or Active, fail too. The unauthenticated (level none) path keeps handing undecodable licensing out as `GlobalChannelData` | `session_flow::f3_a_flag_ored_into_a_verified_pdu_fails_the_session` |
| F5 | confirmed | Count and size are checked before `protect`: a dry encode of the fast-path PDU, and a 16,383-octet user-data limit (`MAX_USER_DATA`, security header included) in `queue_protected`. `fail()` is now `abort()`: it clears `rx` and `tx` (overwriting each queued packet), and drops `sec`, `client_random`, `server_sec` and the pending Client Info | `session_flow::f5_caller_errors_are_refused_before_the_stream_moves`, `f5_a_failed_session_discards_what_it_queued_and_its_keys` |
| F6 | confirmed | `Debug` of `Session` is written by hand: states, counts and `<redacted>`, never a buffer. The pending Client Info is `take`n (not cloned) and dropped once encoded, and the encoded plaintext is overwritten. `provide_client_random` still takes the array by value (documented); `provide_client_random_wiping(&mut [u8; 32])` zeroes the caller's copy. The packet that goes on the wire with no encryption in force necessarily holds the password in the clear until it is polled (or until `abort`) | `session_flow::f6_the_password_is_not_in_debug_output_at_any_state`, `f6_the_wiping_variant_zeroes_the_callers_random` |
| F7 | partly | The held-input bound already existed (`MAX_HELD_AWAITING_CLIENT_RANDOM`). New: `MAX_UNKNOWN_CHANNELS` = 16 reassemblers for channel ids the server did not grant (a message on a 17th fails with `TooLong`; granted channels are not counted). New: a clear Standard Redirection PDU with no encryption in force is refused, because 2.2.13.2.1 says it MUST NOT be sent at level none (and "MUST always be encrypted"). With encryption in force a clear one was already refused (policy `Required`) | `f7_unknown_channel_reassemblers_are_bounded`, `f7_a_clear_standard_redirection_pdu_is_refused` |
| F4 | confirmed, partly by design | `INFO_FORCE_ENCRYPTED_CS_PDU` is set on the Client Info the session sends when Standard RDP Security is in force (2.2.1.11.1.1; the 4.1.10 dump has it; RDP 4.0 to 5.1 servers do not understand it, which is taken to mean they ignore it, unverified). `SecurityPolicy::require_requested_protocol` fails a Connection Confirm that selects a protocol outside the requested set. It is **off by default**: 3.3.5.3.2 says the server answers with a protocol "if it supports one of the client-requested" ones but gives the client no MUST or SHOULD to check it, and 3.2.5.3.2 lets the client carry on with `PROTOCOL_RDP` whatever was requested (always accepted by the check). The downgrade consequences of the defaults are written on `SecurityPolicy`. The certificate signature still authenticates nothing (the signing key is published, 5.3.3.1.1): that is inherent to Standard RDP Security | `f4_client_info_forces_encryption_when_it_is_in_force`, `f4_require_requested_protocol_checks_the_selection` |
| F2 | open | Defaults unchanged. `SecurityContext::set_salted_count_mode` and `Session::set_salted_count_mode` take `SaltedCountMode::Cumulative` (default: every packet counts) or `SaltedOnly` (only packets with a salted MAC count). The spec's own server packets are unsalted early and salted from 4.1.19 on, and the Windows client dumps are all unsalted although both capability sets advertise `ENC_SALTED_CHECKSUM`, so whether the count includes the unsalted packets can be settled only against a real server: switch the mode there if the first salted server PDU is refused | `security::f2_salted_count_mode_cumulative_and_salted_only`, `session_flow::f2_the_session_applies_the_salted_count_mode` |
| F8 | by design | The level and method pairing checks (level 3 needs 128-bit, level 4 or more needs FIPS) and the refusal of any method under TLS or `CredSSP` are this crate's reading, now said in the rustdoc of `setup_security`. 2.2.1.4.3 does say the method MUST be zero under Enhanced security; the pairing is the crate's inference from 5.3.6. Nothing changed | none (the existing negotiation test pins the current behaviour) |

Existing assertions changed (both are consequences of F3 and F7, with the specification text as the proof):

- `session_flow::licensing_and_redirection_pdus_whose_flags_equal_their_length_are_not_share_pdus`: the 1024-octet Standard
  Redirection PDU at encryption level none was expected to give `Event::Redirect`; 2.2.13.2.1 forbids that PDU at level
  none, so it now fails with the new error (still proving the PDU is recognised as a security PDU, not a share PDU).
- `session_flow::standard_security_rejects_forgery_replay_and_stripped_encryption`: a forged `SEC_LICENSE_PKT` on a verified
  pointer update at Active used to be swallowed without a failure; it now fails with "licensing PDU after the licensing phase".

## Pre-connection PDU and capability profiles (2026-12-02)

### Pre-connection PDU

`Session::set_preconnection(&PreconnectionPdu)` queues the MS-RDPEPS PDU (layouts and rules: `docs/notes/preconnect.md`,
`src/preconnect.rs`) **ahead of** the X.224 Connection Request. `Config` is untouched, so existing struct literals still
compile; a field would have broken them.

- The PDU and the Connection Request are **two separate `poll_transmit` items**, in that order. The first item is the one
  exception to "one whole TPKT or fast-path PDU per item": it is not TPKT framed (its own `cbSize` is its length, MS-RDPEPS
  3.1.5, 3.2.5.1). The rustdoc of `poll_transmit` and the module says so. A caller that must put both in one write
  concatenates the first two items.
- Nothing is read back for it; the first octets fed are still the Connection Confirm.
- Refused with `Error::Invalid` when already set, or once the Connection Request has been polled or the Confirm processed
  (checked by state and queue length), and nothing is queued on a refusal or an encode error.
- `Debug` of `Session` shows packet counts only, so a Hyper-V VM GUID in the queued item is not printed
  (`the_vm_guid_is_not_in_debug_output`).
- The Hyper-V example of MS-RDPEPS section 4 (122 octets, verbatim) is the expected first item
  (`transport::preconnection_pdu_is_the_first_transmit_item_and_not_tpkt_framed`). Whether a Hyper-V host accepts the whole
  stream is untested here.
- The 10 second window of MS-RDPEPS 3.1.2 and the transport are the caller's.

### Capability profiles

`session::CapabilityProfile` builds the list for `Config::capabilities` (`build(w, h)`; an invalid combination is an
`Error::Invalid` before anything is sent). `bitmap_only()` equals `default_capabilities` exactly (test
`bitmap_only_is_default_capabilities_and_every_profile_survives_the_session`). The options, what the specification says each
sets, and which decoder in this crate takes the traffic are tabled in the rustdoc of `CapabilityProfile`.

Read through `openspecs_read` (see `docs/notes/caps.md`, codec pass): MS-RDPBCGR 2.2.7.1.1, 2.2.7.1.6, 2.2.7.1.10, 2.2.7.2.6,
2.2.7.2.7, 2.2.7.2.9, 2.2.7.2.10, 2.2.7.2.10.1.1, 2.2.9.2.3; MS-RDPNSC 2.2.1; MS-RDPRFX 2.2.1.1 to 2.2.1.2, 3.1.5.1, 4.2.1.

Decisions, not specification text:

- `with_surface_commands()` advertises Set Surface Bits and Frame Marker (0x12). Stream Surface Bits (0x40) is a separate
  opt-in although `SurfaceCommand::decode_all` parses it, because nothing here has seen a server send it.
- `with_bitmap_codecs` implies surface commands (2.2.7.2.10 says the codecs serve Set Surface Bits and Cache Bitmap Revision 3).
- Large Pointer at 384 also sets the 96 bit (0x0003), a superset the text neither requires nor forbids. Multifragment
  `MaxRequestSize` is the least the text allows for each size; the session's fast-path reassembly bound is 4 MiB, above both.
- `with_orders` adds Bitmap Cache Revision 2 (cells 120, 120, 2555 as in the 4.1.13 dump, not persistent, waiting-list flag
  only, because no Persistent Key List is sent) and the 4.1.13 Glyph Cache set. Without them order support is not sound.
  **The crate decodes orders and renders none**; the type documentation says a consumer must expect unrendered output.
- `with_virtual_channel_chunk` only sets a value the server ignores; the session still sends 1600-octet chunks and never
  advertises virtual channel compression (the reassembler does not decompress).
- `drdynvc` is a static channel in the Client Network Data, not a capability set, so no profile touches it.
- Frame Acknowledge is not advertised: the session does not send frame acknowledgements.

Unverified: which of these a Windows server honours (that fast-path bitmap updates, surface commands or `RemoteFX` follow from
a given flag) is not in the specification text read, and no server was available. The `RemoteFX` entry advertises a decoder
whose pixel path is whatever `src/rfx.rs` provides at the commit in use (at the base of this change the tileset-to-pixels step
was unbuilt, `docs/notes/rfx.md`); do not advertise it to a server that will send it before that is settled.

Tests: `session_flow::profile_capability_bytes_are_pinned` (bytes of every option's added sets),
`session_flow::bitmap_only_is_default_capabilities_and_every_profile_survives_the_session` (`decode_list` round trip and the
Confirm Active of the assembled server stream, activation and reactivation, for eleven profiles),
`session_flow::profile_options_are_validated_before_anything_is_sent`. Mutation check: moving the pre-connection item to the
back of the queue failed the two transport tests that pin the order, and changing `SURFCMDS_FRAMEMARKER` failed the byte pin.
No existing assertion was changed.

## X.509 server certificate chains in the session (2026-12-02)

`Session::setup_security` looks at the low 31 bits of `dwVersion` of the Server Security Data's `serverCertificate`
(2.2.1.4.3.1, read, see `x509.md`): version 2 goes to `x509::ServerCertificateChain`, anything else keeps the proprietary
path. 5.3.3.2 states no verification rule for the client, so none is invented; trust is the caller's explicit setting,
`Session::set_x509_trust(X509Trust)`, before the Connection Confirm:

* `Refuse` (default): `Error::Unsupported("X.509 certificate chain (refused: no X509Trust set)")`, the behaviour before.
* `AcceptUnverified`: the container must parse and the leaf must hold a usable RSA key; **nothing is validated**, so this
  does not authenticate the server. For a caller who authenticates some other way.
* `Anchors { anchors, now_unix }`: `validate` against the DER anchors at the caller's time (the session reads no clock; a
  `now_unix` above `i64::MAX` is `Invalid`). Success uses `server_public_key()` for the Security Exchange (5.3.4.1: the
  key "obtained from the Server Security Data", nothing X.509-specific).

Decisions: the setting is a separate method and not a field of `SecurityPolicy`, because the anchors are a `Vec` and the
policy is `Copy`, used by value in existing code and tests; a struct expression without `..Default::default()` would break
either way. Failures are static strings (`Error::Invalid` or `Error::Unsupported`) with no certificate content; the
`ChainError` with the path index is kept for `Session::x509_failure()`. A key above 2048 bits is `Unsupported` ("RSA key above
2048 bits ...") whether it is an issuer (`UnsupportedKey`) or the server's own key (`Certificate::public_key`); an
unsupported signature algorithm or critical extension is `Unsupported` too. `Event::ServerCertificate { summary }` carries the
subject name (`Name::summary`, at most 256 characters, no raw octets), emitted once when the key is accepted and before
`EncryptionEstablished`. Host name matching stays with the caller (`x509.md`, step 6).

Tests (`tests/session_flow.rs`): `x509_chain_validated_against_anchors_keys_the_security_exchange`,
`x509_accept_unverified_skips_validation_and_anchors_does_not`,
`x509_refusals_and_validation_failures_are_typed_and_carry_no_content`,
`x509_trust_is_set_before_the_negotiation_and_leaves_the_proprietary_form_alone`. The vectors are the public certificates of
`tests/x509.rs` (private keys are not held), so the test server cannot decrypt the Security Exchange: the tests stop at that
PDU and compare it with `RsaPublicKey::public_op` of the client random under the leaf key. Not covered: a complete session
against an X.509 server (needs a key pair whose certificate chain is signed), a real Windows chain. Mutation check: replacing
`chain.validate` by success failed two tests (the rogue-root chain and every failure case); reverted.

## Early User Authorization, orderly disconnect, Status Info and network characteristics (2026-12-03)

Read on 2026-12-03 through `openspecs_read` (MS-RDPBCGR 2.2.10.2, 3.2.5.10.2, 5.4.2.1, 2.2.2.1, 2.2.2.1.1, 2.2.2.2.1,
2.2.2.3, 2.2.5.2, 3.1.5.1.1, 3.1.5.1.2, 3.2.5.4.1, 3.2.5.4.2, 3.2.5.7.2, 1.3.2, 3.2.5.14, 3.2.1.17, 3.2.2.2, 2.2.14.1.5,
2.2.14.2.2, 2.2.14.2.3, 4.2.1 to 4.2.3) and, for the Ultimatum, `pdftotext -layout` on the pinned
`D:\reference\itu\corpus\T.125-1998-02.pdf` (clause 11.15 and the Part 10 `Reason` type; the `itu_*` tools do not know
T.125). Section 2.2.10 itself, 3.2.5.2 and 3.2.5.3.x were not read as pages (2.2.10 returned no text; the sub-pages were).

Early User Authorization Result (`session::EarlyUserAuthorization`, `State::AwaitEarlyUserAuthorization`):

- The PDU is the one 32-bit `authorizationResult` and nothing else; the table has no TPKT, X.224 or MCS rows, so it is read as
  four raw octets, in front of the Connect Initial (5.4.2.1: "the Early User Authorization Result PDU followed by the MCS
  Connect Initial PDU"). Little-endian is the document's general rule; **no dump of this PDU exists, so the octets are
  derived and unverified against a server.**
- The session "models HYBRID_EX" as far as the Connection Confirm: `requested_protocols` comes from the caller's Connection
  Request and `selected_protocol` from the confirm. `security_upgrade_done` with `PROTOCOL_HYBRID_EX` (0x08) selected moves to
  the new state instead of sending the Connect Initial; success sends it; `AUTHZ_ACCESS_DENIED` (5) queues
  `Event::EarlyUserAuthorization` and then fails the session (3.2.5.10.2 says the client SHOULD drop the connection); a value
  other than 0 and 5 is also a failure (an unlisted value is not a grant). The caller opts in by putting `PROTOCOL_HYBRID_EX`
  into its `NegReq`. `SecurityPolicy::require_requested_protocol` already refuses a selection that was not requested.

Orderly disconnect (`Session::request_shutdown`, `Session::disconnect`, `McsPdu::DisconnectProviderUltimatum`,
`State::Disconnected`):

- Shutdown Request (2.2.2.1, pduType2 36) and Shutdown Request Denied (2.2.2.2, pduType2 37) are a Share Data Header with no
  body. The request goes through the normal Data PDU path (security header per the encryption in force), `STREAM_LOW`,
  `uncompressedLength` 4, matching the 4.2.1 decrypted bytes except for the `shareID` of the test server. It is allowed from
  `State::Active` only (a decision; the sequence of 1.3.1.4.1 starts from a connected user).
- The Denied PDU is an event, `Event::ShutdownDenied`; the session does not disconnect by itself (3.2.5.4.2: the client MAY
  ask the user, then SHOULD send the Ultimatum).
- Ultimatum PER form from the 4.2.3 dump and T.125: choice index 8 in six bits, then the `Reason` as a **3-bit** index with no
  extension bit, then padding (`21 80` for `rn-user-requested`, index 3). T.125 Part 10 declares `Reason` as an extensible
  CHOICE ("...") which X.691 would encode with an extension bit and a 3-bit index; the dump shows no such bit, and the
  dump is what is followed (the same reading `docs/notes/session.md` took for `Result` and the dumps). Indices: 0
  rn-domain-disconnected, 1 rn-provider-initiated, 2 rn-token-purged, 3 rn-user-requested, 4 rn-channel-purged (Part 10
  order; Part 3's ENUMERATED is 1-based and was not used). Indices 5 to 7 and non-zero padding bits are decode errors.
- Receiving it ends the session in `State::Disconnected` with `Event::Disconnected { reason }`; `reason` is `Some` only for
  provider-initiated (1) and user-requested (3), because a client MUST ignore any other (3.1.5.1.2). Octets after it in the
  same read are dropped. Further `feed` calls are `Error::Invalid("session disconnected")`; `State::Failed` is not entered, so
  a server hang-up is distinguishable from a fault. A TCP close with no Ultimatum is visible only to the caller's transport.
  `disconnect()` sends rn-user-requested (the one reason 3.1.5.1.1 gives a client) and is allowed from the Attach User Confirm
  wait on. The Ultimatum is a bare MCS PDU: nothing is encrypted by the session, which under Standard RDP Security is what the
  specification's dump shows; under Enhanced RDP Security the external protocol encrypts all of it.
- Status Info (2.2.5.2, pduType2 54): `Event::StatusInfo(StatusInfo)`, a four-octet little-endian `statusCode` with the nine
  listed codes as constants and `name()`. The specification does not say when in the sequence it is sent, so it is read
  both before the Demand Active (where the session used to hand it out as `GlobalChannelData`) and after. `pduSource` MUST be
  zero for it; the session does not check that, as it checks no other `pduSource`. The session does not look at
  `RNS_UD_CS_SUPPORT_STATUSINFO_PDU`: a Status Info PDU is surfaced whether or not the client asked.

Network characteristics detection (`Session::set_autodetect_answers`, `set_time_ms`, `network_characteristics`):

- Off by default, so `Event::AutoDetect` stays an event with no reply as before. With it on: RTT Measure Request gets an RTT
  Measure Response at once (sequence number echoed); Bandwidth Measure Start clears the Byte Count and Timer stores and
  starts the timer (every `requestType`); Bandwidth Measure Payload adds `payloadLength + 8` (the header octets 3.2.5.14
  names); Stop 0x002B adds its own `payloadLength + 8`, stops the timer and answers `BwResults` with `responseType` 0x0003;
  Stop 0x0429 answers 0x000B. The results go on the message channel under `SEC_AUTODETECT_RSP`, which is also the main RDP
  channel (3.2.5.14: connect-time results MUST be on the main channel). `timeDelta` is the caller's clock difference in
  milliseconds (saturating, so a clock that ran backwards or never moved gives 0), `byteCount` saturates at `u32::MAX`.
- The 0x0014 form counts "any data from the server" until the stop: here, per slow-path Send Data Indication the octets after
  its security header (12 or 16 for an encrypted PDU, 4 for an unencrypted one under Standard Security or on the message
  channel, none on the unencrypted I/O channel), and per fast-path PDU the update octets after the header and signature. The
  Start's own frame and the Stop's frame are not counted. This reading of "bytes following the Security Header" is the
  crate's; no dump shows a measured exchange. The encrypted-header branch of the counter has no test.
- A Stop with no measurement running is ignored. The lossy-UDP pair (0x0114 and 0x0629): since 2026-12-03 the session keeps
  the sequence number store (3.2.1.18), answers a 0x0629 with the stored number as a tunnel datagram for the lossy tunnel
  (`take_lossy_tunnel_datagrams`) and shares its stores with a tunnel (`handle_tunnel_datagram`); see `docs/notes/tunnel.md`.
  A connect-time Start is answered with a Network Characteristics Sync, the "or" branch of
  3.2.5.14, only when the caller supplied previous values (see "Multi-monitor request and Network Characteristics Sync" below);
  otherwise the session clears and measures.
- Network Characteristics Result messages update `network_characteristics()` whether or not answering is on; a field stays
  `None` until a result that carries it arrives. The 0x0840 and 0x0880 forms leave the field they lack unchanged.
- Not read: MS-RDPBCGR 3.3.5.14 (the server side), 1.3.1.5 and 2.2.4 (auto-reconnect), 1.3.9, MS-RDPEMT 2.2.1.1.1.

Mutation checks (each reverted): the payload header constant 8 changed to 7 failed `autodetect_rtt_and_bandwidth_are_answered`;
counting every frame whatever the generation failed `continuous_bandwidth_counts_what_the_server_sends_after_the_start`;
treating a denial as success failed `early_user_authorization_denial_fails_the_session_with_a_typed_event`; not entering
`State::Disconnected` on a received Ultimatum failed `a_server_ultimatum_is_an_orderly_end_not_a_fault`.

## Multi-monitor request and Network Characteristics Sync (2026-12-03)

Read through `openspecs_read` on 2026-12-03: MS-RDPBCGR 2.2.1.2.1 (RDP Negotiation Response, `EXTENDED_CLIENT_DATA_SUPPORTED`
0x01 in `flags`), 2.2.1.3.2 (Core Data, optional chain), 2.2.1.3.5, 2.2.1.3.6, 2.2.1.3.6.1, 2.2.1.3.10, 3.2.5.3.3, 3.2.5.14,
2.2.14.1.2, 2.2.14.2.3, 1.3.1.5. Not read: 2.2.4 (the auto-reconnect cookie), 3.3.5.3.3 (server-side validation of the desktop
size), 2.2.1.2.2, 3.2.5.3.1, 2.2.12 (Monitor Layout PDU).

Multi-monitor request (`Session::set_monitors`, `Session::set_reconnect_session_id`, `Session::monitor_blocks_sent`):

- The row says `Config`, but `Config` is built as a struct literal in `tests/robustness.rs`, `tests/session_flow.rs` and
  `tests/transport.rs`, so a new field would break files outside this change; the request is made with setters before the
  Connect Initial is queued (the same shape as `set_preconnection`). The setters error once the Connect Initial is queued.
- Validation is `gcc::monitor_blocks`, which returns `Error::Invalid` and never panics: 1 to 16 monitors, rectangles with
  `right >= left` and `bottom >= top`, a virtual desktop of 200 to 32,766 on each axis (measured in `i64`), a primary monitor
  at the origin, one attribute entry per monitor. **Exactly one primary** is this crate's reading of 2.2.1.3.6.1 ("relative to
  the monitor designated as the primary display monitor"): with none the origin is undefined, and the text never says two are
  allowed. **No overlap check**: the specification states none. Attribute values outside their ranges are carried, as the
  specification says a receiver ignores them.
- Gating: 2.2.1.3.6 and 2.2.1.3.10 say the blocks MUST NOT be sent to a server that does not advertise
  `EXTENDED_CLIENT_DATA_SUPPORTED`. The flag is read from the RDP Negotiation Response `flags` of the Connection Confirm; with no
  Negotiation Response (legacy server) it is zero. When it is absent the monitor blocks are left out and the connection goes on
  as a single-monitor one; `monitor_blocks_sent()` tells the caller. A silent downgrade rather than an error is a decision.
- The cluster block is one of the basic blocks (3.2.5.3.3 lists 2.2.1.3.2 through 2.2.1.3.5), so it is not gated. The request
  sets `REDIRECTION_SUPPORTED`, the version mask and `REDIRECTED_SESSIONID_FIELD_VALID` (flags `0x03 | version << 2`, plus
  `REDIRECTED_SMARTCARD` 0x40 on request). A cluster block already in the caller's request is replaced; the new one is placed
  after the last core, security, network or cluster block. Monitor blocks go at the end.
- `desktopWidth` and `desktopHeight` of the Core Data are not derived from the monitors; whether a server validates them
  against the virtual desktop (3.3.5.3.3) was not read.

Network Characteristics Sync (`Session::set_reconnect_network_characteristics(bandwidth_kbps, rtt_ms)`):

- 3.2.5.14, `requestType` 0x1014: "Clear the stores and the timer; or send the Network Characteristics Sync ... and then skip
  step 2" (start the timer). With values supplied and `set_autodetect_answers(true)`, the session sends the 14-octet
  `RDP_NETCHAR_SYNC` (2.2.14.2.3; `responseType` 0x0018, bandwidth then rtt, little-endian) on the message channel under
  `SEC_AUTODETECT_RSP`, starts no measurement, and ignores the payloads and Stop that would follow (no measurement runs).
  Other Start kinds (0x0014, 0x0114) are unchanged.
- Values: the crate keeps nothing between connections and reads no clock. The caller stores `network_characteristics()` from
  the old connection and passes a bandwidth and a round-trip time; which of `base_rtt` and `average_rtt` is "the previously
  detected round-trip time" is not stated, so the caller chooses (the test uses `average_rtt`).
- **Unverified**: the `sequenceNumber`. 2.2.14.2.3 says it SHOULD equal that of the most recent RTT Measure Request or Bandwidth
  Measure Stop; at a Start neither has arrived in the Start's own exchange, so the Start's sequence number is echoed. The text
  also says the Sync answers an RTT Measure Request too (2.2.14.2.3 intro), while the RTT branch of 3.2.5.14 says to send an RTT
  Measure Response; only the Start branch is implemented. No dump exists; the 14 octets in the test are written from the field
  table.
- Whether a client is "an auto-reconnect" is the caller's decision (the cookie of 1.3.1.5 and 2.2.4 travels in the Client Info,
  which the session already carries); the session ties the Sync to the supplied values only.

Tests: `gcc_blocks::session_config_requests_multi_monitor_desktop`, `gcc_blocks::session_refuses_bad_monitor_requests_with_an_error`,
`session_lifecycle::connect_time_autodetect_is_short_circuited_by_a_sync_on_reconnect`. Mutation checks (each reverted): ignoring
the `EXTENDED_CLIENT_DATA_SUPPORTED` flag failed the first; not inserting the blocks failed the first; dropping the exactly-one-primary
rule failed the second; disabling the Sync arm failed the third.

**Multitransport channel data (2026-12-03).** The note above that the session does not read the 2.2.1.3.8 and 2.2.1.4.6
blocks is superseded: `Session::set_multitransport_request(flags)` sends `CS_MULTITRANSPORT` (gated on
`EXTENDED_CLIENT_DATA_SUPPORTED`), the Connect Response's `SC_MULTITRANSPORT` is kept (`server_multitransport_flags`), and
`finish_multitransport` sends `S_OK` when both sides have `SOFTSYNC_TCP_TO_UDP`; `set_multitransport_softsync` still
overrides. See `docs/notes/gcc.md`. Test: `session_lifecycle::softsync_follows_both_sides_multitransport_flags_unless_the_caller_declares`.

## Static channels, RAIL and the channel host (2026-12-04)

Supersedes three older lines of this file: "Sending always chunks at 1600 octets; the server's `VCChunkSize` is not read back"
(the "Static and dynamic channels" bullet), "`VCChunkSize` negotiation" under "Left out", and "`with_virtual_channel_chunk` only
sets a value the server ignores; the session still sends 1600-octet chunks". The full record, with the sections read, is
`docs/notes/channel-host.md`.

Read through `openspecs_read`: MS-RDPBCGR 2.2.1.3.4, 2.2.1.3.4.1, 2.2.1.4.4, 2.2.6.1, 2.2.6.1.1, 2.2.7.1.10, 3.1.5.2.1,
3.1.5.2.2; MS-RDPECLIP 2.1; T.125 `DataPriority` from the pinned PDF. Not read here: 3.1.8 (compression), 3.1.5.2.2.1.

- `set_static_channels(&[(name, options)])` replaces the `CS_NET` block of the Connect Initial (names of one to seven printable
  ASCII characters, at most 31, none repeated, `CHANNEL_OPTION_COMPRESS` refused). The join of the assigned ids is the exchange
  already described above; `static_channel_id`, `static_channel_name` and `static_channels` expose the mapping.
- `send_channel(name, message)` and `send_channel_chunks(name, chunks)` send by name. The chunk size is 1600 or the server's
  `VCChunkSize` when both Virtual Channel capability sets carry one (3.1.5.2.1); the MCS priority follows the channel's
  `CHANNEL_OPTION_PRI_*` (T.125: high 1, medium 2, low 3; none keeps high).
- `set_raw_dvc(true)` hands `drdynvc` out as `Event::ChannelData` for a caller that attaches `dvc_manager::DvcManager`.
- `SUSPEND` and `RESUME` chunks are tracked (`channels_suspended`), a control chunk (length zero, no data) is not delivered, and
  nothing is held back (the text does not say whose traffic is suspended: unverified). Bulk compression and the dispatch of the
  Channel PDU Header for `SHOW_PROTOCOL` stay unbuilt (the `[open]` row `session_channels::static_channel_compression_and_show_protocol_headers`).
- `set_remote_programs(RemoteProgramsCaps, WindowListCaps, hidef)` adds the `RAIL` channel, `INFO_RAIL` (and
  `INFO_HIDEF_RAIL_SUPPORTED`) in the Client Info the session sends, and both capability sets in the Confirm Active with the
  icon caches limited to the server's; `server_remote_programs()` and `server_window_list()` return the server's sets.
- `Event::ChannelData` keeps its two fields. The channel name is `static_channel_name(channel_id)`; adding a `name` field
  would break `src/trace.rs` and `tests/session_flow.rs`, which match the event by its fields.
- `channel_host::ChannelHost` attaches `rdpsnd::SndClient`, `rdpdr::Session`, `rail::RailClient`, `clip_session::ClipSession`
  and `dvc_manager::DvcManager` to their channels through adapters (`docs/notes/channel-host.md`, including the follow-ups for
  hooks the drivers lack).

Tests: `tests/session_channels.rs`, with the server stream assembled from the 4.1.x dumps and the crate's own encoders.

## Static channel compression and the enhanced-protocol exchanges (2026-12-04, second pass)

`Session` now decompresses and compresses static channel chunks and hosts the RDSTLS and RDS AAD Auth clients between the TLS
step and the Connect Initial. What was read and decided is in `docs/notes/channel-host.md` (compression and `SHOW_PROTOCOL`),
`docs/notes/rdstls.md` and `docs/notes/rdsaad.md`. In this file's terms:

- New states `AwaitRdstls` and `AwaitRdsaad` (after `AwaitSecurityUpgrade`); `feed` in them goes to the client instead of the
  receive buffer, and `poll_transmit` may return octets that are not a TPKT (the client's answers, like the pre-connection PDU).
- New events: `RdstlsAuthenticated`, `RdstlsRejected(u32)`, `RdsAadServerNonce`, `RdsAadAuthenticated`, `RdsAadRejected(u32)`
  and `ChannelChunk`.
- New calls: `enable_rdstls`, `enable_rds_aad`, `provide_rds_aad_assertion`, `set_channel_headers`, `set_rdp6_bit_order`; new
  constants `PROTOCOL_RDSTLS`, `PROTOCOL_RDSAAD`, `VCCAPS_COMPR_SC`, `VCCAPS_COMPR_CS_8K`; `CapabilityProfile::with_virtual_channel_compression`.
- `abort` drops the two clients (and so the RDSTLS credential).
- `CHANNEL_OPTION_COMPRESS` is no longer refused by `set_static_channels`.

## RDSTLS certificate check (2026-12-04)

- New calls `set_rdstls_target_certificate` and `set_peer_certificate`; new event `RdstlsCertificateMismatch`; new constants
  `RDSTLS_CERTIFICATE_MISMATCH`, `RDSTLS_PEER_CERTIFICATE_MISSING` (the `Error::Invalid` texts, so a caller can match them)
  and `MAX_CERTIFICATE_DER`. `security_upgrade_done` compares the certificates before `AwaitRdstls`; `abort` drops them.
  Details, sources and the unverified readings are in `docs/notes/rdstls.md`.

## Compressed server output and desktop resize (2026-12-04)

- A slow-path Data PDU with a nonzero `compressedType` (MS-RDPBCGR 2.2.8.1.1.1.2) is decompressed in
  `Session::inflate_share_data` before the Share PDU is decoded, and a fast-path update with `compressionFlags`
  (2.2.9.1.2.1) before it reaches the fragment reassembler. Both go through `bulk_inflate`, the routine the static
  channels already used, so MPPC 8K and 64K, RDP 6.0 (the caller's `set_rdp6_bit_order`) and RDP 6.1 are all read.
- Both need the Client Info to have advertised compression (`INFO_COMPRESSION`): otherwise `Error::Unsupported`
  (`compressed share data PDU`, `compressed fast-path update`), as before. A type above the advertised one is
  `Error::Invalid`. `share::DataPdu::decode` and `fastpath::Reassembler` are unchanged and still refuse compression
  on their own; the session hands them a rebuilt, uncompressed PDU.
- Readings, unverified: one history per type serves channel data, slow-path PDUs and fast-path updates (3.1.8 says
  one type is used, not one buffer); `compressedLength` is not checked; each fast-path fragment is decompressed on
  its own; RDP 6.1 outer history flags are refused as for a channel chunk.
- New `Event::DesktopResize { width, height, bits_per_pixel }`, queued after `ServerCapabilities` when a Demand Active's
  Bitmap set has a size different from the last one seen. `Screen` already resized on `ServerCapabilities` and is
  unchanged. Nothing is sent in answer: no reply to a changed size was found, which is unverified.
- Heartbeat, Redirection, Monitor Layout, Set Error Info and Shutdown Denied were already events.

Cookie reconnection (`Session::set_reconnect_cookie`, 2026-12-05): the Client Info gets the `ARC_CS_PRIVATE_PACKET` with `HMAC-MD5(ArcRandomBits, ClientRandom)`, the client random being 32 zero octets only under Enhanced RDP Security (MS-RDPBCGR 5.5). The session still never reconnects by itself: the caller keeps the cookie from `Event::SessionInfo`, opens a new connection and sets it before the channels are joined. Live results and the Windows rules: `docs/notes/live-reconnect.md`.
