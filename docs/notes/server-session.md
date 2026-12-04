# Notes: the server connection driver (`src/server_session.rs`, `tests/server_session.rs`)

Written 2026-12-04 on the owner's direction to build native first-party libraries with no third-party
dependency (the `PLAN.md` non-goal "A server. This is a client." is superseded for test peers and lab
tools). `ServerSession` is the sans-I/O mirror of `session::Session`: octets in through `feed`, octets
out through `poll_transmit`, events through `poll_event`. The peer in every end-to-end test is this
crate's own client, so the tests show that the two ends agree with each other and with the dumps and
field tables read here, not that a Windows client agrees. A misreading shared by both ends would pass.

No specification text is held here. Everything below was read through `openspecs_read` on 2026-12-04.

## Sources

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-RDPBCGR 1.3.1.1 | read | the ten phases; the finalization dependencies of the server PDUs: Server Synchronize in response to the Confirm Active, Server Cooperate after it, Granted Control in response to the Request Control, Font Map in response to the Font List; the client batch order (Synchronize, Cooperate, Request Control, optional Persistent Key List, Font List); Client Info and licensing PDUs always carry a security header; with encryption in force client-to-server traffic is always encrypted, server-to-client cannot always be |
| MS-RDPBCGR 3.3.5.3.1 | read | CR: DST-REF, SRC-REF, class ignored; routing token and cookie ignored; no `rdpNegData` means no negotiation data in the confirm; the length checks |
| MS-RDPBCGR 3.3.5.3.2 | read | CC: DST-REF 0, SRC-REF 0x1234, class 0; `RDP_NEG_RSP` when a requested protocol is supported, `PROTOCOL_RDP` when Standard RDP Security is chosen, `RDP_NEG_FAILURE` and close otherwise; an External Security Protocol is run after the confirm |
| MS-RDPBCGR 2.2.1.2.1, 2.2.1.2.2 | read | the negotiation response and failure layouts, the protocol values, the failure codes |
| MS-RDPBCGR 3.3.5.3.3 | read | the domain-parameter merge pseudo-code (implemented as `merge_domain_parameters`), the GCC size bound (1024, or 4096 with extended client data), the `Duca` key (checked by `gcc`), the colour-depth validation rules, `serverSelectedProtocol` SHOULD match, `encryptionMethods` needs a valid flag, the channel-count bound |
| MS-RDPBCGR 2.2.1.3.2 | read | the Client Core Data fields, the valid colour-depth values, `earlyCapabilityFlags` (skip channel join is 0x0800) |
| MS-RDPBCGR 3.3.5.3.4 | read | the Connect Response: result 0, `calledConnectId` 0 SHOULD, the merged domain parameters, GCC tag 1, result success, `nodeID` in 1001..65536, the `McDn` key |
| MS-RDPBCGR 2.2.1.4.2, 2.2.1.4.3 | read | the Server Core Data (version values, `clientRequestedProtocols`, `earlyCapabilityFlags` 0x08 skip channel join); the Server Security Data (method and level, random length 0x20, certificate; both zero under Enhanced RDP Security) |
| MS-RDPBCGR 3.3.5.3.5 to 3.3.5.3.9 | read | Erect Domain (no reply), Attach User (the confirm carries the user channel id), Channel Join (mark joined, send the confirm with `channelId` included; a repeated join is ignored with no confirm; failure is `rt-unspecified-failure` 14); both skip flags together mean all channels are joined after the Attach User Confirm and joins are ignored |
| MS-RDPBCGR 3.3.5.3.10 | read | the Security Exchange: `SEC_EXCHANGE_PKT` required, `SEC_LICENSE_ENCRYPT_SC` recorded, the client random decrypted (5.3.4.2) and the session keys derived (5.3.5) |
| MS-RDPBCGR 3.3.5.3.11 | read | the Client Info PDU: security header always present with `SEC_INFO_PKT`; `SEC_ENCRYPT` means verify and decrypt; at level none `SEC_ENCRYPT` is ignored; ANSI or Unicode by `INFO_UNICODE`; the auto-reconnect cookie is stored |
| MS-RDPBCGR 3.3.5.3.12 | read | the License Error (Valid Client) PDU: initiator the server channel, channel the I/O channel, the Basic header with `SEC_LICENSE_PKT`, `SEC_LICENSE_ENCRYPT_CS` SHOULD be set when the server can read encrypted licensing, encrypted depending on the level and the client's ability; the Demand Active follows |
| MS-RDPBCGR 3.3.5.3.13.1, 3.3.5.3.13.2 | read | the Demand Active (no security header under Enhanced RDP Security; the header form chosen by method otherwise); the Confirm Active checks and the client capability store |
| MS-RDPBCGR 3.3.5.3.14 to 3.3.5.3.22 | read | the contents of the client's Synchronize, Cooperate, Request Control, Persistent Key List, Font List are ignored; the server's Synchronize `targetUser` SHOULD be 0, Cooperate `grantId` and `controlId` SHOULD be 0, Granted Control `grantId` the user channel and `controlId` the server channel; none of them is to be compressed; graphics follow the Font Map |
| MS-RDPBCGR 2.2.1.17, 2.2.1.17.1 | read | the Persistent Key List PDU, `pduType2` 43 (0x2B), may be repeated, sent after the Request Control |
| MS-RDPBCGR 5.3.1, 5.3.2, 5.3.6 | read | the four levels; method and level are both zero or both non-zero; the table of which direction is encrypted at which level (level 1 client-to-server only, levels 2 to 4 both ways; level 3 needs 128-bit, level 4 FIPS) |
| MS-RDPBCGR 4.1.2, 4.1.4, 4.1.7, 4.1.8 | read through earlier work | the dumps the tests pin the confirm, the merged parameters, the Network block, the Attach User Confirm and the Channel Join Confirms to |
| MS-RDPBCGR 2.2.10.2 | read through `session.rs` | the Early User Authorization Result is four octets, no framing |
| MS-RDPBCGR 3.3.5.9 and 3.3.5.4 to 3.3.5.8 (graphics, input and the other client PDUs on the server) | **not read** (the store returned no text for 3.3.5.4 and 3.3.5.5) | what the driver does with input, Refresh Rect, Suppress Output and Shutdown Request follows the client side's decoders in `input` and `update` |
| MS-RDPBCGR 2.2.3 (Deactivate All), 1.3.1.3 (reactivation), 2.2.12 (Monitor Layout), 2.2.14 (auto-detect), 2.2.15, 2.2.16 | **not read for the server side** | not built, see below |
| MS-RDPELE | **not read** | licensing is the caller's `LicensingPolicy`; the default is the valid-client message only |

## Built

- `ServerConfig` (protocols, negotiation flags, `StandardSecurity`, version, channel base id, message
  channel, multitransport flags, skip-join, capabilities, source descriptor, share and session ids).
- X.224: Connection Request in, Connection Confirm out with the strongest common protocol (below) or a
  Negotiation Failure with the code the 2.2.1.2.2 table names for what the server requires.
- The External Security Protocol hand-off: `AwaitSecurityUpgrade` takes no octets; `security_upgrade_done`
  (and `security_upgrade_done_with` for the Early User Authorization Result under `PROTOCOL_HYBRID_EX`);
  `attach_credssp` / `credssp_receive` run a `CredSspServer` over the TSRequests the caller reads from its TLS
  stream and end the upgrade when the exchange completes. TLS itself, `RDSTLS` and `RDS AAD` are the
  caller's (`security_upgrade_done` after them).
- MCS Connect Initial in, Connect Response out: the merged domain parameters, the Server Core, Security,
  Network, message-channel and multitransport blocks (the `gcc` blocks), channel ids assigned (I/O channel,
  static channels in the client's order, message channel, then the user channel).
- Erect Domain, Attach User, Channel Join for every channel, the join exchange skipped when both sides ask.
- Standard RDP Security: the proprietary or X.509 certificate and the random are the caller's, the client
  random is decrypted with the caller's `RsaPrivateKey`, `SecurityContext` in `Role::Server` keeps the keys
  (RC4 40, 56, 128 bit, FIPS), the salted MAC follows the capability sets.
- Client Info (credentials surfaced in `ServerEvent::ClientInfo`, the password a redacted `Password`), the
  `LicensingPolicy` exchange, Demand Active, Confirm Active parsing, the finalization, `Active`.
- After `Active`: slow-path and fast-path input events, Refresh Rect, Suppress Output, Shutdown Request, the
  Persistent Key List, reassembled static channel messages, message-channel PDUs, any other Share Data PDU,
  the client's Disconnect Provider Ultimatum. Output: `send_static_channel` / `send_channel` (chunked),
  `send_slow_path_data` / `send_slow_path_update`, `send_fast_path_update` (fragmenting) and
  `send_fast_path_updates` (a raw update array), `send_message_channel`, `deny_shutdown`, `disconnect`.

## Readings chosen (each unverified unless said otherwise)

- **Which protocol wins.** 3.3.5.3.2 does not rank them. Order here: `HYBRID_EX`, `HYBRID`, `RDSAAD`, `RDSTLS`,
  `SSL`, then Standard RDP Security when allowed. A client that sent no `rdpNegData` gets `PROTOCOL_RDP` and no
  negotiation data in the confirm (read, 3.3.5.3.1); if Standard RDP Security is off that is an error, not a
  failure PDU, because no negotiation data may be sent.
- **Failure code.** Nothing in common and Standard RDP Security off: `HYBRID_REQUIRED_BY_SERVER` when the server
  has only the `CredSSP` protocols, `ENTRA_AUTH_REQUIRED_BY_SERVER` when it has only `RDSAAD`, else
  `SSL_REQUIRED_BY_SERVER`. The table describes each code; which one a given configuration should answer is a choice.
- **Server Core Data.** `clientRequestedProtocols` is always sent (0 when the client sent no negotiation request),
  so the client's tamper check (3.2.5.3.4 in the client driver) sees it. `earlyCapabilityFlags` are sent only when
  skip-join is configured. The default `version` is 0x00080004, the value of the 4.1.4 dump.
- **Colour depth.** `colorDepth` must be 0xCA00 or 0xCA01 unless `postBeta2ColorDepth` follows; the latter must be
  0xCA00 to 0xCA04 unless `highColorDepth` follows (read from the two tables of 2.2.1.3.2 and the rules of 3.3.5.3.3).
- **Missing client blocks.** Core is required. Security is required only when Standard RDP Security with keys is
  selected. Network is optional (no static channels). 2.2.1.3 says the basic blocks MUST be present; being lenient
  here keeps test peers working.
- **Channel ids.** I/O channel 1003 (the 4.1.4 dump), static channels after it in the client's order, then the
  message channel if granted, then the user channel (1007 for the three channels of the dump, as 4.1.7 shows). The
  server channel is 1002 (0x03EA), the `initiator` of every Send Data Indication.
- **Joins.** Only the user channel's own join is accepted (`initiator` must be the user id), and only for channels
  of the list; anything else is answered `rt-unspecified-failure` with `channelId` included.
- **Client-to-server encryption.** With keys in force every client PDU but a licensing PDU is read with
  `EncryptionPolicy::Required` (5.3.6); the Client Info too (2.2.8.1.1.2.1, read on the client side). A clear packet fails
  the session.
- **Server-to-client encryption.** Level 1: a Basic header with flags and nothing encrypted; levels 2 to 4: encrypted.
  Read from the 5.3.6 table; the header form at level 1 (Basic rather than the 12-octet form without a MAC)
  follows the client driver's reading of 2.2.1.13.1.
- **Licensing encryption.** Encrypted when the level is 2 or more and the client's Security Exchange carried
  `SEC_LICENSE_ENCRYPT`; flagged `SEC_LICENSE_ENCRYPT` (0x0200) whenever keys are in force.
- **Salted MAC.** Used for the server's output when both General sets advertise `ENC_SALTED_CHECKSUM`, decided at the
  Confirm Active (the client does the same at the Demand Active). The Demand Active itself goes out unsalted.
- **Finalization.** After the Confirm Active the server sends Synchronize and Cooperate (1.3.1.1 order), the Granted
  Control after the client's Request Control, the Font Map after the Font List. The client's PDUs must arrive in the
  1.3.1.1 order, as the client driver enforces for the server's; a Persistent Key List is only valid between the
  Request Control and the Font List. The share id the client echoes is not checked.
- **Fast-path input, encrypted.** The header `numEvents` counts the events when it is 1 to 15; a header count of 0
  on an encrypted PDU means the count is the first octet of the plaintext (`fastpath::InputPdu::encode`'s reading,
  not read in the specification pages here). The client driver never sends more than 15 encrypted.
- **Chunk size.** Server output on static channels is cut at 1600 octets; `VCChunkSize` is not read back.
- **Fast-path output** is refused unless the client's General set carries `FASTPATH_OUTPUT_SUPPORTED`. Fast-path
  output PDUs are not compressed.
- **Disconnect.** The server's `disconnect` uses `rn-provider-initiated`.

## Not built

- Deactivation-Reactivation from the server side (Deactivate All and a second Demand Active), the Monitor Layout,
  auto-detect (connect-time and continuous), heartbeat and multitransport initiation (the raw
  `send_message_channel` carries them), the pre-connection PDU, redirection, Set Error Info, compression of any
  kind, `VCChunkSize`, X.509 server certificates generated here (the caller supplies certificate bytes).
- The `#[ignore]` stub `server_session::reactivation_from_the_server` records the first of these.

## Tests

`tests/server_session.rs`: the crate's client `Session` against `ServerSession` over a byte pipe: TLS stub, the same
whatever the split of the stream (whole, 1, 3 and 7 octets), static channels both ways with chunking, no channels,
the message channel, skipped joins, `PROTOCOL_HYBRID_EX` with the Early User Authorization Result, a real
`CredSspServer` and `CredSsp` client through the hand-off (and a wrong password), Standard RDP Security at 128-bit
levels 1, 2 and 3, 40 and 56 bit, and FIPS, encrypted slow- and fast-path input and output, key refresh across 40
packets of each direction, licensing exchanges through a policy and a rejecting policy, shutdown, disconnect. The
octet tests pin the Connection Confirm to the 4.1.2 dump, the Attach User Confirm and Channel Join Confirms to 4.1.7
and 4.1.8, the merged domain parameters and Network block to the 4.1.4 Connect Response, and the failure PDU layout
to 2.2.1.2.2. Redaction: no `Debug` output of the session, its events or its configuration contains the password or
key material. Corruption: every octet of the recorded client stream flipped (no panic), and an octet flipped in any
encrypted PDU after the Security Exchange never reaches `Active`.

Mutation checks, each break made once and reverted, the failing test noted in the commit message of the row
closure: see the list in `ROADMAP.md` rows.
