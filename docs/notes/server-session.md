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
| MS-RDPBCGR 1.3.1.3, 2.2.3.1, 2.2.3.1.1, 3.3.5.5.1, 1.3.1.4.2 | read 2026-12-04 | Deactivate All: layout (Share Control Header type 6 with version 1, `shareID`, `lengthSourceDescriptor`, `sourceDescriptor` SHOULD be 0x00), the security header rule, and after it the server MUST close the connection, with or without a Disconnect Provider Ultimatum, or re-execute the sequence from the Demand Active; Set Error Info, Deactivate All and the Ultimatum are the optional sequence of a server-side logoff. (3.3.5.5 itself returned no text; 3.3.5.5.1 holds the rules.) |
| MS-RDPBCGR 1.3.1.1 (step 7), 2.2.12.1, 2.2.1.3.6 | read 2026-12-04 | the optional Monitor Layout PDU is sent after the Demand Active; its layout (Share Data Header with `pduType2` 55 and `pduSource` zero, `monitorCount`, `TS_MONITOR_DEF` array); `CS_MONITOR` is an Extended Client Data Block that MUST NOT go to a server that did not advertise `EXTENDED_CLIENT_DATA_SUPPORTED`, 200 to 32766 pixels of virtual desktop, at most 16 monitors |
| MS-RDPBCGR 1.3.9, 1.3.1.1 (step 4), 2.2.14.1.1 to 2.2.14.1.5, 2.2.14.2.1 to 2.2.14.2.3, 2.2.14.3, 3.3.1.13, 3.3.5.14 | read 2026-12-04 | the five request and three response messages; the Auto-Detect Request PDU goes only on the message channel under a Basic header with `SEC_AUTODETECT_REQ`; the RTT store (timestamp and sequence number), the RTT sample as the difference of the clock, bandwidth as `(byteCount * 8) / timeDelta` kbit/s, a Network Characteristics Sync stops any measurement and supplies the values; payload messages exist only in the connect-time phase, after the sequence the traffic replaces them; connect-time detection is phase 4, between the Client Info and licensing |
| MS-RDPBCGR 2.2.5.1, 2.2.5.1.1, 3.3.5.7.1, 2.2.2.2 | read 2026-12-04 | Set Error Info: `pduType2` 47, `pduSource` zero, `errorInfo`; MUST NOT be sent to a client that did not set `RNS_UD_CS_SUPPORT_ERRINFO_PDU` (0x0001), SHOULD NOT be compressed, and the server MUST disconnect after it |
| MS-RDPBCGR 2.2.13.1, 2.2.13.2.1, 2.2.13.3.1, 3.3.5.13.1 | read 2026-12-04 | the Server Redirection Packet layout (the crate's `redirect` codec); the Standard Security form (not at level none, always encrypted, `SEC_REDIRECTION_PKT`) and the Enhanced Security form (Share Control Header type 10 with version zero, `pad2Octets`; not under Standard RDP Security, always encrypted by the External Security Protocol); the Standard form when Enhanced RDP Security is not in force, the Enhanced form when it is; neither is compressed |
| MS-RDPBCGR 2.2.7.1.10, 3.1.5.2.1, 3.1.8, 3.1.8.2, 3.1.8.2.1, 2.2.8.1.1.1.2 | read 2026-12-04 | `VCChunkSize` and the chunk rule (1600 unless the server's set carries it and the client's set carries one); `VCCAPS_COMPR_SC` and `VCCAPS_COMPR_CS_8K`; client-to-server compression is RDP 4.0 only, server-to-client the highest type the client advertised and the server supports, compressed before encryption; compression applies to fast-path output, slow-path output and virtual channel data; the Share Data Header `compressedType` and its flags; a compressed packet MUST NOT be larger than the original, expansion is a flush and the data goes out uncompressed |
| MS-RDPEPS 2.2.1, 3.1.5, 3.2.5.1 | read 2026-12-04 | the client sends the V1 or V2 PDU before any MS-RDPBCGR PDU; the server reads `cbSize` (four octets), exactly that many and no more, 16 is V1, 18 or more is V2, 17 and below 16 are disconnected, `cbSize` must cover `cchPCB * 2`, an unsupported type SHOULD be disconnected (2.2.1.1, 2.2.1.2 are the layouts of the crate's `preconnect` codec) |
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

### Built on 2026-12-04, second pass

- Reactivation: `deactivate_all` (state `Deactivated`, the client's in-flight input still read, output refused),
  `reactivate` (a new Demand Active, the Confirm Active and the finalization again, `ServerEvent::Active` repeated),
  `begin_reactivation`, `set_capabilities` (replace the sets of every later Demand Active), `resize_desktop` (a new
  Bitmap set, then the Monitor Layout).
- `send_monitor_layout`, and `ServerEvent::ClientMonitors` from the Connect Initial's `CS_MONITOR` / `CS_MONITOR_EX`.
- `ServerAutoDetect`, a caller-clock helper, owned by the session: `set_time_ms`, `autodetect_rtt`,
  `autodetect_bandwidth_start` / `_payload` / `_stop`, `autodetect_send_result`, `network_characteristics`,
  `send_autodetect_request` (a raw message), and `ServerEvent::AutoDetectResponse` for the client's answers.
- `send_error_info`, `disconnect_with_error`, `send_redirection` (both forms), `deny_shutdown` (as before).
- `send_chunk_size` (the `VCChunkSize` read-back at the Confirm Active).
- `set_compression`, `set_rdp6_bit_order`, `compression_type`: static channel chunks and `send_slow_path_update`
  compressed to the client's level; the client's RDP 4.0 chunks decompressed when the server's Virtual Channel set
  carries `VCCAPS_COMPR_CS_8K`.
- `expect_preconnection` and `ServerEvent::Preconnection`.

## Readings chosen (each unverified unless said otherwise)

- **Reactivation.** After `deactivate_all` the Demand Active is the caller's call (`reactivate`), because 3.3.5.5.1 gives
  three courses; the same share id and session id are reused (the text does not say whether a new `shareID` is
  allowed). The Deactivate All's `pduSource` is the server channel id, as for every other server Share Control PDU
  here (3.3.5.1 was not read for it).
- **Monitor Layout, Set Error Info.** The Share Control `pduSource` is zero, as 2.2.12.1 and 2.2.5.1.1 say; other
  server Data PDUs keep the server channel id. One to 16 monitors in the server's layout PDU is the `CS_MONITOR` bound
  applied by analogy, not read for 2.2.12.1. `resize_desktop` is this crate's composition (a reactivation with a
  changed Bitmap set, then the layout); the specification pages read do not say a server resizes this way.
- **Monitor blocks.** Surfaced as `ClientMonitors` only when the server advertised `EXTENDED_CLIENT_DATA_SUPPORTED`; a
  client that sends them anyway has them ignored (2.2.1.3.6 says it MUST NOT).
- **Auto-detect.** The measurement helper numbers messages from zero, wrapping at 16 bits, one counter for requests,
  payloads, stops and results. The average RTT is the arithmetic mean of the samples (3.3.5.14 says "average or moving
  average"). A zero `timeDelta` gives no bandwidth. A Network Characteristics Sync sets bandwidth, base and average RTT
  to the values it carries. Payload messages are refused for a continuous measurement (2.2.14.2.2: after the sequence
  the traffic replaces them) and at most 16371 octets, what one MCS Send Data PDU holds beside the headers.
  Auto-detect requests are allowed from the licensing phase on and, with the hold of the third pass below, in the
  connect-time phase (between the Client Info and the licence, 1.3.1.1 step 4). The requests go out unencrypted under a Basic
  header, which 2.2.14.3 allows at every level when `SEC_ENCRYPT` is absent; the client's responses are accepted
  encrypted or not.
- **Redirection.** The form follows the security in force: `PROTOCOL_RDP` with keys is the Standard form, always
  encrypted even at level 1; any External Security Protocol is the Enhanced form; `PROTOCOL_RDP` without keys is
  refused (neither form may be sent there by 2.2.13.2.1 and 2.2.13.3.1 read together). The state is not changed. The
  Enhanced form's Share Control `pduSource` is the server channel id (not stated).
- **Set Error Info** is allowed from the licensing phase on, and `disconnect_with_error` omits the optional Deactivate
  All of 1.3.1.4.2.
- **Chunk size.** From the Confirm Active: the server's `VCChunkSize` when both Virtual Channel sets carry the field and
  the server's value is 1600 to 16256, else 1600 (3.1.5.2.1, 2.2.7.1.10). The client's value is only tested for
  presence, as the specification says the server ignores it.
- **Compression.** Off until `set_compression(true)`. The type is the highest of 0, 1 and (once a bit order was chosen)
  2 not above what the Client Info advertised (and, since the third pass, 3, RDP 6.1). One compressor history serves all the
  server's compressed output (channels and slow-path updates), the reading the client driver shares for channels;
  whether slow-path and channel data share one history is not stated. Channel chunks are compressed when the client's
  Virtual Channel set has `VCCAPS_COMPR_SC` and the Client Info a level, whatever the channel's own options. A chunk
  or update that does not get smaller goes out as it is and flushes the history (3.1.8.2). A slow-path update is
  compressed with `compressedType` set to the type and the flags and `compressedLength` the compressed body plus four,
  as `uncompressedLength` is the body plus four in `DataPdu`; what these two lengths count is unverified (the dumps of
  the client and server disagree, see `docs/notes/share.md`). Only `send_slow_path_update` compresses; the
  finalization PDUs, Set Error Info and the redirection PDUs are never compressed (3.3.5.7.1, 3.3.5.13.1); fast-path
  output is compressed from the third pass on (`send_fast_path_update`). Client-to-server chunks must be type 0 (3.1.5.2.1) and are accepted only when
  the server's own Virtual Channel set carries `VCCAPS_COMPR_CS_8K`; a compressed chunk otherwise fails the session.
- **Pre-connection PDU.** Expected only after `expect_preconnection`: the octets of an X.224 Connection Request and a
  pre-connection PDU are not told apart by the session (a `cbSize` of 0x0103 would look like a TPKT start). The PDU
  is never mapped to a process; the event is the whole result.

## Readings chosen in the first pass (each unverified unless said otherwise)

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
- **Chunk size.** (First pass, superseded: see the second pass above, where `VCChunkSize` is read back.)
- **Fast-path output** is refused unless the client's General set carries `FASTPATH_OUTPUT_SUPPORTED`. Fast-path
  output PDUs were not compressed in this pass (see the third pass).
- **Disconnect.** The server's `disconnect` uses `rn-provider-initiated`.

## Not built

- (Built in the third pass, below: the hold on the licensing exchange for connect-time auto-detect, fast-path and
  RDP 6.1 output compression, the heartbeat and the multitransport initiation helpers; the lossy-tunnel auto-detect
  messages are `tunnel::TunnelServer`'s, `docs/notes/tunnel.md`.)
- Compression of Share Data PDUs other than updates, and
  `CHANNEL_OPTION_COMPRESS` per channel on the server's output.
- X.509 server certificates generated here (the caller supplies certificate bytes).
- Nothing here was tried against a Windows client; every end-to-end test has this crate's client as the peer.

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

Second pass (same file): reactivation over TLS and Standard RDP Security (the Deactivate All pinned to hand-typed
octets, the client's in-flight input read between the two Demand Actives, a changed capability set, a desktop resize
with a Monitor Layout), the Monitor Layout, Set Error Info, Shutdown Denied and Enhanced Security redirection pinned to
hand-typed octets, auto-detect requests pinned to hand-typed octets and measured end to end against the client's
`set_autodetect_answers` with a stepped clock, the redirection PDU in both forms, the chunk size across seven
combinations of the two Virtual Channel sets, compression at types 0 to 2 through the client's decompressors (and a
slow-path update decompressed by hand with `MppcDecompressor`), and the pre-connection PDU through the client's
`set_preconnection` in four splits and as hand-typed octets.

Mutation checks of the second pass, each break made once, the named tests watched fail, then reverted: not setting
`reactivating` (`between_deactivation_and_reactivation_input_is_read_and_output_is_refused`); leaving the state
`Active` after the Deactivate All (six reactivation tests); `pduSource` the server channel in the Monitor Layout and
Set Error Info (their octet tests); not writing the Bitmap size (`a_desktop_resize_is_a_reactivation...`); dropping the
`RNS_UD_CS_SUPPORT_ERRINFO_PDU` check (`set_error_info_is_the_octets...`); ignoring `EXTENDED_CLIENT_DATA_SUPPORTED`
for the monitor blocks (`the_clients_monitor_blocks_are_an_event`); the redirection flag dropped and the Standard form
never chosen (`a_redirection_reaches_the_client_in_both_forms`, `a_redirection_is_refused_without_encryption...`);
bandwidth without `* 8` (`bandwidth_is_measured...`, `the_network_characteristics_result...`); the RTT sample without
the saved timestamp, 32 pending requests instead of 16 and a payload on a continuous measurement
(`rtt_is_measured...`, `the_measurement_helper_is_bounded...`, `bandwidth_is_measured...`); the chunk size read without
the client's `VCChunkSize` (`the_chunk_size_is_read_back...`); compression without the client's `VCCAPS_COMPR_SC`
(`the_server_compresses_only_where_the_client_allows_it`), a zero `compressedLength`
(`compressed_slow_path_updates...`), a decompressor that skips the `VCCAPS_COMPR_CS_8K` check
(`the_server_decompresses_the_clients_channel_data...`), type 2 chosen without a bit order
(`the_server_compresses_only_where...`); the pre-connection PDU drained at 16 octets
(`the_preconnection_pdu_is_the_octets_of_2_2_1...`, `..._is_read_before_the_connection_request`).

## Third pass (2026-12-04): connect-time hold, multitransport initiation, heartbeat, compressed output

Tests: `tests/server_session.rs` (the hold, three tests) and `tests/server_session_transport.rs` (the rest). The peer is
this crate's client `Session`, except where stated: the client does not read compressed fast-path updates, so those, and
the RDP 6.1 slow-path blocks, are decoded by hand with the bulk decompressors.

### Sources (read through `openspecs_read` on 2026-12-04; `openspecs_search` was down, schema version 2 against 1, so sections were reached by reference)

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-RDPBCGR 1.3.1.1 (steps 4, 6, 7) | read | the Optional Connect-Time Auto-Detection phase sits between the Client Info and licensing; the Optional Multitransport Bootstrapping step comes after the licensing phase has run to completion and before the Demand Active; the client sends the Multitransport Response when the transport could not be built or when the server advertised soft-sync |
| MS-RDPBCGR 2.2.15.1, 3.3.5.15.1 | read | the Initiate Multitransport Request: Basic Security Header with `SEC_TRANSPORT_REQ`, `requestId`, `requestedProtocol` (0x01 UDPFECR, 0x02 UDPFECL), reserved zero, 16 octets of cookie; only on the message channel; initiator the server channel, `channelId` the message channel; one request per sideband channel type, so two at most; the server saves id, protocol and cookie in the Multitransport Request Data store |
| MS-RDPBCGR 2.2.15.2, 3.3.5.15.2, 3.3.1.14 | read | the Multitransport Response: `SEC_TRANSPORT_RSP`, `requestId`, `hrResponse` `E_ABORT` or `S_OK` (S_OK only to a server that advertised `SOFTSYNC_TCP_TO_UDP`); receipt tells the server whether the client could start the channel, and the protocol and cookie are found by looking up the id in the store |
| MS-RDPBCGR 2.2.1.4.6, 2.2.1.3.8 | read | the `SC_MULTITRANSPORT` and `CS_MULTITRANSPORT` flags (0x01 UDPFECR, 0x04 UDPFECL, 0x100 UDP_PREFERRED, 0x200 SOFTSYNC_TCP_TO_UDP); a server that advertises soft-sync MUST process success responses; the client block is an Extended Client Data Block |
| MS-RDPBCGR 2.2.16.1 | read | the Server Heartbeat PDU: Basic header with `SEC_HEARTBEAT`, reserved zero, `period` (seconds between heartbeats), `count1` (missed heartbeats for a client warning), `count2` (further ones for a reconnection attempt); only on the message channel; SHOULD be sent only when no other PDU went out in the interval |
| MS-RDPBCGR 2.2.14.3, 3.3.5.14, 3.3.5.3.11, 3.3.5.3.12 | read | the auto-detect request PDU rules (re-read for the connect-time use); after the Client Info "it can enter the Licensing phase"; after the valid-client licence the Demand Active MUST follow |
| MS-RDPBCGR 2.2.9.1.2.1, 3.3.5.9.3, 3.1.8 | read | `compressionFlags` are "exactly the same as the flags used in the compressedType field"; each update over 50 octets SHOULD be compressed before the MAC and encryption, with `FASTPATH_OUTPUT_COMPRESSION_USED` and the flags; server-to-client compression applies to fast-path, slow-path and channel data and the server picks a type up to the client's |
| MS-RDPEGDI 2.2.2.4.1, 3.1.8.2.1, 3.1.8.2.2 | read | `RDP61_COMPRESSED_DATA`: `Level1ComprFlags`, `Level2ComprFlags`, optional `MatchCount`, `MatchDetails`, `Literals`; a 2,000,000 octet zero-filled history, blocks under 16,383 octets, the offset restarts at zero when a block does not fit and the receiver MUST be told (`L1_PACKET_AT_FRONT`), expansion means `L1_NO_COMPRESSION`, matches may refer to data of the same block, stream order, a match costs eight octets and SHOULD be left out when it expands |
| MS-RDPEGDI 2.2.2.4.1.1 | **not read** | the `RDP61_MATCH_DETAILS` layout (length u16, output offset u16, history offset u32) is taken from this crate's own decoder `Rdp61Level1Decompressor`, which was written from it; the compressor and decompressor agreeing proves nothing about a peer |

### Built

- `hold_for_connect_time_autodetect(on)`, `ServerState::ConnectTimeAutoDetect`, `ServerEvent::ConnectTimeAutoDetectStarted`,
  `finish_connect_time_autodetect()`. The auto-detect helpers and `set_licensing_policy`'s lock know the new state.
- `send_multitransport_request(request_id, protocol, cookie)`, `multitransport_requests()` (the store a
  `tunnel::TunnelServer` is built from), `multitransport_tunnel_opened(id)`, `multitransport_softsync()` and
  `ServerEvent::MultitransportResponse`.
- `send_heartbeat(period, count1, count2)`.
- RDP 6.1 (compression type 3) output through a private level-1 sender in `server_session.rs` (`Rdp61Compressor`), for
  static channel chunks and slow-path updates; `send_fast_path_update` compresses to the client's level.

### Readings chosen (each unverified unless said otherwise)

- **The hold.** Off by default; set before the Client Info. The `LicensingPolicy` runs at the Client Info as before and its
  step is kept; the release applies it. Nothing in the specification says the policy decides before or after the phase.
  With no message channel the hold does nothing (auto-detect needs one). While held, the client's PDUs on the I/O channel
  are errors, the message channel is read as always, and the server may send every auto-detect message of the
  `MeasureKind::ConnectTime` family.
- **Where the multitransport request goes.** 1.3.1.1 puts step 6 after the licensing phase and before the Demand Active.
  A request made from the Client Info up to the end of licensing (`AwaitClientInfo`, `Licensing`, the hold) is queued and
  sent after the licensing PDUs and before the Demand Active; from the Demand Active on it goes out at once. With the
  default licensing policy the licensing phase has no time in which the caller could call, so a caller that wants the
  step-6 order uses the hold (an empty measurement phase is a hold released at once).
- **Which requests are allowed.** The Connect Response must have carried an `SC_MULTITRANSPORT` block (the client sent
  `CS_MULTITRANSPORT` and the server's `multitransport` flags are set) naming the transport type of the protocol: 3.3.5.15.1
  does not say so, it is this crate's reading of 2.2.1.4.6 ("protocols supported by the server-side multitransport
  layer"). The client's own flags are not checked. One request per protocol and a unique `requestId`; the id and the
  cookie are the caller's (no random source here).
- **The store.** A request stays outstanding until a tunnel matched it (`multitransport_tunnel_opened`) or the client answered
  `E_ABORT`; a request does not expire (no timer here). A response for an unknown id is an event with no protocol, not an
  error. `S_OK` from a client when the server did not advertise soft-sync is surfaced, not refused (the MUST is the
  client's).
- **Encryption.** The request and the heartbeat go out unencrypted under a Basic header at every level, as the other
  message-channel PDUs do; the three forms 2.2.15.1 and 2.2.16.1 allow include an unencrypted Basic header at levels 2
  to 4.
- **The heartbeat** is sent only when the connection is Active; the interval and the "SHOULD only be sent when no other PDU
  went out" rule are the caller's timer's. A `period` of zero is not refused (the text does not say).
- **Compressed fast-path updates.** Each update (or fragment) over 50 octets is compressed with the session's shared
  history; one that does not get smaller goes out as it is. The octet is whatever the compressor returned (the type, then
  `PACKET_COMPRESSED`, `PACKET_AT_FRONT`, `PACKET_FLUSHED`). 3.2.5.9.3.1 says every fragment of a sequence shares the
  update code and compression; the reading here is that every fragment of a multi-fragment update carries the
  compression field, a fragment that does not shrink with the bare type octet (no `PACKET_COMPRESSED`), which the share
  data header's `compressedType` semantics allow. The pieces of a compressed update are cut to what the history of the
  type takes (8191 octets for type 0, 16000 otherwise, 16382 for type 3). Compression runs before the MAC and the
  encryption, as 3.3.5.9.3 says; no test covers a compressed update under Standard RDP Security.
- **RDP 6.1.** The sender mirrors the receiver's 2,000,000 octet history, finds matches of 16 octets or more through a hash
  of four octets (this crate's choice; the specification asks for matches that do not expand and says nothing of the
  minimum) and chains the level-2 compressor over its output (since 2026-12-13; `L1_INNER_COMPRESSION` is always set,
  see `bulk.md`). The outer octet is type 3 with
  `PACKET_COMPRESSED`. A block of 16,383 octets or more is sent uncompressed. A block that does not shrink is not in
  the receiver's history (it is sent without `PACKET_COMPRESSED`), so the sender forgets its history and the next block
  restarts both with `L1_PACKET_AT_FRONT`; the restart at the end of the 2,000,000 octets is the same flag. Whether a
  Windows receiver takes a flushed outer `PACKET_COMPRESSED`-less packet in its level-1 history that way is unverified.
- **Type choice.** The highest type not above the Client Info's, up to 3; type 2 still needs the caller's bit order.
  A client that advertises 3 now gets 3, where before the third pass it got 2.

### Mutation checks of the third pass (each break made once, the named tests watched fail, then reverted)

Each break made once: the hold ignored (`connect_time_autodetect_holds_the_licensing_exchange` and two more); the hold
state missing from the auto-detect states; the deferred multitransport requests never flushed
(`a_request_sent_during_the_hold_goes_out_between_the_licence_and_the_demand_active`); the heartbeat flag (`the_heartbeat_is_the_octets_of_2_2_16_1`);
the heartbeat without `require_active` (survived until the hold test asserted the error there, then killed); the protocol
to transport-type mapping swapped, one request per type not enforced
(`a_multitransport_request_is_checked_against_the_connect_response_and_the_store`); `E_ABORT` not removing the request
(`a_refused_request_is_answered_e_abort...`); the tunnel-opened mark (`a_tunnel_is_set_up_through_the_clients_session_end_to_end`);
the 50 octet threshold (`fast_path_updates_are_compressed...`); fragments not sharing the compression field
(`a_fragmented_fast_path_update_shares_one_compression_field`); fast-path compression off; RDP 6.1 without
`L1_PACKET_AT_FRONT`, with a no-op flush, with type 3 not chosen and with a match offset one off (the RDP 6.1, fast-path
and static channel tests).

### Not built, or not checked

- A compressed fast-path update through the client `Session`: it refuses compressed fast-path updates (`Unsupported`), so
  the checks decode by hand. A compressed update under Standard RDP Security (encryption after compression) is not
  tested.
- Compression of Share Data PDUs other than updates, `CHANNEL_OPTION_COMPRESS` on
  the server's output (the level-2 stage under RDP 6.1 was built on 2026-12-13, `bulk.md`).
- A heartbeat timer, request expiry and the choice of cookie and id: the caller's.
- Against a Windows peer: nothing. Every end-to-end test has this crate's client as the peer.
