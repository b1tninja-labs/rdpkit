# Notes: rows `RD Gateway RPC ...` (`src/tsgu_rpc.rs`)

Read through `openspecs_read` on 2026-12-04; no specification text is held here. MS-TSGU's RPC transport (RDGSP) is the
`TsProxyRpcInterface` of appendix A over MS-RPCE. `src/tsgu_rpc.rs` holds the `TSG_PACKET` family, the eight calls and a
sans-I/O `TsProxyClient` over `src/rpce.rs`. The HTTP carriage (MS-RPCH), TLS, the RPC bind's security provider, the statement
of health cryptography and the target session are the caller's.

## What was read

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-TSGU outline | read | The sections of all three transports |
| MS-TSGU 6 (full IDL) | read | Interface `44e265dd-7daf-42cd-8560-3cdb6e7a2729` version 1.3, `pointer_default(unique)`, every structure, union, constant and `range`, the opnums (1 create tunnel, 2 authorize, 3 make tunnel call, 4 create channel, 6 close channel, 7 close tunnel, 8 setup receive pipe, 9 send to server; 0 and 5 not used) |
| MS-TSGU 2.2.1.1, 2.2.2.1 | read | `RESOURCENAME` is a `[string] wchar_t*`; the tunnel context handle is not `type_strict`, is `strict`, and is the same on the wire for the serialize and no-serialize modes |
| MS-TSGU 2.2.6.2 | read | `HRESULT_FROM_WIN32(RPC_S_CALL_CANCELLED)` 0x8007071A; `ERROR_ONLY_IF_CONNECTED` 0x4E3, `ERROR_INVALID_PARAMETER` 0x57, `ERROR_OPERATION_ABORTED` 0x3E3 in an `rpc_fault` |
| MS-TSGU 2.2.9.1 | read | `TSENDPOINTINFO`: 1 to 50 resource names, 0 to 3 alternates, `Port` is the protocol id 3 in the low 16 bits and the TCP port in the high 16 (4.1.1 shows 3389 as 222101507) |
| MS-TSGU 2.2.9.2, 2.2.9.2.1.1 to 2.2.9.2.1.11 (and .1.2.1, .1.5.1, .1.5.2, .1.9.1.1, .1.9.1.2) | read | Each structure with its ranges: `ComponentId` 0x5452; version 1.1; `quarantineCapabilities`; `numCapabilities` 0 to 32; `machineName` at most 513 characters with the terminator; `dataLen` at most 8000; `responseDataLen` at most 24000; `certChainLen` at most 24000; `cookieLen` at most 65536; message at most 65536 characters; `TSG_REDIRECTION_FLAGS` (eight `BOOL`s, `reserved` MUST be 0, the two "all" flags not both TRUE; neither rule is enforced on read); `responseData` is an idle timeout in minutes (4 octets, only if the capability is negotiated) then the SoH response |
| MS-TSGU 2.2.9.3, 2.2.9.4, 2.2.9.4.1 to 2.2.9.4.3 | read | `TsProxySendToServer` and `SetupReceivePipe` bypass NDR: the stub is the 20-octet handle, then for send `totalDataBytes`, `numBuffers`, one to three `bufferNLength` and the buffers, all in network byte order; a pipe response is raw data, the last (with `PFC_LAST_FRAG`) is a 4-octet return code |
| MS-TSGU 3.2.6.1.1 to 3.2.6.1.4, 3.2.6.2.1, 3.2.6.2.2, 3.2.6.3, 3.2.6.3.1, 3.2.6.3.3 | read | Server rules and return tables: the state each return moves to, the errors, that `TsProxyMakeTunnelCall` is a pending call completed by a message, the cancel call, that every pipe return code leaves Tunnel Close Pending |
| MS-TSGU 3.6.4 | read | The client's sequence (create tunnel, take the nonce and the capabilities from `TSGCaps[0]`, authorize, optional message call, create channel, receive pipe, send, end), the ending rules (cancel the pending message call, close the channel, close the tunnel) and reauthentication |
| MS-TSGU 3.6.5.1 to 3.6.5.5 | read | The wire stubs of the pipe calls (agree with 2.2.9.3 and 2.2.9.4) |
| MS-TSGU 4.1.1 | read | The call example: symbolic structures, one concrete handle and send buffer; used for the vectors |
| MS-TSGU 3.2.3 (server states), 3.1.1, 3.2.7.x timers, 3.2.6.x server-initiated shutdown | not read | The state diagram is an image; the states are taken from the return tables |
| MS-TSGU 2.2.5.2.x | not read page by page | The constants are all in the IDL of appendix A |
| MS-RPCE 2.2.4.9, 2.2.4.10, 3.1.1.5.3.3.1.2 | read (earlier, for `scard`) | `unique` default, a `NULL` pointer with a non-zero count is invalid |

## Chosen readings (unverified)

The NDR rules are the author's knowledge of C706 chapter 14 (not in the store; see `docs/notes/rpce.md`). The vectors in
`tests/tsgu_rpc.rs` are derived by hand from the IDL and these rules and agree with the encoder; that proves the code does what
this list says, not that a Windows gateway does.

- A `[in, ref]` top-level `PTSG_PACKET` has no referent id; an `[out, ref] PTSG_PACKET*` is a unique pointer then the packet
  (the inner pointer is `NULL` for a cancelled call).
- `TSG_PACKET` is `packetId`, the union discriminant (`packetId` again) and the arm's referent id, then the arm. Every arm is a
  pointer. The same doubling applies to `capabilityType` in `TSG_PACKET_CAPABILITIES`, `msgType` in `TSG_PACKET_MSG_RESPONSE` and
  `packetId` in `TSG_PACKET_REAUTH`.
- Pointees are deferred, depth first. In `TSG_PACKET_CAPS_RESPONSE` that gives: certificate string, then the version caps and its
  capability array, then the consent message and its text.
- `TSG_PACKET_VERSIONCAPS` starts on a four-octet boundary although its first member is a `u16` (a structure takes the largest
  member alignment); `TSG_PACKET_REAUTH` and `TSG_PACKET_REAUTH_MESSAGE` start on eight for the `__int64` (the first caught a
  mistake of the author's in testing).
- `TSG_CAPABILITY_NAP` is the only arm of the capability union; another `capabilityType` is an invalid tag (`Error::Invalid`). So is
  a `msgType` outside 1 to 3 even when `isMsgPresent` is FALSE. A `NULL` arm pointer is an error: a response whose packet
  pointer is `NULL` is read as `None` only at the `[out]` level.
- `machineName` is `NULL` with `nameLength` 0 when the name is empty; otherwise the string's maximum count equals `nameLength`
  (the strict-NDR check of 3.1.1.5.3) and its actual count is no larger; `msgBuffer` is a conformant array of `wchar_t` (not a
  string) whose count `msgBytes` includes the terminator per the field text, while the 4.1.1 example sends "Test" with
  `msgBytes` 4; the writer adds a terminator, the reader accepts either.
- The context handle is 20 octets (4 attribute octets and a UUID), copied as it came; it is not decoded. A `NULL` handle (all
  zero) from a successful create is a protocol violation.
- The return code of a pipe stub and the `SendToServer` response are four little-endian octets; the text calls the lengths of
  the send stub "network order" and says nothing of the return value.
- `totalDataBytes` is the sum of the buffers plus four per buffer (3.6.5.1, 4.1.1 shows 8 for one 4-octet buffer); a reader
  accepts a total that is at least that (3.2.6.2.1 says the sum "does not exceed" it). Lengths are sent for `numBuffers` buffers.
  The whole `pRpcMessage` is at most 32768 octets (`max_is(32767)`).
- The idle timeout is the first four octets of `responseData` read little-endian, minutes (2.2.9.2.1.5.1 does not give the byte
  order).
- Client state: `SetupReceivePipe` moves the client to `PipeCreated` when it is sent (the server moves there when it receives
  it); a pipe return code of any value moves it to `TunnelClosePending`; a failed `SendToServer` to `ChannelClosePending`; a
  refused `CreateTunnel` or a fault to `Failed`; a failed `CreateChannel` or `AuthorizeTunnel` (other than the quarantine denial,
  which still carries the response packet) to `TunnelClosePending`.
- `shutdown()` sends the cancel, the channel close and the tunnel close one after another, each when the previous returns; a
  refused close drops the handle so it cannot loop.

## Not built

The idle timer (the value is surfaced in minutes; the caller runs the timer), the session timeout and the reauthentication timer
(server side), a server, `TSG_PACKET_QUARCONFIGREQUEST` handling beyond its encoding, and the HTTP carriage. A Windows capture to
confirm the layouts is the open row `RD Gateway RPC transport against a Windows gateway`.

## Against a real gateway (2026-12-06)

Not reached: TSGateway's TCP 3388 answers a plain `ncacn_http` bind with the text `ncacn_http/1.0` (it speaks the RTS PDUs of
MS-RPCH, which this crate does not build), and no NTLM security provider for the bind exists (`docs/notes/live-gateway.md`).
