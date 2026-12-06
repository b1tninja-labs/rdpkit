# Notes: rows `Connection-oriented RPC (rpce)` (`src/rpce.rs`, `src/ndr.rs`)

Read through `openspecs_read` on 2026-12-04; no specification text is held here. `src/rpce.rs` is the PDU layer of
connection-oriented RPC and a sans-I/O client; `src/ndr.rs` is the small NDR reader and writer that `src/tsgu_rpc.rs` uses.
The security provider of the bind is the caller's (`rpce::Auth`); HTTP and TLS carriage are the caller's too.

## What the store holds, and what it does not

MS-RPCE is an extensions document. It states the **changes** to DCE 1.1 RPC (C706) and names C706 for everything else.
**C706 is not in the store** (`openspecs_docs` lists no `C706`; `D:\reference` holds no copy; `primarysource` has no DCE
corpus). So the octet layouts of the common header, bind, bind_ack, request and response bodies, `p_cont_elem_t`,
`p_result_t`, `p_syntax_id_t` and the NDR rules of chapter 14 were **not read**. They are written from the author's
knowledge of C706 12.6 and 14, and every one is **unverified** below.

What MS-RPCE does fix, and the code checks against it:

- `PTYPE` of `rpc_auth_3` is 0x10 and its body is four pad octets then the `sec_trailer` (2.2.2.10).
- `rpc_fault` carries no stub data on write and ignores it on read; the status is always the real error; the least
  significant bit of the reserved octet flags extended error information whose length is `alloc_hint - 0x20` (2.2.2.8).
  The fixed part (header 16 + `alloc_hint` 4 + `p_cont_id` 2 + `cancel_count` 1 + reserved 1 + `status` 4 + reserved 4)
  is exactly 0x20 octets, which agrees with the layout the code writes.
- `bind_nak` gets an optional 16-octet `Signature` after the version list; it is present when `frag_length` leaves room,
  and extended error information follows only if it equals `90740320-fad0-11d3-82d7-009027b130ab` (2.2.2.9, 2.2.1.1.2).
  The text's "`frag_length - 0x1C`" for the blob length does not add up against the C706 `bind_nak` layout (the blob would
  begin before the signature ends); the code takes the blob as every octet after the signature.
- `sec_trailer` is `auth_type`, `auth_level`, `auth_pad_length`, `auth_reserved`, `auth_context_id` (4 octets); it starts at
  `frag_length - auth_length - 8`, is 16-octet aligned **from the start of the PDU body** with padding before it, and the
  token follows (2.2.2.11). Every fragment of an authenticated request or response carries one.
- `PFC_SUPPORT_HEADER_SIGN` is 0x04 on bind, bind_ack, alter_context, alter_context_resp and rpc_auth_3, and the same bit
  is `PFC_PENDING_CANCEL` on other types (2.2.2.3).
- `alloc_hint`: zero allowed; in a fragmented call it SHOULD be the combined stub length of the remaining fragments; a
  client SHOULD refuse a response `alloc_hint` above 2^31 - 1 (2.2.2.6, 3.3.2.5.2).
- Authentication levels 1 to 6 and `CALL` upgraded to `PKT`; providers `NONE` 0, `GSS_NEGOTIATE` 9, `WINNT` 10,
  `GSS_SCHANNEL` 14, `GSS_KERBEROS` 16; NTLM has three legs and the others an even count (2.2.1.1.7, 2.2.1.1.8).
- The NDR transfer syntax is `8a885d04-1ceb-11c9-9fe8-08002b104860` version 2.0 (2.2.4.12); a UUID is opaque 128 bits
  (2.2.1.1.3).
- Bind-time feature negotiation: a second context element with the same abstract syntax, one transfer syntax whose UUID
  begins `6CB71C2C-9812-4540` and whose last eight octets are the bitmask (bit 0 security context multiplexing, bit 1 keep
  the connection on an orphaned PDU), version 1.0; the server answers `negotiate_ack` (3) with a two-octet response
  bitmask in `reason` (2.2.2.4, 2.2.2.14, 2.2.2.15, 3.3.1.5.3).
- A server must not send the 14 fault statuses of 3.3.3.5.1; the client treats them as a protocol error.

## What was read

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-RPCE outline | read | The document's pages |
| MS-RPCE 2.2.1.1.2, 2.2.1.1.3, 2.2.1.1.5, 2.2.1.1.7, 2.2.1.1.8 | read | As above; `version_t` is two octets |
| MS-RPCE 2.2.2.1 to 2.2.2.11, 2.2.2.14, 2.2.2.15 | read | As above; 2.2.2.12 (token contents), 2.2.2.13 (verification trailer) not read |
| MS-RPCE 2.2.4.12 | read | The NDR syntax version |
| MS-RPCE 3.3.1.5.3, 3.3.1.5.7, 3.3.2.5.1, 3.3.2.5.2, 3.3.3.5.1, 4.2 | read | Feature negotiation, association groups, fault handling, response matching by `call_id`, the NTLM packet sequence (symbolic, no octets) |
| MS-RPCE 2.2.5 (NDR64), 2.2.6, 2.2.7 (type serialization), 2.3 and chapter 3.2 (connectionless) | not read here | NDR64 and connectionless RPC are out of scope; type serialization is read for `scard` |
| MS-RPCE 3.3.1.4, 3.3.1.5.2, 3.3.1.5.4 to 3.3.1.5.10, 3.3.2.x timers, 3.3.3.x server | not read | Context handle scope, security context multiplexing, callbacks, orphaned PDUs, timers: not built |
| C706 chapters 12 and 14, appendix N | **not in the store** | Everything below marked unverified |

## Chosen readings (unverified)

- Common header: `rpc_vers` 5, `rpc_vers_minor` 0 (accepted: 0 or 1), `PTYPE`, `pfc_flags`, `packed_drep` `10 00 00 00`
  (little-endian, ASCII, IEEE), `frag_length` and `auth_length` as `u16`, `call_id` as `u32`. A big-endian header is
  `Unsupported`.
- PTYPEs: request 0, response 2, fault 3, bind 11, bind_ack 12, bind_nak 13, alter_context 14, alter_context_resp 15,
  rpc_auth_3 16 (stated), shutdown 17, co_cancel 18, orphaned 19. Other values are an error.
- `PFC` flags: first 0x01, last 0x02, 0x04, `CONC_MPX` 0x10, `DID_NOT_EXECUTE` 0x20, `MAYBE` 0x40, `OBJECT_UUID` 0x80.
- bind: `max_xmit_frag`, `max_recv_frag` (`u16`), `assoc_group_id` (`u32`), `n_context_elem` (1 octet) and three reserved
  octets, then each element: `p_cont_id` (`u16`), `n_transfer_syn` (1), a reserved octet, the abstract syntax (16-octet
  UUID in wire order then a `u32` version, major in the low 16 bits), the transfer syntaxes. (MS-TSGU 1.0 lists the
  interface as version 1.3, which is written `01 00 03 00`.)
- bind_ack: the three fixed fields, `sec_addr` length (`u16`) and its octets with the terminator, padding so that the result
  list starts on a four-octet boundary **counted from the start of the PDU**, `n_results` and three reserved octets, each
  result `result` (`u16`), `reason` (`u16`) and a transfer syntax (20 octets).
- request: `alloc_hint` (`u32`), `p_cont_id` (`u16`), `opnum` (`u16`), the 16-octet object UUID iff `PFC_OBJECT_UUID`, then
  the stub. response: `alloc_hint`, `p_cont_id`, `cancel_count` (1), a reserved octet, the stub.
- `sec_trailer` padding: the code pads to 16 octets from the start of the body on every authenticated PDU, bind included.
  Other implementations may pad bind PDUs to four; **decode does not depend on it**, it reads the pad length from the
  trailer (at most 15) and finds the trailer from `frag_length - auth_length - 8`.
- Which requests carry a trailer: those at `auth_level` PKT (4) or above, when a provider is present. The text says the level
  decides "what security protection is applied to what segment of the PDU" (2.2.2.11, 3.3.1.5.2) without a table here; CONNECT
  (2) authenticates at bind only. A response without a trailer at those levels is an error.
- The provider signs (and for privacy seals) the header and fixed part, the stub with its padding and the eight trailer
  octets as separate slices (`protect`, `unprotect`); how the signature covers them is the provider's.
- Fragmentation: the client splits a request so every fragment, with its trailer, token and up to 15 octets of padding, stays
  within `min(its max_xmit_frag, the server's max_recv_frag)`; `alloc_hint` is the stub still to send including the fragment
  at hand (the text's "remaining fragment PDUs" could exclude the current one).
- A response fragment sequence: the first has `PFC_FIRST_FRAG`, the last `PFC_LAST_FRAG`; a first flag on a later fragment or
  its absence on the first is an error. An out pipe (`CallKind::Pipe`, MS-TSGU 3.2.6.2.2) delivers each response PDU as it
  arrives and the one with `PFC_LAST_FRAG` ends the call.
- A fault for a call ends it; the status is surfaced. An unknown `call_id` in a response or fault ends the client (a stricter
  reading than "ignore"; `orphaned` and `co_cancel` are not generated).

## The NDR layer (`src/ndr.rs`)

A minimal reader and writer: `u16`, `u32`, `u64` and GUID with the alignment each type has relative to the stream start,
referent ids (zero is `NULL`, a writer's ids are 0x20000, 0x20004, ...), conformant arrays of octets and UTF-16 units,
conformant varying strings, and IDL `range` checks. **Duplication:** `src/scard.rs` keeps its own private reader and writer
(`Rd`, `Wr`) for the same rules; the task allowed moving them only if `scard` and its tests stayed unchanged, and `Rd` and
`Wr` are private to `scard` and tied to its type serialization wrapper, so a minimal copy was made instead. The two should be
merged when `scard` is next touched.

The NDR rules the code follows (C706 14, from the author's knowledge, unverified): little-endian; a structure starts at the
largest alignment of its members; a pointer in a structure is a referent id and its pointee follows the whole outermost
structure, each pointee followed immediately by the pointees of its own pointers (depth first); a non-encapsulated union is its
discriminant (aligned to four) then the arm; a `[switch_is]` field in a structure therefore appears twice, once as the field
and once as the discriminant; a unique pointer to a conformant array is the maximum count then the elements, and an array of
pointers is the count, the referent ids and then each pointee.

## Bounds

Every count is compared with the octets that remain before an allocation; a `NULL` pointer with a non-zero correlated count is
an error (MS-RPCE 3.1.1.5.3.3.1.2); a client assembles at most `max_stub` (4 MiB) per call and keeps at most 64 calls.
`Debug` of a stub, token or response prints a length.

## Not built

Security context multiplexing, keeping the connection after an orphaned PDU, `co_cancel`, callbacks, the verification trailer
(2.2.2.13), the timers (3.3.2.2), the server side, connectionless RPC, NDR64, and an `Auth` over the crate's NTLM or Kerberos
(the trait is the hook).

## Against a real peer (2026-12-06)

`rpcprobe` (`tools/rdpconnect`) bound the endpoint mapper of a Windows Server 2025 guest over TCP port 135 with no security
provider and made one call; the bind, bind_ack, request and response octets are the vector of `windows_capture_vectors`
(`docs/notes/live-gateway.md`). The `sec_trailer` of an authenticated bind was not seen.
