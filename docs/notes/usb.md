# Notes: row `rdp.usb` (MS-RDPEUSB device channel messages)

What was read for `src/usb.rs` and `tests/usb.rs`, by reference, through `openspecs_read`. No specification text is
held here. This file is a hand-off for whoever updates `docs/sources.md`. Document: MS-RDPEUSB (catalogue revision 19.0;
section pages show "last updated" 2019 to 2024).

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-RDPEUSB 2.2.1 | read | `SHARED_MSG_HEADER`: 30-bit InterfaceId, 2-bit Mask, MessageId, FunctionId absent in responses; mask values; function id tables per interface |
| MS-RDPEUSB 2.2.2 | read | Interface query/release are defined in MS-RDPEXPS 2.2.2; not implemented here |
| MS-RDPEUSB 2.2.3.1, 2.2.3.2 | read | Capability request and response layouts, `RIM_CAPABILITY_VERSION_01` |
| MS-RDPEUSB 2.2.4.1, 2.2.4.2 | read | `ADD_VIRTUAL_CHANNEL`, `ADD_DEVICE` field order and counts |
| MS-RDPEUSB 2.2.5.1 | read | `CHANNEL_CREATED`: interface 2 (server) or 3 (client), version 1.0, capabilities 0 |
| MS-RDPEUSB 2.2.6.2, 2.2.6.3, 2.2.6.4, 2.2.6.7, 2.2.6.8 | read | Register callback, IO control, internal IO control, transfer in and out |
| MS-RDPEUSB 2.2.7.1, 2.2.7.2, 2.2.7.3 | read | The three completions |
| MS-RDPEUSB 2.2.9.1.1, 2.2.10.1.1 | read | `TS_URB_HEADER` (RequestId 31 bits, NoAck top bit) and `TS_URB_RESULT_HEADER` |
| MS-RDPEUSB 2.2.11 | read | `USB_DEVICE_CAPABILITIES`, 28 octets |
| MS-RDPEUSB 3.1.5.1, 3.3.5.1.2, 3.3.5.5.2 | read | Only pointers back to the message sections and to MS-RDPEXPS 3.1.5.1 |
| MS-RDPEUSB 4.1.1 to 4.1.5 | read | The dumps used as decode and round-trip vectors |
| MS-RDPEXPS 2.2.2 (interface query/release) | not read | Referenced by 2.2.1 and 2.2.2 |
| MS-RDPEUSB 2.2.6.1, 2.2.6.5, 2.2.6.6, 2.2.6.9, 2.2.8 | not read | Cancel, query device text (and response), retract device, retract reasons: **not built** |
| MS-RDPEUSB 2.2.9.2 to 2.2.9.16, 2.2.10.2 to 2.2.10.5 | not read | Every `TS_URB` and `TS_URB_RESULT` body: kept as opaque octets |
| MS-RDPEUSB 2.2.12, 2.2.13 | not read | IO control code values and their buffers (the code in 4.1.2 is only echoed) |
| MS-RDPEUSB 3.2, 3.3 behaviour sections (other than those above), 1.x, 5 | not read | No state machine, no sequencing rules enforced |
| MS-DTYP 2.3.4.2 (GUID string) | not read | `ContainerId` is kept as raw UTF-16 units; its format is not validated |

## What is built

`SharedHeader` (encode, decode with or without FunctionId), `CapabilityRequest`/`CapabilityResponse`, `ChannelCreated`,
`AddVirtualChannel`, `AddDevice` with `UsbDeviceCapabilities`, `RegisterRequestCallback`, `IoControl` (both function ids),
`TransferRequest` (in and out), `IoControlCompletion`, `UrbCompletion` (with and without data), and header-only readers
`TsUrbHeader` and `TsUrbResultHeader`. Payloads are the reassembled DVC bytes; channel framing is another module.

## Decisions and open points

- The header's first word holds InterfaceId in the low 30 bits and Mask in the top two; the 4.1.1 dump (`02 00 00 40`)
  confirms it, although the 2.2.1 diagram lists InterfaceId first.
- Response headers have no FunctionId (2.2.1) but the three completions (2.2.7) are `STREAM_ID_PROXY` messages with a
  FunctionId, as the 4.1.3 and 4.1.5 dumps show. The decoder therefore takes `has_function_id` from the caller.
- The capability response has Mask `STREAM_ID_NONE` and, by the 2.2.1 rule, no FunctionId. No dump confirms the 8-octet
  header; marked unverified.
- `ADD_DEVICE`, capability exchange, `REGISTER_REQUEST_CALLBACK`, transfer out and the no-data completion have **no dump** in
  the specification; their test vectors are derived from the field tables and marked DERIVED in `tests/usb.rs`.
- Strings in `ADD_DEVICE` are `cch` UTF-16 units including the terminator(s); `cchHwIds` and `cchCompatIds` may be 0 with
  no buffer. The text says the container id MUST be unique and non-zero; this is not enforced.
- The 4.1.5 dump text reads "TS_URB_RESULT Size = 0x0008 ... filler 09 00": the `09 00` is padding (2.2.10.1.1: any
  value), not the URB function. 4.1.5 refers to the transfer-in as "4.1.3" and 4.1.4 says "2.2.9" loosely; editorial.
- 2.2.7.2 says `URB_COMPLETION` answers a transfer in "that contains output data"; 2.2.7.3 covers the rest. Which form
  a client must send is not checked.
- 2.2.4.2 `NumUsbDevice` MUST be 1; the decoder rejects any other value.
- Decoders reject trailing octets; `CHANNEL_CREATED` versions and capabilities are not forced to their MUST values.
- Interface ids are dynamic (device interface from `ADD_DEVICE`, completion interface from `REGISTER_REQUEST_CALLBACK`);
  a session layer that tracks them and the `QI_RSP`/`IFACE_RELEASE` lifetimes is not built.
