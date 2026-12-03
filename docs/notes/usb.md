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
| MS-RDPEUSB 2.2.6.1, 2.2.6.5, 2.2.6.6, 2.2.6.9, 2.2.8 | read | Cancel request, query device text and its response, retract device, `USB_RETRACT_REASON` (one value); function ids 0x100, 0x104, 0x107 from 2.2.1 |
| MS-RDPEUSB 2.2.9.1.2, 2.2.9.1.3, 2.2.9.2 to 2.2.9.16 | read | Every `TS_URB` body and the interface and pipe structures |
| MS-RDPEUSB 2.2.10.1.2, 2.2.10.1.3, 2.2.10.2 to 2.2.10.5 | read | Every `TS_URB_RESULT` body and the interface and pipe result structures |
| MS-RDPEUSB 2.2.12, 2.2.12.1 to 2.2.12.7, 2.2.13, 2.2.13.1 | read | IO control codes: only `IOCTL_TSUSBGD_IOCTL_USBDI_QUERY_BUS_TIME` (0x00224000) has a numeric value in this document |
| MS-RDPEUSB 3.3.5.3.5, 3.3.5.3.9, 2.2.4.2, 2.2.3.2 | read | Re-read to settle the open points below |
| MS-RDPEUSB 3.2, 3.3 behaviour sections (other than those above), 1.x, 5 | not read | No state machine, no sequencing rules enforced |
| MS-DTYP 2.3.4.2 (GUID string) | not read | `ContainerId` is kept as raw UTF-16 units; its format is not validated |

## What is built

`SharedHeader` (encode, decode with or without FunctionId), `CapabilityRequest`/`CapabilityResponse`, `ChannelCreated`,
`AddVirtualChannel`, `AddDevice` with `UsbDeviceCapabilities`, `RegisterRequestCallback`, `IoControl` (both function ids),
`TransferRequest` (in and out), `IoControlCompletion`, `UrbCompletion` (with and without data), and header-only readers
`TsUrbHeader` and `TsUrbResultHeader`. Added: `CancelRequest`, `QueryDeviceText`, `QueryDeviceTextResponse`,
`RetractDevice`, the typed `TsUrb`/`TsUrbBody` (15 bodies plus `Unknown`) and `TsUrbResult`/`TsUrbResultBody`, and
`is_query_bus_time`/`parse_bus_time_output`. `TransferRequest::ts_urb` and `UrbCompletion::ts_urb_result` stay opaque
`Vec<u8>` so existing callers are unchanged; decode them with `TsUrb::decode*` and `TsUrbResult::decode`. Payloads are the reassembled DVC bytes; channel framing is another module.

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

## Typed URB bodies: decisions and open points

- MS-RDPEUSB gives no URB function numbers (they are driver-kit values; not read). The only one the document shows is
  0x0009 in the 4.1.4 dump, labelled bulk or interrupt transfer. So `TsUrb::decode(buf, kind)` takes the body kind from
  the caller, and `TsUrb::decode_by_function` maps 0x0009 only; everything else becomes `TsUrbBody::Unknown`.
  Likewise `TsUrbResult::decode` takes a `TsUrbResultKind` (the result header carries no function).
- `Size` must equal the buffer length on decode (the 4.1.4 and 4.1.5 dumps agree) and is computed on encode.
  Padding is written as zero and ignored on decode, so a padded dump re-encodes with zero padding (the 4.1.5 `09 00`
  filler is not preserved; the test says so).
- `Recipient` in `TS_URB_OS_FEATURE_DESCRIPTOR_REQUEST` is the low 5 bits of the octet: 2.2.9.15 says the high 3 bits are
  ignored on conversion, which fixes the order. The body is 8 octets (5 octets of fields, 3 of padding).
- `USBD_ISO_PACKET_DESCRIPTOR` is not defined in MS-RDPEUSB (driver kit), so `IsoPacket` is opaque octets to the end
  of the structure and `NumberOfPackets` is not cross-checked. Unverified, left open.
- `TS_USBD_INTERFACE_INFORMATION(_RESULT).Length` is "the size in bytes of the structure"; whether it includes the pipes
  is not stated. It is carried as sent, not checked; parsing is driven by `NumberOfPipes`. Unverified.
- Counts (`NumInterfaces`, `NumberOfPipes`, `cch*`) are never used to pre-allocate: each element is read against the
  remaining buffer, so a huge count fails with `Truncated`.
- `TS_URB_SELECT_CONFIGURATION`: the descriptor is present iff `ConfigurationDescriptorIsValid` is non-zero and runs to
  the end of the structure; a zero flag with trailing octets is rejected.
- The numeric values of the 2.2.12 codes (reset port, port status, hub count, cycle port, hub name, bus info,
  controller name) are not in this document; only the buffer rules are, and those are not enforced. Ignored test stub
  `usb::driver_kit_defined_values` records this.
- `NoAck` rules in 2.2.9.1.1 (only with a non-zero jitter buffer and the isochronous function, never on a transfer in)
  are not enforced.

## Earlier inconsistencies, re-read

- ADD_DEVICE strings: 2.2.4.2 says each `cch*` is "the number of Unicode characters in the field", strings are
  null-terminated (multi-sz for hardware and compatibility ids) and a zero count means no buffer. The existing layout
  (count of UTF-16 units, then the units) is consistent with that text; settled as far as the text goes. It does not say
  whether the count includes the terminator; the code takes the count as the unit count of the buffer.
- Response headers: 2.2.1 says FunctionId is absent from "response packets" and defines `STREAM_ID_STUB` as the response
  mask. `QUERY_DEVICE_TEXT_RSP` (mask STUB) therefore has the 8-octet header, which `QueryDeviceTextResponse` uses. The
  completions (mask PROXY, 4.1.3 and 4.1.5 dumps) carry a FunctionId. Reading the rule as "absent iff mask is STUB"
  fits every dump, but the capability response (mask NONE, 2.2.3.2) is not covered by it: 2.2.3.2 shows only `Header`,
  and 2.2.1 lists no function id for it. Still unverified; the 8-octet form is kept.
- 3.3.5.3.5 says the `RequestId` in `QUERY_DEVICE_TEXT_RSP` must match the request's, but neither message has a
  `RequestId` field (2.2.6.5, 2.2.6.6); the pairing is `InterfaceId` plus `MessageId` (2.2.6.6, 2.2.1). Editorial slip.
- 2.2.10.3 says "TS_URB_SELECT_CONFIGURATION_RESULT structure is sent via URB_COMPLETION_NO_DATA" where it means the
  select-interface result. Editorial.
- 2.2.10.5 describes `NumberOfPackets` as the number of `URB_ISOCH_TRANSFER` following the field; read as the number of
  iso packet descriptors.

## Figures pass (2026-12-02): nothing changed

Where looked: `openspecs_read` still serves the old pages, so the pinned PDF `[MS-RDPEUSB].pdf` (v20240423, member of `D:\reference\msos\zips\windows.zip`) was read with `pdftotext -layout` and its five images were viewed. The images are layer diagrams, an add-virtual-channel and add-device sequence chart, and the 3.2/3.3 state chart (channel connected, capability exchange, ready, add virtual channel, new device, add device, device I/O, device disconnect back to ready, disconnect). That state chart is informative and not implemented (no session layer here). The bit diagrams are text tables.

- Capability response header form: 2.2.3.2 shows `Header (variable)`, `CapabilityValue`, `Result`; the header text says InterfaceId and MessageId SHOULD match the request and Mask MUST be STREAM_ID_NONE; 2.2.1 says FunctionId "MUST be present in all packets except response packets" and defines STREAM_ID_STUB as the response mask. Nothing says whether a NONE-masked response is a "response packet". No dump. Unchanged (8-octet header kept), still unverified.
- `ADD_DEVICE` strings: the diagram and text are as read before ("number of Unicode characters in the field", null-terminated, multi-sz for hardware and compatibility ids); nothing says the count includes the terminator, and there is no dump. Unchanged, still open.
- `TS_USBD_INTERFACE_INFORMATION`: `Length` is "the size in bytes of the TS_USBD_INTERFACE_INFORMATION structure" and the diagram puts the pipe array inside the structure after `NumberOfPipes`, which suggests `Length` includes the pipes, but the text does not say so and `NumberOfPipesExpected` (u16) next to `NumberOfPipes` (u32) is undefined beyond "from the field in USBD_INTERFACE_INFORMATION". Still carried as sent. The diagram does fix the field order and widths already implemented.
- `USBD_ISO_PACKET_DESCRIPTOR`, URB function numbers and the 2.2.12 IOCTL values: 2.2.9.8 refers to the structure and 2.2.9.1.1 to the URB function "as specified in [MSFT-W2KDDK]"; 2.2.12.1 to 2.2.12.7 give no numbers; the only numeric value anywhere is `IOCTL_TSUSBGD_IOCTL_USBDI_QUERY_BUS_TIME` 0x00224000 (2.2.13.1). No figure shows any of them. `usb::driver_kit_defined_values` stays an ignored stub and the ROADMAP row stays open.