# Notes: Remote Programs (`rail`)

Read through `openspecs_read` on 2026-12-04 (MS-RDPERP, the catalogue copy; the section text of the pages below, not the figures, which the tool returns as image placeholders). No specification text is held here. Owner direction of 2026-12-04: native first-party libraries, no third-party dependency; RAIL is no longer a non-goal (`coverage-audit-2026-12-03.md`, B5, is superseded for the parts listed under "Built").

## What was read

| Source | Status | Facts confirmed |
| --- | --- | --- |
| MS-RDPERP 2.1, 2.2.2 intro, 1.7, 1.9 | read | The channel is the static virtual channel named "RAIL"; nothing is carried outside RDP; no standards assignments |
| MS-RDPERP 2.2.2.1 | read | Header is `orderType` and `orderLength`, both 16 bits; the 26 `orderType` values and which direction each is for |
| MS-RDPERP 2.2.2.2.1 to 2.2.2.2.3 | read | Handshake (build number), Client Information flags (nine), HandshakeEx flags (seven) |
| MS-RDPERP 2.2.2.3.1, 2.2.2.3.2 | read | Execute: flags A to E (0x01, 0x02, 0x04, 0x08, 0x10), three lengths with maxima 520, 520, 16000, ExeOrFile nonzero; Result: flags, `ExecResult` (seven values), `RawResult`, padding, `ExeOrFileLength`, `ExeOrFile` |
| MS-RDPERP 2.2.2.4.1 to 2.2.2.4.6, 2.2.2.5.1 | read | Every `SystemParam` value and body size; the SHOULD NOT gating notes tied to the three `EXTENDED_SPI*` handshake flags; high contrast, filter, toggle, sticky, accent structures; the server's two parameters |
| MS-RDPERP 2.2.2.6.1 to 2.2.2.6.5 | read | Activate, System Menu, System Command (eight `SC_*` values), Notify Event, Get Application ID |
| MS-RDPERP 2.2.2.7.1 to 2.2.2.7.5 | read | Min Max Info, Move/Size Start and End (one `orderType` 0x0009), Window Move, Window Snap |
| MS-RDPERP 2.2.2.8.1, 2.2.2.8.2 | read | Application ID responses; the field is printed as 520 octets (see the readings below) |
| MS-RDPERP 2.2.2.9.1, 2.2.2.10.1, 2.2.2.10.1.1, 2.2.2.10.2 | read | Language bar status, language profile (GUIDs and the null rule for keyboard layouts), GUID layout, compartment status |
| MS-RDPERP 2.2.2.11.1 to 2.2.2.15.2 | read | Z-order sync, cloak, power display request, taskbar tab info, text scale (100 to 225), caret blink |
| MS-RDPERP 2.2.1.1.1, 2.2.1.1.2 | read | Remote Programs caps (eight level bits, each other bit MUST be 0 without S) and Window List caps (type 0x0018, length 11) |
| MS-RDPERP 2.2.1.2.1 to 2.2.1.2.4 | read | `UNICODE_STRING`, `TS_RECTANGLE_16`, `TS_ICON_INFO` (colour table only for 1, 4, 8 bpp), `TS_CACHED_ICON_INFO` |
| MS-RDPERP 2.2.1.3.1.1, 2.2.1.3.1.2.1 to 2.2.1.3.1.2.4 | read | Window order header (11 octets), the 22 optional fields in table order, window icon, cached icon, deleted window |
| MS-RDPERP 2.2.1.3.2.1, 2.2.1.3.2.2.1 to 2.2.1.3.2.2.3 | read | Notification header (15 octets), new or existing, deleted, balloon tip |
| MS-RDPERP 2.2.1.3.3.1, 2.2.1.3.3.2.1, 2.2.1.3.3.2.2 | read | Desktop header (7 octets), actively monitored and non-monitored desktop, flag rules |
| MS-RDPEGDI 2.2.2.2.1.3.1.1 | read | The control octet: class `TS_SECONDARY` and a 6-bit order type, `TS_ALTSEC_WINDOW` is 0x0B, so the octet is 0x2E |
| MS-RDPERP 1.3.2.1, 1.3.2.3, 1.3.2.4 | read | Connection order, desktop synchronisation (ARC_BEGAN, orders, ARC_COMPLETED; NONE clears), what the client sends after the handshake |
| MS-RDPERP 3.1.1.1, 3.1.2, 3.1.3, 3.1.5.1, 3.1.5.2 | read | The server state diagram text; the optional handshake timer; the handshake PDU is first and nothing else is processed before it |
| MS-RDPERP 3.2.3, 3.2.5.1.1, 3.2.5.1.3 to 3.2.5.1.5 | read | Client initialization (none); `INFO_RAIL` and `INFO_HIDEF_RAIL_SUPPORTED` in the Client Info; both capability sets MUST be in Demand Active; icon cache sizes are the minimum |
| MS-RDPERP 3.2.5.2.1.1, 3.2.5.2.1.2, 3.2.5.2.2.1, 3.2.5.2.2.2 | read | Client Information initialization; HandshakeEx HIDEF means Enhanced RemoteApp; the client stores the execute request to match a result |
| MS-RDPERP 3.2.5.2.3.1, 3.2.5.2.4.1, 3.2.5.2.5.1, 3.2.5.2.5.4, 3.2.5.2.6.1, 3.2.5.2.6.2 | read | When the PDUs are sent; the language bar PDU MUST NOT be sent without the server's docked language bar support |
| MS-RDPERP 3.2.5.2.7.1 to 3.2.5.2.7.4, 3.2.5.2.8.1, 3.2.5.2.9.1, 3.2.5.2.9.2, 3.2.5.2.10.1, 3.2.5.2.13.1 | read | Move/size PDUs ignored without local move/size; Z-order marker stored; cloak sent when both support it; text scale sent when the server advertises it |
| MS-RDPERP 3.3.7.2 | read | The language profile PDU is client to server |
| MS-RDPERP 4.1.1.1 to 4.1.1.6, 4.2.1, 4.2.2, 4.3.1, 4.3.2, 4.4.1, 4.5.1 to 4.5.7, 4.6.1 to 4.6.3, 4.7.1, 4.8.1 | read | The examples; vectors in `tests/rail.rs` (SPEC) |
| MS-RDPERP 1.1 to 1.6, 1.8, 1.3.2.2, 1.3.2.5, 1.3.3, 1.3.4, 3.1.1.2, 3.1.4, 3.1.6, 3.1.7, 3.2.1, 3.2.2, 3.2.4, 3.2.5.1.2, 3.2.5.1.6 to 3.2.5.1.8, 3.2.5.2.5.2, 3.2.5.2.5.3, 3.2.5.2.7.5, 3.2.5.2.8.2, 3.2.5.2.8.3, 3.2.5.2.9, 3.2.5.2.10.2, 3.2.5.2.11 to 3.2.5.2.13.2 (the sending sections not listed above), all of 3.3 except 3.3.7.2, 5, 6 | not read | Outline only; no field or rule from these is used |

## Built

The PDUs of all of 2.2.2 (both directions), the windowing orders of 2.2.1.3, the two capability sets, the Enhanced RemoteApp handshake flag, and a client machine for the handshake and the execute exchange. Window Move and Window Snap share one body type, `WindowRect`. Server-only PDUs are in `ServerPdu`, client-only in `ClientPdu`; Handshake, Language Bar, Compartment Status and Cloak are in both because the text says they travel both ways.

## Dump anomalies (the vectors are the dumps; these are where they disagree with the text or themselves)

- **4.1.1.1 (window information) is one octet short of its `OrderSize`.** `OrderSize` is 129 and the dump prints 128 octets. The flags (0x1908df9e) include `WINDOW_ORDER_FIELD_ENFORCE_SERVER_ZORDER` (0x00080000), a one-octet field that comes last, and the dump stops before it. Every other field adds up to the 128 octets shown. The test completes the vector with a zero octet of its own.
- **4.3.1 (execute) is two octets longer than its `orderLength`.** The header says 94 and the dump prints 96; the last two are zeros after the arguments. The decoder refuses the 96-octet buffer (`orderLength` must equal the buffer); [`rail::split_pdu`] and `RailClient::receive` read the 94 and ignore the tail. Whether Windows pads like this is unknown (the clipboard dumps showed a similar tail, `clip.md`).
- **4.1.1.3 (notification icon) is cut.** The dump ends inside the icon data ("more icon data"); the test continues the icon with zeros to the 1181 octets `OrderSize` states. Every field before the cut was checked: tooltip 64 octets, icon 16 by 16, 32 bpp, mask 64, colour 1024, which together fill `OrderSize` exactly.
- **4.1.1.4 (deleted notification icon) has extra flags.** The dump's flags are 0x62000001, which add the tooltip and icon bits to NOTIFY and DELETED, although 2.2.1.3.2.2.2 says a deleted order carries nothing else. The decoder ignores every flag but the type and the deleted state for a deleted order; the encoder writes only those two.
- **4.1.1.5 (actively monitored desktop) prints a hex row that lacks the first of the two window ids**, while its annotation and `OrderSize` (20) include both; the test follows the annotation.
- **4.5.7 (get application ID response) has a 512-octet field** where 2.2.2.8.1 and 2.2.2.8.2 print 520 octets for `ApplicationId` and `ProcessImageName`. See the readings.
- **2.2.1.2.3 says `CacheId` is one octet and also that 0xFFFF means "do not cache".** The field is carried as an octet and not interpreted.
- **2.2.2.4.6 lists `StartColorMenu` without a `RACF_*` valid flag** (0x00000400 is missing from the table). `fields_valid_flags` is carried as a raw 32-bit value.

## This crate's readings (not stated, or stated loosely)

- **Direction decides the type.** `orderType` 0x0003 is the Client System Parameters Update when the client sends it and the Server one when the server does. Hence `ClientPdu::decode` and `ServerPdu::decode`, and a client PDU does not decode as a server one.
- **Whole PDUs.** `decode` takes one PDU and requires `orderLength` to equal the buffer; a fixed-size body with octets left over is `Invalid`. This is a reading: a real peer may pad, and the open row on a real peer records it.
- **Application ID width.** Decoded at 512 or 520 octets (the two widths the text gives), written at 512, which the only dump shows. The string is the units before the first NUL, or all of them when none is there. A string that cannot keep a NUL does not encode.
- **System parameters.** Booleans are one octet (non-zero is true, written as 1). The 1-octet sizes of 2.2.2.4.1 are enforced exactly. `SPI_SETHIGHCONTRAST`'s `ColorSchemeLength` is a count of octets, even, and the scheme is kept as the units sent (the 4.4.1 dump is one NUL unit); no cap is placed on it beyond the PDU length. The accent palette is kept as octets. A parameter outside the lists is `Unsupported`. The closed-caption values (0xF006 to 0xF00E) are one variant with the parameter number.
- **MUST-be-one-of values are refused both ways** (see the module documentation): `ShowState`, `AppBarEdge`, `RPContent`, `SC_*`, `TaskbarMessage`, move/size type, cloak (0 or 1), power display request (0 or 1), notification `Version` (0, 3, 4), `WndSupportLevel`, icon colour depth. Values the text only says SHOULD (`ProfileType`, `ImeState`, `TaskbarButton`, `AppBarState`, `EnforceServerZOrder`) are carried as received. A refusal may reject a real server that departs from the text; that is the open real-peer row.
- **Window orders.** `OrderSize` counts the whole order (confirmed by 4.1.1.2, 4.1.1.4, 4.1.1.6 and the 1181-octet notification). The decoder skips octets inside `OrderSize` after the last field and returns the size, so a caller can walk a buffer of orders. An unknown flag is `Unsupported` (it would announce a field of unknown size). In a deleted order every flag but the type and `STATE_DELETED` is ignored. The three fields that need `TS_WINDOW_LEVEL_SUPPORTED_EX` are decoded whatever the level; `WindowInfo::needs_supported_ex` reports them. `OverlayDescription` has no stated maximum and is limited only by the 16-bit field.
- **Window icon versus window information.** A Window order with `WINDOW_ORDER_ICON` (0x40000000) is a Window Icon, with `WINDOW_ORDER_CACHEDICON` (0x80000000) a Cached Icon, neither a Window Information; both together are `Invalid`. In an icon order only `STATE_NEW`, `ICON_BIG` and `ICON_OVERLAY` are accepted besides the type and the icon flag. (Window information's `ICON_OVERLAY_NULL` is 0x00200000, a different bit from `ICON_OVERLAY`, 0x00100000.)
- **Notification icon.** A new icon needs exactly one of `Icon` and `CachedIcon` (2.2.1.3.2.2.1 says MUST); an existing one may have neither; both is `Invalid`. `State` and `InfoTip` are accepted for any `Version` (the text says SHOULD NOT for version 0).
- **Desktop.** `ARC_BEGAN` needs `HOOKED`; `ARC_COMPLETED` only with the type flag alone. `NONE` wins if set. At most 255 window ids.
- **Machine gating.** The "SHOULD NOT be sent" notes (extended system parameters without the matching HandshakeEx flag) and "only sent if" notes (snap, text scale, caret blink, language bar, language profile and compartment, cloak) are enforced as `NotAllowed` rather than left to the caller. The receive side does the same for the server PDUs the text ties to the client's own advertisement (Z-order sync, power display request, cloak, taskbar tab info) and for language bar and compartment status; the text does not say a client must refuse them, so a client talking to a server that sends them unasked would see `NotAllowed` (a choice). Min Max Info and Move/Size PDUs are valid and reported as `Event::Ignored` when the client did not ask for local move/size, as 3.2.5.2.7.1 to 3.2.5.2.7.4 say.
- **Pairing.** A Server Execute Result matches a stored request with the same `Flags` and `ExeOrFile` (the two fields the text says the server copies), the oldest first. The text states no timeout; `exec_timeout_ms` is the caller's. A Get Application ID response is not paired (the text says it MAY be sent after a new window, with no request required).
- **Handshake.** Receipt of Handshake or HandshakeEx moves to `Active` and queues the client's Handshake then Client Information. The client's build number and Client Information flags are the caller's. HandshakeEx is accepted whether or not the client advertised `TS_RAIL_LEVEL_HANDSHAKE_EX_SUPPORTED` (3.2.5.2.1.2 only says the client MUST NOT process other PDUs before either arrived).
- **Capability sets.** Decoded from and encoded to a whole set including type and length; `caps.rs` still carries them as `Unknown`. `WindowListCaps::confirm` applies 3.2.5.1.4 (the minimum of both for the icon caches) and takes the lower level too, which the text does not state.
- **Strings.** `WString` keeps UTF-16 units; `Debug` prints a length only.
- **No clock.** The machine takes `now_ms` from the caller and never reads one; a clock that goes backwards expires nothing.

## Not modelled (rows in `ROADMAP.md`, `#[ignore]` stubs)

- The server role (3.3), including the ability store and marker window.
- The client's handling of window, notification and desktop orders: no window table, no icon caches, no window-to-local-window association, resize margin geometry (3.1.1.2, 3.2.1, 3.2.5.1.6 to 3.2.5.1.8 not read).
- Anything about Enhanced RemoteApp beyond the handshake flag: the window mapping PDU lives in `egfx.md` / `egfx_client.md`.
- Session wiring: the `Session` does not yet advertise the RAIL capability sets, set `INFO_RAIL`, or open the "RAIL" channel; a caller does that with `caps.rs`, `info.rs` and `channel.rs` and these types.
- Confirmation against a real peer (widths, padding, strictness above).
