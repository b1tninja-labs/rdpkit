# Notes: desktop composition remoting (`src/rdpedc.rs`)

Rows `Desktop composition orders`, `Desktop composition client model`, `Desktop composition orders inside an orders update`
and `Desktop composition against a live server` in `ROADMAP.md`. Read on 2026-12-04 through `openspecs_read` (MS-RDPEDC;
in the store, no change table). The owner's direction of 2026-12-04 put every redirection channel in scope. No
specification text is held here.

## What the document defines

MS-RDPEDC defines no channel and no PDU of its own framing. It is a set of **alternate secondary drawing orders** of class
`TS_ALTSEC_COMPDESK_FIRST` (0x0C) carried in the Orders Update structures of MS-RDPEGDI (1.3.2), so the module holds the
order encode and decode and a client model. Since 2026-12-04 `src/orders.rs` routes the 0x0C class to it (below); the
capability that negotiates the feature, `CAPSETTYPE_COMPDESK`, is already
`caps::CompDesk`.

## Inside an orders update (`orders::Order::CompDesk`)

Added 2026-12-04; no section beyond those listed below was needed (MS-RDPEDC 1.3.2 and the header byte of MS-RDPEGDI
2.2.2.2.1.3.1.1 were already read). `OrderDecoder::decode_order` hands a drawing order whose control byte is class
`TS_SECONDARY` with order type 0x0C to `rdpedc::Order::decode` (which reads from the header byte) and yields
`orders::Order::CompDesk(..)`; `OrderEncoder::encode_order` writes it back. Both update framings (slow and fast path)
reach it through `decode_orders`. The composition orders carry no field history, so they neither read nor change the state
of the primary-order decoder (the test decodes a primary order between them). The only match on `orders::Order` outside
`orders.rs` and `rdpedc.rs` is `Screen::count_orders` in `src/screen.rs`.

- `Screen` holds a `CompositionClient` (`Screen::composition`) and `count_orders` processes each `CompDesk` order into it.
  A refused order (a table bound, or `surfaceBpp` outside 1 to 32) is counted as `Unsupported::CompositionOrderRefused` and
  the rest of the update goes on. Not rendered: nothing is drawn from the surfaces. Chosen: the client is not reset on a
  Deactivate All (the text of 3.2.x was not read for it, **unverified**).
- A composition order with an operation outside 1 to 7 makes the whole update an `Error::Unsupported` (an update must fill its
  octets exactly, and the order's length cannot be trusted past an operation this module does not type); the text does not say
  what a client does with one, **unverified**. A `size` that is not the layout's is `Error::Invalid`; a cut-off order is
  `Error::Truncated`.
- The old test line asserting `Unsupported` for `[0x32, 0, 0]` is now `Truncated` (three octets are less than the four of the
  header). `WINDOW` (0x0B) is still `Unsupported` in `orders::decode`; the windowing orders are `rail::WindowOrder`.

## What was read

| Source | Status | Facts confirmed |
| --- | --- | --- |
| MS-RDPEDC 1.3, 1.3.1, 1.3.2, 1.3.3.1 to 1.3.3.3, 1.5, 1.7, 2.1 | read | Composed and non-composed modes; logical and redirection surfaces; the orders ride in Orders Updates; duplicated or out-of-order mode messages are ignored by the client; no versioning |
| 2.2.1.1 | read | `TS_COMPDESK_TOGGLE`: header, operation 0x01, size 1, `eventType` 0 to 5 (1 and 2 reserved, SHOULD be ignored) |
| 2.2.2.1 | read | `TS_COMPDESK_LSURFACE`: operation 0x02, size 0x22, `fCreate`, `flags` (0x1 compose-once, 0x4 redirection), `hLsurface`, unused `width` and `height`, `hwnd`, unused `luid` |
| 2.2.2.2 | read | `TS_COMPDESK_SURFOBJ`: operation 0x03, size 0x16, `cacheId` (highest bit set means destroy), `surfaceBpp`, `flags` 0, `hSurf`, `cx`, `cy` |
| 2.2.2.3, 2.2.2.4 | read | `TS_COMPDESK_REDIRSURF_ASSOC_LSURFACE` (0x04, size 0x11) and `TS_COMPDESK_LSURFACE_COMPREF_PENDING` (0x05, size 8) |
| 2.2.3.1, 2.2.3.2 | read | `TS_COMPDESK_SWITCH_SURFOBJ` (0x06, size 4, `cacheId` highest bit 0) and `TS_COMPDESK_FLUSH_COMPOSEONCE` (0x07, size 0x0c) |
| MS-RDPEGDI 2.2.2.2.1.3.1.1 | read | The header byte: class `TS_SECONDARY` (2) in bits 0 to 1, order type in bits 2 to 7; `TS_ALTSEC_COMPDESK_FIRST` is 0x0C, so the byte is 0x32 |
| 3.1.1, 3.1.4, 3.2.1, 3.2.5.1.1, 3.2.5.2.1 to 3.2.5.2.4, 3.2.5.3.1, 3.2.5.3.2, 3.3.5.2.1, 3.3.5.2.2, 3.3.5.3.2 | read | The client behaviours and the server's constructing rules (flags 0x4 or 0x5 on create, flags 0 on destroy, the create then associate pair) |
| 4.1.1, 4.2.1, 4.2.2, 4.3.1 to 4.3.4 | read | The dumps used as vectors in `tests/rdpedc.rs` |
| 1.1, 1.2, 1.4, 1.6, 1.8, 1.9, 3.1.2, 3.1.3, 3.1.5, 3.1.6, 3.2.2 to 3.2.4, 3.2.6, 3.2.7, 3.3 (apart from 3.3.5.2.1, 3.3.5.2.2 and 3.3.5.3.2), 5, 6; MS-RDPCR2 | not read | Glossary, references, timers; the compositor of MS-RDPCR2 is the caller's business |

## Which rules the text states and which are chosen

| Rule | Source |
| --- | --- |
| Header byte 0x32, operation, `size` counting the octets after it; each order has a fixed size | stated |
| A `size` other than the layout's is an error; an operation outside 1 to 7 is `Unsupported` (its length is still available from `order_len`) | chosen (the sizes are "MUST be set to") |
| `fCreate` and `fAssociate` other than 0 or 1 are refused | chosen |
| A Switch Surface `cacheId` with its highest bit set is refused; a Flush's is masked | stated "MUST be 0" for the switch; "MUST set to 0 and ignored by the client" for the flush |
| `flags`, `width`, `height` and `luid` are carried as read | stated (ignored by the client) |
| Duplicate, out-of-order or unknown-handle orders change nothing and are reported as `Effect::Ignored` | stated for the mode messages (1.3.3.1); extended to the object orders, chosen |
| `COMPOSITION_ON` makes the desktop the composed one (the initial desktop mode); `COMPOSITION_OFF` resets it; the desktop enter and leave events need the composed mode | the transitions are stated (3.2.5.1.1); the initial desktop mode and the gating are the reading of the `DWM_DESK_*` text, chosen |
| Reserved `eventType` values and values above 5 are ignored | stated for 1 and 2 (SHOULD); above 5 chosen |
| A redirection surface is destroyed by the highest bit of `cacheId`, and loses its association and the target | the bit is stated; the cleanup is chosen |
| An association is unique: a new one replaces any other that names either end | stated "SHOULD be unique" (3.2.5.2.3); the replacement is chosen |
| A logical surface destroy waits for the compositor's reference when a Compositor Reference order was seen (`compositor_opened` releases it) | stated "SHOULD NOT release ... until the compositor opens a reference" (3.2.5.2.4) |
| A flush needs a compose-once logical surface, else it is ignored | stated "SHOULD NOT be received" for other surfaces (3.2.5.3.2); ignoring is chosen |
| A switch to an unknown surface clears the target | chosen |
| `surfaceBpp` 1 to 32; `cx` times `cy` at most 2^28 pixels; 4096 logical and 4096 redirection surfaces | chosen (the text states no bound) |

## Where the specification disagrees with itself

- The 4.3.1 annotation reads `hwnd` as 0xc5a8 for the octets `00 00 00 00 a8 c5 00 00`, which are 0xc5a800000000
  little-endian; the same dump annotates `flags` as "reserved" although 3.3.5.2.1 says a redirection surface is created with
  0x4. The octets are used and `flags` is carried.
- The 4.3.4 dump holds 16 octets and the order is 12; the last four (`83 00 00 00`) are not explained and are not part of
  the order.
- 1.5 says the protocol operates over the static virtual channel transport, while 1.3.2 and 2.1 put the orders in the
  Orders Update; the module follows the latter.

## What stays unverified

- Whether a client resets the composition state on reactivation, and what it does with an unknown operation in an update.
- Everything chosen above is unconfirmed against a real Windows server; no capture exists (row `Desktop composition
  against a live server`, ignored stub `rdpedc::live_server_exchange`).
- The initial desktop mode and the effect of `COMPOSITION_OFF` on it.
- That a server never sends a Surface order with a `surfaceBpp` outside 1 to 32.
- The model holds metadata only: no pixel storage, no use of the drawing orders that target a surface, and nothing of the
  compositor of MS-RDPCR2.
