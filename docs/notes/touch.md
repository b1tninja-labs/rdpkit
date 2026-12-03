# Notes: row `rdp.touch`

Sections of MS-RDPEI read through `openspecs_read` (Learn pages; the revision table was not read), and what was taken from each. No specification text is held here. This file is a hand-off for whoever updates `docs/sources.md` and `ROADMAP.md`; neither was edited.

| Section | Status | Facts taken |
| --- | --- | --- |
| 2.1 | read | Dynamic channel name is `Microsoft::Windows::RDS::Input`, a null-terminated ANSI string. The client SHOULD NOT open it without a touch digitizer. |
| 2.2 | read | Multi-byte fields are little-endian unless stated; the variable-length integers state their own layout. |
| 2.2.2.1 to 2.2.2.5 | read | The five variable-length integers: length code in the top 1, 1, 2, 2 and 3 bits of the first byte, then a sign bit (signed forms only), then the value most significant bits first. Ranges 0..0x7FFF, ±0x3FFF, 0..0x3FFFFFFF, ±0x1FFFFFFF, 0..0x1FFFFFFFFFFFFFFF. The worked example in each section is a test vector. |
| 2.2.2.6 | read | Header: `eventId` u16, `pduLength` u32 including the 6 header bytes; event ids 1, 2, 3, 4, 5, 6, 8 (7 is unassigned). |
| 2.2.3.1 | read | SC_READY: `protocolVersion` (V100, V101, V200, V300 values) and optional `supportedFeatures` (SHOULD be present for V300; one flag, multi-pen). |
| 2.2.3.2 | read | CS_READY: `flags` (three bits), `protocolVersion`, `maxTouchContacts` u16. |
| 2.2.3.3, 2.2.3.3.1, 2.2.3.3.1.1 | read | Touch event, frame and contact; field order, optional-field flags, `contactFlags` allowed combinations, orientation 0..359, pressure 0..1024. |
| 2.2.3.4, 2.2.3.5, 2.2.3.6 | read | Suspend and resume (header only), dismiss hovering contact (header and `contactId` u8). |
| 2.2.3.7, 2.2.3.7.1, 2.2.3.7.1.1 | read | Pen event, frame and contact; five optional fields, `penFlags`, pressure, rotation 0..359, tilt -90..90. Present in this revision. |
| 3.1.5.1 | read | `pduLength` must be consistent with the data read, otherwise the message SHOULD be ignored (the codec refuses it). |
| 3.2.5.1, 3.2.5.3, 3.2.5.7, 3.3.5.1, 3.3.5.2 | read | Sequencing hints: SC_READY then CS_READY; V200 or later enables pen; a contact that breaks the state machine cancels the transaction. Not implemented (stateless codec). |
| 3.1.1.1 | read | Text, and Figure 2 read from the pinned PDF image (see the section below). Implemented as `ContactTracker`. |
| 1.7 | read | "None": no capability negotiation beyond the ready PDUs. |
| 4.1 to 4.1.4 | read | Contact geometry illustrations with symbolic values (Tx, Ty, R1..R4); there are no byte dumps, so no PDU in the specification has a vector. |
| 3.1.x timers and events, 3.2.5.2, 3.2.5.4 to 3.2.5.6, 3.3.1 to 3.3.5.x (other), 5, 6 | not read | |

## Decisions

- Decoding refuses: `pduLength` different from the buffer, bytes left after the last structure, a `contactFlags` value outside the eight allowed combinations, orientation or rotation above 359, pressure above 1024, tilt outside -90..90, unknown `fieldsPresent` bits (the rest could not be parsed), SC_READY not 10 or 14 bytes, an unknown `eventId` (`Unsupported`).
- Counts: a `frameCount` or `contactCount` is checked against the bytes left (2 per frame, 5 per contact minimum) before `Vec::with_capacity`.
- Integers decode leniently about width (a value in a longer form than needed, negative zero) because the specification does not forbid them; encoding always writes the shortest form.
- Unknown `protocolVersion` values, unknown `CS_READY` flag bits and unknown `penFlags` bits are kept, not refused.
- The first frame's `frameOffset` "MUST be zero" is not enforced (see inconsistency 3).
- The codec stays stateless. The contact lifetime is an opt-in validator, `touch::ContactTracker` (below). No timestamp semantics, no suspend tracking.

## 3.1.1.1 Figure 2, read from the figure (2026-12-02)

Where it was found: the Learn page and `openspecs_read` (and `sections.sqlite`, `pages/MS-RDPEI/3.1.1.1.json`) still return only the placeholder `[image: Lifetime of a touch or pen contact]`; the running MCP server was not re-synced. The figure is a raster image inside the pinned PDF `[MS-RDPEI].pdf` (member of `D:\reference\msos\zips\windows.zip`, page 25, extracted with `pypdf` into the scratchpad and looked at). Its edge labels are the flag names; text of 3.1.1.1 adds only the two prose rules (active contacts, no position change on the way down from engaged).

Edges as labelled (state, flags, next state):

| From | Flags | To |
| --- | --- | --- |
| out of range | UPDATE, INRANGE | hovering |
| out of range | DOWN, INRANGE, INCONTACT | engaged |
| hovering | UPDATE, INRANGE | hovering |
| hovering | DOWN, INRANGE, INCONTACT | engaged |
| hovering | UPDATE | out of range |
| hovering | UPDATE, CANCELED | out of range |
| engaged | UPDATE, INRANGE, INCONTACT | engaged |
| engaged | UP, INRANGE | hovering |
| engaged | UP | out of range |
| engaged | UP, CANCELED | out of range |

Implemented as `touch::contact_transition` (pure) and `touch::ContactTracker` (per-id state, all-or-nothing frames for touch and pen, the position rule). Tests: `contact_state_machine` (all 64 flag values in all three states against the table above), `contact_tracker_refusals_and_position_rule`, `contact_tracker_frames_are_all_or_nothing_and_pen_shares_the_diagram`.

Reading choices the figure leaves open (kept visible): a contact id never seen is out of range; there is no edge from out of range on UP or a plain UPDATE, so those are refused; the figure has no self-loop for engaged on anything but `UPDATE | INRANGE | INCONTACT`; the pen shares the diagram because 3.1.1.1 speaks of "a touch or pen transaction"; the tracker does not model the receiver's reaction to a violation (cancelling the transaction, 3.2.5.x and 3.3.5.x) or `DISMISS_HOVERING_TOUCH_CONTACT` (not read closely enough to say what it does to the state).

## Inconsistencies and oddities in the specification

1. 2.2.3.7.1.1 types `rotation` as a TWO_BYTE_UNSIGNED_INTEGER but states its range as `0x00000000` to `0x00000167`, a 32-bit way of writing 0..359. The code uses the two-byte form.
2. 2.2.2.6 lists no `EVENTID` 7; the numbering goes 6 then 8. The code treats 7 as unknown.
3. 2.2.3.3.1 says that "if this is the first frame being transmitted" `frameOffset` MUST be zero. It does not say whether that means the first frame of each PDU or of the whole session, so the codec does not enforce it.
4. 2.2.3.1 says `supportedFeatures` SHOULD be present for V300 but the layout makes it optional for every version; the codec accepts a 10-byte or 14-byte PDU for any version.
5. 2.2.3.3.1.1: the contact rectangle fields are named "exclusive rectangle" bounds relative to the contact point; no ordering of left/right, top/bottom is stated, so none is checked.
6. 2.2.3.2 mentions "RPDINPUT_PROTOCOL_V300" (typo) in 2.2.3.1.
7. Section 4 has no wire dumps. The tests' PDU vectors are derived.

## Unverified

- Nothing of the contact state diagram: resolved by reading the figure. Still open: what a receiver does after a violation, and the effect of `DISMISS_HOVERING_TOUCH_CONTACT` on the tracked state.
- Whether a receiver should tolerate the forbidden `contactFlags` combinations; the codec refuses them, following "MUST NOT contain any other combination".
- That `maxTouchContacts` of zero or `deviceId` above 3 are acceptable (no range stated in what was read).

## Suggested ROADMAP rows (grammar `Status | Obligation | Anchor | Test`)

```
| [ok] | Input channel name and PDU header (MS-RDPEI 2.1, 2.2.2.6) | MS-RDPEI 2.2.2.6 | tests/touch.rs::derived_pdu_vectors_encode_and_decode_byte_exact |
| [ok] | Variable-length integers, spec examples and width boundaries (MS-RDPEI 2.2.2.1 to 2.2.2.5) | MS-RDPEI 2.2.2.1 | tests/touch.rs::integer_examples_of_sections_2_2_2_1_to_2_2_2_5 |
| [ok] | SC_READY and CS_READY (MS-RDPEI 2.2.3.1, 2.2.3.2) | MS-RDPEI 2.2.3.1 | tests/touch.rs::derived_pdu_vectors_encode_and_decode_byte_exact |
| [ok] | Touch event, frame, contact and optional fields (MS-RDPEI 2.2.3.3) | MS-RDPEI 2.2.3.3.1.1 | tests/touch.rs::extremes_and_empty_frames_round_trip |
| [ok] | Suspend, resume and dismiss hovering contact (MS-RDPEI 2.2.3.4 to 2.2.3.6) | MS-RDPEI 2.2.3.4 | tests/touch.rs::derived_pdu_vectors_encode_and_decode_byte_exact |
| [ok] | Pen event, frame and contact (MS-RDPEI 2.2.3.7) | MS-RDPEI 2.2.3.7.1.1 | tests/touch.rs::derived_pdu_vectors_encode_and_decode_byte_exact |
| [ok] | Malformed input is refused without panic or unbounded allocation (MS-RDPEI 3.1.5.1) | MS-RDPEI 3.1.5.1 | tests/touch.rs::counts_larger_than_the_data_are_refused |
| [ok] | Contact state machine across frames (MS-RDPEI 3.1.1.1, Figure 2) | MS-RDPEI 3.1.1.1 | tests/touch.rs::contact_state_machine |
```

`docs/sources.md`: add MS-RDPEI sections 2.1, 2.2, 2.2.2.1 to 2.2.2.6, 2.2.3.1 to 2.2.3.7.1.1, 3.1.5.1, 3.2.5.1, 3.2.5.3, 3.2.5.7, 3.3.5.1, 3.3.5.2, 4.1 as read through `openspecs`. `docs/layout.md` and `src/lib.rs`: module `touch` belongs with the channels.
