# Notes: clipboard session (`clip_session`)

Read through `openspecs_read` on 2026-12-03; no specification text is held here. The PDU layouts are in `clip.md`.

## What the text states

| Section (MS-RDPECLIP) | Fact used |
| --- | --- |
| 1.3.2.1 | Order: server Capabilities, server Monitor Ready, client Capabilities, client Temporary Directory, client Format List, server Format List Response |
| 3.3.5.1.1, 3.3.5.1.2 | Server MUST send Monitor Ready after its Capabilities; afterwards it MUST still be ready to receive the client's Capabilities and Temporary Directory (so those may follow, and a Format List is processable) |
| 3.2.5.1.2, 3.2.5.1.3 | Client SHOULD send Capabilities only if it received the server's, SHOULD send the Temporary Directory if needed, then MUST send a Format List; it SHOULD NOT claim a feature the server did not |
| 3.2.1.1 | Absent server Capabilities mean the 2.2.2.1 defaults (flags 0) |
| 3.1.5.1 | An unexpected `msgType` SHOULD be ignored; a `dataLen` mismatch SHOULD drop the connection |
| 3.1.5.2.1 | Short or long names follow the General set; Unicode names only with long names |
| 3.1.5.2.2 to 3.1.5.2.4 | A Format List MUST be answered with a Format List Response (OK or FAIL); after a FAIL response every later Format Data Request or File Contents Request MUST be answered with failure |
| 3.1.5.3.1, 3.1.5.3.3 | Lock after the initialization sequence, sender is the Local Clipboard Owner; Unlock only an id locked and not yet unlocked |
| 3.1.5.3.2, 3.1.5.3.4 | Locked File Stream data kept until Unlock; an Unlock with no stored id MUST be ignored |
| 3.1.5.4.3, 3.1.5.4.7 | A failure response has no data |
| 3.1.5.4.5 | Size or range requests; a range MUST be within the file size |
| 3.1.5.4.6 | A File Contents Request with `clipDataId` is served from the locked data; one that cannot be served gets a FAIL response |
| 3.1.4.1 | A local clipboard change MUST send a Format List |

## What is this crate's choice (not stated)

- **Pairing.** The specification never says how a response is matched. Format Data Responses carry no id, so they pair in request order (the only reading that can work); File Contents Responses pair by `streamId`; Format List Responses pair in order. A response with nothing to pair with is `ClipError::Unsolicited` and no data is surfaced. A response over its size cap is an error that still consumes its request (the peer answered it), so the next response pairs correctly.
- **Errors, not ignores.** 3.1.5.1 says ignore. The session returns `Err` and leaves state unchanged, so the caller can log and continue (the spec's reading) or drop. Exception stated by the text: an Unlock for an unknown id is silently ignored (3.1.5.3.4).
- **Legal orderings.** A client takes Capabilities only before Monitor Ready, once. A server takes Capabilities and Temporary Directory once each, and only before the first Format List (an earlier Format List fixes the name form). Receiving anything but Capabilities, Monitor Ready or Temporary Directory before Monitor Ready is an error for a client. A server is active as soon as it has sent Monitor Ready (`start`). A client that never got Capabilities sends none, and both ends stay at flags 0.
- **Format names.** Long names iff both advertised `CB_USE_LONG_FORMAT_NAMES`; otherwise short UTF-16 names, truncated to 15 units. The `Short` list is always sent without `CB_ASCII_NAMES`. Incoming short names are decoded leniently into `RemoteFormat::name`.
- **Remote list required.** `request_data`, `lock` and `request_file_contents` need a remote Format List the session accepted; `request_data` also needs the id in it. A refused or capped remote list clears the stored one.
- **Serving.** A Format Data Request for a format not in our last list, or any request after our list was refused, or with `serve_local_clipboard` off, is answered with failure by the session (`Event::Refused`). A request before we ever sent a list is an error. "After a refused list" uses only the answer to the newest list.
- **Lock ids.** A duplicate Lock id (sent or received) is an error. A request we send with a `clipDataId` must be one we locked; a request we receive with one we do not hold is failed by the session.
- **Answer order.** `respond_data` must answer the oldest pending request; `respond_file_*` answer any pending `streamId`. Oversize or malformed answers leave the request pending so the caller can answer with failure.
- **Caps.** All of `Policy` (formats, outstanding items per kind, locks, response sizes) is this crate's; the specification states no limit. A range response longer than `cbRequested` is `Invalid`.
- **No clock.** No timeout for a request the peer never answers; the caller owns that.
- **Redaction.** `ClipPdu`'s `Debug` was changed to print `data_len` instead of the octets for the three payload-bearing variants; `Payload` prints only a length; errors carry static text.

## Not modelled (rows in `ROADMAP.md`, `#[ignore]` stubs)

- The Clipboard Format ID Map and the fixed ids 3 and 9 (3.1.1.1, 3.1.5.4.1: not read in full).
- Range bounds against a file size learned from a file list (3.1.5.4.5).
- `CB_FILECLIP_NO_FILE_PATHS` applied to descriptors.
- Copy of the metafile, palette or file-list payload encodings: payloads stay opaque; `FileList::decode` and friends remain explicit steps for the caller.
