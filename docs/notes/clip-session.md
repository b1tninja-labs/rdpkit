# Notes: clipboard session (`clip_session`)

Read through `openspecs_read` on 2026-12-03 (3.1.1.1, 3.1.5.4.1, 3.1.5.4.5, 2.2.5.2.3, 2.2.5.2.3.1 and 2.2.2.1.1.1 added the same day); no specification text is held here. The PDU layouts are in `clip.md`.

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
| 3.1.5.4.5 | Size or range requests; a range MUST be within the file size. The size comes from the File List (2.2.5.2.3.1: `fileSizeHigh` and `fileSizeLow` are valid only with `FD_FILESIZE`) or from a `FILECONTENTS_SIZE` answer; knowing it is "a prerequisite" to a range request |
| 3.1.1.1 | The Clipboard Format ID Map translates local to remote ids and is cleared and initialized whenever a Format List is processed (3.1.5.2.2) |
| 3.1.5.4.1 | A Format Data Request for Palette MUST carry 9 and for Metafile 3; for a File List the map is applied to the local id of the name "FileGroupDescriptorW"; every other format goes through the map |
| 2.2.2.1.1.1 | `CB_FILECLIP_NO_FILE_PATHS`: any description of files MUST NOT include the source path of the files |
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

## Format ID Map, file sizes and file paths (this crate's reading)

- **The map is computed, not stored.** `ClipSession::remote_id_for` reads the names of this end's last Format List and of the peer's last accepted one, so it is "cleared and initialized" by each Format List in either direction (the text names only the processing of one, 3.1.5.2.2). Ids 3 and 9 are returned as they are whatever name either end gave them. A named local format maps to the peer format of the same name (exact, case-sensitive compare: the text does not say how names are compared, **unverified**). An unnamed local format maps to the same id, which is how the predefined formats (13 and so on) are carried; the text read does not state this, **unverified**. `request_mapped` and `request_file_list` then go through `request_data`, so the peer must have offered the format.
- **The File List.** The peer's format named `FileGroupDescriptorW` is the file list. A Format Data Response to a request for that id is decoded with `FileList::decode` and handed up as `Event::FileList` instead of `Event::Data`; a body that does not decode is `ClipError::Codec` and the request is consumed. The id is fixed at request time, so a Format List that arrives in between does not change how the answer is read.
- **Range bounds.** `request_file_contents` refuses a range whose end (`offset + length`, overflow counted as beyond) is past the size, with `ClipError::Invalid`, and an index the File List does not hold with `NotAvailable`. The size is the File List's when `FD_FILESIZE` is set on the descriptor, else one learned from an answered size request for that index; a file with no known size is not bounded (the text calls the size a prerequisite but states no refusal, so this crate does not refuse). A request carrying `clipDataId` refers to the list as it was when locked, which is not kept, so it is not checked. A new remote Format List drops all learned sizes. A range request received from the peer is not checked: this end's sizes are the caller's.
- **No file paths.** The flag counts as in effect when either end advertised it (the text says only that descriptions MUST NOT include the source path, and does not say whose flag governs, **unverified**). The text does not define "source path" either: this crate cuts a name that starts with a drive (`C:`), a UNC prefix or a separator down to its last component and keeps a relative name, because a relative name is how a directory's children could be described (**unverified**; not in the text read). The session sends no descriptors itself, so the flag is applied only to names it hands up. Names stay untrusted either way and are never interpreted as paths.

## Not modelled (rows in `ROADMAP.md`, `#[ignore]` stubs)

- The metafile and palette payload encodings: payloads stay opaque, and `PackedMetafile::decode` and `decode_palette` remain explicit steps for the caller. Only the file list is decoded by the session.
- Range checks for a request that carries `clipDataId`, and for requests received from the peer (see above).
