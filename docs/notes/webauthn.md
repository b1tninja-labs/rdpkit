# Notes: row `rdp.webauthn`

Sections of MS-RDPEWA (revision table: 3.0, pages dated 2026-03-30 and earlier) read through `openspecs_read`, and what was taken from each. No spec text is held here.

| Section | Status | Facts taken |
| --- | --- | --- |
| 2.1 | read | The channel is named `WebAuthN_Channel` (capital N). Reliable, messages complete and in order. This settles the open point in `ROADMAP.md`: the name is from the specification, not a blog. |
| 1.7 | read | Capability negotiation is by the client allowing the channel to be opened; there is no in-band version exchange. |
| 2.2.1 | read | Request is a CBOR map with text keys: `command`, `request`, `flags`, `rpId`, `authenticatorInfoLogoRequestType`, `hmacSecretSaltValues`, `thirdPartyPayment`, `clientDataJSON`, `remoteWebAuthn`, `filterHybridTransport`, `timeout`, `transactionid`, `webAuthNPara`. Command values 5, 6, 7, 8, 9, 12; `WebAuthn` payload starts with command byte 0x01 or 0x02; cancel carries a GUID; the `CTAPCLT_*` flag values. |
| 2.2.2 | read | Response is a 32-bit HRESULT then a body: CBOR map (`WebAuthn`), 4-byte little-endian Boolean (IUVPAA), nothing (cancel), 4-byte little-endian version (API version), CBOR array (credentials, authenticator list). |
| 2.2.2.1 | read | Keys of the `WebAuthn` response map (`deviceInfo`, `status`, `response`). Not modelled: the body stays opaque. |
| 4.1.1, 4.1.2, 4.2.1, 4.2.2, 4.3.1, 4.3.2 | read | Request hex dumps used as test vectors (IUVPAA, cancel byte-exact; see inconsistency 1 for API version). Response dumps shown only as hex values. |
| 4.4.1.2, 4.5.2 | read in part | Response dumps for make-credential and get-credential; used only to see how the HRESULT is shown. |
| 3.1.5 | read | "None": no sequencing rules beyond request then response. |
| 2.2.1.1, 2.2.1.2, 2.2.1.3, 2.2.2.1.1, 2.2.2.1.2, 2.2.2.2, 2.2.2.3 | not read | Inner maps (`webAuthNPara`, make-credential and get-assertion requests and responses, credential and authenticator lists). Left opaque. |
| 4.4.1.1, 4.4.2.x, 4.5.1, 4.6.x, 5 | not read | |

## Inconsistencies in the specification

1. Section 4.1.1 is titled `CTAPCBOR_RPC_COMMAND_API_VERSION` but its dump encodes `command` = 5 (`WebAuthn`); 2.2.1 gives 8. The IUVPAA dump (6) and cancel dump (7) agree with the table. The test decodes the 4.1.1 dump as command 5 and derives the API-version request by changing that byte to 8.
2. 2.2.1 names the key `transactionid`; every dump in section 4 spells it `transactionId`. Encode uses the dump spelling; decode accepts either case.
3. The response dumps in section 4 do not show a 4-byte HRESULT: 4.4.1.2 and 4.5.2 show `0x0000` (two bytes) before the CBOR, 4.3.2 shows `0x0000`, 4.1.2 shows `0x00000004` described as HRESULT 0 plus version 4, 4.2.2 shows `0x00000001`. 2.2.2 says 32 bits. The code follows 2.2.2; response test bytes are derived, not dumped.
4. 2.2.1 calls command 9 `CTAPCBOR_RPC_COMMAND_GET_CREDENTIAL` in the command table but `..._GET_CREDENTIALS` elsewhere (2.2.1 text, 2.2.2, section 4.5). The enum uses `GetCredential`. 2.2.2 also writes `IUVPA` for command 6.
5. 2.2.1 types the `flags` XOR as an unsigned integer without width; values fit 32 bits, which is what the code accepts.

## Unverified

- The byte order of the HRESULT. 2.2.2 says only "32-bit value"; the other 4-byte fields there are stated little-endian, so HRESULT is written little-endian.
- The byte layout of the cancel GUID and `transactionId` (raw 16 bytes in the dumps; no mixed-endian GUID handling is applied).
- Whether a request with an unlisted `command` value should get an error response; `respond` returns `Error::Unsupported` instead.

## E2 (review 2026-12-02): what each response dump shows, re-read on 2026-12-02

Each dump is a single hexadecimal literal written with a `0x` prefix, preceded by an unprintable glyph from the page extraction; the digits after `0x` are the octets as printed. 2.2.2 says the message is a 32-bit `hresult` followed by the body.

| Dump | Printed digits | Read as octets | Against a 4-octet HRESULT |
| --- | --- | --- | --- |
| 4.1.2 (API version) | `00000004` | `00 00 00 04` | Four octets only, yet the text calls the first 32 bits the HRESULT and adds version 4: no room for both. |
| 4.2.2 (IUVPAA) | `00000001` | `00 00 00 01` | Four octets only; 2.2.2 wants an HRESULT plus a 4-octet Boolean. |
| 4.3.2 (cancel) | `0000` | `00 00` | Two octets; 2.2.2 wants four. |
| 4.4.1.2 (make credential) | `0000` then `A36A6465...` | `00 00` then a CBOR map of 3 | Two octets before a valid CBOR map. |
| 4.5.2 (get credentials) | `0000` then `81AA0004...` | `00 00` then a CBOR array of 1 | Two octets before a valid CBOR array. |

What can be said: in the CBOR dumps read here (4.4.1.2 and 4.5.2; the review counts three) the CBOR starts at octet 2, not 4. The short dumps fit a 2-octet zero prefix only if the version and the Boolean are 2-octet values, which 2.2.2 contradicts, or if the dumps are abbreviated. The byte order of the HRESULT cannot be read from any dump, because every printed HRESULT is zero.

Decision: wire behaviour is unchanged. `Response::decode` reads four octets of HRESULT as 2.2.2 says. No `Response::decode_lenient` is offered, because no justified rule exists: a rule that treats a leading `00 00` followed by a CBOR initial byte as a 2-octet HRESULT also fits a genuine 4-octet HRESULT of `00 00 A3 xx` (a failure code when read little-endian), so the two readings cannot be told apart from the bytes alone. The item stays open until a trace from a real peer shows which form it sends.

## Decision (2026-12-03): width, byte order, leniency

Re-read through `openspecs_read` (`MS-RDPEWA` 2.2.2 and 4.4.1.2). 2.2.2: the message is "a 32-bit value followed by bytes", `hresult` is "A 32-bit HRESULT"; little-endian is stated only for the Boolean and the API version. 4.4.1.2 prints `0x0000` then `A36A...` and calls it "the HRESULT and the CBOR map".

- Width: four octets, because the normative text says 32 bits; the three CBOR dumps (4.4.1.2, 4.4.2.2, 4.5.2) show two, and the short dumps 4.1.2 and 4.2.2 (four printed octets for an HRESULT plus a 4-octet body) cannot be right under either reading. Text wins over example.
- Byte order: little-endian by analogy with the adjacent fields; no dump can show it (every printed HRESULT is zero). Unverified.
- Encode and `Response::decode` are strict (4 octets, little-endian). `Response::decode_dump_shape` is a separate opt-in: `00 00` followed by exactly one complete CBOR map or array reads as HRESULT 0. It is not used by `respond` or `decode`, because `00 00 xx yy` plus CBOR is also a legal four-octet HRESULT, so a default-lenient decoder could misread a real failure. Use it only after the strict reading fails to parse, against a peer known to send the dump shape.
- Tests: `hresult_is_four_octets_little_endian_on_encode`, `strict_decode_reads_four_octets_even_for_the_dump_shape`, `dump_shape_decoder_is_lenient_only_when_asked`; they fail if encode changes width or byte order or strict decode starts accepting the dump shape. Bodies are derived, not the dumps.

## Left out

- CTAP2 and U2F themselves, the inner maps, the HRESULT catalogue, and the dynamic channel framing (the `dvc` module).
- Floating point, tags and indefinite lengths in CBOR; the spec's maps use none of them in the sections read.

## Figures pass (2026-12-02): nothing changed

Where looked: `openspecs_read` still serves the old pages, so the pinned PDF `[MS-RDPEWA].pdf` (v20260330, member of `D:\reference\msos\zips\windows.zip`) was read with `pdftotext -layout`. The PDF holds no raster figures at all (0 images in 41 pages); its "bit diagrams" are the same text tables. 2.2.2 reads exactly as above: "a 32-bit value followed by bytes", `hresult` "A 32-bit HRESULT", the Boolean and API version "in little endian format", no statement of the HRESULT byte order. The examples read identically: 4.1.2 and 4.2.2 print `0x00000004` and `0x00000001` with the text "0x00000000 as first 32 bits" and version 4; 4.3.2 prints `0x0000`; 4.4.1.2, 4.4.2.2 and 4.5.2 print `0x0000` followed by the CBOR. Three CBOR dumps therefore still show a two-octet prefix and the HRESULT width and byte order stay undecided; wire behaviour is unchanged. GUID: 2.2.1 says only "a GUID" for `transactionid`, `cancellationId` and the cancel `request`; the 4.3.1 value is `7FDFBDDF` then twelve zero octets, with no statement of field order, so no mixed-endian handling is applied (a layout cannot be inferred from a value whose last twelve octets are zero). No structure beyond those in 2.2.1 and 2.2.2 appears in a figure. All items above remain open.

## Forwarding seam (`webauthn_forward`)

`ForwardAuthenticator` implements `Authenticator` by passing the command and the request's `request` byte string to a caller-supplied `HostWebAuthn::send(command, bytes) -> Reply` and returning the host's HRESULT and body unchanged. The `Command`/`Reply` types of the codec are reused. No transport and no real host call are in the crate; the tests use a fake host.

Assumptions, all UNVERIFIED:

- UNVERIFIED: the HRESULT is four octets, little-endian, as already decided above; a host adapter that holds a native `HRESULT` must convert it to the same `u32`.
- UNVERIFIED: the cancel GUID is passed as the raw 16 octets of the `request` byte string, in the order they sit on the wire; no mixed-endian GUID conversion is applied, so a host adapter that needs a Windows `GUID` structure must decide the field order itself.
- UNVERIFIED: whether a real host accepts the `WebAuthn` payload (command byte 0x01 or 0x02 then the CBOR map) in exactly this form; nothing here has talked to a host.
- The size checks of `respond` for API version, IUVPAA and cancel apply to the host's reply as they do to any authenticator.
