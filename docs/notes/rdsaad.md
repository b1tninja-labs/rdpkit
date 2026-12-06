# Notes: rows `RDS AAD Auth ...` (`src/rdsaad.rs`)

Read through `openspecs_read` and `rfc_read` on 2026-12-04; no specification text is held here. No third-party
dependency: the JSON reader and writer and base64url are in the module, sized for exactly these messages. TLS is the
separate native `tlskit` project.

## What was read

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-RDPBCGR 2.2.18 | no text | Parent page; its three children carry it |
| MS-RDPBCGR 2.2.18.1 | read | Server Nonce PDU: UTF-8 JSON `{"ts_nonce":"<nonce_value>"}`, opaque string |
| MS-RDPBCGR 2.2.18.2 | read | Authentication Request PDU: UTF-8 JSON `{"rdp_assertion":"<rdp_assertion_value>"}` |
| MS-RDPBCGR 2.2.18.2.1 | read | The RDP Assertion: a JWT in a JWS compact serialization, `<header>.<payload>.<signature>`; header has `alg` (SHOULD be `RS256`) and `kid` (any string); payload members `ts`, `at`, `u`, `nonce`, `cnf.jwk`, `client_claims` (holding `aad_nonce`); signature SHOULD be RSASSA-PKCS1-v1_5 over SHA-256 of `header.payload` |
| MS-RDPBCGR 2.2.18.3 | read | Authentication Result PDU: UTF-8 JSON `{"authentication_result":"<error_code>"}`, a 32-bit HRESULT; the nine named values |
| MS-RDPBCGR 5.4.5.4.1 | read | Nine-step sequence: negotiate `PROTOCOL_RDSAAD` (0x10), generate a 2048-bit RSA PoP key, get the RDP Access Token and an AAD nonce, TLS handshake, Server Nonce PDU, Authentication Request, validation, Authentication Result |
| MS-RDPBCGR 4.11.1, 4.11.3, 4.11.4 | read | CloudAP call for the server nonce (server side); the AAD nonce is `POST grant_type=srv_challenge` to the token endpoint; the access token comes from the OAuth 2.0 authorization code flow with `req_cnf` carrying the PoP key thumbprint, scope `ms-device-service://termsrv.wvd.microsoft.com/{id,name}/<...>/user_impersonation` |
| MS-RDPBCGR 4.11, 4.11.2 (client of the CloudAP sample) | 4.11 read, 4.11.2 not read | Server-side sample code, not needed for the client |
| RFC 7515 section 2, A.1.1 | read | base64url is RFC 4648 section 5 with trailing `=` omitted; the signing input; the A.1.1 header, signature octets and their encodings are the test vectors |
| RFC 7518 (RS256), RFC 7517 (JWK), RFC 7638, RFC 8259 | not read | Cited by the specification; the module does not build a JWK or a thumbprint |

## What is implemented

`ServerNonce`, `AuthRequest`, `AuthResult` (JSON encode and decode with a bounded reader: escapes and surrogate pairs,
unknown members skipped, nesting limited, an unfinished object reported as `Truncated`), `AssertionInputs` (header,
payload, signing input), `assemble_assertion`, `base64url_encode` and `base64url_decode`, and `Client` (states
`AwaitServerNonce`, `AwaitAssertion`, `AwaitResult`, `Authenticated`, `Rejected`, `Failed`). The client holds an
unfinished message until it completes and bounds the buffer at 64 KiB.

## The hand-off to the caller

Everything with a key, a network or a clock is the caller's:

1. Generate the 2048-bit RSA key; keep the private half.
2. Acquire the RDP Access Token from Azure AD with the key (4.11.4) and an AAD Nonce (4.11.3). These are HTTPS
   requests to the Azure AD authority.
3. Run TLS (`tlskit`); feed the plaintext to `Client::feed`; take `Event::ServerNonce`.
4. Fill `AssertionInputs` (timestamp from the caller's clock, the token, the resource URI used for the token's scope,
   both nonces, the public JWK as one JSON object, `kid`, `alg`), sign `signing_input()` with RSASSA-PKCS1-v1_5 and
   SHA-256, call `assemble_assertion`, pass the result to `Client::send_assertion` and write the octets.
5. Feed the result; act on `Event::Authenticated` or `Event::Rejected`.

`Session` does not select `PROTOCOL_RDSAAD` (an `[open]` row).

## Chosen readings (unverified)

- `ts` is written as a quoted decimal string (the layout shows it quoted); `client_claims` is a JSON string whose
  content is the text `{"aad_nonce":"..."}`, escaped as JSON requires. The layout prints it unescaped, which is not
  valid JSON as a member value.
- `authentication_result` is written as a signed decimal string, and read as a number or a string, decimal signed or
  unsigned within 32 bits, or `0x` hexadecimal. The layout shows a quoted `<error_code>` and says "32-bit integer".
- Messages are one JSON object each with nothing between them; the client finds the end of the object itself, so
  a message split across TLS records is held until whole and several messages in one record are separated.
- Input that arrives after the nonce and before the caller sends the request is a protocol error (the server waits for
  the request).
- The JWK is embedded verbatim after checking it is one JSON object.

## Open

- A real server and tenant (row `RDS AAD Auth against a real server and tenant ...`).
- `Session` wiring.
- No JWK, thumbprint or `req_cnf` builder: they belong to the token acquisition, which is the caller's.

## `PROTOCOL_RDSAAD` in the `Session` (2026-12-04)

Read through `openspecs_read` on 2026-12-04: MS-RDPBCGR 5.4.5.4.1 (steps 1 to 9: negotiate with `PROTOCOL_RDSAAD` 0x10, the
client generates the key and acquires the token and the AAD nonce, TLS handshake, the server's Server Nonce PDU, the client's
Authentication Request, the Authentication Result). Figure 18 is an image and was not read. A new section; the earlier text
(which said the session did not select the protocol) is superseded by it.

- `Session::enable_rds_aad()` adds `PROTOCOL_RDSAAD` to the Connection Request as `enable_rdstls` does (see `rdstls.md`).
- Steps 2 to 4 (key, token, AAD nonce) are the caller's and come before the TLS handshake; the session has nothing to order,
  it only refuses to proceed past the TLS step without having been enabled (`Invalid("RDS AAD Auth not enabled")`).
- After `security_upgrade_done` the session is in `State::AwaitRdsaad`. The server's Server Nonce PDU, in any split, becomes
  `Event::RdsAadServerNonce(ServerNonce)`; the caller builds and signs the assertion
  (`AssertionInputs`, `assemble_assertion`) and passes it to `provide_rds_aad_assertion`, which queues the request octets for
  `poll_transmit` (no TPKT; inside the TLS stream). It is `Invalid` before the nonce, in another state and a second time.
- `S_OK`: `Event::RdsAadAuthenticated`, the client is dropped and the Connect Initial is sent. Any other `HRESULT`:
  `Event::RdsAadRejected(code)` and a failed session. The access token and the assertion never reach the session's `Debug`
  (it holds neither: the assertion passes straight into the client's encoder).

Tests: `tests/session_auth.rs`. Live behaviour stays the open row `RDS AAD Auth against a real server and tenant`.

## Hostile input where the text is silent (2026-12-05)

(`tests/rdsaad.rs`, row `RDS AAD Auth hostile input where the text is silent`.) The messages are JSON with no length
prefix, so a lie is a prefix, a bad token or a message that never ends.

- Every strict prefix of every message (the Server Nonce, the request, the result in string and number form, a message
  with escapes and unknown members) is `Truncated`, and fed one octet at a time the client reports nothing before the last
  octet.
- **One decoder changed.** `authentication_result` was parsed by the standard integer parsers after a `-` or `0x`, which
  accept a second sign and a leading plus: `{"authentication_result":"--5"}` decoded as the code 5, `"+5"` and `"0x+5"` as
  5. A code is now one optional minus and decimal digits, or `0x` and hexadecimal digits, and nothing else; a stacked or
  leading plus, an exponent, a fraction, white space and an out-of-range value are refused. The forms the code is accepted
  in (a JSON number or a string, decimal signed or unsigned, hexadecimal) are unchanged and still a reading of a text that
  gives none.
- Refused: bad or short escapes, a lone or reversed surrogate, control characters, bad UTF-8, a byte order mark, a
  misplaced comma, trailing members and octets, a wrong or missing member type or name (the match is exact and
  case-sensitive), `tru` and `nul`. Unknown members of any shape and white space around the object are skipped. A duplicate
  member: **the first is used** (pinned, not specified).
- A string, an array or a nesting that never closes, or a run of white space, ends the client at the buffer limit
  (`TooLong`) or the depth limit; corrupted copies and random strings of the reader's own alphabet never panic, and a
  corrupted message never decodes to the original.

Mutations tried and caught: the digit check removed in each of the three forms. One survivor, equivalent: the check that a
number at the very end of the buffer is unfinished (the missing closing brace gives `Truncated` anyway).
