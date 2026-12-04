# Notes: rows `RDSTLS ...` (`src/rdstls.rs`)

Read through `openspecs_read` on 2026-12-04; no specification text is held here, facts are listed by reference. Owner
direction of 2026-12-04: native first-party libraries, no third-party dependency. TLS is the separate native `tlskit`
project: this module takes and returns the octets that travel inside the TLS stream and never touches a socket, a
clock or a random source.

## What was read

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-RDPBCGR 2.2.17 | no text | The parent page has no text in the store; its four children carry it |
| MS-RDPBCGR 2.2.17.1 | read | Capabilities PDU: `Version`, `PduType`, `DataType`, `SupportedVersions`, each 2 octets and each MUST be 1 (`RDSTLS_VERSION_1`, `RDSTLS_TYPE_CAPABILITIES`, `RDSTLS_DATA_CAPABILITIES`) |
| MS-RDPBCGR 2.2.17.2 | read | Authentication Request with password credentials (`PduType` 2, `DataType` 1): `RedirectionGuidLength` and Base64 GUID in Unicode, `UserNameLength` and name including a terminator, `DomainLength` and domain including a terminator, `PasswordLength` and the encrypted password blob; all from the Server Redirection Packet |
| MS-RDPBCGR 2.2.17.3 | read | Authentication Request with auto-reconnect cookie (`DataType` 2): 4 octet `SessionID`, `AutoReconnectCookieLength`, the cookie of section 5.5 |
| MS-RDPBCGR 2.2.17.4 | read | Authentication Response (`PduType` 4, `DataType` 1): 4 octet `ResultCode`, the eight listed values (0, 0x5, 0x52e, 0x530, 0x532, 0x533, 0x773, 0x775) |
| MS-RDPBCGR 5.4.5.3, 5.4.5.3.1 | read | RDSTLS follows the TLS handshake of the negotiation-based approach; the server certificate MUST equal the `TargetCertificate` of the redirection packet or the client SHOULD NOT continue; capabilities, then request, then response; on failure the client SHOULD drop the connection; afterwards the TLS stream carries RDP |
| MS-RDPBCGR 1.3.8.1, 2.2.1.1.1, 2.2.1.2.1 (search snippets) | read in part | `PROTOCOL_RDSTLS` is 0x00000004; RDSTLS is primarily for server redirection |
| MS-RDPBCGR 5.5 (the cookie's generation), 2.2.13.1 (the redirection packet fields) | not read here | `redirect.md` records the redirection packet; the cookie is opaque to this module |

## What is implemented

`Capabilities`, `PasswordCreds`, `AutoReconnect`, `AuthRequest`, `AuthResponse` with `encode` and strict `decode`
(exactly one PDU, no trailing octets), and `Client`: the caller gives it a `Credential`, feeds decrypted octets in any
split, writes what `Output::send` returns, and acts on `Event`. It keeps octets after the response for the next layer
(`take_remaining`) and drops its copy of the credential once the request is built. Every credential type prints a
length or `<redacted>` in `Debug`.

## The hand-off to the caller

1. Parse the Server Redirection Packet (`redirect`), keep `TargetCertificate`, `RedirectionGuid`, `UserName`,
   `Domain` and `Password` as the octets of those fields.
2. Select `PROTOCOL_RDSTLS` in the X.224 negotiation, run the TLS handshake (`tlskit`), and compare the certificate the
   server presents with `TargetCertificate` before continuing.
3. Build `Client::new(Credential::Password(..))` (or the auto-reconnect form) and feed it the TLS plaintext.
4. On `Event::Authenticated`, hand `take_remaining()` and the stream to the connection driver. On `Event::Rejected`,
   drop the connection.

`Session` does not select `PROTOCOL_RDSTLS` today (`session.rs` knows only the CredSSP protocols); wiring it needs
certificate comparison and a TLS step the core does not own, so it is an `[open]` row, not an edit.

## Chosen readings (unverified)

- Byte order is little-endian. The tables do not say; every other MS-RDPBCGR PDU is.
- The octets of `RedirectionGuid`, `UserName`, `Domain` and `Password` are passed through unchanged from the
  redirection packet. The text asks for Unicode with a terminator on the wire and says each SHOULD come from the
  redirection packet; whether the redirection packet's fields already carry the terminator was not settled.
- `SupportedVersions` other than 1 is refused (the text says MUST be 1); a server advertising more is not modelled.
- The client does not look at `Version` negotiation beyond that, and treats any decode failure as final.
- Decode rejects trailing octets inside a PDU. The fixed-size PDUs are cut out of the stream by length, so a TLS
  record carrying the response plus the next layer's octets is handled.

## Open

- Live test against a Windows server after a redirection (row `RDSTLS against a Windows server ...`).
- `Session` wiring (row `RDSTLS in Session ...`).
