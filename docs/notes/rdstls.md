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

## `PROTOCOL_RDSTLS` in the `Session` (2026-12-04)

Read through `openspecs_read` on 2026-12-04: MS-RDPBCGR 5.4.5.3.1 again (RDSTLS only in the negotiation-based approach; the three
PDUs are carried inside the TLS stream; afterwards ordinary RDP traffic follows inside it). The figure 16 is an image and was not
read; the order below is the numbered list of the text. This replaces "Session wiring" in the Open list above.

- `Session::enable_rdstls(Credential)` adds `PROTOCOL_RDSTLS` (0x04) to the `requestedProtocols` of the Connection Request while
  that request is still queued (the `RDP_NEG_REQ` is created with no flags when the request had none), re-encodes it, and keeps
  the credential inside an `rdstls::Client`. After the Connection Request is out it only succeeds when the bit is already in it.
- The Connection Confirm is handled as for any enhanced protocol: a single bit the client requested is the selected protocol
  (`SecurityPolicy::require_requested_protocol` decides whether an unrequested one is refused), `State::AwaitSecurityUpgrade`.
- The caller runs TLS and calls `security_upgrade_done`. With RDSTLS selected the session enters `State::AwaitRdstls` (and
  `Invalid("RDSTLS credential not set")` if `enable_rdstls` was never called). It sends nothing: the server speaks first.
- `feed` in `AwaitRdstls` takes the TLS plaintext, in any split, into the client; the client's answer is queued for
  `poll_transmit` as it is (no TPKT: it travels inside the TLS stream, like the four octets of the Early User Authorization
  Result travel the other way). On success `Event::RdstlsAuthenticated` is queued, the client is dropped (with its credential)
  and the Connect Initial is sent, so the Basic Settings Exchange follows RDSTLS as 5.4.5.3.1 orders it; octets that followed the
  response in the same read go to the ordinary receive path. A non-zero `ResultCode` queues `Event::RdstlsRejected(code)` and
  fails the session (the text says the client SHOULD drop the connection); a PDU that does not decode fails it too.
- The secure channel stays the caller's. The certificate comparison is the next section.

Tests: `tests/session_auth.rs` (the crate's own PDU encoders play the server), `tests/x224.rs` (the bits in the negotiation).
Mutation checks: sending the Connect Initial at `security_upgrade_done` instead of entering `AwaitRdstls` fails four of them;
dropping the bit from the re-encoded request fails the RDS AAD ones and the selection one.

## The certificate check (2026-12-04)

Read through `openspecs_read` on 2026-12-04: MS-RDPBCGR 5.4.5.3.1 ("the X.509 certificate extracted from the
`TargetCertificate` field of the Server Redirection Packet MUST be identical to the certificate that the server presents
for authentication. If there is a mismatch, then the client SHOULD NOT continue the TLS handshake"), 2.2.13.1 (the
`TargetCertificate` field: "a Base64-encoded Target Certificate Container ... in Unicode format that encapsulates the X.509
certificate of the target server") and 2.2.13.1.2 (the container: an array of Certificate Meta Elements; "all elements
SHOULD be ignored, except for the element of type ELEMENT_TYPE_CERTIFICATE (32) and encoding ENCODING_TYPE_ASN1_DER (1)").
RFC 4648 section 4 was read for the Base64 alphabet and padding (Table 1; a full quantum is always completed with `=`).
Figure 16 is an image and was not read.

- `Session::set_rdstls_target_certificate(&[u8])` takes the `ServerRedirectionPacket::target_certificate` octets as they
  arrived (UTF-16LE text, the terminator optional), decodes the Base64 (private `base64_decode` in `session.rs`: whole
  quanta, the Table 1 alphabet, at most two `=` at the end, no whitespace, non-zero bits in the unused tail not refused),
  takes the container apart with `redirect::decode_certificate_container` and `redirect::certificate_der`, and keeps the
  DER. A text that is not that, a container with no DER certificate element, or a certificate that is empty or above
  `MAX_CERTIFICATE_DER` (64 KiB, not from a specification) is `Error::Invalid`; nothing is kept then.
- `Session::set_peer_certificate(&[u8])` takes the DER the caller's TLS layer saw (the session never sees the handshake).
  Both setters are allowed only before the security step is over (`AwaitConnectionConfirm` or `AwaitSecurityUpgrade`).
- `security_upgrade_done` with RDSTLS selected compares the two octet strings before entering `AwaitRdstls`. A difference is
  `Error::Invalid(session::RDSTLS_CERTIFICATE_MISMATCH)`; a target with no peer certificate is
  `Error::Invalid(session::RDSTLS_PEER_CERTIFICATE_MISSING)`, because a check that cannot run must not pass. Either queues
  `Event::RdstlsCertificateMismatch` and fails the session (the RDSTLS client never runs, nothing is sent, the caller drops
  the connection). With no target certificate set nothing is compared: a redirection packet without `TargetCertificate`
  gives the client nothing to compare, and the caller's own TLS validation then decides. `abort` drops both certificates.
- The comparison is of the DER octets. "Identical" is read as byte equality of the certificate; two encodings of one
  certificate are not equated, which errs on the side of refusing. UNVERIFIED: that a Windows server's TLS certificate is
  byte-identical to the container's element (no live peer); the `SHOULD NOT continue the TLS handshake` is honoured at the
  last point the session can act, `security_upgrade_done`, because the handshake itself is the caller's.

Tests (`tests/session_auth.rs`, containers built by hand from the field tables, "certificates" are short octet strings): same
certificate runs RDSTLS; no terminator and a two-character padding parse; a one-octet difference, a missing peer certificate
fail typed, with the event, the failed state and no RDSTLS request; no target compares nothing; the text checks (odd octets,
length, alphabet, three paddings, no DER element, truncated container, empty and oversize peer certificate, late calls).
Mutations, each caught: comparison reduced to length, a missing peer certificate passing, the whole check off, the element
encoding ignored, the padding not trimmed, the failure not entering `Failed`.

## Hostile input where the text is silent (2026-12-05)

No new reading of the text: these tests pin what the decoders already did against input a hostile server or a faulty
stream can produce (`tests/rdstls.rs`, row `RDSTLS hostile input where the text is silent`).

- Every strict prefix of every PDU is refused (`Truncated` for the fixed ones) and one octet more than the PDU is refused
  (`Invalid`), so a PDU cannot be completed by what follows it.
- Each 16-bit length of the password and cookie requests is set to a lie (one more, one fewer, 0xFFFF, 0x100 more) with the
  fields filled so that a misaligned read sees large lengths: always refused, never a different valid PDU.
- Every octet of the Capabilities PDU and of the first six octets of the Authentication Response is checked (a flipped
  bit is refused); the four octets of `ResultCode` carry any value and a corrupted one is a refusal, not a failure (the
  text lists eight codes and says nothing of the rest).
- The open fields (`RedirectionGuid`, `UserName`, `Domain`, `Password`: Unicode form, terminator, byte order) are opaque
  octets: odd lengths, lone surrogates and ASCII go out and come back as given; 65,535 octets fit, 65,536 is `TooLong`;
  empty fields are valid and encode as four zero lengths.
- The client fed a corrupted server stream one octet at a time, a corruption at every position: a bad Capabilities or
  response header fails it for good before anything is sent, a bad `ResultCode` is a refusal, and it never sends a second
  request.

Mutations tried and caught: the trailing-octet checks removed one by one, the length read masked to its low octet, the
`SessionID` masked. No decoder changed.
