# Notes: the licensing server (`src/licensing_server.rs`, `tests/licensing_server.rs`)

Read on 2026-12-04 through `openspecs_read` (MS-RDPELE). No specification text is held here.

| Section | Status | Facts taken |
| --- | --- | --- |
| MS-RDPELE 3.1.5.1, 3.1.5.2, 3.1.5.3 | read | MAC and encrypt on send, decrypt and compare on receive; a mismatch MAY be answered `ERR_INVALID_MAC` / `ST_TOTAL_ABORT`; error alerts use `ERROR_ALERT`; the four state transitions (`ST_RESET_PHASE_TO_START` and `ST_RESEND_LAST_MESSAGE` are left out of the diagrams) |
| 3.1.5.3.2 (Figure 6, the server state diagram) | image, not read | The states come from the text of 3.2.1.11 |
| 3.2.1.1 to 3.2.1.7, 3.2.1.10, 3.2.1.11 | read | Server random, product information, certificate, key exchange list, scope list, platform challenge, licence, keys, the four server states |
| 3.2.2, 3.2.3 | read | No timers; the state starts at "Server Licensing Begin" |
| 3.2.5.1 to 3.2.5.9 | read | License Request; the New License Request and License Information processing; Platform Challenge; the six cases of the Platform Challenge Response; Upgrade and New License; out-of-sequence (`ERR_INVALID_CLIENT`, `ST_TOTAL_ABORT`); invalid MAC |
| 5.1.1, 5.1.1.1, 5.1.1.2, 5.1.2, 5.1.3, 5.1.4, 5.1.5 | read | Randoms and premaster secret; the key schedule (`SaltedHash`, master secret, session key blob, MAC salt key, `FinalHash`); RC4; the MAC formula with `pad1` x40 and `pad2` x48 |
| 2.2.2.1 to 2.2.2.8, 2.2.2.1.1, 2.2.2.5.1, 2.2.2.6.1 | read | Layouts and the `MACData` of each message |
| 1.3.3.1, 1.3.3.2 (Figures 3, 4) | images, not read | The flows are taken from 3.2.5 |
| MS-RDPBCGR 5.3.1, 5.3.4 (RSA with the server key) | not read here | The premaster decryption follows what `security.rs` already does for the client random |
| 2.2.1.4 (server certificate), 2.2.2.9 (licence X.509 extensions) | not read | The certificate and the licence are opaque octets the caller supplies or the store produces |

## What is built

`LicensingServer<S: LicenseStore>` (state machine: Begin, Process Licensing, Completed, Aborted), `LicensingKeys` (derivation, MAC,
RC4), `LicenseStore` (check, issue, upgrade, cache, grace period) and `LicensingConfig`. The caller supplies every random value
(server random, platform challenge), the certificate octets and the private key; there is no clock and no RNG.

## Readings (all unverified against a live client)

- Every RC4 call (5.1.3, 5.1.4) restarts from the key, one blob each. The text writes `RC4(key, data)` as a function; it does not
  say the cipher state carries from one blob to the next.
- The MAC of the Platform Challenge Response (2.2.2.5) is over the decrypted response data followed by the decrypted hardware
  identification, as one string (the text says "over the Platform Challenge Response Data and decrypted Client Hardware
  Identification"). The challenge MAC is over the plaintext challenge, the New and Upgrade License MAC over the plaintext
  `NEW_LICENSE_INFO`, the License Information MAC over the plaintext hardware id.
- 3.2.5.2 says the New License Request path decrypts an `EncryptedHWID` "of 2.2.2.3"; 2.2.2.2 has no such field, so the server
  takes the hardware id from the Platform Challenge Response only, where it is carried.
- The premaster ciphertext is read as a little-endian integer with trailing zeros dropped (padding of 8 octets or none), the
  plaintext as 48 octets then zeros. The server's private operation is `security::RsaPrivateKey::private_op`.
- The challenge blob type is `BB_ENCRYPTED_DATA_BLOB`; `ConnectFlags` is zero (the text says reserved, the 4.4 dump has 0xFFFFFFFF
  and an ignored blob type). Footnote 12 of 2.2.2.4 was not read.
- The echoed challenge in the response MUST equal the one sent: 2.2.2.5.1 says the field "contains" it, 3.2.5.5 does not say the
  server compares. `LicensingConfig::verify_challenge` (default true) turns the comparison off. `wVersion` must be 0x0100 (a MUST).
- A client alert with `ST_RESET_PHASE_TO_START` returns the server to Begin and sends nothing (the caller calls `start()` again);
  `ST_RESEND_LAST_MESSAGE` resends the last message sent; `ST_NO_TRANSITION` is ignored; anything else is unrecognized
  (`ERR_INVALID_CLIENT`). After completion or abort a client alert is ignored and any other message is out of sequence.
- A message after `Completed` is answered with the abort alert and the state becomes `Aborted`, which follows 3.2.1.11 literally.
- Returning the old licence when an upgrade fails (Cases 1 and 4) builds a `NEW_LICENSE_INFO` from the configured product, the
  first scope and the old licence bytes; Case 1 says "sends the Server Upgrade License and returns the old license".
- `LicenseStatus::Renewable` means "needs upgrade, still valid" and `Unusable` "needs upgrade, not valid", from the lists in 3.2.5.3
  and the "old license is still valid" wording of Cases 1 to 4. The store decides which a licence is.
- Cases 2 and 3: inside the grace period `STATUS_VALID_CLIENT`; outside it `ERR_NO_LICENSE_SERVER` (server unreachable) or
  `ERR_INVALID_CLIENT` (reachable, did not issue).
- A personal terminal server answers `STATUS_VALID_CLIENT` to a New License Request without decrypting anything, and caches the
  licence of a License Information (the store's `cache`).

## Vectors

`tests/licensing_server.rs`: the key schedule, MAC and RC4 vector is DERIVED (Python `hashlib` and a small RC4); the specification
publishes no premaster secret, so no dump of 4.2 to 4.5 can be decrypted. 4.1 is reproduced byte for byte by the server's License
Request. 4.2, 4.3 and 4.5 are fed in as client messages (they decode, and fail on decryption or sequence as they should). Every
flow test drives the server with a client that implements 5.1.2 to 5.1.5 again inside the test file. The client `Session` only
surfaces licensing PDUs as events and holds no licensing crypto, so the test client stands in for it.

## Not built

- The X.509 licence chain (2.2.2.9) and the licence server itself; `LicenseStore` is the seam.
- The Server Certificate (2.2.1.4) construction and signing; the caller supplies the octets. 5.1.1.1 on the client side.
- A client licensing state machine.
- Standard RDP Security encryption of the licensing PDUs (`SEC_LICENSE_ENCRYPT`): the caller wraps them, as for `info`.
