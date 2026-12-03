# Notes: security headers, Security Exchange, Client Info, licensing envelope (`src/info.rs`, `tests/info.rs`)

Read on 2026-12-02 through `openspecs_read` (MS-RDPBCGR). No specification text is held here.

| Section | Status | Facts taken |
| --- | --- | --- |
| MS-RDPBCGR 2.2.8.1.1.2.1 (Basic header) | read | `flags` and `flagsHi` (2 each); every `SEC_*` value; `SEC_LICENSE_ENCRYPT_CS` and `_SC` are both 0x0200; `flagsHi` valid only with `SEC_FLAGSHI_VALID` |
| 2.2.8.1.1.2.2, 2.2.8.1.1.2.3 (non-FIPS, FIPS) | read | non-FIPS adds an 8-octet `dataSignature`; FIPS adds `length` (MUST be 16), `version` (SHOULD be 1), `padlen`, signature. No dump of a FIPS header exists; the test vector is DERIVED |
| 2.2.1.10, 2.2.1.10.1, 4.1.9 | 2.2.1.10 outer not read separately; the rest read | Basic header with `SEC_EXCHANGE_PKT`, `length` (4), ciphertext. The dump's `length` (72) counts the 8 octets of rear padding |
| 2.2.1.11, 2.2.1.11.1, 2.2.1.11.1.1, 2.2.1.11.1.1.1, 2.2.1.11.1.1.1.1, 4.1.10 | read | Whole Info Packet and Extended Info layouts, flag tables, limits, `TS_TIME_ZONE_INFORMATION` (172 octets); the decrypted dump round-trips byte for byte. `TS_SYSTEMTIME` (2.2.1.11.1.1.1.1.1) was not opened; its eight 16-bit fields are read from the dump's annotation |
| 2.2.4.3 (`ARC_CS_PRIVATE_PACKET`) | read | 28 octets: `cbLen`, `Version`, `LogonId`, 16-octet verifier. Section 5.5 (how the verifier is derived) not read |
| 2.2.1.12, 2.2.1.12.1.1, 2.2.1.12.1.2, 2.2.1.12.1.3, 4.1.11 | read | Preamble, blob, error message, the Valid Client dump (decrypted packet used verbatim) |
| MS-RDPELE (2.2.2.x message bodies) | not read | License Request, Platform Challenge, New License, Upgrade License and the client replies are opaque `LicensePdu` bodies keyed by the `bMsgType` values from MS-RDPBCGR |
| 5.3.6.1, 5.3.6.2 (MAC generation), 5.3.x (key derivation, RC4, 3DES) | not read | No cryptography here; `dataSignature` is carried, not computed or checked |
| 2.2.1.4.3 (encryption method and level values) | partly | The method values 1, 2, 8 and 0x10 were taken from the licensing text in 2.2.1.12 for `HeaderForm::select` |

## Decisions

- Plaintext only. `ClientInfoPdu` and `LicenseDataPdu` refuse `SEC_ENCRYPT` (`Unsupported` on decode, `Invalid` on encode).
  Under Standard RDP Security the caller encrypts `InfoPacket::encode`, signs, and builds the `SecurityHeader` itself.
- Unicode Info Packet only; the ANSI form (code page tables) decodes as `Unsupported`, encodes as `Invalid`.
- String limits use the general 512-octet cap including the terminator (RDP 4.0/5.0 caps are smaller; not enforced).
  `clientAddress` is capped at 80. Domain and the other `cb*` fields exclude the terminator; `cbClientAddress` and
  `cbClientDir` include it; the Dynamic DST key name has no terminator (the text says so).
- Optional chain in the Extended Info: time zone, session id, performance flags, cookie size, reserved/Dynamic DST.
  Decode stops cleanly at any boundary, fails with `Truncated` inside a field, and rejects trailing octets. Encode
  refuses an optional field whose predecessor is absent.
- The order `reserved1, reserved2, cbDynamicDSTTimeZoneKeyName, key, dynamicDaylightTimeDisabled` follows the layout
  diagram. The prose is garbled ("if reserved1 is present, ... reserved2 MUST also be present" is circular); no dump
  covers it, so that tail is DERIVED and unverified against a server. `reserved2` is required zero on decode.
- `Password` redacts in `Debug`, has no `Display`, and zeroes its buffer on drop (best effort). `ArcCsPrivate` redacts its
  verifier. Errors carry static strings only.
- `flagsHi` is kept raw (the 4.1.11 dump has `02 03` there, uninitialised).
- `LicensePdu::decode` returns trailing octets rather than rejecting them (decrypted packets may carry padding);
  `LicenseDataPdu::decode` rejects them.
- `bbErrorInfo` type is enforced as `BB_ERROR_BLOB` only when it has data, since the text says the type is ignored for an
  empty blob.

## Inconsistencies

- 4.1.9: the annotation lists the 64-octet ciphertext and 8 padding octets separately, but `length` (0x48) covers both,
  whereas 2.2.1.10.1 says `length` excludes only the header. Followed the dump.
- 4.1.10 names the flag `TS_PERF_DISABLE_WALLPAPER`; the table calls it `PERF_DISABLE_WALLPAPER`.
- 4.1.10: the user data length is 412 = 4 + 8 + 400, so the ciphertext covers exactly the plaintext Info Packet.

## Not done

- No Server Redirection, Save Session Info, Auto-Detect or Heartbeat PDUs (only their flag values).
- No MS-RDPELE bodies, no key derivation, no MAC.
- The `rdpkit::session::Session` is not wired to these types (outside this change).

## Figures pass, 2026-12-02 (re-synced `openspecs`, bit diagrams as tables, and `windows.zip` PDFs)

- **Client Info dynamic DST tail:** the bit diagram of 2.2.1.11.1.1.1 (rows 11 to 18) orders `cbAutoReconnectCookie`, cookie, `reserved1`, `reserved2`, `cbDynamicDSTTimeZoneKeyName`, the key name, `dynamicDaylightTimeDisabled`. The code already used that order; it is no longer DERIVED. Test `extended_info_dynamic_dst_tail_follows_the_figure_order` spells the bytes.
- **`TS_SYSTEMTIME`** (2.2.1.11.1.1.1.1.1): diagram `wYear`, `wMonth`, `wDayOfWeek`, `wDay`, `wHour`, `wMinute`, `wSecond`, `wMilliseconds`, all 16 bits; `wYear` MUST be zero (not enforced). Matches.
- **MS-RDPELE typed** (`LicensePdu::message`, `LicensePdu::from_message`, `LicenseMessage`, `ServerLicenseRequest`, `ClientNewLicenseRequest`, `ClientLicenseInfo`, `ServerPlatformChallenge`, `ClientPlatformChallengeResponse`, `ServerLicenseGrant` for 0x03 and 0x04, and the plaintexts `ClientHardwareId`, `PlatformChallengeResponseData`, `NewLicenseInfo`). Read: MS-RDPELE 2.2.2, 2.2.2.1 to 2.2.2.8, 4.1 to 4.7. The first hex dump of each example is in `tests/data/rdpele_4_N.hex` and every message decodes and re-encodes byte for byte (`rdpele_4_1_server_license_request` to `rdpele_4_7_server_upgrade_license_has_one_uncounted_trailing_octet`, `typed_licensing_messages_reject_bad_bodies`). Findings from the examples: blob types are not checked on decode (4.4 carries 0xF750 and `ConnectFlags` 0xFFFFFFFF, 4.5 carries `BB_DATA_BLOB` where the text says `BB_ENCRYPTED_DATA_BLOB`, all marked ignored); 4.7's `wMsgSize` (0x1b95) is one less than the dump (0x1b96, a trailing zero octet outside the packet), which `LicensePdu::decode` already returns as `rest`; the decrypted `NEW_LICENSE_INFO` layout of 4.6 totals the encrypted blob's 0x7ef octets; the decrypted HWID and challenge-response data of 4.5 match the typed plaintexts. Certificates (`SERVER_CERTIFICATE`, the X.509 chain) and the licence blob stay opaque; no encryption, MAC or key derivation (MS-RDPELE 5.1.x not read). The opaque-envelope test remains.
- `flagsHi` annotations: see `share.md` of this pass.
