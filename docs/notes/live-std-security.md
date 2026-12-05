# Notes: Standard RDP Security against a real Windows server (2026-12-05)

`tools/rdpconnect --security rdp` against a Windows Server 2025 lab guest (a throwaway Hyper-V VM of its own, build 26100,
RDP on 3389, one local Administrator account), with the security layer set to RDP and NLA off. Result: `State::Active` and the
logon screen drawn from Bitmap Updates at every encryption level and method below. The run found one bug (FIPS) and settled the
readings listed under "What the FIPS packet path does". One server, one Windows version; it settles nothing about others.

## How the guest was set up

Registry values under `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`, then
`Restart-Service TermService -Force` (no reboot was needed):

| Value | Default on the guest | Set for these runs |
|---|---|---|
| `SecurityLayer` | 2 | 0 (RDP Security Layer) |
| `UserAuthentication` | 1 | 0 |
| `MinEncryptionLevel` | 2 | 1, 2, 3, 4 in turn |

**The value names and meanings are the author's knowledge of Windows, not text of an open specification** (MS-RDPBCGR 5.3.1 names
the four levels, "Low", "Client Compatible", "High", "FIPS Compliant", and says the level is configured on the server, but names no
registry value). What was observed confirms the mapping: the `encryptionLevel` of the Server Security Data was 1, 2, 3, 4 for
`MinEncryptionLevel` 1, 2, 3, 4. `FipsAlgorithmPolicy\Enabled` (the LSA "use FIPS" switch, which needs a reboot) was **not** touched and
level 4 worked without it: the RDP level 4 is a setting of the RDP-Tcp listener alone on this guest.

## What the server chose

The client offered the methods in `--encryption` (default all four, `encryptionMethods` 0x1b). The server's choice:

| `MinEncryptionLevel` | Client offered | Server's `encryptionMethod` | `encryptionLevel` | Result |
|---|---|---|---|---|
| 1 (Low) | all | 0x2 (128-bit) | 1 | Active; server output is not encrypted (flags 0x0 on every server PDU) |
| 1 (Low) | 40 and 56 | 0x8 (56-bit) | 1 | Active |
| 2 (Client Compatible) | all | 0x2 (128-bit) | 2 | Active |
| 2 | 40 only | 0x1 (40-bit) | 2 | Active |
| 2 | 56 only | 0x8 (56-bit) | 2 | Active |
| 3 (High) | all | 0x2 | 3 | Active |
| 4 (FIPS) | FIPS only | 0x10 | 4 | Active after the fix below; failed before |

Low with every method offered gave 128-bit, which is what 5.3.1 says ("the maximum key strength supported by the client"). The
server certificate was the **proprietary form** (`dwVersion` 1, 376 octets) at every level; the X.509 form was never seen, so that
path is still only the crate's own server against itself. The proprietary certificate's signature verified against the
published Terminal Services key on every run (`Session` refuses the connection otherwise).

## Past 4,096 packets

`--churn 700 --refresh 3500` (after the active state: 700 fast-path mouse moves, then 3,500 Refresh Rect PDUs for the desktop built by
the tool with `DataPdu` and `send_protected`): about 4,212 PDUs sent and 4,450 to 4,610 received per run, no error, no screen error,
connection open at the end. Done at 40-bit, 56-bit, 128-bit and FIPS. The 4,096-packet key update of 5.3.7 therefore agrees with the
server in both directions for the three RC4 methods (the server's later answers could not decode otherwise: a wrong key breaks the
MAC at once). FIPS has no update and none was needed past 4,096 either. A first attempt that sent 6,000 key-and-backspace events
got only 315 answers (the logon screen barely changes), which is why the refresh traffic exists.

Not observed: the effect of the mouse moves (the logon screen shows no pointer-dependent change); only that the connection stayed
up and the refreshes after packet 4,096 were answered.

## What the FIPS packet path does

The specification has no FIPS dump. First run, level 4: the server accepted the Security Exchange and the encrypted Client Info
(a FIPS packet this crate built, sealed with keys derived from a random client random) and answered with its licensing PDU, which
the session refused with `invalid FIPS padlen`. The three findings, in the order they were taken:

1. **`padlen` can be 8.** The licensing PDU is 16 octets of data; it arrived as 24 octets of ciphertext, so `padlen` is 8, one whole
   block of padding for an aligned payload (the crate refused above 7). With the limit at 8 the MAC of that packet verified with the
   signature over the 16 unpadded octets and `EncryptionCount` 0: the key derivation, the MAC key, the HMAC input, the
   count and the first-packet IV were all right.
2. **The padding octets.** For a packet whose `padlen` was 1 to 7 the padding octets were all zero (observed on the first such
   server packet). For the `padlen` 8 licensing packet they were **not** all equal (neither all zero nor all 8); their values are not
   checked on receipt and this crate does not say what they are. Both observations are of one packet each.
3. **CBC is chained across packets.** The second server packet (the Demand Active, count 1) failed its MAC. A temporary probe that,
   for that packet, tried every combination of {fixed IV, last ciphertext block of the previous packet} x {count - 1, count, count + 1, 0, 2}
   x {the header's `padlen`, 0 to 8} found exactly one match: **chained IV, count equal to the number of earlier packets in that
   direction (the licensing PDU counted), the header's `padlen`.** The server also accepted this side's packets once the send side
   chained (13 client PDUs to the active state and the 4,212 above). The text of 5.3.6.2 ("prior to performing an encryption or
   decryption operation") reads as an IV per packet and is wrong about this server; the probe was removed from the tree.

Also seen: the client's own aligned packet (the Client Info is a multiple of 8 octets at the lab's account name) with `padlen` 0
was accepted, and a build that sends `padlen` 8 for aligned data was accepted too (octets sent 1,472 against 1,480; both runs reached
Active). This crate keeps sending 0. FIPS fast-path output from the server (header
`fipsInformation` plus `dataSignature`) decoded for the whole desktop, which is evidence for the fast-path padding and count reading
in `docs/notes/security.md` on the receiving side only.

The fix is in `src/security.rs` (`FipsState::send_iv` and `recv_iv`; the chain moves for a packet that verifies and for a packet
sent; the padding limit is 8). Tests: `security::fips_chains_cbc_across_packets_and_a_per_packet_iv_is_refused`,
`security::fips_accepts_a_full_block_of_padding_on_aligned_data`, and the older FIPS tests rebuilt on a chained expected packet.
They use the test randoms of `tests/security.rs`, not captured material, and were mutation-checked (the receive chain left
unmoved, the send chain left unmoved, and the padding limit put back to 7 each fail them). No captured key, ciphertext or
credential is in the tree; the runs' traces hold lengths and flags only.

## What the tool does (`tools/rdpconnect`)

`--security rdp` requests `PROTOCOL_RDP` (no TLS), supplies the client random from the operating system generator when the session
asks, and has the session do the Security Exchange, the encrypted Client Info, licensing and the encrypted active phase.
`--encryption LIST` is what the client offers (`40`, `56`, `128`, `fips`, `low`, `compat`, `high`, `all`). A server that picks 40-bit
or 56-bit is refused unless `--allow-weak-keys`. `--insecure-trust-any` is required for an X.509 server certificate chain (not
validated); the proprietary certificate is always verified against the published key. `--churn N` and `--refresh N` are described above.
`summary.txt` gets `standard_security: <method> level <n>` and `standard_security_certificate: proprietary|x509`, no key, no random.

## Not settled (the open row in `ROADMAP.md`)

- Other Windows versions and other servers; the X.509 certificate form.
- The salted MAC (`SEC_SECURE_CHECKSUM`): the Windows server did not set it on any packet in these runs (flags 0x8, never 0x808).
- The values of the padding octets for `padlen` 8, and whether any server requires a particular value.
- A server that does not count its licensing PDU in `EncryptionCount` (this one does).
- Whether the guest's reaction to encrypted input events matches under every method (only that it stayed connected).

## tlskit

`tools/rdpconnect` did not build against tlskit 4693de3 (engines `Send`): `Box<dyn Random + Send>` in `tlschan.rs` and the session
store through `tlskit_io::store::LockedStore` in `driver.rs` were changed so that it does. Nothing else of the TLS path was touched.
