# Notes: automatic reconnection against a real Windows server (2026-12-05)

`tools/rdpconnect --reconnect` against a Windows Server 2025 lab guest (build 26100, a throwaway Hyper-V VM of its own,
one local Administrator account). One server, one Windows version, one account; it settles nothing about others.

## What the client does

MS-RDPBCGR 5.5 (read through `openspecs_read`, steps 1 to 6): the server sends the auto-reconnect cookie
(`ARC_SC_PRIVATE_PACKET`, 2.2.4.2: `cbLen` 0x1C, `Version`, `LogonId`, 16 octets `ArcRandomBits`) in the Save Session Info PDU;
the client keeps it in memory; on a new connection it sends `ARC_CS_PRIVATE_PACKET` (2.2.4.3: `cbLen` 0x1C, `Version`,
`LogonId`, `SecurityVerifier`) in the extended Client Info (`cbAutoReconnectCookie`, 2.2.1.11.1.1.1), with

    SecurityVerifier = HMAC-MD5(key = ArcRandomBits, data = ClientRandom)

**The 32 zero octets are in the text, for Enhanced RDP Security only.** 5.5 says that "when Enhanced RDP Security is in effect
the client random value is not generated (section 5.3.2)" and that "for the purpose of generating the security verifier, the
client random is assumed to be an array of 32 zero bytes". Under Standard RDP Security the client random is the real 32-octet
value of the Security Exchange. An agent's earlier note had the zero reading without the condition; the live run below
confirms the condition (a Standard RDP Security run that used the zeros was refused by the server).

Library: `info::arc_security_verifier(bits, Option<&client_random>)` (`None` is the 32 zero octets), `ArcCsPrivate::derive`, and
`Session::set_reconnect_cookie(ArcScPrivatePacket)`, called before the channels are joined. The Client Info then carries the
packet, the optional chain before it (time zone, client session id, performance flags) being filled with zeros where the caller
left it empty, because each optional field needs its predecessor. Under Standard RDP Security the verifier is computed at
Security Commencement, from the random the caller supplied, before the session drops it. The cookie is consumed by the Client
Info and wiped on failure; `ArcScPrivatePacket`'s `Debug` now redacts `ArcRandomBits` (it printed them before).
The Network Characteristics Sync for a reconnection and the `CS_CLUSTER` session id already existed
(`Session::set_reconnect_network_characteristics`, `Session::set_reconnect_session_id`) and are unchanged.

Tool: `--reconnect` connects, waits for the cookie (and for a `--script`, if any, to finish), sends the MCS Disconnect Provider
Ultimatum **without** a Shutdown Request or logoff, waits (`--reconnect-wait-s`, default 2), connects again with the cookie, and
writes `first/`, `second/` and `reconnect.txt` under `--out`. Switches for the second connection: `--reconnect-blank-info`
(empty domain, user name and password in the Client Info), `--reconnect-autologon` (`INFO_AUTOLOGON` in both Client Infos),
`--reconnect-wrong-cookie` (one bit of `ArcRandomBits` flipped), `--reconnect-no-cookie`, `--reconnect-cluster` (the first
connection's session id in a `CS_CLUSTER` block). The cookie is never written anywhere.

## Evidence

Same session: `query session` on the guest after every run showed one Administrator session, id 2, `Disc`; the Logon Info
Version 2 of both connections said `session_id=2`, and the cookie's `logon_id` was 2. A Notepad opened by the first connection
(a script: Win+R, `notepad`, typed text) was `Get-Process notepad` with `SessionId` 2 afterwards and was on the second
connection's screenshot with its text, in front of Server Manager. The first connection left the session `Disc` (the Ultimatum
only). The cookie is renewed on every connection (5.5, last paragraph): the second connection's cookie differed from the first.

What Windows requires, by the three security layers (each cell is a run; "blank" is an empty domain, user and password in the
Client Info; "logon" means the same session came back logged on with a Save Session Info; "screen" means the server reached
`State::Active` and drew its logon screen, no Save Session Info):

| Layer | Second connection | Result |
|---|---|---|
| NLA (CredSSP, the default) | real account in Client Info, valid cookie | logon, same session |
| NLA | real account, no cookie | logon, same session |
| NLA | blank Client Info, valid cookie | logon, same session |
| NLA | blank Client Info, no cookie | logon, same session |
| NLA | real or blank Client Info, **wrong** cookie | screen: the logon screen of the session ("Administrator", password prompt) |
| TLS only (`UserAuthentication` 0) | `INFO_AUTOLOGON`, real account, valid cookie | logon |
| TLS only | `INFO_AUTOLOGON`, **blank**, valid cookie | **logon, same session, no credential sent on the second connection** |
| TLS only | `INFO_AUTOLOGON`, blank, no cookie | screen |
| TLS only | `INFO_AUTOLOGON`, blank, wrong cookie | screen |
| TLS only | no `INFO_AUTOLOGON`, real account, any | screen (the logon UI, "Other user"); the flag decides whether the Client Info is used |
| Standard RDP Security (`SecurityLayer` 0, `UserAuthentication` 0) | `INFO_AUTOLOGON`, blank, valid cookie | **logon, same session** |
| Standard RDP Security | `INFO_AUTOLOGON`, blank, no cookie or wrong cookie | screen |
| Standard RDP Security | `INFO_AUTOLOGON`, blank, cookie with the **32 zero octets** as the client random (a deliberate mutation of the client) | screen: refused |

Readings, each from those runs and no more:

- **Under NLA the credentials are needed anyway.** `CredSSP` runs before the Client Info and needs the account; the tool still
  sends it there, and Windows logs the session on with the delegated credential whether or not a cookie is presented. The cookie
  saves no credential under NLA on this server (blank Client Info works without any cookie). It does make a difference when it is
  wrong: the server then does **not** fall back on the CredSSP credential and leaves the session at its logon screen.
- **Without NLA the cookie is the credential.** With a valid cookie, `INFO_AUTOLOGON` and an empty Client Info the server logs the
  session on; without the cookie it does not. That is the use 5.5 describes ("without having to resend the user's credentials").
- **The server's reaction to a wrong cookie is not an error:** the connection reaches the active state, no Set Error Info, no
  alert, no disconnect; the session is reconnected and shows its logon screen (5.5 step 6: "otherwise the client obtains the
  user's credentials"). There is no logon-failed notice either (no Save Session Info at all).
- The Standard RDP Security row with zeros fixes the reading of the text: the zeros apply when no client random exists.
- A run of `--reconnect-cluster` straight after the wrong-cookie runs showed the logon screen once; on a clean state (the
  session unlocked by an ordinary first connection) the same flags logged the session on. The cause of the first result is
  unknown (the state the wrong-cookie runs left the session in is the suspect); not settled.

## Not covered

One account, one server. The hourly cookie refresh and a different client having taken the session (5.5, the last paragraph:
the earlier client's cookie then fails) were not run. The `ARC_SC_PRIVATE_PACKET` `Version` other than 1 was never seen. Under
NLA no run isolated whether the server verifies the cookie before or after CredSSP beyond the wrong-cookie observation above.
`INFO_AUTOLOGON` is not set by `client_info`; `rdpconnect` sets it only with `--reconnect-autologon`.

## Guest setup used

Registry values under `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`, then `Restart-Service
TermService -Force`: `UserAuthentication` 0 and `SecurityLayer` 2 for the TLS-only runs, `SecurityLayer` 0 for Standard RDP
Security; restored to 1 and 2 afterwards. (The value names are the author's knowledge of Windows, as in
`live-std-security.md`; not text of an open specification.)
