# Notes: the Kerberos CredSSP client against a real Windows KDC and acceptor (2026-12-05)

First live run of `src/kerberos*.rs` and the Kerberos path of `src/credssp.rs`. Lab: a throwaway guest `kdclab` (Windows
Server 2025 Datacenter evaluation, 2 CPU, 4 GB) promoted with `Install-ADDSForest -DomainName lab.test`, so the KDC and the
RDP server are one machine (`KDC1`, 192.168.140.57 on the Default Switch). One domain user `kuser` in Remote Desktop Users,
a random password kept outside the repository. The host does not resolve the guest's name: `rdpconnect --kerberos --kdc IP
--realm LAB.TEST --spn TERMSRV/kdc1.lab.test --host IP` (tool code: `tools/rdpconnect/src/kdc.rs`, TCP/88 with the
four-octet length prefix, AS then TGS driven by the library's `AsClient`, `build_tgs_req`, `build_ap_req_with`). No ticket,
key or password is in the repository or this note; the wire captures were read as structure (tags, lengths, OIDs, header
octets) only.

## Result

`State::Active`, Kerberos network logon of `LAB\kuser` in the guest's Security log (4624, package Kerberos), for: AES-256,
AES-128 and RC4-HMAC session keys (RC4 needed `msDS-SupportedEncryptionTypes` 28 on the user, krbtgt and the computer, plus
`DefaultDomainSupportedEncTypes` 28 and a KDC restart; the 2025 default refuses RC4 with `KDC_ERR_ETYPE_NOSUPP` (14), the
account attributes being unset); CredSSP versions 6, 5, 4, 3, 2; `PROTOCOL_HYBRID` and `PROTOCOL_HYBRID_EX` (the server
selected 0x8 with no policy change and sent the Early User Authorization Result; the session went Active). Wrong password:
`KRB-ERROR` 24; unknown SPN: 7; clock 3600 s off: `KRB_AP_ERR_SKEW` (37) from the KDC, one retry with the KDC's `stime`
offset succeeds (tool-side, `--krb-clock-offset-s` exercises it). Offsets of 5 and -30 s pass without error.

## Faults found and fixed

1. **GSS framing OID.** The optimistic AP-REQ was framed with the Microsoft OID (1.2.840.48018.1.2.2) because the mechanism
   list led with it. The Windows acceptor answered `errorCode 0xC000009A` (Security 4625, status 0xC000009A, logon process
   Kerberos). A Windows initiator (captured with a loopback `NegotiateStream` through a logging relay) lists
   [Microsoft, standard, NEGOEX, NTLM] but frames the token with the **standard** OID (1.2.840.113554.1.2.2); the acceptor
   answers `supportedMech` Microsoft and frames its AP-REP with the standard OID too. Fixed: `start_kerberos` always frames
   with the standard OID; `KerberosOid` only orders the list. Test `kerberos_credssp_first_token_shape`, plus
   `kerberos_credssp_matches_the_exchange_observed_against_windows_server_2025`. Mutation: framing with the chosen OID again
   fails 22 tests. MS-SPNG was not read for this (a read of 3.1.5 returned only a heading); the finding is empirical.
2. **Wrap rotation (the open live-peer question of `kerberos-interop.md` 2.2).** The default `MsKileLiteral` (sealed EC 16,
   rotation RRC+EC = 44) and `MsKile` (EC 16, rotation 28) were answered by the server with a TLS `InternalError` alert
   after `pubKeyAuth`; `Rfc4121Plain` (EC 0, RRC 0) and a new style `WindowsSspi` completed. A Windows `EncryptAndSign`
   token (AES-256, 32 octets) was `05 04 06 ff 00 00 00 1c`, sequence number, then 76 octets: **EC 0, RRC 28**, a body of
   header + (confounder + data + header copy) + checksum rotated right by 28, which is RFC 4121 4.2.5 with the field the whole
   rotation. The MS-KILE prose reading was wrong for this peer. `WrapStyle::WindowsSspi` is the new default (unsealed:
   as `MsKile`, never observed; CredSSP seals everything). Receivers still accept all styles. Tests
   `kerberos_gss_wrap_default_is_what_a_windows_initiator_sends` (mutation: default back to `MsKileLiteral` fails it) and the
   style tables; three derivation tests that described the MS-KILE reading now pin `MsKileLiteral` explicitly.

## Compared with what Windows does (from Security 4768/4769 and the captured initiator token)

- AS-REQ: pre-auth required first (code 25, hints 18, 17, 23), then `PA-ENC-TIMESTAMP` (type 2). Windows's own AS-REQ
  options are 0x40810010 (forwardable, renewable, canonicalize, renewable-ok); ours 0x40010010 (no renewable). TGS: Windows
  0x40810000, ours 0x40010010. The KDC accepted ours; not changed.
- TGS-REQ name type: the KDC treated 1, 2 and 3 alike (tool default 2, as the KDC's own tickets show). `TERMSRV` is not in
  the `sPNMappings` HOST list and a DC has no `TERMSRV` SPN: the first TGS got `KRB-ERROR` 7 until `setspn -S
  TERMSRV/kdc1.lab.test KDC1`. A member server has it by default.
- The KDC chooses the service ticket's encryption type from the request list: AES-only list gave an AES-256 ticket, the
  default list an RC4 ticket for the DC account before the attributes were set. The session key follows the request.
- RC4 TGS-REP under a subkey opened with the erratum 2562 reading (`T=9`) on this KDC (probing falls back from the default);
  the tool now sets that reading first.
- Windows's authenticator is longer (267 octets plaintext; authorization data), ours omits it; accepted.
- Acceptor reply: `accept-completed`, no `mechListMIC` (the legacy shape the crate already handles), AP-REP with acceptor
  subkey, flags on its wrap tokens 0x06.
- Not compared: the GSS checksum flags Windows sets (encrypted), the TGS-REQ of a Windows client on the wire.

## Not settled

Server side, NTLM fallback, delegation, a `KRB_AP_ERR_SKEW` from the acceptor (only the KDC's skew was provoked), unsealed
Wrap tokens, other Windows versions, a member server rather than a DC. `rdpconnect`'s `unframed` counter reads 423,027
under HYBRID_EX against 51 frames under HYBRID: the frame counter appears to stop after the Early User Authorization PDU
(not investigated; the session worked).
