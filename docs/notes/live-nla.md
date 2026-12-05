# Notes: the first run against a real Windows server (2026-12-04)

`tools/rdpconnect` against a Windows Server 2025 lab guest (a throwaway Hyper-V VM, RDP on 3389, one local
Administrator account, Remote Desktop certificate self-signed, pinned by SHA-256). Result: TLS 1.3 (suite 0x1302),
CredSSP version 6 under SPNEGO with NTLM, `State::Active`, 1024x768 desktop drawn from Bitmap Updates (Server Manager
visible in `--screen png`), no error. This is one server; it settles nothing about other Windows versions.

## What failed first and why

The run ended in `AwaitSecurityUpgrade` with the server's TLS alert `InternalError (80)` right after the handshake.
Evidence, in the order it was found:

1. The guest's Schannel log (event 36880) said the TLS 1.3 handshake completed. RdpCoreTS/Operational (enabled for
   the purpose) then logged event 139, "The server security layer detected an error (0x80090308) in the protocol stream",
   and event 226 (`FStateInHandshake`, `FEventHandshakeFailed`, 0x8007052E). No 4625 appeared: the failure is before
   authentication. 0x80090308 is `SEC_E_INVALID_TOKEN` (not looked up in a specification here; the symbolic name is the
   usual Windows one and is marked unverified).
2. `--wire-trace` (new, redacted) showed the order: server flight (ServerHello, change_cipher_spec, 1,094-octet
   encrypted record), our Finished (69-octet record), our first `TSRequest` (91 octets, 108-octet record), and 1 ms later
   a 19-octet encrypted record from the server, which is the alert. The skeleton of the `TSRequest` was well formed:
   version 6, `negoTokens` with an SPNEGO `NegTokenInit` for NTLM (OID 1.3.6.1.4.1.311.2.2.10) and a 40-octet NTLM
   Negotiate with a version field.
3. The same failure with `--no-spnego` and with `--credssp-version 3`: so not the SPNEGO wrapping or the version.
4. `--tls-max 1.2` (new): the same `TSRequest` was accepted, NLA ran to the end and the session reached `Active`.
   So the fault is in TLS 1.3 only.
5. OpenSSL as server (Python `ssl`) decrypted tlskit's first application record and read the 91 octets intact: tlskit's
   record protection is valid. OpenSSL as client sent the same 91 octets to the guest over TLS 1.3 and was answered with
   a 300-octet CredSSP challenge: the `TSRequest` is valid for Windows over TLS 1.3.
6. The two `ClientHello`s differ in `psk_key_exchange_modes` (45) and others. Adding only that extension to tlskit's
   hello, with a TLS 1.3-only hello (no TLS 1.2 extensions), made NLA pass; the same hello without it failed. A server
   name alone did nothing.

Cause: **a Windows Server 2025 Schannel server ends a TLS 1.3 connection, after a successful handshake, when the
`ClientHello` has no `psk_key_exchange_modes` extension.** tlskit's default hello has none (it sends it only when
resumption is configured). In the good case a 98-octet record (probably a `NewSessionTicket`; not decrypted by name) precedes the challenge, which is consistent with Schannel wanting to issue tickets, but why the lack of the extension makes it fail is
Schannel's behaviour and is not documented here. tlskit's behaviour is permitted by RFC 8446 4.2.9 (the extension is
required only with `pre_shared_key`); Windows is stricter than the text.

Fix in this tree: `rdpconnect` configures resumption with a store that holds nothing, so the hello carries
`psk_dhe_ke` and no ticket is kept (`Options::request_tickets`, on by default, `--no-tls-tickets` to turn it off).
tlskit was not edited; the request to it is `tools/rdpconnect/docs/tlskit-gaps.md` item 7. Reproduction for the tlskit
owner: a `tls::Client` with the default `ConfigBuilder` (TLS 1.3 offered) against a Windows Server 2025 RDP listener
after the X.224 exchange selecting HYBRID; send any octets after the handshake; the server answers `InternalError`.
Setting `resumption = true` with a `MemorySessionStore::new(0, ..)` and any `server_name` makes the hello carry
extension 45 and the exchange proceed.

## The second failure

With NLA passing, the run reached `Active` and then `Failed` with "invalid octets after the logon info". Windows sent a
Save Session Info PDU (`infoType` 1, Logon Info Version 2) whose `Size` field is 18, `cbDomain` 32, `cbUserName` 28,
followed by the 558-octet `Pad`, the two strings and then **562 more octets, all zero**. MS-RDPBCGR 2.2.10.1.1.2 ends the
structure at `UserName`. `LogonInfoV2` decode now accepts trailing zero octets and refuses any non-zero one
(`tests/update.rs`, `save_session_info_logon_v2_errors`); the vector is the specification's own dump with 562 zeros added,
and the 562 is what the server sent (the structure's other fields were read from the capture's lengths only, no payload
was kept). The decode of the second Save Session Info PDU (630 octets of user data) passed.

## Smaller defects fixed

- `summary.txt` said `tls_alert_received: none` when the alert ended CredSSP, because the alerts were read once, before
  CredSSP. They are now read after it (`an_alert_that_ends_credssp_is_in_the_outcome_and_the_summary`).
- `--wire-trace` writes `wire-trace.txt`: TLS record type, version and length in both directions, and the DER skeleton of
  every `TSRequest` (tags, lengths, INTEGER values, mechanism OIDs, NTLM type, flag word, field lengths and offsets). No
  octet of an OCTET STRING or a record body is written (`wiretrace.rs` tests).

## Guest-side logging used

`wevtutil sl <log> /e:true` for `Microsoft-Windows-NTLM/Operational`, `...RdpCoreTS/Operational` and
`...TerminalServices-LocalSessionManager/Operational` on the lab guest. The NTLM log stayed empty (no NTLM processing
happened in the failing case). Nothing else on the guest was changed.

## What this does not settle

The ROADMAP rows that ask for a live peer stay `[open]`: this run covers the TLS 1.3 and CredSSP v6 NTLM path and the
Basic Settings Exchange to Active with one server, and says nothing about Kerberos, the SubjectPublicKey reading beyond
"the server accepted our `pubKeyAuth` and we accepted its" (which supports the BIT STRING contents reading in
`docs/notes/credssp.md` for the version 6 hash, for this server), codec rounding, channels or multitransport. The
server's capability sets were not compared with the library's defaults.
