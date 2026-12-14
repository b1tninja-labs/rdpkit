# Live: a Hyper-V VM console through `tools/rdpvm`

Run 2026-12-13 against one test VM created for the purpose (Windows Server 2025, id
`ef5ca47c-817a-42b5-9cc6-3428982e4a3f`), from its Hyper-V host (Windows 11, build 26300) to `127.0.0.1:2179`. The
process was not elevated; its account is in Hyper-V Administrators. **Result: both the basic and the enhanced console
reached `State::Active`, signed in as the current user with no password.** One host, one VM, one account.

Nothing was typed: no keyboard or mouse input was sent, and the only `TSCredentials` sent was
`TsCredentials::empty_password()`. The Client Info PDU named no user and held an empty password. No VM, service or host
setting was changed. Four connections were made: one without a pin, two basic, one enhanced.

## Stages

`rdpvm --vm <id> --pin <sha256> [--enhanced] --hold 8`. Times are milliseconds from the start of the run.

| Stage | Basic | Enhanced |
| --- | --- | --- |
| TCP connected | 3 | 15 |
| Pre-connection PDU V2 in the clear | 92 octets | 122 octets, `;EnhancedMode=1` |
| Server certificate SHA-256 | `4ba1c41f54370b31a5c49cdc7cd7915125b3f35ec4c7dee00ca3c5199bb23213` | the same |
| TLS | 1.3, suite 0x1302 | 1.3, suite 0x1302 |
| `CredSSP` complete | 24 (second run 17) | 119 |
| X.224 Connection Confirm, `PROTOCOL_HYBRID` | 29 (19) | **10355** |
| Connect Response, user attached, channels joined, licensing complete | by 34 | by 10361 |
| Demand Active, `Active` | 41 (24) | 10513 |

- Without `--pin` the run printed that fingerprint and stopped after the handshake, with nothing authenticated.
- `CredSSP` version 6, the same five `TSRequest`s in every authenticated run: sent `negoTokens` 64 octets; received
  238; sent 88 with `pubKeyAuth`; received `pubKeyAuth`; sent `authInfo`.
- The SPN was `Microsoft Virtual Console Service/127.0.0.1`. `Negotiate` chose **NTLM**. The context was complete on
  the client's second step, so `pubKeyAuth` went with the last token; the in-process loopback of
  `docs/notes/rdpvm-sspi.md` needed a third step (`HOST/localhost`). Why they differ was not examined.
- The server accepted the empty `TSPasswordCreds` in `authInfo`: the connection sequence followed. The client asked for
  neither Restricted Admin nor Remote Credential Guard.
- In the enhanced run the Connection Confirm came about 10 s after `authInfo`. What the server waited for was not
  observed.

## The screen

| | Basic | Enhanced |
| --- | --- | --- |
| Desktop | 1024x768 | 1024x768 |
| Drawing events in 8 s after `Active` | 1 | 28 |
| Distinct colours at the end | 1, black | 587 |
| `Screen::unsupported` | empty | empty |

The pixels were counted, not saved or looked at, so what the enhanced screen showed is not recorded. Why the basic
console was black was not examined: a blanked guest display would explain it, and input (which would show it) was not
allowed.

Each run ended with the client's Disconnect Provider Ultimatum.

## Not verified

- Input against this server, resizing, redirection, licensing beyond the valid-client answer, any virtual channel.
- A remote Hyper-V host, Kerberos, a domain account, an account outside Hyper-V Administrators, another host or guest
  build.
- Whether `vmms.exe` checks the SPN, or reads `authInfo` at all. A wrong SPN and other credentials were not tried.
- Whether the certificate is stable across host restarts, so how long a pin lasts.

## What this changes in earlier notes

`docs/notes/live-hvsocket.md` (route A) left TCP 2179 silent after the pre-connection PDU and a Connection Request: TLS
directly after the PDU is what it wanted (the Direct Approach, MS-RDPBCGR 5.4.2.2). The "lab test" that
`docs/notes/credssp.md` names for the Hyper-V console, the SSPI context for the console service with
`empty_password()`, was run here and was accepted.
