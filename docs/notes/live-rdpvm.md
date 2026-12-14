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

## Audio output (2026-12-13)

The same VM and host, five further connections, no keyboard or mouse input, so nothing was done to make the guest play a
sound. No guest or host setting, service or VM was changed. Each client asked for the static channels `RDPSND`,
`drdynvc` and, except in run 4, `RDPDR` with no device in it, and would accept `AUDIO_PLAYBACK_DVC`. Runs 1 to 4 were a
temporary probe in `console.rs`; run 5 was `rdpvm --enhanced --audio`.

| Run | Mode | `RDPDR` | Held | Static channels granted | Audio dynamic channels the server asked to create | Audio PDUs |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | enhanced | asked | 20 s | all three | `AUDIO_PLAYBACK_DVC`, `AUDIO_PLAYBACK_LOSSY_DVC` | none |
| 2 | enhanced | asked | 60 s | all three | the same two | none |
| 3 | basic | asked | 20 s | all three | none | none |
| 4 | enhanced | **not asked** | 25 s | both | **none** | none |
| 5 | enhanced | asked | 15 s | all three | a channel opened (the reliable one is the only one accepted) | none agreed |

- "None" means that no Server Audio Formats and Version PDU, and nothing else, arrived on `RDPSND` or on the audio
  dynamic channel. So no format, PCM or other, is known to be offered, and no block has been received from this server.
- In runs 1 and 2 the create requests came a few hundred milliseconds after `Active`. In run 2 the `RDPDR` exchange
  reached the Server Client ID Confirm; nothing further arrived on it.
- In basic mode the dynamic channels asked for were `MouseCursor`, `ECHO` and `CoreInput` only, and nothing arrived on
  `RDPDR` either. That run's screen had 23291 distinct colours, where the basic run above had one.
- Without `RDPDR` the audio channels were not created: one run, so a dependence is indicated, not proved. MS-RDPEFS
  2.1 note 1 states the opposite direction only (no `RDPDR` traffic without `RDPSND`).
- **The five runs did not show why no format list came.** The guest was not examined during them.

### After a sign-in (2026-12-14)

Reported by the hyperward work that loads `rdpvm_ffi.dll` (built from commit `33dd150`), not observed by the runs above.

- The guest was examined first, changing nothing: Windows Audio and its endpoint builder were running, Remote Desktop
  Services was running, and nobody was signed in. So a stopped audio service was not the cause.
- Enhanced session with `RDPVM_OPTION_AUDIO`: the audio channel opened at connect and no formats were offered for more
  than 6 minutes at the logon screen.
- After the user signed in, formats were agreed (PCM, 44100 Hz, 2 channels, 16 bit) and non-silent samples arrived:
  327,680 octets counted, largest sample magnitude 15519.

So on this server the format list follows a sign-in.

The same work also saw this server send Set Error Info with `ERRINFO_NONE` (0) around the sign-in. The console took it
for a failure and dropped the connection; it now ignores that code (MS-RDPBCGR 2.2.5.1.1).

## Not verified

- Input against this server, resizing, redirection, licensing beyond the valid-client answer, any virtual channel other
  than the audio negotiation above.
- Audio from this server beyond the one report above: block sizes, pacing against Wave Confirms, other formats, audio in
  basic mode (no audio channel was offered there).
- A remote Hyper-V host, Kerberos, a domain account, an account outside Hyper-V Administrators, another host or guest
  build.
- Whether `vmms.exe` checks the SPN, or reads `authInfo` at all. A wrong SPN and other credentials were not tried.
- Whether the certificate is stable across host restarts, so how long a pin lasts.

## What this changes in earlier notes

`docs/notes/live-hvsocket.md` (route A) left TCP 2179 silent after the pre-connection PDU and a Connection Request: TLS
directly after the PDU is what it wanted (the Direct Approach, MS-RDPBCGR 5.4.2.2). The "lab test" that
`docs/notes/credssp.md` names for the Hyper-V console, the SSPI context for the console service with
`empty_password()`, was run here and was accepted.
