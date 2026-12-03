# Notes: row `The CredSSP server side` (`src/credssp_server.rs`, `tests/credssp_server.rs`)

What was read, by reference. No specification text is held here. Everything is self-consistency
against the crate's own client; **nothing was checked against a Windows client or a KDC**.

| Source | Status | Facts taken |
| --- | --- | --- |
| MS-CSSP 3.1.5 steps 2 to 5 | read | the server's `pubKeyAuth` reply for versions 5 and 6 (hash of `ServerClientHashMagic`, nonce, key) and for 2 to 4 (key with the first octet plus one); the reply carries no `authInfo`; the server SHOULD send `errorCode` with an NTSTATUS when the SPNEGO handshake fails and the client's version is 3 or higher; the client's last mechanism token travels with its `pubKeyAuth` |
| MS-ERREF 2.3.1 | read | `STATUS_LOGON_FAILURE` 0xC000006D (the `errorCode` for every failure here), `STATUS_NOT_SUPPORTED` 0xC00000BB (not used) |
| MS-NLMP 3.2.5.1.2 | read | server side of AUTHENTICATE: look the response key up by user and domain, recompute the response, key exchange by RC4 of `EncryptedRandomSessionKey`, MIC compared when `MsvAvFlags` bit 0x2 is set, channel bindings and `MsvAvTargetName` handling, the `MaxLifetime` timestamp check (SHOULD), anonymous and guest cases, NIL-domain retry |
| MS-SPNG 3.2.5.1 | read | the server restores its RC4 handle around the `mechListMIC` (already in `NtlmSession::sign_restoring_handle`, `verify_restoring_handle`) |
| MS-KILE 3.1.1.2 | read | with AES the acceptor's subkey in the AP-REP is the session key; so a configured acceptor subkey wins over the initiator's |
| RFC 4178 3.1, 5 (local mirror text; `rfc_read` returned an error this session, as `spnego.md` recorded) | read | the acceptor chooses; a mechanism other than the initiator's first makes the MIC exchange required; cases b I and c I to c III for who sends the last mechanism token; a MIC that is present must verify |
| RFC 4178 3.2 (acceptor selects another mechanism) | **not read** | the rule that the initiator then sends the new mechanism's first token again is taken from section 5's remark ("the MIC token exchange is required if a mechanism other than the initiator's first choice is chosen") and the optimistic-token wording; the exact text of 3.2 was not read |
| RFC 4120 3.2.3, 5.5.1, 5.5.2 | **not read in this pass** | the acceptor's checks (decrypt authenticator, names equal the ticket's, skew, replay) and the AP-REP are the shapes the existing `kerberos.rs` client side already follows (`docs/notes/kerberos.md`); the skew tolerance is a caller input rather than a quoted default |
| MS-KILE 3.2.5 to 3.4.5 acceptor behaviour (KRB-ERROR on skew, extended errors, PAC) | not read | see Not built |

## Built

- `CredSspServer::new(CredSspServerConfig)`, `receive(&[u8]) -> Result<Option<Vec<u8>>, Error>`,
  `error_response()`, `credentials()`, `identity()`, `is_complete()`, `negotiated_version()`.
  States: first message; mechanism first token awaited (fallback); NTLM AUTHENTICATE awaited;
  Kerberos MIC and `pubKeyAuth` awaited; `authInfo` awaited; done; failed. After a failure nothing is accepted.
- First-token detection: a leading `0x60` is a framed SPNEGO `NegTokenInit`, anything else must be a bare NTLM NEGOTIATE.
- Mechanism choice: the first mechanism of the initiator's list that the server offers. If it is the initiator's first and a
  `mechToken` came with it, the token is used (optimistic). Otherwise the server answers `accept-incomplete`, `supportedMech`
  and no token, the `mechListMIC` becomes required, and the next `TSRequest` must carry a `NegTokenResp` with the mechanism's
  first token (late fallback). No common mechanism is an error and `error_response` is available.
  `supportedMech` is sent only in the first reply and is the OID the initiator listed, so a Kerberos initiator that
  listed the Microsoft OID is answered with it (MS-SPNG note 10 as read for the client side).
- NTLM: the CHALLENGE echoes the client's flags that it supports (`UNICODE`, `NTLM`, `ALWAYS_SIGN`, `SIGN`, `SEAL`,
  `KEY_EXCH`, `ESS`, 128, 56, `VERSION`, `REQUEST_TARGET`), adds `TARGET_INFO`, carries
  `MsvAvNbComputerName`, `MsvAvNbDomainName` and, if configured, `MsvAvTimestamp`. It requires `UNICODE`, ESS and `SEAL` from the client
  (and 128-bit with `require_128bit`). AUTHENTICATE: flags must not add a strength flag the CHALLENGE did not offer; the
  `NTProofStr` is recomputed from the looked-up `NTOWFv2` and compared in constant time (the HMAC also runs for an unknown account, and the error is the
  same text for an unknown account and a wrong password); key exchange per MS-NLMP 3.2.5.1.2; the MIC is verified
  when the client says it provided one, and **an AUTHENTICATE without a MIC is refused when the server sent a timestamp**
  (the specification only says to compare a MIC that is present; refusing the stripped one is this crate's downgrade
  policy). Credentials come from a `CredentialLookup` that returns the `NTOWFv2` key, never a password.
- SPNEGO over NTLM: the client's `mechListMIC` is verified (restoring the receive handle) before `pubKeyAuth` is
  unsealed, and the server's own MIC is made before `pubKeyAuth` is sealed, so the sequence numbers are 0 and 1 on each side.
  The closing `NegTokenResp` (`accept-completed`) rides in the same `TSRequest` as the server's `pubKeyAuth`; it carries a MIC when
  the client sent one (RFC 4178 5, c I) and none otherwise (c III).
- Kerberos: `ApReq` decoded; `mutual-required` demanded; `KerberosAcceptor::open_ticket` supplies the session key
  and the ticket's client name; the authenticator is decrypted (usage 11), its realm and name must equal the ticket's
  ([`names_eq`], [`principals_eq`]), `ctime` within `max_skew_secs` of the caller's clock, the checksum must be type 0x8003
  with `Lgth` 16 and `INTEG`, `CONF` and `MUTUAL` set and no delegation, a sequence number must be present, then
  `KerberosAcceptor::replayed` (called only after the authenticator proved itself) records it. The AP-REP is `EncAPRepPart`
  with the authenticator's `ctime` and `cusec`, the configured subkey and sequence number, encrypted with usage 12.
  The context key is the acceptor's subkey, else the initiator's, else the session key (RFC 4121 2, MS-KILE 3.1.1.2). The
  acceptor starts the MIC exchange (RFC 4178 5 case b: the acceptor sent the last mechanism token) with `accept-incomplete`
  and the MIC; the initiator's reply MUST carry a MIC (this server always sends one), then `pubKeyAuth` is unwrapped (sealed only) and answered with a sealed Wrap.
- `pubKeyAuth` for all mechanisms: version 5 and 6 need the `clientNonce`; the comparison is constant time and the plaintext is wiped.
- Debug of the server, its configurations and `AcceptedTicket` show no key, challenge or password; errors are `&'static str`.

## Tests (`tests/credssp_server.rs`)

The crate's own `CredSsp` client runs against the server, in memory: NTLM bare and SPNEGO, with and without a
timestamp (and so with and without a MIC), versions (6,6) (5,6) (6,5) (4,6) (3,6) (6,4) (2,6) (2,2); Kerberos with AES-128 and AES-256, with
and without an initiator subkey, with and without an acceptor subkey, versions 6, 4, 2. A hand-written initiator
(the client cannot offer two mechanisms) covers SPNEGO late fallback to NTLM and to Kerberos, an unusable optimistic token, the
required `mechListMIC`, a flipped MIC, RC4-HMAC Kerberos end to end, and the Microsoft Kerberos OID. Refusals: wrong password,
unknown user, wrong domain, wrong public key (versions 6 and 2), stripped timestamp, replayed authenticator, skew either
way (and exactly 300 s accepted), a ticket the service key cannot open, a tampered `pubKeyAuth`, a tampered Kerberos MIC,
an AP-REQ without `mutual-required`, no common mechanism, malformed and truncated first messages, input after a failure.
`error_response` is present for client versions 3 and up and absent for 2, and the client fails with that status. Redaction
tests for NTLM and Kerberos.

Mutation, each break made once and reverted (a test failed every time): the `NTProofStr` comparison; the client `mechListMIC`
verification under NTLM and under Kerberos; the replay check; the `pubKeyAuth` comparison; the required-MIC rule of late
fallback; the clock-skew check; the refusal of a missing MIC after a timestamp; the NTLM MIC comparison. The last two
first survived (the tests failed later for another reason), and `manual_bare_ntlm` was written so that only the MIC rules can fail it.

## Findings about the existing client (not fixed here: `credssp.rs` belongs to other work)

- **`CredSsp::with_kerberos` cannot complete with an RC4-HMAC session key.** It wraps with the 16-octet
  `KerberosConfig::confounders`, and an RC4 Wrap requires 8, so the exchange fails with `invalid confounder length` after the
  AP-REP. The server handles RC4 (tested with a hand-written initiator). The fix is for the client to slice the confounder by
  `EncType::confounder_len`, as the server does.
- The client's SPNEGO offer is a single mechanism (NTLM) or the two Kerberos OIDs, so it never exercises fallback.
  Client-side fallback (offering Kerberos then NTLM and answering the acceptor's choice) is still not built.

## Not built, and what the caller must do

- **Ticket decryption.** `kerberos.rs` has no `EncTicketPart` decoder. Opening the ticket, its start and end times,
  flags, `transited`, authorization data and the PAC are the `KerberosAcceptor` implementor's. An `EncTicketPart` decoder
  (RFC 4120 5.3) with usage 2 decryption in `kerberos.rs` is the API that would let the crate do this itself.
- **KRB-ERROR replies.** A skewed or otherwise refused AP-REQ ends the exchange with an `errorCode` TSRequest; the
  Kerberos-level `KRB-ERROR` token (and MS-KILE's skew-recovery data) is not generated.
- NTLM: `ServerChannelBindingsUnhashed` and `MsvAvTargetName` checks, the `MaxLifetime` timestamp freshness, the
  retry with a NIL domain, the guest and anonymous sessions (an empty user is refused), NTLMv1, `ServerBlock`.
  `CredentialLookup` receives the names as sent; case-insensitive user-name matching is the lookup's job.
- Negotiate Late Fallback's extended `mechListMIC` list, `NegTokenInit2` generation (server-initiated SPNEGO),
  SPNEGOEX; `TSSmartCardCreds` and `TSRemoteGuardCreds` are delivered as opaque `TsCredentials`.
- Retransmission, TLS, certificate handling: the caller's.

## Unverified

- Everything about interoperation with Windows: the late-fallback token flow (the exact `negState` of the
  fallback reply), whether a Windows acceptor sends its MIC before or after `pubKeyAuth` processing, the Kerberos
  sealed-token rotation (`WrapStyle`, see `kerberos-interop.md`), and the ordering of the AV pairs in the CHALLENGE.
- That the acceptor's `errorCode` is `STATUS_LOGON_FAILURE` in every failure; MS-CSSP says only "an unsuccessful NTSTATUS".


## Real tickets, KRB-ERROR replies, client fallback (2026-12-03)

- `ServiceKeyAcceptor` is a `KerberosAcceptor` that opens tickets with `EncTicketPart::open`: key selection by `etype` and `kvno` (`KRB_AP_ERR_NOKEY`, `KRB_AP_ERR_BADKEYVER`), integrity (`KRB_AP_ERR_BAD_INTEGRITY`), service name (`KRB_AP_ERR_NOT_US`), a non-empty transited field without `transited-policy-checked` (`KRB_AP_PATH_NOT_ACCEPTED`: RFC 4120 5.3 says a server unable to check it must reject), ticket times (`KRB_AP_ERR_TKT_NYV`, `KRB_AP_ERR_TKT_EXPIRED`). Not checked: `caddr` (no peer address in a sans-I/O crate), the PAC (`take_ticket` returns the whole part). Replay cache: bounded, fail closed when full, entries older than twice the skew behind the newest dropped, and a startup hold of one skew interval (RFC 4120 3.2.3: a server that lost its cache must reject until the skew has passed) that `without_startup_hold` disables.
- KRB-ERROR replies: a Kerberos failure with a defined code (message type 40, ticket and authenticator checks, skew 37, replay 34, checksum 50, generic 60) makes `CredSspServer::error_response` carry a SPNEGO `reject` `NegTokenResp` with a GSS-framed `KRB-ERROR` (`TOK_ID` 0x0300) in `negoTokens`, beside `errorCode` for version 3 and up and alone for version 2. Realm and server name come from the ticket as sent, else from `KerberosAcceptor::service_name`; with neither no token is sent. No `e-text` and no `e-data`. The client keeps the error (`CredSsp::kerberos_error`) from the reject or from beside an `errorCode`.
- Client fallback: `CredSsp::with_ntlm_fallback` appends the NTLM OID to the `NegTokenInit` list; an acceptor reply naming NTLM without a token makes the client send its NEGOTIATE in a `NegTokenResp` and continue as the SPNEGO NTLM exchange. The `mechListMIC` covers the three-entry list, and `credssp_client_fallback_mech_list_mic_catches_a_downgrade` shows a stripped list fails on the server. Off by default; without it the NTLM choice is `Unsupported`.
- Still open: NTLM channel-binding and timestamp-freshness checks on the server; KERB-ERROR-DATA skew recovery sent by the server; everything against Windows.
