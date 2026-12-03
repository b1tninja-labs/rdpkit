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
| MS-KILE 3.2.5 to 3.4.5 acceptor behaviour (KRB-ERROR on skew, extended errors, PAC) | 2.2.1, 2.2.2, 3.2.5.8, 3.4.1, 3.4.5 read 2026-12-03; the PAC (MS-PAC) and the rest not read | see the last section and Not built |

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
- **KRB-ERROR replies.** Built since 2026-12-03, with the skew-recovery `KERB-ERROR-DATA` (see the last section).
- NTLM (channel bindings, `MsvAvTargetName` and `MaxLifetime` are built, see the last section): the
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
- Still open then, built in the last section: NTLM channel-binding and timestamp-freshness checks on the server; `KERB-ERROR-DATA` skew recovery sent by the server. Still open: everything against Windows.

## Server policy: NTLM bindings, freshness, target name; Kerberos bindings and skew recovery (2026-12-03)

Read through `openspecs_read` this session: MS-NLMP 3.2.5.1.2 (whole page), 3.2.1.2 (`ServerChannelBindingsUnhashed`,
`ApplicationRequiresCBT`), 3.1.1.1 (`MaxLifetime`), 2.2.2.1 (the `AV_PAIR` table), 2.2.2.7 (`NTLMv2_CLIENT_CHALLENGE`
layout: `TimeStamp` at octet 8, `AvPairs` from octet 28); MS-KILE 2.2.2 (`KERB-ERROR-DATA`), 3.2.5.8 (what the client does
with it), 3.4.1 and 3.4.5 (the application server); RFC 4120 3.2.3, 5.9.1 (`rfc_read`); RFC 4121 4.1.1.2 (read through
`rfc_read` with `format='html'`, line range 405 to 490; the text form errors). All of it is a knob on `CredSspServer`
(`with_ntlm_policy`, `with_kerberos_policy`); the defaults check nothing new except that the skew reply now carries the
recovery data (MS-KILE says SHOULD). Every NTLM check runs after the `NTProofStr` and the MIC verified, so it reads
authenticated data.

| Item | What the specification says | What is built |
| --- | --- | --- |
| NTLM channel bindings | 3.2.5.1.2: with `ServerChannelBindingsUnhashed` set, a nonzero `MsvAvChannelBindings` must equal its MD5, else `GSS_S_BAD_BINDINGS`; with it unset and `ApplicationRequiresCBT` true, a nonzero pair must still be present | `NtlmServerPolicy::{channel_bindings, require_channel_bindings}`; the error is `Invalid("NTLM channel bindings")`, the `errorCode` is still `STATUS_LOGON_FAILURE` (MS-CSSP names no code for it). A zero pair counts as absent (2.2.2.1: all zero means no bindings) |
| NTLM freshness | 3.2.5.1.2: `TimeStamp` more than `MaxLifetime` from the server time, the server SHOULD fail | `NtlmServerPolicy::freshness` (`now` and `max_lifetime` in FILETIME ticks, both the caller's; the text read gives no default value, so there is none). Symmetric window, edge inclusive. `None` skips it |
| NTLM target name | 3.2.5.1.2: a present `MsvAvTargetName` is recorded as `ClientSuppliedTargetName`, NULL when `MsvAvFlags` bit 0x4 is set. No comparison is required | `CredSspServer::client_supplied_target_name`; comparing it is this crate's option (`expected_target_name`, `require_target_name`), case-insensitive. An empty name is treated as absent (the client's "send both pairs" form) |
| Kerberos `Bnd` | RFC 4121 4.1.1.2: the checksum's `Bnd` is the MD5 of the channel bindings; an acceptor given none MAY ignore the initiator's. The comparison and `GSS_S_BAD_BINDINGS` are RFC 2743 1.1.6 semantics (RFC 2743 **not read**) | `KerberosServerPolicy::channel_bindings`; a mismatch (including an all-zero `Bnd`) fails with no `KRB-ERROR`, since a GSS major status has no Kerberos code |
| Kerberos `ApplicationRequiresCBT` | MS-KILE 3.4.5: the server, if so configured, SHOULD return `GSS_S_BAD_BINDINGS` when `Bnd` is all zero **and** the authorization data lacks `KERB_AP_OPTIONS_CBT` | `KerberosServerPolicy::require_channel_bindings`, read literally (both parts); `kerberos::ap_options_from_authorization_data` reads the first `AD-IF-RELEVANT` element only, as `ap_options_authorization_data` writes it |
| Skew reply | MS-KILE 3.4.5: `KRB_AP_ERR_SKEW` with a `KERB-ERROR-DATA` in `e-data`; 2.2.2: `data-type` 2, `data-value` "NULL"; 3.2.5.8: the client retries with the time of the error | `KerbErrorData::skew_recovery()` (type 2, `data-value` absent) in `e-data`, `stime` the server's `now`, `susec` 0. `KerberosServerPolicy::skew_recovery_data` (default on) turns it off. The client side already classified and bounded it (`KrbError::skew_retry_time_within`) |
| Modified ticket or authenticator | MS-KILE 3.4.5: `KRB_AP_ERR_MODIFIED` where RFC 4120 3.2.3 says `KRB_AP_ERR_BAD_INTEGRITY` (RFC 4120 7.5.9: 41 and 31) | `KerberosServerPolicy::ms_kile_modified_code`, default off (unchanged behaviour); rewrites only an integrity code |

Not applicable on a server: `KERB-EXT-ERROR` (MS-KILE 2.2.1, 2.2.2) is "returned by the KDC", and `KERB_ERR_TYPE_EXTENDED`
is for the KDC; an application server does not send it. MS-KILE 3.4.5's "zero-length message for a malformed one" and
the older-key retry of ticket decryption are the acceptor's (`ServiceKeyAcceptor` already tries versions by `kvno`).

Tests (`tests/credssp_server.rs`): `credssp_server_ntlm_channel_bindings_follow_ms_nlmp_3_2_5_1_2`,
`credssp_server_ntlm_timestamp_freshness_is_a_window_around_the_server_clock`,
`credssp_server_ntlm_target_name_is_recorded_and_optionally_required`,
`credssp_server_ntlm_strict_policy_accepts_a_client_that_meets_all_of_it`,
`credssp_server_kerberos_channel_bindings_and_application_requires_cbt`, `credssp_server_ap_options_authorization_data_reader`,
`credssp_server_skew_reply_carries_kerb_error_data_for_recovery`, `credssp_server_ms_kile_modified_code_is_a_policy`.
Mutation, each break made once and reverted (a named test failed every time): the NTLM hash comparison, the absent-pair
refusal, `ApplicationRequiresCBT`, the freshness bound (one tick), the target-name comparison and its requirement, the
unverified flag, the Kerberos `Bnd` comparison, its `ApplicationRequiresCBT` rule and the `KERB_AP_OPTIONS_CBT` bit test,
the skew `e-data`, and the `KRB_AP_ERR_MODIFIED` choice.

### Open questions for a live peer (not settled by any text read)

- Does a Windows client read the skew `KERB-ERROR-DATA` when `data-value` is absent? MS-KILE says the value is "NULL";
  the ASN.1 is `OCTET STRING OPTIONAL`. A literal `05 00` would not decode as an `OCTET STRING`. Capture a Windows
  acceptor's `KRB_AP_ERR_SKEW`.
- Does a Windows client act on a `KRB-ERROR` in a SPNEGO `reject` beside `errorCode` (carried over from above)?
- Which of `KRB_AP_ERR_BAD_INTEGRITY` and `KRB_AP_ERR_MODIFIED` does a Windows acceptor send for a ticket under the wrong key?
- What does a Windows RDP server put in `MsvAvChannelBindings` and `MsvAvTargetName` for CredSSP, and does it set
  `ApplicationRequiresCBT`? MS-CSSP says nothing read here about bindings of the TLS channel; the value for
  `channel_bindings` is therefore the caller's decision, and the default of `MaxLifetime` is in a footnote not read.
- The MS-NLMP 3.2.5.1.2 `Else` after the MD5 comparison is indented as if it belonged to the comparison; it is read as
  belonging to "contains a nonzero `MsvAvChannelBindings`" (an absent pair is refused), the only reading that does not
  refuse a correct hash.
- The MS-NLMP 2.2.2.1 page says `MsvAvTimestamp` "is always sent in the CHALLENGE_MESSAGE" (footnote 16, not read); this
  server sends it only when `NtlmServerConfig::timestamp` is set.
