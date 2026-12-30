# Notes: the SSPI wrapper of `tools/rdpvm` (`src/sspi/`)

Written 2026-12-13. The owner approved on that date a separate Windows host crate with `unsafe` for a Hyper-V VM
console; `rdpkit` itself keeps `unsafe` forbidden. `tools/rdpvm` depends on first-party crates only (since the console client,
`docs/notes/live-rdpvm.md`); `src/sspi/` uses the standard
library only, so it can move to a crate of its own, and `src/sspi/secur32.rs` holds all of its `unsafe`. The
repository's CI builds and tests `tools/rdpvm` on Windows (the `tools` job of `.github/workflows/ci.yml`).

## Read

Microsoft Learn pages, read through the `msdocs` tools (first three) or fetched from `learn.microsoft.com`, under
`/en-us/windows/win32/` (`api/sspi/...` for the functions and structures, `secauthn/...` for the rest). The date is the
page's `updated_at`.

| Source | Status | Facts confirmed |
|---|---|---|
| `nf-sspi-initializesecuritycontextw` (2024-11-20) | read | signature, the loop, `ISC_REQ_*` meanings, who frees what, the context must be deleted after a successful first leg |
| `nf-sspi-acquirecredentialshandlew` (2024-11-20; the page is written for CredSSP and leaves two parameters "TBD") | read | signature, `SECPKG_CRED_INBOUND` 0x1 and `SECPKG_CRED_OUTBOUND` 0x2, `FreeCredentialsHandle` |
| `nf-sspi-acceptsecuritycontext` (2024-02-22) | read | signature, input buffer, return codes |
| `secauthn/acquirecredentialshandle--negotiate` (2026-07-08) | read | package name `Negotiate`; a null principal is the user the thread runs as; null `pAuthData` is the default credentials |
| `secauthn/initializesecuritycontext--negotiate` (2025-05-05) | read | the target is an SPN; `CompleteAuthToken` on the two `SEC_I_COMPLETE_*` codes; the mutual-authentication caution |
| `nf-sspi-completeauthtoken` (2024-02-22) | read | signature. It says Digest and server side only, which disagrees with the Negotiate page; the code follows the return value |
| `nf-sspi-querycontextattributesw` (2024-11-20), `ns-sspi-secpkgcontext_sizes`, `ns-sspi-secpkgcontext_negotiationinfow`, `ns-sspi-secpkginfow` | read | signature, layouts, the SSP's variable members are freed with `FreeContextBuffer` |
| `nf-sspi-encryptmessage`, `nf-sspi-decryptmessage`, `secauthn/encryptmessage--negotiate`, `--kerberos`, `secauthn/decryptmessage--kerberos` | read | signatures, `fQOP`, `MessageSeqNo` (zero when the application keeps none), `pfQOP` |
| `secauthn/sspi-kerberos-interoperability-with-gssapi` (2025-03-12) | read | the buffer layout used: seal with `TOKEN` (`cbSecurityTrailer`), `DATA`, `PADDING` (`cbBlockSize`) for `GSS_Unwrap`; open with `STREAM` plus an empty `DATA` |
| `nf-sspi-makesignature`, `nf-sspi-verifysignature`, `secauthn/signing-a-message`, `secauthn/verifying-a-message` | read | `DATA` plus `TOKEN` (`cbMaxSignature`), the errors |
| `ns-sspi-secbuffer`, `ns-sspi-secbufferdesc`, `secauthn/sspi-handles` | read | layouts; buffer types `DATA` 1, `TOKEN` 2, `PADDING` 9 (`sspi.h`), `STREAM` 10 (`sspi.h`) |
| `nf-sspi-deletesecuritycontext`, `nf-sspi-freecredentialshandle`, `nf-sspi-freecontextbuffer` | read | signatures |
| `sspi.h` and `winerror.h`, Windows SDK 10.0.26100.0 | read | the numbers the pages do not give: `ISC_REQ_*`, `ASC_REQ_*` (`INTEGRITY` is 0x10000 for the client and 0x20000 for the server), `SECURITY_NATIVE_DREP`, `SECPKG_ATTR_SIZES` 0, `SECPKG_ATTR_NEGOTIATION_INFO` 12, `SECQOP_WRAP_NO_ENCRYPT`, the `SEC_E_*` and `SEC_I_*` values |

## Observed on the build machine

The in-process loopback (`src/sspi/tests.rs`: current user to current user, target `HOST/localhost`, Windows 11,
build 26300, no domain controller involved) negotiated `NTLM`. These are observations of one machine, not rules:

- Legs: client 133 bytes (continue), server 271 (continue), client 121 (continue), server 29 (complete), client 0
  (complete). `EncryptMessage` on the client fails with `SEC_E_UNSUPPORTED_FUNCTION` until its own last step, so a
  caller sends the 121-byte token and takes the server's reply before it can seal anything.
- Sizes: `cbMaxToken` 2888, `cbMaxSignature` 16, `cbBlockSize` 1, `cbSecurityTrailer` 16.
- The client attributes include `MUTUAL_AUTH` although the package is NTLM (see the caution on the Negotiate page).
- The `STREAM` form of `DecryptMessage`, which the Microsoft page shows for Kerberos, works with NTLM too.

## Not verified

- Kerberos, a domain account, and any second machine.
- Interoperation of the sealed form with `rdpkit`'s own GSS code or with a real `CredSSP` acceptor.
- Whether the NTLM package reads `MessageSeqNo` at all; a wrong number was not tried. A replayed signature is refused.
- The `CompleteAuthToken` branch: `Negotiate` did not return either code here.
- `no_std` hosts and non-Windows: the crate compiles there and is empty.

## The SPN of a Hyper-V console

- Microsoft Learn, "Missing or incorrect service principal names" (Virtual Machine Manager troubleshooting,
  `/en-us/troubleshoot/system-center/vmm/authentication-authorization-problems`, `updated_at` 2024-04-09): for virtual
  console support (`VMConnect.exe`) the Hyper-V **host** needs `Microsoft Virtual Console Service/<host name>` and
  `Microsoft Virtual Console Service/<host FQDN>`. Service class `Microsoft Virtual Console Service`, host the Hyper-V
  host and not the virtual machine, no port and no VM id.
- Microsoft Learn, "Can't use Vmconnect to connect to virtual machine"
  (`/en-us/previous-versions/troubleshoot/windows-server/vmconnect-fail-to-connect-to-virtual-machine`, Windows Server
  2008 era): the CredSSP delegation policy entry is `Microsoft Virtual Console Service/*`.
- No Open Specifications page was found that names it (`openspecs_search`, one query). No document read here says
  which SPN a third-party client must send to TCP 2179, or that `vmms.exe` checks it.

## Cautions for the caller

- `Negotiate` may choose NTLM, where the target name does not authenticate the server. Read `negotiation_info` and
  connect only to a host the user named: the default credentials answer whoever is on the other end.
- `ServerContext` does not report who authenticated; do not authorise on its completion.
