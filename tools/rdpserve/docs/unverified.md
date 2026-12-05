# What is unverified

**One real client has been tried (2026-12-05): the Windows Remote Desktop ActiveX control (mstscax.dll of Windows Server 2025),
not `mstsc.exe` itself, not FreeRDP, nothing else** (`docs/notes/live-server.md` in the repository root). It reached Active over
TLS 1.3 with CredSSP v6 and over Standard RDP Security (level none), and drew the graphics pipeline (`ClearCodec`, version 10.6) and
Bitmap Updates (RLE without the header, planar, raw) pixel for pixel. Everything below that the paragraph does not name is still
two halves of one portfolio agreeing: every other test peer (`rdpconnect`, the library's `Session`, `EgfxClient`, `ClipSession`
in the client role, tlskit's `tls::Client`) was written here from the same specifications, so a shared misreading passes.

Settled by that run: the Windows client's `ClientHello` and CredSSP; the Demand Active (after the Bitmap set's depth was set to 32
whenever the pipeline is offered); the valid-client licence message; `ClearCodec` residual payloads and the confirmation flags as
masked; the RLE Bitmap Update (without the compression header, one rectangle per update). Found and not explained: the client
disconnects on a `TS_CD_HEADER`, and draws only the first rectangle of an update.

- **Windows client interoperability of every layer**: the Connection Confirm and Server Core Data (`docs/notes/server-session.md`
  of the library lists the readings chosen), TLS 1.2 and 1.3 against a Windows client's `ClientHello`, `CredSSP` version 6
  under SPNEGO and NTLM `require_128bit`, the MIC, the public-key binding (the reading of "SubjectPublicKey" as the BIT STRING
  contents), licensing by the valid-client message alone, the Demand Active capability sets (the library's default set at
  the configured size with the Bitmap set's depth changed).
- **ECDSA-only server certificates**: a generated certificate is P-256. Whether mstsc accepts it for RDP (Windows servers use RSA)
  is untried. The RSA path is proved only against `rdpconnect`.
- **The generated certificate's extensions** (keyUsage `digitalSignature`, extKeyUsage `serverAuth`, subjectAltName `dNSName`):
  parsed by `rdpkit::x509` and `tlskit-pki` (x509kit), not by Windows' certificate store. The `dNSName` tag `[2]` is not on the RFC pages read.
- **Graphics pipeline against a real client**: the capability confirmation the library chooses, the frame acknowledgement
  accounting, `ClearCodec` residual streams and uncompressed 4-octet-per-pixel payloads were read back only by `rdpkit`'s
  `EgfxClient`. The server never uses AVC, RemoteFX or progressive codecs. Whether mstsc opens the graphics pipeline against
  this Demand Active (the server advertises no codec or surface-command capability sets beyond the library default) is
  unknown; with no pipeline the server falls back to Bitmap Updates after 2.5 s.
- **Bitmap Updates**: RLE from `rdpkit::update_server`, the `TS_CD_HEADER` form always, 16 bpp as RGB565 and 24 bpp as B, G, R.
  A client that wants 32 bpp (planar codec) or a different preferred depth gets what is configured.
- **Clipboard**: text format ids 1 and 13 are the Windows API's values, not read from MS-RDPECLIP. Echo behaviour against a real
  client's clipboard monitor is unknown (a client that re-announces what it receives would ping-pong; the server stops echoing after 64).
- **Suppress Output and Refresh Rect semantics**: the library's decoders and this tool's reading (pause frames; resend the
  tiles that touch the areas). Not read in the specification for the server side (`docs/notes/server-session.md`).
- **Shutdown Request**: answered by a disconnect, not by a denial and a logoff; a real server's behaviour is session policy.
- **Input**: only counted.
- **Randomness** comes from `tlskit-io`'s operating-system source (which holds the workspace's only `unsafe`): reviewed by
  nobody here.
- **Clock**: the NTLM timestamp and the certificate validity use `SystemTime`.
- **Concurrency**: one connection at a time; a second client waits in the listen backlog.
- **`--audio-tone`, `--share`, `--share-read`**: only tried against `rdpconnect`. The `FILE_READ_DATA | FILE_READ_ATTRIBUTES` access
  mask (0x81) of the file open was not read from MS-SMB2 (the specification index was unusable); a Windows client may answer
  differently, as it may to the directory and volume queries `rdpconnect`'s backend answers. The format number of a Wave is the index
  into the client's list; Windows clients' lists were not seen.
