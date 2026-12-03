# Notes: reaching a guest over Hyper-V (ROADMAP D4 and the open row `rdp.transport`)

Researched 2026-12-02 for an owner decision. Nothing here was run against a Hyper-V host or a guest. No specification
text is held here; every fact names its source and the source's quality. **Recollection** is marked as such and is
never used as a premise. Web requests carried only public search terms.

Source quality labels used below:

- **MS-spec**: a Microsoft Open Specifications document, read through the `openspecs` tools.
- **MS-doc**: official Microsoft Learn documentation (page revision stamps are given where the page showed them).
- **MS-blog**: an official Microsoft blog (TechNet or Tech Community), by a Microsoft team account.
- **vendor**: a security vendor's research article.
- **personal blog**: one individual's blog; unverified.
- **README**: a project's own repository page.

## 1. What was found

| # | Fact | Source | Quality |
|---|------|--------|---------|
| 1 | Hyper-V sockets are a Windows Socket with a new address family; "all communication ... runs without using networking". Supported host: Windows 10 and later, Windows Server 2016 and later. Supported guests: Windows 10 and later, Windows Server 2016 and later, Linux guests with Linux Integration Services (kernel `CONFIG_VSOCKET=y`, `CONFIG_HYPERV_VSOCKETS=y`). Data stream only. | `https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/user-guide/make-integration-service` ("Make your own integration services", `ms.date` 2017-04-07, `updated_at` 2025-09-22; canonical `.../windows-server/virtualization/hyper-v/make-integration-service`) | MS-doc |
| 2 | Windows: `socket(AF_HYPERV, SOCK_STREAM, HV_PROTOCOL_RAW)`; Linux guest: `socket(AF_VSOCK, SOCK_STREAM, 0)`. Address `SOCKADDR_HV { ADDRESS_FAMILY Family; USHORT Reserved; GUID VmId; GUID ServiceId; }`. The VM id comes from `(Get-VM -Name $VMName).Id`. Supported calls: `Socket() Bind() Connect() Send() Listen() Accept()`. | same page | MS-doc |
| 3 | VmId wildcards: `HV_GUID_ZERO` and `HV_GUID_WILDCARD` 00000000-0000-0000-0000-000000000000 (listeners accept from all partitions); `HV_GUID_BROADCAST` FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF; `HV_GUID_CHILDREN` 90db8b89-0d35-4f79-8ce9-49ea0ac8b7cd; `HV_GUID_LOOPBACK` e0e16197-dd56-4a10-9195-5ee7a155a838; `HV_GUID_PARENT` a42e7cda-d03f-480c-9cc2-a4de20abb878 (a VM's parent is its host). | same page | MS-doc |
| 4 | Registration: "the application must be registered with the Hyper-V Host's registry" under `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Virtualization\GuestCommunicationServices\<service GUID>` with a REG_SZ `ElementName`. Registering gives "WMI management for enable, disable, and listing available services" and "Permission to communicate with virtual machines directly". The sample PowerShell "must be run as administrator". The key already holds the in-box services. | same page | MS-doc |
| 5 | The page's example listing shows the in-box key `999E53D4-3D5C-4C3E-8779-BED06EC056E1` with `ElementName` "VM Session Service". The page does not say what that service is, and nothing read says it is the RDP or Enhanced Session service. Do not use it as the RDP service id. | same page | MS-doc (name only) |
| 6 | Linux guests are addressed by `svm_cid` and `svm_port`. On the host the service id uses a template: `00000000-facb-11e6-bd58-64006a7986d3`, with the first group replaced by the port ("00000ac9" is port 2761). | same page | MS-doc |
| 7 | Socket option `HVSOCKET_CONNECTED_SUSPEND` (ULONG): non-zero keeps sockets connected when the VM is paused. | same page | MS-doc |
| 8 | `Msvm_GuestCommunicationService` (WMI, `Root\virtualization\v2`, implemented in `Vmms.exe`) "represents the guest communication service ... for communication with the guest, from the Hyper-V host"; defines no members. Windows 10 / Server 2016 and later. | `https://learn.microsoft.com/en-us/windows/win32/hyperv_v2/msvm-guestcommunicationservice` (`ms.date` 2018-05-31) | MS-doc |
| 9 | **Pre-connection PDU (MS-RDPEPS), the only official statement tying RDP to a Hyper-V virtual machine.** `RDP_PRECONNECTION_PDU_V1` is 16 bytes (`cbSize`, `Flags` = 0, `Version`, `Id`); V2 adds `cchPCB` (16-bit count of UTF-16 characters) and `wszPCB`. On Windows Server 2008 through 2019 "Hyper-V" the PDU is always V2, `Id` is ignored, `wszPCB` is the VM GUID in the form `00000000-0000-0000-0000-000000000000` (no braces, case-insensitive), a V1 PDU is refused. On Windows Server 2012 R2 and later `wszPCB` is `GUID;key1=value1;...` and "the only supported key ... is `EnhancedMode`", value 1 "for connections that expect to use RDP features". A VM with no matching GUID gets the connection terminated; the PDU must arrive within 10 seconds. It is sent "before any of the PDUs described by [MS-RDPBCGR]". The specification's own dump of a V2 PDU for a 2012 R2 VM is in section 4. | MS-RDPEPS 1.3, 1.7, 2.2.1.1, 2.2.1.2, 3.2.5.1, 4, 6 (footnotes 2, 5, 8, 9). The tool did not show the document's revision date | MS-spec |
| 10 | MS-RDPEPS describes the PDU as read "from the TCP/IP stream". It names no port, no process (`vmms`), no Hyper-V socket and no service id. A search of the catalogue for "Hyper-V", "VMBus" and "EnhancedMode" finds MS-RDPEPS only; MS-RDPBCGR has no hit. | same, plus catalogue searches | MS-spec (absence) |
| 11 | "When you use Enhanced Session Mode in ... VMConnect, you can connect to Hyper-V virtual machines by using Remote Desktop Protocol." Windows VMs only. "Enhanced Session Mode requires Remote Desktop to be turned on in the VM." Windows 10 2004 and later and Windows 11 need the "only allow Windows Hello sign-in for Microsoft accounts" option off, or no sign-in prompt appears. Default redirected resources: clipboard, printers, audio playback. | `https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/enhanced-session-mode` ("Share devices with Hyper-V Windows virtual machines", `ms.date` 2026-01-21) | MS-doc |
| 12 | Older statement: the connection runs over VMBus, "no network adapter or virtual switch is needed"; guest Windows 8.1 / Server 2012 R2 or later (Pro or Enterprise); integration services are "included ... but don't need to be enabled"; two host Group Policy settings must allow enhanced session mode; the user must be in Administrators or Remote Desktop Users; Remote Desktop in the guest "not required". **This conflicts with row 11 on Remote Desktop**; the 2026 Learn page is newer and is the one to believe, but a lab test should settle it. | `https://techcommunity.microsoft.com/blog/askperf/windows-8-1--windows-server-2012-r2---vmconnect-enhanced-mode---rdp-over-vmbus/375400` (first published 2013-10-18, republished 2019-03-16) | MS-blog |
| 13 | "Hyper-V sockets, or hv_sock, supply a byte-stream based communication mechanism between the host partition and the guest VM", running over VMBus. The Linux enhanced mode is RDP over Hyper-V sockets served by XRDP built with hv_sock; the host switch is `Set-VM -VMName <name> -EnhancedSessionTransportType HvSocket`. The post gives no port, service GUID or registry value. The cmdlet's current Learn page (`.../powershell/module/hyper-v/set-vm`, Server 2025 view) does not list `EnhancedSessionTransportType` at all. | `https://techcommunity.microsoft.com/blog/virtualization/sneak-peek-taking-a-spin-with-enhanced-linux-vms/382415` (first published 2018-02-28, page dated 2019-03-21) | MS-blog |
| 14 | "RDP is used behind the scenes as the control plane for Hyper-V"; the article states no transport, port, GUID, host process or permission. | `https://research.checkpoint.com/2019/reverse-rdp-the-hyper-v-connection/` (2019-08-07) | vendor |
| 15 | Claims: `vmconnect.exe` connects to `vmms.exe` on TCP/2179; with `EnhancedMode=1` `vmms.exe` forwards the RDP stream to the VM; `mstsc`/`msrdc` can use a `.rdp` file with `pcb:s:<VM ID>;EnhancedMode=1`, `server port:i:2179`, `sawvmconnect:i:1`; TLS ends at `vmms.exe`, "the guest server never sees it"; `sawvmconnect` sets the SPN "Microsoft Virtual Console Service/XXXX" and turns CredSSP off; a Linux xrdp listens at `vsock://-1:3389`, i.e. service id `00000d3d-facb-11e6-bd58-64006a7986d3`. The post gives no code and no direct-to-guest method. | `https://gpotter2.github.io/blog/hyperv-video` (dated 2026-05-08) | personal blog, unverified |
| 16 | Arithmetic check, not a source: 3389 is 0xD3D, so substituting it into the template of row 6 gives the GUID row 15 quotes. This confirms the blog is consistent with the official template; it does not confirm that a Windows guest listens there. | derived from rows 6 and 15 | derivation |
| 17 | No Hyper-V sockets document, no sample and no permission statement exists in `D:\reference`: its `openspecs` pages hold MS-HVRS, MS-HRL and MS-RSVD (storage and replication), and the NIST and other corpora matched "Hyper-V" only as virtualisation prose. MS-RDPEPS is in the catalogue and was read through the tool. | `D:\reference` search, 2026-12-02 | n/a |
| 18 | `rustls` is distributed under Apache-2.0, MIT and ISC "at your option"; providers `rustls-aws-lc-rs` and `rustls-ring` exist (their licences were not shown). The page states neither a minimum Rust version nor `no_std` support. | `https://github.com/rustls/rustls` | README |
| 19 | The `schannel` crate is "Rust bindings to the Windows SChannel APIs providing TLS client and server functionality"; licence MIT. Custom certificate validation was not shown. | `https://github.com/steffengy/schannel-rs` | README |
| 20 | Schannel is a security support provider providing "identity authentication and secure, private communication through encryption". | `https://learn.microsoft.com/en-us/windows/win32/secauthn/secure-channel` (`ms.date` 2018-05-31, `updated_at` 2025-04-15) | MS-doc |

Not found, after searching: any official statement of (a) which process or port accepts the host side of Enhanced
Session, (b) the service id the Windows guest's RDP listener uses, (c) who may connect an AF_HYPERV socket to a VM
(group membership, elevation), (d) whether `EnhancedSessionTransportType` is supported surface. These are open.

## 2. The two routes

### Route A: the management service, TCP, with the MS-RDPEPS pre-connection PDU

What the sources support: the PDU and its exact layout (official, row 9). What only one personal blog supports: that
the endpoint is `vmms.exe` on TCP 2179 (row 15). If the blog is right, a client needs no Hyper-V API at all: an
ordinary TCP stream to the host's own address, then the PDU, then X.224.

To build:

1. A V2 pre-connection PDU encoder in the core (small, specified, testable against the section 4 dump).
2. A transport (non-core): TCP connect, write the PDU, then hand every byte to `Session::feed`.
3. TLS and CredSSP exactly as for any RDP server (sections 3 and 4). Row 15 says `vmms` terminates TLS and chooses
   the SPN `Microsoft Virtual Console Service/...`; whether `vmms` accepts a CredSSP exchange from a non-`vmconnect`
   client, and with which credentials, is unknown.

Permissions: unknown. Not stated by any source found. Whether a non-elevated Hyper-V Administrators member may open
2179, and whether `vmms` authorises the connecting user, is exactly what the `PLAN.md` rung-0 spike must measure.

Running VM without guest agents: the guest needs the Windows RDP stack with Remote Desktop on (row 11; row 12 disagrees)
and a user in Administrators or Remote Desktop Users (row 12). No integration service or custom agent (row 12, for 8.1;
not re-verified for current Windows).

### Route B: a direct Hyper-V socket to a service in the guest

What is official: the socket API, the address structure, the registration rules, the wildcards (rows 1 to 7).
What is not: the service id of the Windows guest's RDP listener, and whether such a listener is exposed to the host at
all. A Linux guest with xrdp is described (rows 13, 15, 16) but is not the Windows guest the owner wants.

To build:

1. A Windows-only transport in a non-core crate calling WinSock with `AF_HYPERV`/`SOCKADDR_HV` (FFI, so `unsafe`,
   which the core forbids by its lint table; it must be a separate crate). The VmId comes from `Get-VM` or WMI.
2. Discovery of the service id: read-only enumeration of `GuestCommunicationServices` on the host (row 4) and a test
   connection to each candidate. Only ids that appear on the host and in a test are usable; do not guess.
3. If the guest has no listener on a reachable id, the route is impossible without installing something in the
   guest, which `hyperward` wants to avoid.
4. TLS, CredSSP and the rest as above.

Permissions: registering a service needs administrator (row 4). Whether connecting needs administrator or Hyper-V
Administrators membership is not documented in anything found; searches for it returned only general Hyper-V
Administrators group advice (not specific to sockets, so not cited). Measure it.

Running VM without guest agents: only if the in-box Windows service is addressable. Unknown.

### Comparison

| | Route A (vmms, TCP/2179) | Route B (AF_HYPERV to guest) |
|---|---|---|
| Official support | pre-connection PDU only | socket API only |
| Single-source claims it rests on | port 2179, vmms role, SPN, TLS location | service id of a Windows guest |
| New code in the core | PDU encoder | none |
| Non-core code | TCP transport | WinSock FFI transport, discovery |
| `unsafe` needed | no (if the blog is right) | yes, outside the core |
| Guest needs | RDP on, a user account | the same, and an exposed listener |

My recommendation (analysis, not a source): do route A's spike first, because it uses the one official artefact and
costs the least, and treat route B as the fallback if A is refused or the blog is wrong.

## 3. Shortest path from the current crate

State of the crate read for this note (`src/session.rs`, `docs/notes/session.md`, `credssp.md`, `security.md`):
`Session` takes bytes through `feed` and yields `poll_transmit` and `poll_event`; it sends the X.224 Connection
Request first and, when the server selects TLS or CredSSP, stops in `State::AwaitSecurityUpgrade` until the caller has
done the handshake and called `security_upgrade_done`. The negotiation request itself is built by the caller in
`Config`. CredSSP exists as a state machine over NTLM and, behind `with_spnego` and Kerberos, other mechanisms; it
needs the TLS peer public key, a clock and randomness from the caller. Standard RDP Security needs the 32-octet client
random from the caller (`provide_client_random`). Nothing was tested against a real server.

| # | Work item | Needed for | Owner / decision |
|---|-----------|-----------|------------------|
| 1 | Transport spike: TCP to 2179 (route A) or `AF_HYPERV` (route B); measure permissions | a byte stream at all | **D4**; owner approves a lab VM |
| 2 | Pre-connection PDU V2 encoder (MS-RDPEPS 2.2.1.2), tested against the section 4 dump; add MS-RDPEPS to `docs/sources.md` as read | route A | agent; no decision, small core codec |
| 3 | TLS client, with a verifier that accepts a self-signed guest certificate by pinning or by thumbprint the caller supplies, and that returns the peer certificate so `credssp::subject_public_key` can be applied | RDP security over TLS and CredSSP | **owner**, options below |
| 4 | Randomness: client random (Standard Security only, avoidable on TLS routes), CredSSP `clientNonce`, NTLM client challenge and exported session key, TLS provider RNG. The core takes all of them as arguments; the host crate fills them from the operating system. The Windows primitive is `BCryptGenRandom` (recollection, not read). | CredSSP | agent in the non-core crate; confirm with the TLS choice |
| 5 | Credentials: where may they come from (never a tool argument an agent can read back). The core already redacts them in `Debug` and errors. | `set_client_info`, CredSSP | **D3**, owner |
| 6 | A driver loop: connect, write PDU, TLS, `feed`/`poll_transmit`/`poll_event`, `security_upgrade_done`, CredSSP, until `State::Active` | everything | agent, non-core crate |
| 7 | Screenshot assembly: `Event::Bitmap` into `display::Framebuffer::apply_bitmap_update`, then `provenance::Screenshot::from_framebuffer(&fb, Provenance)`. The framebuffer's colour depth must equal the depth of the incoming rectangles (`apply_rect` refuses a mismatch), so the driver must create it from the depth the server actually sends, which is unknown until the first update. Palette depth needs `Event::Palette`. | screenshot | agent; validate against a real server |
| 8 | Input: `Session::send_fast_path_input` or `send_input` with scancode or Unicode events (the default capabilities advertise scancodes, mouse X, Unicode and fast-path input 2); a Windows server's acceptance of them is unverified | keyboard and mouse | agent |
| 9 | Validation against a real guest (section 5) | all `[ok]` rows still rest on specification dumps | **owner approves** capture policy |

### What `session::default_capabilities` advertises, and what that implies

Advertised: General (extra flags 0x040d, so fast-path output, no bitmap-compression header, long credentials, auto
reconnect; protocol version 0x0200), Bitmap (24 preferred bits per pixel, desktop resize, bitmap compression, multiple
rectangles), Order with an all-zero order-support array, Pointer (colour pointers, cache 20 and 21), Input
(scancodes, mouse X, Unicode, fast-path input 2, US layout, 12 function keys), Virtual Channel, Share, Color Cache,
Sound, Font, Brush, Control, Window Activation (`src/session.rs`, `default_capabilities`).

Not advertised: any order support, any Bitmap Codecs set (so no RemoteFX, NSCodec or ClearCodec), Surface Commands,
Frame Acknowledge, Large Pointer, Multifragment Update, and no `drdynvc` unless the caller's Connect Initial requests
it (so no RDPEGFX). Implication, as an inference from the capability design and unverified against a server: a
Windows guest should send drawing as bitmap updates rather than orders or codec surfaces; the crate decodes
uncompressed bitmaps at 8, 15, 16, 24 and 32 bits, interleaved RLE at 8 to 24 bits, and the planar codec
(`src/display.rs` header). Which of these a Windows guest sends at 24 preferred bits, and how fast a full 1080p
screen arrives that way, is exactly what the validation must record. A screenshot is a still image, so the slower
path is acceptable.

### TLS options (the core has no dependency policy exception; AGENTS.md says none today)

| Option | Licence (as verified) | Notes |
|---|---|---|
| A. `rustls` in a non-core crate | Apache-2.0, MIT, ISC (row 18); a crypto provider's licence (`aws-lc-rs` or `ring`) was **not read** and must be read before adoption | Pure-Rust protocol layer; the provider may bring C or assembly and a build toolchain; `no_std` support and MSRV were not shown on the page and must be checked against 1.85. Self-signed guest certificates need a custom verifier |
| B. SChannel through a separate non-core crate (`schannel` crate or direct bindings) | `schannel` crate MIT (row 19); SChannel itself ships with Windows (row 20) | Windows-only, which matches `hyperward`; no extra crypto to audit; it is a security support provider from the operating system. Retrieving the peer certificate and bypassing chain validation for a pinned self-signed certificate must be confirmed in the API (not read here) |
| C. Own TLS in the core | none | Large attack surface (TLS 1.2 and 1.3 handshakes, certificates, AEAD), contradicts "no dependency" only superficially; not recommended |

Whichever is chosen, the core keeps its no-I/O, no-dependency shape: the TLS bytes pass through the host crate, and the
core receives only decrypted octets and the peer public key.

## 4. Unknowns to record, not to assume

- The management endpoint, its port and its authentication (row 15 only).
- The guest service id of a Windows guest's RDP listener (nothing found).
- Who may connect (nothing found).
- Whether `EnhancedMode=1` is accepted without a surrounding `vmconnect` session.
- Whether Remote Desktop must be enabled in the guest (rows 11 and 12 disagree).
- MS-RDPEPS revision date and patent status (the tool showed neither; D5).

## 5. Minimal validation plan with a local Windows guest

Setup: a throwaway Windows 11 or Windows Server guest on a lab host, a new local account with a lab password that is
never reused, Remote Desktop on, Windows Hello-only sign-in off (row 11), nothing else installed.

Capture inside the driver (a hook at the byte stream, after TLS decrypt). Record **only** non-secret values:

- Host and guest OS build and edition, VM generation, Hyper-V role version, whether the VM was running and signed out or in.
- `GuestCommunicationServices` key names and `ElementName` values, read-only (row 4). This is how the owner learns whether row 5's service is the RDP one.
- Which process owns TCP 2179 and whether it listens on loopback, read from the operating system's connection table.
- The pre-connection PDU bytes that were sent (they hold a VM GUID, so record the length and the key names, not the GUID).
- Connection Confirm bytes, `selectedProtocol` and flags; the TLS protocol version and cipher suite name; the certificate's key algorithm and size, not the certificate; the CredSSP version in the server's `TSRequest`; the server's `errorCode`s.
- Connect Response up to the encryption method and level; the server capability sets (`Event::ServerCapabilities`); the ordered list of `Event` variants; every `ErrorInfo`; the server's `sessionId`.
- Per update: type, rectangle count, bits per pixel, compression flags, byte sizes, and the time from `Active` to the first full screen.
- The result of one key event and one mouse event: observed on the guest console or not.
- Whether `vmconnect` Enhanced Session works at the same moment (to learn whether the guest accepts a second session).

Never record: the lab password or any hash, NTLM `AUTHENTICATE` bodies, `pubKeyAuth` or `authInfo` ciphertexts,
client and server randoms, session keys, the Client Info PDU, private keys, or the guest's VM GUID unless the owner
wants it. Store traces outside the repository; commit only the redacted value list. Mutation check as the repository
requires: change one framing byte and confirm the real server rejects it, so the validation can fail.

Exit criteria: `State::Active`, one `Screenshot` of a non-blank desktop, one key and one mouse event visibly
delivered. Any failure is a finding recorded in the `ROADMAP.md` row, which stays `[open]` until the named test
`transport::stream_reaches_active_session_over_hv_socket` exists and passes against a recorded or live peer.

## 6. The three decisions for the owner

1. **D4, the route.** Approve a rung-0 spike of route A first (TCP to the management service with the MS-RDPEPS
   pre-connection PDU), with route B (`AF_HYPERV` plus service discovery) as the fallback. The spike needs a lab VM
   and may tell you that a non-elevated Hyper-V Administrators member can or cannot connect.
2. **TLS and the dependency line.** Choose A (rustls, after the provider licence and MSRV are read), B (SChannel via a
   Windows-only host crate) or C, and say whether a non-core host crate may hold dependencies and `unsafe` FFI while the
   core stays dependency-free and `unsafe`-free.
3. **D3, credentials and the lab.** Say where a credential may come from for the spike (a prompt, a secret store, a
   lab-only file outside the repository) and approve the capture policy above, including that traces stay out of the repository.
