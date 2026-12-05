# Live: RDP to a Windows guest over a Hyper-V socket (ROADMAP rung 0, open row, D4)

Run 2026-12-05 on a throwaway Windows Server 2025 Datacenter Evaluation guest (build 26100, generation 2, no network
adapter, one local Administrator) created for this run; host account in Hyper-V Administrators, not elevated. **Result: the
row stays open.** No Hyper-V socket service of the guest carried RDP, so no `Session` reached `Active` over this path, and
CredSSP was never reached. What was built and what was measured is below; nothing here is a claim about another build.

## What was built

- `scripts/hvsock_bridge.py` (standard library, Python 3.12+; `unsafe` is forbidden in this tree, so no Rust socket FFI):
  listens on a loopback TCP port and copies bytes both ways to `socket.AF_HYPERV` `{VM id, service id}` with
  `HV_PROTOCOL_RAW`. One 64 KiB chunk in flight per direction (a blocked writer stops its reader), a connection limit,
  an optional idle timeout, half-close forwarded, a refusal to bind a non-loopback address, an optional
  `--preconnection` that sends the MS-RDPEPS V2 pre-connection PDU upstream first. It records counts, never content.
- `scripts/tests/test_hvsock_bridge.py` (`python -m unittest discover -s scripts/tests`): twelve tests against a loopback
  fake upstream: echo, a 2 MiB transfer both ways, half-close with a late reply, upstream close, upstream refusal, the
  connection limit, the idle timeout, the loopback-only bind, the pre-connection PDU reaching the upstream first, and the
  PDU against the MS-RDPEPS section 4 example (122 octets, same octets as `tests/preconnect.rs`). Removing the
  half-close forwarding makes the half-close test fail (checked once, then reverted). The `AF_HYPERV` connect itself is
  covered only by the live run below.
- `rdpconnect` needed no change: `--host 127.0.0.1:PORT` already carries a port (`src/main.rs`), so a separate `--port`
  was not added.

## What the guest and host did

Facts first, each with how it was read. The service ids are as they were tried; none is from a Microsoft document.

| Item | Observation |
| --- | --- |
| Host Enhanced Session Mode | already on (`get_host_settings`); **not changed** |
| Per-VM transport | `modify_vm(enhanced_session_transport="hvsocket")` through hyperward was accepted on a running VM and read back as `hvsocket`; `vmbus` restored it. This is the first real run of that `ModifySystemSettings` path from this side. No change in what the guest listened on followed, with or without a reboot |
| `00000d3d-facb-11e6-bd58-64006a7986d3` (Linux template, port 3389) | connect timed out, both transport settings, before and after reboots |
| `A5201C21-2770-4C11-A68E-F182EDB29220` (the host key "VM Session Service-2") | connect timed out every time |
| `999E53D4-3D5C-4C3E-8779-BED06EC056E1` (the host key "VM Session Service") | **connected** in windows that began with a guest boot (one lasted about 80 s, another longer) and timed out outside them; what ends a window was not found. It never carried RDP: it answered `PASS` (4 octets) to each message sent to it (garbage, an X.224 Connection Request with any `requestedProtocols`, the pre-connection PDU followed by a Connection Request) and `FAIL` to one 12-octet message whose TPKT length said 11. It sent nothing unprompted in 6 s. `rdpconnect` through the bridge stopped on its first read with `invalid TPKT version` (the `P` of `PASS`) before any TLS or credential. Which guest component answers is not known |
| Hyperward agent service | answered as designed |
| Guest listeners | `TermService` listens on TCP and UDP 3389 only (`netstat`); the RdpCoreTS log shows the one listener bound at each boot. `vmicrdv` (`icsvcext.dll`, `RdvServiceMain`) is a trigger-started service; it runs, and no Hyper-V socket id appears in the `TermService`, `vmicrdv` or `vmicheartbeat` registry keys (a pattern search for GUIDs and `facb`) |
| Route A, host TCP 2179 | `vmms.exe` listens on 2179 on all addresses (`netstat` pid resolved to `vmms.exe`; this is the first local confirmation of the personal blog's port). A connection with no pre-connection PDU is reset at once; with the V2 PDU (`<VM id>;EnhancedMode=1`) followed by a Connection Request (standard, ssl, hybrid, all four) it is accepted and then silent for 8 to 15 s, with no reply byte and no event in the guest's RdpCoreTS log. Not tried: waiting longer, a different PCB, TLS straight after the PDU |
| Selected protocol, certificate fingerprint, CredSSP with the local Administrator | **not reached on either route**, so not recorded |

Guest facts that apply to any later run: `RDP-Tcp` `SecurityLayer` 2 and `UserAuthentication` 1, `fDenyTSConnections` set to 0.

## What this settles and what it does not

- Settled for this build: the Linux-template id and the second host-registered id are not RDP listeners of a Windows guest, and
  the one host-registered id that listens speaks something that is not TPKT. The pre-connection PDU is required by
  `vmms.exe` on TCP 2179, which matches MS-RDPEPS.
- Not settled: whether `vmms.exe` forwards an RDP stream to a Windows guest for a non-`vmconnect` client, and why it stays
  silent. The guest's own RDP listener was never contacted through it (no log event). The remaining lab steps are those in
  `hyperward/docs/research/rdp-over-hvsocket.md` section 6, steps 3 and 4 (Microsoft's client as a control); capturing
  Microsoft's own client is an owner decision recorded there as open, and was not done.
- Reaching `Active` over a stream that is not TCP is shown by the existing loopback tests only (`transport::byte_stream_reassembly_reaches_active_state`);
  the library needed no change, because the bridge and the tool sit outside the codec core.

## Hygiene

The password was read only by the lab wrapper (`rdp-try.ps1`, outside the repository) and never printed; the one
`rdpconnect` run used it and ended before any CredSSP message. Captures and the probe outputs stayed outside the repository.
The guest was turned off at the end.
