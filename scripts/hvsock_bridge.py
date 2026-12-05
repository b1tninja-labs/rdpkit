"""Forward loopback TCP connections to a Hyper-V socket (AF_HYPERV) service of one VM.

rdpkit is a sans-I/O codec and its tools use TCP; this bridge is the transport for ROADMAP rung 0.
It listens on 127.0.0.1:PORT and, for every accepted connection, opens ``socket.AF_HYPERV`` to
``{--vm-id, --service-id}`` and copies bytes both ways. Standard library only; Windows with CPython
3.12 or newer for the real upstream. The host account needs Hyper-V Administrators; elevation is not
needed (hyperward docs/phase0.md).

    python scripts/hvsock_bridge.py --vm-id <guid> --service-id <guid> --listen-port 13389
    rdpconnect --host 127.0.0.1:13389 ...

Bounds: one chunk of at most CHUNK octets is in flight per direction, a blocked writer stops the
reader (no unbounded queue), at most ``--max-connections`` run at once, and ``--idle-timeout``
closes a connection that moves no octet in either direction. Half-close is forwarded: when one
side stops sending, the other side's write half is shut down and the opposite direction keeps
draining until it also ends. The listener refuses a non-loopback bind unless ``--allow-nonlocal``.

``--preconnection`` sends the MS-RDPEPS V2 pre-connection PDU (VM id plus ``;EnhancedMode=1``)
upstream before relaying, for the route that goes through the management service. No credential is
read, logged or forwarded by this script; the octets it relays are never written anywhere.
"""

from __future__ import annotations

import argparse
import contextlib
import ipaddress
import socket
import struct
import sys
import threading
import time
import uuid
from collections.abc import Callable

CHUNK = 64 * 1024
Upstream = Callable[[], socket.socket]


def canonical_guid(text: str) -> str:
    """A GUID as 8-4-4-4-12 lowercase without braces."""
    try:
        return str(uuid.UUID(text.strip().strip("{}")))
    except ValueError:
        raise ValueError(f"not a GUID: {text!r}") from None


def preconnection_pdu(vm_id: str, enhanced: bool = True) -> bytes:
    """RDP_PRECONNECTION_PDU_V2 (MS-RDPEPS 2.2.1.2): Id 0, ``<GUID>[;EnhancedMode=1]`` and a NUL.

    cbSize is 18 plus two octets per character of the string, the NUL counted (the third example
    of MS-RDPEPS section 4 has 52 characters and 122 octets). The GUID is upper case as in that
    example; the specification says the match is case-insensitive.
    """
    text = (
        canonical_guid(vm_id).upper() + (";EnhancedMode=1" if enhanced else "") + "\0"
    )
    body = text.encode("utf-16-le")
    return struct.pack("<IIIIH", 18 + len(body), 0, 2, 0, len(text)) + body


def hyperv_upstream(
    vm_id: str, service_id: str, connect_timeout: float, preconnection: bool
) -> Upstream:
    """A factory of connected AF_HYPERV sockets to {vm_id, service_id}."""
    vm, service = canonical_guid(vm_id), canonical_guid(service_id)
    pdu = preconnection_pdu(vm) if preconnection else b""

    def connect() -> socket.socket:
        if not hasattr(socket, "AF_HYPERV"):
            raise OSError(
                "this Python has no socket.AF_HYPERV (Windows, CPython 3.12+)"
            )
        s = socket.socket(socket.AF_HYPERV, socket.SOCK_STREAM, socket.HV_PROTOCOL_RAW)
        try:
            s.settimeout(connect_timeout)
            s.connect((vm, service))
            s.settimeout(None)
            if pdu:
                s.sendall(pdu)
        except BaseException:
            s.close()
            raise
        return s

    return connect


class Stats:
    """Counts only; never content."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.accepted = 0
        self.refused = 0
        self.upstream_failed = 0
        self.up_octets = 0  # client to upstream
        self.down_octets = 0  # upstream to client

    def add(self, **kw: int) -> None:
        with self.lock:
            for k, v in kw.items():
                setattr(self, k, getattr(self, k) + v)


def pump(
    src: socket.socket,
    dst: socket.socket,
    stats: Stats,
    field: str,
    activity: list[float],
) -> None:
    """Copy src to dst until src ends or either fails; then end dst's write half."""
    try:
        while True:
            data = src.recv(CHUNK)
            if not data:
                break
            dst.sendall(data)  # blocks when dst is slow: that is the backpressure
            activity[0] = time.monotonic()
            stats.add(**{field: len(data)})
    except OSError:
        pass
    finally:
        with contextlib.suppress(OSError):
            dst.shutdown(socket.SHUT_WR)


def relay(
    client: socket.socket, upstream: socket.socket, stats: Stats, idle_timeout: float
) -> None:
    """Run both directions to completion and close both sockets."""
    activity = [time.monotonic()]
    up = threading.Thread(
        target=pump, args=(client, upstream, stats, "up_octets", activity), daemon=True
    )
    down = threading.Thread(
        target=pump,
        args=(upstream, client, stats, "down_octets", activity),
        daemon=True,
    )
    up.start()
    down.start()
    while up.is_alive() or down.is_alive():
        up.join(timeout=0.2)
        down.join(timeout=0.2)
        if idle_timeout > 0 and time.monotonic() - activity[0] > idle_timeout:
            break
    # Closing unblocks a pump still in recv; both are daemons and exit on the error.
    for s in (client, upstream):
        with contextlib.suppress(OSError):
            s.shutdown(socket.SHUT_RDWR)
        s.close()
    up.join(timeout=2)
    down.join(timeout=2)


class Bridge:
    """A loopback listener that relays each connection to ``upstream()``."""

    def __init__(
        self,
        upstream: Upstream,
        listen: tuple[str, int] = ("127.0.0.1", 0),
        max_connections: int = 1,
        idle_timeout: float = 0.0,
        allow_nonlocal: bool = False,
    ) -> None:
        if not allow_nonlocal and not ipaddress.ip_address(listen[0]).is_loopback:
            raise ValueError("refusing a non-loopback bind (--allow-nonlocal)")
        self.upstream = upstream
        self.stats = Stats()
        self.idle_timeout = idle_timeout
        self.slots = threading.BoundedSemaphore(max(1, max_connections))
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind(listen)
        self.listener.listen(max(1, max_connections))
        self.listener.settimeout(0.2)
        self.stop = threading.Event()
        self.workers: list[threading.Thread] = []

    @property
    def address(self) -> tuple[str, int]:
        host, port = self.listener.getsockname()[:2]
        return host, port

    def serve_forever(self) -> None:
        while not self.stop.is_set():
            try:
                client, _ = self.listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            if not self.slots.acquire(blocking=False):
                self.stats.add(refused=1)
                client.close()
                continue
            self.stats.add(accepted=1)
            t = threading.Thread(target=self._serve_one, args=(client,), daemon=True)
            self.workers.append(t)
            t.start()
        self.listener.close()

    def _serve_one(self, client: socket.socket) -> None:
        try:
            try:
                upstream = self.upstream()
            except OSError as e:
                self.stats.add(upstream_failed=1)
                print(
                    f"upstream connect failed: {type(e).__name__} {e.args[:1]}",
                    file=sys.stderr,
                )
                client.close()
                return
            relay(client, upstream, self.stats, self.idle_timeout)
        finally:
            self.slots.release()

    def close(self) -> None:
        self.stop.set()
        for t in self.workers:
            t.join(timeout=3)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--vm-id", required=True, help="VM GUID (Get-VM ... .Id)")
    p.add_argument("--service-id", required=True, help="Hyper-V socket service GUID")
    p.add_argument("--listen-port", type=int, default=13389)
    p.add_argument("--listen-address", default="127.0.0.1")
    p.add_argument("--allow-nonlocal", action="store_true")
    p.add_argument("--max-connections", type=int, default=1)
    p.add_argument("--idle-timeout", type=float, default=0.0, help="seconds; 0 is off")
    p.add_argument("--connect-timeout", type=float, default=10.0)
    p.add_argument(
        "--preconnection", action="store_true", help="send the MS-RDPEPS V2 PDU first"
    )
    args = p.parse_args(argv)
    bridge = Bridge(
        hyperv_upstream(
            args.vm_id, args.service_id, args.connect_timeout, args.preconnection
        ),
        (args.listen_address, args.listen_port),
        args.max_connections,
        args.idle_timeout,
        args.allow_nonlocal,
    )
    host, port = bridge.address
    print(f"listening on {host}:{port}", flush=True)
    try:
        bridge.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        bridge.close()
        s = bridge.stats
        print(
            f"accepted={s.accepted} refused={s.refused} upstream_failed={s.upstream_failed} "
            f"up={s.up_octets} down={s.down_octets}",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
