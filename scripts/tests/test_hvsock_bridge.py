"""The bridge against a loopback fake upstream (no Hyper-V needed): ``python -m unittest discover scripts/tests``."""

from __future__ import annotations

import socket
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import hvsock_bridge as hb  # noqa: E402


class Upstream:
    """A TCP server standing in for the guest: runs ``handler(conn)`` once per connection."""

    def __init__(self, handler) -> None:
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(4)
        self.addr = self.srv.getsockname()
        self.handler = handler
        self.threads: list[threading.Thread] = []
        t = threading.Thread(target=self.run, daemon=True)
        t.start()
        self.threads.append(t)

    def run(self) -> None:
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            t = threading.Thread(target=self.handler, args=(c,), daemon=True)
            t.start()
            self.threads.append(t)

    def factory(self):
        return lambda: socket.create_connection(self.addr, timeout=5)

    def close(self) -> None:
        self.srv.close()


def echo(conn: socket.socket) -> None:
    with conn:
        while d := conn.recv(4096):
            conn.sendall(d)


def start_bridge(up, **kw) -> tuple[hb.Bridge, threading.Thread]:
    b = hb.Bridge(up, ("127.0.0.1", 0), **kw)
    t = threading.Thread(target=b.serve_forever, daemon=True)
    t.start()
    return b, t


def read_exact(s: socket.socket, n: int) -> bytes:
    out = bytearray()
    while len(out) < n:
        d = s.recv(n - len(out))
        if not d:
            break
        out += d
    return bytes(out)


class BridgeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.cleanup: list = []

    def tearDown(self) -> None:
        for f in reversed(self.cleanup):
            f()

    def bridge(self, handler, **kw):
        up = Upstream(handler)
        b, t = start_bridge(up.factory(), **kw)
        self.cleanup += [up.close, lambda: (b.close(), t.join(3))]
        return b, up

    def test_echo_round_trip(self) -> None:
        b, _ = self.bridge(echo)
        with socket.create_connection(b.address, timeout=5) as c:
            c.sendall(b"hello")
            self.assertEqual(read_exact(c, 5), b"hello")

    def test_large_transfer_both_ways_in_order(self) -> None:
        b, _ = self.bridge(echo)
        data = bytes(range(256)) * 8192  # 2 MiB
        got = bytearray()
        with socket.create_connection(b.address, timeout=10) as c:
            sender = threading.Thread(target=c.sendall, args=(data,))
            sender.start()
            got += read_exact(c, len(data))
            sender.join(10)
        self.assertEqual(bytes(got), data)
        self.assertEqual(b.stats.up_octets, len(data))

    def test_half_close_is_forwarded_and_the_reply_still_arrives(self) -> None:
        def upload_then_answer(conn: socket.socket) -> None:
            with conn:
                total = 0
                while d := conn.recv(4096):
                    total += len(d)
                conn.sendall(f"got {total}".encode())

        b, _ = self.bridge(upload_then_answer)
        with socket.create_connection(b.address, timeout=5) as c:
            c.sendall(b"x" * 10000)
            c.shutdown(socket.SHUT_WR)
            self.assertEqual(c.makefile("rb").read(), b"got 10000")

    def test_upstream_close_ends_the_client(self) -> None:
        def hello_and_close(conn: socket.socket) -> None:
            conn.sendall(b"bye")
            conn.close()

        b, _ = self.bridge(hello_and_close)
        with socket.create_connection(b.address, timeout=5) as c:
            self.assertEqual(c.makefile("rb").read(), b"bye")

    def test_upstream_refused_closes_the_client_and_counts(self) -> None:
        dead = socket.socket()
        dead.bind(("127.0.0.1", 0))
        addr = dead.getsockname()
        dead.close()
        b, t = start_bridge(lambda: socket.create_connection(addr, timeout=2))
        self.cleanup.append(lambda: (b.close(), t.join(3)))
        with socket.create_connection(b.address, timeout=5) as c:
            self.assertEqual(c.recv(10), b"")
        b.close()
        self.assertEqual(b.stats.upstream_failed, 1)

    def test_second_connection_is_refused_at_the_limit(self) -> None:
        b, _ = self.bridge(echo, max_connections=1)
        with socket.create_connection(b.address, timeout=5) as first:
            first.sendall(b"a")
            self.assertEqual(read_exact(first, 1), b"a")
            with socket.create_connection(b.address, timeout=5) as second:
                self.assertEqual(second.recv(10), b"")
            self.assertEqual(b.stats.refused, 1)

    def test_idle_timeout_closes_a_silent_connection(self) -> None:
        b, _ = self.bridge(echo, idle_timeout=0.5)
        with socket.create_connection(b.address, timeout=5) as c:
            self.assertEqual(c.recv(10), b"")

    def test_refuses_a_non_loopback_bind(self) -> None:
        with self.assertRaises(ValueError):
            hb.Bridge(lambda: socket.socket(), ("0.0.0.0", 0))

    def test_preconnection_pdu_is_sent_first(self) -> None:
        seen: list[bytes] = []
        done = threading.Event()

        def record(conn: socket.socket) -> None:
            with conn:
                seen.append(read_exact(conn, 122))
                done.set()
                conn.sendall(b"ok")

        up = Upstream(record)
        pdu = hb.preconnection_pdu("ba1b6dbd-89ac-4630-a737-c4bcc3bb99fb")

        def factory() -> socket.socket:
            s = up.factory()()
            s.sendall(pdu)
            return s

        b, t = start_bridge(factory)
        self.cleanup += [up.close, lambda: (b.close(), t.join(3))]
        with socket.create_connection(b.address, timeout=5) as c:
            self.assertTrue(done.wait(5))
            self.assertEqual(c.recv(2), b"ok")
        self.assertEqual(seen[0], pdu)


class PduTests(unittest.TestCase):
    def test_preconnection_pdu_matches_the_specification_example(self) -> None:
        pdu = hb.preconnection_pdu("BA1B6DBD-89AC-4630-A737-C4BCC3BB99FB")
        self.assertEqual(len(pdu), 122)
        self.assertEqual(pdu[:4], (122).to_bytes(4, "little"))
        self.assertEqual(pdu[16:18], (52).to_bytes(2, "little"))
        self.assertEqual(
            pdu[18:].decode("utf-16-le"),
            "BA1B6DBD-89AC-4630-A737-C4BCC3BB99FB;EnhancedMode=1\0",
        )

    def test_bad_guid_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            hb.preconnection_pdu("not a guid")

    def test_hyperv_factory_without_af_hyperv_fails_cleanly(self) -> None:
        if hasattr(socket, "AF_HYPERV"):
            self.skipTest("this Python has AF_HYPERV")
        with self.assertRaises(OSError):
            hb.hyperv_upstream(
                "ba1b6dbd-89ac-4630-a737-c4bcc3bb99fb",
                "999e53d4-3d5c-4c3e-8779-bed06ec056e1",
                1.0,
                False,
            )()


if __name__ == "__main__":
    unittest.main()
