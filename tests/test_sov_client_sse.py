"""Deterministic barrier tests for SSE session invalidation during initial and overflow resync snapshots."""

from __future__ import annotations

import http.client
import json
import queue
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from sov_client.events import EventBus
from sov_client.server import create_server
from sov_client.store import FactoryStore, HumanAuthority


class _GatedQueue(queue.Queue):
    """Parks the SSE consumer deterministically on its first get() so publishes guarantee overflow."""

    def __init__(self, maxsize: int, entered: threading.Event, release: threading.Event) -> None:
        super().__init__(maxsize=maxsize)
        self._entered = entered
        self._release = release
        self._gated_once = False
        self.release_ok: bool | None = None

    def get(self, block: bool = True, timeout: float | None = None):
        if not self._gated_once:
            self._gated_once = True
            self._entered.set()
            self.release_ok = self._release.wait(timeout=3.0)
        return super().get(block=block, timeout=timeout)


class SovClientSseInvalidationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.read_tok = "read-" + "a" * 20
        self.auth = HumanAuthority(("hmac-" + "b" * 20).encode("utf-8"))

    def _start(self, store: FactoryStore, bus: EventBus):
        srv = create_server("127.0.0.1", 0, store, bus, self.auth, read_token=self.read_tok)
        port = srv.server_address[1]
        thread = threading.Thread(
            target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        thread.start()

        def _stop():
            srv.shutdown()
            srv.server_close()
            thread.join(timeout=3.0)
            self.assertFalse(thread.is_alive())

        self.addCleanup(_stop)
        return port

    def _login_cookie(self, port: int) -> str:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request(
                "POST",
                "/login",
                body=json.dumps({"token": self.read_tok}).encode("utf-8"),
                headers={"Host": f"127.0.0.1:{port}"},
            )
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 200)
            return resp.getheader("Set-Cookie").split(";", 1)[0]
        finally:
            conn.close()

    def _logout(self, port: int, cookie: str) -> None:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request(
                "POST",
                "/logout",
                headers={
                    "Host": f"127.0.0.1:{port}",
                    "Cookie": cookie,
                    "Origin": f"http://127.0.0.1:{port}",
                },
            )
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 200)
        finally:
            conn.close()

    def test_invalidation_during_initial_snapshot_returns_401_zero_frames(self):
        store = FactoryStore(self.root / "init.sqlite3")
        bus = EventBus(max_events=20, subscriber_maxsize=4)
        port = self._start(store, bus)
        cookie = self._login_cookie(port)

        in_snap = threading.Event()
        release_snap = threading.Event()
        waits: list[bool] = []
        real_snap = store.snapshot

        def blocked_initial():
            in_snap.set()
            waits.append(release_snap.wait(timeout=3.0))
            return real_snap()

        holder: list[tuple[int, bytes]] = []

        def worker():
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request(
                    "GET", "/events?once=1", headers={"Host": f"127.0.0.1:{port}", "Cookie": cookie}
                )
                resp = conn.getresponse()
                holder.append((resp.status, resp.read()))
            finally:
                conn.close()

        with mock.patch.object(store, "snapshot", side_effect=blocked_initial):
            t = threading.Thread(target=worker, daemon=True)
            t.start()
            self.assertTrue(in_snap.wait(timeout=3.0))
            self._logout(port, cookie)
            release_snap.set()
            t.join(timeout=3.0)
            self.assertFalse(t.is_alive())

        self.assertEqual(waits, [True])
        self.assertEqual(holder[0][0], 401)
        self.assertNotIn(b"event:", holder[0][1])

    def test_invalidation_during_deterministic_overflow_resync_emits_zero_frames(self):
        store = FactoryStore(self.root / "resync.sqlite3")
        bus = EventBus(max_events=20, subscriber_maxsize=2)
        port = self._start(store, bus)
        cookie = self._login_cookie(port)

        consumer_parked = threading.Event()
        allow_consume = threading.Event()
        in_resync = threading.Event()
        release_resync = threading.Event()
        resync_waits: list[bool] = []
        gated_queues: list[_GatedQueue] = []

        real_sub_replay = bus.subscribe_with_replay

        def hooked_subscribe_with_replay(last_seq):
            orig_q, wm, missed, needs = real_sub_replay(last_seq)
            gq = _GatedQueue(2, consumer_parked, allow_consume)
            with bus._lock:
                bus._subscribers.remove(orig_q)
                bus._subscribers.append(gq)
            gated_queues.append(gq)
            return gq, wm, missed, needs

        call_num = 0
        real_snap = store.snapshot

        def gated_resync():
            nonlocal call_num
            call_num += 1
            if call_num == 2:
                in_resync.set()
                resync_waits.append(release_resync.wait(timeout=3.0))
            return real_snap()

        with (
            mock.patch.object(
                bus, "subscribe_with_replay", side_effect=hooked_subscribe_with_replay
            ),
            mock.patch.object(store, "snapshot", side_effect=gated_resync),
        ):
            sock = socket.create_connection(("127.0.0.1", port), timeout=5)
            self.addCleanup(sock.close)
            sock.sendall(
                f"GET /events HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie}\r\n\r\n".encode(
                    "ascii"
                )
            )
            buf = b""
            while b"event: factory.snapshot" not in buf or not buf.endswith(b"\n\n"):
                part = sock.recv(4096)
                self.assertTrue(part)
                buf += part
            # Consumer is now deterministically parked BEFORE draining queue; overflow is guaranteed!
            self.assertTrue(consumer_parked.wait(timeout=3.0))
            for i in range(4):
                bus.publish("burst.evt", {"i": i})
            allow_consume.set()
            self.assertTrue(in_resync.wait(timeout=3.0))
            self._logout(port, cookie)
            release_resync.set()
            sock.settimeout(2.0)
            tail = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                tail += chunk

        self.assertEqual(len(gated_queues), 1)
        self.assertIs(gated_queues[0].release_ok, True)
        self.assertEqual(resync_waits, [True])
        self.assertNotIn(b"event:", tail)


if __name__ == "__main__":
    unittest.main()
