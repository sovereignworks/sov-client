"""Security, auth, concurrency, SSE streaming, and CLI regressions for sov-client."""

from __future__ import annotations

import base64
import http.client
import json
import os
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from sov_client import cli
from sov_client.events import EventBus, RESYNC_SENTINEL
from sov_client.server import create_server
from sov_client.store import FactoryStore, HumanAuthority


class SovClientSecurityRegressionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.read_tok = "read-" + "a" * 20
        self.hmac_sec = ("hmac-" + "b" * 20).encode("utf-8")
        self.store = FactoryStore(self.root / "state.sqlite3")
        self.bus = EventBus(max_events=10, subscriber_maxsize=4)
        self.auth = HumanAuthority(self.hmac_sec)
        self.srv = create_server(
            "127.0.0.1",
            0,
            self.store,
            self.bus,
            self.auth,
            read_token=self.read_tok,
        )
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(
            target=self.srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        self.thread.start()
        self.addCleanup(self._stop)

    def _stop(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.thread.join(timeout=5)
        self.assertFalse(self.thread.is_alive())

    def _req(self, method: str, path: str, body: bytes | None = None, headers: dict | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            hdrs = {"Host": f"127.0.0.1:{self.port}"}
            if headers:
                hdrs.update(headers)
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            return resp.status, dict(resp.getheaders()), resp.read()
        finally:
            conn.close()

    def _bearer(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.read_tok}"}

    def test_fail_closed_defaults_and_numeric_wildcard_rejection(self):
        with self.assertRaises(ValueError):
            create_server("127.0.0.1", 0, self.store, self.bus, self.auth)
        for bad_host in ("0.0.0.0", "::", "0", "0.0", "0.0.0", "0x0", "0000"):
            with self.subTest(bad_host=bad_host), self.assertRaises(ValueError):
                create_server(
                    bad_host, 0, self.store, self.bus, self.auth, read_token=self.read_tok
                )
        for bad_tok in (
            "",
            "short",
            " " + "a" * 20,
            "nonascii-\u00e9" + "a" * 16,
            "ctrl-\n" + "a" * 16,
        ):
            with self.subTest(bad_tok=bad_tok), self.assertRaises(ValueError):
                create_server("127.0.0.1", 0, self.store, self.bus, self.auth, read_token=bad_tok)

    def test_all_routes_require_auth_and_mutations_require_hmac(self):
        for method, path, body in (
            ("GET", "/", None),
            ("GET", "/health", None),
            ("GET", "/api/snapshot", None),
            ("GET", "/api/backlog", None),
            ("GET", "/events?once=1", None),
            ("POST", "/logout", b""),
            ("POST", "/api/proposals", b"{}"),
            ("POST", "/api/explain", b"{}"),
            ("POST", "/api/sprints/pause", b'{"paused":true}'),
        ):
            self.assertEqual(self._req(method, path, body=body)[0], 401, (method, path))

        self.assertEqual(self._req("GET", "/api/snapshot", headers=self._bearer())[0], 200)
        basic_val = base64.b64encode(f"op:{self.read_tok}".encode("utf-8")).decode("ascii")
        self.assertEqual(
            self._req("GET", "/health", headers={"Authorization": f"Basic {basic_val}"})[0], 200
        )
        self.assertEqual(
            self._req(
                "POST",
                "/api/proposals",
                body=b'{"title":"x","repo":"r","risk_tier":"low","oracles":["a"]}',
                headers=self._bearer(),
            )[0],
            403,
        )
        self.assertEqual(
            self._req(
                "POST", "/api/sprints/pause", body=b'{"paused":true}', headers=self._bearer()
            )[0],
            403,
        )

    def test_login_logout_csrf_and_server_side_session_revocation(self):
        self.assertEqual(self._req("POST", "/login", body=b'{"token":"bad"}')[0], 401)
        self.assertEqual(
            self._req(
                "POST",
                "/login",
                body=json.dumps({"token": self.read_tok}).encode(),
                headers={"Origin": "https://evil.example"},
            )[0],
            403,
        )

        status, hdrs, _ = self._req(
            "POST", "/login", body=json.dumps({"token": self.read_tok}).encode()
        )
        self.assertEqual(status, 200)
        sc = hdrs.get("Set-Cookie", "")
        self.assertIn("HttpOnly", sc)
        self.assertIn("SameSite=Strict", sc)
        cookie_pair = sc.split(";", 1)[0]

        self.assertEqual(self._req("GET", "/api/snapshot", headers={"Cookie": cookie_pair})[0], 200)
        self.assertEqual(self._req("POST", "/logout", headers={"Cookie": cookie_pair})[0], 403)
        self.assertEqual(
            self._req(
                "POST", "/logout", headers={"Cookie": cookie_pair, "Origin": "https://evil.example"}
            )[0],
            403,
        )
        self.assertEqual(
            self._req(
                "POST",
                "/logout",
                headers={"Cookie": cookie_pair, "Origin": f"http://127.0.0.1:{self.port}"},
            )[0],
            200,
        )
        self.assertEqual(self._req("GET", "/api/snapshot", headers={"Cookie": cookie_pair})[0], 401)

    def test_non_ascii_creds_huge_ints_and_malformed_or_duplicate_host(self):
        self.assertFalse(self.auth.verify("actor", "act", {}, "\u00e9" * 64))
        self.assertEqual(
            self._req("GET", "/health", headers={"Authorization": "Bearer " + "\u00e9" * 20})[0],
            401,
        )
        self.assertEqual(
            self._req(
                "POST",
                "/api/explain",
                body=b"{}",
                headers={**self._bearer(), "Content-Length": "9" * 5000},
            )[0],
            400,
        )
        st, _, body = self._req(
            "GET", "/events?once=1", headers={**self._bearer(), "Last-Event-ID": "9" * 5000}
        )
        self.assertEqual(st, 200)
        self.assertIn(b"event: factory.snapshot", body)
        for raw_req in (
            f"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nHost: 127.0.0.1:{self.port}\r\nAuthorization: Bearer {self.read_tok}\r\nConnection: close\r\n\r\n",
            f"GET /health HTTP/1.1\r\nHost: ::1\r\nAuthorization: Bearer {self.read_tok}\r\nConnection: close\r\n\r\n",
        ):
            with socket.create_connection(("127.0.0.1", self.port), timeout=5) as s:
                s.sendall(raw_req.encode("ascii"))
                resp = s.recv(4096)
            self.assertIn(b"421", resp.splitlines()[0])

    def test_event_bus_ordering_deepcopy_overflow_and_live_sse_shutdown(self):
        bus = EventBus(max_events=20, subscriber_maxsize=2)
        sub = bus.subscribe()
        self.addCleanup(bus.unsubscribe, sub)
        ev = bus.publish("t.a", {"k": [1]})
        ev["data"]["k"].append(99)
        self.assertEqual(bus.since(0)[0][0]["data"]["k"], [1])
        bus.publish("t.b", {})
        bus.publish("t.c", {})
        items = []
        while not sub.empty():
            items.append(sub.get_nowait())
        self.assertIn(RESYNC_SENTINEL, items)
        self.assertEqual(bus.since(9999), ([], True))

        cbus = EventBus(max_events=200, subscriber_maxsize=200)
        csub = cbus.subscribe()
        self.addCleanup(cbus.unsubscribe, csub)
        threads = [
            threading.Thread(
                target=lambda i=i: [cbus.publish("t.p", {"i": i, "j": j}) for j in range(15)]
            )
            for i in range(4)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        seqs = [csub.get(timeout=1)["seq"] for _ in range(60)]
        self.assertEqual(seqs, list(range(1, 61)))

        # Dedicated server to verify bounded server-initiated EOF & handler exit while SSE client remains open
        sse_bus = EventBus(max_events=20, subscriber_maxsize=4)
        sse_srv = create_server(
            "127.0.0.1", 0, self.store, sse_bus, self.auth, read_token=self.read_tok
        )
        sse_port = sse_srv.server_address[1]
        sse_thread = threading.Thread(
            target=sse_srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        sse_thread.start()

        def _cleanup_sse():
            t = threading.Thread(target=sse_srv.shutdown, daemon=True)
            t.start()
            t.join(timeout=3)
            sse_srv.server_close()
            sse_thread.join(timeout=3)

        self.addCleanup(_cleanup_sse)
        sse_sock = socket.create_connection(("127.0.0.1", sse_port), timeout=5)
        self.addCleanup(sse_sock.close)
        sse_sock.sendall(
            f"GET /events HTTP/1.1\r\nHost: 127.0.0.1:{sse_port}\r\nAuthorization: Bearer {self.read_tok}\r\n\r\n".encode(
                "ascii"
            )
        )
        buf = b""
        while b"event: factory.snapshot" not in buf or not buf.endswith(b"\n\n"):
            part = sse_sock.recv(4096)
            self.assertTrue(part, "SSE closed before complete snapshot frame")
            buf += part
        self.assertIn(b"text/event-stream", buf)
        self.assertNotIn(b"Content-Length:", buf)
        sse_bus.publish("live.ping", {"ok": True})
        while b"event: live.ping" not in buf or not buf.endswith(b"\n\n"):
            part = sse_sock.recv(4096)
            self.assertTrue(part, "SSE closed before complete live.ping frame")
            buf += part
        # Keep client socket OPEN; invoke shutdown in bounded thread and drain until EOF + verify handler unsubscribed
        sh = threading.Thread(target=sse_srv.shutdown, daemon=True)
        sh.start()
        sh.join(timeout=3.0)
        self.assertFalse(sh.is_alive(), "server.shutdown() deadlocked with active SSE stream")
        sse_thread.join(timeout=3.0)
        self.assertFalse(sse_thread.is_alive())
        sse_sock.settimeout(2.0)
        try:
            while sse_sock.recv(4096):
                pass
        except (ConnectionResetError, BrokenPipeError):
            pass
        # Confirm SSE request handler exited and unsubscribed cleanly
        for _ in range(40):
            with sse_bus._lock:
                if not sse_bus._subscribers:
                    break
            threading.Event().wait(0.05)
        with sse_bus._lock:
            self.assertEqual(len(sse_bus._subscribers), 0)

    def test_durable_schema_variants_and_encoded_path(self):
        p1 = self.root / "real #1.sqlite3"
        with sqlite3.connect(p1) as c:
            c.execute(
                "CREATE TABLE workflow_runs (run_id TEXT PRIMARY KEY, workflow_name TEXT, status TEXT, error TEXT, created_at REAL, updated_at REAL)"
            )
            c.execute("CREATE TABLE workflow_steps (run_id TEXT, step_name TEXT, status TEXT)")
            c.execute(
                "INSERT INTO workflow_runs VALUES ('r1', 'story-runner', 'completed', NULL, 10.0, 20.0)"
            )
            c.execute("INSERT INTO workflow_steps VALUES ('r1', 'verify', 'completed')")
        p2 = self.root / "alt.sqlite3"
        with sqlite3.connect(p2) as c:
            c.execute(
                "CREATE TABLE workflow_runs (id TEXT PRIMARY KEY, workflow_name TEXT, status TEXT, created_at REAL, updated_at REAL)"
            )
            c.execute(
                "CREATE TABLE workflow_steps (id INTEGER PRIMARY KEY, workflow_run_id TEXT, name TEXT, status TEXT)"
            )
            c.execute("INSERT INTO workflow_runs VALUES ('r2', 'alt-wf', 'running', 15.0, 25.0)")
            c.execute("INSERT INTO workflow_steps VALUES (1, 'r2', 'stepA', 'completed')")
        st = FactoryStore(self.root / "s2.sqlite3", (p1, p2))
        runs = {r["run_id"]: r for r in st.read_durable_runs()}
        self.assertEqual(runs["r1"]["steps"][0]["step_name"], "verify")
        self.assertEqual(runs["r2"]["steps"][0]["step_name"], "stepA")

    def test_cli_sigterm_clean_shutdown_and_control_char_secret_rejection(self):
        with mock.patch.dict(os.environ, {"SOV_CLIENT_HMAC_SECRET": "ctrl-\n" + "a" * 16}):
            with self.assertRaises(ValueError):
                cli.main(["sign", "--actor", "mark", "--action", "a", "--payload", "{}"])

        env = os.environ.copy()
        env["SOV_CLIENT_HMAC_SECRET"] = self.hmac_sec.decode("utf-8")
        env["SOV_CLIENT_READ_TOKEN"] = self.read_tok
        proc = subprocess.Popen(
            [
                sys.executable,
                "-W",
                "error",
                "-m",
                "sov_client.cli",
                "serve",
                "--host",
                "127.0.0.1",
                "--port",
                "0",
                "--db",
                str(self.root / "cli.db"),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        try:
            line = proc.stdout.readline()
            self.assertIn("sov-client listening", line)
            proc.send_signal(signal.SIGTERM)
            rc = proc.wait(timeout=5)
            self.assertEqual(rc, 0)
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.stdout.close()
            proc.stderr.close()

    def test_qa_round2_csrf_port_scheme_surrogates_and_ui_js_hygiene(self):
        # Different port & different scheme Origins rejected on login & logout
        status, hdrs, _ = self._req(
            "POST", "/login", body=json.dumps({"token": self.read_tok}).encode()
        )
        self.assertEqual(status, 200)
        cookie_pair = hdrs["Set-Cookie"].split(";", 1)[0]
        for bad_origin in (
            f"http://127.0.0.1:{self.port + 1}",
            f"https://127.0.0.1:{self.port}",
            f"http://127.0.0.1:{self.port}/path",
            f"http://127.0.0.1:{self.port}?x=1",
            f"http://127.0.0.1:{self.port}#frag",
            f"http://127.0.0.1:\t{self.port}",
            "null",
            "http://[invalid",
        ):
            self.assertEqual(
                self._req(
                    "POST",
                    "/login",
                    body=json.dumps({"token": self.read_tok}).encode(),
                    headers={"Origin": bad_origin},
                )[0],
                403,
            )
            self.assertEqual(
                self._req("POST", "/logout", headers={"Cookie": cookie_pair, "Origin": bad_origin})[
                    0
                ],
                403,
            )
        # Bogus Authorization header does NOT bypass cookie CSRF check on /logout
        self.assertEqual(
            self._req(
                "POST", "/logout", headers={"Cookie": cookie_pair, "Authorization": "Bearer bogus"}
            )[0],
            403,
        )

        # HumanAuthority rejects short / non-ASCII secrets; lone surrogate in login JSON returns 401 cleanly
        for bad_sec in (b"x", b"\xff" * 20, b"ctrl-\n" + b"a" * 16):
            with self.assertRaises(ValueError):
                HumanAuthority(bad_sec)
        self.assertEqual(self._req("POST", "/login", body=b'{"token":"\\ud800"}')[0], 401)
        self.assertFalse(self.auth.verify("actor", "act", {}, "\ud800"))

        # ui.html hygiene + valid JavaScript syntax (no internal host IDs, no broken quotes)
        ui_html = (Path(__file__).resolve().parent.parent / "sov_client/ui.html").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("CT9111", ui_html)
        self.assertIn('\'"\':"&quot;"', ui_html)
        script = ui_html.split("<script>", 1)[1].split("</script>", 1)[0]
        node_bin = subprocess.run(["which", "node"], capture_output=True, text=True)
        if node_bin.returncode == 0:
            js_file = self.root / "ui_check.js"
            js_file.write_text(script, encoding="utf-8")
            chk = subprocess.run(["node", "--check", str(js_file)], capture_output=True, text=True)
            self.assertEqual(chk.returncode, 0, chk.stderr)
        elif os.environ.get("CI") or os.environ.get("REQUIRE_JS_CHECK"):
            self.fail("node is required in CI to validate ui.html JS syntax")

    def test_snapshot_transactional_consistency_under_concurrent_approvals(self):
        cstore = FactoryStore(self.root / "concurrent.sqlite3")
        pids = [
            cstore.create_proposal(f"P{i}", "example/repo", "low", [f"o{i}"])["id"]
            for i in range(12)
        ]
        stop = threading.Event()
        errors: list[str] = []

        def reader():
            while not stop.is_set():
                snap = cstore.snapshot()
                approved = sum(1 for p in snap["draft_proposals"] if p["status"] == "approved")
                sprints = len(snap["scheduled_sprints"])
                if approved != sprints:
                    errors.append(f"inconsistent snapshot: approved={approved} sprints={sprints}")

        t = threading.Thread(target=reader, daemon=True)
        t.start()
        try:
            for pid in pids:
                cstore.decide_proposal(pid, "approve", "mark")
        finally:
            stop.set()
            t.join(timeout=3)
        self.assertEqual(errors, [])

    def test_qa_round4_origin_edges_and_ui_refresh_generation_guard(self):
        from sov_client.auth import _parse_origin_tuple

        for bad in (
            f"\nhttp://127.0.0.1:{self.port}",
            f"http://127.0.0.1:{self.port}\t",
            f"http://127.0.0.1:{self.port}\x1f",
            f"\x1fhttp://127.0.0.1:{self.port}",
            f" http://127.0.0.1:{self.port}",
            f"http://127.0.0.1:{self.port} ",
        ):
            self.assertIsNone(_parse_origin_tuple(bad, allow_url_parts=False), repr(bad))
            self.assertIsNone(_parse_origin_tuple(bad, allow_url_parts=True), repr(bad))
        self.assertEqual(
            _parse_origin_tuple(f"http://127.0.0.1:{self.port}", allow_url_parts=False),
            ("http", "127.0.0.1", self.port),
        )
        ui_html = (Path(__file__).resolve().parent.parent / "sov_client/ui.html").read_text(
            encoding="utf-8"
        )
        self.assertIn("const gen = ++refreshGen;", ui_html)
        self.assertIn("if (gen !== refreshGen) return;", ui_html)

    def test_live_sse_closes_on_logout_revocation_and_session_expiry(self):
        # Case A: logout revokes cookie session while SSE stream is open
        status, hdrs, _ = self._req(
            "POST", "/login", body=json.dumps({"token": self.read_tok}).encode()
        )
        self.assertEqual(status, 200)
        cookie_pair = hdrs["Set-Cookie"].split(";", 1)[0]
        s1 = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        self.addCleanup(s1.close)
        s1.sendall(
            f"GET /events HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nCookie: {cookie_pair}\r\n\r\n".encode(
                "ascii"
            )
        )
        buf = b""
        while b"event: factory.snapshot" not in buf or not buf.endswith(b"\n\n"):
            part = s1.recv(4096)
            self.assertTrue(part)
            buf += part
        # Revoke session via authenticated same-origin /logout
        self.assertEqual(
            self._req(
                "POST",
                "/logout",
                headers={"Cookie": cookie_pair, "Origin": f"http://127.0.0.1:{self.port}"},
            )[0],
            200,
        )
        self.bus.publish("after.logout", {"secret": False})
        s1.settimeout(2.0)
        rest = b""
        while True:
            chunk = s1.recv(4096)
            if not chunk:
                break
            rest += chunk
        self.assertNotIn(b"after.logout", rest)

        # Case B: short TTL session expires while SSE stream is open
        exp_bus = EventBus(max_events=20, subscriber_maxsize=4)
        exp_srv = create_server(
            "127.0.0.1",
            0,
            self.store,
            exp_bus,
            self.auth,
            read_token=self.read_tok,
            session_ttl_s=0.15,
        )
        exp_port = exp_srv.server_address[1]
        exp_thread = threading.Thread(
            target=exp_srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        exp_thread.start()

        def _stop_exp():
            exp_srv.shutdown()
            exp_srv.server_close()
            exp_thread.join(timeout=3)

        self.addCleanup(_stop_exp)

        conn = http.client.HTTPConnection("127.0.0.1", exp_port, timeout=5)
        try:
            conn.request(
                "POST",
                "/login",
                body=json.dumps({"token": self.read_tok}).encode(),
                headers={"Host": f"127.0.0.1:{exp_port}"},
            )
            resp = conn.getresponse()
            resp.read()
            c2 = resp.getheader("Set-Cookie").split(";", 1)[0]
        finally:
            conn.close()

        s2 = socket.create_connection(("127.0.0.1", exp_port), timeout=5)
        self.addCleanup(s2.close)
        s2.sendall(
            f"GET /events HTTP/1.1\r\nHost: 127.0.0.1:{exp_port}\r\nCookie: {c2}\r\n\r\n".encode(
                "ascii"
            )
        )
        buf2 = b""
        while b"event: factory.snapshot" not in buf2 or not buf2.endswith(b"\n\n"):
            part = s2.recv(4096)
            self.assertTrue(part)
            buf2 += part
        threading.Event().wait(0.25)
        exp_bus.publish("after.expiry", {"expired": True})
        s2.settimeout(2.0)
        rest2 = b""
        while True:
            chunk = s2.recv(4096)
            if not chunk:
                break
            rest2 += chunk
        self.assertNotIn(b"after.expiry", rest2)


if __name__ == "__main__":
    unittest.main()
