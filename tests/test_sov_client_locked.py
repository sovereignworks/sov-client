"""Locked Slice 1 contract tests; run with python -W error -m unittest discover.
Findings: syntax passed -W error; empty checkout prevented runtime verification.
rg was unavailable; Python listing and git ls-tree confirmed the empty checkout.
Durable column names are unspecified; the fixture supplies common schema aliases.
"""

import errno, hashlib, hmac, http.client, json, socket, sqlite3, threading, unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
from uuid import UUID
from sov_client.events import EventBus, format_sse
from sov_client.server import create_server
from sov_client.store import FactoryStore, HumanAuthority


class LockedTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.store = FactoryStore(self.root / "factory.sqlite")
        self.bus = EventBus(max_events=8)
        self.auth = HumanAuthority(b"synthetic-test-secret")
        self.read_tok = "locked-" + "r" * 20
        self.sprint = dict(title="Sprint", repo="example/repo", story_ids=["S1"])
        self.proposal = dict(title="Draft", repo="example/repo", risk_tier="low", oracles=["unit"])

    def start(self, host="127.0.0.1", **kwargs):
        kwargs.setdefault("read_token", self.read_tok)
        server = create_server(host, 0, self.store, self.bus, self.auth, **kwargs)
        self.addCleanup(server.server_close)
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        thread.start()

        def stop():
            server.shutdown()
            thread.join(3)
            self.assertFalse(thread.is_alive(), "HTTP server did not stop")

        self.addCleanup(stop)
        return server

    def request(self, server, method, path, payload=None, headers=None, raw=None):
        conn = http.client.HTTPConnection(
            server.server_address[0], server.server_address[1], timeout=3
        )
        self.addCleanup(conn.close)
        body = json.dumps(payload).encode() if payload is not None else raw
        fields = {
            "Content-Type": "application/json",
            "Connection": "close",
            "Authorization": f"Bearer {self.read_tok}",
        }
        fields.update(headers or {})
        try:
            conn.request(method, path, body=body, headers=fields)
            with conn.getresponse() as response:
                data = response.read()
                self.assertNotEqual(response.getheader("Access-Control-Allow-Origin"), "*")
                return response.status, dict(response.getheaders()), data
        finally:
            conn.close()

    def signed(self, action, payload):
        return {"X-Sov-Actor": "human", "X-Sov-Sig": self.auth.sign("human", action, payload)}

    def cloud(self, event):
        self.assertEqual(
            set(event),
            {"specversion", "id", "seq", "source", "type", "time", "correlation_id", "data"},
        )
        self.assertEqual(event["specversion"], "1.0")
        self.assertIs(type(event["seq"]), int)
        self.assertEqual(event["id"], str(event["seq"]))
        self.assertTrue(event["time"].endswith("Z"))
        self.assertEqual(datetime.fromisoformat(event["time"]).utcoffset().total_seconds(), 0)

    def sse(self, data):
        self.assertTrue(data.endswith(b"\n\n"))
        events = []
        for block in data.decode("utf-8").strip().split("\n\n"):
            lines = block.splitlines()
            self.assertEqual(len(lines), 3)
            event = json.loads(lines[2].removeprefix("data: "))
            self.cloud(event)
            self.assertEqual(lines[:2], [f"id: {event['seq']}", f"event: {event['type']}"])
            self.assertTrue(lines[2].startswith("data: "))
            events.append(event)
        return events

    def test_events(self):
        bus = EventBus(max_events=3)
        subscriber = bus.subscribe()
        self.addCleanup(bus.unsubscribe, subscriber)
        first = bus.publish("test.created", {"text": "a\nb\r雪"})
        self.assertEqual(first["seq"], 1)
        self.assertEqual(first["source"], "sov-client")
        UUID(first["correlation_id"])
        self.assertEqual(subscriber.get(timeout=1), first)
        self.assertEqual(self.sse(format_sse(first)), [first])
        compact = [
            json.dumps(first, separators=(",", ":"), ensure_ascii=flag).encode()
            for flag in (True, False)
        ]
        self.assertIn(format_sse(first).splitlines()[2][6:], compact)
        second = bus.publish("test.next", {}, correlation_id="corr", source="fixture")
        self.assertEqual((second["correlation_id"], second["source"]), ("corr", "fixture"))
        self.assertEqual(bus.since(1), ([second], False))
        third = bus.publish("test.third", {})
        fourth = bus.publish("test.fourth", {})
        self.assertEqual([e["seq"] for e in (first, second, third, fourth)], [1, 2, 3, 4])
        self.assertEqual(bus.since(0), ([second, third, fourth], True))
        self.assertEqual(bus.since(1), ([second, third, fourth], False))
        self.assertEqual(bus.since(4), ([], False))

    def test_authority(self):
        with self.assertRaises(ValueError):
            HumanAuthority(b"")
        payload = {"z": [1], "a": "雪"}
        canonical = json.dumps(
            {"actor": "human", "action": "approve", "payload": payload},
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        signature = self.auth.sign("human", "approve", payload)
        self.assertEqual(
            signature, hmac.new(b"synthetic-test-secret", canonical, hashlib.sha256).hexdigest()
        )
        self.assertTrue(self.auth.verify("human", "approve", payload, signature))
        for actor, action, value, sig in [
            ("other", "approve", payload, signature),
            ("human", "pause", payload, signature),
            ("human", "approve", {"z": [2], "a": "雪"}, signature),
            *[(bad, "approve", payload, signature) for bad in ("", None, 7)],
            *[("human", "approve", payload, bad) for bad in ("", None, 7, "0" * 64)],
        ]:
            with self.subTest(actor=actor, action=action, sig=sig):
                self.assertFalse(self.auth.verify(actor, action, value, sig))

    def test_store_validation_pause_and_atomic_decisions(self):
        for changes in (
            {"title": ""},
            {"repo": ""},
            {"story_ids": []},
            {"max_reworks": 0},
            {"max_reworks": 6},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.store.schedule_sprint(**(self.sprint | changes), actor="human")
        for changes in ({"title": ""}, {"repo": ""}, {"oracles": []}, {"risk_tier": "critical"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.store.create_proposal(**(self.proposal | changes))
        with self.assertRaises(ValueError):
            self.store.set_paused(1, "reason", "human")
        draft = self.store.create_proposal(**self.proposal)
        self.assertEqual(draft["status"], "review")
        self.assertEqual(self.store.snapshot()["scheduled_sprints"], [])
        self.store.set_paused(True, "review", "human")
        with self.assertRaisesRegex(RuntimeError, "factory is paused"):
            self.store.schedule_sprint(**self.sprint, actor="human")
        with self.assertRaises(RuntimeError):
            self.store.decide_proposal(draft["id"], "approve", "human")
        snapshot = self.store.snapshot()
        self.assertEqual(snapshot["scheduled_sprints"], [])
        self.assertEqual(snapshot["draft_proposals"][0]["status"], "review")
        self.store.set_paused(False, "", "human")
        gate = threading.Barrier(2)

        def approve(_):
            gate.wait(timeout=3)
            try:
                self.store.decide_proposal(draft["id"], "approve", "human")
                return "approved"
            except ValueError:
                return "conflict"

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertCountEqual(pool.map(approve, range(2)), ["approved", "conflict"])
        with self.assertRaises(ValueError):
            self.store.decide_proposal(draft["id"], "approve", "human")
        snapshot = self.store.snapshot()
        self.assertEqual(len(snapshot["scheduled_sprints"]), 1)
        self.assertEqual(snapshot["scheduled_sprints"][0]["status"], "queued")
        self.assertEqual(snapshot["draft_proposals"][0]["status"], "approved")
        self.assertEqual(snapshot["kpis"]["queued_sprints"], 1)
        for limit in (1, 5):
            queued = self.store.schedule_sprint(**self.sprint, actor="human", max_reworks=limit)
            self.assertEqual(queued["status"], "queued")

    def test_durable_real_sqlite_read_only(self):
        path = self.root / "durable.sqlite"
        with closing(sqlite3.connect(path)) as conn, conn:
            conn.executescript("""
                CREATE TABLE workflow_runs (id TEXT, run_id TEXT, workflow_id TEXT, workflow_name TEXT,
                    status TEXT, created_at REAL, updated_at REAL, started_at REAL, completed_at REAL, context_json TEXT);
                INSERT INTO workflow_runs VALUES ('run-1','run-1','wf-1','fixture','completed',1,2,1,2,'{}');
                CREATE TABLE workflow_steps (id TEXT, step_id TEXT, run_id TEXT, workflow_run_id TEXT, name TEXT,
                    step_name TEXT, node_id TEXT, status TEXT, started_at REAL, completed_at REAL, error TEXT);
                INSERT INTO workflow_steps VALUES ('step-1','step-1','run-1','run-1','check','check','step-1','completed',1,2,NULL);
            """)
        empty, missing = self.root / "empty.sqlite", self.root / "missing.sqlite"
        with closing(sqlite3.connect(empty)):
            pass
        store = FactoryStore(self.root / "reader.sqlite", durable_db_paths=(path, empty, missing))
        before = path.read_bytes()
        with patch.object(sqlite3, "connect", wraps=sqlite3.connect) as connect:
            runs = store.read_durable_runs()
        self.assertEqual(len(runs), 1)
        self.assertIn("run-1", json.dumps(runs))
        self.assertIn("completed", json.dumps(runs[0]["steps"]))
        calls = [c for c in connect.call_args_list if str(path) in str(c.args[0])]
        self.assertTrue(calls, "durable DB must be opened through sqlite3")
        for call in calls:
            self.assertTrue(call.kwargs.get("uri"))
            self.assertEqual(parse_qs(urlsplit(str(call.args[0])).query).get("mode"), ["ro"])
        self.assertEqual(path.read_bytes(), before)
        self.assertFalse(missing.exists())

    def test_http_security_and_reads(self):
        for host in ("0.0.0.0", "::"):
            with self.subTest(host=host), self.assertRaises(ValueError):
                server = create_server(host, 0, self.store, self.bus, self.auth)
                self.addCleanup(server.server_close)
        server = self.start()
        for method, path in (("GET", "/health"), ("POST", "/api/proposals")):
            self.assertEqual(
                self.request(server, method, path, headers={"Host": "evil.example"})[0], 421
            )
        self.assertEqual(self.request(server, "POST", "/api/proposals", raw=b"x" * 65537)[0], 413)
        for raw, headers in ((b"{", {}), (b"", {"Content-Length": "bad"})):
            self.assertEqual(
                self.request(server, "POST", "/api/proposals", raw=raw, headers=headers)[0], 400
            )
        expected = {
            "/health": {"ok": True, "service": "sov-client", "paused": False},
            "/api/snapshot": self.store.snapshot(),
            "/api/backlog": {"visions": [], "degraded": False},
        }
        for path, value in expected.items():
            status, _, body = self.request(server, "GET", path)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body), value)

        def broken():
            raise RuntimeError("fixture backlog unavailable")

        for callback, expected in (
            (
                lambda: {"visions": ["fixture"], "degraded": False},
                {"visions": ["fixture"], "degraded": False},
            ),
            (broken, {"visions": [], "degraded": True}),
        ):
            status, _, body = self.request(self.start(backlog_fn=callback), "GET", "/api/backlog")
            self.assertEqual(status, 200)
            value = json.loads(body)
            self.assertEqual({k: value[k] for k in expected}, expected)
            if value["degraded"]:
                self.assertTrue(value["error"])

    def test_http_sse(self):
        server = self.start()
        status, headers, body = self.request(server, "GET", "/events?once=1")
        self.assertEqual(status, 200)
        self.assertTrue(headers["Content-Type"].startswith("text/event-stream"))
        self.assertEqual(headers["Cache-Control"], "no-cache")
        self.assertIn("factory.snapshot", [e["type"] for e in self.sse(body)])
        first = self.bus.publish("test.first", {})
        second = self.bus.publish("test.second", {"value": 2})
        status, _, body = self.request(
            server, "GET", "/events?once=1", headers={"Last-Event-ID": first["id"]}
        )
        self.assertEqual(status, 200)
        self.assertEqual(self.sse(body), [second])

    def test_http_authorized_transitions(self):
        server = self.start()
        self.assertEqual(self.request(server, "POST", "/api/proposals", self.proposal)[0], 403)
        status, _, body = self.request(
            server,
            "POST",
            "/api/proposals",
            self.proposal,
            self.signed("proposal.create", self.proposal),
        )
        self.assertEqual(status, 201)
        proposal_id = json.loads(body)["id"]
        path = f"/api/proposals/{proposal_id}/decide"
        payload = {"decision": "approve"}
        signed_payload = {"proposal_id": proposal_id, **payload}
        self.assertEqual(self.request(server, "POST", path, payload)[0], 403)
        headers = self.signed("proposal.decide", signed_payload)
        self.assertEqual(self.request(server, "POST", path, payload, headers)[0], 200)
        self.assertEqual(self.request(server, "POST", path, payload, headers)[0], 409)
        self.assertEqual(
            [s["status"] for s in self.store.snapshot()["scheduled_sprints"]], ["queued"]
        )
        payload = {"paused": True, "reason": "human review"}
        path = "/api/sprints/pause"
        self.assertEqual(self.request(server, "POST", path, payload)[0], 403)
        self.assertFalse(self.store.is_paused()["paused"])
        self.assertEqual(
            self.request(server, "POST", path, payload, self.signed("control.pause", payload))[0],
            200,
        )
        self.assertTrue(self.store.is_paused()["paused"])
        self.assertEqual(
            self.request(
                server,
                "POST",
                "/api/sprints/schedule",
                self.sprint,
                self.signed("sprint.schedule", self.sprint),
            )[0],
            409,
        )
        self.assertEqual(len(self.store.snapshot()["scheduled_sprints"]), 1)
        types = {e["type"] for e in self.bus.since(0)[0]}
        self.assertTrue(
            {"proposal.created", "proposal.decided", "sprint.scheduled", "control.pause_changed"}
            <= types
        )

    def test_ipv6_loopback(self):
        try:
            with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as probe:
                probe.bind(("::1", 0))
        except OSError as error:
            if error.errno in {
                errno.EAFNOSUPPORT,
                errno.EPROTONOSUPPORT,
                errno.EADDRNOTAVAIL,
                errno.ENETUNREACH,
                errno.ENODEV,
            }:
                self.skipTest(f"OS has no IPv6 loopback: {error}")
            raise
        server = self.start("::1")
        self.assertEqual(server.address_family, socket.AF_INET6)
        status, _, body = self.request(server, "GET", "/health")
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)["ok"])


if __name__ == "__main__":
    unittest.main()
