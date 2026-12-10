import http.client
import io
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from sov_client import agent_bridge
from sov_client.events import EventBus
from sov_client.operator_chat import OperatorChat
from sov_client.publishing_hub import fetch_live_targets, make_live_targets_fn, parse_live_targets
from sov_client.server import create_server
from sov_client.store import FactoryStore, HumanAuthority

USER = "alice@example.com"


def _start(git_sha=None):
    store = FactoryStore(Path(tempfile.mkdtemp()) / "state.db")
    srv = create_server(
        "127.0.0.1",
        0,
        store,
        EventBus(),
        HumanAuthority(b"0123456789abcdef0123"),
        trusted_proxy_users=(USER,),
        git_sha=git_sha,
    )
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _req(srv, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=5)
    payload = json.dumps(body) if body is not None else None
    conn.request(method, path, body=payload, headers=headers or {})
    resp = conn.getresponse()
    data = resp.read()
    conn.close()
    return resp.status, json.loads(data) if data else {}


def _proxy(srv):
    return {
        "Tailscale-User-Login": USER,
        "Origin": f"http://127.0.0.1:{srv.server_address[1]}",
        "Content-Type": "application/json",
    }


class HealthBridgeApprovalsTests(unittest.TestCase):
    def setUp(self):
        self.servers = []

    def tearDown(self):
        for srv in self.servers:
            srv.shutdown()
            srv.server_close()

    def start(self, git_sha=None):
        srv = _start(git_sha)
        self.servers.append(srv)
        return srv

    def test_live_targets_fetch_and_standup(self):
        raw = " uat = https://uat.example/// , prod=https://prod.example/, bad.name=https://uat.example, =https://prod.example, bad=ftp://uat.example, missing "
        targets = {"uat": "https://uat.example", "prod": "https://prod.example"}
        self.assertEqual(parse_live_targets(raw), targets)
        self.assertEqual(parse_live_targets(None), {})
        self.assertEqual(
            parse_live_targets("dev_1-x=http://uat.example/"), {"dev_1-x": "http://uat.example"}
        )
        self.assertIsNone(make_live_targets_fn("invalid"))
        responses = {
            "https://uat.example/health": {"ok": True, "git_sha": "01154301abcdef"},
            "https://uat.example/api/reports": {
                "books": [{"error_count": "2"}, {"error_count": None}]
            },
        }
        http = mock.Mock(side_effect=lambda url: responses[url])
        expected = {
            "uat": {"ok": True, "git_sha": "01154301abcd", "books": 2, "errors": 2},
            "prod": {"ok": False, "error": "unreachable"},
        }
        self.assertEqual(fetch_live_targets(targets, http_fn=http), expected)
        self.assertEqual(
            http.call_args_list,
            [
                mock.call("https://uat.example/health"),
                mock.call("https://uat.example/api/reports"),
                mock.call("https://prod.example/health"),
            ],
        )
        chat = OperatorChat(
            None, lambda: {}, live_targets_fn=make_live_targets_fn(raw, http_fn=http)
        )
        summary = "Live apps: uat=OK(01154301abcd, 2 books, 2 err), prod=DOWN."
        self.assertIn(summary, chat.standup()["reply"].splitlines())
        self.assertIn(summary, chat.handle("live deployment health status")["reply"])
        chat.model_fn = lambda prompt: "Model standup."
        self.assertIn(summary, chat.standup()["reply"].splitlines())
        chat.live_targets_fn = mock.Mock(side_effect=RuntimeError("offline"))
        self.assertEqual(chat.build_live_context()["live_targets"], {})

    def test_bridge_fails_closed_without_env(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with mock.patch.object(sys, "stdin", io.StringIO("hello")):
                with mock.patch.object(sys, "stderr", io.StringIO()):
                    self.assertEqual(agent_bridge.main(), 1)
        with mock.patch.dict(
            os.environ, {"SOV_AGENT_V1_URL": "https://example.invalid"}, clear=True
        ):
            with mock.patch.object(sys, "stdin", io.StringIO("hello")):
                with mock.patch.object(sys, "stderr", io.StringIO()):
                    self.assertEqual(agent_bridge.main(), 1)

    def test_bridge_returns_answer_from_http_fn(self):
        seen = {}

        def fake(method, url, headers, payload):
            if method == "POST":
                seen.update(payload)
                return {"id": "c1", "state": "running"}
            return {"state": "completed", "outcome": {"answer": "done"}}

        answer = agent_bridge.call_agent(
            "hi", broker_url="https://example.invalid", token="x" * 20, http_fn=fake
        )
        self.assertEqual(answer, "done")
        self.assertEqual(seen["schema_version"], 1)
        self.assertTrue(seen["deadline_s"] >= 30)
        self.assertEqual(
            seen["select"], {"client": "codex", "service": "openai-sub", "model": "gpt-6-astra"}
        )

    def test_bridge_prefers_idle_lane_from_capacity(self):
        cap = {
            "clients": {
                "codex": {"workers_unheld": 1, "running_or_queued": 4},
                "muse": {"workers_unheld": 1, "running_or_queued": 0},
            }
        }
        fake = lambda m, u, h, p: (
            cap if u.endswith("/v1/capacity") else {"answer": p["select"]["client"]}
        )
        self.assertEqual(
            agent_bridge.call_agent("hi", broker_url="https://x", token="t", http_fn=fake), "muse"
        )

    def test_bridge_skips_fully_held_lane(self):
        for held, unheld in ((["a", "b", "c"], 3), ([], 0)):
            with self.subTest(held=held, unheld=unheld):
                cap = {
                    "clients": {
                        "codex": {"workers": 3, "held_runs": held, "workers_unheld": unheld},
                        "muse": {"workers": 1, "workers_unheld": 1},
                    }
                }
                calls = []

                def fake(method, url, headers, payload):
                    if url.endswith("/v1/capacity"):
                        return cap
                    calls.append(payload["select"]["client"])
                    return {"answer": "ok"}

                self.assertEqual(
                    agent_bridge._ordered_lanes("https://x", {}, fake), (agent_bridge.LANES[1],)
                )
                self.assertEqual(
                    agent_bridge.call_agent("hi", broker_url="https://x", token="t", http_fn=fake),
                    "ok",
                )
                self.assertEqual(calls, ["muse"])

    def test_bridge_fails_over_immediately_on_queued(self):
        calls = []
        fake = lambda m, u, h, p: (
            {}
            if u.endswith("/v1/capacity")
            else (
                calls.append(p["select"]["client"])
                or ({"id": "c1", "state": "queued"} if len(calls) == 1 else {"answer": "ok"})
            )
        )
        with mock.patch.object(agent_bridge.time, "sleep") as slp:
            self.assertEqual(
                agent_bridge.call_agent("hi", broker_url="https://x", token="t", http_fn=fake), "ok"
            )
        slp.assert_not_called()

    def test_health_git_sha_included_and_omitted(self):
        srv = self.start(git_sha="a" * 40)
        status, body = _req(srv, "GET", "/health", headers=_proxy(srv))
        self.assertEqual(status, 200)
        self.assertEqual(body["git_sha"], "a" * 40)
        srv2 = self.start(git_sha=None)
        status, body = _req(srv2, "GET", "/health", headers=_proxy(srv2))
        self.assertEqual(status, 200)
        self.assertNotIn("git_sha", body)

    def test_approvals_reject_without_proxy_or_origin(self):
        srv = self.start()
        payload = {"title": "T", "repo": "r", "risk_tier": "low", "oracles": ["ok"]}
        status, _ = _req(
            srv, "POST", "/api/approvals", payload, {"Content-Type": "application/json"}
        )
        self.assertEqual(status, 403)
        headers = {"Tailscale-User-Login": USER, "Content-Type": "application/json"}
        status, _ = _req(srv, "POST", "/api/approvals", payload, headers)
        self.assertEqual(status, 403)

    def test_approvals_create_decide_and_hash_mismatch(self):
        srv = self.start()
        headers = _proxy(srv)
        payload = {
            "title": "Ship it",
            "repo": "org/repo",
            "risk_tier": "low",
            "oracles": ["tests pass"],
            "summary": "Small change",
        }
        status, prop = _req(srv, "POST", "/api/approvals", payload, headers)
        self.assertEqual(status, 201)
        self.assertTrue(prop["content_hash"])
        pid = prop["proposal_id"]
        path = f"/api/approvals/{pid}/decide"
        status, _ = _req(
            srv, "POST", path, {"decision": "approve", "content_hash": "0" * 64}, headers
        )
        self.assertEqual(status, 409)
        status, body = _req(
            srv,
            "POST",
            path,
            {"decision": "approve", "content_hash": prop["content_hash"]},
            headers,
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "approved")


if __name__ == "__main__":
    unittest.main()
