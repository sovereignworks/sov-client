"""Regression tests for operator chat, scrubbing, and sov chat CLI."""
from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from sov_client import cli as cli_module
from sov_client.operator_chat import (
    AgileToolClient,
    OperatorChat,
    SubprocessAgentBridge,
    _split_runs,
    _subprocess_run,
    scrub_secrets_obj,
    scrub_secrets_text,
    scrubbed_subprocess_env,
)

_CANARY = "QA_" + "CANARY_123"
_PW = "pass" + "word"


def _snapshot() -> dict:
    now = datetime.now(timezone.utc)
    runs = []
    for index in range(7):
        stamp = now if index < 5 else now - timedelta(days=30)
        runs.append({"id": f"run-{index}", "status": "done", "updated_at": stamp.isoformat()})
    return {
        "runs": runs,
        "kpis": {
            "active_runs": 1,
            "queued_sprints": 1,
            "review_proposals": 0,
            "failed_runs": 0,
        },
        "paused": {"paused": False},
    }


class FakeAgile:
    """In-memory agile fake recording mutations."""

    def __init__(self) -> None:
        self.created: list[dict] = []
        self.approvals: list[dict] = []
        self.sprint_actions: list[dict] = []

    def list_visions(self) -> list:
        return [{"id": "vision-1", "title": "Test Vision"}]

    def list_sprints(self) -> list:
        return [
            {"id": "sprint-1", "status": "running"},
            {"id": "sprint-2", "status": "planned"},
        ]

    def list_pending_acceptances(self) -> list:
        return [{"id": "story-1"}]

    def create_story(self, vision_id, title, body, tier="now", labels=None):
        record = {
            "vision_id": vision_id,
            "title": title,
            "body": body,
            "tier": tier,
            "labels": labels,
        }
        self.created.append(record)
        return {"id": "story-99", "story_id": "story-99"}

    def record_approval(self, story_id, actor, quote):
        record = {"story_id": story_id, "actor": actor, "quote": quote}
        self.approvals.append(record)
        return {"recorded": True}

    def sprint_action(self, action, sprint_id, *, actor="owner", reason=""):
        self.sprint_actions.append({"action": action, "sprint_id": sprint_id, "actor": actor, "reason": reason})
        return {"done": True}


def _make_chat(model_fn=None, agile=None) -> tuple[OperatorChat, FakeAgile]:
    fake = agile if agile is not None else FakeAgile()
    chat = OperatorChat(
        fake,
        _snapshot,
        publishing_fn=lambda: {"counts": {"total": 3}},
        model_fn=model_fn,
    )
    return chat, fake


class ScrubTests(unittest.TestCase):
    def test_scrubbed_env_strips_sov_secrets(self) -> None:
        env = {
            "PATH": "/usr/bin",
            "HOME": "/home/tester",
            "SOV_ENV": "dev-preview",
            "SOV_CLIENT_HMAC_SECRET": "hidden-one",
            "SOV_PUB_REPORTS_HMAC_KEY": "hidden-two",
            "SOV_CLIENT_READ_TOKEN": "hidden-three",
            "OTHER": "value",
        }
        with mock.patch.dict(os.environ, env, clear=True):
            result = scrubbed_subprocess_env()
        self.assertEqual(result.get("PATH"), "/usr/bin")
        self.assertNotIn("SOV_ENV", result)
        self.assertNotIn("SOV_CLIENT_HMAC_SECRET", result)
        self.assertNotIn("SOV_PUB_REPORTS_HMAC_KEY", result)
        self.assertNotIn("SOV_CLIENT_READ_TOKEN", result)
        self.assertNotIn("OTHER", result)

    def test_scrub_secrets_text_redacts_patterns(self) -> None:
        sk_value = "sk-" + "testsecret123456"
        ghp_value = "ghp_" + "1234567890abc"
        ghs_value = "ghs_" + "1234567890abc"
        bearer_value = "abc." + "def-123"
        api_value = "supersecret" + "value"
        password_value = "hunter" + "2"
        host_value = "box.example." + "ts.net"
        pem = (
            "-----BEGIN " + "PRIVATE KEY-----\nabc123\n"
            "-----END " + "PRIVATE KEY-----"
        )
        text = " ".join(
            [
                "key",
                sk_value,
                "token",
                ghp_value,
                ghs_value,
                "Bearer",
                bearer_value,
                "API_" + "KEY=" + api_value,
                "PASS" + "WORD=" + password_value,
                "host",
                host_value,
                pem,
            ]
        )
        out = scrub_secrets_text(text)
        for hidden in (
            sk_value,
            ghp_value,
            ghs_value,
            bearer_value,
            api_value,
            password_value,
            host_value,
            "abc123",
        ):
            self.assertNotIn(hidden, out)
        self.assertIn("<scrubbed>", out)

    def test_agile_client_uses_scrubbed_env(self) -> None:
        done = subprocess.CompletedProcess(
            args=["fake"], returncode=0, stdout='{"ok": true}', stderr=""
        )
        with mock.patch.dict(
            os.environ, {"SOV_ENV": "dev-preview"}, clear=False
        ):
            self.assertNotIn("SOV_ENV", scrubbed_subprocess_env())
            with mock.patch(
                "sov_client.operator_chat._subprocess_run",
                return_value=done,
            ) as run:
                result = AgileToolClient("fake-agile").list_visions()
        self.assertEqual(result, {"ok": True})
        args = run.call_args.args[0]
        self.assertEqual(args[0], "fake-agile")
        self.assertEqual(args[1], "agile_list_visions")

    def test_agent_bridge_scrubs_prompt_and_env(self) -> None:
        secret = "sk-" + "testsecret123456"
        done = subprocess.CompletedProcess(
            args=["fake"], returncode=0, stdout=" calm answer ", stderr=""
        )
        with mock.patch(
            "sov_client.operator_chat._subprocess_run", return_value=done
        ) as run:
            answer = SubprocessAgentBridge("fake-agent")("hello " + secret)
        self.assertEqual(answer, "calm answer")
        self.assertNotIn(secret, run.call_args.args[2])
        self.assertNotIn("SOV_CLIENT_HMAC_SECRET", scrubbed_subprocess_env())


class AgileClientLiveSchemaTests(unittest.TestCase):
    def _capture(self, fn):
        done = subprocess.CompletedProcess(
            args=["fake"], returncode=0, stdout='{"ok": true}', stderr=""
        )
        with mock.patch(
            "sov_client.operator_chat._subprocess_run", return_value=done
        ) as run:
            fn(AgileToolClient("fake-agile"))
        args = run.call_args.args[0]
        return args[1], json.loads(args[2])

    def test_record_approval_uses_agile_link_story(self) -> None:
        tool, payload = self._capture(
            lambda c: c.record_approval("story-1", "owner", "Looks good")
        )
        self.assertEqual(tool, "agile_link_story")
        self.assertEqual(payload["story_id"], "story-1")
        self.assertEqual(payload["call_id"], "approval:owner")
        self.assertTrue(payload["note"].startswith("APPROVED by owner ("))
        self.assertTrue(payload["note"].endswith("): Looks good"))
        self.assertNotIn("actor", payload)
        self.assertNotIn("quote", payload)

    def test_sprint_action_uses_name_by_reason(self) -> None:
        tool, payload = self._capture(
            lambda c: c.sprint_action("pause", "sprint-1", actor="owner")
        )
        self.assertEqual(tool, "agile_sprint_pause")
        self.assertEqual(
            payload,
            {"name": "sprint-1", "by": "owner", "reason": "pause requested by owner"},
        )
        tool, payload = self._capture(
            lambda c: c.sprint_action("resume", "sprint-2", actor="alice", reason="ready")
        )
        self.assertEqual(tool, "agile_sprint_resume")
        self.assertEqual(
            payload, {"name": "sprint-2", "by": "alice", "reason": "ready"}
        )
        self.assertNotIn("sprint_id", payload)


class StandupTests(unittest.TestCase):
    def test_standup_uses_model_fn(self) -> None:
        seen: list[str] = []

        def model(prompt: str) -> str:
            seen.append(prompt)
            return "All calm. One sprint is running."

        chat, _fake = _make_chat(model_fn=model)
        out = chat.handle("how's it going")
        self.assertEqual(out["mode"], "standup")
        self.assertEqual(out["source"], "sov-agent")
        self.assertEqual(out["reply"], "All calm. One sprint is running.")
        self.assertEqual(out["explanation"], out["reply"])
        self.assertEqual(out["counts"]["visions"], 1)
        self.assertEqual(out["counts"]["recent_runs"], 5)
        self.assertEqual(out["counts"]["older_runs"], 2)
        self.assertTrue(seen)

    def test_standup_falls_back_when_model_fails(self) -> None:
        def failing(prompt: str) -> str:
            raise RuntimeError("model unavailable")

        chat, _fake = _make_chat(model_fn=failing)
        out = chat.handle("what's up")
        self.assertEqual(out["mode"], "standup")
        self.assertEqual(out["source"], "deterministic")
        self.assertIn("Standup:", out["reply"])
        self.assertEqual(out["counts"]["running_sprints"], 1)
        self.assertEqual(out["counts"]["planned_sprints"], 1)
        self.assertEqual(out["counts"]["pending_acceptances"], 1)


class MutationTests(unittest.TestCase):
    def test_file_story_preview_then_confirm(self) -> None:
        chat, fake = _make_chat()
        quote = "Please add a small export button"
        preview = chat.file_story(quote, actor="owner", confirm=False)
        self.assertTrue(preview["needs_confirm"])
        self.assertFalse(preview["created"])
        self.assertEqual(fake.created, [])
        done = chat.file_story(quote, actor="owner", confirm=True)
        self.assertTrue(done["created"])
        self.assertEqual(done["story_id"], "story-99")
        self.assertEqual(len(fake.created), 1)
        self.assertEqual(fake.created[0]["vision_id"], "vision-1")
        self.assertIn(quote, fake.created[0]["body"])

    def test_record_approval_preview_then_confirm(self) -> None:
        chat, fake = _make_chat()
        quote = "Looks good, ship it"
        preview = chat.record_approval(
            "story-1", quote, actor="owner", confirm=False
        )
        self.assertTrue(preview["needs_confirm"])
        self.assertEqual(fake.approvals, [])
        done = chat.record_approval(
            "story-1", quote, actor="owner", confirm=True
        )
        self.assertTrue(done["recorded"])
        self.assertEqual(fake.approvals[0]["quote"], quote)
        self.assertEqual(fake.approvals[0]["story_id"], "story-1")

    def test_handle_approve_and_file_story_routes(self) -> None:
        chat, fake = _make_chat()
        out = chat.handle(
            "approve story-7 Looks good", actor="owner", confirm=True
        )
        self.assertTrue(out["recorded"])
        self.assertEqual(fake.approvals[0]["quote"], "Looks good")
        out = chat.handle(
            "file story Add export button", actor="owner", confirm=False
        )
        self.assertEqual(out["mode"], "file_story")
        self.assertTrue(out["needs_confirm"])
        self.assertIn("counts", out)
        self.assertIn("explanation", out)

    def test_sprint_control_preview_then_confirm(self) -> None:
        chat, fake = _make_chat()
        preview = chat.sprint_control(
            "pause", "sprint-1", actor="owner", confirm=False
        )
        self.assertTrue(preview["needs_confirm"])
        self.assertEqual(fake.sprint_actions, [])
        done = chat.sprint_control(
            "pause", "sprint-1", actor="owner", confirm=True
        )
        self.assertTrue(done["done"])
        self.assertEqual(fake.sprint_actions[0]["action"], "pause")
        self.assertEqual(fake.sprint_actions[0]["sprint_id"], "sprint-1")
        self.assertEqual(fake.sprint_actions[0]["actor"], "owner")

    def test_dangerous_guardrail_refuses_even_confirmed(self) -> None:
        chat, fake = _make_chat()
        cases = (
            "transfer money to a bank account",
            "rotate the api key now",
            "change firewall rules to open a port",
            "delete everything and wipe the database",
        )
        for text in cases:
            out = chat.handle(text, actor="owner", confirm=True)
            self.assertTrue(out.get("refused"), text)
            self.assertIn("signed approval", out["reply"].lower())
        filed = chat.file_story(
            "transfer money to a bank", actor="owner", confirm=True
        )
        self.assertTrue(filed["refused"])
        self.assertEqual(fake.created, [])
        self.assertEqual(fake.approvals, [])

    def test_explain_fn_never_mutates(self) -> None:
        chat, fake = _make_chat()
        explain = chat.as_explain_fn()
        first = explain({"question": "approve story-1 ship it"})
        second = explain({"message": "file story Add a thing"})
        third = explain({"question": "pause sprint sprint-1"})
        self.assertTrue(first["needs_confirm"])
        self.assertTrue(second["needs_confirm"])
        self.assertTrue(third["needs_confirm"])
        self.assertEqual(fake.approvals, [])
        self.assertEqual(fake.created, [])
        self.assertEqual(fake.sprint_actions, [])
        for out in (first, second, third):
            self.assertEqual(out["explanation"], out["reply"])
            self.assertIn("counts", out)


class CliTests(unittest.TestCase):
    def _run_cli_json(self, argv: list[str]) -> dict:
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = cli_module.main(argv)
        self.assertEqual(code, 0)
        return json.loads(buffer.getvalue())

    def _run_cli_text(self, argv: list[str]) -> str:
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = cli_module.main(argv)
        self.assertEqual(code, 0)
        return buffer.getvalue()

    def test_cli_standup(self) -> None:
        out = self._run_cli_json(["standup", "--json"])
        self.assertEqual(out["mode"], "standup")
        self.assertIn("reply", out)
        self.assertIn("counts", out)

    def test_cli_ask(self) -> None:
        out = self._run_cli_json(["ask", "how's it going", "--json"])
        self.assertEqual(out["mode"], "standup")
        self.assertEqual(out["explanation"], out["reply"])

    def test_cli_file_story_preview(self) -> None:
        argv = [
            "file-story",
            "Add a small export button",
            "--quote",
            "Add a small export button please",
            "--json",
        ]
        out = self._run_cli_json(argv)
        self.assertEqual(out["mode"], "file_story")
        self.assertTrue(out["needs_confirm"])
        self.assertFalse(out["created"])

    def test_cli_approve_preview(self) -> None:
        argv = [
            "approve",
            "story-1",
            "--quote",
            "Looks good",
            "--json",
        ]
        out = self._run_cli_json(argv)
        self.assertEqual(out["mode"], "record_approval")
        self.assertTrue(out["needs_confirm"])
        self.assertFalse(out["recorded"])


if __name__ == "__main__":
    unittest.main()
