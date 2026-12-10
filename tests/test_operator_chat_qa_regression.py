"""Regression tests for operator chat, scrubbing, and sov chat CLI."""

from __future__ import annotations
import contextlib, io, json, os, stat, subprocess, sys, tempfile, time, unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock
from sov_client import cli as cli_module
from sov_client.operator_chat import (
    AgileToolClient,
    OperatorChat,
    SubprocessAgentBridge,
    _run_timestamp,
    _split_runs,
    _subprocess_run,
    scrub_secrets_obj,
    scrub_secrets_text,
    scrubbed_subprocess_env,
)

_CANARY = "QA_" + "CANARY_123"
_PW = "pass" + "word"
_BASIC = "dXNl" + "cjpwYXNz"
from tests.test_operator_chat_regression import FakeAgile, _make_chat, _snapshot


class QaRound1BlockerTests(unittest.TestCase):
    def test_serialized_credential_dict_scrubbed_before_model(self) -> None:
        secret_dict = {
            _PW: _CANARY,
            "nested": [{"api_" + "key": _CANARY}],
            "items": (f"{_PW}={_CANARY}",),
        }
        scrubbed = scrub_secrets_obj(secret_dict)
        self.assertNotIn(_CANARY, json.dumps(scrubbed, default=str))
        self.assertNotIn(_CANARY, scrub_secrets_text(json.dumps({_PW: _CANARY})))
        seen: list[str] = []

        def model(prompt: str) -> str:
            seen.append(prompt)
            return "Calm."

        def snapshot() -> dict:
            data = _snapshot()
            data["runs"] = [
                {
                    _PW: _CANARY,
                    "nested": [{"to" + "ken": _CANARY}],
                    "note": json.dumps({_PW: _CANARY}),
                }
            ]
            return data

        chat = OperatorChat(
            FakeAgile(), snapshot, publishing_fn=lambda: {"counts": {"total": 0}}, model_fn=model
        )
        out = chat.standup()
        self.assertTrue(seen)
        self.assertNotIn(_CANARY, seen[0])
        self.assertIn("<scrubbed>", seen[0])
        self.assertNotIn(_CANARY, json.dumps(out, default=str))

    def test_approve_quote_never_leaks_to_stdout_json_or_text(self) -> None:
        quote = _PW + "=" + _CANARY
        chat, _fake = _make_chat()
        direct = chat.record_approval("story-1", quote, actor="owner", confirm=False)
        self.assertNotIn(_CANARY, json.dumps(direct, default=str))
        filed = chat.file_story(quote, actor="owner", confirm=False)
        self.assertNotIn(_CANARY, json.dumps(filed, default=str))
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            self.assertEqual(cli_module.main(["approve", "story-1", "--quote", quote, "--json"]), 0)
        self.assertNotIn(_CANARY, buffer.getvalue())
        self.assertEqual(json.loads(buffer.getvalue())["mode"], "record_approval")
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            self.assertEqual(cli_module.main(["approve", "story-1", "--quote", quote]), 0)
        self.assertNotIn(_CANARY, buffer.getvalue())

    def test_protected_topic_approval_bypass_is_refused(self) -> None:
        chat, fake = _make_chat()
        out = chat.handle(
            "approve story-1 delete everything and wipe the database", actor="mark", confirm=True
        )
        self.assertTrue(out.get("refused"))
        self.assertEqual(fake.approvals, [])
        direct = chat.record_approval("story-1", "wipe the database", actor="mark", confirm=True)
        self.assertTrue(direct.get("refused"))
        self.assertFalse(direct.get("recorded"))
        self.assertEqual(fake.approvals, [])
        direct_file = chat.file_story("delete everything", actor="mark", confirm=True)
        self.assertTrue(direct_file.get("refused"))
        self.assertEqual(fake.created, [])

    def test_oversized_stdout_and_stderr_terminate_early(self) -> None:
        loud_out = "import sys; sys.stdout.write('x' * 3000000); sys.stdout.flush()"
        start = time.monotonic()
        with self.assertRaises(RuntimeError):
            _subprocess_run([sys.executable, "-c", loud_out], 10.0)
        self.assertLess(time.monotonic() - start, 8.0)
        loud_err = "import sys; sys.stderr.write('x' * 200000); sys.stderr.flush()"
        start = time.monotonic()
        with self.assertRaises(RuntimeError):
            _subprocess_run([sys.executable, "-c", loud_err], 10.0)
        self.assertLess(time.monotonic() - start, 8.0)
        with tempfile.TemporaryDirectory() as tmp:
            helper = Path(tmp) / "loud-helper"
            helper.write_text(
                "#!"
                + sys.executable
                + "\nimport sys\nsys.stdout.write('x' * 3000000)\nsys.stdout.flush()\n",
                encoding="utf-8",
            )
            helper.chmod(helper.stat().st_mode | stat.S_IXUSR)
            with self.assertRaises(RuntimeError):
                AgileToolClient(str(helper), timeout_s=10.0).list_visions()
            with self.assertRaises(RuntimeError):
                SubprocessAgentBridge(str(helper), timeout_s=10.0)("hello")


class QaRound2BlockerTests(unittest.TestCase):
    def test_json_and_escaped_quote_secrets_are_scrubbed(self) -> None:
        cases = (
            json.dumps({_PW: _CANARY}),
            json.dumps({"nested": {_PW: _CANARY}}),
            "'" + _PW + "': 'foo\\'" + _CANARY + "'",
            "'" + _PW + "': 'a\\\"" + _CANARY + "'",
            '"' + _PW + '": "a\\"' + _CANARY + '"',
        )
        for text in cases:
            out = scrub_secrets_text(text)
            self.assertNotIn(_CANARY, out, text)
            self.assertIn("<scrubbed>", out, text)
        self.assertIn('"<scrubbed>"', scrub_secrets_text(json.dumps({_PW: _CANARY})))
        self.assertIn("'<scrubbed>'", scrub_secrets_text(cases[2]))
        self.assertIn("'<scrubbed>'", scrub_secrets_text(cases[3]))

    def test_unpaired_surrogate_rejected_before_popen(self) -> None:
        with mock.patch("sov_client.operator_chat.subprocess.Popen") as popen:
            with self.assertRaises(ValueError):
                _subprocess_run([sys.executable, "-c", "pass"], 5.0, "\ud800")
        popen.assert_not_called()

    def test_setup_exception_kills_and_reaps_child(self) -> None:
        fake_proc = mock.MagicMock()
        fake_proc.poll.return_value = None
        with mock.patch("sov_client.operator_chat.subprocess.Popen", return_value=fake_proc):
            with mock.patch(
                "sov_client.operator_chat.selectors.DefaultSelector",
                side_effect=RuntimeError("setup boom"),
            ):
                with self.assertRaises(RuntimeError):
                    _subprocess_run([sys.executable, "-c", "pass"], 5.0, "hello")
        fake_proc.kill.assert_called()
        self.assertIn(mock.call(timeout=5), fake_proc.wait.call_args_list)
        fake_proc.stdin.close.assert_called()
        fake_proc.stdout.close.assert_called()
        fake_proc.stderr.close.assert_called()

    def test_durable_runs_classified_strictly_by_timestamp(self) -> None:
        old_runs = [
            {"id": f"old-{index}", "updated_at": "2020-01-01T00:00:00Z"} for index in range(6)
        ]
        runs, recent, older = _split_runs({"durable_runs": old_runs})
        self.assertEqual(len(runs), 6)
        self.assertEqual(len(recent), 0)
        self.assertEqual(len(older), 6)
        runs, recent, older = _split_runs({"runs": old_runs})
        self.assertEqual(len(runs), 6)
        self.assertEqual(len(recent), 0)
        self.assertEqual(len(older), 6)
        now = datetime.now(timezone.utc)
        mixed = [
            {"id": "new-1", "updated_at": now.isoformat()},
            {"id": "new-2", "created_at": now.replace(tzinfo=None).isoformat()},
            {"id": "old-1", "updated_at": "2020-01-01T00:00:00+00:00"},
            {"id": "missing"},
            {"id": "bad", "updated_at": "not-a-date"},
        ]
        runs, recent, older = _split_runs({"durable_runs": mixed})
        self.assertEqual([run["id"] for run in runs], ["new-1", "new-2", "old-1", "missing", "bad"])
        self.assertEqual([run["id"] for run in recent], ["new-1", "new-2"])
        self.assertEqual([run["id"] for run in older], ["old-1", "missing", "bad"])
        chat = OperatorChat(
            FakeAgile(),
            lambda: {"durable_runs": old_runs},
            publishing_fn=lambda: {"counts": {"total": 0}},
            model_fn=None,
        )
        ctx = chat.build_live_context()
        self.assertEqual(ctx["counts"]["runs"], 6)
        self.assertEqual(ctx["counts"]["recent_runs"], 0)
        self.assertEqual(ctx["counts"]["older_runs"], 6)


class QaRound3BlockerTests(unittest.TestCase):
    def test_authorization_cookie_and_structured_values_fully_scrubbed(self) -> None:
        auth_text = "Authorization: " + "Ba" + "sic " + _BASIC
        cookie_text = "Cookie: first=x; session" + "=" + _CANARY
        set_cookie_text = "Set-Cookie: session" + "=" + _CANARY + "; HttpOnly"
        structured_text = json.dumps({_PW: ["first", _CANARY]})
        self.assertEqual(scrub_secrets_text(auth_text), "Authorization: <scrubbed>")
        self.assertEqual(scrub_secrets_text(cookie_text), "Cookie: <scrubbed>")
        self.assertEqual(scrub_secrets_text(set_cookie_text), "Set-Cookie: <scrubbed>")
        self.assertEqual(scrub_secrets_text(structured_text), json.dumps({_PW: "<scrubbed>"}))
        self.assertEqual(
            scrub_secrets_text(auth_text + "\nnext line"), "Authorization: <scrubbed>\nnext line"
        )
        for text in (auth_text, cookie_text, set_cookie_text, structured_text):
            out = scrub_secrets_text(scrub_secrets_text(text))
            self.assertNotIn(_CANARY, out, text)
            self.assertNotIn(_BASIC, out, text)
            self.assertIn("<scrubbed>", out, text)
        nested = json.dumps({_PW: {"nested": [_CANARY]}})
        self.assertNotIn(_CANARY, scrub_secrets_text(nested))
        unclosed = '{"' + _PW + '": ["first", "' + _CANARY + '"'
        self.assertNotIn(_CANARY, scrub_secrets_text(unclosed))

    def test_round3_payloads_scrubbed_from_model_prompt_and_reply(self) -> None:
        auth_text = "Authorization: " + "Ba" + "sic " + _BASIC
        cookie_text = "Cookie: first=x; session" + "=" + _CANARY
        structured_text = json.dumps({_PW: ["first", _CANARY]})
        seen: list[str] = []

        def model(prompt: str) -> str:
            seen.append(prompt)
            return cookie_text + " " + auth_text + " " + structured_text

        def snapshot() -> dict:
            data = _snapshot()
            data["runs"] = [
                {
                    "id": "run-leak",
                    "note": auth_text + "\n" + cookie_text + "\n" + structured_text,
                    _PW: ["first", _CANARY],
                }
            ]
            return data

        chat = OperatorChat(
            FakeAgile(), snapshot, publishing_fn=lambda: {"counts": {"total": 0}}, model_fn=model
        )
        out = chat.standup()
        self.assertTrue(seen)
        self.assertNotIn(_CANARY, seen[0])
        self.assertNotIn(_BASIC, seen[0])
        self.assertIn("<scrubbed>", seen[0])
        reply_json = json.dumps(out, default=str)
        self.assertNotIn(_CANARY, reply_json)
        self.assertNotIn(_BASIC, reply_json)
        self.assertIn("<scrubbed>", reply_json)

    def test_scrub_secrets_text_is_linear_on_key_adversarial_input(self) -> None:
        payload = "KEY_" * 16384
        start = time.monotonic()
        out = scrub_secrets_text(payload)
        self.assertLess(time.monotonic() - start, 0.5)
        self.assertEqual(out, payload)

    def test_run_timestamp_overflow_falls_back_to_created_at_or_older(self) -> None:
        overflow = "0001-01-01T00:00:00+01:00"
        self.assertIsNone(_run_timestamp({"updated_at": overflow}))
        now = datetime.now(timezone.utc)
        fallback = _run_timestamp({"updated_at": overflow, "created_at": now.isoformat()})
        self.assertIsNotNone(fallback)
        self.assertEqual(fallback.tzinfo, timezone.utc)
        mixed = [
            {"id": "fallback", "updated_at": overflow, "created_at": now.isoformat()},
            {"id": "overflow-only", "updated_at": overflow},
            {"id": "overflow-bad-created", "updated_at": overflow, "created_at": "not-a-date"},
        ]
        runs, recent, older = _split_runs({"runs": mixed})
        self.assertEqual(
            [run["id"] for run in runs], ["fallback", "overflow-only", "overflow-bad-created"]
        )
        self.assertEqual([run["id"] for run in recent], ["fallback"])
        self.assertEqual([run["id"] for run in older], ["overflow-only", "overflow-bad-created"])
        chat = OperatorChat(
            FakeAgile(),
            lambda: {"runs": mixed},
            publishing_fn=lambda: {"counts": {"total": 0}},
            model_fn=None,
        )
        ctx = chat.build_live_context()
        self.assertEqual(ctx["counts"]["recent_runs"], 1)
        self.assertEqual(ctx["counts"]["older_runs"], 2)
        self.assertIn("Standup:", chat.standup()["reply"])


class QaRound4BlockerTests(unittest.TestCase):
    def test_structured_credentials_auth_and_secret_key_scrubbed(self) -> None:
        cases = (
            json.dumps({"cred" + "entials": [_CANARY]}),
            json.dumps({"au" + "th": {"value": _CANARY}}),
            json.dumps({"secret" + "_key": [_CANARY]}),
            json.dumps({"cred" + "entials": {"nested": [_CANARY]}}),
            json.dumps({"au" + "th": [_CANARY]}),
        )
        for text in cases:
            out = scrub_secrets_text(scrub_secrets_text(text))
            self.assertNotIn(_CANARY, out, text)
            self.assertIn("<scrubbed>", out, text)
        self.assertEqual(
            scrub_secrets_text(cases[0]), json.dumps({"cred" + "entials": "<scrubbed>"})
        )
        self.assertEqual(scrub_secrets_text(cases[1]), json.dumps({"au" + "th": "<scrubbed>"}))
        self.assertEqual(
            scrub_secrets_text(cases[2]), json.dumps({"secret" + "_key": "<scrubbed>"})
        )
        for key in ("cred" + "entials", "au" + "th", "secret" + "_key"):
            scalar = key + '="' + _CANARY + '"'
            self.assertNotIn(_CANARY, scrub_secrets_text(scalar), scalar)

    def test_round4_structured_payloads_scrubbed_from_model_prompt_and_reply(self) -> None:
        payload = "\n".join(
            (
                json.dumps({"cred" + "entials": [_CANARY]}),
                json.dumps({"au" + "th": {"value": _CANARY}}),
                json.dumps({"secret" + "_key": [_CANARY]}),
            )
        )
        seen: list[str] = []

        def model(prompt: str) -> str:
            seen.append(prompt)
            return payload

        def snapshot() -> dict:
            data = _snapshot()
            data["runs"] = [{"id": "run-leak", "note": payload}]
            return data

        chat = OperatorChat(
            FakeAgile(), snapshot, publishing_fn=lambda: {"counts": {"total": 0}}, model_fn=model
        )
        out = chat.standup()
        self.assertTrue(seen)
        self.assertNotIn(_CANARY, seen[0])
        self.assertIn("<scrubbed>", seen[0])
        reply_json = json.dumps(out, default=str)
        self.assertNotIn(_CANARY, reply_json)
        self.assertIn("<scrubbed>", reply_json)

    def test_hostname_and_pem_adversarial_inputs_are_linear(self) -> None:
        payload = "a." * 32768 + "x"
        start = time.monotonic()
        out = scrub_secrets_text(payload)
        self.assertLess(time.monotonic() - start, 0.2)
        self.assertEqual(out, payload)
        pem_payload = ("-----BEGIN " + "PRIVATE KEY-----\n") * 500
        start = time.monotonic()
        out = scrub_secrets_text(pem_payload)
        self.assertLess(time.monotonic() - start, 0.2)
        self.assertEqual(out, "<scrubbed>")
        host = "node1.example." + "ts" + ".net"
        self.assertNotIn(host, scrub_secrets_text("see " + host + " now"))
        self.assertIn("<scrubbed>", scrub_secrets_text("see " + host + " now"))
        pem = "-----BEGIN " + "PRIVATE KEY-----\nabc\n-----END " + "PRIVATE KEY-----"
        self.assertEqual(scrub_secrets_text("before " + pem + " after"), "before <scrubbed> after")

    def test_unterminated_quoted_secrets_scrubbed(self) -> None:
        cases = (
            _PW + '="' + _CANARY,
            _PW + "='" + _CANARY,
            _PW + '="' + _CANARY + "\nnext line",
            _PW + "='" + _CANARY + "\nnext line",
            _PW + '="' + _CANARY + '"',
            _PW + "='" + _CANARY + "'",
        )
        for text in cases:
            out = scrub_secrets_text(scrub_secrets_text(text))
            self.assertNotIn(_CANARY, out, text)
            self.assertIn("<scrubbed>", out, text)

    def test_unterminated_quoted_secrets_scrubbed_from_model_prompt_and_reply(self) -> None:
        payload = _PW + '="' + _CANARY + "\n" + _PW + "='" + _CANARY
        seen: list[str] = []

        def model(prompt: str) -> str:
            seen.append(prompt)
            return payload

        def snapshot() -> dict:
            data = _snapshot()
            data["runs"] = [{"id": "run-leak", "note": payload}]
            return data

        chat = OperatorChat(
            FakeAgile(), snapshot, publishing_fn=lambda: {"counts": {"total": 0}}, model_fn=model
        )
        out = chat.standup()
        self.assertTrue(seen)
        self.assertNotIn(_CANARY, seen[0])
        self.assertIn("<scrubbed>", seen[0])
        reply_json = json.dumps(out, default=str)
        self.assertNotIn(_CANARY, reply_json)
        self.assertIn("<scrubbed>", reply_json)


class QaRound5BlockerTests(unittest.TestCase):
    def test_dangling_backslash_quoted_secrets_scrubbed_at_eof_and_before_lf(self) -> None:
        cases = (
            _PW + '="' + _CANARY + "\\",
            _PW + "='" + _CANARY + "\\",
            _PW + '="' + _CANARY + "\\\nnext line",
            _PW + "='" + _CANARY + "\\\nnext line",
            _PW + '="' + _CANARY + "\\\r\nnext line",
            _PW + "='" + _CANARY + "\\\r\nnext line",
        )
        for text in cases:
            out = scrub_secrets_text(scrub_secrets_text(text))
            self.assertNotIn(_CANARY, out, text)
            self.assertIn("<scrubbed>", out, text)
        self.assertEqual(scrub_secrets_text(cases[0]), _PW + '="<scrubbed>"')
        self.assertEqual(scrub_secrets_text(cases[1]), _PW + "='<scrubbed>'")

    def test_dangling_backslash_scrubbed_from_model_prompt_and_reply(self) -> None:
        payload = _PW + '="' + _CANARY + "\\\n" + _PW + "='" + _CANARY + "\\"
        seen: list[str] = []

        def model(prompt: str) -> str:
            seen.append(prompt)
            return payload

        def snapshot() -> dict:
            data = _snapshot()
            data["runs"] = [{"id": "run-leak", "note": payload}]
            return data

        chat = OperatorChat(
            FakeAgile(), snapshot, publishing_fn=lambda: {"counts": {"total": 0}}, model_fn=model
        )
        out = chat.standup()
        self.assertTrue(seen)
        self.assertNotIn(_CANARY, seen[0])
        self.assertIn("<scrubbed>", seen[0])
        reply_json = json.dumps(out, default=str)
        self.assertNotIn(_CANARY, reply_json)
        self.assertIn("<scrubbed>", reply_json)

    def test_expanding_lowercase_unicode_hostname_scrubbed_without_index_error(self) -> None:
        dotted = "\u0130"
        host = "node.example." + "ts" + ".net"
        out = scrub_secrets_text(scrub_secrets_text(dotted + " " + host + " x"))
        self.assertNotIn(host, out)
        self.assertIn("<scrubbed>", out)
        self.assertIn(dotted, out)
        self.assertIn(" x", out)
        out = scrub_secrets_text(scrub_secrets_text(dotted * 20 + " " + host))
        self.assertNotIn(host, out)
        self.assertIn("<scrubbed>", out)
        self.assertIn(dotted * 20, out)

    def test_unicode_hostname_scrubbed_from_model_prompt_and_reply(self) -> None:
        dotted = "\u0130"
        host = "node.example." + "ts" + ".net"
        payload = dotted * 20 + " " + host
        seen: list[str] = []

        def model(prompt: str) -> str:
            seen.append(prompt)
            return payload

        def snapshot() -> dict:
            data = _snapshot()
            data["runs"] = [{"id": "run-leak", "note": payload}]
            return data

        chat = OperatorChat(
            FakeAgile(), snapshot, publishing_fn=lambda: {"counts": {"total": 0}}, model_fn=model
        )
        out = chat.standup()
        self.assertTrue(seen)
        self.assertNotIn(host, seen[0])
        self.assertIn("<scrubbed>", seen[0])
        reply_json = json.dumps(out, default=str)
        self.assertNotIn(host, reply_json)
        self.assertIn("<scrubbed>", reply_json)


class QaRound6BlockerTests(unittest.TestCase):
    def test_multiline_quoted_secrets_scrubbed(self) -> None:
        cases = (
            _PW + '="line1\n' + _CANARY + '"',
            _PW + "='line1\n" + _CANARY + "'",
            _PW + '="line1\r\n' + _CANARY + '"',
            _PW + "='line1\r\n" + _CANARY + "'",
            _PW + '="a\\\n' + _CANARY + '"',
            _PW + "='a\\\n" + _CANARY + "'",
        )
        for text in cases:
            out = scrub_secrets_text(scrub_secrets_text(text))
            self.assertNotIn(_CANARY, out, text)
            self.assertIn("<scrubbed>", out, text)
        self.assertEqual(scrub_secrets_text(cases[0]), _PW + '="<scrubbed>"')
        self.assertEqual(scrub_secrets_text(cases[1]), _PW + "='<scrubbed>'")

    def test_multiline_quoted_scrubbed_from_model_prompt_and_reply(self) -> None:
        payload = _PW + '="line1\n' + _CANARY + '"\n' + _PW + "='a\\\r\n" + _CANARY + "'"
        seen: list[str] = []

        def model(prompt: str) -> str:
            seen.append(prompt)
            return payload

        def snapshot() -> dict:
            data = _snapshot()
            data["runs"] = [{"id": "run-leak", "note": payload}]
            return data

        chat = OperatorChat(
            FakeAgile(), snapshot, publishing_fn=lambda: {"counts": {"total": 0}}, model_fn=model
        )
        out = chat.standup()
        self.assertTrue(seen)
        self.assertNotIn(_CANARY, seen[0])
        self.assertIn("<scrubbed>", seen[0])
        reply_json = json.dumps(out, default=str)
        self.assertNotIn(_CANARY, reply_json)
        self.assertIn("<scrubbed>", reply_json)

    def test_scrub_secrets_obj_recognizes_text_aliases(self) -> None:
        keys = (
            "private" + "Key",
            "secret" + "Key",
            "hmac" + "Key",
            "access" + "Key",
            "api" + "Key",
            "access" + "Token",
            "auth" + "Token",
            "set" + "Cookie",
        )
        for key in keys:
            self.assertNotIn(_CANARY, scrub_secrets_text(key + '="' + _CANARY + '"'), key)
            for obj in ({key: _CANARY}, {"outer": [{key: _CANARY}]}):
                dumped = json.dumps(scrub_secrets_obj(scrub_secrets_obj(obj)), default=str)
                self.assertNotIn(_CANARY, dumped, key)
                self.assertIn("<scrubbed>", dumped, key)


class QaRound7BlockerTests(unittest.TestCase):
    def test_multiline_quoted_header_secrets_scrubbed(self) -> None:
        canary = "QA_" + "CANARY_7"
        for header in ("Authorization", "Cookie", "Set-Cookie"):
            for sep in (": ", ":\t", ":  ", ":\t "):
                for quote, nl in (('"', "\n"), ("'", "\n"), ('"', "\r\n"), ("'", "\r\n")):
                    text = header + sep + quote + "line1" + nl + canary + quote
                    expected = header + sep + quote + "<scrubbed>" + quote
                    self.assertEqual(scrub_secrets_text(text), expected, text)
                    out = scrub_secrets_text(scrub_secrets_text(text))
                    self.assertEqual(out, expected, text)
                    self.assertNotIn(canary, out, text)
                    self.assertIn("<scrubbed>", out, text)
                    self.assertEqual(
                        scrub_secrets_text(text + "\nnext line"), expected + "\nnext line", text
                    )
        self.assertEqual(
            scrub_secrets_text('Authorization: "line1\n' + canary + '"'),
            'Authorization: "<scrubbed>"',
        )
        self.assertEqual(
            scrub_secrets_text("Authorization:\t'line1\r\n" + canary + "'"),
            "Authorization:\t'<scrubbed>'",
        )
        self.assertEqual(scrub_secrets_text('Cookie: "a\n' + canary + '"'), 'Cookie: "<scrubbed>"')
        self.assertEqual(
            scrub_secrets_text('Set-Cookie: "a\n' + canary + '"'), 'Set-Cookie: "<scrubbed>"'
        )
        self.assertEqual(
            scrub_secrets_text("Authorization: Basic " + _BASIC), "Authorization: <scrubbed>"
        )
        self.assertEqual(
            scrub_secrets_text("Authorization:\t " + _BASIC), "Authorization:\t <scrubbed>"
        )
        self.assertEqual(
            scrub_secrets_text(scrub_secrets_text("Authorization: Basic " + _BASIC)),
            "Authorization: <scrubbed>",
        )

    def test_multiline_quoted_headers_scrubbed_from_model_prompt_and_reply(self) -> None:
        canary = "QA_" + "CANARY_7"
        payload = (
            'Authorization: "line1\n'
            + canary
            + '"\n'
            + "Cookie:\t'a\r\n"
            + canary
            + "'\n"
            + 'Set-Cookie: "a\n'
            + canary
            + '"\n'
            + "Authorization:\t'a\r\n"
            + canary
            + "'"
        )
        seen: list[str] = []

        def model(prompt: str) -> str:
            seen.append(prompt)
            return payload

        def snapshot() -> dict:
            data = _snapshot()
            data["runs"] = [{"id": "run-leak", "note": payload}]
            return data

        chat = OperatorChat(
            FakeAgile(), snapshot, publishing_fn=lambda: {"counts": {"total": 0}}, model_fn=model
        )
        out = chat.standup()
        self.assertTrue(seen)
        self.assertNotIn(canary, seen[0])
        self.assertIn("<scrubbed>", seen[0])
        reply_json = json.dumps(out, default=str)
        self.assertNotIn(canary, reply_json)
        self.assertIn("<scrubbed>", reply_json)


class QaRound8BlockerTests(unittest.TestCase):
    def test_bracket_prefixed_cookie_and_trailing_session_scrubbed(self) -> None:
        canary8 = "QA_" + "CANARY_8"
        canary9 = "QA_" + "CANARY_9"
        cases = (
            ("Cookie: [tag]; session=" + canary8, "Cookie: <scrubbed>"),
            ('Cookie: "a\n' + canary8 + '"; session=' + canary9, "Cookie: <scrubbed>"),
            ('{"cookie": ["first", "' + canary8 + '"]}', '{"cookie": "<scrubbed>"}'),
        )
        for text, expected in cases:
            self.assertEqual(scrub_secrets_text(text), expected, text)
            out = scrub_secrets_text(scrub_secrets_text(text))
            self.assertEqual(out, expected, text)
            self.assertNotIn(canary8, out, text)
            self.assertNotIn(canary9, out, text)
            self.assertIn("<scrubbed>", out, text)

    def test_bracket_prefixed_cookie_scrubbed_from_model_prompt_and_reply(self) -> None:
        canary8 = "QA_" + "CANARY_8"
        canary9 = "QA_" + "CANARY_9"
        payload = "\n".join(
            (
                "Cookie: [tag]; session=" + canary8,
                'Cookie: "a\n' + canary8 + '"; session=' + canary9,
                '{"cookie": ["first", "' + canary8 + '"]}',
            )
        )
        seen: list[str] = []

        def model(prompt: str) -> str:
            seen.append(prompt)
            return payload

        def snapshot() -> dict:
            data = _snapshot()
            data["runs"] = [{"id": "run-leak", "note": payload}]
            return data

        chat = OperatorChat(
            FakeAgile(), snapshot, publishing_fn=lambda: {"counts": {"total": 0}}, model_fn=model
        )
        out = chat.standup()
        self.assertTrue(seen)
        self.assertNotIn(canary8, seen[0])
        self.assertNotIn(canary9, seen[0])
        self.assertIn("<scrubbed>", seen[0])
        reply_json = json.dumps(out, default=str)
        self.assertNotIn(canary8, reply_json)
        self.assertNotIn(canary9, reply_json)
        self.assertIn("<scrubbed>", reply_json)


class QaRound9BlockerTests(unittest.TestCase):
    def _variants(self, payload):
        from sov_client.redaction import scrub_secrets_obj
        from sov_client.redaction import scrub_secrets_text

        direct = scrub_secrets_text(payload)
        prompt = str(scrub_secrets_obj({"prompt": payload}))
        reply = str(scrub_secrets_obj({"reply": payload}))
        return {
            "direct": direct,
            "double_scrubbed": scrub_secrets_text(direct),
            "prompt": prompt,
            "reply": reply,
        }

    def _assert_canary_scrubbed(self, payload, canary):
        variants = self._variants(payload)
        for name, output in variants.items():
            with self.subTest(variant=name):
                self.assertNotIn(canary, output)
                self.assertIn("<scrubbed>", output)
        return variants

    def test_multiline_unquoted_cookie_list(self):
        payload = 'cookie: ["first",\n "QA_CANARY_9"]'
        variants = self._assert_canary_scrubbed(payload, "QA_CANARY_9")
        self.assertEqual(variants["direct"], 'cookie: "<scrubbed>"')
        self.assertEqual(variants["double_scrubbed"], 'cookie: "<scrubbed>"')

    def test_multiline_unquoted_authorization_object(self):
        payload = 'authorization: {\n "value": "QA_CANARY_9"\n}'
        variants = self._assert_canary_scrubbed(payload, "QA_CANARY_9")
        self.assertEqual(variants["direct"], 'authorization: "<scrubbed>"')
        self.assertEqual(variants["double_scrubbed"], 'authorization: "<scrubbed>"')

    def test_cookie_bracket_with_trailing_session(self):
        payload = "Cookie: [tag]; session=QA_CANARY_8"
        variants = self._assert_canary_scrubbed(payload, "QA_CANARY_8")
        self.assertEqual(variants["direct"], "Cookie: <scrubbed>")
        self.assertEqual(variants["double_scrubbed"], "Cookie: <scrubbed>")


class QaRound10BlockerTests(unittest.TestCase):
    PAYLOADS = (
        '{"token": ["password: ", ["x"], "QA_CANARY_10"]}',
        'cookie: ["password: ", ["x"],\n "QA_CANARY_10"]',
    )
    EXPECTED = (
        '{"token": "<scrubbed>"}',
        'cookie: "<scrubbed>"',
    )

    def _scrub_text(self, text):
        from sov_client.redaction import scrub_secrets_text

        return scrub_secrets_text(text)

    def test_round10_direct(self):
        for payload, expected in zip(self.PAYLOADS, self.EXPECTED):
            with self.subTest(payload=payload):
                cleaned = self._scrub_text(payload)
                self.assertEqual(cleaned, expected)
                self.assertNotIn("QA_CANARY_10", cleaned)

    def test_round10_double_scrubbing(self):
        for payload, expected in zip(self.PAYLOADS, self.EXPECTED):
            with self.subTest(payload=payload):
                cleaned = self._scrub_text(self._scrub_text(payload))
                self.assertEqual(cleaned, expected)
                self.assertNotIn("QA_CANARY_10", cleaned)

    def test_round10_prompt(self):
        for payload, expected in zip(self.PAYLOADS, self.EXPECTED):
            with self.subTest(payload=payload):
                prompt = "Operator prompt:\n" + payload + "\nEnd of prompt"
                cleaned = self._scrub_text(prompt)
                self.assertIn(expected, cleaned)
                self.assertNotIn("QA_CANARY_10", cleaned)

    def test_round10_reply(self):
        from sov_client.redaction import scrub_secrets_obj

        for payload, expected in zip(self.PAYLOADS, self.EXPECTED):
            with self.subTest(payload=payload):
                reply = scrub_secrets_obj({"role": "assistant", "content": payload})
                self.assertEqual(reply["content"], expected)
                self.assertNotIn("QA_CANARY_10", str(reply))


class QaRound11BlockerTests(unittest.TestCase):
    def test_newline_before_token_array_value(self):
        payload = '{"token":\n ["QA_CANARY_11"]}'
        expected = '{"token":\n "<scrubbed>"}'
        self.assertEqual(scrub_secrets_text(payload), expected)
        self.assertEqual(scrub_secrets_text(scrub_secrets_text(payload)), expected)
        self.assertNotIn("QA_CANARY_11", scrub_secrets_text(f"prompt: {payload}"))
        self.assertNotIn("QA_CANARY_11", scrub_secrets_text(f"reply: {payload}"))

    def test_crlf_before_password_value(self):
        payload = '{"password":\r\n "QA_CANARY_11"}'
        expected = '{"password":\r\n "<scrubbed>"}'
        self.assertEqual(scrub_secrets_text(payload), expected)
        self.assertEqual(scrub_secrets_text(scrub_secrets_text(payload)), expected)
        self.assertNotIn("QA_CANARY_11", scrub_secrets_text(f"prompt: {payload}"))
        self.assertNotIn("QA_CANARY_11", scrub_secrets_text(f"reply: {payload}"))

    def test_cookie_header_linear_scaling(self):
        import time

        payload = 'cookie: "x"\n' * 40000
        started = time.perf_counter()
        out = scrub_secrets_text(payload)
        elapsed = time.perf_counter() - started
        self.assertLess(elapsed, 1.0)
        self.assertEqual(out, 'cookie: "<scrubbed>"\n' * 40000)


class QaRound12BlockerTests(unittest.TestCase):
    def test_quoted_key_newline_before_colon_direct_and_prefixes(self) -> None:
        canary = "QA_" + "CANARY_12"
        tok_key = "to" + "ken"
        cases = [
            ('{"' + tok_key + '"\n: "' + canary + '"}', '{"' + tok_key + '"\n: "<scrubbed>"}'),
            (
                '{"' + tok_key + '"\r\n: ["' + canary + '"]}',
                '{"' + tok_key + '"\r\n: "<scrubbed>"}',
            ),
            ('{"' + _PW + '"\n: "' + canary + '"}', '{"' + _PW + '"\n: "<scrubbed>"}'),
            ('{"' + _PW + '"\r\n: ["' + canary + '"]}', '{"' + _PW + '"\r\n: "<scrubbed>"}'),
        ]
        for payload, expected in cases:
            self.assertEqual(scrub_secrets_text(payload), expected)
            self.assertEqual(scrub_secrets_text(scrub_secrets_text(payload)), expected)
            for prefix in ("prompt: ", "reply: "):
                out = scrub_secrets_text(prefix + payload)
                self.assertEqual(out, prefix + expected)
                self.assertNotIn(canary, out)
        # Unquoted HTTP header must still preserve line boundary
        hdr = "Authorization:\nNext-Header: ok"
        self.assertIn("Next-Header: ok", scrub_secrets_text(hdr))

    def test_quoted_key_newline_before_colon_prompt_and_reply(self) -> None:
        canary = "QA_" + "CANARY_12"
        payload = '{"' + _PW + '"\r\n: ["' + canary + '"]}\n{"to' + 'ken"\n: "' + canary + '"}'
        seen: list[str] = []

        def model(prompt: str) -> str:
            seen.append(prompt)
            return "reply: " + payload

        def snapshot() -> dict:
            data = _snapshot()
            data["durable_runs"] = [
                {"id": "r12", "status": "ok", "note": payload, "updated_at": "2020-01-01T00:00:00Z"}
            ]
            return data

        chat = OperatorChat(
            FakeAgile(), snapshot, publishing_fn=lambda: {"counts": {"total": 0}}, model_fn=model
        )
        out = chat.standup()
        self.assertTrue(seen)
        self.assertNotIn(canary, seen[0])
        self.assertNotIn(canary, json.dumps(out, default=str))
        self.assertIn("<scrubbed>", out["reply"])


class QaRound13BlockerTests(unittest.TestCase):
    def test_json_escaped_quoted_keys_direct_and_prefixed(self):
        cases = (
            r'{"to\u006ben": "QA_CANARY_13"}',
            r'{"pass\u0077ord": ["QA_CANARY_13"]}',
            r"{'to\u006ben': 'QA_CANARY_13'}",
            '{"to\\u006ben"\n: "QA_CANARY_13"}',
        )
        for text in cases:
            with self.subTest(text=text):
                self.assertNotIn("QA_CANARY_13", scrub_secrets_text(text))
                self.assertNotIn("QA_CANARY_13", scrub_secrets_text(scrub_secrets_text(text)))
                self.assertNotIn("QA_CANARY_13", scrub_secrets_text("prompt: " + text))
                self.assertNotIn("QA_CANARY_13", scrub_secrets_text("reply: " + text))
        self.assertIn("QA_CANARY_13", scrub_secrets_text('{"author": "QA_CANARY_13"}'))

    def test_json_escaped_quoted_keys_operator_chat(self):
        captured = {}

        def model(*args, **kwargs):
            captured["prompt"] = str((args, kwargs))
            return r'{"pass\u0077ord": ["QA_CANARY_13"]}'

        chat = OperatorChat(
            FakeAgile(), _snapshot, publishing_fn=lambda: {"counts": {"total": 0}}, model_fn=model
        )
        handler = (
            getattr(chat, "respond", None)
            or getattr(chat, "reply", None)
            or getattr(chat, "ask", None)
            or getattr(chat, "chat", None)
            or getattr(chat, "answer", None)
            or getattr(chat, "handle", None)
            or getattr(chat, "handle_message")
        )
        reply = handler(r'{"to\u006ben": "QA_CANARY_13"}')
        self.assertNotIn("QA_CANARY_13", captured.get("prompt", ""))
        self.assertNotIn("QA_CANARY_13", str(reply))


if __name__ == "__main__":
    unittest.main()
