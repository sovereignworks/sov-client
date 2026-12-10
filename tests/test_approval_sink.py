import contextlib, io, json, os, sqlite3, tempfile, unittest
from unittest import mock
from sov_client import cli

try:
    from sov_client.cli import AgileToolClient
except ImportError:
    from sov_client.operator_chat import AgileToolClient


def run_cli(args):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        result = cli.main(args)
    assert result == 0
    return json.loads(buf.getvalue())


class TestApprovalSink(unittest.TestCase):
    def test_records_sha_bound_approval_via_agile(self):
        args = [
            "approve",
            "digest-abc123",
            "--story-id",
            "story-54",
            "--head-sha",
            "A" * 40,
            "--policy-sha",
            "b" * 40,
            "--expires-at",
            "2099-01-01T00:00:00Z",
            "--quote",
            "Go 4 it",
            "--actor",
            "mark",
            "--confirm",
            "--json",
            "--agile-cmd",
            "/fake/agile",
        ]
        with mock.patch.object(AgileToolClient, "call", return_value={}) as call:
            data = run_cli(args)
        self.assertEqual(
            (data["recorded"], data["action_digest"], data["head_sha"], data["story_id"]),
            (True, "digest-abc123", "a" * 40, "story-54"),
        )
        self.assertEqual(call.call_count, 1)
        tool, payload = call.call_args.args
        self.assertEqual(tool, "agile_link_story")
        self.assertEqual(payload["story_id"], "story-54")
        self.assertEqual(payload["call_id"], "approval:mark:digest-abc123")
        note = json.loads(payload["note"])
        self.assertEqual(note["action_digest"], "digest-abc123")
        self.assertEqual(note["head_sha"], "a" * 40)
        self.assertEqual(note["policy_sha"], "b" * 40)
        self.assertEqual(note["actor"], "mark")
        self.assertEqual(note["quote"], "Go 4 it")
        self.assertEqual(note["expires_at"], "2099-01-01T00:00:00Z")
        self.assertIsInstance(note["approved_at"], str)
        self.assertTrue(note["approved_at"])

    def test_rejects_invalid_head_sha_without_agile_write(self):
        with mock.patch.object(AgileToolClient, "call", return_value={}) as call:
            try:
                data = run_cli(
                    [
                        "approve",
                        "digest-bad",
                        "--story-id",
                        "story-54",
                        "--head-sha",
                        "not-a-sha",
                        "--quote",
                        "No",
                        "--confirm",
                        "--json",
                        "--agile-cmd",
                        "/fake/agile",
                    ]
                )
            except ValueError:
                data = {"recorded": False}
        self.assertFalse(data.get("recorded", False))
        self.assertNotIn("agile_link_story", str(call.call_args_list))

    def test_preview_without_confirm_does_not_write(self):
        with mock.patch.object(AgileToolClient, "call", return_value={}) as call:
            data = run_cli(
                [
                    "approve",
                    "digest-prev",
                    "--story-id",
                    "story-54",
                    "--head-sha",
                    "a" * 40,
                    "--quote",
                    "Later",
                    "--json",
                    "--agile-cmd",
                    "/fake/agile",
                ]
            )
        self.assertEqual((data["recorded"], data["needs_confirm"]), (False, True))
        self.assertNotIn("agile_link_story", str(call.call_args_list))

    def test_local_sqlite_round_trip(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.dict(os.environ, {"SOV_NATIVE_BACKLOG_DB": os.path.join(tmp, "backlog.db")}),
        ):
            db_path = os.path.join(tmp, "backlog.db")
            data = run_cli(
                [
                    "approve",
                    "digest-local-1",
                    "--story-id",
                    "st-1",
                    "--head-sha",
                    "c" * 40,
                    "--quote",
                    "Sure",
                    "--confirm",
                    "--json",
                ]
            )
            self.assertEqual(
                (data["recorded"], data["head_sha"], data["action_digest"]),
                (True, "c" * 40, "digest-local-1"),
            )
            with contextlib.closing(sqlite3.connect(db_path)) as conn:
                rows = conn.execute(
                    "SELECT story_id, action_digest, head_sha, quote FROM approvals"
                ).fetchall()
            self.assertEqual(rows, [("st-1", "digest-local-1", "c" * 40, "Sure")])

    def test_legacy_approve_without_head_sha_still_works(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.dict(os.environ, {"SOV_NATIVE_BACKLOG_DB": os.path.join(tmp, "backlog.db")}),
        ):
            data = run_cli(
                ["approve", "story-legacy-1", "--quote", "Approved", "--confirm", "--json"]
            )
        self.assertTrue(data["recorded"])


if __name__ == "__main__":
    unittest.main()
