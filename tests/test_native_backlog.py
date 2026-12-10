"""Tests for LocalBacklogClient and PO switcher."""

import tempfile
import unittest
from pathlib import Path
from sov_client.native_backlog import LocalBacklogClient
from sov_client.operator_chat import OperatorChat


def _snapshot():
    return {"runs": [], "kpis": {}, "paused": {"paused": False}}


class NativeBacklogTests(unittest.TestCase):
    def test_local_backlog_lifecycle(self):
        with tempfile.TemporaryDirectory() as directory:
            client = LocalBacklogClient(Path(directory) / "backlog.db")
            visions = client.list_visions()
            self.assertEqual(visions[0]["id"], "sovworks-core")
            self.assertEqual(visions[0]["title"], "SovereignWorks Platform")
            story = client.create_story(
                "sovworks-core",
                "Add EPUB cover check",
                "Verify cover metadata",
                labels=["app:publishing", "po:sage"],
            )
            story_id = story.get("story_id") or story.get("id")
            self.assertTrue(story_id)
            pending = client.list_pending_acceptances()
            self.assertTrue(
                any((row.get("id") or row.get("story_id")) == story_id for row in pending)
            )
            self.assertIn("app:publishing", str(pending))
            self.assertIn("po:sage", str(pending))
            approval = client.record_approval(story_id, "owner", "Approved by Sage review")
            self.assertEqual(approval.get("story_id"), story_id)
            self.assertEqual(client.sprint_action("pause", "sprint-1")["status"], "paused")
            self.assertIn(
                client.sprint_action("resume", "sprint-1")["status"],
                ("active", "running", "resumed"),
            )
            self.assertTrue(client.list_sprints())
            self.assertTrue(client.call("agile_list_visions", {}))
            via_call = client.call(
                "agile_create_story",
                {
                    "vision_id": "sovworks-core",
                    "title": "Via call",
                    "body": "Body",
                    "labels": ["app:publishing", "po:sage"],
                },
            )
            self.assertTrue(via_call.get("story_id") or via_call.get("id"))

    def test_operator_chat_files_story_as_sage(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            vault = root / "vault"
            owner = vault / "apps" / "publishing" / "owner.md"
            owner.parent.mkdir(parents=True)
            owner.write_text(
                "---\npersona_name: Sage\napp: publishing\nprivacy_tier: local_only\n---\n",
                encoding="utf-8",
            )
            database = root / "chat.db"
            client = LocalBacklogClient(database)
            chat = OperatorChat(client, _snapshot, vault_dir=vault)
            result = chat.handle(
                "@sage file story: Add EPUB cover check", actor="mark", confirm=True
            )
            self.assertIs(result["created"], True)
            self.assertEqual(result["persona"]["name"], "Sage")
            pending = LocalBacklogClient(database).list_pending_acceptances()
            self.assertEqual(len(pending), 1)
            self.assertEqual(pending[0]["title"], "Add EPUB cover check")
            self.assertEqual(pending[0]["labels"], ["app:publishing", "po:sage"])

    def test_ui_po_select_sends_app(self):
        html = (Path(__file__).resolve().parent.parent / "sov_client" / "ui.html").read_text(
            encoding="utf-8"
        )
        self.assertIn('id="po-select"', html)
        self.assertIn('<option value="">SovWorks (Factory)</option>', html)
        self.assertIn('<option value="publishing">Sage (Publishing PO)</option>', html)
        self.assertIn('app: document.getElementById("po-select")', html)
        self.assertIn("/api/explain", html)
        self.assertIn("d.persona", html)


if __name__ == "__main__":
    unittest.main()
