import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from sov_client.operator_chat import OperatorChat, _load_persona


class PersonaTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.vault = self.root / "sov-vault"
        self.skills = self.root / ".agents" / "skills"
        owner = self.vault / "apps" / "publishing"
        owner.mkdir(parents=True)
        (self.vault / "user").mkdir()
        (self.vault / "user" / "profile.md").write_text(
            "Prefer readable typography.", encoding="utf-8"
        )
        (owner / "owner.md").write_text(
            '---\npersona_name: "Sage"\ntitle: Publishing Product Owner\napp: publishing\nprivacy_tier: private\nrepos:\n  - sovereignworks/publishing\ncraft_hats:\n  - print-book-design\n---\nSage champions beautiful books.',
            encoding="utf-8",
        )
        (owner / "ACTIVE-CONTEXT.md").write_text(
            "Current focus: KDP paperback layouts.", encoding="utf-8"
        )
        card = self.skills / "print-book-design" / "SKILL.md"
        card.parent.mkdir(parents=True)
        card.write_text(
            "---\nname: print-book-design\ndescription: >-\n  Typography and\n  spine dimensions.\n---\nDesign print books.",
            encoding="utf-8",
        )
        environment = patch.dict(
            os.environ, {"SOV_VAULT_DIR": str(self.vault), "SOV_SKILL_ROOTS": str(self.skills)}
        )
        environment.start()
        self.addCleanup(environment.stop)
        self.agile, self.model = Mock(), Mock(return_value="Use a readable serif.")
        self.agile.list_visions.return_value = [{"id": "vision-1"}]
        self.agile.list_sprints.return_value = []
        self.agile.list_pending_acceptances.return_value = []
        self.agile.create_story.return_value = {"id": "story-1"}
        self.chat = OperatorChat(self.agile, lambda: {}, model_fn=self.model)
        self.metadata = {
            "app": "publishing",
            "name": "Sage",
            "title": "Publishing Product Owner",
            "skills": ["print-book-design"],
            "repos": ["sovereignworks/publishing"],
        }

    def test_persona_question(self):
        self.assertEqual(
            self.chat.handle("@sage what font should we use?")["persona"], self.metadata
        )
        prompt = self.model.call_args.args[0]
        for fragment in (
            "Assume Product Owner persona Sage (publishing).",
            "Sage champions beautiful books.",
            "Prefer readable typography.",
            "KDP paperback layouts.",
            "print-book-design",
            "Typography and spine dimensions.",
            "Question: what font should we use?",
        ):
            self.assertIn(fragment, prompt)
        self.assertNotIn("@sage", prompt)
        self.assertEqual(_load_persona("SAGE", self.vault, (self.skills,))["name"], "Sage")

    def test_story_preview_and_create(self):
        request = "add KDP spine calculator"
        preview = self.chat.handle("@publishing file story: " + request)
        self.agile.create_story.assert_not_called()
        self.assertTrue(preview["needs_confirm"])
        self.assertEqual(
            preview["reply"],
            "Sage (publishing PO) is ready to file story 'add KDP spine calculator'. Confirm to create it.",
        )
        created = self.chat.handle("@publishing file story: " + request, confirm=True)
        self.assertTrue(created["created"])
        for response in (preview, created):
            self.assertEqual(response["persona"], self.metadata)
            self.assertEqual(response["story"]["title"], request)
            self.assertEqual(response["story"]["labels"], ["app:publishing", "po:sage"])
            for fragment in (
                "sovereignworks/publishing",
                "print-book-design",
                "Verbatim quote from owner: " + request,
            ):
                self.assertIn(fragment, response["story"]["body"])
        self.agile.create_story.assert_called_once_with(
            "vision-1", request, created["story"]["body"], labels=["app:publishing", "po:sage"]
        )

    def test_explain_app_and_persona(self):
        for key, value in (("app", "publishing"), ("persona", "sage")):
            self.assertEqual(
                self.chat.as_explain_fn()({"question": "check print status", key: value})[
                    "persona"
                ],
                self.metadata,
            )
        explicit = OperatorChat(None, None, vault_dir=str(self.vault), skill_roots=[self.skills])
        self.assertEqual(explicit.handle("hello", app="publishing")["persona"], self.metadata)

    def test_traversal_unknown_and_escaping_symlink(self):
        self.assertIsNone(_load_persona("../etc", self.vault, (self.skills,)))
        self.assertNotIn("persona", self.chat.handle("hello", app="../etc"))
        for question in ("@../../etc", "@unknown what font?"):
            self.assertNotIn("persona", self.chat.handle(question))
            self.assertIn("Question: " + question, self.model.call_args.args[0])
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "owner.md").write_text(
            "---\npersona_name: Escape\napp: escape\n---\nOutside.", encoding="utf-8"
        )
        (self.vault / "apps" / "escape").symlink_to(outside, target_is_directory=True)
        self.assertIsNone(_load_persona("escape", self.vault, (self.skills,)))

    def test_without_vault_keeps_legacy_behavior(self):
        os.environ.pop("SOV_VAULT_DIR", None)
        plain = OperatorChat(self.agile, lambda: {}, model_fn=self.model)
        self.assertNotIn("persona", plain.handle("@sage what font should we use?"))
        self.assertIn("Question: @sage what font should we use?", self.model.call_args.args[0])
        self.assertNotIn("Assume Product Owner persona", self.model.call_args.args[0])
        response = plain.handle("file story: improve typography", confirm=True)
        self.assertNotIn("persona", response)
        self.assertNotIn("labels", response["story"])
        self.assertEqual(
            response["story"]["body"],
            "improve typography\n\nVerbatim quote from owner: improve typography",
        )
        self.agile.create_story.assert_called_once_with(
            "vision-1", "improve typography", response["story"]["body"]
        )
