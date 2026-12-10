import json
import unittest
from pathlib import Path

from sov_client.operator_chat import OperatorChat, _prompt_context, _publishing_counts


class FakeAgile:
    def list_visions(self):
        return {
            "visions": [
                {"id": f"v{i}", "title": f"Vision {i}", "body": "x" * 2048} for i in range(25)
            ]
        }

    def list_sprints(self):
        sprints = [{"name": "Sprint Alpha", "status": "running", "goal": "Ship the ask fix"}]
        sprints += [
            {"name": f"Sprint {i}", "status": "planned", "goal": f"Goal {i}"} for i in range(9)
        ]
        return {"sprints": sprints}

    def list_pending_acceptances(self):
        return {"pending_acceptances": []}


def make_chat():
    return OperatorChat(
        FakeAgile(),
        lambda: {"runs": []},
        publishing_fn=lambda: {
            "books": [
                {"title": "Book A", "status": "ready"},
                {"title": "Book B", "status": "draft"},
            ]
        },
    )


class AskUxAndContextTests(unittest.TestCase):
    def test_compact_prompt_context_is_bounded(self):
        ctx = make_chat().build_live_context()
        self.assertLess(len(json.dumps(_prompt_context(ctx))), 4500)

    def test_publishing_counts_from_books(self):
        self.assertEqual(
            _publishing_counts({"books": [{"title": "Book A"}, {"title": "Book B"}]})["total"], 2
        )

    def test_sprint_question_lists_running_sprint(self):
        reply = make_chat().handle("what is in the active sprint?")["reply"]
        self.assertIn("Sprint Alpha", reply)
        self.assertIn("Ship the ask fix", reply)

    def test_publishing_question_lists_book(self):
        reply = make_chat().handle("show publishing books")["reply"]
        self.assertIn("Book A", reply)

    def test_ui_ask_ux(self):
        html = (Path(__file__).resolve().parents[1] / "sov_client" / "ui.html").read_text(
            encoding="utf-8"
        )
        self.assertIn('id="ask-btn"', html)
        self.assertIn("Thinking...", html)
        ask = html.split("async function askExplain", 1)[1].split("let refreshGen", 1)[0]
        self.assertIn("try", ask)
        self.assertIn("catch", ask)
        self.assertIn("finally", ask)


if __name__ == "__main__":
    unittest.main()
