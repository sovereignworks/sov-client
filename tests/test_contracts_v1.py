"""Consumer contract tests verifying golden v1 cross-repo fixtures."""
from pathlib import Path
import unittest

from sov_client import publishing_hub


class ContractsV1Tests(unittest.TestCase):
    def test_publishing_hub_accepts_golden_v1_report_fixture(self):
        fixture_dir = Path(__file__).resolve().parent.parent / "contracts" / "v1"
        res = publishing_hub.load_publishing_reports(fixture_dir)
        self.assertFalse(res["degraded"])
        self.assertEqual(res["rejected"], [])
        self.assertEqual(len(res["books"]), 1)
        self.assertEqual(res["books"][0]["book_title"], "Golden Contract Sample")
        self.assertTrue(res["books"][0]["ok"])


if __name__ == "__main__":
    unittest.main()
