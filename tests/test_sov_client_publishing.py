"""Locked additive tests for SOV-CLIENT Slice 2: Read-only Publishing Hub & Page Checker panel."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from sov_client import publishing_hub as ph
from sov_client.events import EventBus
from sov_client.server import create_server
from sov_client.store import FactoryStore, HumanAuthority


def _signed_report(
    title: str,
    *,
    ok: bool = True,
    errors: int = 0,
    warns: int = 1,
    vlm_pages: list[int] | None = None,
    backend: str = "local_qwen3_vl_32b",
) -> dict:
    body = {
        "book_title": title,
        "ok": ok,
        "page_count": 120,
        "error_count": errors,
        "warn_count": warns,
        "findings": [
            {
                "page_num": 12,
                "code": "WIDOW_LINE",
                "severity": "warn",
                "message": "Widow on page 12",
                "needs_vlm_review": False,
            }
        ],
        "vlm_queue_pages": [4] if vlm_pages is None else vlm_pages,
        "vlm_backend": backend,
    }
    raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    body["report_sha256"] = hashlib.sha256(raw).hexdigest()
    return body


class PublishingHubTests(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.reports_dir = self.root / "pub_reports"
        self.reports_dir.mkdir()

    def tearDown(self) -> None:
        self.td.cleanup()

    def test_load_reports_validates_digest_symlinks_size_and_local_vlm(self) -> None:
        good = _signed_report("The Brass Compass", ok=True, errors=0, warns=1, vlm_pages=[4])
        (self.reports_dir / "book-a.json").write_text(json.dumps(good), encoding="utf-8")

        # Tampered digest must be flagged as invalid, never silently accepted as ok
        tampered = _signed_report("Tampered Book", ok=True)
        tampered["error_count"] = 99
        (self.reports_dir / "book-bad.json").write_text(json.dumps(tampered), encoding="utf-8")

        # Non-local VLM backend must be rejected
        cloud = _signed_report("Cloud Book", backend="cloud_vlm")
        (self.reports_dir / "book-cloud.json").write_text(json.dumps(cloud), encoding="utf-8")

        # Symlink outside directory must be ignored/rejected safely
        outside = self.root / "secret.json"
        outside.write_text(json.dumps(_signed_report("Secret Outside")), encoding="utf-8")
        os.symlink(outside, self.reports_dir / "link.json")

        # Oversized file (> 1 MiB) must be rejected cleanly
        (self.reports_dir / "huge.json").write_text(" " * (1024 * 1024 + 50), encoding="utf-8")

        out = ph.load_publishing_reports(self.reports_dir)
        self.assertFalse(out["degraded"])
        self.assertEqual(len(out["books"]), 1)
        self.assertEqual(out["books"][0]["book_title"], "The Brass Compass")
        self.assertEqual(out["books"][0]["vlm_backend"], "local_qwen3_vl_32b")
        self.assertGreaterEqual(len(out["rejected"]), 4)
        self.assertNotIn("Secret Outside", json.dumps(out))

    def test_missing_or_unconfigured_dir_returns_clean_empty_payload(self) -> None:
        out = ph.load_publishing_reports(self.root / "does-not-exist")
        self.assertTrue(out["degraded"])
        self.assertEqual(out["books"], [])

    def test_http_api_publishing_requires_auth_and_serves_verified_reports(self) -> None:
        good = _signed_report("Harbor Atlas", ok=False, errors=2, warns=1, vlm_pages=[4, 19])
        (self.reports_dir / "harbor.json").write_text(json.dumps(good), encoding="utf-8")

        store = FactoryStore(self.root / "factory.db")
        bus = EventBus()
        auth = HumanAuthority(b"test-hmac-secret-1234567890")
        tok = "read-" + "p" * 24
        ui_html = (Path(__file__).resolve().parent.parent / "sov_client" / "ui.html").read_text(
            encoding="utf-8"
        )
        srv = create_server(
            "127.0.0.1",
            0,
            store,
            bus,
            auth,
            read_token=tok,
            require_auth=True,
            publishing_fn=ph.make_publishing_fn(self.reports_dir),
            ui_html=ui_html,
        )
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            base = f"http://127.0.0.1:{port}"
            # Unauthenticated -> 401
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(base + "/api/publishing", timeout=5)
            self.assertEqual(ctx.exception.code, 401)

            # Authenticated -> 200 with verified book report
            req = urllib.request.Request(
                base + "/api/publishing", headers={"Authorization": f"Bearer {tok}"}
            )
            with urllib.request.urlopen(req, timeout=5) as r:
                self.assertEqual(r.status, 200)
                data = json.loads(r.read().decode("utf-8"))
            self.assertFalse(data["degraded"])
            self.assertEqual(len(data["books"]), 1)
            self.assertEqual(data["books"][0]["book_title"], "Harbor Atlas")
            self.assertEqual(data["books"][0]["vlm_queue_pages"], [4, 19])

            # UI contains Publishing Hub view & /api/publishing hook
            req_ui = urllib.request.Request(base + "/", headers={"Authorization": f"Bearer {tok}"})
            with urllib.request.urlopen(req_ui, timeout=5) as r:
                html = r.read().decode("utf-8")
            self.assertIn("/api/publishing", html)
            self.assertIn("Publishing", html)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_qa_r1_fifo_nonblocking_symlink_dir_and_bounded_budget(self) -> None:
        # 1. Clean book with empty vlm_queue_pages=[] is accepted
        clean = _signed_report("Zero Errors Book", ok=True, errors=0, warns=0, vlm_pages=[])
        (self.reports_dir / "clean.json").write_text(json.dumps(clean), encoding="utf-8")
        # 2. FIFO must never hang and must be rejected
        fifo_path = self.reports_dir / "trap.json"
        if hasattr(os, "mkfifo"):
            os.mkfifo(fifo_path)
        out = ph.load_publishing_reports(self.reports_dir)
        self.assertEqual(len(out["books"]), 1)
        if hasattr(os, "mkfifo"):
            self.assertTrue(any(r["file"] == "trap.json" for r in out["rejected"]))

        # 3. Symlink reports_dir rejected cleanly
        link_dir = self.root / "sym_reports"
        os.symlink(self.reports_dir, link_dir)
        sym_out = ph.load_publishing_reports(link_dir)
        self.assertTrue(sym_out["degraded"])
        self.assertEqual(sym_out["books"], [])

        # 4. Budget enforced strictly across rejected files (200 bad files with max_files=2)
        flood_dir = self.root / "flood"
        flood_dir.mkdir()
        for i in range(200):
            (flood_dir / f"bad-{i:04d}.json").write_text("{bad json", encoding="utf-8")
        flood_out = ph.load_publishing_reports(flood_dir, max_files=2)
        self.assertTrue(flood_out["truncated"])
        self.assertLessEqual(len(flood_out["rejected"]), 2)
        self.assertEqual(flood_out["books"], [])

    def test_qa_r2_huge_int_and_deep_nesting_rejected_without_aborting_valid_books(self) -> None:
        good = _signed_report("Safe Survivor", ok=True, errors=0, warns=0, vlm_pages=[])
        (self.reports_dir / "good.json").write_text(json.dumps(good), encoding="utf-8")
        (self.reports_dir / "huge_int.json").write_text(
            '{"n": ' + ("9" * 5000) + "}", encoding="utf-8"
        )
        (self.reports_dir / "deep.json").write_text(("[" * 2500) + ("]" * 2500), encoding="utf-8")
        out = ph.load_publishing_reports(self.reports_dir)
        self.assertFalse(out["degraded"])
        self.assertEqual([b["book_title"] for b in out["books"]], ["Safe Survivor"])
        rej_files = {r["file"] for r in out["rejected"]}
        self.assertTrue({"huge_int.json", "deep.json"} <= rej_files)

    def test_qa_r3_nonfinite_nan_and_infinity_rejected_cleanly(self) -> None:
        good = _signed_report("Finite Survivor", ok=True, errors=0, warns=0, vlm_pages=[])
        (self.reports_dir / "good.json").write_text(json.dumps(good), encoding="utf-8")
        # Construct a report with NaN and a matching hash (as if allow_nan=True)
        bad_body = {
            "book_title": "NaN Poison",
            "ok": True,
            "page_count": 10,
            "error_count": 0,
            "warn_count": 0,
            "findings": [],
            "vlm_queue_pages": [],
            "vlm_backend": "local_qwen3_vl_32b",
            "extra": float("nan"),
        }
        raw = json.dumps(bad_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        bad_body["report_sha256"] = hashlib.sha256(raw).hexdigest()
        (self.reports_dir / "nan_poison.json").write_text(json.dumps(bad_body), encoding="utf-8")

        out = ph.load_publishing_reports(self.reports_dir)
        self.assertEqual([b["book_title"] for b in out["books"]], ["Finite Survivor"])
        self.assertTrue(any(r["file"] == "nan_poison.json" for r in out["rejected"]))
        # Entire payload must serialize strictly with allow_nan=False
        json.dumps(out, allow_nan=False)


if __name__ == "__main__":
    unittest.main()
