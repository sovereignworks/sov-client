"""Consumer contract tests & Red-Team security regression matrix."""

import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock

from sov_client import cli, events, publishing_hub, server, store


class ContractsV1Tests(unittest.TestCase):
    def test_publishing_hub_accepts_golden_v1_report_fixture(self):
        fixture_dir = Path(__file__).resolve().parent.parent / "contracts" / "v1"
        res = publishing_hub.load_publishing_reports(fixture_dir)
        self.assertFalse(res["degraded"])
        self.assertEqual(res["rejected"], [])
        self.assertEqual(len(res["books"]), 1)
        self.assertEqual(res["books"][0]["book_title"], "Golden Contract Sample")
        self.assertTrue(res["books"][0]["ok"])

    def test_publishing_hub_keyed_hmac_matrix_and_cli_fail_closed(self):
        fixture_dir = Path(__file__).resolve().parent.parent / "contracts" / "v1"
        doc = json.loads(
            (fixture_dir / "publishing_report.sample.json").read_text(encoding="utf-8")
        )
        key = b"unit-test-publishing-hmac-key"
        wrong_key = b"wrong-test-publishing-hmac-key"

        # Invalid/empty/short/non-bytes keys rejected in both entry points
        for bad_key in (b"", b"short", "not-bytes-key-123456"):
            with self.assertRaises(ValueError):
                publishing_hub.load_publishing_reports(fixture_dir, hmac_key=bad_key)
            with self.assertRaises(ValueError):
                publishing_hub.make_publishing_fn(fixture_dir, hmac_key=bad_key)

        # CLI composition fails closed unless key set or explicit dev opt-in passed
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SOV_PUB_REPORTS_HMAC_KEY", None)
            with self.assertRaises(ValueError):
                cli._resolve_publishing_fn(str(fixture_dir), allow_unkeyed=False)
            fn_dev = cli._resolve_publishing_fn(str(fixture_dir), allow_unkeyed=True)
            self.assertEqual(len(fn_dev()["books"]), 1)
        with mock.patch.dict(os.environ, {"SOV_PUB_REPORTS_HMAC_KEY": "short"}, clear=False):
            with self.assertRaises(ValueError):
                cli._resolve_publishing_fn(str(fixture_dir), allow_unkeyed=False)
        with mock.patch.dict(
            os.environ, {"SOV_PUB_REPORTS_HMAC_KEY": key.decode("ascii")}, clear=False
        ):
            fn_keyed = cli._resolve_publishing_fn(str(fixture_dir), allow_unkeyed=False)
            self.assertEqual(fn_keyed()["books"], [])
            self.assertEqual(len(fn_keyed()["rejected"]), 1)

        # Missing MAC when keyed, valid MAC, wrong key, and tampered re-signed SHA-256
        unsigned = {
            k: v for k, v in doc.items() if k not in ("report_sha256", "report_hmac_sha256")
        }
        canonical = json.dumps(
            unsigned, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
        doc["report_hmac_sha256"] = hmac.new(key, canonical, hashlib.sha256).hexdigest()

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "book.json"
            p.write_text(json.dumps(doc), encoding="utf-8")
            self.assertEqual(
                len(publishing_hub.load_publishing_reports(Path(td), hmac_key=key)["books"]), 1
            )
            self.assertEqual(
                publishing_hub.load_publishing_reports(Path(td), hmac_key=wrong_key)["books"], []
            )

            tampered = dict(unsigned, error_count=99)
            t_canon = json.dumps(
                tampered, sort_keys=True, separators=(",", ":"), allow_nan=False
            ).encode("utf-8")
            tampered["report_sha256"] = hashlib.sha256(t_canon).hexdigest()
            tampered["report_hmac_sha256"] = doc["report_hmac_sha256"]
            p.write_text(json.dumps(tampered), encoding="utf-8")
            bad_res = publishing_hub.load_publishing_reports(Path(td), hmac_key=key)
            self.assertEqual(bad_res["books"], [])
            self.assertEqual(len(bad_res["rejected"]), 1)

    def test_post_explain_independent_csrf_matrix_for_cookie_proxy_and_bearer(self):
        called = []
        with tempfile.TemporaryDirectory() as td:
            st = store.FactoryStore(Path(td) / "f.db")
            srv = server.create_server(
                "127.0.0.1",
                0,
                st,
                events.EventBus(),
                store.HumanAuthority(b"hmac-secret-test-value-2026"),
                read_token="read-tok-test-value-2026",
                trusted_proxy_users=("mark@example.com",),
                trusted_proxy_headers=("Tailscale-User-Login",),
                explain_fn=lambda p: called.append(p) or {"explanation": "ok"},
            )
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                host = f"127.0.0.1:{port}"
                origin = f"http://{host}"
                conn.request(
                    "POST",
                    "/login",
                    body=json.dumps({"token": "read-tok-test-value-2026"}),
                    headers={"Content-Type": "application/json", "Host": host},
                )
                r = conn.getresponse()
                r.read()
                cookie = r.getheader("Set-Cookie").split(";", 1)[0]

                def post_explain(hdrs):
                    conn.request(
                        "POST", "/api/explain", body='{"q":"x"}', headers={"Host": host, **hdrs}
                    )
                    resp = conn.getresponse()
                    resp.read()
                    return resp.status

                # Isolated Cookie CSRF failures (each control tested independently!)
                self.assertEqual(
                    post_explain(
                        {
                            "Cookie": cookie,
                            "Origin": "https://evil.example",
                            "Content-Type": "application/json",
                        }
                    ),
                    403,
                )
                self.assertEqual(
                    post_explain(
                        {"Cookie": cookie, "Origin": origin, "Content-Type": "text/plain"}
                    ),
                    403,
                )
                self.assertEqual(
                    post_explain({"Cookie": cookie, "Content-Type": "application/json"}), 403
                )
                # Invalid Bearer + valid Cookie MUST NOT bypass CSRF checks
                self.assertEqual(
                    post_explain(
                        {
                            "Cookie": cookie,
                            "Authorization": "Bearer wrong-tok",
                            "Origin": "https://evil.example",
                            "Content-Type": "application/json",
                        }
                    ),
                    403,
                )
                # Ambient Proxy-auth isolated CSRF failures
                self.assertEqual(
                    post_explain(
                        {
                            "Tailscale-User-Login": "mark@example.com",
                            "Origin": "https://evil.example",
                            "Content-Type": "application/json",
                        }
                    ),
                    403,
                )
                self.assertEqual(
                    post_explain(
                        {
                            "Tailscale-User-Login": "mark@example.com",
                            "Origin": origin,
                            "Content-Type": "text/plain",
                        }
                    ),
                    403,
                )
                self.assertEqual(
                    post_explain(
                        {
                            "Tailscale-User-Login": "mark@example.com",
                            "Content-Type": "application/json",
                        }
                    ),
                    403,
                )
                self.assertEqual(called, [])

                # Valid requests: same-origin JSON (cookie & proxy) + verified Bearer
                self.assertEqual(
                    post_explain(
                        {"Cookie": cookie, "Origin": origin, "Content-Type": "application/json"}
                    ),
                    200,
                )
                self.assertEqual(
                    post_explain(
                        {
                            "Tailscale-User-Login": "mark@example.com",
                            "Origin": origin,
                            "Content-Type": "application/json",
                        }
                    ),
                    200,
                )
                self.assertEqual(
                    post_explain(
                        {
                            "Authorization": "Bearer read-tok-test-value-2026",
                            "Content-Type": "application/json",
                        }
                    ),
                    200,
                )
                self.assertEqual(len(called), 3)
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
