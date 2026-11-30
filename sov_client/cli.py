"""CLI entry point for sov-client (serve + HMAC sign)."""
from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import threading
from pathlib import Path

from sov_client.auth import validate_read_token, validate_secret_str
from sov_client.events import EventBus
from sov_client.publishing_hub import make_publishing_fn
from sov_client.server import create_server
from sov_client.store import FactoryStore, HumanAuthority


def _load_secret_env(name: str) -> str:
    return validate_secret_str(os.environ.get(name), name)


def _make_backlog_fn(agile_cmd: str | None):
    if not agile_cmd:
        return None

    def _fetch() -> dict:
        proc = subprocess.run(
            [agile_cmd, "agile_list_visions", "{}"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"backlog command failed (rc={proc.returncode})")
        data = json.loads(proc.stdout)
        if isinstance(data, list):
            return {"visions": data, "degraded": False}
        if isinstance(data, dict):
            visions = data.get("visions") if isinstance(data.get("visions"), list) else []
            return {"visions": visions, "degraded": False}
        return {"visions": [], "degraded": True, "error": "unexpected backlog shape"}

    return _fetch


def _resolve_publishing_fn(pub_reports_dir: str | None, *, allow_unkeyed: bool) -> object:
    if not pub_reports_dir:
        return None
    raw_key = os.environ.get("SOV_PUB_REPORTS_HMAC_KEY", "").strip()
    if raw_key:
        return make_publishing_fn(Path(pub_reports_dir), hmac_key=raw_key.encode("utf-8"))
    if allow_unkeyed:
        return make_publishing_fn(Path(pub_reports_dir), hmac_key=None)
    raise ValueError("SOV_PUB_REPORTS_HMAC_KEY (>=16 bytes) is required with --pub-reports-dir unless --allow-unkeyed-pub-reports is explicitly set")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sov-client")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_serve = sub.add_parser("serve", help="Run authenticated sov-client BFF server")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=28799)
    p_serve.add_argument("--db", required=True, help="Path to sov-client SQLite state DB")
    p_serve.add_argument("--durable-db", action="append", default=[], help="Read-only durable_flow SQLite DB")
    p_serve.add_argument("--allowed-host", action="append", default=[], help="Extra allowed Host header")
    p_serve.add_argument("--agile-cmd", default=None, help="Optional read-only agile MCP CLI helper")
    p_serve.add_argument("--pub-reports-dir", default=None, help="Read-only publishing page-checker JSON reports directory")
    p_serve.add_argument("--allow-unkeyed-pub-reports", action="store_true", help="Dev/preview opt-in: allow publishing reports without SOV_PUB_REPORTS_HMAC_KEY")
    p_serve.add_argument("--allowed-user", action="append", default=[], help="Trusted loopback proxy user (Tailscale Serve / oauth2-proxy)")
    p_serve.add_argument("--proxy-header", action="append", default=[], help="Trusted proxy header name")

    p_sign = sub.add_parser("sign", help="Compute content-bound HMAC signature for a mutation")
    p_sign.add_argument("--actor", required=True)
    p_sign.add_argument("--action", required=True)
    p_sign.add_argument("--payload", required=True, help="JSON object string")

    args = parser.parse_args(argv)
    hmac_secret = _load_secret_env("SOV_CLIENT_HMAC_SECRET")
    authority = HumanAuthority(hmac_secret.encode("utf-8"))

    if args.cmd == "sign":
        payload = json.loads(args.payload)
        if not isinstance(payload, dict):
            raise ValueError("payload must be a JSON object")
        print(authority.sign(args.actor, args.action, payload))
        return 0

    raw_read = os.environ.get("SOV_CLIENT_READ_TOKEN")
    read_token = validate_read_token(raw_read) if raw_read else None
    proxy_users = tuple(args.allowed_user) if args.allowed_user else None
    proxy_hdrs = tuple(args.proxy_header) if args.proxy_header else ("Tailscale-User-Login", "X-Auth-Request-Email")
    if read_token is None and proxy_users is None:
        raise ValueError("configure SOV_CLIENT_READ_TOKEN or at least one --allowed-user")
    ui_path = Path(__file__).with_name("ui.html")
    ui_html = ui_path.read_text(encoding="utf-8") if ui_path.exists() else None
    store = FactoryStore(Path(args.db), tuple(Path(p) for p in args.durable_db))
    bus = EventBus()
    allowed = tuple(dict.fromkeys([args.host, *args.allowed_host])) if args.allowed_host else None
    srv = create_server(
        args.host,
        args.port,
        store,
        bus,
        authority,
        read_token=read_token,
        require_auth=True,
        allowed_hosts=allowed,
        backlog_fn=_make_backlog_fn(args.agile_cmd),
        publishing_fn=_resolve_publishing_fn(args.pub_reports_dir, allow_unkeyed=bool(args.allow_unkeyed_pub_reports)),
        ui_html=ui_html,
        trusted_proxy_users=proxy_users,
        trusted_proxy_headers=proxy_hdrs,
    )

    stopping = threading.Event()

    def _stop(_sig, _frame):
        if not stopping.is_set():
            stopping.set()
            threading.Thread(target=srv.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)
    print(f"sov-client listening on http://{args.host}:{args.port} (auth=required)", flush=True)
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
