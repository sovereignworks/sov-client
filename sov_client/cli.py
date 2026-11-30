"""CLI entry point for sov-client (serve + HMAC sign + operator chat)."""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import signal
import subprocess
import tempfile
import threading
from pathlib import Path

from sov_client.auth import validate_read_token, validate_secret_str
from sov_client.events import EventBus
from sov_client.redaction import redact_obj
from sov_client.operator_chat import (
    AgileToolClient,
    OperatorChat,
    SubprocessAgentBridge,
)
from sov_client.publishing_hub import make_publishing_fn
from sov_client.server import create_server
from sov_client.store import FactoryStore, HumanAuthority

_CHAT_COMMANDS = ("standup", "ask", "file-story", "approve", "chat")


def _load_secret_env(name: str) -> str:
    return validate_secret_str(os.environ.get(name), name)


def _resolve_git_sha() -> str | None:
    env_sha = os.environ.get("SOV_GIT_SHA", "").strip()
    if re.fullmatch(r"[0-9a-fA-F]{40}", env_sha):
        return env_sha.lower()
    try:
        out = subprocess.run(["git", "rev-parse", "HEAD"], cwd=Path(__file__).resolve().parent.parent, capture_output=True, text=True, timeout=3)
    except (OSError, subprocess.SubprocessError):
        return None
    sha = out.stdout.strip() if out.returncode == 0 else ""
    return sha.lower() if re.fullmatch(r"[0-9a-fA-F]{40}", sha) else None


def _make_backlog_fn(agile_cmd: str | None):
    if not agile_cmd:
        return None

    def _fetch() -> dict:
        data = AgileToolClient(agile_cmd, timeout_s=10).call("agile_list_visions", {})
        if isinstance(data, list):
            return {"visions": data, "degraded": False}
        if isinstance(data, dict):
            raw = data.get("visions")
            visions = raw if isinstance(raw, list) else []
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


def _make_snapshot_fn(durable_dbs: list[str] | tuple[str, ...] | None):
    dbs = tuple(durable_dbs or ())

    def _snapshot() -> dict:
        if not dbs:
            return {"runs": [], "kpis": {}, "paused": {"paused": False}}
        try:
            with tempfile.TemporaryDirectory(prefix="sov-cli-") as tmp:
                store = FactoryStore(
                    Path(tmp) / "cli-state.db",
                    tuple(Path(p) for p in dbs),
                )
                result = store.snapshot()
                return result if isinstance(result, dict) else {}
        except Exception:
            return {"runs": [], "degraded": True}

    return _snapshot


def _make_operator_chat(
    agile_cmd: str | None,
    agent_cmd: str | None,
    snapshot_fn,
    publishing_fn=None,
) -> OperatorChat:
    agile = AgileToolClient(agile_cmd) if agile_cmd else None
    model_fn = SubprocessAgentBridge(agent_cmd) if agent_cmd else None
    return OperatorChat(
        agile,
        snapshot_fn,
        publishing_fn=publishing_fn,
        model_fn=model_fn,
    )


def _print_result(out: dict, as_json: bool) -> None:
    scrubbed = redact_obj(out)
    safe = scrubbed if isinstance(scrubbed, dict) else {}
    if as_json:
        sys.stdout.write(json.dumps(safe, indent=2, default=str) + "\n")
    else:
        sys.stdout.write(str(safe.get("reply", "")) + "\n")


def _run_chat_repl(chat: OperatorChat, actor: str) -> int:
    print("sov chat. Type exit to quit.")
    while True:
        try:
            question = input("sov> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if question.lower() in ("exit", "quit", ""):
            if question:
                return 0
            continue
        out = redact_obj(chat.handle(question, actor=actor, confirm=False))
        sys.stdout.write(str(out.get("reply", "")) + "\n")
        if out.get("needs_confirm"):
            try:
                answer = input("Confirm? [y/N] ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                print()
                return 0
            if answer in ("y", "yes"):
                confirmed = redact_obj(chat.handle(question, actor=actor, confirm=True))
                sys.stdout.write(str(confirmed.get("reply", "")) + "\n")


def _run_chat_command(args: argparse.Namespace) -> int:
    durable = getattr(args, "durable_db", [])
    chat = _make_operator_chat(
        getattr(args, "agile_cmd", None),
        getattr(args, "agent_cmd", None),
        _make_snapshot_fn(durable),
    )
    actor = str(getattr(args, "actor", "owner") or "owner")
    as_json = bool(getattr(args, "json", False))
    if args.cmd == "standup":
        out = chat.standup()
    elif args.cmd == "ask":
        out = chat.handle(
            args.question, actor=actor, confirm=bool(args.confirm)
        )
    elif args.cmd == "file-story":
        request = args.title
        if args.quote:
            request = f"{args.title}\n\n{args.quote}"
        out = chat.file_story(
            request,
            actor=actor,
            vision_id=args.vision_id,
            confirm=bool(args.confirm),
        )
    elif args.cmd == "approve":
        out = chat.record_approval(
            args.story_id,
            args.quote or "",
            actor=actor,
            confirm=bool(args.confirm),
        )
    else:
        return _run_chat_repl(chat, actor)
    _print_result(out, as_json)
    return 0


def _add_serve_args(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("serve", help="Run authenticated sov-client BFF server")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=28799)
    p.add_argument("--db", required=True, help="Path to sov-client SQLite state DB")
    p.add_argument("--durable-db", action="append", default=[], help="Read-only durable_flow SQLite DB")
    p.add_argument("--allowed-host", action="append", default=[], help="Extra allowed Host header")
    p.add_argument("--agile-cmd", default=None, help="Optional read-only agile MCP CLI helper")
    p.add_argument("--agile-write-cmd", default=None, help="Optional agile CLI helper for chat writes")
    p.add_argument("--agent-cmd", default=None, help="Optional sov-agent command reading prompt on stdin")
    p.add_argument("--pub-reports-dir", default=None, help="Read-only publishing page-checker JSON reports directory")
    p.add_argument("--allow-unkeyed-pub-reports", action="store_true", help="Dev/preview opt-in: allow publishing reports without SOV_PUB_REPORTS_HMAC_KEY")
    p.add_argument("--allowed-user", action="append", default=[], help="Trusted loopback proxy user (Tailscale Serve / oauth2-proxy)")
    p.add_argument("--proxy-header", action="append", default=[], help="Trusted proxy header name")


def _add_sign_args(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("sign", help="Compute content-bound HMAC signature for a mutation")
    p.add_argument("--actor", required=True)
    p.add_argument("--action", required=True)
    p.add_argument("--payload", required=True, help="JSON object string")


def _add_chat_args(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("standup", help="Plain-English live standup")
    p.add_argument("--agile-cmd", default=None)
    p.add_argument("--agent-cmd", default=None)
    p.add_argument("--durable-db", action="append", default=[])
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("ask", help="Ask the operator chat one question")
    p.add_argument("question")
    p.add_argument("--agile-cmd", default=None)
    p.add_argument("--agent-cmd", default=None)
    p.add_argument("--durable-db", action="append", default=[])
    p.add_argument("--actor", default="owner")
    p.add_argument("--confirm", action="store_true")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("file-story", help="Preview or file a story")
    p.add_argument("title")
    p.add_argument("--quote", default="")
    p.add_argument("--vision-id", default=None)
    p.add_argument("--agile-cmd", default=None)
    p.add_argument("--actor", default="owner")
    p.add_argument("--confirm", action="store_true")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("approve", help="Preview or record a story approval")
    p.add_argument("story_id")
    p.add_argument("--quote", default="")
    p.add_argument("--agile-cmd", default=None)
    p.add_argument("--actor", default="owner")
    p.add_argument("--confirm", action="store_true")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("chat", help="Interactive operator chat REPL")
    p.add_argument("--agile-cmd", default=None)
    p.add_argument("--agent-cmd", default=None)
    p.add_argument("--durable-db", action="append", default=[])
    p.add_argument("--actor", default="owner")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sov-client")
    sub = parser.add_subparsers(dest="cmd", required=True)
    _add_serve_args(sub)
    _add_sign_args(sub)
    _add_chat_args(sub)
    return parser


def _run_sign(args: argparse.Namespace, authority: HumanAuthority) -> int:
    payload = json.loads(args.payload)
    if not isinstance(payload, dict):
        raise ValueError("payload must be a JSON object")
    print(authority.sign(args.actor, args.action, payload))
    return 0


def _run_serve(args: argparse.Namespace, authority: HumanAuthority) -> int:
    raw_read = os.environ.get("SOV_CLIENT_READ_TOKEN")
    read_token = validate_read_token(raw_read) if raw_read else None
    proxy_users = tuple(args.allowed_user) if args.allowed_user else None
    default_headers = ("Tailscale-User-Login", "X-Auth-Request-Email")
    proxy_hdrs = tuple(args.proxy_header) if args.proxy_header else default_headers
    if read_token is None and proxy_users is None:
        raise ValueError("configure SOV_CLIENT_READ_TOKEN or at least one --allowed-user")
    ui_path = Path(__file__).with_name("ui.html")
    ui_html = ui_path.read_text(encoding="utf-8") if ui_path.exists() else None
    store = FactoryStore(Path(args.db), tuple(Path(p) for p in args.durable_db))
    bus = EventBus()
    if args.allowed_host:
        allowed = tuple(dict.fromkeys([args.host, *args.allowed_host]))
    else:
        allowed = None
    publishing_fn = _resolve_publishing_fn(
        args.pub_reports_dir,
        allow_unkeyed=bool(args.allow_unkeyed_pub_reports),
    )
    chat = _make_operator_chat(
        args.agile_write_cmd or args.agile_cmd,
        args.agent_cmd,
        store.snapshot,
        publishing_fn=publishing_fn,
    )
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
        publishing_fn=publishing_fn,
        explain_fn=chat.as_explain_fn(),
        ui_html=ui_html,
        git_sha=_resolve_git_sha(),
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


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.cmd in _CHAT_COMMANDS:
        return _run_chat_command(args)
    hmac_secret = _load_secret_env("SOV_CLIENT_HMAC_SECRET")
    authority = HumanAuthority(hmac_secret.encode("utf-8"))
    if args.cmd == "sign":
        return _run_sign(args, authority)
    return _run_serve(args, authority)


if __name__ == "__main__":
    raise SystemExit(main())
