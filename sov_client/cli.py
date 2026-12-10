"""CLI entry point for sov-client (serve + HMAC sign + operator chat)."""

from __future__ import annotations
import argparse, json, os, re, signal, subprocess, sys, tempfile, threading
from pathlib import Path
from sov_client.auth import validate_read_token, validate_secret_str
from sov_client.events import EventBus
from sov_client.native_backlog import LocalBacklogClient
from sov_client.operator_chat import AgileToolClient, OperatorChat, SubprocessAgentBridge
from sov_client.publishing_hub import make_live_targets_fn, make_publishing_fn
from sov_client.redaction import redact_obj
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
        out = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=Path(__file__).resolve().parent.parent,
            capture_output=True,
            text=True,
            timeout=3,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    sha = out.stdout.strip() if out.returncode == 0 else ""
    return sha.lower() if re.fullmatch(r"[0-9a-fA-F]{40}", sha) else None


def _make_client(agile_cmd: str | None, db_path=None):
    return (
        AgileToolClient(agile_cmd)
        if agile_cmd and not os.environ.get("SOV_NATIVE_BACKLOG_DB")
        else (
            LocalBacklogClient(Path(os.environ.get("SOV_NATIVE_BACKLOG_DB") or db_path))
            if (os.environ.get("SOV_NATIVE_BACKLOG_DB") or db_path)
            else None
        )
    )


def _make_backlog_fn(agile_cmd: str | None, db_path=None):
    client = (
        AgileToolClient(agile_cmd, timeout_s=10)
        if agile_cmd and not os.environ.get("SOV_NATIVE_BACKLOG_DB")
        else LocalBacklogClient(
            Path(os.environ.get("SOV_NATIVE_BACKLOG_DB") or db_path or "sov-backlog.db")
        )
    )

    def _fetch() -> dict:
        data = client.call("agile_list_visions", {})
        if isinstance(data, (list, dict)):
            raw = data if isinstance(data, list) else data.get("visions")
            return {"visions": raw if isinstance(raw, list) else [], "degraded": False}
        return {"visions": [], "degraded": True, "error": "unexpected backlog shape"}

    return _fetch


def _resolve_publishing_fn(pub_reports_dir: str | None, *, allow_unkeyed: bool) -> object:
    if not pub_reports_dir:
        return None
    raw_key = os.environ.get("SOV_PUB_REPORTS_HMAC_KEY", "").strip()
    if raw_key or allow_unkeyed:
        return make_publishing_fn(
            Path(pub_reports_dir), hmac_key=raw_key.encode("utf-8") if raw_key else None
        )
    raise ValueError(
        "SOV_PUB_REPORTS_HMAC_KEY (>=16 bytes) is required with --pub-reports-dir unless --allow-unkeyed-pub-reports is explicitly set"
    )


def _make_snapshot_fn(durable_dbs: list[str] | tuple[str, ...] | None):
    dbs = tuple(durable_dbs or ())

    def _snapshot() -> dict:
        if not dbs:
            return {"runs": [], "kpis": {}, "paused": {"paused": False}}
        try:
            with tempfile.TemporaryDirectory(prefix="sov-cli-") as tmp:
                return (lambda result: result if isinstance(result, dict) else {})(
                    FactoryStore(Path(tmp) / "cli-state.db", tuple(Path(p) for p in dbs)).snapshot()
                )
        except Exception:
            return {"runs": [], "degraded": True}

    return _snapshot


def _make_operator_chat(
    agile_cmd: str | None, agent_cmd: str | None, snapshot_fn, publishing_fn=None, db_path=None
) -> OperatorChat:
    return OperatorChat(
        _make_client(agile_cmd, db_path),
        snapshot_fn,
        publishing_fn=publishing_fn,
        model_fn=SubprocessAgentBridge(agent_cmd) if agent_cmd else None,
        live_targets_fn=make_live_targets_fn(os.environ.get("SOV_LIVE_TARGETS")),
    )


def _print_result(out: dict, as_json: bool) -> None:
    scrubbed = redact_obj(out)
    safe = scrubbed if isinstance(scrubbed, dict) else {}
    sys.stdout.write(
        (json.dumps(safe, indent=2, default=str) if as_json else str(safe.get("reply", ""))) + "\n"
    )


def _run_chat_repl(chat: OperatorChat, actor: str) -> int:
    print("sov chat. Type exit to quit.")
    while True:
        try:
            question = input("sov> ").strip()
            if question.lower() in ("exit", "quit"):
                return 0
            if not question:
                continue
            out = redact_obj(chat.handle(question, actor=actor, confirm=False))
            sys.stdout.write(str(out.get("reply", "")) + "\n")
            if out.get("needs_confirm") and input("Confirm? [y/N] ").strip().lower() in (
                "y",
                "yes",
            ):
                sys.stdout.write(
                    str(
                        redact_obj(chat.handle(question, actor=actor, confirm=True)).get(
                            "reply", ""
                        )
                    )
                    + "\n"
                )
        except (EOFError, KeyboardInterrupt):
            return 0


def _run_chat_command(args: argparse.Namespace) -> int:
    chat = _make_operator_chat(
        getattr(args, "agile_cmd", None),
        getattr(args, "agent_cmd", None),
        _make_snapshot_fn(getattr(args, "durable_db", [])),
        db_path=getattr(args, "db", None),
    )
    actor = str(getattr(args, "actor", "owner") or "owner")
    as_json = bool(getattr(args, "json", False))
    if args.cmd == "standup":
        out = chat.standup()
    elif args.cmd == "ask":
        out = chat.handle(args.question, actor=actor, confirm=bool(args.confirm))
    elif args.cmd == "file-story":
        out = chat.file_story(
            f"{args.title}\n\n{args.quote}" if args.quote else args.title,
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
            head_sha=args.head_sha,
            action_digest=args.action_digest,
            approval_story_id=args.approval_story_id,
            policy_sha=args.policy_sha,
            expires_at=args.expires_at,
            console_url=args.console_url,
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
    for flag, help_text in (
        ("durable-db", "Read-only durable_flow SQLite DB"),
        ("allowed-host", "Extra allowed Host header"),
        ("allowed-user", "Trusted loopback proxy user (Tailscale Serve / oauth2-proxy)"),
        ("proxy-header", "Trusted proxy header name"),
    ):
        p.add_argument("--" + flag, action="append", default=[], help=help_text)
    for flag, help_text in (
        ("agile-cmd", "Optional read-only agile MCP CLI helper"),
        ("agile-write-cmd", "Optional agile CLI helper for chat writes"),
        ("agent-cmd", "Optional sov-agent command reading prompt on stdin"),
        ("pub-reports-dir", "Read-only publishing page-checker JSON reports directory"),
    ):
        p.add_argument("--" + flag, default=None, help=help_text)
    p.add_argument(
        "--allow-unkeyed-pub-reports",
        action="store_true",
        help="Dev/preview opt-in: allow publishing reports without SOV_PUB_REPORTS_HMAC_KEY",
    )


def _add_sign_args(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("sign", help="Compute content-bound HMAC signature for a mutation")
    p.add_argument("--actor", required=True)
    p.add_argument("--action", required=True)
    p.add_argument("--payload", required=True, help="JSON object string")


def _add_chat_args(sub: argparse._SubParsersAction) -> None:
    descriptions = (
        "Plain-English live standup",
        "Ask the operator chat one question",
        "Preview or file a story",
        "Preview or record a story approval",
        "Interactive operator chat REPL",
    )
    for command, description in zip(_CHAT_COMMANDS, descriptions):
        p = sub.add_parser(command, help=description)
        p.add_argument("--agile-cmd", default=None)
        if command in ("standup", "ask", "chat"):
            p.add_argument("--agent-cmd", default=None)
        if command in ("standup", "ask", "chat"):
            p.add_argument("--durable-db", action="append", default=[])
        if command != "standup":
            p.add_argument("--actor", default="owner")
        if command != "chat":
            p.add_argument("--json", action="store_true")
        if command in ("ask", "file-story", "approve"):
            p.add_argument(
                {"ask": "question", "file-story": "title", "approve": "story_id"}[command]
            )
        if command in ("ask", "file-story", "approve"):
            p.add_argument("--confirm", action="store_true")
        if command in ("file-story", "approve"):
            p.add_argument("--quote", default="")
        if command == "file-story":
            p.add_argument("--vision-id", default=None)
        if command == "approve":
            p.add_argument("--story-id", dest="approval_story_id")
            for option in (
                "--head-sha",
                "--action-digest",
                "--policy-sha",
                "--expires-at",
                "--console-url",
            ):
                p.add_argument(option)


def _add_step_args(sub: argparse._SubParsersAction) -> None:
    commands = sub.add_parser("step").add_subparsers(dest="step_command", required=True)
    for name, source in (("run", "case"), ("replay", "cases")):
        parser = commands.add_parser(name)
        parser.add_argument("step_id")
        parser.add_argument("--" + source, required=True)
        if name == "replay":
            parser.add_argument("--injections")
        for flag in (
            "pack-root",
            "history-file",
            "llm-url",
            "broker-url",
            "model",
            "tier",
            "console-url",
        ):
            parser.add_argument(
                "--" + flag, type=Path if flag in ("pack-root", "history-file") else str
            )
        parser.add_argument("--json", action="store_true")
    history = commands.add_parser("history")
    history.add_argument("--limit", type=int, default=20)
    history.add_argument("--step-id", default=None)
    history.add_argument("--history-file", type=Path, default=None)
    history.add_argument("--json", action="store_true")


def _run_step_command(args: argparse.Namespace) -> int:
    from sov_client.step_runner import _history_path, load_step_history, replay_step, run_step

    try:
        if args.step_command == "history":
            result = load_step_history(
                limit=args.limit, step_id=args.step_id, history_file=args.history_file
            )
        else:
            options = {
                key: getattr(args, key)
                for key in ("pack_root", "llm_url", "broker_url", "model", "tier", "console_url")
            }
            options["history_file"] = args.history_file or _history_path()
            if args.step_command == "run":
                source = args.case
                if source == "-":
                    source = sys.stdin.read()
                elif not source.lstrip().startswith("{"):
                    source = Path(source).read_text(encoding="utf-8")
                result = run_step(args.step_id, json.loads(source), **options)
            else:
                cases = [
                    json.loads(line)
                    for path in (args.cases, args.injections)
                    if path
                    for line in Path(path).read_text(encoding="utf-8").splitlines()
                    if line.strip()
                ]
                result = replay_step(args.step_id, cases, **options)
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        result = {"error": "step_request_failed"}
    _print_result(result, True)
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sov-client")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for add_args in (_add_serve_args, _add_sign_args, _add_chat_args):
        add_args(sub)
    _add_step_args(sub)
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
    proxy_hdrs = (
        tuple(args.proxy_header)
        if args.proxy_header
        else ("Tailscale-User-Login", "X-Auth-Request-Email")
    )
    if read_token is None and proxy_users is None:
        raise ValueError("configure SOV_CLIENT_READ_TOKEN or at least one --allowed-user")
    ui_path = Path(__file__).with_name("ui.html")
    ui_html = ui_path.read_text(encoding="utf-8") if ui_path.exists() else None
    store = FactoryStore(Path(args.db), tuple(Path(p) for p in args.durable_db))
    bus = EventBus()
    allowed = tuple(dict.fromkeys([args.host, *args.allowed_host])) if args.allowed_host else None
    publishing_fn = _resolve_publishing_fn(
        args.pub_reports_dir, allow_unkeyed=bool(args.allow_unkeyed_pub_reports)
    )
    chat = _make_operator_chat(
        args.agile_write_cmd or args.agile_cmd,
        args.agent_cmd,
        store.snapshot,
        publishing_fn=publishing_fn,
        db_path=args.db,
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
        backlog_fn=_make_backlog_fn(args.agile_cmd, args.db),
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

    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, _stop)
    print(f"sov-client listening on http://{args.host}:{args.port} (auth=required)", flush=True)
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.cmd == "step":
        return _run_step_command(args)
    if args.cmd in _CHAT_COMMANDS:
        return _run_chat_command(args)
    authority = HumanAuthority(_load_secret_env("SOV_CLIENT_HMAC_SECRET").encode("utf-8"))
    return _run_sign(args, authority) if args.cmd == "sign" else _run_serve(args, authority)


if __name__ == "__main__":
    raise SystemExit(main())
