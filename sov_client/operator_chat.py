"""Operator chat backend shared by sov CLI and GUI explain endpoint."""

from __future__ import annotations
import json
import os
import re
import selectors
import subprocess
import time
from contextlib import suppress
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Sequence
from sov_client.redaction import (
    _SCRUBBED,
    redact_obj,
    redact_text,
    scrub_secrets_obj,
    scrub_secrets_text,
    scrubbed_subprocess_env,
)

_MAX_STDOUT_BYTES = 2 * 1024 * 1024
_MAX_STDERR_BYTES = 64 * 1024
DANGEROUS_TOPICS = (
    "money",
    "payment",
    "bank",
    "transfer",
    "api key",
    "secret",
    "token",
    "firewall",
    "iptables",
    "ufw",
    "delete",
    "rm -rf",
    "drop table",
    "wipe",
)
ROLE_PACK = "You are sov-agent, a plain-English operator assistant. Answer briefly from the live context only. Separate recent runs from older runs. Never reveal secrets, hostnames, or credentials. Mutations need explicit human confirmation."
_STANDUP_PHRASES = (
    "how's it going",
    "hows it going",
    "how is it going",
    "what's up",
    "whats up",
    "standup",
    "stand-up",
    "how are things",
)
_MUTATING_WORDS = (
    "delete",
    "remove",
    "wipe",
    "drop",
    "transfer",
    "pay",
    "send money",
    "change",
    "update",
    "set",
    "rotate",
    "revoke",
    "create key",
    "open port",
    "close port",
    "rm ",
)
_APPROVE_RE = re.compile(r"^(?:approve|accept)\s+(\S+)[\s:.-]*(.*)$", re.IGNORECASE | re.DOTALL)
_FILE_RE = re.compile(r"^file\s+(?:a\s+)?story[\s:]*(.+)$", re.IGNORECASE | re.DOTALL)
_PAUSE_RE = re.compile(r"pause\s+sprint\s+(\S+)", re.IGNORECASE)
_RESUME_RE = re.compile(r"resume\s+sprint\s+(\S+)", re.IGNORECASE)
_MENTION_RE = re.compile(r"^@([A-Za-z0-9][A-Za-z0-9_-]{0,40})\b[\s,:.-]*(.*)$", re.DOTALL)


def _persona_doc(path: Path, root: Path) -> tuple[dict, str]:
    path = path.resolve()
    if not path.is_relative_to(root.resolve()) or not path.is_file():
        return {}, ""
    with path.open(encoding="utf-8", errors="replace") as stream:
        text = stream.read(4000)
    front = re.match(r"\A---[ \t]*\n(.*?)\n---[ \t]*(?:\n|$)", text, re.DOTALL)
    if not front:
        return {}, text
    data, current, block = {}, "", ""
    for key, value, item in re.findall(
        r"^([A-Za-z_]+):[ \t]*(.*)$|^[ \t]+([^\n]+)$", front[1], re.MULTILINE
    ):
        if key:
            current, block = key, value.strip() if value.strip() in (">-", ">", "|", "|-") else ""
            data[key] = "" if block else value.strip().strip("\"'") if value.strip() else []
        elif block:
            data[current] += (
                (" " if block.startswith(">") else "\n") if data[current] else ""
            ) + item.strip()
        elif isinstance(data.get(current), list) and item.startswith("- "):
            data[current].append(item[2:].strip().strip("\"'"))
    return data, text[front.end() :]


def _load_persona(hint: str, vault_dir: Path | None, skill_roots: tuple[Path, ...]) -> dict | None:
    if vault_dir is None or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,40}", hint):
        return None
    for owner in sorted((vault_dir / "apps").glob("*/owner.md")):
        meta, body = _persona_doc(owner, vault_dir)
        if not meta:
            continue
        app, name = (
            str(meta.get("app") or owner.parent.name),
            str(meta.get("persona_name") or owner.parent.name),
        )
        if hint.lower() not in (owner.parent.name.lower(), app.lower(), name.lower()):
            continue
        skills = [
            {"name": str(card["name"]), "description": str(card.get("description") or "")}
            for root in skill_roots
            for path in sorted(root.rglob("SKILL.md"))
            if (card := _persona_doc(path, root)[0]).get("name")
        ]
        brief = "\n".join(
            (
                _persona_doc(vault_dir / "user" / "profile.md", vault_dir)[1][:900],
                body[:900],
                _persona_doc(owner.parent / "ACTIVE-CONTEXT.md", vault_dir)[1][:900],
                "Skills:\n" + json.dumps(skills)[:1200],
            )
        )[:4000]
        return {
            "app": app,
            "name": name,
            "title": str(meta.get("title") or "Product Owner"),
            "repos": _as_list(meta, "repos"),
            "skills": skills,
            "brief": brief,
        }
    return None


def _persona_extra(persona: dict | None) -> dict:
    return (
        {
            "persona": {
                **{key: persona[key] for key in ("app", "name", "title", "repos")},
                "skills": [skill["name"] for skill in persona["skills"]],
            }
        }
        if persona
        else {}
    )


def _dangerous_hit(text: str) -> str | None:
    return next((topic for topic in DANGEROUS_TOPICS if topic in (text or "").lower()), None)


_check_dangerous_topic = _dangerous_hit


def _is_mutating_text(text: str) -> bool:
    return any(word in (text or "").lower() for word in _MUTATING_WORDS)


def _as_list(data: object, *keys: str) -> list:
    return (
        data
        if isinstance(data, list)
        else next((data[k] for k in keys if isinstance(data.get(k), list)), [])
        if isinstance(data, dict)
        else []
    )


def _item_id(item: object) -> str:
    return (
        next(
            (str(item[k]) for k in ("id", "story_id", "vision_id", "sprint_id") if item.get(k)), ""
        )
        if isinstance(item, dict)
        else ""
    )


def _extract_id(result: object) -> str:
    if isinstance(result, str):
        return result
    return (
        (
            _item_id(result)
            or next(
                (
                    value
                    for key in ("story", "created", "result")
                    if (value := _item_id(result.get(key)))
                ),
                "",
            )
        )
        if isinstance(result, dict)
        else ""
    )


def _base_reply(reply: str, mode: str, counts: dict | None = None, **extra: object) -> dict:
    out = {
        "reply": reply,
        "explanation": reply,
        "mode": mode,
        "counts": counts if counts is not None else {},
        **extra,
    }
    scrubbed = redact_obj(out)
    return scrubbed if isinstance(scrubbed, dict) else out


def _refusal(topic: str, **extra: object) -> dict:
    return _base_reply(
        redact_text(
            f"I can't do that: '{topic}' is a protected area and needs Mark's signed approval through the human-signed approval flow. Chat confirmation alone is not a signed approval, so I have not changed anything."
        ),
        "refused",
        refused=True,
        needs_confirm=False,
        **extra,
    )


def _close_streams(proc) -> None:
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        with suppress(Exception):
            if stream is not None:
                stream.close()


def _kill_and_reap(proc) -> None:
    with suppress(Exception):
        proc.kill()
    with suppress(Exception):
        proc.wait(timeout=5)
    _close_streams(proc)


def _subprocess_run(args: list, timeout_s: float, input_text: str | None = None):
    inp = input_text.encode("utf-8") if input_text is not None else b""
    proc = sel = None
    out, err, offset, deadline, returncode = (
        bytearray(),
        bytearray(),
        0,
        time.monotonic() + float(timeout_s),
        None,
    )
    try:
        proc = subprocess.Popen(
            args,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            env=scrubbed_subprocess_env(),
        )
        sel = selectors.DefaultSelector()
        for stream, kind in ((proc.stdout, "out"), (proc.stderr, "err")):
            os.set_blocking(stream.fileno(), False)
            sel.register(stream, selectors.EVENT_READ, kind)
        if inp:
            os.set_blocking(proc.stdin.fileno(), False)
            sel.register(proc.stdin, selectors.EVENT_WRITE, "in")
        else:
            proc.stdin.close()
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _kill_and_reap(proc)
                raise subprocess.TimeoutExpired(args, timeout_s)
            for key, _mask in sel.select(timeout=min(remaining, 0.1)):
                if key.data == "in":
                    try:
                        offset += os.write(key.fd, inp[offset : offset + 65536])
                    except BlockingIOError:
                        continue
                    except (BrokenPipeError, OSError):
                        offset = len(inp)
                    if offset >= len(inp):
                        with suppress(Exception):
                            sel.unregister(key.fileobj)
                        with suppress(Exception):
                            key.fileobj.close()
                    continue
                try:
                    chunk = os.read(key.fd, 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    with suppress(Exception):
                        sel.unregister(key.fileobj)
                    continue
                buf = out if key.data == "out" else err
                buf.extend(chunk)
                if len(buf) > (_MAX_STDOUT_BYTES if key.data == "out" else _MAX_STDERR_BYTES):
                    _kill_and_reap(proc)
                    raise RuntimeError(
                        "subprocess output too large"
                        if key.data == "out"
                        else "subprocess stderr too large"
                    )
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            _kill_and_reap(proc)
            raise subprocess.TimeoutExpired(args, timeout_s)
        try:
            returncode = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            _kill_and_reap(proc)
            raise subprocess.TimeoutExpired(args, timeout_s)
    finally:
        if sel is not None:
            with suppress(Exception):
                sel.close()
        if proc is not None:
            _close_streams(proc)
            with suppress(Exception):
                if proc.poll() is None:
                    proc.kill()
            with suppress(Exception):
                proc.wait(timeout=5)
    return subprocess.CompletedProcess(
        args,
        returncode,
        out.decode("utf-8", errors="replace"),
        err.decode("utf-8", errors="replace"),
    )


def _check(proc: object, prefix: str) -> None:
    if proc.returncode != 0:
        detail = redact_text((proc.stderr or "").strip())[:200]
        raise RuntimeError(f"{prefix} rc={proc.returncode} {detail}".strip())


class AgileToolClient:
    """Call an agile helper CLI as cmd tool json_args."""

    def __init__(self, cmd: str, timeout_s: float = 15.0) -> None:
        self.cmd, self.timeout_s = cmd, timeout_s

    def call(self, tool: str, args: dict) -> object:
        proc = _subprocess_run(
            [self.cmd, tool, json.dumps(redact_obj(args) if isinstance(args, dict) else args)],
            self.timeout_s,
        )
        if len(proc.stdout.encode("utf-8")) > _MAX_STDOUT_BYTES:
            raise RuntimeError("agile tool output too large")
        _check(proc, f"agile tool {tool} failed")
        return json.loads(proc.stdout) if proc.stdout.strip() else {}

    def list_visions(self) -> object:
        return self.call("agile_list_visions", {})

    def list_sprints(self) -> object:
        return self.call("agile_list_sprints", {})

    def list_pending_acceptances(self) -> object:
        return self.call("agile_list_pending_acceptances", {})

    def create_story(
        self, vision_id: str, title: str, body: str, tier: str = "now", labels: list | None = None
    ) -> object:
        return self.call(
            "agile_create_story",
            {
                "vision_id": vision_id,
                "title": title,
                "body": body,
                "tier": tier,
                "labels": list(labels or []),
            },
        )

    def record_approval(self, story_id: str, actor: str, quote: str, **meta) -> object:
        note = (
            json.dumps(dict(meta, actor=actor, quote=quote))
            if meta
            else f"APPROVED by {actor} ({datetime.now(timezone.utc).isoformat()}): {quote}"
        )
        call_id = f"approval:{actor}:{meta['action_digest']}" if meta else f"approval:{actor}"
        return self.call(
            "agile_link_story", {"story_id": story_id, "call_id": call_id, "note": note}
        )

    def sprint_action(
        self, action: str, sprint_id: str, *, actor: str = "owner", reason: str = ""
    ) -> object:
        tools = {"pause": "agile_sprint_pause", "resume": "agile_sprint_resume"}
        if action not in tools:
            raise ValueError("action must be pause or resume")
        return self.call(
            tools[action],
            {"name": sprint_id, "by": actor, "reason": reason or f"{action} requested by {actor}"},
        )


class SubprocessAgentBridge:
    """Run an agent command with scrubbed prompt on stdin."""

    def __init__(self, cmd: str, timeout_s: float = 35.0) -> None:
        self.cmd, self.timeout_s = cmd, timeout_s

    def __call__(self, prompt: str) -> str:
        proc = _subprocess_run([self.cmd], self.timeout_s, redact_text(prompt))
        _check(proc, "agent command failed")
        return redact_text(proc.stdout.strip())


def _run_timestamp(item: object) -> datetime | None:
    if not isinstance(item, dict):
        return None
    for key in ("updated_at", "created_at"):
        raw = item.get(key)
        try:
            if isinstance(raw, (int, float)) and not isinstance(raw, bool):
                return datetime.fromtimestamp(float(raw), tz=timezone.utc)
            if isinstance(raw, str) and raw.strip():
                text = raw.strip()
                parsed = datetime.fromisoformat(
                    text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
                )
                return (
                    parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)
                ).astimezone(timezone.utc)
        except (OverflowError, OSError, ValueError):
            continue
    return None


def _split_runs(snapshot: dict) -> tuple[list, list, list]:
    if not isinstance(snapshot, dict):
        return [], [], []
    runs = list(_as_list(snapshot, "durable_runs") or _as_list(snapshot, "runs"))
    if not runs:
        recent, older = _as_list(snapshot, "recent_runs"), _as_list(snapshot, "older_runs")
        return list(recent) + list(older), list(recent), list(older)
    cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
    recent, older = [], []
    for run in runs:
        stamp = _run_timestamp(run)
        (recent if stamp is not None and stamp >= cutoff else older).append(run)
    return runs, recent, older


def _publishing_counts(data: object) -> dict:
    if isinstance(data, dict):
        if isinstance(data.get("counts"), dict):
            return {str(k): v for k, v in data["counts"].items() if isinstance(v, int)}
        numeric = {str(k): v for k, v in data.items() if isinstance(v, int)}
        return (
            {**numeric, "total": len(data["books"])}
            if isinstance(data.get("books"), list)
            else numeric
        )
    return {"total": len(data)} if isinstance(data, list) else {}


def _display_name(item, *keys):
    return (
        next((str(item[k]) for k in keys if item.get(k)), "")
        if isinstance(item, dict)
        else str(item or "")
    )


def _live_summary(ctx: dict) -> str:
    return (
        "\nLive apps: "
        + ", ".join(
            f"{name}=OK({info.get('git_sha', '')}, {info.get('books', 0)} books, {info.get('errors', 0)} err)"
            if info.get("ok")
            else f"{name}=DOWN"
            for name, info in ctx["live_targets"].items()
        )
        + "."
        if ctx.get("live_targets")
        else ""
    )


def _prompt_context(ctx: dict) -> dict:
    g = _display_name
    sprint = lambda x: {
        "name": g(x, "name", "id", "sprint_id")[:80],
        "status": g(x, "status", "state")[:40],
        "goal": g(x, "goal", "title", "summary")[:120],
    }
    titled = lambda x: {
        "id": g(x, "id", "vision_id", "story_id")[:80],
        "title": g(x, "title", "name")[:80],
    }
    run = lambda x: {
        "id": g(x, "id", "run_id")[:80],
        "status": g(x, "status", "state")[:40],
        "title": g(x, "title", "workflow_name", "name")[:80],
        "note": g(x, "note", "summary")[:120],
    }

    def book(x):
        raw = x.get("issue_count", x.get("issues", "")) if isinstance(x, dict) else ""
        return {
            "title": g(x, "title", "name", "book_title")[:80],
            "status": g(x, "status", "verdict")[:40],
            "issue_count": len(raw) if isinstance(raw, list) else raw,
        }

    pub = ctx.get("publishing") if isinstance(ctx.get("publishing"), dict) else {}
    lst = lambda key, fn, n: [fn(x) for x in (ctx.get(key) or [])[:n]]
    return {
        **({"live_targets": ctx.get("live_targets") or {}} if ctx.get("live_targets") else {}),
        "counts": ctx.get("counts") or {},
        "running_sprints": lst("running_sprints", sprint, 8),
        "planned_sprints": lst("planned_sprints", sprint, 8),
        "visions": lst("visions", titled, 25),
        "pending_acceptances": lst("pending_acceptances", titled, 10),
        "recent_runs": lst("recent_runs", run, 8),
        "older_runs": lst("older_runs", run, 5),
        "publishing_books": [book(x) for x in _as_list(pub, "books")[:10]],
        "degraded": bool(ctx.get("degraded")),
        "errors": [str(e)[:120] for e in (ctx.get("errors") or [])[:5]],
    }


def _sprint_groups(sprints: list) -> tuple[list, list]:
    running, planned = [], []
    for item in sprints:
        status = (
            str(item.get("status") or item.get("state") or "").lower()
            if isinstance(item, dict)
            else ""
        )
        (
            running if status in ("running", "active", "in_progress", "in-progress") else planned
        ).append(item)
    return running, planned


class OperatorChat:
    """Plain-English operator chat over live Agile and run state."""

    def __init__(
        self,
        agile: AgileToolClient | None,
        store_snapshot_fn: Callable[[], dict] | None,
        publishing_fn: Callable[[], dict] | None = None,
        model_fn: Callable[[str], str] | None = None,
        *,
        live_targets_fn=None,
        vault_dir: str | Path | None = None,
        skill_roots: Sequence[str | Path] | str | None = None,
    ) -> None:
        self.agile, self.store_snapshot_fn = agile, store_snapshot_fn
        self.publishing_fn, self.model_fn, self.live_targets_fn = (
            publishing_fn,
            model_fn,
            live_targets_fn,
        )
        vault_dir = os.environ.get("SOV_VAULT_DIR") if vault_dir is None else vault_dir
        skill_roots = os.environ.get("SOV_SKILL_ROOTS") if skill_roots is None else skill_roots
        self.vault_dir, self.skill_roots = (
            Path(vault_dir) if vault_dir else None,
            tuple(
                Path(root)
                for root in (
                    skill_roots.split(os.pathsep)
                    if isinstance(skill_roots, str)
                    else skill_roots or ()
                )
                if root
            ),
        )

    def _safe(self, label: str, fn: Callable | None, errors: list) -> object:
        try:
            return fn() if fn is not None else None
        except Exception as exc:
            errors.append(f"{label}: {redact_text(str(exc))}")
            return None

    def build_live_context(self) -> dict:
        errors: list[str] = []
        visions, sprints, pending = [], [], []
        if self.agile is not None:
            visions = _as_list(self._safe("visions", self.agile.list_visions, errors), "visions")
            sprints = _as_list(self._safe("sprints", self.agile.list_sprints, errors), "sprints")
            pending = _as_list(
                self._safe("pending", self.agile.list_pending_acceptances, errors),
                "pending_acceptances",
                "pending",
                "acceptances",
            )
        snapshot_raw = self._safe("snapshot", self.store_snapshot_fn, errors)
        snapshot = snapshot_raw if isinstance(snapshot_raw, dict) else {}
        publishing = self._safe("publishing", self.publishing_fn, errors)
        pub_counts = _publishing_counts(publishing)
        runs, recent, older = _split_runs(snapshot)
        running, planned = _sprint_groups(sprints)
        counts = {
            "visions": len(visions),
            "sprints": len(sprints),
            "running_sprints": len(running),
            "planned_sprints": len(planned),
            "pending_acceptances": len(pending),
            "runs": len(runs),
            "recent_runs": len(recent),
            "older_runs": len(older),
            "publishing_total": int(pub_counts.get("total", 0) or 0),
        }
        return {
            "live_targets": self._safe("live_targets", self.live_targets_fn, []) or {},
            "visions": visions,
            "sprints": sprints,
            "running_sprints": running,
            "planned_sprints": planned,
            "pending_acceptances": pending,
            "snapshot": snapshot,
            "runs": runs,
            "live_runs": recent,
            "recent_runs": recent,
            "older_runs": older,
            "publishing": publishing,
            "publishing_counts": pub_counts,
            "counts": counts,
            "degraded": bool(errors),
            "errors": errors,
        }

    def _deterministic_standup(self, ctx: dict) -> str:
        c = ctx["counts"]
        return (
            f"Standup: {c['visions']} vision(s), {c['running_sprints']} running sprint(s), {c['planned_sprints']} planned sprint(s), {c['pending_acceptances']} pending acceptance(s), {c['recent_runs']} recent run(s), {c['older_runs']} older run(s), publishing total {c['publishing_total']}."
            + (" Some live sources were unavailable." if ctx["degraded"] else "")
        )

    def _deterministic_answer(self, ctx: dict, question: str) -> str:
        low, nm = (question or "").lower(), _display_name
        live = (
            _live_summary(ctx)
            if any(
                word in low
                for word in ("live", "uat", "prod", "deploy", "health", "status", *_STANDUP_PHRASES)
            )
            else ""
        )
        if "sprint" in low:
            lines = [
                f"- {nm(s, 'name', 'id', 'sprint_id', 'title')}: {nm(s, 'goal', 'summary')}"
                for s in (ctx.get("running_sprints") or [])
            ]
            return (
                "Running sprints:\n"
                + ("\n".join(lines) if lines else "None running.")
                + f"\nPlanned sprints: {len(ctx.get('planned_sprints') or [])}."
                + live
            )
        if "book" in low or "publish" in low:
            pub = ctx.get("publishing") if isinstance(ctx.get("publishing"), dict) else {}
            lines = [
                f"- {nm(b, 'title', 'name', 'book_title')}: {nm(b, 'status', 'verdict') or 'unknown'}"
                for b in _as_list(pub, "books")
            ]
            return "Publishing books:\n" + ("\n".join(lines) if lines else "No books found.") + live
        if "vision" in low or "backlog" in low:
            return (
                f"{len(ctx.get('visions') or [])} vision(s): "
                + (
                    (chr(59) + " ").join(
                        nm(v, "title", "name") for v in (ctx.get("visions") or [])[:8]
                    )
                    or "none listed"
                )
                + "."
                + live
            )
        names = [
            nm(s, "name", "id", "sprint_id", "title") for s in (ctx.get("running_sprints") or [])
        ]
        return (
            self._deterministic_standup(ctx)
            + (f" Running: {', '.join(names)}." if names else "")
            + live
        )

    def _model_reply(
        self, ctx: dict, suffix: str, fallback: str | None = None, *, persona: dict | None = None
    ) -> tuple[str, str]:
        fallback = fallback if fallback is not None else self._deterministic_standup(ctx)
        if self.model_fn is not None:
            context = redact_text(
                json.dumps(redact_obj(_prompt_context(redact_obj(ctx))), default=str)
            )
            prompt = redact_text(
                (
                    f"Assume Product Owner persona {persona['name']} ({persona['app']}).\n{persona['brief']}\n"
                    if persona
                    else ""
                )
                + ROLE_PACK
                + "\nLive context:\n"
                + context[:6000]
                + "\n"
                + redact_text(suffix)
            )
            with suppress(Exception):
                answer = self.model_fn(prompt)
                if answer and str(answer).strip():
                    return redact_text(str(answer).strip()), "sov-agent"
        return fallback, "deterministic"

    def standup(self, *, persona: dict | None = None) -> dict:
        ctx = self.build_live_context()
        reply, source = self._model_reply(
            ctx, "Write a short plain-English standup.", persona=persona
        )
        return redact_obj(
            _base_reply(
                reply + _live_summary(ctx),
                "standup",
                ctx["counts"],
                source=source,
                **_persona_extra(persona),
            )
        )

    def _resolve_vision_id(self, vision_id: str | None) -> str:
        if vision_id:
            return vision_id
        if self.agile is not None:
            with suppress(Exception):
                visions = _as_list(self.agile.list_visions(), "visions")
                return _item_id(visions[0]) if visions else ""
        return ""

    def _mutate(
        self,
        *,
        mode: str,
        flag: str,
        confirm: bool,
        preview: str,
        missing: str,
        error: str,
        done: object,
        run: Callable,
        extra: dict,
        preview_extra: dict | None = None,
        done_extra: Callable | None = None,
    ) -> dict:
        if not confirm:
            return _base_reply(
                preview, mode, needs_confirm=True, **{flag: False}, **extra, **(preview_extra or {})
            )
        if self.agile is None:
            return _base_reply(missing, mode, needs_confirm=False, **{flag: False}, **extra)
        try:
            result = run()
        except Exception as exc:
            return _base_reply(
                redact_text(f"{error}: {exc}"), mode, needs_confirm=False, **{flag: False}, **extra
            )
        return _base_reply(
            redact_text(str(done(result) if callable(done) else done)),
            mode,
            needs_confirm=False,
            **{flag: True},
            **extra,
            **(done_extra(result) if done_extra else {}),
            result=result,
        )

    def file_story(
        self,
        request_text: str,
        *,
        actor: str,
        vision_id: str | None = None,
        confirm: bool = False,
        persona: dict | None = None,
    ) -> dict:
        if hit := _check_dangerous_topic(request_text or ""):
            return _refusal(hit, created=False, quote=request_text, **_persona_extra(persona))
        clean = (request_text or "").strip()
        title = clean.splitlines()[0][:120] if clean else "Untitled story"
        body = f"{clean}\n\nVerbatim quote from {actor}: {clean}" + (
            f"\n\nProduct Owner: {persona['name']} ({persona['app']})\nRepos: {', '.join(persona['repos'])}\nActive skills: {', '.join(s['name'] for s in persona['skills'])}"
            if persona
            else ""
        )
        labels = (
            {"labels": [f"app:{persona['app']}", f"po:{persona['name'].lower()}"]}
            if persona
            else {}
        )
        resolved = self._resolve_vision_id(vision_id) if confirm else (vision_id or "")
        preview = (
            f"{persona['name']} ({persona['app']} PO) is ready" if persona else "Ready"
        ) + f" to file story '{redact_text(title)}'. Confirm to create it."
        return redact_obj(
            self._mutate(
                mode="file_story",
                flag="created",
                confirm=confirm,
                preview=preview,
                missing="Agile is not configured, so I cannot file that story yet.",
                error="Could not file story",
                done=lambda result: f"Filed story {_extract_id(result) or title}.",
                run=lambda: self.agile.create_story(resolved, title, body, **labels),
                extra={
                    "quote": request_text,
                    "story": {
                        "vision_id": resolved,
                        "title": title,
                        "body": body,
                        "tier": "now",
                        **labels,
                    },
                    **_persona_extra(persona),
                },
                preview_extra={"title": title, "vision_id": resolved},
                done_extra=lambda result: {"story_id": _extract_id(result)},
            )
        )

    def record_approval(
        self,
        story_id: str,
        quote: str,
        *,
        actor: str,
        confirm: bool = False,
        head_sha=None,
        action_digest=None,
        approval_story_id=None,
        policy_sha=None,
        expires_at=None,
        console_url=None,
    ) -> dict:
        meta = {}
        if head_sha is not None or action_digest is not None:
            if not re.fullmatch(r"[0-9a-fA-F]{40}", head_sha or ""):
                return {
                    "recorded": False,
                    "error": "--head-sha must contain 40 hexadecimal characters",
                }
            meta = redact_obj(
                dict(
                    action_digest=action_digest or story_id,
                    head_sha=head_sha.lower(),
                    policy_sha=policy_sha,
                    expires_at=expires_at,
                    approved_at=datetime.now(timezone.utc).isoformat(),
                    console_url=console_url,
                )
            )
            story_id, actor, quote = redact_obj([approval_story_id or story_id, actor, quote])
        elif hit := _check_dangerous_topic(f"{story_id or ''} {quote or ''}"):
            return _refusal(hit, recorded=False, story_id=story_id, quote=quote)
        return redact_obj(
            self._mutate(
                mode="record_approval",
                flag="recorded",
                confirm=confirm,
                preview=f"Ready to record approval for story {redact_text(story_id or '')} with quote: {redact_text(quote or '')} Confirm to record it.",
                missing="Agile is not configured, so I cannot record approval yet.",
                error="Could not record approval",
                done=f"Recorded approval for story {story_id}.",
                run=lambda: self.agile.record_approval(story_id, actor, quote, **meta),
                extra=dict(meta, story_id=story_id, quote=quote),
            )
        )

    def sprint_control(
        self, action: str, sprint_id: str, *, actor: str, confirm: bool = False
    ) -> dict:
        if action not in ("pause", "resume"):
            raise ValueError("action must be pause or resume")
        if hit := _check_dangerous_topic(f"{action} {sprint_id or ''} {actor or ''}"):
            return _refusal(hit, done=False, action=action, sprint_id=sprint_id)
        return redact_obj(
            self._mutate(
                mode="sprint_control",
                flag="done",
                confirm=confirm,
                preview=f"Ready to {action} sprint {sprint_id}. Confirm to continue.",
                missing="Agile is not configured, so I cannot change that sprint yet.",
                error=f"Could not {action} sprint",
                done=f"Sprint {sprint_id} {action} requested by {actor}.",
                run=lambda: self.agile.sprint_action(action, sprint_id, actor=actor),
                extra={"action": action, "sprint_id": sprint_id},
            )
        )

    def _general_answer(self, question: str, *, persona: dict | None = None) -> dict:
        ctx = self.build_live_context()
        reply, source = self._model_reply(
            ctx,
            "Question: " + redact_text(question),
            fallback=self._deterministic_answer(ctx, question),
            persona=persona,
        )
        return redact_obj(
            _base_reply(reply, "qa", ctx["counts"], source=source, **_persona_extra(persona))
        )

    def handle(
        self, question: str, *, actor: str = "owner", confirm: bool = False, app: str | None = None
    ) -> dict:
        text = (question or "").strip()
        mention = _MENTION_RE.match(text)
        persona = _load_persona(mention[1], self.vault_dir, self.skill_roots) if mention else None
        if persona:
            text = mention[2].strip()
        elif app:
            persona = _load_persona(app, self.vault_dir, self.skill_roots)
        low = text.lower().replace("\u2019", "'")
        hit = _check_dangerous_topic(text)
        approval, story = _APPROVE_RE.match(text), _FILE_RE.match(text)
        pause, resume = _PAUSE_RE.search(text), _RESUME_RE.search(text)
        if hit and (_is_mutating_text(text) or approval or story or pause or resume):
            return redact_obj(_refusal(hit, **_persona_extra(persona)))
        if not text or any(phrase in low for phrase in _STANDUP_PHRASES):
            return redact_obj(self.standup(**({"persona": persona} if persona else {})))
        if approval:
            return redact_obj(
                {
                    **self.record_approval(
                        approval.group(1).strip(".,"),
                        approval.group(2).strip() or text,
                        actor=actor,
                        confirm=confirm,
                    ),
                    **_persona_extra(persona),
                }
            )
        if story:
            return redact_obj(
                self.file_story(
                    story.group(1).strip(), actor=actor, confirm=confirm, persona=persona
                )
            )
        for match, action in ((pause, "pause"), (resume, "resume")):
            if match:
                return redact_obj(
                    {
                        **self.sprint_control(
                            action, match.group(1).strip(".,"), actor=actor, confirm=confirm
                        ),
                        **_persona_extra(persona),
                    }
                )
        return redact_obj(self._general_answer(text, persona=persona))

    def as_explain_fn(self) -> Callable[[dict], dict]:
        def _explain(payload: dict) -> dict:
            question = (
                (payload.get("question") or payload.get("message") or payload.get("prompt") or "")
                if isinstance(payload, dict)
                else payload
            )
            actor = (payload.get("actor") or "owner") if isinstance(payload, dict) else "owner"
            return redact_obj(
                self.handle(
                    str(question),
                    actor=str(actor),
                    confirm=False,
                    app=(payload.get("app") or payload.get("persona"))
                    if isinstance(payload, dict)
                    else None,
                )
            )

        return _explain
