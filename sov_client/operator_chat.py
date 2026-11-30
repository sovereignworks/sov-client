"""Operator chat backend shared by sov CLI and GUI explain endpoint."""
from __future__ import annotations

import json
import os
import re
import selectors
import subprocess
import time
from datetime import datetime, timedelta, timezone
from typing import Callable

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
    "money", "payment", "bank", "transfer", "api key", "secret", "token",
    "firewall", "iptables", "ufw", "delete", "rm -rf", "drop table", "wipe",
)
ROLE_PACK = (
    "You are sov-agent, a plain-English operator assistant. Answer briefly from the live context only. "
    "Separate recent runs from older runs. Never reveal secrets, hostnames, or credentials. "
    "Mutations need explicit human confirmation."
)
_STANDUP_PHRASES = (
    "how's it going", "hows it going", "how is it going", "what's up",
    "whats up", "standup", "stand-up", "how are things",
)
_MUTATING_WORDS = (
    "delete", "remove", "wipe", "drop", "transfer", "pay", "send money",
    "change", "update", "set", "rotate", "revoke", "create key",
    "open port", "close port", "rm ",
)
_APPROVE_RE = re.compile(r"^(?:approve|accept)\s+(\S+)[\s:.-]*(.*)$", re.IGNORECASE | re.DOTALL)
_FILE_RE = re.compile(r"^file\s+(?:a\s+)?story[\s:]*(.+)$", re.IGNORECASE | re.DOTALL)
_PAUSE_RE = re.compile(r"pause\s+sprint\s+(\S+)", re.IGNORECASE)
_RESUME_RE = re.compile(r"resume\s+sprint\s+(\S+)", re.IGNORECASE)


def _dangerous_hit(text: str) -> str | None:
    low = (text or "").lower()
    return next((topic for topic in DANGEROUS_TOPICS if topic in low), None)

def _check_dangerous_topic(text: str) -> str | None:
    return _dangerous_hit(text)

def _is_mutating_text(text: str) -> bool:
    low = (text or "").lower()
    return any(word in low for word in _MUTATING_WORDS)

def _as_list(data: object, *keys: str) -> list:
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in keys:
            value = data.get(key)
            if isinstance(value, list):
                return value
    return []

def _item_id(item: object) -> str:
    if isinstance(item, dict):
        for key in ("id", "story_id", "vision_id", "sprint_id"):
            value = item.get(key)
            if value:
                return str(value)
    return ""

def _extract_id(result: object) -> str:
    if isinstance(result, str):
        return result
    if isinstance(result, dict):
        direct = _item_id(result)
        if direct:
            return direct
        for key in ("story", "created", "result"):
            nested = _item_id(result.get(key))
            if nested:
                return nested
    return ""

def _base_reply(reply: str, mode: str, counts: dict | None = None, **extra: object) -> dict:
    out = {"reply": reply, "explanation": reply, "mode": mode, "counts": counts if counts is not None else {}}
    out.update(extra)
    scrubbed = redact_obj(out)
    return scrubbed if isinstance(scrubbed, dict) else out

def _refusal(topic: str, **extra: object) -> dict:
    reply = (f"I can't do that: '{topic}' is a protected area and needs Mark's signed approval through the human-signed approval flow. Chat confirmation alone is not a signed approval, so I have not changed anything.")
    return _base_reply(redact_text(reply), "refused", refused=True, needs_confirm=False, **extra)

def _kill_and_reap(proc) -> None:
    try:
        proc.kill()
    except Exception:
        pass
    try:
        proc.wait(timeout=5)
    except Exception:
        pass
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        try:
            if stream is not None:
                stream.close()
        except Exception:
            pass

def _subprocess_run(args: list, timeout_s: float, input_text: str | None = None):
    inp = input_text.encode("utf-8") if input_text is not None else b""
    proc = None
    sel = None
    out, err = bytearray(), bytearray()
    offset = 0
    deadline = time.monotonic() + float(timeout_s)
    returncode = None
    try:
        proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False, env=scrubbed_subprocess_env())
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
            events = sel.select(timeout=min(remaining, 0.1))
            if not events:
                continue
            for key, _mask in events:
                if key.data == "in":
                    try:
                        offset += os.write(key.fd, inp[offset:offset + 65536])
                    except BlockingIOError:
                        continue
                    except (BrokenPipeError, OSError):
                        offset = len(inp)
                    if offset >= len(inp):
                        try:
                            sel.unregister(key.fileobj)
                        except Exception:
                            pass
                        try:
                            key.fileobj.close()
                        except Exception:
                            pass
                    continue
                try:
                    chunk = os.read(key.fd, 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    try:
                        sel.unregister(key.fileobj)
                    except Exception:
                        pass
                    continue
                buf = out if key.data == "out" else err
                buf.extend(chunk)
                cap = _MAX_STDOUT_BYTES if key.data == "out" else _MAX_STDERR_BYTES
                if len(buf) > cap:
                    _kill_and_reap(proc)
                    raise RuntimeError("subprocess output too large" if key.data == "out" else "subprocess stderr too large")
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
            try:
                sel.close()
            except Exception:
                pass
        if proc is not None:
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                try:
                    if stream is not None:
                        stream.close()
                except Exception:
                    pass
            try:
                if proc.poll() is None:
                    proc.kill()
            except Exception:
                pass
            try:
                proc.wait(timeout=5)
            except Exception:
                pass
    return subprocess.CompletedProcess(args, returncode, out.decode("utf-8", errors="replace"), err.decode("utf-8", errors="replace"))

def _check(proc: object, prefix: str) -> None:
    if proc.returncode != 0:
        detail = redact_text((proc.stderr or "").strip())[:200]
        raise RuntimeError(f"{prefix} rc={proc.returncode} {detail}".strip())

class AgileToolClient:
    """Call an agile helper CLI as cmd tool json_args."""
    def __init__(self, cmd: str, timeout_s: float = 15.0) -> None:
        self.cmd = cmd
        self.timeout_s = timeout_s
    def call(self, tool: str, args: dict) -> object:
        proc = _subprocess_run([self.cmd, tool, json.dumps(redact_obj(args) if isinstance(args, dict) else args)], self.timeout_s)
        if len(proc.stdout.encode("utf-8")) > _MAX_STDOUT_BYTES:
            raise RuntimeError("agile tool output too large")
        _check(proc, f"agile tool {tool} failed")
        if not proc.stdout.strip():
            return {}
        return json.loads(proc.stdout)
    def list_visions(self) -> object:
        return self.call("agile_list_visions", {})
    def list_sprints(self) -> object:
        return self.call("agile_list_sprints", {})
    def list_pending_acceptances(self) -> object:
        return self.call("agile_list_pending_acceptances", {})
    def create_story(self, vision_id: str, title: str, body: str, tier: str = "now", labels: list | None = None) -> object:
        return self.call("agile_create_story", {"vision_id": vision_id, "title": title, "body": body, "tier": tier, "labels": list(labels or [])})
    def record_approval(self, story_id: str, actor: str, quote: str) -> object:
        iso_utc = datetime.now(timezone.utc).isoformat()
        return self.call("agile_link_story", {"story_id": story_id, "call_id": f"approval:{actor}", "note": f"APPROVED by {actor} ({iso_utc}): {quote}"})
    def sprint_action(self, action: str, sprint_id: str, *, actor: str = "owner", reason: str = "") -> object:
        tools = {"pause": "agile_sprint_pause", "resume": "agile_sprint_resume"}
        if action not in tools:
            raise ValueError("action must be pause or resume")
        return self.call(tools[action], {"name": sprint_id, "by": actor, "reason": reason or f"{action} requested by {actor}"})

class SubprocessAgentBridge:
    """Run an agent command with scrubbed prompt on stdin."""
    def __init__(self, cmd: str, timeout_s: float = 35.0) -> None:
        self.cmd = cmd
        self.timeout_s = timeout_s
    def __call__(self, prompt: str) -> str:
        proc = _subprocess_run([self.cmd], self.timeout_s, redact_text(prompt))
        _check(proc, "agent command failed")
        return redact_text(proc.stdout.strip())

def _run_timestamp(item: object) -> datetime | None:
    if not isinstance(item, dict):
        return None
    for key in ("updated_at", "created_at"):
        raw = item.get(key)
        if isinstance(raw, (int, float)) and not isinstance(raw, bool):
            try:
                return datetime.fromtimestamp(float(raw), tz=timezone.utc)
            except (OverflowError, OSError, ValueError):
                continue
        if not isinstance(raw, str) or not raw.strip():
            continue
        text = raw.strip()
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc)
        except (ValueError, OverflowError):
            continue
    return None

def _split_runs(snapshot: dict) -> tuple[list, list, list]:
    if not isinstance(snapshot, dict):
        return [], [], []
    durable = snapshot.get("durable_runs")
    plain = snapshot.get("runs")
    if isinstance(durable, list) and durable:
        runs = list(durable)
    elif isinstance(plain, list) and plain:
        runs = list(plain)
    elif isinstance(durable, list):
        runs = list(durable)
    elif isinstance(plain, list):
        runs = list(plain)
    else:
        runs = []
    if not runs:
        recent = _as_list(snapshot, "recent_runs")
        older = _as_list(snapshot, "older_runs")
        return list(recent) + list(older), list(recent), list(older)
    cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
    recent, older = [], []
    for run in runs:
        stamp = _run_timestamp(run)
        (recent if stamp is not None and stamp >= cutoff else older).append(run)
    return runs, recent, older

def _publishing_counts(data: object) -> dict:
    if isinstance(data, dict):
        counts = data.get("counts")
        if isinstance(counts, dict):
            return {str(k): v for k, v in counts.items() if isinstance(v, int)}
        numeric = {str(k): v for k, v in data.items() if isinstance(v, int)}
        if isinstance(data.get("books"), list):
            return {**numeric, "total": len(data["books"])}
        if numeric:
            return numeric
    if isinstance(data, list):
        return {"total": len(data)}
    return {}

def _prompt_context(ctx: dict) -> dict:
    g = lambda item, *ks: next((str(item[k]) for k in ks if isinstance(item, dict) and item.get(k)), "") if isinstance(item, dict) else str(item or "")
    sprint = lambda x: {"name": g(x, "name", "id", "sprint_id")[:80], "status": g(x, "status", "state")[:40], "goal": g(x, "goal", "title", "summary")[:120]}
    titled = lambda x: {"id": g(x, "id", "vision_id", "story_id")[:80], "title": g(x, "title", "name")[:80]}
    run = lambda x: {"id": g(x, "id", "run_id")[:80], "status": g(x, "status", "state")[:40], "title": g(x, "title", "workflow_name", "name")[:80], "note": g(x, "note", "summary")[:120]}
    def book(x):
        raw = x.get("issue_count", x.get("issues", "")) if isinstance(x, dict) else ""
        return {"title": g(x, "title", "name", "book_title")[:80], "status": g(x, "status", "verdict")[:40], "issue_count": len(raw) if isinstance(raw, list) else raw}
    pub = ctx.get("publishing") if isinstance(ctx.get("publishing"), dict) else {}
    books = pub.get("books") if isinstance(pub.get("books"), list) else []
    lst = lambda key, fn, n: [fn(x) for x in (ctx.get(key) or [])[:n]]
    return {"counts": ctx.get("counts") or {}, "running_sprints": lst("running_sprints", sprint, 8), "planned_sprints": lst("planned_sprints", sprint, 8), "visions": lst("visions", titled, 25), "pending_acceptances": lst("pending_acceptances", titled, 10), "recent_runs": lst("recent_runs", run, 8), "older_runs": lst("older_runs", run, 5), "publishing_books": [book(x) for x in books[:10]], "degraded": bool(ctx.get("degraded")), "errors": [str(e)[:120] for e in (ctx.get("errors") or [])[:5]]}

def _sprint_groups(sprints: list) -> tuple[list, list]:
    running, planned = [], []
    active = ("running", "active", "in_progress", "in-progress")
    for item in sprints:
        status = str(item.get("status") or item.get("state") or "").lower() if isinstance(item, dict) else ""
        (running if status in active else planned).append(item)
    return running, planned

class OperatorChat:
    """Plain-English operator chat over live Agile and run state."""
    def __init__(self, agile: AgileToolClient | None, store_snapshot_fn: Callable[[], dict] | None, publishing_fn: Callable[[], dict] | None = None, model_fn: Callable[[str], str] | None = None) -> None:
        self.agile = agile
        self.store_snapshot_fn = store_snapshot_fn
        self.publishing_fn = publishing_fn
        self.model_fn = model_fn
    def _safe(self, label: str, fn: Callable | None, errors: list) -> object:
        if fn is None:
            return None
        try:
            return fn()
        except Exception as exc:
            errors.append(f"{label}: {redact_text(str(exc))}")
            return None
    def build_live_context(self) -> dict:
        errors: list[str] = []
        visions, sprints, pending = [], [], []
        if self.agile is not None:
            visions = _as_list(self._safe("visions", self.agile.list_visions, errors), "visions")
            sprints = _as_list(self._safe("sprints", self.agile.list_sprints, errors), "sprints")
            pending = _as_list(self._safe("pending", self.agile.list_pending_acceptances, errors), "pending_acceptances", "pending", "acceptances")
        snapshot_raw = self._safe("snapshot", self.store_snapshot_fn, errors)
        snapshot = snapshot_raw if isinstance(snapshot_raw, dict) else {}
        publishing = self._safe("publishing", self.publishing_fn, errors)
        pub_counts = _publishing_counts(publishing)
        runs, recent, older = _split_runs(snapshot)
        running, planned = _sprint_groups(sprints)
        counts = {"visions": len(visions), "sprints": len(sprints), "running_sprints": len(running), "planned_sprints": len(planned), "pending_acceptances": len(pending), "runs": len(runs), "recent_runs": len(recent), "older_runs": len(older), "publishing_total": int(pub_counts.get("total", 0) or 0)}
        return {"visions": visions, "sprints": sprints, "running_sprints": running, "planned_sprints": planned, "pending_acceptances": pending, "snapshot": snapshot, "runs": runs, "live_runs": recent, "recent_runs": recent, "older_runs": older, "publishing": publishing, "publishing_counts": pub_counts, "counts": counts, "degraded": bool(errors), "errors": errors}
    def _deterministic_standup(self, ctx: dict) -> str:
        c = ctx["counts"]
        text = (f"Standup: {c['visions']} vision(s), {c['running_sprints']} running sprint(s), {c['planned_sprints']} planned sprint(s), {c['pending_acceptances']} pending acceptance(s), {c['recent_runs']} recent run(s), {c['older_runs']} older run(s), publishing total {c['publishing_total']}.")
        return text + (" Some live sources were unavailable." if ctx["degraded"] else "")
    def _deterministic_answer(self, ctx: dict, question: str) -> str:
        low = (question or "").lower()
        nm = lambda item, *ks: next((str(item[k]) for k in ks if isinstance(item, dict) and item.get(k)), "") if isinstance(item, dict) else str(item or "")
        if "sprint" in low:
            lines = [f"- {nm(s, 'name', 'id', 'sprint_id', 'title')}: {nm(s, 'goal', 'summary')}" for s in (ctx.get("running_sprints") or [])]
            return "Running sprints:\n" + ("\n".join(lines) if lines else "None running.") + f"\nPlanned sprints: {len(ctx.get('planned_sprints') or [])}."
        if "book" in low or "publish" in low:
            pub = ctx.get("publishing") if isinstance(ctx.get("publishing"), dict) else {}
            books = pub.get("books") if isinstance(pub.get("books"), list) else []
            lines = [f"- {nm(b, 'title', 'name', 'book_title')}: {nm(b, 'status', 'verdict') or 'unknown'}" for b in books]
            return "Publishing books:\n" + ("\n".join(lines) if lines else "No books found.")
        if "vision" in low or "backlog" in low:
            return f"{len(ctx.get('visions') or [])} vision(s): " + ("; ".join(nm(v, 'title', 'name') for v in (ctx.get('visions') or [])[:8]) or "none listed") + "."
        names = [nm(s, "name", "id", "sprint_id", "title") for s in (ctx.get("running_sprints") or [])]
        return self._deterministic_standup(ctx) + (f" Running: {', '.join(names)}." if names else "")
    def _model_reply(self, ctx: dict, suffix: str, fallback: str | None = None) -> tuple[str, str]:
        fallback = fallback if fallback is not None else self._deterministic_standup(ctx)
        if self.model_fn is None:
            return fallback, "deterministic"
        scrubbed_ctx = redact_obj(_prompt_context(redact_obj(ctx)))
        context = redact_text(json.dumps(scrubbed_ctx, default=str))
        prompt = redact_text(ROLE_PACK + "\nLive context:\n" + context[:6000] + "\n" + redact_text(suffix))
        try:
            answer = self.model_fn(prompt)
            if answer and str(answer).strip():
                return redact_text(str(answer).strip()), "sov-agent"
        except Exception:
            pass
        return fallback, "deterministic"
    def standup(self) -> dict:
        ctx = self.build_live_context()
        reply, source = self._model_reply(ctx, "Write a short plain-English standup.")
        result = _base_reply(reply, "standup", ctx["counts"], source=source)
        return redact_obj(result)
    def _resolve_vision_id(self, vision_id: str | None) -> str:
        if vision_id:
            return vision_id
        if self.agile is not None:
            try:
                visions = _as_list(self.agile.list_visions(), "visions")
                return _item_id(visions[0]) if visions else ""
            except Exception:
                return ""
        return ""
    def _mutate(self, *, mode: str, flag: str, confirm: bool, preview: str, missing: str, error: str, done: object, run: Callable, extra: dict, preview_extra: dict | None = None, done_extra: Callable | None = None) -> dict:
        if not confirm:
            return _base_reply(preview, mode, needs_confirm=True, **{flag: False}, **extra, **(preview_extra or {}))
        if self.agile is None:
            return _base_reply(missing, mode, needs_confirm=False, **{flag: False}, **extra)
        try:
            result = run()
        except Exception as exc:
            return _base_reply(redact_text(f"{error}: {exc}"), mode, needs_confirm=False, **{flag: False}, **extra)
        reply = done(result) if callable(done) else done
        return _base_reply(redact_text(str(reply)), mode, needs_confirm=False, **{flag: True}, **extra, **(done_extra(result) if done_extra else {}), result=result)
    def file_story(self, request_text: str, *, actor: str, vision_id: str | None = None, confirm: bool = False) -> dict:
        hit = _check_dangerous_topic(request_text or "")
        if hit:
            return _refusal(hit, created=False, quote=request_text)
        clean = (request_text or "").strip()
        title = clean.splitlines()[0][:120] if clean else "Untitled story"
        body = f"{clean}\n\nVerbatim quote from {actor}: {clean}"
        resolved = self._resolve_vision_id(vision_id) if confirm else (vision_id or "")
        story_preview = {"vision_id": resolved, "title": title, "body": body, "tier": "now"}
        preview = f"Ready to file story '{redact_text(title)}'. Confirm to create it."
        result = self._mutate(mode="file_story", flag="created", confirm=confirm, preview=preview, missing="Agile is not configured, so I cannot file that story yet.", error="Could not file story", done=lambda result: f"Filed story {_extract_id(result) or title}.", run=lambda: self.agile.create_story(resolved, title, body), extra={"quote": request_text, "story": story_preview}, preview_extra={"title": title, "vision_id": resolved}, done_extra=lambda result: {"story_id": _extract_id(result)})
        return redact_obj(result)
    def record_approval(self, story_id: str, quote: str, *, actor: str, confirm: bool = False) -> dict:
        hit = _check_dangerous_topic(f"{story_id or ''} {quote or ''}")
        if hit:
            return _refusal(hit, recorded=False, story_id=story_id, quote=quote)
        preview = f"Ready to record approval for story {redact_text(story_id or '')} with quote: {redact_text(quote or '')} Confirm to record it."
        result = self._mutate(mode="record_approval", flag="recorded", confirm=confirm, preview=preview, missing="Agile is not configured, so I cannot record approval yet.", error="Could not record approval", done=f"Recorded approval for story {story_id}.", run=lambda: self.agile.record_approval(story_id, actor, quote), extra={"story_id": story_id, "quote": quote})
        return redact_obj(result)
    def sprint_control(self, action: str, sprint_id: str, *, actor: str, confirm: bool = False) -> dict:
        if action not in ("pause", "resume"):
            raise ValueError("action must be pause or resume")
        hit = _check_dangerous_topic(f"{action} {sprint_id or ''} {actor or ''}")
        if hit:
            return _refusal(hit, done=False, action=action, sprint_id=sprint_id)
        result = self._mutate(mode="sprint_control", flag="done", confirm=confirm, preview=f"Ready to {action} sprint {sprint_id}. Confirm to continue.", missing="Agile is not configured, so I cannot change that sprint yet.", error=f"Could not {action} sprint", done=f"Sprint {sprint_id} {action} requested by {actor}.", run=lambda: self.agile.sprint_action(action, sprint_id, actor=actor), extra={"action": action, "sprint_id": sprint_id})
        return redact_obj(result)
    def _general_answer(self, question: str) -> dict:
        ctx = self.build_live_context()
        reply, source = self._model_reply(ctx, "Question: " + redact_text(question), fallback=self._deterministic_answer(ctx, question))
        result = _base_reply(reply, "qa", ctx["counts"], source=source)
        return redact_obj(result)
    def handle(self, question: str, *, actor: str = "owner", confirm: bool = False) -> dict:
        text = (question or "").strip()
        low = text.lower().replace("\u2019", "'")
        if not text:
            return redact_obj(self.standup())
        hit = _check_dangerous_topic(text)
        is_mutation_route = bool(_APPROVE_RE.match(text) or _FILE_RE.match(text) or _PAUSE_RE.search(text) or _RESUME_RE.search(text))
        if hit and (_is_mutating_text(text) or is_mutation_route):
            return redact_obj(_refusal(hit))
        if any(phrase in low for phrase in _STANDUP_PHRASES):
            return redact_obj(self.standup())
        match = _APPROVE_RE.match(text)
        if match:
            return redact_obj(self.record_approval(match.group(1).strip(".,"), match.group(2).strip() or text, actor=actor, confirm=confirm))
        match = _FILE_RE.match(text)
        if match:
            return redact_obj(self.file_story(match.group(1).strip(), actor=actor, confirm=confirm))
        for pattern, action in ((_PAUSE_RE, "pause"), (_RESUME_RE, "resume")):
            match = pattern.search(text)
            if match:
                return redact_obj(self.sprint_control(action, match.group(1).strip(".,"), actor=actor, confirm=confirm))
        if hit and _is_mutating_text(text):
            return redact_obj(_refusal(hit))
        return redact_obj(self._general_answer(text))
    def as_explain_fn(self) -> Callable[[dict], dict]:
        def _explain(payload: dict) -> dict:
            if isinstance(payload, dict):
                question = payload.get("question") or payload.get("message") or payload.get("prompt") or ""
                actor = payload.get("actor") or "owner"
            else:
                question, actor = payload, "owner"
            return redact_obj(self.handle(str(question), actor=str(actor), confirm=False))
        return _explain
