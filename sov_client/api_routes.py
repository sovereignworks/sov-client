"""POST API route dispatch extracted from sov_client.server for clean module boundaries."""

from __future__ import annotations

import re
from typing import Callable

from sov_client.auth import is_same_origin


def dispatch_api_post(
    handler, store, bus, explain_fn: Callable | None, path: str, payload: dict
) -> None:
    m_decide = re.fullmatch(r"/api/proposals/([^/]+)/decide", path)
    m_approve = re.fullmatch(r"/api/approvals/([^/]+)/decide", path)
    if path == "/api/approvals" or m_approve:
        actor = handler._proxy_actor()
        ctype = (handler.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if (
            actor is None
            or not is_same_origin(
                handler.headers, require_header=True, expected_scheme=handler._expected_scheme()
            )
            or ctype != "application/json"
        ):
            handler._send_json(403, {"error": "forbidden"})
            return
        if m_approve is None:
            oracles = payload.get("oracles")
            if not isinstance(oracles, list) or not all(isinstance(x, str) for x in oracles):
                handler._send_json(400, {"error": "oracles must be list of strings"})
                return
            try:
                prop = store.create_proposal(
                    str(payload.get("title", "")),
                    str(payload.get("repo", "")),
                    str(payload.get("risk_tier", "")),
                    oracles,
                    str(payload.get("summary", "")),
                )
            except ValueError as exc:
                handler._send_json(400, {"error": str(exc)})
                return
            bus.publish("proposal.created", prop)
            handler._send_json(201, prop)
            return
        decision = str(payload.get("decision", ""))
        content_hash = str(payload.get("content_hash", "")).strip()
        if decision not in ("approve", "reject") or not content_hash:
            handler._send_json(400, {"error": "decision and content_hash required"})
            return
        try:
            result = store.decide_proposal(
                m_approve.group(1), decision, actor, expected_hash=content_hash
            )
        except (RuntimeError, ValueError) as exc:
            handler._send_json(409, {"error": str(exc)})
            return
        created_sprint = result.get("sprint")
        bus.publish("proposal.decided", result)
        if created_sprint is not None:
            bus.publish("sprint.scheduled", created_sprint)
        handler._send_json(200, result)
        return
    if path == "/api/proposals":
        if not handler._require_hmac("proposal.create", payload):
            return
        oracles = payload.get("oracles")
        if not isinstance(oracles, list) or not all(isinstance(x, str) for x in oracles):
            handler._send_json(400, {"error": "oracles must be list of strings"})
            return
        try:
            prop = store.create_proposal(
                str(payload.get("title", "")),
                str(payload.get("repo", "")),
                str(payload.get("risk_tier", "")),
                oracles,
                str(payload.get("summary", "")),
            )
        except ValueError as exc:
            handler._send_json(400, {"error": str(exc)})
            return
        bus.publish("proposal.created", prop)
        handler._send_json(201, prop)
    elif m_decide:
        pid = m_decide.group(1)
        decision = str(payload.get("decision", ""))
        if not handler._require_hmac("proposal.decide", {"proposal_id": pid, "decision": decision}):
            return
        try:
            result = store.decide_proposal(pid, decision, handler.headers.get("X-Sov-Actor", ""))
        except (RuntimeError, ValueError) as exc:
            handler._send_json(409, {"error": str(exc)})
            return
        created_sprint = result.get("sprint")
        bus.publish("proposal.decided", result)
        if created_sprint is not None:
            bus.publish("sprint.scheduled", created_sprint)
        handler._send_json(200, result)
    elif path == "/api/sprints/schedule":
        if not handler._require_hmac("sprint.schedule", payload):
            return
        sids = payload.get("story_ids")
        mr = payload.get("max_reworks", 3)
        if (
            not isinstance(sids, list)
            or not all(isinstance(x, str) for x in sids)
            or type(mr) is not int
        ):
            handler._send_json(400, {"error": "invalid story_ids or max_reworks"})
            return
        try:
            sprint = store.schedule_sprint(
                str(payload.get("title", "")),
                str(payload.get("repo", "")),
                sids,
                handler.headers.get("X-Sov-Actor", ""),
                mr,
            )
        except RuntimeError as exc:
            handler._send_json(409, {"error": str(exc)})
            return
        except ValueError as exc:
            handler._send_json(400, {"error": str(exc)})
            return
        bus.publish("sprint.scheduled", sprint)
        handler._send_json(201, sprint)
    elif path == "/api/sprints/pause":
        if not handler._require_hmac("control.pause", payload):
            return
        if "paused" not in payload:
            handler._send_json(400, {"error": "missing paused"})
            return
        try:
            state = store.set_paused(
                payload["paused"],
                str(payload.get("reason", "")),
                handler.headers.get("X-Sov-Actor", ""),
            )
        except ValueError as exc:
            handler._send_json(400, {"error": str(exc)})
            return
        bus.publish("control.pause_changed", state)
        handler._send_json(200, state)
    elif path == "/api/explain":
        if explain_fn is not None:
            try:
                out = explain_fn(payload)
                handler._send_json(200, out if isinstance(out, dict) else {"explanation": str(out)})
            except Exception as exc:
                handler._send_json(200, {"explanation": f"Explain unavailable: {exc}"})
        else:
            snap = store.snapshot()
            k = snap["kpis"]
            msg = (
                f"Factory status: {'PAUSED' if snap['paused']['paused'] else 'ARMED'}. "
                f"Active runs={k['active_runs']}, queued sprints={k['queued_sprints']}, "
                f"review proposals={k['review_proposals']}, failed runs={k['failed_runs']}."
            )
            handler._send_json(200, {"explanation": msg, "summary": msg})
    else:
        handler._send_json(404, {"error": "not found"})
