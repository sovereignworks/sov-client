"""Direct HTTP sov-agent bridge reading a prompt from stdin."""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.request
import uuid

LANES = (("codex", "openai-sub", "gpt-6-astra"), ("muse", "muse-sub", "muse-wonder-1.0"))


def _default_http(method, url, headers, payload):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=35) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _answer(data):
    if not isinstance(data, dict):
        return ""
    for key in ("answer", "output", "text"):
        if isinstance(data.get(key), str) and data[key]:
            return data[key]
    for key in ("result", "outcome"):
        nested = data.get(key)
        if isinstance(nested, dict) and _answer(nested):
            return _answer(nested)
    return ""


def call_agent(prompt: str, *, broker_url: str, token: str, http_fn=None) -> str:
    http = http_fn or _default_http
    base = broker_url.rstrip("/")
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    for lane, provider, model in LANES:
        try:
            payload = {"schema_version": 1, "select": {"client": lane, "service": provider, "model": model}, "wait_s": 20, "deadline_s": 30, "prompt": prompt, "story_id": "6818b6a6", "idempotency_key": uuid.uuid4().hex, "effort": "low"}
            data = http("POST", f"{base}/v1/calls", headers, payload)
            if _answer(data):
                return _answer(data)
            cid = str(data.get("id") or data.get("call_id") or "") if isinstance(data, dict) else ""
            if not cid:
                continue
            deadline = time.time() + 25
            while time.time() < deadline:
                time.sleep(1)
                data = http("GET", f"{base}/v1/calls/{cid}?wait_s=0", headers, None)
                if _answer(data):
                    return _answer(data)
                if isinstance(data, dict) and (data.get("state") or data.get("status")) not in ("queued", "running", None):
                    break
        except Exception:
            continue
    raise RuntimeError("agent call failed")


def main() -> int:
    url = os.environ.get("SOV_AGENT_V1_URL", "").strip()
    token = os.environ.get("SOV_AGENT_CALLER_TOKEN", "").strip()
    if not url or not token:
        print("agent bridge is not configured", file=sys.stderr)
        return 1
    prompt = sys.stdin.read()
    if not prompt.strip():
        print("empty prompt", file=sys.stderr)
        return 1
    try:
        answer = call_agent(prompt, broker_url=url, token=token)
    except Exception:
        print("agent call failed", file=sys.stderr)
        return 1
    sys.stdout.write(answer + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
