"""Secret, credential, PEM, and private-hostname redaction helpers (linear O(N))."""

from __future__ import annotations

import json
import os
import re

_ALLOWED_ENV_KEYS = (
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "XDG_RUNTIME_DIR",
    "TMPDIR",
)
_SCRUBBED = "<scrubbed>"
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_MASKED_KEYS = frozenset(
    "password passwd secret token api_key apikey private_key authorization cookie credential credentials hmac_key access_key auth".split()
)
_MASKED_COMPACT = frozenset(
    "password passwd secret token apikey privatekey secretkey hmackey accesskey accesstoken authtoken authorization setcookie cookie credential credentials auth".split()
)
_MASKED_KEY_ALT = r"password|passwd|api_?key|private_?key|secret_?key|hmac_?key|access_?key|access_?token|auth_?token|authorization|set[-_]?cookie|credentials?|secret|token|cookie|auth"
_KEY_ASSIGN_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(?:([\"'])((?:[^\"'\\\r\n]|\\[^\r\n]){1,64})\1\s*[:=][ \t]*"
    r"|(" + _MASKED_KEY_ALT + r")[ \t]*[:=][ \t]*)"
)


def scrubbed_subprocess_env() -> dict[str, str]:
    return {key: os.environ[key] for key in _ALLOWED_ENV_KEYS if key in os.environ}


def _decode_quoted_key(raw: str) -> str:
    if "\\" not in raw:
        return raw
    try:
        return json.loads('"' + raw + '"')
    except ValueError:
        return raw


def _redact_pem_blocks(text: str) -> str:
    parts, i = [], 0
    while True:
        pos = text.find("-----BEGIN ", i)
        if pos == -1:
            parts.append(text[i:])
            break
        hdr_close = text.find("-----", pos + 11)
        end_idx = text.find("-----END ", hdr_close + 5) if hdr_close != -1 else -1
        end_close = text.find("-----", end_idx + 9) if end_idx != -1 else -1
        parts += [text[i:pos], _SCRUBBED]
        if end_close == -1:
            break
        i = end_close + 5
    return "".join(parts)


def _redact_tailnet_hosts(text: str) -> str:
    suffix = "." + "ts" + ".net"
    low = text.translate(_ASCII_LOWER)
    parts, i = [], 0
    while True:
        idx = low.find(suffix, i)
        if idx == -1:
            parts.append(text[i:])
            break
        end = idx + len(suffix)
        if end < len(text) and (text[end].isalnum() or text[end] == "_"):
            parts.append(text[i:end])
            i = end
            continue
        start = idx
        floor = max(0, idx - 253)
        while start > floor and (text[start - 1].isalnum() or text[start - 1] in ".-"):
            start -= 1
        while start < idx and not text[start].isalnum():
            start += 1
        if start >= idx:
            parts.append(text[i:end])
            i = end
            continue
        parts += [text[i:start], _SCRUBBED]
        i = end
    return "".join(parts)


def _header_tail_end(text: str, end_idx: int) -> int:
    i, n = end_idx, len(text)
    has_non_ws = False
    while i < n and text[i] not in "\r\n":
        if text[i] not in " \t":
            has_non_ws = True
        i += 1
    return i if has_non_ws else end_idx


def _redact_masked_assignments(text: str) -> str:
    parts, pos = [], 0
    for match in _KEY_ASSIGN_RE.finditer(text):
        if match.start() < pos:
            continue
        key_quote = match.group(1) or ""
        key_name = _decode_quoted_key(match.group(2)) if key_quote else match.group(3)
        if key_quote and not _is_masked_key(key_name):
            continue
        key_name = key_name.lower()
        start = match.end()
        is_header = key_quote == "" and key_name in ("authorization", "cookie", "set-cookie")
        if not is_header:
            while start < len(text) and text[start] in " \t\r\n":
                start += 1
        if start >= len(text):
            continue
        ch = text[start]
        if ch in "[{":
            depth, quote, escaped, end_idx = 0, "", False, start
            while end_idx < len(text):
                char = text[end_idx]
                end_idx += 1
                if escaped:
                    escaped = False
                elif quote and char == "\\":
                    escaped = True
                elif quote and char == quote:
                    quote = ""
                elif not quote and char in "\"'":
                    quote = char
                elif not quote and char in "[{":
                    depth += 1
                elif not quote and char in "]}":
                    depth -= 1
                    if depth == 0:
                        break
            replacement = f'"{_SCRUBBED}"'
        elif ch in "\"'":
            end_idx = start + 1
            while end_idx < len(text):
                char = text[end_idx]
                end_idx += 1
                if char == "\\":
                    end_idx = min(end_idx + 1, len(text))
                elif char == ch:
                    break
            replacement = f"{ch}{_SCRUBBED}{ch}"
        elif is_header:
            end_idx = start
            while end_idx < len(text) and text[end_idx] not in "\r\n":
                end_idx += 1
            replacement = _SCRUBBED
        else:
            end_idx = start
            while end_idx < len(text) and text[end_idx] not in " \t\r\n,;}]":
                end_idx += 1
            if end_idx == start:
                continue
            replacement = _SCRUBBED
        if is_header and ch in "[{\"'":
            tail = _header_tail_end(text, end_idx)
            if tail != end_idx:
                end_idx = tail
                replacement = _SCRUBBED
        parts += [text[pos:start], replacement]
        pos = end_idx
    parts.append(text[pos:])
    return "".join(parts)


def redact_text(text: str) -> str:
    if not text:
        return ""
    out = _redact_masked_assignments(_redact_tailnet_hosts(_redact_pem_blocks(text)))
    out = re.sub(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+", f"Bearer {_SCRUBBED}", out)
    out = re.sub(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{8,}\b", _SCRUBBED, out)
    return re.sub(r"\bgh[pousr]_[A-Za-z0-9]{8,}\b", _SCRUBBED, out)


def _is_masked_key(key: object) -> bool:
    compact = re.sub(r"[^a-z0-9]", "", str(key).lower())
    low = str(key).strip().lower().replace("-", "_").replace(" ", "_")
    parts = {part for part in low.split("_") if part}
    return (
        compact in _MASKED_COMPACT
        or low in _MASKED_KEYS
        or bool(parts & _MASKED_KEYS)
        or any(
            low == name or low.endswith("_" + name) or low.startswith(name + "_")
            for name in _MASKED_KEYS
        )
    )


def redact_obj(obj: object) -> object:
    if isinstance(obj, dict):
        return {
            (redact_text(key) if isinstance(key, str) else key): (
                _SCRUBBED if _is_masked_key(key) else redact_obj(value)
            )
            for key, value in obj.items()
        }
    if isinstance(obj, list):
        return [redact_obj(value) for value in obj]
    if isinstance(obj, tuple):
        return tuple(redact_obj(value) for value in obj)
    if isinstance(obj, str):
        return redact_text(obj)
    return obj


scrub_secrets_text = redact_text
scrub_secrets_obj = redact_obj
sanitize_output = redact_obj
