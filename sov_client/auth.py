"""Fail-closed route-wide auth with server-side revocable TTL sessions and strict CSRF checks."""

from __future__ import annotations

import base64
import hmac
import ipaddress
import re
import secrets
import threading
import time
from http.cookies import SimpleCookie
from urllib.parse import urlparse

COOKIE_NAME = "sov_session"
MIN_TOKEN_LEN = 16
SESSION_TTL_S = 8 * 3600
MAX_SESSIONS = 256

LOGIN_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"/><title>sov-client · Login</title>
<style>body{font-family:system-ui,sans-serif;background:#0f131a;color:#e6edf7;display:grid;place-items:center;height:100vh;margin:0}
form{background:#161c26;border:1px solid #2a3447;border-radius:10px;padding:22px;width:320px;display:flex;flex-direction:column;gap:10px}
input,button{padding:9px;border-radius:7px;border:1px solid #2a3447;font-size:14px}
input{background:#0f131a;color:#e6edf7}button{background:#4f9cff;color:#08111f;font-weight:700;cursor:pointer}</style></head>
<body><form method="POST" action="/login">
<h3 style="margin:0">SOV-CLIENT Login</h3>
<input name="token" type="password" placeholder="Access token" autocomplete="current-password" required/>
<button type="submit">Sign In</button>
</form></body></html>"""


def validate_secret_str(value: str | None, label: str = "secret") -> str:
    if (
        not isinstance(value, str)
        or not value.isascii()
        or value != value.strip()
        or len(value) < MIN_TOKEN_LEN
    ):
        raise ValueError(
            f"{label} must be an ASCII stripped string of at least {MIN_TOKEN_LEN} chars"
        )
    if any(ord(c) < 0x20 or ord(c) >= 0x7F for c in value):
        raise ValueError(f"{label} contains control characters")
    return value


def validate_read_token(token: str | None) -> str:
    return validate_secret_str(token, "read_token")


def _parse_authority(raw: str | None, default_port: int) -> tuple[str, int] | None:
    if not isinstance(raw, str) or not raw or not raw.isascii():
        return None
    val = raw.strip().lower()
    if not val or any(c.isspace() or ord(c) < 0x20 or ord(c) >= 0x7F for c in val) or "@" in val:
        return None
    if val.startswith("["):
        end = val.find("]")
        if end <= 1:
            return None
        inner, tail = val[1:end], val[end + 1 :]
        if "%" in inner:
            return None
        try:
            host = ipaddress.IPv6Address(inner).compressed
        except ValueError:
            return None
        if not tail:
            return host, default_port
        if not tail.startswith(":") or not re.fullmatch(r"[0-9]{1,5}", tail[1:]):
            return None
        port = int(tail[1:])
        return (host, port) if 1 <= port <= 65535 else None
    if val.count(":") > 1:
        return None
    if ":" in val:
        host_raw, port_s = val.rsplit(":", 1)
        if not re.fullmatch(r"[0-9]{1,5}", port_s):
            return None
        port = int(port_s)
        if not (1 <= port <= 65535):
            return None
    else:
        host_raw, port = val, default_port
    if not host_raw or "%" in host_raw:
        return None
    try:
        host = ipaddress.ip_address(host_raw).compressed
    except ValueError:
        host = host_raw
    return host, port


def _parse_origin_tuple(raw: str, *, allow_url_parts: bool) -> tuple[str, str, int] | None:
    if not isinstance(raw, str) or not raw or not raw.isascii():
        return None
    if any(c.isspace() or ord(c) < 0x20 or ord(c) >= 0x7F for c in raw):
        return None
    s = raw
    if s.lower() == "null":
        return None
    try:
        parsed = urlparse(s)
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.netloc:
        return None
    if not allow_url_parts:
        if (
            parsed.path
            or parsed.params
            or parsed.query
            or parsed.fragment
            or s.lower() != f"{scheme}://{parsed.netloc.lower()}"
        ):
            return None
    auth = _parse_authority(parsed.netloc, 443 if scheme == "https" else 80)
    if auth is None:
        return None
    return scheme, auth[0], auth[1]


def is_same_origin(headers, *, expected_scheme: str = "http", require_header: bool = False) -> bool:
    """Verify scheme + canonical host + effective port of Origin (strict) or Referer strictly match Host."""
    default_port = 443 if expected_scheme == "https" else 80
    host_auth = _parse_authority(headers.get("Host"), default_port)
    if host_auth is None:
        return False
    expected = (expected_scheme, host_auth[0], host_auth[1])
    origin = headers.get("Origin")
    if origin is not None:
        return _parse_origin_tuple(origin, allow_url_parts=False) == expected
    referer = headers.get("Referer")
    if referer is not None:
        return _parse_origin_tuple(referer, allow_url_parts=True) == expected
    return not require_header


class ReadAuthenticator:
    """Surrogate/UTF-8-safe constant-time Bearer/Basic verifier + server-side revocable TTL sessions."""

    def __init__(self, read_token: str, *, ttl_s: float = SESSION_TTL_S) -> None:
        self._token_bytes = validate_read_token(read_token).encode("utf-8")
        self._ttl_s = ttl_s
        self._lock = threading.Lock()
        self._sessions: dict[str, float] = {}

    def verify_token(self, candidate: str | None) -> bool:
        if not isinstance(candidate, str) or not candidate:
            return False
        try:
            cand_bytes = candidate.encode("utf-8")
        except UnicodeEncodeError:
            return False
        return hmac.compare_digest(cand_bytes, self._token_bytes)

    def _prune_locked(self, now: float) -> None:
        for k in [k for k, exp in self._sessions.items() if exp <= now]:
            del self._sessions[k]

    def issue_session(self) -> str:
        now = time.monotonic()
        sid = secrets.token_urlsafe(32)
        with self._lock:
            self._prune_locked(now)
            if len(self._sessions) >= MAX_SESSIONS:
                oldest = min(self._sessions.items(), key=lambda kv: kv[1])[0]
                del self._sessions[oldest]
            self._sessions[sid] = now + self._ttl_s
        return sid

    def revoke_session(self, sid: str | None) -> None:
        if not isinstance(sid, str) or not sid:
            return
        with self._lock:
            self._sessions.pop(sid, None)

    def is_session_active(self, sid: str | None) -> bool:
        return bool(isinstance(sid, str) and sid and self._verify_session(sid))

    def _verify_session(self, sid: str) -> bool:
        try:
            sid_bytes = sid.encode("utf-8")
        except UnicodeEncodeError:
            return False
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            for stored in self._sessions:
                if hmac.compare_digest(stored.encode("utf-8"), sid_bytes):
                    return True
        return False

    def extract_session_cookie(self, headers) -> str | None:
        cookie_hdr = headers.get("Cookie")
        if not isinstance(cookie_hdr, str) or not cookie_hdr:
            return None
        jar = SimpleCookie()
        try:
            jar.load(cookie_hdr)
        except Exception:
            return None
        morsel = jar.get(COOKIE_NAME)
        return morsel.value if morsel is not None else None

    def session_cookie_header(self, sid: str, *, secure: bool = False) -> str:
        suffix = "; Secure" if secure else ""
        return (
            f"{COOKIE_NAME}={sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age={self._ttl_s}{suffix}"
        )

    def clear_cookie_header(self) -> str:
        return f"{COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"

    def is_header_authenticated(self, headers) -> bool:
        auth = headers.get("Authorization")
        if not isinstance(auth, str):
            return False
        scheme, _, rest = auth.partition(" ")
        scheme_l = scheme.strip().lower()
        rest = rest.strip()
        if scheme_l == "bearer" and self.verify_token(rest):
            return True
        if scheme_l == "basic" and rest:
            try:
                raw = base64.b64decode(rest.encode("ascii"), validate=True).decode("utf-8")
            except Exception:
                return False
            if ":" in raw:
                _, _, pw = raw.partition(":")
                return self.verify_token(pw)
        return False

    def is_authenticated(self, headers) -> bool:
        if self.is_header_authenticated(headers):
            return True
        sid = self.extract_session_cookie(headers)
        return bool(sid and self._verify_session(sid))


ALLOWED_PROXY_HEADERS = frozenset(
    {"Tailscale-User-Login", "X-Auth-Request-Email", "X-Forwarded-Email"}
)


def _validate_proxy_user(user: str) -> str:
    if not isinstance(user, str) or not user or not user.isascii() or user != user.strip():
        raise ValueError("allowed proxy user must be a non-empty stripped ASCII string")
    if "*" in user or any(c.isspace() or ord(c) < 0x20 or ord(c) >= 0x7F for c in user):
        raise ValueError("invalid characters in allowed proxy user")
    return user.lower()


class ProxyIdentityAuth:
    """Trusted loopback reverse-proxy identity verifier (Tailscale Serve / oauth2-proxy OIDC)."""

    def __init__(
        self,
        allowed_users: tuple[str, ...],
        trusted_headers: tuple[str, ...] = ("Tailscale-User-Login", "X-Auth-Request-Email"),
    ) -> None:
        if not allowed_users:
            raise ValueError("allowed_users must not be empty")
        if not trusted_headers or any(h not in ALLOWED_PROXY_HEADERS for h in trusted_headers):
            raise ValueError("unsupported trusted_headers")
        self._allowed = tuple(_validate_proxy_user(u).encode("utf-8") for u in allowed_users)
        self._headers = tuple(dict.fromkeys(trusted_headers))

    def authenticated_user(
        self, headers, *, raw_lines: list[bytes] | None = None, complete: bool = True
    ) -> str | None:
        if not complete:
            return None
        raw_map: dict[str, list[str]] | None = None
        if raw_lines is not None:
            raw_map = {}
            wanted = {h.lower() for h in self._headers}
            for line in raw_lines:
                if line in (b"\r\n", b"\n"):
                    break
                if line.endswith(b"\r\n"):
                    body = line[:-2]
                elif line.endswith(b"\n"):
                    body = line[:-1]
                else:
                    return None
                if (
                    not body
                    or b"\r" in body
                    or b"\n" in body
                    or body.startswith((b" ", b"\t"))
                    or b":" not in body
                ):
                    return None  # reject bare CR/LF, obs-fold continuations, and malformed header lines
                name_b, _, val_b = body.partition(b":")
                try:
                    name = name_b.decode("ascii").lower()
                except UnicodeDecodeError:
                    return None
                if not name or any(c.isspace() or ord(c) < 0x20 or ord(c) >= 0x7F for c in name):
                    return None
                if name not in wanted:
                    continue
                try:
                    val = val_b.decode("ascii")
                except UnicodeDecodeError:
                    return None
                if val.startswith(" "):
                    val = val[1:]
                if not val or any(c.isspace() or ord(c) < 0x20 or ord(c) >= 0x7F for c in val):
                    return None
                raw_map.setdefault(name, []).append(val)

        matched: str | None = None
        for hdr in self._headers:
            parsed_vals = headers.get_all(hdr) or []
            raw_vals = raw_map.get(hdr.lower(), []) if raw_map is not None else parsed_vals
            if raw_map is not None and len(raw_vals) != len(parsed_vals):
                return None  # raw wire and parsed headers disagree -> fail closed
            if not raw_vals:
                continue
            if len(raw_vals) > 1:
                return None
            raw = raw_vals[0]
            if not isinstance(raw, str) or not raw or not raw.isascii():
                return None
            if any(c.isspace() or ord(c) < 0x20 or ord(c) >= 0x7F for c in raw):
                return None
            if raw_map is not None and parsed_vals[0] != raw:
                return None
            cand_lower = raw.lower()
            cand_bytes = cand_lower.encode("utf-8")
            if not any(hmac.compare_digest(cand_bytes, a) for a in self._allowed):
                return None
            if matched is not None and not hmac.compare_digest(matched.encode("utf-8"), cand_bytes):
                return None
            matched = cand_lower
        return matched
