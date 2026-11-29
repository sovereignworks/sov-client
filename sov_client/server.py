"""Fail-closed minimalist BFF HTTP + SSE server for sov-client."""
from __future__ import annotations

import html
import ipaddress
import json
import queue
import re
import secrets
import socket
import threading
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from sov_client.auth import LOGIN_HTML, ProxyIdentityAuth, ReadAuthenticator, is_same_origin
from sov_client.events import EventBus, RESYNC_SENTINEL, STOP_SENTINEL, format_sse
from sov_client.net import HEADERS_TOO_LARGE_HTTP, LOOPBACK_HOSTS, canonical_host_header, capture_raw_headers, resolve_safe_bind, snapshot_event
from sov_client.store import FactoryStore, HumanAuthority

_MAX_BODY = 65536
_BODY_ERR = object()
_CONN_TIMEOUT_S = 10.0


def create_server(
    host: str,
    port: int,
    store: FactoryStore,
    bus: EventBus,
    authority: HumanAuthority,
    *,
    read_token: str | None = None,
    require_auth: bool = True,
    allowed_hosts: tuple[str, ...] | None = None,
    backlog_fn=None,
    explain_fn=None,
    publishing_fn: Callable[[], dict] | None = None,
    ui_html: str | None = None,
    session_ttl_s: float | None = None,
    trusted_proxy_users: tuple[str, ...] | None = None,
    trusted_proxy_headers: tuple[str, ...] = ("Tailscale-User-Login", "X-Auth-Request-Email"),
) -> ThreadingHTTPServer:
    resolved_ip, family = resolve_safe_bind(host, port)
    proxy_auth: ProxyIdentityAuth | None = None
    if trusted_proxy_users is not None:
        if not ipaddress.ip_address(resolved_ip).is_loopback:
            raise ValueError("trusted_proxy_users requires a loopback bind (127.0.0.1 or ::1)")
        proxy_auth = ProxyIdentityAuth(tuple(trusted_proxy_users), tuple(trusted_proxy_headers))
    if not require_auth:
        raise ValueError("authentication is mandatory and cannot be disabled")
    authenticator: ReadAuthenticator | None = None
    if read_token is not None:
        authenticator = ReadAuthenticator(read_token, **({"ttl_s": session_ttl_s} if session_ttl_s is not None else {}))
    if authenticator is None and proxy_auth is None:
        raise ValueError("authentication required: configure read_token or trusted_proxy_users")

    allowed: set[str] = {resolved_ip}
    raw_canon = canonical_host_header(f"[{host}]" if ":" in host and not host.startswith("[") else host)
    if raw_canon:
        allowed.add(raw_canon)
    if resolved_ip in LOOPBACK_HOSTS or raw_canon in LOOPBACK_HOSTS:
        allowed |= LOOPBACK_HOSTS
    if allowed_hosts is not None:
        allowed = set()
        for h in allowed_hosts:
            ch = canonical_host_header(f"[{h}]" if h.count(":") > 1 and not h.startswith("[") else h)
            if ch is None:
                raise ValueError(f"invalid allowed_host: {h!r}")
            allowed.add(ch)

    stop_event = threading.Event()
    sse_lock = threading.Lock()
    active_sse_sockets: set[socket.socket] = set()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def setup(self) -> None:
            self.request.settimeout(_CONN_TIMEOUT_S)
            self._raw_header_lines: list[bytes] = []
            self._raw_headers_complete: bool = False
            super().setup()
        def parse_request(self) -> bool:
            orig_rfile = self.rfile
            self._raw_header_lines, self.rfile, self._raw_headers_complete = capture_raw_headers(orig_rfile)
            if not self._raw_headers_complete:
                self.close_connection = True
                self.wfile.write(HEADERS_TOO_LARGE_HTTP)
                self.wfile.flush()
                return False
            try:
                return super().parse_request()
            finally:
                self.rfile = orig_rfile
        def log_message(self, fmt, *args):
            return
        def _check_host(self) -> bool:
            hosts = self.headers.get_all("Host") or []
            if len(hosts) != 1:
                self._send_json(421, {"error": "misdirected"})
                return False
            canon = canonical_host_header(hosts[0])
            if canon is None or canon not in allowed:
                self._send_json(421, {"error": "misdirected"})
                return False
            return True
        def _is_proxy_authed(self) -> bool:
            if proxy_auth is None:
                return False
            try:
                peer_ip = ipaddress.ip_address(self.client_address[0])
            except (ValueError, IndexError, TypeError):
                return False
            if not peer_ip.is_loopback:
                return False
            return proxy_auth.authenticated_user(self.headers, raw_lines=self._raw_header_lines, complete=self._raw_headers_complete) is not None
        def _check_read_auth(self, *, is_browser_page: bool = False) -> bool:
            if self._is_proxy_authed():
                return True
            if authenticator is not None and authenticator.is_authenticated(self.headers):
                return True
            if is_browser_page:
                self._send_bytes(
                    401,
                    "text/html; charset=utf-8",
                    LOGIN_HTML.encode("utf-8"),
                    extra_headers={"WWW-Authenticate": 'Basic realm="sov-client"'},
                )
            else:
                self._send_json(
                    401,
                    {"error": "unauthorized"},
                    extra_headers={"WWW-Authenticate": 'Bearer realm="sov-client"'},
                )
            return False
        def _read_body(self):
            raw = self.headers.get("Content-Length")
            if raw is None or not re.fullmatch(r"[0-9]{1,8}", raw.strip()):
                self._send_json(400, {"error": "invalid content-length"})
                return _BODY_ERR
            length = int(raw.strip())
            if length > _MAX_BODY:
                self._send_json(413, {"error": "payload too large"})
                return _BODY_ERR
            try:
                data = self.rfile.read(length)
            except OSError:
                return _BODY_ERR
            if len(data) != length:
                self._send_json(400, {"error": "truncated body"})
                return _BODY_ERR
            return data
        def _json_dict(self, body: bytes) -> dict | None:
            try:
                obj = json.loads(body.decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError):
                return None
            return obj if isinstance(obj, dict) else None
        def _send_json(self, code: int, obj: dict, *, extra_headers: dict[str, str] | None = None) -> None:
            self._send_bytes(code, "application/json", json.dumps(obj, separators=(",", ":")).encode("utf-8"), extra_headers=extra_headers)
        def _send_bytes(self, code: int, content_type: str, data: bytes, *, extra_headers: dict[str, str] | None = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)
        def _require_hmac(self, action: str, payload: dict) -> bool:
            actor = self.headers.get("X-Sov-Actor") or ""
            sig = self.headers.get("X-Sov-Sig") or ""
            if not authority.verify(actor, action, payload, sig):
                self._send_json(403, {"error": "forbidden"})
                return False
            return True
        def do_GET(self) -> None:
            if not self._check_host():
                return
            parsed = urlparse(self.path)
            path = parsed.path
            if path == "/login":
                self._send_bytes(200, "text/html; charset=utf-8", LOGIN_HTML.encode("utf-8"))
                return
            if not self._check_read_auth(is_browser_page=(path == "/")):
                return
            if path == "/health":
                self._send_json(200, {"ok": True, "service": "sov-client", "paused": store.is_paused()["paused"]})
            elif path == "/":
                nonce = secrets.token_hex(8)
                base = ui_html or "<!DOCTYPE html><html><body><h1>sov-client</h1></body></html>"
                doc = base.replace("{{actor}}", html.escape("ui")).replace("{{nonce}}", html.escape(nonce))
                self._send_bytes(200, "text/html; charset=utf-8", doc.encode("utf-8"))
            elif path == "/api/snapshot":
                self._send_json(200, store.snapshot())
            elif path == "/api/backlog":
                if backlog_fn is None:
                    self._send_json(200, {"visions": [], "degraded": False})
                else:
                    try:
                        self._send_json(200, backlog_fn())
                    except Exception as exc:
                        self._send_json(200, {"visions": [], "degraded": True, "error": str(exc)})
            elif path == "/api/publishing":
                if publishing_fn is None:
                    self._send_json(200, {"degraded": False, "books": [], "rejected": []})
                else:
                    try:
                        self._send_json(200, publishing_fn())
                    except Exception as exc:
                        self._send_json(200, {"degraded": True, "books": [], "rejected": [], "error": str(exc)})
            elif path == "/events":
                self._handle_sse(parsed)
            else:
                self._send_json(404, {"error": "not found"})
        def _handle_sse(self, parsed) -> None:
            cookie_sid = (
                None
                if (self._is_proxy_authed() or authenticator is None or authenticator.is_header_authenticated(self.headers))
                else authenticator.extract_session_cookie(self.headers)
            )
            def _session_ok() -> bool:
                return cookie_sid is None or (authenticator is not None and authenticator.is_session_active(cookie_sid))

            qs = parse_qs(parsed.query)
            once = qs.get("once", ["0"])[0] == "1"
            raw_last = self.headers.get("Last-Event-ID")
            last_seq: int | None = None
            if raw_last is not None:
                s = raw_last.strip()
                last_seq = int(s) if re.fullmatch(r"[0-9]{1,18}", s) else -1
            sub, watermark, missed, needs_snapshot = bus.subscribe_with_replay(last_seq)
            with sse_lock:
                active_sse_sockets.add(self.request)
            try:
                chunks: list[bytes] = []
                last_sent_seq = watermark
                if needs_snapshot:
                    snap_data = store.snapshot()
                    chunks.append(format_sse(snapshot_event(watermark, snap_data)))
                    last_sent_seq = watermark
                else:
                    for ev in missed:
                        chunks.append(format_sse(ev))
                        last_sent_seq = max(last_sent_seq, ev["seq"])
                if not _session_ok():
                    self._send_json(
                        401,
                        {"error": "unauthorized"},
                        extra_headers={"WWW-Authenticate": 'Bearer realm="sov-client"'},
                    )
                    return
                body = b"".join(chunks)
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "close")
                if once:
                    self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if body:
                    self.wfile.write(body)
                    self.wfile.flush()
                if once:
                    return
                self.request.settimeout(5.0)
                idle_ticks = 0
                while not stop_event.is_set() and _session_ok():
                    try:
                        item = sub.get(timeout=0.2)
                    except queue.Empty:
                        if not _session_ok():
                            break
                        idle_ticks += 1
                        if idle_ticks >= 75:
                            idle_ticks = 0
                            if not _session_ok():
                                break
                            try:
                                self.wfile.write(b": keepalive\n\n")
                                self.wfile.flush()
                            except OSError:
                                break
                        continue
                    idle_ticks = 0
                    if item is STOP_SENTINEL or not _session_ok():
                        break
                    if item is RESYNC_SENTINEL:
                        wm = bus.latest_seq()
                        resync_frame = format_sse(snapshot_event(wm, store.snapshot()))
                        if not _session_ok():
                            break
                        try:
                            self.wfile.write(resync_frame)
                            self.wfile.flush()
                        except OSError:
                            break
                        last_sent_seq = wm
                        continue
                    if item["seq"] <= last_sent_seq:
                        continue
                    frame = format_sse(item)
                    if not _session_ok():
                        break
                    try:
                        self.wfile.write(frame)
                        self.wfile.flush()
                    except OSError:
                        break
                    last_sent_seq = item["seq"]
            finally:
                with sse_lock:
                    active_sse_sockets.discard(self.request)
                bus.unsubscribe(sub)

        def _handle_login(self) -> None:
            if not is_same_origin(self.headers, require_header=False):
                self._send_json(403, {"error": "cross-origin login rejected"})
                return
            body = self._read_body()
            if body is _BODY_ERR:
                return
            ctype = (self.headers.get("Content-Type") or "").lower()
            tok_val = ""
            if "application/x-www-form-urlencoded" in ctype:
                form = parse_qs(body.decode("utf-8", errors="replace"))
                tok_val = (form.get("token") or [""])[0]
            else:
                obj = self._json_dict(body)
                if obj is not None:
                    tok_val = str(obj.get("token", ""))
            if authenticator is None or not authenticator.verify_token(tok_val):
                self._send_json(401, {"error": "invalid credentials"})
                return
            sid = authenticator.issue_session()
            cookie_hdr = authenticator.session_cookie_header(sid)
            if "application/x-www-form-urlencoded" in ctype:
                self.send_response(303)
                self.send_header("Location", "/")
                self.send_header("Set-Cookie", cookie_hdr)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
            else:
                self._send_json(200, {"ok": True}, extra_headers={"Set-Cookie": cookie_hdr})

        def do_POST(self) -> None:
            if not self._check_host():
                return
            path = urlparse(self.path).path
            if path == "/login":
                self._handle_login()
                return
            if not self._check_read_auth():
                return
            if path == "/logout":
                verified_hdr = bool((authenticator and authenticator.is_header_authenticated(self.headers)) or self._is_proxy_authed())
                if not verified_hdr and not is_same_origin(self.headers, require_header=True):
                    self._send_json(403, {"error": "csrf origin check failed"})
                    return
                if authenticator is not None:
                    authenticator.revoke_session(authenticator.extract_session_cookie(self.headers))
                    hdr = authenticator.clear_cookie_header()
                else:
                    hdr = "sov_session=; Path=/; Max-Age=0"
                self._send_json(200, {"ok": True}, extra_headers={"Set-Cookie": hdr})
                return

            body = self._read_body()
            if body is _BODY_ERR:
                return
            payload = self._json_dict(body)
            if payload is None:
                self._send_json(400, {"error": "invalid json"})
                return
            self._dispatch_api_post(path, payload)

        def _dispatch_api_post(self, path: str, payload: dict) -> None:
            m_decide = re.fullmatch(r"/api/proposals/([^/]+)/decide", path)
            if path == "/api/proposals":
                if not self._require_hmac("proposal.create", payload):
                    return
                oracles = payload.get("oracles")
                if not isinstance(oracles, list) or not all(isinstance(x, str) for x in oracles):
                    self._send_json(400, {"error": "oracles must be list of strings"})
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
                    self._send_json(400, {"error": str(exc)})
                    return
                bus.publish("proposal.created", prop)
                self._send_json(201, prop)
            elif m_decide:
                pid = m_decide.group(1)
                decision = str(payload.get("decision", ""))
                if not self._require_hmac("proposal.decide", {"proposal_id": pid, "decision": decision}):
                    return
                try:
                    result = store.decide_proposal(pid, decision, self.headers.get("X-Sov-Actor", ""))
                except (RuntimeError, ValueError) as exc:
                    self._send_json(409, {"error": str(exc)})
                    return
                created_sprint = result.get("sprint")
                bus.publish("proposal.decided", result)
                if created_sprint is not None:
                    bus.publish("sprint.scheduled", created_sprint)
                self._send_json(200, result)
            elif path == "/api/sprints/schedule":
                if not self._require_hmac("sprint.schedule", payload):
                    return
                sids = payload.get("story_ids")
                mr = payload.get("max_reworks", 3)
                if not isinstance(sids, list) or not all(isinstance(x, str) for x in sids) or type(mr) is not int:
                    self._send_json(400, {"error": "invalid story_ids or max_reworks"})
                    return
                try:
                    sprint = store.schedule_sprint(
                        str(payload.get("title", "")),
                        str(payload.get("repo", "")),
                        sids,
                        self.headers.get("X-Sov-Actor", ""),
                        mr,
                    )
                except RuntimeError as exc:
                    self._send_json(409, {"error": str(exc)})
                    return
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                    return
                bus.publish("sprint.scheduled", sprint)
                self._send_json(201, sprint)
            elif path == "/api/sprints/pause":
                if not self._require_hmac("control.pause", payload):
                    return
                if "paused" not in payload:
                    self._send_json(400, {"error": "missing paused"})
                    return
                try:
                    state = store.set_paused(payload["paused"], str(payload.get("reason", "")), self.headers.get("X-Sov-Actor", ""))
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                    return
                bus.publish("control.pause_changed", state)
                self._send_json(200, state)
            elif path == "/api/explain":
                if explain_fn is not None:
                    try:
                        out = explain_fn(payload)
                        self._send_json(200, out if isinstance(out, dict) else {"explanation": str(out)})
                    except Exception as exc:
                        self._send_json(200, {"explanation": f"Explain unavailable: {exc}"})
                else:
                    snap = store.snapshot()
                    k = snap["kpis"]
                    msg = (
                        f"Factory status: {'PAUSED' if snap['paused']['paused'] else 'ARMED'}. "
                        f"Active runs={k['active_runs']}, queued sprints={k['queued_sprints']}, "
                        f"review proposals={k['review_proposals']}, failed runs={k['failed_runs']}."
                    )
                    self._send_json(200, {"explanation": msg, "summary": msg})
            else:
                self._send_json(404, {"error": "not found"})

    class Server(ThreadingHTTPServer):
        address_family = family
        daemon_threads = True
        allow_reuse_address = True

        def shutdown(self) -> None:
            stop_event.set()
            bus.notify_stop()
            with sse_lock:
                socks = list(active_sse_sockets)
            for s in socks:
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    s.close()
                except OSError:
                    pass
            super().shutdown()

    return Server((resolved_ip, port), Handler)
