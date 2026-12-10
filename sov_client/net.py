"""Network bind safety and strict HTTP Host canonicalization for sov-client."""

from __future__ import annotations

import ipaddress
import re
import socket
import uuid
from datetime import datetime, timezone

LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def canonical_host_header(raw: str | None) -> str | None:
    """Canonicalize HTTP Host/authority header; rejects unbracketed IPv6, control chars, bad ports."""
    if not isinstance(raw, str) or not raw or not raw.isascii():
        return None
    val = raw.strip().lower()
    if not val or any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F for c in val):
        return None
    if val.startswith("["):
        end = val.find("]")
        if end <= 1:
            return None
        inner = val[1:end]
        tail = val[end + 1 :]
        if tail:
            if (
                not tail.startswith(":")
                or not re.fullmatch(r"[0-9]{1,5}", tail[1:])
                or int(tail[1:]) > 65535
            ):
                return None
        if "%" in inner:
            return None
        try:
            return ipaddress.IPv6Address(inner).compressed
        except ValueError:
            return None
    if val.count(":") > 1:
        return None
    if ":" in val:
        host, port = val.rsplit(":", 1)
        if not re.fullmatch(r"[0-9]{1,5}", port) or int(port) > 65535:
            return None
    else:
        host = val
    if not host or "%" in host:
        return None
    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        return host


def resolve_safe_bind(host: str, port: int) -> tuple[str, int]:
    """Resolve bind host via getaddrinfo and reject ANY unspecified/wildcard address (0, 0x0, 0.0.0.0, ::)."""
    if not isinstance(host, str) or not host.strip() or not host.isascii():
        raise ValueError("invalid bind host")
    raw = host.strip()
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    if raw in ("0.0.0.0", "::", "0"):
        raise ValueError("wildcard bind not allowed")
    try:
        infos = socket.getaddrinfo(raw, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"cannot resolve bind host {host!r}: {exc}") from exc
    if not infos:
        raise ValueError(f"no addresses resolved for {host!r}")
    for _fam, _type, _proto, _canon, sockaddr in infos:
        ip = ipaddress.ip_address(sockaddr[0])
        if ip.is_unspecified:
            raise ValueError(f"wildcard bind not allowed: {host!r} -> {ip}")
    family = infos[0][0]
    resolved_ip = ipaddress.ip_address(infos[0][4][0]).compressed
    return resolved_ip, family


def snapshot_event(seq: int, snap: dict) -> dict:
    return {
        "specversion": "1.0",
        "id": str(seq),
        "seq": seq,
        "source": "sov-client",
        "type": "factory.snapshot",
        "time": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "correlation_id": str(uuid.uuid4()),
        "data": snap,
    }


class ReplayRfile:
    """Replays captured raw wire header bytes before delegating body reads to the original stream."""

    def __init__(self, prefix: bytes, tail) -> None:
        import io

        self._buf = io.BytesIO(prefix)
        self._tail = tail

    def readline(self, size: int = -1) -> bytes:
        out = self._buf.readline(size)
        return out if out else self._tail.readline(size)

    def read(self, size: int = -1) -> bytes:
        if size == -1:
            return self._buf.read() + self._tail.read()
        out = self._buf.read(size)
        if len(out) < size:
            out += self._tail.read(size - len(out))
        return out

    def close(self) -> None:
        self._buf.close()


HEADERS_TOO_LARGE_HTTP = (
    b"HTTP/1.1 431 Request Header Fields Too Large\r\n"
    b"Content-Type: application/json\r\n"
    b"Content-Length: 31\r\n"
    b"Connection: close\r\n\r\n"
    b'{"error":"headers too large!!"}'
)


def capture_raw_headers(
    rfile, *, max_lines: int = 100, max_bytes: int = 65536
) -> tuple[list[bytes], ReplayRfile, bool]:
    raw_hdrs: list[bytes] = []
    total = 0
    complete = False
    while len(raw_hdrs) < max_lines and total <= max_bytes:
        line = rfile.readline(max_bytes - total + 2)
        if not line:
            break
        total += len(line)
        if total > max_bytes:
            break
        raw_hdrs.append(line)
        if line in (b"\r\n", b"\n"):
            complete = True
            break
    return raw_hdrs, ReplayRfile(b"".join(raw_hdrs), rfile), complete
