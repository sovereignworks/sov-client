"""Read-only publishing page-checker report loader (dir_fd pinned, FIFO-safe, signed JSON, local VLM only)."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import stat
from pathlib import Path
from typing import Any, Callable
from urllib.request import urlopen

_SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_LOCAL_BACKEND_RE = re.compile(r"\Alocal_[a-z0-9][a-z0-9_-]{0,63}\Z")
_O_RDONLY = getattr(os, "O_RDONLY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)


def _nonneg_int(v: Any) -> bool:
    return type(v) is int and v >= 0


def _pos_int(v: Any) -> bool:
    return type(v) is int and v >= 1


def _reject(rejected: list[dict[str, str]], name: str, reason: str) -> None:
    rejected.append({"file": name, "reason": reason})


def _read_regular_at(dir_fd: int, name: str, max_bytes: int) -> tuple[bytes | None, str | None]:
    if not name or "/" in name or chr(92) in name or name in (".", ".."):
        return None, "invalid filename"
    flags = _O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK
    try:
        fd = os.open(name, flags, dir_fd=dir_fd)
    except OSError:
        return None, "unreadable or symlink"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "not a regular file"
        if st.st_size > max_bytes:
            return None, "file too large"
        chunks: list[bytes] = []
        total = 0
        limit = max_bytes + 1
        while total < limit:
            chunk = os.read(fd, min(65536, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        data = b"".join(chunks)
        if len(data) > max_bytes:
            return None, "file too large"
        return data, None
    except OSError:
        return None, "unreadable"
    finally:
        os.close(fd)


def _verify_digest(body: dict[str, Any], *, hmac_key: bytes | None = None) -> str | None:
    digest = body.get("report_sha256")
    if not isinstance(digest, str) or _SHA256_RE.fullmatch(digest) is None:
        return "invalid report_sha256"
    unsigned = {k: v for k, v in body.items() if k not in ("report_sha256", "report_hmac_sha256")}
    try:
        raw = json.dumps(unsigned, sort_keys=True, separators=(",", ":"), allow_nan=False).encode(
            "utf-8"
        )
    except (ValueError, TypeError, RecursionError):
        return "invalid json structure"
    expected = hashlib.sha256(raw).hexdigest()
    if not hmac.compare_digest(expected.encode("ascii"), digest.encode("ascii")):
        return "tampered digest"
    if hmac_key is not None:
        mac = body.get("report_hmac_sha256")
        if not isinstance(mac, str) or _SHA256_RE.fullmatch(mac) is None:
            return "missing or invalid report_hmac_sha256"
        expected_mac = hmac.new(hmac_key, raw, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_mac.encode("ascii"), mac.encode("ascii")):
            return "tampered hmac"
    return None


def _validate_report(body: dict[str, Any], *, hmac_key: bytes | None = None) -> str | None:
    err = _verify_digest(body, hmac_key=hmac_key)
    if err:
        return err
    title = body.get("book_title")
    if not isinstance(title, str) or not title.strip():
        return "invalid book_title"
    if type(body.get("ok")) is not bool:
        return "invalid ok"
    for key in ("page_count", "error_count", "warn_count"):
        if not _nonneg_int(body.get(key)):
            return f"invalid {key}"
    vlm_pages = body.get("vlm_queue_pages")
    if not isinstance(vlm_pages, list) or not all(_pos_int(p) for p in vlm_pages):
        return "invalid vlm_queue_pages"
    backend = body.get("vlm_backend")
    if not isinstance(backend, str) or _LOCAL_BACKEND_RE.fullmatch(backend) is None:
        return "non-local vlm_backend"
    findings = body.get("findings")
    if findings is not None and not isinstance(findings, list):
        return "invalid findings"
    return None


def load_publishing_reports(
    reports_dir: Path,
    *,
    max_files: int = 64,
    max_bytes: int = 1024 * 1024,
    hmac_key: bytes | None = None,
) -> dict:
    if not _pos_int(max_files) or not _pos_int(max_bytes):
        raise ValueError("max_files and max_bytes must be positive ints")
    if hmac_key is not None and (
        not isinstance(hmac_key, (bytes, bytearray)) or len(hmac_key) < 16
    ):
        raise ValueError("hmac_key must be bytes of at least 16 bytes")
    rejected: list[dict[str, str]] = []
    try:
        dir_fd = os.open(reports_dir, _O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
    except OSError:
        return {
            "degraded": True,
            "books": [],
            "rejected": rejected,
            "error": "reports directory unavailable",
        }
    try:
        st_dir = os.fstat(dir_fd)
        if not stat.S_ISDIR(st_dir.st_mode):
            return {
                "degraded": True,
                "books": [],
                "rejected": rejected,
                "error": "invalid reports directory",
            }
        # Bound directory enumeration strictly so huge directories cannot exhaust memory or CPU
        max_scan = max(max_files * 4, 64)
        candidates: list[str] = []
        truncated = False
        scanned = 0
        with os.scandir(dir_fd) as it:
            for entry in it:
                scanned += 1
                if scanned > max_scan:
                    truncated = True
                    break
                if entry.name.endswith(".json"):
                    candidates.append(entry.name)
        candidates.sort()
        if len(candidates) > max_files:
            truncated = True
            candidates = candidates[:max_files]

        books: list[dict[str, Any]] = []
        for name in candidates:
            raw, err = _read_regular_at(dir_fd, name, max_bytes)
            if err is not None or raw is None:
                _reject(rejected, name, err or "unreadable")
                continue
            try:
                parsed = json.loads(
                    raw.decode("utf-8"),
                    parse_constant=lambda c: (_ for _ in ()).throw(ValueError(f"nonfinite {c}")),
                )
            except (json.JSONDecodeError, UnicodeDecodeError, ValueError, RecursionError):
                _reject(rejected, name, "invalid json")
                continue
            if type(parsed) is not dict:
                _reject(rejected, name, "json must be an object")
                continue
            reason = _validate_report(parsed, hmac_key=hmac_key)
            if reason:
                _reject(rejected, name, reason)
                continue
            books.append(parsed)
        return {"degraded": False, "books": books, "rejected": rejected, "truncated": truncated}
    finally:
        os.close(dir_fd)


def make_publishing_fn(
    reports_dir: Path | None, *, hmac_key: bytes | None = None
) -> Callable[[], dict]:
    if hmac_key is not None and (
        not isinstance(hmac_key, (bytes, bytearray)) or len(hmac_key) < 16
    ):
        raise ValueError("hmac_key must be bytes of at least 16 bytes")
    if reports_dir is None:

        def _empty() -> dict:
            return {"degraded": False, "books": [], "rejected": [], "truncated": False}

        return _empty

    def _load() -> dict:
        return load_publishing_reports(reports_dir, hmac_key=hmac_key)

    return _load


def parse_live_targets(raw: str | None) -> dict[str, str]:
    return {
        name: url.rstrip("/")
        for entry in (raw or "").split(",")
        if "=" in entry
        for name, url in [tuple(part.strip() for part in entry.split("=", 1))]
        if re.fullmatch(r"[A-Za-z0-9_-]+", name) and re.match(r"https?://[^/\s]+", url)
    }


def fetch_live_targets(targets: dict[str, str], *, http_fn=None) -> dict[str, dict]:
    if http_fn is None:

        def http_fn(url):
            with urlopen(url, timeout=2) as response:
                return json.loads(response.read(262144))

    results = {}
    for name, base in targets.items():
        results[name] = {"ok": False, "error": "unreachable"}
        try:
            health = http_fn(f"{base}/health")
            if not isinstance(health, dict) or health.get("ok") is not True:
                continue
            try:
                rep = http_fn(f"{base}/api/reports")
            except Exception:
                rep = {}
            rep = rep if isinstance(rep, dict) else {}
            books = rep.get("books") if isinstance(rep.get("books"), list) else []
            errors = sum(int(b.get("error_count") or 0) for b in books if isinstance(b, dict))
            results[name] = {
                "ok": True,
                "git_sha": str(health.get("git_sha") or "")[:12],
                "books": len(books),
                "errors": errors,
            }
        except Exception:
            pass
    return results


def make_live_targets_fn(raw: str | None, *, http_fn=None):
    parsed = parse_live_targets(raw)
    return (lambda: fetch_live_targets(parsed, http_fn=http_fn)) if parsed else None
