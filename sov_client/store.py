"""Atomic SQLite FactoryStore and UTF-8-safe HMAC HumanAuthority."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import time
import urllib.parse
import uuid
from contextlib import contextmanager
from pathlib import Path


class HumanAuthority:
    def __init__(self, secret: bytes) -> None:
        if not isinstance(secret, (bytes, bytearray)) or len(secret) < 16:
            raise ValueError("secret must be at least 16 ASCII bytes")
        if any(b < 0x20 or b > 0x7E for b in secret):
            raise ValueError("secret must be printable ASCII bytes")
        self._secret = bytes(secret)

    def sign(self, actor: str, action: str, payload: dict) -> str:
        body = json.dumps(
            {"actor": actor, "action": action, "payload": payload},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hmac.new(self._secret, body, hashlib.sha256).hexdigest()

    def verify(self, actor: str, action: str, payload: dict, sig: str) -> bool:
        if not isinstance(actor, str) or not actor or not isinstance(sig, str) or not sig:
            return False
        try:
            sig_bytes = sig.encode("utf-8")
            expected = self.sign(actor, action, payload).encode("utf-8")
        except UnicodeEncodeError:
            return False
        return hmac.compare_digest(expected, sig_bytes)


_SCHEMA = """
CREATE TABLE IF NOT EXISTS control_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    paused INTEGER NOT NULL,
    reason TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS scheduled_sprints (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    repo TEXT NOT NULL,
    story_ids_json TEXT NOT NULL,
    actor TEXT NOT NULL,
    max_reworks INTEGER NOT NULL,
    status TEXT NOT NULL,
    rework_count INTEGER NOT NULL DEFAULT 0,
    last_error TEXT
);
CREATE TABLE IF NOT EXISTS draft_proposals (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    repo TEXT NOT NULL,
    risk_tier TEXT NOT NULL,
    oracles_json TEXT NOT NULL,
    summary TEXT NOT NULL,
    status TEXT NOT NULL
);
"""


def proposal_content_hash(
    title: str, repo: str, risk_tier: str, oracles: list[str], summary: str
) -> str:
    canonical = {
        "title": title,
        "repo": repo,
        "risk_tier": risk_tier,
        "oracles": oracles,
        "summary": summary,
    }
    body = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(body).hexdigest()


def _row_keys(row: sqlite3.Row) -> set[str]:
    return set(row.keys())


class FactoryStore:
    def __init__(self, db_path: Path, durable_db_paths: tuple[Path, ...] = ()) -> None:
        self._db_path = Path(db_path)
        self._durable_db_paths = tuple(Path(p) for p in durable_db_paths)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._read() as conn:
            conn.executescript(_SCHEMA)
        with self._write() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO control_state (id, paused, reason, updated_by, updated_at) "
                "VALUES (1, 0, '', 'system', ?)",
                (time.time(),),
            )

    @contextmanager
    def _read(self):
        conn = sqlite3.connect(self._db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            yield conn
        finally:
            conn.close()

    @contextmanager
    def _write(self):
        conn = sqlite3.connect(self._db_path, timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
                conn.execute("COMMIT")
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
        finally:
            conn.close()

    def is_paused(self) -> dict:
        with self._read() as conn:
            row = conn.execute("SELECT * FROM control_state WHERE id=1").fetchone()
        return {
            "paused": bool(row["paused"]),
            "reason": row["reason"],
            "updated_by": row["updated_by"],
            "updated_at": row["updated_at"],
        }

    def set_paused(self, paused: bool, reason: str, actor: str) -> dict:
        if type(paused) is not bool:
            raise ValueError("paused must be bool")
        if not isinstance(actor, str) or not actor.strip():
            raise ValueError("actor required")
        now = time.time()
        with self._write() as conn:
            conn.execute(
                "UPDATE control_state SET paused=?, reason=?, updated_by=?, updated_at=? WHERE id=1",
                (1 if paused else 0, str(reason), actor.strip(), now),
            )
        return {
            "paused": paused,
            "reason": str(reason),
            "updated_by": actor.strip(),
            "updated_at": now,
        }

    def schedule_sprint(
        self, title: str, repo: str, story_ids: list[str], actor: str, max_reworks: int = 3
    ) -> dict:
        if not isinstance(title, str) or not title.strip():
            raise ValueError("title required")
        if not isinstance(repo, str) or not repo.strip():
            raise ValueError("repo required")
        if not isinstance(actor, str) or not actor.strip():
            raise ValueError("actor required")
        if (
            not isinstance(story_ids, list)
            or not story_ids
            or not all(isinstance(s, str) and s.strip() for s in story_ids)
        ):
            raise ValueError("story_ids must be non-empty list of strings")
        if type(max_reworks) is not int or not (1 <= max_reworks <= 5):
            raise ValueError("max_reworks must be int in 1..5")
        sid = str(uuid.uuid4())
        with self._write() as conn:
            ctrl = conn.execute("SELECT paused FROM control_state WHERE id=1").fetchone()
            if ctrl and bool(ctrl["paused"]):
                raise RuntimeError("factory is paused")
            conn.execute(
                "INSERT INTO scheduled_sprints VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    sid,
                    title.strip(),
                    repo.strip(),
                    json.dumps(story_ids),
                    actor.strip(),
                    max_reworks,
                    "queued",
                    0,
                    None,
                ),
            )
            row = conn.execute("SELECT * FROM scheduled_sprints WHERE id=?", (sid,)).fetchone()
        return self._sprint_row(row)

    def update_sprint_status(
        self,
        sprint_id: str,
        status: str,
        *,
        rework_count: int | None = None,
        last_error: str | None = None,
    ) -> dict:
        if status not in {"queued", "running", "completed", "halted"}:
            raise ValueError("invalid sprint status")
        if rework_count is not None and (type(rework_count) is not int or rework_count < 0):
            raise ValueError("invalid rework_count")
        with self._write() as conn:
            row = conn.execute(
                "SELECT * FROM scheduled_sprints WHERE id=?", (sprint_id,)
            ).fetchone()
            if row is None:
                raise ValueError("sprint not found")
            rc = row["rework_count"] if rework_count is None else rework_count
            err = row["last_error"] if last_error is None else last_error
            conn.execute(
                "UPDATE scheduled_sprints SET status=?, rework_count=?, last_error=? WHERE id=?",
                (status, rc, err, sprint_id),
            )
            row = conn.execute(
                "SELECT * FROM scheduled_sprints WHERE id=?", (sprint_id,)
            ).fetchone()
        return self._sprint_row(row)

    def create_proposal(
        self, title: str, repo: str, risk_tier: str, oracles: list[str], summary: str = ""
    ) -> dict:
        if not isinstance(title, str) or not title.strip():
            raise ValueError("title required")
        if not isinstance(repo, str) or not repo.strip():
            raise ValueError("repo required")
        if risk_tier not in {"low", "medium", "high"}:
            raise ValueError("invalid risk_tier")
        if (
            not isinstance(oracles, list)
            or not oracles
            or not all(isinstance(o, str) and o.strip() for o in oracles)
        ):
            raise ValueError("oracles must be non-empty list of strings")
        pid = str(uuid.uuid4())
        with self._write() as conn:
            conn.execute(
                "INSERT INTO draft_proposals VALUES (?,?,?,?,?,?,?)",
                (
                    pid,
                    title.strip(),
                    repo.strip(),
                    risk_tier,
                    json.dumps(oracles),
                    str(summary),
                    "review",
                ),
            )
            row = conn.execute("SELECT * FROM draft_proposals WHERE id=?", (pid,)).fetchone()
        return self._proposal_row(row)

    def decide_proposal(
        self, proposal_id: str, decision: str, actor: str, *, expected_hash: str | None = None
    ) -> dict:
        if decision not in {"approve", "reject"}:
            raise ValueError("invalid decision")
        if not isinstance(actor, str) or not actor.strip():
            raise ValueError("actor required")
        created_sprint: dict | None = None
        with self._write() as conn:
            row = conn.execute(
                "SELECT * FROM draft_proposals WHERE id=?", (proposal_id,)
            ).fetchone()
            if row is None:
                raise ValueError("proposal not found")
            if expected_hash is not None:
                actual = proposal_content_hash(
                    row["title"],
                    row["repo"],
                    row["risk_tier"],
                    json.loads(row["oracles_json"]),
                    row["summary"],
                )
                if not hmac.compare_digest(actual, str(expected_hash).strip()):
                    raise ValueError("content_hash mismatch")
            if row["status"] != "review":
                raise ValueError("proposal already decided")
            if decision == "approve":
                ctrl = conn.execute("SELECT paused FROM control_state WHERE id=1").fetchone()
                if ctrl and bool(ctrl["paused"]):
                    raise RuntimeError("factory is paused")
                conn.execute(
                    "UPDATE draft_proposals SET status='approved' WHERE id=?", (proposal_id,)
                )
                sid = str(uuid.uuid4())
                oracles = json.loads(row["oracles_json"])
                conn.execute(
                    "INSERT INTO scheduled_sprints VALUES (?,?,?,?,?,?,?,?,?)",
                    (
                        sid,
                        row["title"],
                        row["repo"],
                        json.dumps(oracles),
                        actor.strip(),
                        3,
                        "queued",
                        0,
                        None,
                    ),
                )
                srow = conn.execute("SELECT * FROM scheduled_sprints WHERE id=?", (sid,)).fetchone()
                created_sprint = self._sprint_row(srow)
            else:
                conn.execute(
                    "UPDATE draft_proposals SET status='rejected' WHERE id=?", (proposal_id,)
                )
            prow = conn.execute(
                "SELECT * FROM draft_proposals WHERE id=?", (proposal_id,)
            ).fetchone()
        out = self._proposal_row(prow)
        out["sprint"] = created_sprint
        return out

    def read_durable_runs(self) -> list[dict]:
        runs: list[dict] = []
        for db_path in self._durable_db_paths:
            if not db_path.exists():
                continue
            encoded = urllib.parse.quote(db_path.resolve().as_posix(), safe="/:")
            uri = f"file:{encoded}?mode=ro"
            try:
                conn = sqlite3.connect(uri, uri=True, timeout=5.0)
            except sqlite3.Error:
                continue
            try:
                conn.row_factory = sqlite3.Row
                tables = {
                    r[0]
                    for r in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    ).fetchall()
                }
                if "workflow_runs" not in tables:
                    continue
                run_rows = conn.execute("SELECT * FROM workflow_runs").fetchall()
                step_rows = (
                    conn.execute("SELECT * FROM workflow_steps").fetchall()
                    if "workflow_steps" in tables
                    else []
                )
            except sqlite3.Error:
                continue
            finally:
                conn.close()
            steps: dict[str, list[dict]] = {}
            for s in step_rows:
                keys = _row_keys(s)
                s_rid = (
                    s["run_id"]
                    if "run_id" in keys and s["run_id"] is not None
                    else (s["workflow_run_id"] if "workflow_run_id" in keys else None)
                )
                if s_rid is None:
                    continue
                steps.setdefault(str(s_rid), []).append(self._step_row(s, str(s_rid)))
            for r in run_rows:
                keys = _row_keys(r)
                rid = (
                    r["run_id"]
                    if "run_id" in keys and r["run_id"] is not None
                    else (r["id"] if "id" in keys else None)
                )
                if rid is None:
                    continue
                row_id = r["id"] if "id" in keys else rid
                runs.append(
                    {
                        "id": row_id,
                        "run_id": rid,
                        "workflow_id": r["workflow_id"] if "workflow_id" in keys else None,
                        "workflow_name": r["workflow_name"] if "workflow_name" in keys else None,
                        "status": r["status"] if "status" in keys else "unknown",
                        "error": r["error"] if "error" in keys else None,
                        "created_at": r["created_at"] if "created_at" in keys else None,
                        "updated_at": r["updated_at"] if "updated_at" in keys else None,
                        "steps": steps.get(str(rid), steps.get(str(row_id), [])),
                    }
                )
        runs.sort(key=lambda r: (r.get("updated_at") or 0, r.get("created_at") or 0), reverse=True)
        return runs[:25]

    def snapshot(self) -> dict:
        durable = self.read_durable_runs()
        conn = sqlite3.connect(self._db_path, timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("BEGIN")
            try:
                ctrl = conn.execute("SELECT * FROM control_state WHERE id=1").fetchone()
                paused = {
                    "paused": bool(ctrl["paused"]),
                    "reason": ctrl["reason"],
                    "updated_by": ctrl["updated_by"],
                    "updated_at": ctrl["updated_at"],
                }
                sprints = [
                    self._sprint_row(r)
                    for r in conn.execute(
                        "SELECT * FROM scheduled_sprints ORDER BY rowid"
                    ).fetchall()
                ]
                proposals = [
                    self._proposal_row(r)
                    for r in conn.execute("SELECT * FROM draft_proposals ORDER BY rowid").fetchall()
                ]
            finally:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
        finally:
            conn.close()
        return {
            "paused": paused,
            "durable_runs": durable,
            "scheduled_sprints": sprints,
            "draft_proposals": proposals,
            "kpis": {
                "active_runs": sum(1 for r in durable if r.get("status") == "running"),
                "queued_sprints": sum(1 for s in sprints if s["status"] == "queued"),
                "review_proposals": sum(1 for p in proposals if p["status"] == "review"),
                "failed_runs": sum(
                    1 for r in durable if r.get("status") in {"failed", "halted", "error"}
                ),
            },
        }

    @staticmethod
    def _sprint_row(row: sqlite3.Row) -> dict:
        return {
            "id": row["id"],
            "title": row["title"],
            "repo": row["repo"],
            "story_ids": json.loads(row["story_ids_json"]),
            "actor": row["actor"],
            "max_reworks": row["max_reworks"],
            "status": row["status"],
            "rework_count": row["rework_count"],
            "last_error": row["last_error"],
        }

    @staticmethod
    def _proposal_row(row: sqlite3.Row) -> dict:
        return {
            "id": row["id"],
            "proposal_id": row["id"],
            "title": row["title"],
            "repo": row["repo"],
            "risk_tier": row["risk_tier"],
            "oracles": json.loads(row["oracles_json"]),
            "summary": row["summary"],
            "status": row["status"],
            "content_hash": proposal_content_hash(
                row["title"],
                row["repo"],
                row["risk_tier"],
                json.loads(row["oracles_json"]),
                row["summary"],
            ),
        }

    @staticmethod
    def _step_row(row: sqlite3.Row, run_id: str) -> dict:
        keys = _row_keys(row)
        name = (
            row["step_name"]
            if "step_name" in keys and row["step_name"]
            else (row["name"] if "name" in keys else "")
        )
        sid = row["step_id"] if "step_id" in keys else (row["id"] if "id" in keys else name)
        return {
            "id": row["id"] if "id" in keys else name,
            "step_id": sid,
            "run_id": run_id,
            "step_name": name,
            "name": name,
            "status": row["status"] if "status" in keys else "unknown",
        }
