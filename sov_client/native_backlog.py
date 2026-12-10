"""Native SQLite backlog store."""

from __future__ import annotations
import json, sqlite3, time, uuid
from pathlib import Path

_now = lambda: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class LocalBacklogClient:
    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init()

    def _conn(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")
        return conn

    def _init(self):
        with self._conn() as c:
            for sql in (
                "CREATE TABLE IF NOT EXISTS visions (id TEXT PRIMARY KEY, title TEXT, created_at TEXT)",
                "CREATE TABLE IF NOT EXISTS stories (id TEXT PRIMARY KEY, vision_id TEXT, title TEXT, body TEXT, tier TEXT, labels_json TEXT, status TEXT, created_at TEXT)",
                "CREATE TABLE IF NOT EXISTS approvals (id TEXT PRIMARY KEY, story_id TEXT, actor TEXT, quote TEXT, created_at TEXT)",
                "CREATE TABLE IF NOT EXISTS sprints (id TEXT PRIMARY KEY, name TEXT, status TEXT, updated_at TEXT)",
            ):
                c.execute(sql)
            c.execute(
                "INSERT INTO visions VALUES (?, ?, ?)",
                ("sovworks-core", "SovereignWorks Platform", _now()),
            ) if not c.execute("SELECT id FROM visions LIMIT 1").fetchone() else None

    def _run(self, sql, params=(), write=False):
        with self._conn() as c:
            cur = c.execute(sql, params)
            return [dict(row) for row in cur.fetchall()] if not write else None

    def list_visions(self):
        return [
            {
                "id": v["id"],
                "vision_id": v["id"],
                "title": v["title"],
                "status": "active",
                "created_at": v["created_at"],
            }
            for v in self._run("SELECT * FROM visions ORDER BY created_at")
        ]

    def list_sprints(self):
        return self._run("SELECT * FROM sprints ORDER BY updated_at")

    def list_pending_acceptances(self):
        return [
            {**row, "labels": json.loads(row.get("labels_json") or "[]")}
            for row in self._run(
                "SELECT * FROM stories WHERE status = 'pending' ORDER BY created_at"
            )
        ]

    def create_story(self, vision_id, title, body, tier="now", labels=None):
        sid = uuid.uuid4().hex[:12]
        vid = vision_id or "sovworks-core"
        self._run(
            "INSERT INTO stories VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (sid, vid, title, body, tier, json.dumps(labels or []), "pending", _now()),
            write=True,
        )
        return {
            "id": sid,
            "story_id": sid,
            "vision_id": vid,
            "title": title,
            "body": body,
            "tier": tier,
            "labels": labels or [],
            "status": "pending",
        }

    def record_approval(self, story_id, actor, quote, **meta):
        aid = uuid.uuid4().hex[:12]
        columns = [row["name"] for row in self._run("PRAGMA table_info(approvals)")]
        for name in (
            "action_digest",
            "head_sha",
            "policy_sha",
            "expires_at",
            "approved_at",
            "console_url",
        ):
            if name in meta and name not in columns:
                self._run(f"ALTER TABLE approvals ADD COLUMN {name} TEXT", write=True)
        values = (
            dict(zip(columns[:5], (aid, story_id, actor, quote, meta.get("approved_at") or _now())))
            | meta
        )
        self._run(
            f"INSERT INTO approvals ({', '.join(values)}) VALUES ({', '.join('?' for _ in values)})",
            tuple(values.values()),
            write=True,
        )
        self._run("UPDATE stories SET status = 'approved' WHERE id = ?", (story_id,), write=True)
        return dict(
            meta,
            id=aid,
            approval_id=aid,
            story_id=story_id,
            actor=actor,
            quote=quote,
            status="approved",
        )

    def sprint_action(self, action, sprint_id, actor="owner", reason=""):
        status = {"pause": "paused", "resume": "active", "start": "active", "stop": "halted"}.get(
            action, action
        )
        self._run(
            "INSERT INTO sprints VALUES (?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET status = excluded.status, updated_at = excluded.updated_at",
            (sprint_id, sprint_id, status, _now()),
            write=True,
        )
        return {
            "id": sprint_id,
            "sprint_id": sprint_id,
            "name": sprint_id,
            "status": status,
            "action": action,
            "actor": actor,
            "reason": reason,
        }

    def call(self, tool, args=None):
        a = args or {}
        name = tool.removeprefix("agile_")
        handlers = {
            "list_visions": lambda: self.list_visions(),
            "list_sprints": lambda: self.list_sprints(),
            "list_pending_acceptances": lambda: self.list_pending_acceptances(),
            "pending_acceptances": lambda: self.list_pending_acceptances(),
            "create_story": lambda: self.create_story(
                a.get("vision_id"),
                a.get("title", ""),
                a.get("body", ""),
                a.get("tier", "now"),
                a.get("labels"),
            ),
            "record_approval": lambda: self.record_approval(
                a.get("story_id", ""), a.get("actor", "owner"), a.get("quote", "")
            ),
            "sprint_action": lambda: self.sprint_action(
                a.get("action", ""),
                a.get("sprint_id", ""),
                a.get("actor", "owner"),
                a.get("reason", ""),
            ),
        }
        if name not in handlers:
            raise ValueError(f"unknown tool {tool}")
        return handlers[name]()
