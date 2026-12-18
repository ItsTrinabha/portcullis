"""Append-only audit log in SQLite. Each row's hash covers the previous row's hash."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from typing import Any

_GENESIS = "0" * 64


def _digest(prev: str, ts: float, kind: str, session: str, body: str) -> str:
    return hashlib.sha256(json.dumps([prev, ts, kind, session, body]).encode()).hexdigest()


class AuditLog:
    def __init__(self, path: str = ":memory:"):
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._lock = threading.Lock()
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, kind TEXT,"
            " session TEXT, body TEXT, prev TEXT, hash TEXT)"
        )
        self._db.commit()

    def append(self, kind: str, session: str, **body: Any) -> int:
        payload = json.dumps(body, sort_keys=True, default=str)
        with self._lock:
            row = self._db.execute("SELECT hash FROM events ORDER BY id DESC LIMIT 1").fetchone()
            prev, ts = (row[0] if row else _GENESIS), time.time()
            cur = self._db.execute(
                "INSERT INTO events (ts, kind, session, body, prev, hash) VALUES (?,?,?,?,?,?)",
                (ts, kind, session, payload, prev, _digest(prev, ts, kind, session, payload)),
            )
            self._db.commit()
            return int(cur.lastrowid or 0)

    def recent(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT id, ts, kind, session, body FROM events ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(id=r[0], ts=r[1], kind=r[2], session=r[3], **json.loads(r[4])) for r in rows]

    def verify(self) -> int | None:
        """Return the id of the first altered row, or None when the chain is intact.

        This catches edits and deletions inside the log. Deleting the newest rows is only
        detectable if the latest hash is also stored somewhere else.
        """
        with self._lock:
            rows = self._db.execute("SELECT id, ts, kind, session, body, prev, hash FROM events ORDER BY id")
            expected = _GENESIS
            for id_, ts, kind, session, body, prev, digest in rows:
                if prev != expected or _digest(prev, ts, kind, session, body) != digest:
                    return int(id_)
                expected = digest
        return None
