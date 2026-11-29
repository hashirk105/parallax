"""SQLite persistence for investigations (one JSON document per investigation)."""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .config import DB_FILE, ensure_dirs
from .models import Investigation


class Store:
    def __init__(self, path: Path = DB_FILE):
        ensure_dirs()
        self._lock = threading.RLock()
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("""CREATE TABLE IF NOT EXISTS investigations (
            id TEXT PRIMARY KEY, title TEXT, query_type TEXT, query TEXT,
            created_at TEXT, updated_at TEXT, status TEXT, data TEXT NOT NULL)""")
        self._db.commit()
        try:
            path.chmod(0o600)
        except OSError:
            pass

    def save(self, inv: Investigation) -> None:
        inv.updated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with self._lock:
            self._db.execute(
                "INSERT OR REPLACE INTO investigations VALUES (?,?,?,?,?,?,?,?)",
                (inv.id, inv.title, inv.query_type.value, inv.query, inv.created_at, inv.updated_at, inv.status,
                 inv.model_dump_json()))
            self._db.commit()

    def get(self, inv_id: str) -> Investigation | None:
        with self._lock:
            row = self._db.execute("SELECT data FROM investigations WHERE id=?", (inv_id,)).fetchone()
        return Investigation.model_validate_json(row[0]) if row else None

    def list(self, limit: int = 200) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT id,title,query_type,query,created_at,updated_at,status,data FROM investigations "
                "ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            data = json.loads(r[7])
            res = data.get("results", {}).values()
            out.append({"id": r[0], "title": r[1], "query_type": r[2], "query": r[3], "created_at": r[4],
                        "updated_at": r[5], "status": r[6],
                        "providers": len(data.get("providers_requested", [])),
                        "findings": sum(len(x.get("findings", [])) for x in res),
                        "with_data": sum(1 for x in res if x.get("status") in ("success", "partial"))})
        return out

    def delete(self, inv_id: str) -> bool:
        with self._lock:
            cur = self._db.execute("DELETE FROM investigations WHERE id=?", (inv_id,))
            self._db.commit()
        return cur.rowcount > 0

    def clear(self) -> int:
        with self._lock:
            cur = self._db.execute("DELETE FROM investigations")
            self._db.commit()
            self._db.execute("VACUUM")
        return cur.rowcount

    def purge_older_than(self, days: int) -> int:
        if days <= 0:
            return 0
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
        with self._lock:
            cur = self._db.execute("DELETE FROM investigations WHERE created_at < ?", (cutoff,))
            self._db.commit()
        return cur.rowcount
