import json
import os
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any

DEFAULT_CACHE_TTL = 3600
KEV_CACHE_TTL = 86400


def get_default_cache_path() -> Path:
    base = os.getenv("XDG_CACHE_HOME")
    if base:
        return Path(base) / "threat_inspector" / "cache.db"
    return Path.home() / ".cache" / "threat_inspector" / "cache.db"


class ResponseCache:
    def __init__(self, db_path: Path | str | None = None):
        self.db_path = Path(db_path) if db_path else get_default_cache_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db_path)

    def _init_db(self) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cache (
                    key TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    expires_at REAL NOT NULL
                )
                """
            )

    def get(self, key: str) -> Any | None:
        now = time.time()
        with closing(self._connect()) as conn, conn:
            row = conn.execute(
                "SELECT payload, expires_at FROM cache WHERE key = ?",
                (key,),
            ).fetchone()
            if not row:
                return None
            payload, expires_at = row
            if expires_at < now:
                conn.execute("DELETE FROM cache WHERE key = ?", (key,))
                return None
            return json.loads(payload)

    def set(self, key: str, value: Any, ttl: int = DEFAULT_CACHE_TTL) -> None:
        expires_at = time.time() + ttl
        payload = json.dumps(value)
        with closing(self._connect()) as conn, conn:
            conn.execute(
                """
                INSERT INTO cache (key, payload, expires_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    payload = excluded.payload,
                    expires_at = excluded.expires_at
                """,
                (key, payload, expires_at),
            )

    def clear(self) -> int:
        with closing(self._connect()) as conn, conn:
            cur = conn.execute("DELETE FROM cache")
            return cur.rowcount
