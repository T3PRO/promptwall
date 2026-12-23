"""Budgets, rate limits, cache and audit log in one SQLite file.

A budget that is checked before a call and charged after it can be overspent: 50 parallel requests
all see the same money left. So the highest possible cost is reserved first, in one statement, and
corrected when the real cost is known.
"""

from __future__ import annotations

import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime

SCHEMA = """
PRAGMA journal_mode = WAL;
CREATE TABLE IF NOT EXISTS spend (
    team TEXT, day TEXT, micros INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (team, day)
);
CREATE TABLE IF NOT EXISTS cache (key TEXT PRIMARY KEY, reply TEXT NOT NULL, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY, at TEXT NOT NULL, team TEXT NOT NULL, model TEXT NOT NULL,
    upstream TEXT NOT NULL, outcome TEXT NOT NULL, input_tokens INTEGER NOT NULL,
    output_tokens INTEGER NOT NULL, micros INTEGER NOT NULL, milliseconds INTEGER NOT NULL,
    hidden TEXT NOT NULL, injection REAL NOT NULL
);
"""


def today() -> str:
    return datetime.now(UTC).date().isoformat()


@dataclass(frozen=True)
class Entry:
    team: str
    model: str
    upstream: str
    outcome: str
    input_tokens: int = 0
    output_tokens: int = 0
    micros: int = 0
    milliseconds: int = 0
    hidden: str = ""
    injection: float = 0.0


_FIELDS = tuple(Entry.__dataclass_fields__)


class Ledger:
    def __init__(self, path: str) -> None:
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.executescript(SCHEMA)
        self._lock = threading.Lock()
        self._recent: dict[str, list[float]] = {}

    def allow_request(self, team: str, per_minute: int) -> float:
        """0 when the request may go on, otherwise the seconds to wait."""
        now = time.monotonic()
        with self._lock:
            recent = [t for t in self._recent.get(team, []) if t > now - 60]
            allowed = len(recent) < per_minute
            self._recent[team] = [*recent, now] if allowed else recent
        return 0.0 if allowed else max(0.1, recent[0] + 60 - now)

    def reserve(self, team: str, micros: int, budget: int) -> str | None:
        """Take money from today's budget. Returns the day to settle with, or None."""
        day = today()
        with self._lock:
            self._db.execute("INSERT OR IGNORE INTO spend (team, day) VALUES (?, ?)", (team, day))
            changed = self._db.execute(
                "UPDATE spend SET micros = micros + ? WHERE team = ? AND day = ?"
                " AND micros + ? <= ?",
                (micros, team, day, micros, budget),
            ).rowcount
        return day if changed else None

    def settle(self, team: str, day: str, reserved: int, actual: int) -> None:
        with self._lock:
            self._db.execute(
                "UPDATE spend SET micros = max(0, micros + ?) WHERE team = ? AND day = ?",
                (actual - reserved, team, day),
            )

    def spent(self, team: str) -> int:
        with self._lock:
            row = self._db.execute(
                "SELECT micros FROM spend WHERE team = ? AND day = ?", (team, today())
            ).fetchone()
        return int(row[0]) if row else 0

    def cached(self, key: str) -> str | None:
        with self._lock:
            row = self._db.execute(
                "SELECT reply FROM cache WHERE key = ? AND expires > ?", (key, time.time())
            ).fetchone()
        return str(row[0]) if row else None

    def remember(self, key: str, reply: str, seconds: int) -> None:
        now = time.time()
        with self._lock:
            self._db.execute("DELETE FROM cache WHERE expires <= ?", (now,))
            self._db.execute(
                "INSERT OR REPLACE INTO cache VALUES (?, ?, ?)", (key, reply, now + seconds)
            )

    def record(self, entry: Entry) -> None:
        """Numbers only. Prompts and answers are never written to disk by the audit log."""
        with self._lock:
            self._db.execute(
                f"INSERT INTO audit (at, {', '.join(_FIELDS)}) VALUES (?{', ?' * len(_FIELDS)})",
                (
                    datetime.now(UTC).isoformat(timespec="seconds"),
                    *(getattr(entry, name) for name in _FIELDS),
                ),
            )

    def totals(self) -> list[tuple[str, str, str, int, int, int, int]]:
        with self._lock:
            return self._db.execute(
                "SELECT team, model, outcome, count(*), sum(input_tokens), sum(output_tokens),"
                " sum(micros) FROM audit GROUP BY team, model, outcome ORDER BY 1, 2, 3"
            ).fetchall()
