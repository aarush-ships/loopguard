from __future__ import annotations

import json
import os
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


_TERMINAL_STATES = frozenset({"completed", "failed", "tripped", "aborted", "interrupted", "error"})


class LoopStore:
    def __init__(self, db_path: str | Path | None = None) -> None:
        if db_path is None:
            resolved = Path.home() / ".loopguard" / "loopguard.db"
            resolved.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            try:
                os.chmod(resolved.parent, 0o700)
            except OSError:
                pass
            target = str(resolved)
        elif str(db_path) == ":memory:":
            target = ":memory:"
        else:
            resolved = Path(db_path).expanduser()
            resolved.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            target = str(resolved)

        if target != ":memory:" and Path(target).is_symlink():
            raise ValueError(f"Refusing to open symlinked database: {target}")

        self._db_path = target
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(target, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_db()
        if target != ":memory:":
            for suffix in ("", "-wal", "-shm"):
                p = Path(f"{target}{suffix}")
                if p.exists() and not p.is_symlink():
                    try:
                        os.chmod(p, 0o600)
                    except OSError:
                        pass

    def _init_db(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    id TEXT PRIMARY KEY,
                    name TEXT,
                    mode TEXT,
                    target TEXT,
                    status TEXT,
                    config_json TEXT,
                    steps INTEGER DEFAULT 0,
                    output_events INTEGER DEFAULT 0,
                    model_requests INTEGER DEFAULT 0,
                    tool_calls INTEGER DEFAULT 0,
                    tokens_in INTEGER DEFAULT 0,
                    tokens_out INTEGER DEFAULT 0,
                    cost_usd REAL DEFAULT 0.0,
                    estimated_cost_usd REAL DEFAULT 0.0,
                    actual_cost_usd REAL DEFAULT 0.0,
                    started_at TEXT,
                    ended_at TEXT,
                    summary TEXT
                );
                """
            )
            existing_cols = {
                row["name"] for row in cur.execute("PRAGMA table_info(sessions);").fetchall()
            }
            for col_name, col_def in (
                ("output_events", "INTEGER DEFAULT 0"),
                ("model_requests", "INTEGER DEFAULT 0"),
                ("tool_calls", "INTEGER DEFAULT 0"),
                ("estimated_cost_usd", "REAL DEFAULT 0.0"),
                ("actual_cost_usd", "REAL DEFAULT 0.0"),
            ):
                if col_name not in existing_cols:
                    cur.execute(f"ALTER TABLE sessions ADD COLUMN {col_name} {col_def};")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
                    kind TEXT,
                    fingerprint TEXT,
                    tokens_in INTEGER,
                    tokens_out INTEGER,
                    cost_usd REAL,
                    detail TEXT,
                    created_at TEXT
                );
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS trips (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
                    reason TEXT,
                    detail TEXT,
                    saved_est_usd REAL,
                    created_at TEXT
                );
                """
            )
            cur.execute("CREATE INDEX IF NOT EXISTS idx_events_session_id ON events(session_id);")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_trips_session_id ON trips(session_id);")
            self._conn.commit()

    def create_session(
        self,
        name: str,
        mode: str,
        command_or_target: str,
        config_dict: dict[str, Any],
    ) -> str:
        session_id = uuid.uuid4().hex[:12]
        now = _utc_now()
        config_json = json.dumps(config_dict, sort_keys=True)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO sessions (
                    id, name, mode, target, status, config_json,
                    steps, output_events, model_requests, tool_calls,
                    tokens_in, tokens_out, cost_usd, estimated_cost_usd, actual_cost_usd,
                    started_at, ended_at, summary
                ) VALUES (?, ?, ?, ?, ?, ?, 0, 0, 0, 0, 0, 0, 0.0, 0.0, 0.0, ?, NULL, '');
                """,
                (session_id, name, mode, command_or_target, "active", config_json, now),
            )
            self._conn.commit()
        return session_id

    def request_abort(self, session_id: str) -> str:
        with self._lock:
            row = self._conn.execute(
                "SELECT status FROM sessions WHERE id = ?;",
                (session_id,),
            ).fetchone()
            if row is None:
                return "not_found"
            cur_status = str(row["status"])
            if cur_status in _TERMINAL_STATES:
                return cur_status
            self._conn.execute(
                "UPDATE sessions SET status = 'abort_requested' WHERE id = ? AND status IN ('active', 'abort_requested');",
                (session_id,),
            )
            self._conn.commit()
            return "abort_requested"

    def set_session_status(self, session_id: str, status: str, summary: str = "") -> None:
        now = _utc_now()
        is_terminal = status in _TERMINAL_STATES or status == "termination_failed"
        with self._lock:
            if is_terminal:
                self._conn.execute(
                    "UPDATE sessions SET status = ?, ended_at = COALESCE(ended_at, ?), summary = ? WHERE id = ?;",
                    (status, now, summary, session_id),
                )
            else:
                self._conn.execute(
                    "UPDATE sessions SET status = ?, summary = ? WHERE id = ?;",
                    (status, summary, session_id),
                )
            self._conn.commit()

    def end_session(
        self,
        session_id: str,
        status: str = "completed",
        summary: str = "",
    ) -> None:
        self.set_session_status(session_id, status=status, summary=summary)

    def record_event(
        self,
        session_id: str,
        kind: str,
        fingerprint: str,
        tokens_in: int = 0,
        tokens_out: int = 0,
        cost_usd: float = 0.0,
        detail: str = "",
        is_actual_cost: bool = False,
    ) -> int:
        now = _utc_now()
        k = kind.strip().lower()
        out_inc = 1 if k in ("output", "command", "error") else 0
        req_inc = 1 if k in ("llm_request", "llm_response", "http_request") else 0
        tool_inc = 1 if k == "tool" else 0
        est_inc = 0.0 if is_actual_cost else cost_usd
        act_inc = cost_usd if is_actual_cost else 0.0

        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO events (
                    session_id, kind, fingerprint, tokens_in, tokens_out,
                    cost_usd, detail, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (session_id, kind, fingerprint, tokens_in, tokens_out, cost_usd, detail, now),
            )
            self._conn.execute(
                """
                UPDATE sessions
                SET steps = steps + 1,
                    output_events = output_events + ?,
                    model_requests = model_requests + ?,
                    tool_calls = tool_calls + ?,
                    tokens_in = tokens_in + ?,
                    tokens_out = tokens_out + ?,
                    cost_usd = cost_usd + ?,
                    estimated_cost_usd = estimated_cost_usd + ?,
                    actual_cost_usd = actual_cost_usd + ?
                WHERE id = ?;
                """,
                (out_inc, req_inc, tool_inc, tokens_in, tokens_out, cost_usd, est_inc, act_inc, session_id),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def record_trip(
        self,
        session_id: str,
        reason: str,
        detail: str,
        saved_est_usd: float = 0.0,
    ) -> int:
        now = _utc_now()
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO trips (
                    session_id, reason, detail, saved_est_usd, created_at
                ) VALUES (?, ?, ?, ?, ?);
                """,
                (session_id, reason, detail, saved_est_usd, now),
            )
            self._conn.execute(
                """
                UPDATE sessions
                SET status = 'tripped',
                    ended_at = COALESCE(ended_at, ?)
                WHERE id = ?;
                """,
                (now, session_id),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def get_session(self, session_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM sessions WHERE id = ?;",
                (session_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_sessions(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM sessions ORDER BY started_at DESC, rowid DESC LIMIT ?;",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def list_trips(
        self,
        session_id: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        with self._lock:
            if session_id is not None:
                rows = self._conn.execute(
                    "SELECT * FROM trips WHERE session_id = ? ORDER BY id DESC LIMIT ?;",
                    (session_id, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM trips ORDER BY id DESC LIMIT ?;",
                    (limit,),
                ).fetchall()
        return [dict(r) for r in rows]

    def get_overview(self) -> dict[str, Any]:
        with self._lock:
            sess_row = self._conn.execute(
                """
                SELECT
                    COUNT(*) AS total_sessions,
                    SUM(CASE WHEN status IN ('active', 'abort_requested', 'terminating') THEN 1 ELSE 0 END) AS active_sessions,
                    SUM(CASE WHEN status = 'tripped' THEN 1 ELSE 0 END) AS tripped_sessions,
                    COALESCE(SUM(tokens_in + tokens_out), 0) AS total_tokens,
                    COALESCE(SUM(cost_usd), 0.0) AS total_cost_usd,
                    COALESCE(SUM(model_requests), 0) AS total_model_requests,
                    COALESCE(SUM(tool_calls), 0) AS total_tool_calls,
                    COALESCE(SUM(output_events), 0) AS total_output_events
                FROM sessions;
                """
            ).fetchone()
            trip_row = self._conn.execute(
                """
                SELECT
                    COUNT(*) AS total_trips,
                    COALESCE(SUM(saved_est_usd), 0.0) AS total_saved_est_usd
                FROM trips;
                """
            ).fetchone()
            reason_rows = self._conn.execute(
                """
                SELECT reason, COUNT(*) AS count
                FROM trips
                GROUP BY reason;
                """
            ).fetchall()

        trips_by_reason = {str(r["reason"]): int(r["count"]) for r in reason_rows}
        return {
            "total_sessions": int(sess_row["total_sessions"] or 0),
            "active_sessions": int(sess_row["active_sessions"] or 0),
            "tripped_sessions": int(sess_row["tripped_sessions"] or 0),
            "total_tokens": int(sess_row["total_tokens"] or 0),
            "total_cost_usd": round(float(sess_row["total_cost_usd"] or 0.0), 6),
            "total_model_requests": int(sess_row["total_model_requests"] or 0),
            "total_tool_calls": int(sess_row["total_tool_calls"] or 0),
            "total_output_events": int(sess_row["total_output_events"] or 0),
            "total_saved_est_usd": round(float(trip_row["total_saved_est_usd"] or 0.0), 6),
            "total_trips": int(trip_row["total_trips"] or 0),
            "trips_by_reason": trips_by_reason,
        }

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> LoopStore:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()
