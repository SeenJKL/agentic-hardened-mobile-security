# pipeline/trace_db.py
# SQLite store for sequential/raw data: Frida traces, crash reports,
# Burp captures, fuzzing results. Not for graph data — that lives in Neo4j.
#
# Usage:
#   from pipeline.trace_db import TraceDB
#   tdb = TraceDB()
#   tdb.log_frida_event(app_id, "crypto", {"api": "AES", "key": "..."})
#   events = tdb.get_frida_events(app_id, hook_type="crypto")

from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from pathlib import Path

import sys, os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from config.settings import pipeline_cfg


class TraceDB:
    """SQLite wrapper for raw time-series analysis data."""

    def __init__(self, db_path: str | None = None):
        path = db_path or pipeline_cfg.sqlite_path
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_tables()

    def _init_tables(self):
        self._conn.executescript(
            """
            -- Frida runtime hook events
            CREATE TABLE IF NOT EXISTS frida_events (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                app_id      TEXT NOT NULL,
                hook_type   TEXT NOT NULL,  -- crypto|network|file|ipc|log
                api_name    TEXT,
                payload     TEXT,           -- JSON blob
                obfuscated  INTEGER DEFAULT 0,
                obfusc_tech TEXT DEFAULT 'none',
                ts          TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_frida_app ON frida_events(app_id);
            CREATE INDEX IF NOT EXISTS idx_frida_type ON frida_events(hook_type);

            -- Crash reports from fuzzing
            CREATE TABLE IF NOT EXISTS crash_reports (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                app_id       TEXT NOT NULL,
                fuzzer       TEXT NOT NULL,  -- drozer|afl|boofuzz|libfuzzer
                crash_type   TEXT,           -- SIGSEGV|ANR|exception|...
                input_seed   TEXT,
                stack_trace  TEXT,
                obfuscated   INTEGER DEFAULT 0,
                obfusc_tech  TEXT DEFAULT 'none',
                ts           TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_crash_app ON crash_reports(app_id);

            -- Network captures (Burp / mitmproxy)
            CREATE TABLE IF NOT EXISTS network_captures (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                app_id      TEXT NOT NULL,
                method      TEXT,   -- GET|POST|...
                url         TEXT,
                request     TEXT,   -- truncated request headers+body
                response    TEXT,   -- truncated response
                status_code INTEGER,
                obfuscated  INTEGER DEFAULT 0,
                ts          TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_net_app ON network_captures(app_id);

            -- Tool run metadata (MobSF, Semgrep, etc.)
            CREATE TABLE IF NOT EXISTS tool_runs (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                app_id      TEXT NOT NULL,
                tool_name   TEXT NOT NULL,
                exit_code   INTEGER,
                output_path TEXT,
                duration_s  REAL,
                obfuscated  INTEGER DEFAULT 0,
                obfusc_tech TEXT DEFAULT 'none',
                ts          TEXT NOT NULL
            );
        """
        )
        self._conn.commit()

    # ── Frida events ─────────────────────────────────────────────────────

    def log_frida_event(
        self,
        app_id: str,
        hook_type: str,
        payload: dict,
        api_name: str = "",
        obfuscated: bool = False,
        obfusc_tech: str = "none",
    ) -> None:
        self._conn.execute(
            """
            INSERT INTO frida_events
            (app_id, hook_type, api_name, payload, obfuscated, obfusc_tech, ts)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
            (
                app_id,
                hook_type,
                api_name,
                json.dumps(payload),
                int(obfuscated),
                obfusc_tech,
                datetime.utcnow().isoformat(),
            ),
        )
        self._conn.commit()

    def get_frida_events(self, app_id: str, hook_type: str | None = None) -> list[dict]:
        q = "SELECT * FROM frida_events WHERE app_id = ?"
        params: list = [app_id]
        if hook_type:
            q += " AND hook_type = ?"
            params.append(hook_type)
        q += " ORDER BY ts"
        rows = self._conn.execute(q, params).fetchall()
        return [dict(r) for r in rows]

    # ── Crash reports ─────────────────────────────────────────────────────

    def log_crash(
        self,
        app_id: str,
        fuzzer: str,
        crash_type: str,
        input_seed: str,
        stack_trace: str,
        obfuscated: bool = False,
        obfusc_tech: str = "none",
    ) -> int:
        cur = self._conn.execute(
            """
            INSERT INTO crash_reports
            (app_id, fuzzer, crash_type, input_seed, stack_trace,
             obfuscated, obfusc_tech, ts)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
            (
                app_id,
                fuzzer,
                crash_type,
                input_seed,
                stack_trace,
                int(obfuscated),
                obfusc_tech,
                datetime.utcnow().isoformat(),
            ),
        )
        self._conn.commit()
        return cur.lastrowid  # type: ignore

    def get_crashes(self, app_id: str, fuzzer: str | None = None) -> list[dict]:
        q = "SELECT * FROM crash_reports WHERE app_id = ?"
        params: list = [app_id]
        if fuzzer:
            q += " AND fuzzer = ?"
            params.append(fuzzer)
        rows = self._conn.execute(q, params).fetchall()
        return [dict(r) for r in rows]

    # ── Network captures ──────────────────────────────────────────────────

    def log_capture(
        self,
        app_id: str,
        method: str,
        url: str,
        request: str,
        response: str,
        status_code: int,
        obfuscated: bool = False,
    ) -> None:
        self._conn.execute(
            """
            INSERT INTO network_captures
            (app_id, method, url, request, response, status_code,
             obfuscated, ts)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
            (
                app_id,
                method,
                url,
                request[:4096],
                response[:4096],
                status_code,
                int(obfuscated),
                datetime.utcnow().isoformat(),
            ),
        )
        self._conn.commit()

    # ── Tool runs ─────────────────────────────────────────────────────────

    def log_tool_run(
        self,
        app_id: str,
        tool_name: str,
        exit_code: int,
        output_path: str,
        duration_s: float,
        obfuscated: bool = False,
        obfusc_tech: str = "none",
    ) -> None:
        self._conn.execute(
            """
            INSERT INTO tool_runs
            (app_id, tool_name, exit_code, output_path, duration_s,
             obfuscated, obfusc_tech, ts)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
            (
                app_id,
                tool_name,
                exit_code,
                output_path,
                duration_s,
                int(obfuscated),
                obfusc_tech,
                datetime.utcnow().isoformat(),
            ),
        )
        self._conn.commit()

    def stats(self) -> dict[str, int]:
        tables = ["frida_events", "crash_reports", "network_captures", "tool_runs"]
        return {
            t: self._conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
            for t in tables
        }

    def close(self):
        self._conn.close()
