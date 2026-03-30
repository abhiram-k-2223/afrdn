"""
database.py — SQLite persistence layer for Jatayu.

Tables:
  tasks               — upload metadata + status
  transaction_results — one row per processed transaction (JSON blob)
  audit_records       — agent 5 compliance log entries (JSON blob)
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DB_PATH = Path(__file__).parent / "jatayu.db"


@contextmanager
def get_conn():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    with get_conn() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS tasks (
                task_id      TEXT PRIMARY KEY,
                filename     TEXT NOT NULL,
                status       TEXT NOT NULL DEFAULT 'pending',
                total_rows   INTEGER DEFAULT 0,
                processed    INTEGER DEFAULT 0,
                fraud_count  INTEGER DEFAULT 0,
                created_at   TEXT NOT NULL,
                completed_at TEXT
            );

            CREATE TABLE IF NOT EXISTS transaction_results (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id        TEXT NOT NULL,
                transaction_id TEXT NOT NULL,
                data           TEXT NOT NULL,   -- JSON blob
                FOREIGN KEY(task_id) REFERENCES tasks(task_id)
            );

            CREATE TABLE IF NOT EXISTS audit_records (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id    TEXT NOT NULL,
                record     TEXT NOT NULL,        -- JSON blob
                created_at TEXT NOT NULL,
                FOREIGN KEY(task_id) REFERENCES tasks(task_id)
            );
        """)


# ── Task helpers ──────────────────────────────────────────────────────────────

def create_task(task_id: str, filename: str) -> None:
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO tasks (task_id, filename, status, created_at) VALUES (?, ?, 'pending', ?)",
            (task_id, filename, datetime.now(timezone.utc).isoformat()),
        )


def update_task(task_id: str, **kwargs) -> None:
    """Update any subset of task columns."""
    if not kwargs:
        return
    sets = ", ".join(f"{k} = ?" for k in kwargs)
    vals = list(kwargs.values()) + [task_id]
    with get_conn() as conn:
        conn.execute(f"UPDATE tasks SET {sets} WHERE task_id = ?", vals)


def get_task(task_id: str) -> dict | None:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
    return dict(row) if row else None


def list_tasks() -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM tasks ORDER BY created_at DESC").fetchall()
    return [dict(r) for r in rows]


# ── Transaction result helpers ────────────────────────────────────────────────

def save_transaction(task_id: str, transaction_id: str, data: dict) -> None:
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO transaction_results (task_id, transaction_id, data) VALUES (?, ?, ?)",
            (task_id, transaction_id, json.dumps(data, default=str)),
        )


def get_results(task_id: str) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT data FROM transaction_results WHERE task_id = ? ORDER BY id",
            (task_id,),
        ).fetchall()
    return [json.loads(r["data"]) for r in rows]


# ── Audit record helpers ──────────────────────────────────────────────────────

def save_audit_record(task_id: str, record: dict) -> None:
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO audit_records (task_id, record, created_at) VALUES (?, ?, ?)",
            (task_id, json.dumps(record, default=str), datetime.now(timezone.utc).isoformat()),
        )


def get_audit_records(task_id: str | None = None) -> list[dict]:
    with get_conn() as conn:
        if task_id:
            rows = conn.execute(
                "SELECT record, created_at FROM audit_records WHERE task_id = ? ORDER BY id",
                (task_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT record, created_at FROM audit_records ORDER BY id DESC LIMIT 500"
            ).fetchall()
    return [{"record": json.loads(r["record"]), "created_at": r["created_at"]} for r in rows]
