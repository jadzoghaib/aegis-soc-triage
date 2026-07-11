import json
import os
import sqlite3
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DB_PATH = ROOT / "data" / "aegis.db"
SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"

_lock = threading.Lock()
_conn: sqlite3.Connection | None = None


def get_conn() -> sqlite3.Connection:
    global _conn
    if _conn is None:
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        _conn = sqlite3.connect(DB_PATH, check_same_thread=False)
        _conn.row_factory = sqlite3.Row
        _conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
        _seed_assets(_conn)
    return _conn


def query(sql: str, params: tuple = ()) -> list[dict]:
    with _lock:
        rows = get_conn().execute(sql, params).fetchall()
    return [dict(r) for r in rows]


def query_one(sql: str, params: tuple = ()) -> dict | None:
    rows = query(sql, params)
    return rows[0] if rows else None


def execute(sql: str, params: tuple = ()) -> int:
    """Run a write statement; returns lastrowid."""
    with _lock:
        conn = get_conn()
        cur = conn.execute(sql, params)
        conn.commit()
        return cur.lastrowid


def log_event(kind: str, object_type: str, object_id: int | None, actor: str,
              detail: dict | None = None, workflow: str | None = None,
              execution_id: str | None = None) -> int:
    return execute(
        "INSERT INTO events (kind, object_type, object_id, actor, detail, workflow, execution_id) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (kind, object_type, object_id, actor,
         json.dumps(detail, ensure_ascii=False) if detail else None,
         workflow, execution_id),
    )


def _seed_assets(conn: sqlite3.Connection) -> None:
    if conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0] > 0:
        return
    seed_path = ROOT / "data" / "assets_seed.json"
    assets = json.loads(seed_path.read_text(encoding="utf-8"))
    conn.executemany(
        "INSERT INTO assets (identifier, kind, zone, criticality, owner) VALUES (?, ?, ?, ?, ?)",
        [(a["identifier"], a["kind"], a["zone"], a["criticality"], a.get("owner")) for a in assets],
    )
    conn.commit()


def next_key(prefix: str, table: str, column: str) -> str:
    """Human-readable sequential keys: INC-2026-0001, TKT-2026-0001."""
    from datetime import date
    year = date.today().year
    with _lock:
        n = get_conn().execute(
            f"SELECT COUNT(*) FROM {table} WHERE {column} LIKE ?", (f"{prefix}-{year}-%",)
        ).fetchone()[0]
    return f"{prefix}-{year}-{n + 1:04d}"
