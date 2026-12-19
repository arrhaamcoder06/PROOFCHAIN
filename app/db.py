"""SQLite database connection, schema initialization, and query helpers."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from flask import Flask, current_app, g, has_request_context, request

from .d1 import D1Connection


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS issuers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    display_name TEXT NOT NULL,
    organization TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS certificates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chain_index INTEGER NOT NULL UNIQUE,
    certificate_id TEXT NOT NULL UNIQUE,
    recipient_name TEXT NOT NULL,
    course_title TEXT NOT NULL,
    issuing_org TEXT NOT NULL,
    issue_date TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    issuer_username TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    record_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS revocations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    certificate_id TEXT NOT NULL UNIQUE,
    revoked_by TEXT NOT NULL,
    reason TEXT NOT NULL,
    revoked_at TEXT NOT NULL,
    FOREIGN KEY (certificate_id) REFERENCES certificates (certificate_id)
);

CREATE INDEX IF NOT EXISTS idx_certificates_chain_index
    ON certificates (chain_index);
CREATE INDEX IF NOT EXISTS idx_certificates_certificate_id
    ON certificates (certificate_id);
"""


def get_db() -> Any:
    """Return a per-request database connection (Cloudflare D1 or local SQLite)."""
    if "db" not in g:
        if has_request_context():
            workers_env = request.environ.get("workers.env")
            d1_binding = getattr(workers_env, "DB", None) if workers_env is not None else None
            if d1_binding is not None:
                g.db = D1Connection(d1_binding)
                return g.db

        db_path = Path(current_app.config["DATABASE"])
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        g.db = conn
    return g.db


def close_db(_error: BaseException | None = None) -> None:
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db(app: Flask) -> None:
    """Ensure the database schema exists."""
    db_path = Path(app.config["DATABASE"])
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(str(db_path)) as conn:
        conn.executescript(SCHEMA_SQL)
        conn.commit()


def row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    return dict(row)


def count_issuers(conn: sqlite3.Connection) -> int:
    return int(conn.execute("SELECT COUNT(*) FROM issuers").fetchone()[0])


def fetch_all_certificates(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM certificates ORDER BY chain_index ASC"
    ).fetchall()
    return [dict(r) for r in rows]


def fetch_certificate_by_id(
    conn: sqlite3.Connection, certificate_id: str
) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT * FROM certificates WHERE UPPER(certificate_id) = UPPER(?)",
        (certificate_id.strip(),),
    ).fetchone()
    return row_to_dict(row)


def fetch_previous_record(
    conn: sqlite3.Connection, chain_index: int
) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT * FROM certificates WHERE chain_index = ?",
        (chain_index - 1,),
    ).fetchone()
    return row_to_dict(row)


def fetch_revocation(
    conn: sqlite3.Connection, certificate_id: str
) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT * FROM revocations WHERE UPPER(certificate_id) = UPPER(?)",
        (certificate_id.strip(),),
    ).fetchone()
    return row_to_dict(row)


def fetch_revocation_map(conn: sqlite3.Connection) -> dict[str, dict[str, Any]]:
    rows = conn.execute("SELECT * FROM revocations").fetchall()
    return {r["certificate_id"].upper(): dict(r) for r in rows}
