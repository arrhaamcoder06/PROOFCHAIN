"""Cloudflare D1 adapter presenting a sqlite3-compatible synchronous interface.

In Cloudflare Python Workers (via `workers.wsgi`), Flask runs synchronously inside
an async `fetch()` handler with Pyodide JSPI stack switching enabled. This
module bridges D1's async JS binding (`env.DB.prepare(...).bind(...).all()`)
to the synchronous `conn.execute(...).fetchone()/fetchall()` interface used by
ProofChain's `app/db.py` and `app/routes.py`.
"""

from __future__ import annotations

from typing import Any, Iterable


def _to_python_value(val: Any) -> Any:
    """Convert JS/Pyodide proxy values (including null/undefined) to Python."""
    if val is None:
        return None
    if hasattr(val, "to_py"):
        return val.to_py()
    return val


def _row_to_dict(js_row: Any) -> dict[str, Any]:
    if js_row is None:
        return {}
    if isinstance(js_row, dict):
        return {k: _to_python_value(v) for k, v in js_row.items()}
    if hasattr(js_row, "to_py"):
        converted = js_row.to_py()
        if isinstance(converted, dict):
            return converted
    # Fallback for JsProxy objects without dict conversion
    return dict(js_row)


class D1Row(dict):
    """Dict subclass supporting both `row['col']` and `row[0]` access."""

    def __init__(self, mapping: dict[str, Any]) -> None:
        super().__init__(mapping)
        self._values = list(mapping.values())

    def __getitem__(self, key: str | int) -> Any:
        if isinstance(key, int):
            return self._values[key]
        return super().__getitem__(key)


class D1Cursor:
    """Minimal cursor wrapper holding rows returned by a D1 query."""

    def __init__(self, rows: list[D1Row]) -> None:
        self._rows = rows
        self._idx = 0

    def fetchone(self) -> D1Row | None:
        if self._idx >= len(self._rows):
            return None
        row = self._rows[self._idx]
        self._idx += 1
        return row

    def fetchall(self) -> list[D1Row]:
        remaining = self._rows[self._idx :]
        self._idx = len(self._rows)
        return remaining


class D1Connection:
    """Synchronous-looking connection wrapper around a Cloudflare D1 binding."""

    def __init__(self, db_binding: Any, run_sync_fn: Any | None = None) -> None:
        self._db = db_binding
        if run_sync_fn is None:
            from pyodide.ffi import run_sync

            self._run_sync = run_sync
        else:
            self._run_sync = run_sync_fn

    def execute(self, sql: str, params: Iterable[Any] = ()) -> D1Cursor:
        stripped = sql.strip().upper()
        # D1 executes each statement in auto-commit mode and rejects SQL
        # transaction control statements like BEGIN IMMEDIATE / COMMIT / PRAGMA.
        if (
            stripped.startswith("BEGIN")
            or stripped in {"COMMIT", "ROLLBACK"}
            or stripped.startswith("PRAGMA")
        ):
            return D1Cursor([])

        stmt = self._db.prepare(sql)
        param_tuple = tuple(params)
        if param_tuple:
            stmt = stmt.bind(*param_tuple)

        # Use .all() for SELECT/RETURNING queries, .run() for mutations.
        if stripped.startswith("SELECT") or "RETURNING" in stripped:
            res = self._run_sync(stmt.all())
            raw_results = getattr(res, "results", None)
            if raw_results is None and isinstance(res, dict):
                raw_results = res.get("results", [])
            rows = [D1Row(_row_to_dict(r)) for r in (raw_results or [])]
            return D1Cursor(rows)

        self._run_sync(stmt.run())
        return D1Cursor([])

    def commit(self) -> None:
        # D1 statements commit automatically.
        return None

    def rollback(self) -> None:
        # D1 statements are atomic per query.
        return None

    def close(self) -> None:
        return None
