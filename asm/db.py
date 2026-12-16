"""Conexão e migrations do SQLite canônico."""

from __future__ import annotations

import logging
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

MIGRATION_DIR = Path(__file__).resolve().parent / "migrations"


def utcnow() -> str:
    """Timestamp ISO-8601 em UTC (formato único para todo o banco)."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect(db_path: str | Path, *, read_only: bool = False) -> sqlite3.Connection:
    """Abre o banco com os pragmas corretos.

    WAL + `synchronous=NORMAL` + um único processo escritor é a configuração que faz
    o SQLite aguentar tranquilamente centenas de milhares de observações.
    """
    path = str(db_path)
    if read_only:
        if not Path(path).exists():
            raise FileNotFoundError(f"banco não encontrado: {path}")
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=30.0)
        conn.execute("PRAGMA query_only = ON")
    else:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(path, timeout=60.0)
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 60000")
        conn.execute("PRAGMA temp_store = MEMORY")
    conn.row_factory = sqlite3.Row
    return conn


def applied_migrations(conn: sqlite3.Connection) -> list[str]:
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations ("
        " version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)"
    )
    rows = conn.execute("SELECT version FROM schema_migrations ORDER BY version")
    return [r["version"] for r in rows]


def apply_migrations(
    conn: sqlite3.Connection, logger: logging.Logger | None = None
) -> list[str]:
    """Aplica, em ordem, as migrations ainda não aplicadas. Idempotente."""
    log = logger or logging.getLogger("asm")
    done = set(applied_migrations(conn))
    newly: list[str] = []
    for sql_file in sorted(MIGRATION_DIR.glob("*.sql")):
        version = sql_file.stem
        if version in done:
            continue
        log.debug("aplicando migration %s", version)
        script = sql_file.read_text(encoding="utf-8")
        with conn:  # transação por migration
            conn.executescript(script)
            conn.execute(
                "INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)",
                (version, utcnow()),
            )
        newly.append(version)
    return newly
