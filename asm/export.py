"""Exportação de uma rodada para um SQLite autocontido.

Atende ao requisito original de "um banco por rodada" **sem** abrir mão do banco
canônico: o export é uma view materializada, gerada sob demanda a partir de uma
fonte única de verdade.
"""

from __future__ import annotations

import socket
import sqlite3
from pathlib import Path

from .db import utcnow
from .store import Store

EXPORT_SCHEMA = """
CREATE TABLE meta (chave TEXT PRIMARY KEY, valor TEXT);
CREATE TABLE entities (
    entity_key TEXT PRIMARY KEY, entity_type TEXT, label TEXT, root_domain TEXT,
    first_seen_run INTEGER, last_seen_run INTEGER, first_seen_at TEXT, last_seen_at TEXT,
    exclusion_reason TEXT, tags_json TEXT
);
-- Estas tabelas espelham o banco canônico o suficiente para o pacote ser IMPORTÁVEL em
-- outra instalação (`asm import`), com proveniência e origem/derivação preservadas.
CREATE TABLE observations (
    run_id INTEGER, entity_key TEXT, attribute TEXT, value TEXT, tool_run_id INTEGER,
    observed_at TEXT, origin TEXT, derivation TEXT
);
CREATE TABLE attributes_vigentes (
    entity_key TEXT, attribute TEXT, value TEXT,
    first_seen_run INTEGER, last_seen_run INTEGER, first_seen_at TEXT, last_seen_at TEXT,
    valid_from_run INTEGER, valid_to_run INTEGER, times_seen INTEGER,
    origin TEXT, derivation TEXT
);
CREATE TABLE tool_runs (
    id INTEGER, step TEXT, tool TEXT, tool_version TEXT, argv_json TEXT, tier INTEGER,
    input_count INTEGER, input_sha256 TEXT, exit_code INTEGER, status TEXT, error TEXT,
    started_at TEXT, finished_at TEXT, duration_ms INTEGER, stdout_path TEXT,
    stdout_sha256 TEXT, stdout_bytes INTEGER, stdout_lines INTEGER, stderr_path TEXT
);
CREATE TABLE wildcard_zones (
    domain TEXT, ips_json TEXT, cnames_json TEXT, sample_labels_json TEXT,
    resolved_count INTEGER, probed_count INTEGER, detected_at TEXT
);
"""


def export_run(store: Store, run_id: int, out_path: str | Path) -> Path:
    """Cria um banco somente-leitura com o estado da rodada `run_id`."""
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists():
        out.unlink()

    run = store.get_run(run_id)
    conn = sqlite3.connect(out)
    try:
        conn.executescript(EXPORT_SCHEMA)
        conn.execute("ATTACH DATABASE ? AS src", (str(store.db_path),))
        conn.execute(
            "INSERT INTO entities SELECT entity_key, entity_type, label, root_domain, "
            "first_seen_run, last_seen_run, first_seen_at, last_seen_at, exclusion_reason, "
            "tags_json FROM src.entities "
            "WHERE first_seen_run <= ? AND last_seen_run >= ?",
            (run_id, run_id),
        )
        conn.execute(
            "INSERT INTO observations SELECT run_id, entity_key, attribute, value, "
            "tool_run_id, observed_at, origin, derivation "
            "FROM src.run_observations WHERE run_id = ?",
            (run_id,),
        )
        conn.execute(
            "INSERT INTO attributes_vigentes SELECT entity_key, attribute, value, "
            "first_seen_run, last_seen_run, first_seen_at, last_seen_at, "
            "valid_from_run, valid_to_run, times_seen, origin, derivation "
            "FROM src.attribute_history "
            "WHERE valid_from_run <= ? AND (valid_to_run IS NULL OR valid_to_run > ?)",
            (run_id, run_id),
        )
        conn.execute(
            "INSERT INTO tool_runs SELECT id, step, tool, tool_version, argv_json, tier, "
            "input_count, input_sha256, exit_code, status, error, started_at, finished_at, "
            "duration_ms, stdout_path, stdout_sha256, stdout_bytes, stdout_lines, stderr_path "
            "FROM src.tool_runs WHERE run_id = ?",
            (run_id,),
        )
        conn.execute(
            "INSERT INTO wildcard_zones SELECT domain, ips_json, cnames_json, "
            "sample_labels_json, resolved_count, probed_count, detected_at "
            "FROM src.wildcard_zones WHERE run_id = ?",
            (run_id,),
        )
        meta = {
            "run_id": str(run_id),
            "scope_name": run["scope_name"],
            "authorization_ref": run["authorization_ref"] or "",
            "tier_max": str(run["tier_max"]),
            "status": run["status"],
            "started_at": run["started_at"],
            "finished_at": run["finished_at"] or "",
            "config_hash": run["config_hash"] or "",
            "scope_definition_json": run["definition_json"] or "{}",
            "exported_at": utcnow(),
            "coletado_em_host": socket.gethostname(),
            "fonte": "asm export (banco canônico)",
        }
        conn.executemany(
            "INSERT INTO meta(chave, valor) VALUES (?,?)", sorted(meta.items())
        )
        conn.executescript(
            "CREATE INDEX ix_exp_ent ON entities(entity_key);"
            "CREATE INDEX ix_exp_obs ON observations(entity_key, attribute);"
            "CREATE INDEX ix_exp_attr ON attributes_vigentes(entity_key);"
        )
        conn.commit()
    finally:
        conn.close()
    return out
