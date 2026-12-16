"""Importa uma rodada coletada em OUTRO lugar para o banco canônico local.

Caso de uso real: a coleta boa (DNS estável, egress corporativo, IP que o WAF reconhece) é
feita na rede da empresa; a análise, o histórico e o diff ficam aqui. O transporte é o
SQLite autocontido de `asm export` (+ a pasta de evidência bruta, opcional).

Três garantias:

1. **Idempotente**: a chave é o sha256 do arquivo; importar o mesmo pacote duas vezes vira
   no-op em vez de rodada duplicada.
2. **Proveniência preservada**: `tool_runs` (argv, versão, exit code, duração, sha256 do
   output bruto) entra junto; se a pasta de evidência vier, os caminhos são reescritos para
   a cópia local (o arquivo bruto deixa de ser uma promessa e passa a existir).
3. **Histórico coerente**: entidades entram com a vida local = esta rodada e, no fim,
   `recompute_entity_lifetimes()` + `rebuild_history()` recalculam tudo a partir de
   `run_observations` (que é a verdade). Nada de id de rodada estrangeiro no banco.
"""

from __future__ import annotations

import hashlib
import json
import logging
import shutil
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path

from .db import utcnow
from .scope import Scope
from .store import Store

log = logging.getLogger("asm")

EXPORT_META_KEYS = (
    "run_id",
    "scope_name",
    "authorization_ref",
    "tier_max",
    "status",
    "started_at",
    "finished_at",
    "config_hash",
    "scope_definition_json",
    "exported_at",
    "coletado_em_host",
)


@dataclass
class ImportStats:
    run_id: int | None = None
    scope_name: str = ""
    authorization_ref: str = ""
    tool_runs: int = 0
    entities: int = 0
    observations: int = 0
    wildcard_zones: int = 0
    evidence_files: int = 0
    source_run_id: str = ""
    import_key: str = ""
    skipped: bool = False
    reason: str = ""
    warnings: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "run_id": self.run_id,
            "scope_name": self.scope_name,
            "authorization_ref": self.authorization_ref,
            "tool_runs": self.tool_runs,
            "entities": self.entities,
            "observations": self.observations,
            "wildcard_zones": self.wildcard_zones,
            "evidence_files": self.evidence_files,
            "source_run_id": self.source_run_id,
            "import_key": self.import_key,
            "skipped": self.skipped,
            "reason": self.reason,
            "warnings": self.warnings,
        }


def _export_key(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()[:16]


def import_run(
    store: Store,
    exported_path: str | Path,
    *,
    evidence_dir: str | Path | None = None,
    dry_run: bool = False,
    logger: logging.Logger | None = None,
) -> ImportStats:
    log_ = logger or log
    path = Path(exported_path)
    if not path.exists():
        raise FileNotFoundError(f"pacote de rodada não encontrado: {path}")

    stats = ImportStats(import_key=_export_key(path))
    source = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    source.row_factory = sqlite3.Row
    try:
        try:
            meta = {
                row["chave"]: row["valor"]
                for row in source.execute("SELECT chave, valor FROM meta")
            }
        except sqlite3.Error as exc:
            raise ValueError(
                f"pacote inválido: não parece um export do asm ({type(exc).__name__}: {exc}). "
                "Gere com `asm export --run N`."
            ) from exc
        missing = [key for key in EXPORT_META_KEYS if key not in meta]
        if missing:
            raise ValueError(
                f"pacote inválido: meta sem {', '.join(missing)} "
                "(gere com `asm export --run N`)"
            )
        stats.source_run_id = meta["run_id"]
        stats.scope_name = meta["scope_name"]
        stats.authorization_ref = meta["authorization_ref"]

        existing = store.conn.execute(
            "SELECT id FROM runs WHERE import_key = ?", (stats.import_key,)
        ).fetchone()
        if existing:
            stats.skipped = True
            stats.run_id = existing["id"]
            stats.reason = f"já importado como rodada {existing['id']} (mesmo arquivo)"
            log_.info("import ignorado: %s", stats.reason)
            return stats

        try:
            scope = Scope.from_dict(json.loads(meta["scope_definition_json"] or "{}"))
        except (ValueError, TypeError) as exc:
            raise ValueError(f"escopo do pacote inválido: {exc}") from exc

        if dry_run:
            stats.tool_runs = source.execute("SELECT COUNT(*) c FROM tool_runs").fetchone()["c"]
            stats.entities = source.execute("SELECT COUNT(*) c FROM entities").fetchone()["c"]
            stats.observations = source.execute("SELECT COUNT(*) c FROM observations").fetchone()["c"]
            stats.reason = "dry-run: nada foi gravado"
            return stats

        # 1) escopo + rodada (snapshot do escopo vem do pacote: auditoria preservada)
        scope_id = store.ensure_scope(scope)
        cur = store.conn.execute(
            "INSERT INTO runs(scope_id, status, tier_max, started_at, finished_at, "
            "config_hash, notes, authorization_ref, scope_snapshot_json, scope_hash, "
            "import_key, source_host) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                scope_id,
                meta["status"] or "done",
                int(meta["tier_max"] or 1),
                meta["started_at"] or utcnow(),
                meta["finished_at"] or None,
                meta["config_hash"] or None,
                f"importada de pacote (rodada origem {stats.source_run_id}, "
                f"exportada em {meta.get('exported_at', '?')})",
                meta["authorization_ref"],
                meta["scope_definition_json"],
                hashlib.sha256((meta["scope_definition_json"] or "").encode()).hexdigest()[:16],
                stats.import_key,
                meta.get("coletado_em_host") or "host desconhecido",
            ),
        )
        run_id = int(cur.lastrowid)
        stats.run_id = run_id
        log_.info(
            "importando rodada origem %s como rodada local %d (escopo '%s')",
            stats.source_run_id,
            run_id,
            scope.name,
        )

        # 2) evidência bruta (opcional): copia e reescreve os caminhos
        local_evidence: dict[str, str] = {}
        if evidence_dir:
            src_dir = Path(evidence_dir)
            if not src_dir.is_dir():
                stats.warnings.append(f"pasta de evidência não encontrada: {src_dir}")
            else:
                dest_dir = (Path(store.db_path).parent) / "runs" / f"run-{run_id:04d}"
                dest_dir.mkdir(parents=True, exist_ok=True)
                for item in sorted(src_dir.iterdir()):
                    if not item.is_file():
                        continue
                    target = dest_dir / item.name
                    shutil.copy2(item, target)
                    local_evidence[str(item)] = str(target)
                    stats.evidence_files += 1
                log_.info("%d arquivo(s) de evidência copiados para %s", stats.evidence_files, dest_dir)

        def rewrite(value: str | None) -> str | None:
            """Aponta para a cópia local quando ela existe; senão mantém o original."""
            if not value:
                return None
            return local_evidence.get(str(value), str(value))

        # 3) proveniência
        tool_map: dict[int, int] = {}
        for row in source.execute("SELECT * FROM tool_runs ORDER BY id"):
            cur = store.conn.execute(
                "INSERT INTO tool_runs(run_id, step, tool, tool_version, argv_json, tier, "
                "input_count, input_sha256, exit_code, status, error, started_at, finished_at, "
                "duration_ms, stdout_path, stdout_sha256, stdout_bytes, stdout_lines, stderr_path) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    run_id, row["step"], row["tool"], row["tool_version"], row["argv_json"],
                    row["tier"], row["input_count"], row["input_sha256"], row["exit_code"],
                    row["status"], row["error"], row["started_at"], row["finished_at"],
                    row["duration_ms"], rewrite(row["stdout_path"]), row["stdout_sha256"],
                    row["stdout_bytes"], row["stdout_lines"], rewrite(row["stderr_path"]),
                ),
            )
            tool_map[int(row["id"])] = int(cur.lastrowid)
            stats.tool_runs += 1

        # 4) entidades (vida local = esta rodada; recalculada no fim)
        now = utcnow()
        for row in source.execute("SELECT * FROM entities"):
            store.conn.execute(
                "INSERT INTO entities(entity_key, entity_type, label, root_domain, "
                "first_seen_run, last_seen_run, first_seen_at, last_seen_at, "
                "exclusion_reason, tags_json) VALUES (?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(entity_key) DO UPDATE SET "
                "  last_seen_run = MAX(entities.last_seen_run, excluded.last_seen_run), "
                "  last_seen_at = excluded.last_seen_at, "
                "  root_domain = COALESCE(entities.root_domain, excluded.root_domain), "
                "  exclusion_reason = COALESCE(excluded.exclusion_reason, entities.exclusion_reason)",
                (
                    row["entity_key"], row["entity_type"], row["label"], row["root_domain"],
                    run_id, run_id, row["first_seen_at"] or now, row["last_seen_at"] or now,
                    row["exclusion_reason"], row["tags_json"],
                ),
            )
            stats.entities += 1

        # 5) observações (preservando origin/derivation)
        for row in source.execute("SELECT * FROM observations"):
            tool_run_id = row["tool_run_id"] if "tool_run_id" in row.keys() else None
            store.conn.execute(
                "INSERT OR IGNORE INTO run_observations(run_id, entity_key, attribute, value, "
                "tool_run_id, observed_at, origin, derivation) VALUES (?,?,?,?,?,?,?,?)",
                (
                    run_id, row["entity_key"], row["attribute"], row["value"],
                    tool_map.get(int(tool_run_id)) if tool_run_id else None,
                    row["observed_at"] or now,
                    row["origin"] if "origin" in row.keys() else "collect",
                    row["derivation"] if "derivation" in row.keys() else None,
                ),
            )
            stats.observations += 1

        # 6) zonas de wildcard e ajustes finais
        for row in source.execute("SELECT * FROM wildcard_zones"):
            store.conn.execute(
                "INSERT INTO wildcard_zones(domain, run_id, ips_json, cnames_json, "
                "sample_labels_json, resolved_count, probed_count, detected_at) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (
                    row["domain"], run_id, row["ips_json"], row["cnames_json"],
                    row["sample_labels_json"] if "sample_labels_json" in row.keys() else None,
                    row["resolved_count"], row["probed_count"], row["detected_at"] or now,
                ),
            )
            stats.wildcard_zones += 1

        store.conn.commit()
        # vida das entidades e histórico SÃO derivados de run_observations: recalcula
        store.recompute_entity_lifetimes()
        store.rebuild_history(log_)
        log_.info(
            "rodada %d importada: %d execuções, %d entidades, %d observações%s",
            run_id,
            stats.tool_runs,
            stats.entities,
            stats.observations,
            f", {stats.evidence_files} arquivo(s) de evidência" if stats.evidence_files else "",
        )
        return stats
    finally:
        source.close()
