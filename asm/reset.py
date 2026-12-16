"""Zerar o banco canônico **arquivando** — nunca apagando.

Por que existe: o modelo de dados e a semântica da medição evoluem (camada de caminho,
`NXDOMAIN` separado de `no_answer`, fan-out por camada, orçamento explícito). Carregar
histórico medido sob regras antigas para dentro de um modelo novo não produz comparação —
produz ruído. E já está medido que a maior parte daquele histórico não passa na auditoria
de medição (`asm audit --all`: só uma rodada `ok`).

O que **não** acontece aqui: apagar. O banco vai para `data/asm-prev-<timestamp>.sqlite3`,
a evidência bruta para `data/runs-prev-<timestamp>/` e um **manifesto** JSON fica ao lado
com quando, por quê, quantas rodadas/observações e a versão do código. A memória da decisão
fica; o ruído sai do caminho.

Zerar é operação de primeira classe, não acidente: por padrão o comando **só mostra o
plano** e exige `--yes`.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .config import Config
from .db import apply_migrations, connect

TIMESTAMP_FMT = "%Y%m%dT%H%M%SZ"


@dataclass
class ResetResult:
    runs: int
    observations: int
    archived_db: str | None = None
    archived_runs: str | None = None
    manifest: str | None = None
    executed: bool = False

    def as_dict(self) -> dict:
        return {
            "executed": self.executed,
            "runs": self.runs,
            "observations": self.observations,
            "archived_db": self.archived_db,
            "archived_runs": self.archived_runs,
            "manifest": self.manifest,
        }


def _contagens(db: Path) -> tuple[int, int]:
    if not db.exists():
        return 0, 0
    conn = connect(db, read_only=True)
    try:
        rodadas = conn.execute("SELECT COUNT(*) c FROM runs").fetchone()["c"]
        observacoes = conn.execute("SELECT COUNT(*) c FROM run_observations").fetchone()["c"]
        return int(rodadas), int(observacoes)
    except sqlite3.Error:
        return 0, 0
    finally:
        conn.close()


def reset_store(
    cfg: Config,
    *,
    reason: str = "",
    dry_run: bool = False,
    logger: logging.Logger | None = None,
) -> ResetResult:
    """Arquiva o banco atual e cria um novo, vazio e migrado."""
    log = logger or logging.getLogger("asm")
    db = Path(cfg.db_path)
    pasta = db.parent
    rodadas, observacoes = _contagens(db)
    resultado = ResetResult(runs=rodadas, observations=observacoes)
    if dry_run or not db.exists():
        if not dry_run:
            _criar(cfg, log)
            resultado.executed = True
        return resultado

    stamp = datetime.now(timezone.utc).strftime(TIMESTAMP_FMT)
    destino_db = pasta / f"asm-prev-{stamp}.sqlite3"
    for sufixo in ("-wal", "-shm"):
        Path(f"{db}{sufixo}").unlink(missing_ok=True)
    db.rename(destino_db)
    resultado.archived_db = str(destino_db)
    log.info("banco arquivado em %s (%d rodada(s), %d observação(ões))", destino_db.name, rodadas, observacoes)

    runs_dir = pasta / "runs"
    if runs_dir.exists():
        destino_runs = pasta / f"runs-prev-{stamp}"
        runs_dir.rename(destino_runs)
        resultado.archived_runs = str(destino_runs)
        log.info("evidência bruta arquivada em %s", destino_runs.name)

    manifesto = pasta / f"asm-prev-{stamp}.json"
    manifesto.write_text(
        json.dumps(
            {
                "reset_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "reason": reason or "(não informado)",
                "asm_version": __version__,
                "runs": rodadas,
                "observations": observacoes,
                "archived_db": destino_db.name,
                "archived_runs": Path(resultado.archived_runs).name
                if resultado.archived_runs
                else None,
                "note": (
                    "Banco arquivado, não apagado: o histórico antigo mediu regras antigas. "
                    "Consulte com `asm --db <arquivo> ...` se precisar comparar."
                ),
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )
    resultado.manifest = str(manifesto)

    _criar(cfg, log)
    resultado.executed = True
    log.info("banco canônico novo e migrado em %s", db)
    return resultado


def _criar(cfg: Config, log: logging.Logger) -> None:
    conn = connect(cfg.db_path)
    try:
        aplicadas = apply_migrations(conn, log)
        conn.commit()
        if aplicadas:
            log.info("migrações aplicadas: %s", ", ".join(aplicadas))
    finally:
        conn.close()
