"""Interface de linha de comando (`python -m asm ...`)."""

from __future__ import annotations

import argparse
import contextlib
import contextvars
import functools
import json
import logging
import sqlite3
import sys
from pathlib import Path
from typing import Any, Sequence

from . import SCHEMA_VERSION, __version__
from .annotate import DERIVATIONS, annotate_run
from .config import EXAMPLE_CONFIG, Config, ConfigError
from .db import apply_migrations, connect
from .diff import diff_runs, render_text
from .export import export_run
from .fetchdata import MANUAL_HINTS, SOURCES, fetch_all
from .audit import audit_run
from .importdata import import_run
from .reset import reset_store
from .pipeline import run_scan
from .policy import TIER_NAMES, tier_of
from .providers import provider_label
from .audit import EXPECTATION_LABEL
from .report import write_report
from .runner import Runner
from .scope import Scope, ScopeError, example_scope
from .store import Store

log = logging.getLogger("asm")

_connections = contextvars.ContextVar("asm_cli_connections", default=None)


def _command(function):
    """Fecha conexões do comando também em erro e em uso direto pela API de testes."""
    @functools.wraps(function)
    def wrapped(*args, **kwargs):
        with contextlib.ExitStack() as stack:
            token = _connections.set(stack)
            try:
                return function(*args, **kwargs)
            finally:
                _connections.reset(token)
    return wrapped


def _connect_for_command(path, *, read_only=False):
    conn = connect(path, read_only=read_only)
    stack = _connections.get()
    if stack is None:
        conn.close()
        raise RuntimeError("conexão de CLI fora de um comando")
    stack.callback(conn.close)
    return conn


# ===================================================================== utilidades


def _setup_logging(verbose: bool, quiet: bool) -> None:
    level = logging.INFO
    if verbose:
        level = logging.DEBUG
    if quiet:
        level = logging.WARNING
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)-7s %(message)s",
        datefmt="%H:%M:%S",
        stream=sys.stderr,
    )
    logging.getLogger("asm").setLevel(level)


def _open(cfg: Config, *, read_only: bool = False) -> tuple[sqlite3.Connection, Store]:
    if not read_only and not Path(cfg.db_path).exists():
        raise ConfigError(
            f"banco não encontrado em {cfg.db_path}. Rode `python -m asm init` primeiro."
        )
    conn = _connect_for_command(cfg.db_path, read_only=read_only)
    if read_only:
        _check_schema(conn)
    else:
        applied = apply_migrations(conn, log)
        if applied:
            log.info("migrations aplicadas: %s", ", ".join(applied))
    store = Store(conn, log, max_value_len=cfg.max_value_len)
    return conn, store


def _check_schema(conn: sqlite3.Connection) -> None:
    """Impede consultar um banco mais antigo que o código (erro de coluna confuso)."""
    from .db import MIGRATION_DIR, applied_migrations

    applied = set(applied_migrations(conn))
    available = {path.stem for path in MIGRATION_DIR.glob("*.sql")}
    missing = sorted(available - applied)
    if missing:
        raise ConfigError(
            "banco desatualizado: falta(m) migration(ões) "
            f"{', '.join(missing)}. Rode `python -m asm init` para aplicar."
        )


def _print_table(headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> None:
    rows = [[("" if c is None else str(c)) for c in row] for row in rows]
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))
    line = "  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))
    print(line)
    print("  ".join("-" * w for w in widths))
    for row in rows:
        print("  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)))


def _emit_json(payload: Any) -> None:
    print(json.dumps(payload, indent=2, ensure_ascii=False, default=str))


def _csv_list(value: str | None) -> list[str] | None:
    if not value:
        return None
    return [item.strip() for item in value.split(",") if item.strip()]


def _load_scope(path: str, cfg: Config | None = None) -> Scope:
    candidate = Path(path)
    if not candidate.is_absolute() and cfg is not None:
        alt = Path(cfg.home) / path
        if alt.exists():
            candidate = alt
    return Scope.from_file(candidate)


# ===================================================================== comandos


@_command
def cmd_init(args: argparse.Namespace, cfg: Config) -> int:
    conn = _connect_for_command(cfg.db_path)
    applied = apply_migrations(conn, log)
    conn.commit()

    scope_path = cfg.home / "scope.example.json"
    config_path = cfg.home / "config.example.json"
    for path, payload in ((scope_path, example_scope()), (config_path, EXAMPLE_CONFIG)):
        if path.exists() and not args.force:
            log.info("%s já existe (use --force para sobrescrever)", path)
            continue
        path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        log.info("escrito %s", path)

    print(f"banco canônico ....: {cfg.db_path}")
    print(f"schema ............: v{SCHEMA_VERSION} (migrations: {', '.join(applied) or 'nenhuma nova'})")
    print(f"evidências ........: {cfg.data_dir / 'runs'}")
    print(f"relatórios ........: {cfg.reports_dir}")
    print("")
    print("Próximos passos:")
    print(f"  1. cp {scope_path.name} scope.json   # ajuste domínios, CIDRs e authorization_ref")
    print("  2. python -m asm tools               # confere as ferramentas detectadas")
    print("  3. python -m asm scan --scope scope.json --report")
    return 0


def cmd_tools(args: argparse.Namespace, cfg: Config) -> int:
    runner = Runner(cfg=cfg, conn=None, scope=None, run_id=0, run_dir=cfg.data_dir)  # type: ignore[arg-type]
    rows = []
    for tool, path, version in runner.doctor(
        (
            "subfinder",
            "dnsx",
            "httpx",
            "tlsx",
            "whatweb",
            "nmap",
            "nuclei",
            "katana",
            "gau",
            "dig",
        )
    ):
        rows.append((tool, TIER_NAMES.get(tier_of(tool), "?"), path, version or "-"))
    if args.json:
        _emit_json(
            [{"tool": t, "tier": tier, "path": p, "version": v} for t, tier, p, v in rows]
        )
        return 0
    _print_table(["ferramenta", "tier", "caminho", "versão"], rows)
    return 0


def _escopo_do_snapshot(store, run_id: int):
    """Reconstrói o escopo a partir do SNAPSHOT gravado na rodada.

    Retomar com o escopo do arquivo de hoje mediria outra coisa se alguém tivesse editado o
    arquivo no meio — o snapshot é o que a rodada realmente usou.
    """
    linha = store.conn.execute(
        "SELECT s.definition_json AS definicao, r.tier_max AS tier FROM runs r "
        "JOIN scopes s ON s.id = r.scope_id WHERE r.id = ?",
        (run_id,),
    ).fetchone()
    if linha is None:
        raise ConfigError(f"rodada {run_id} não existe")
    dados = json.loads(linha["definicao"])
    dados["tier_max"] = int(linha["tier"])
    return Scope.from_dict(dados)


@_command
def cmd_scan(args: argparse.Namespace, cfg: Config) -> int:
    conn, store = _open(cfg)
    if not args.resume and not args.scope:
        raise ConfigError("informe --scope (ou --resume RODADA para continuar uma rodada)")
    if args.resume:
        # escopo vem do SNAPSHOT da rodada: retomar contra o arquivo de hoje poderia medir
        # outra coisa, se alguém editou o escopo no meio
        scope = _escopo_do_snapshot(store, args.resume)
    else:
        scope = _load_scope(args.scope, cfg)
    summary = run_scan(
        cfg,
        scope,
        store,
        only=_csv_list(args.only),
        skip=_csv_list(args.skip),
        max_tier=args.max_tier,
        notes=args.notes,
        dry_run=args.dry_run,
        allow_unauthorized=args.allow_unauthorized,
        allow_public_resolvers=args.allow_public_resolvers,
        check_health=not args.skip_dns_health,
        resume_run_id=args.resume,
        logger=log,
    )
    report_path = None
    if args.report and not args.dry_run:
        previous = store.previous_run_id(summary.run_id)
        report_path = write_report(
            store, cfg, summary.run_id, diff_from=previous, max_rows=args.max_rows
        )
        summary.warnings.append(f"relatório: {report_path}")

    if args.json:
        payload = summary.as_dict()
        payload["report_path"] = str(report_path) if report_path else None
        _emit_json(payload)
    else:
        print("")
        print(f"rodada .............: {summary.run_id} ({summary.status})")
        print(f"escopo .............: {summary.scope_name} | tier_max={summary.tier_max} | "
              f"autorização={summary.authorization_ref or 'NÃO DECLARADA'}")
        # em retomada não há "novas": o número é o total da rodada (que já existia)
        rotulo_obs = "observações na rodada" if args.resume else "observações novas .."
        print(f"{rotulo_obs:19s}: {summary.stats.get('observations', 0)}")
        for step in summary.steps:
            print(
                f"  - {step['step']:14s} {step['status']:9s} "
                f"alvos={step['kept']:<6} obs={step['observations_new']:<6} "
                f"{(step['reason'] or '')}"
            )
        if summary.classify:
            classify = summary.classify
            print(
                f"normalização ......: {classify['hosts_kept']} hosts mantidos de "
                f"{classify['hosts_total']} | wildcard_matches={classify['wildcard_matches']} "
                f"| sem DNS={classify['no_dns']} | exclusões={classify['excluded'] or '{}'}"
            )
        if summary.health:
            health = summary.health
            print(
                f"gate de DNS .......: {'OK' if health['ok'] else 'REPROVADO'} | "
                f"resolver={health['resolver_source']} {' '.join(health['resolvers'])}"
            )
        if summary.providers:
            by_provider = summary.providers.get("by_provider") or {}
            top = sorted(by_provider.items(), key=lambda kv: -kv[1])[:6]
            print(
                "provedores ........: "
                + (", ".join(f"{provider_label(k)}={v}" for k, v in top) or "-")
                + f" | não classificado={by_provider.get('unknown', 0)}"
            )
        print(f"evidências ........: {summary.run_dir}")
        if report_path:
            print(f"relatório .........: {report_path}")
        for warning in summary.warnings:
            print(f"aviso .............: {warning}")
    return 0 if summary.status in ("done", "planned") else 1


@_command
def cmd_runs(args: argparse.Namespace, cfg: Config) -> int:
    _, store = _open(cfg, read_only=True)
    rows = store.list_runs(limit=args.limit)
    vantages = {
        row["run_id"]: ", ".join(sorted({row["value"] for row in store.conn.execute(
            "SELECT DISTINCT value FROM run_observations WHERE run_id = ? AND attribute = 'vantage'",
            (row["run_id"],),
        )}))
        for row in rows
    }
    verdicts = {
        row["run_id"]: (
            store.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? "
                "AND attribute = 'measurement_verdict' LIMIT 1",
                (row["run_id"],),
            ).fetchone() or {"value": "-"}
        )["value"]
        for row in rows
    }
    if args.json:
        payload = []
        for r in rows:
            item = dict(r)
            item["vantage"] = vantages.get(r["run_id"], "")
            item["measurement_verdict"] = verdicts.get(r["run_id"], "")
            payload.append(item)
        _emit_json(payload)
        return 0
    _print_table(
        ["rodada", "status", "medição", "escopo", "vantage", "autorização", "início", "ativos", "novos"],
        [
            (
                r["run_id"],
                r["status"],
                verdicts.get(r["run_id"], "-"),
                r["scope_name"],
                (vantages.get(r["run_id"]) or "-")[:28],
                r["authorization_ref"] or "-",
                r["started_at"],
                r["entities_present"],
                r["entities_new"],
            )
            for r in rows
        ],
    )
    return 0


def _warn_if_planned(store: Store, run_id: int) -> None:
    try:
        run = store.get_run(run_id)
    except KeyError:
        return
    if run["status"] == "planned":
        log.warning(
            "rodada %s é um dry-run (nada foi coletado): os números abaixo são o PLANO, não achados",
            run_id,
        )


@_command
def cmd_diff(args: argparse.Namespace, cfg: Config) -> int:
    _, store = _open(cfg, read_only=True)
    run_to = args.to if args.to is not None else store.latest_run_id()
    if run_to is None:
        raise ConfigError("nenhuma rodada concluída no banco (use --to N para inspecionar um dry-run)")
    _warn_if_planned(store, run_to)
    run_from = args.from_run if args.from_run is not None else store.previous_run_id(run_to)
    if run_from is None:
        raise ConfigError(
            f"rodada {run_to} não tem rodada anterior no mesmo escopo; informe --from"
        )
    result = diff_runs(store, run_from, run_to)
    if args.json:
        _emit_json(result.as_dict())
    else:
        print(render_text(result))
    return 0


@_command
def cmd_report(args: argparse.Namespace, cfg: Config) -> int:
    _, store = _open(cfg, read_only=True)
    run_id = args.run if args.run is not None else store.latest_run_id()
    if run_id is None:
        raise ConfigError("nenhuma rodada concluída no banco (use --run N para inspecionar um dry-run)")
    _warn_if_planned(store, run_id)
    diff_from = None if args.no_diff else (
        args.from_run if args.from_run is not None else store.previous_run_id(run_id)
    )
    path = write_report(
        store, cfg, run_id, out=args.out, diff_from=diff_from, max_rows=args.max_rows
    )
    print(path)
    return 0


@_command
def cmd_show(args: argparse.Namespace, cfg: Config) -> int:
    _, store = _open(cfg, read_only=True)
    matches = store.find_entities(args.term, limit=args.limit)
    if not matches:
        print(f"nenhuma entidade encontrada para {args.term!r}")
        return 1
    payload = []
    for entity in matches:
        key = entity["entity_key"]
        current = store.current_attributes(key)
        history = [
            dict(r)
            for r in store.conn.execute(
                "SELECT attribute, value, valid_from_run, valid_to_run, times_seen "
                "FROM attribute_history WHERE entity_key = ? ORDER BY attribute, valid_from_run",
                (key,),
            )
        ]
        payload.append(
            {
                "entity_key": key,
                "label": entity["label"],
                "type": entity["entity_type"],
                "root_domain": entity["root_domain"],
                "first_seen_run": entity["first_seen_run"],
                "last_seen_run": entity["last_seen_run"],
                "exclusion_reason": entity["exclusion_reason"],
                "current": current,
                "history": history,
            }
        )
    if args.json:
        _emit_json(payload)
        return 0
    for item in payload:
        print(f"== {item['label']}  [{item['type']}]  {item['entity_key']}")
        if item["exclusion_reason"]:
            print(f"   EXCLUÍDO: {item['exclusion_reason']}")
        print(f"   rodadas: {item['first_seen_run']}..{item['last_seen_run']}")
        for attr, values in sorted(item["current"].items()):
            print(f"   {attr:16s} = {', '.join(values)}")
        spans = [h for h in item["history"] if h["valid_to_run"] is not None]
        if spans:
            print("   histórico encerrado:")
            for span in spans[:20]:
                print(
                    f"     {span['attribute']:14s} {span['value'][:60]!r} "
                    f"vigente em {span['valid_from_run']}..{span['valid_to_run']}"
                )
        print("")
    return 0


@_command
def cmd_sql(args: argparse.Namespace, cfg: Config) -> int:
    conn, _ = _open(cfg, read_only=True)
    query = args.query.strip()
    if ";" in query.rstrip(";"):
        raise ConfigError("apenas uma instrução por vez (conexão somente-leitura)")
    try:
        rows = list(conn.execute(query))
    except sqlite3.Error as exc:
        raise ConfigError(f"erro de SQL: {exc}") from exc
    if args.json:
        _emit_json([dict(r) for r in rows])
        return 0
    if not rows:
        print("(sem resultados)")
        return 0
    headers = list(rows[0].keys())
    _print_table(headers, [[r[h] for h in headers] for r in rows])
    return 0


@_command
def cmd_export(args: argparse.Namespace, cfg: Config) -> int:
    _, store = _open(cfg, read_only=True)
    run_id = args.run if args.run is not None else store.latest_run_id()
    if run_id is None:
        raise ConfigError("nenhuma rodada no banco")
    out = args.out or (cfg.data_dir / "exports" / f"run-{run_id:04d}.sqlite3")
    path = export_run(store, run_id, out)
    print(path)
    return 0


def cmd_reset(args: argparse.Namespace, cfg: Config) -> int:
    """Zera o banco canônico ARQUIVANDO o atual (não apaga). Exige `--yes`."""
    resultado = reset_store(
        cfg, reason=args.reason or "", dry_run=not args.yes, logger=log
    )
    if args.json:
        _emit_json(resultado.as_dict())
        return 0
    if not args.yes:
        print("plano de reset (nada foi alterado):")
        print(f"  rodadas no banco atual ..: {resultado.runs}")
        print(f"  observações .............: {resultado.observations}")
        print(f"  banco atual .............: {cfg.db_path}")
        print("")
        print("o banco será ARQUIVADO (nunca apagado) em data/asm-prev-<timestamp>.sqlite3,")
        print("com manifesto JSON ao lado; a evidência bruta vai para data/runs-prev-<timestamp>/.")
        print("rode com --yes para executar.")
        return 0
    print("reset executado (arquivando, não apagando):")
    print(f"  rodadas arquivadas ......: {resultado.runs}")
    print(f"  observações arquivadas ..: {resultado.observations}")
    print(f"  banco arquivado .........: {resultado.archived_db or '-'}")
    print(f"  evidência arquivada .....: {resultado.archived_runs or '-'}")
    print(f"  manifesto ...............: {resultado.manifest or '-'}")
    print(f"  banco canônico novo .....: {cfg.db_path}")
    return 0


@_command
def cmd_audit(args: argparse.Namespace, cfg: Config) -> int:
    """Auditoria da medição: aproveitamento por etapa e veredito da rodada."""
    _, store = _open(cfg, read_only=True)
    run_id = args.run
    if run_id is None:
        row = store.conn.execute(
            "SELECT id FROM runs WHERE status NOT IN ('planned', 'failed') "
            "ORDER BY id DESC LIMIT 1"
        ).fetchone()
        if row is None:
            print("nenhuma rodada com dado para auditar")
            return 1
        run_id = int(row["id"])
    if args.all:
        rows = store.conn.execute(
            "SELECT id FROM runs WHERE status NOT IN ('planned', 'failed') ORDER BY id"
        ).fetchall()
        if not rows:
            print("nenhuma rodada com dado para auditar")
            return 1
        resultados = [(int(r["id"]), audit_run(store, int(r["id"]), cfg)) for r in rows]
        if args.json:
            _emit_json([r.as_dict() for _, r in resultados])
            return 0
        _print_table(
            ["rodada", "veredito", "motivo principal"],
            [
                [
                    str(rid),
                    report.verdict,
                    (report.reasons[0][:70] if report.reasons else "-"),
                ]
                for rid, report in resultados
            ],
        )
        return 0

    report = audit_run(store, run_id, cfg)
    if args.json:
        _emit_json(report.as_dict())
        return 0

    print(f"rodada {run_id} — veredito da medição: {report.verdict.upper()}")
    if report.history_runs:
        print(f"  base de comparação: rodada(s) {', '.join(str(r) for r in report.history_runs)}")
    else:
        print("  sem histórico deste escopo: julgado só por aproveitamento absoluto")
    print()
    _print_table(
        ["etapa", "entrada", "saída", "aproveit.", "esperado", "máx. histórico", "veredito"],
        [
            [
                step.step,
                str(step.inputs),
                str(step.outputs),
                f"{step.ratio:.1%}" if step.expectation != "n/a" else "-",
                EXPECTATION_LABEL.get(step.expectation, step.expectation),
                (
                    f"{step.baseline_outputs} linhas"
                    if step.expectation == "grow" and step.baseline_outputs
                    else (f"{step.baseline:.1%}" if step.baseline is not None else "-")
                ),
                step.verdict if step.expectation != "n/a" else "-",
            ]
            for step in report.steps
        ],
    )
    sem = getattr(report, "seed_health", {}) or {}
    if sem:
        print()
        print(
            f"  sementes: {sem['measured']} medidas, {sem['not_measured']} NÃO medidas "
            f"de {sem['total']} ({sem['ratio']:.1%}; limite {sem['limit']:.1%}) — "
            f"{sem['verdict']}"
        )
    inconclusive = report.inconclusive
    if inconclusive:
        print()
        print(
            f"  DNS inconclusivo: {inconclusive['unanswered']} de {inconclusive['total']} "
            f"({inconclusive['ratio']:.1%}; limite {inconclusive['limit']:.1%}) — "
            f"{inconclusive['verdict']}"
        )
    if report.reasons:
        print()
        print("  motivos:")
        for reason in report.reasons:
            print(f"    - {reason}")
    if report.verdict == "colapsada":
        print()
        print("  AÇÃO: não trate esta rodada como retrato da superfície. Reexecute a coleta")
        print("  (o veredito fica gravado em `measurement_verdict` desta rodada).")
    return 0


@_command
def cmd_import(args: argparse.Namespace, cfg: Config) -> int:
    """Importa uma rodada coletada em outro lugar (pacote do `asm export`).

    Fluxo: coleta na rede corporativa -> `asm export` -> traz o pacote (e a pasta de
    evidência) -> `asm import` aqui. Idempotente: o mesmo arquivo não vira rodada duplicada.
    """
    _, store = _open(cfg)
    stats = import_run(
        store,
        args.package,
        evidence_dir=args.evidence_dir,
        dry_run=args.dry_run,
        logger=log,
    )
    if args.json:
        _emit_json(stats.as_dict())
    elif stats.skipped:
        print(f"nada a fazer: {stats.reason}")
    elif stats.run_id is None:
        print(f"simulação: {stats.tool_runs} execuções, {stats.entities} entidades, "
              f"{stats.observations} observações seriam importadas")
    else:
        print(f"rodada {stats.run_id} importada (origem {stats.source_run_id}, "
              f"escopo '{stats.scope_name}')")
        print(f"  execuções ......: {stats.tool_runs}")
        print(f"  entidades ......: {stats.entities}")
        print(f"  observações ....: {stats.observations}")
        print(f"  zonas wildcard .: {stats.wildcard_zones}")
        print(f"  evidência ......: {stats.evidence_files} arquivo(s)")
        print(f"  autorização ....: {stats.authorization_ref or 'NÃO DECLARADA'}")
        for warning in stats.warnings:
            print(f"  aviso ..........: {warning}")
        print("\npróximos passos: asm runs · asm annotate --run %s · asm report --run %s"
              % (stats.run_id, stats.run_id))
    return 0


@_command
def cmd_rebuild_history(args: argparse.Namespace, cfg: Config) -> int:
    """Reconstrói o histórico de vigência a partir de `run_observations`.

    Derivação pura: `run_observations` é a verdade, `attribute_history` é cálculo.
    Use após mudança de regra de vigência (ex.: migração 0003) ou para sanidade.
    """
    _, store = _open(cfg)
    stats = store.rebuild_history(log)
    if args.json:
        _emit_json(stats)
    else:
        print(
            f"história reconstruída: {stats['runs']} rodada(s), {stats['pairs']} "
            f"par(es) (entidade, atributo, valor) -> {stats['spans']} span(s)"
        )
    return 0


@_command
def cmd_annotate(args: argparse.Namespace, cfg: Config) -> int:
    """Roda as derivações recomputáveis de rodadas já coletadas (não executa ferramenta).

    Derivações: `providers` (provedor/ASN), `fingerprints` (SO/servidor/edge/tipo de
    serviço) e `endpoint_kind` (aplicação/API/estático/erro/bloqueio). São **substituídas**
    a cada execução — derivação não acumula valor antigo.
    """
    only = _csv_list(args.only)
    desconhecidas = [d for d in (only or []) if d not in DERIVATIONS]
    if desconhecidas:
        raise ConfigError(
            f"derivação desconhecida: {', '.join(desconhecidas)} (use: {', '.join(DERIVATIONS)})"
        )
    _, store = _open(cfg)
    if args.run is not None:
        run_ids = [args.run]
    elif args.all:
        run_ids = [row["run_id"] for row in store.list_runs(limit=10_000)]
    else:
        latest = store.latest_run_id(include_planned=True)
        if latest is None:
            raise ConfigError("nenhuma rodada no banco")
        run_ids = [latest]

    lines: list[dict] = []
    for run_id in run_ids:
        try:
            run = store.get_run(run_id)
        except KeyError:
            log.warning("rodada %s não existe; ignorada", run_id)
            continue
        if run["status"] == "planned":
            log.warning("rodada %s é dry-run (sem coleta); ignorada", run_id)
            continue
        # várias rodadas: reconstrói a história UMA vez no fim, não a cada rodada
        stats = annotate_run(
            store, run_id, cfg, only=only, rebuild=len(run_ids) == 1, logger=log
        )
        lines.append(stats)

    if len(run_ids) > 1 and any(item["replaced"] for item in lines):
        store.rebuild_history(log)

    if args.json:
        _emit_json(lines)
        return 0
    rows = []
    for item in lines:
        prov = item["derivations"].get("providers") or {}
        fing = item["derivations"].get("fingerprints") or {}
        rows.append(
            (
                item["run_id"],
                ", ".join(
                    f"{provider_label(k)}={v}"
                    for k, v in sorted((prov.get("by_provider") or {}).items(), key=lambda kv: -kv[1])[:3]
                )
                or "-",
                fing.get("hosts_with_fingerprint", "-"),
                ", ".join(f"{k}={v}" for k, v in (fing.get("by_dimension") or {}).items()) or "-",
                ", ".join(f"{k}={v}" for k, v in (fing.get("by_confidence") or {}).items()) or "-",
                item["replaced"],
            )
        )
    _print_table(
        ["rodada", "top provedores", "c/ fingerprint", "dimensões", "confiança", "substituídas"],
        rows,
    )
    return 0


def cmd_fetch_ranges(args: argparse.Namespace, cfg: Config) -> int:
    """Baixa as listas de faixas/ASN usadas na classificação de provedor."""
    names = _csv_list(args.source) or list(SOURCES)
    if "all" in names:
        names = list(SOURCES)
    unknown = [n for n in names if n not in SOURCES]
    if unknown:
        raise ConfigError(f"fonte(s) desconhecida(s): {', '.join(unknown)} (use: {', '.join(SOURCES)}, all)")

    dest = cfg.ranges_dir()
    results = fetch_all(dest, sources=names, timeout_s=cfg.range_fetch_timeout_s)
    if args.json:
        _emit_json([r.as_dict() for r in results])
    else:
        _print_table(
            ["fonte", "ok", "bytes", "ms", "arquivo", "erro"],
            [
                (
                    r.source,
                    "sim" if r.ok else "NÃO",
                    r.bytes_written,
                    r.duration_ms,
                    r.path.name,
                    r.error or "-",
                )
                for r in results
            ],
        )
        failed = [r for r in results if not r.ok]
        if failed:
            print(
                f"\n{len(failed)} fonte(s) falharam. As demais funcionam: a classificação cai "
                "para CNAME/CDN/IP interno quando a fonte falta.",
                file=sys.stderr,
            )
            for item in failed:
                hint = MANUAL_HINTS.get(item.source)
                if hint:
                    print(f"  {item.source}: {hint}", file=sys.stderr)
        else:
            print(f"\nlistas em {dest} — copie para o ambiente isolado se necessário.")
    return 0 if all(r.ok for r in results) else 1


def _venv_python() -> Path | None:
    """venv local na raiz do projeto (D87: a camada web não depende do sistema)."""
    cand = Path(__file__).resolve().parents[1] / ".venv" / "bin" / "python"
    return cand if cand.exists() else None


@_command
def cmd_serve(args: argparse.Namespace, cfg: Config) -> int:
    """App web do analista: view SOMENTE-LEITURA do banco (camada opcional, D87)."""
    import os

    try:
        from asm.webapp import create_app

        app = create_app(cfg)
    except ImportError as exc:
        venv_py = _venv_python()
        if venv_py and os.environ.get("ASM_SERVE_NO_REEXEC") != "1":
            # Re-executa no venv local: o Flask está lá, não no sistema. O núcleo
            # continua stdlib; só a interface web precisa desta dependência.
            raiz = str(Path(__file__).resolve().parents[1])
            env = dict(os.environ)
            anterior = env.get("PYTHONPATH")
            env["PYTHONPATH"] = raiz + (os.pathsep + anterior if anterior else "")
            print(f"asm serve: re-executando no venv local ({venv_py})", file=sys.stderr)
            os.execve(str(venv_py), [str(venv_py), "-m", "asm", *sys.argv[1:]], env)
        print(
            f"erro: `asm serve` precisa do Flask (camada OPCIONAL, D87): {exc}\n"
            "  instale num venv local do projeto (não depende do sistema):\n"
            "    python3 -m venv .venv\n"
            "    .venv/bin/pip install -r requirements-serve.txt\n"
            "  o resto da ferramenta (scan, relatório, diff, export) funciona sem ele.",
            file=sys.stderr,
        )
        return 2

    host, port = args.host, args.port
    if host not in ("127.0.0.1", "localhost", "::1"):
        print(
            f"⚠ bind em {host} — o banco contém dado sensível (achados, IPs internos); "
            "expor fora do loopback é decisão explícita do operador.",
            file=sys.stderr,
        )
    print(f"asm serve: http://{host}:{port} — view somente-leitura de {cfg.db_path}")
    print("         Ctrl-C para parar. (servidor de desenvolvimento: uso local/analista)")
    app.run(host=host, port=port, debug=False, threaded=True)
    return 0


@_command
def cmd_suppress(args: argparse.Namespace, cfg: Config) -> int:
    _, store = _open(cfg)
    if args.action == "add":
        if not args.reason:
            raise ConfigError("--reason é obrigatório em `suppress add`")
        sid = store.add_suppression(
            args.pattern, args.reason, attribute=args.attribute, expires_at=args.expires
        )
        print(f"supressão #{sid} registrada para padrão {args.pattern!r}")
        return 0
    rows = store.suppressions(active_only=not args.all)
    _print_table(
        ["id", "padrão", "atributo", "motivo", "expira em"],
        [(r["id"], r["pattern"], r["attribute"] or "-", r["reason"], r["expires_at"] or "-") for r in rows],
    )
    return 0


# ===================================================================== parser


def _add_json(parser: argparse.ArgumentParser) -> None:
    """`--json` também depois do subcomando (não sobrescreve o global quando ausente)."""
    parser.add_argument(
        "--json", action="store_true", default=argparse.SUPPRESS, help="saída em JSON"
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="asm",
        description="auto_asm — ASM autocontido com banco canônico SQLite e diff entre rodadas.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Exemplos:\n"
            "  python -m asm init\n"
            "  python -m asm tools\n"
            "  python -m asm scan --scope scope.json --report\n"
            "  python -m asm diff --from 1 --to 2\n"
            "  python -m asm sql \"SELECT label, value FROM run_observations WHERE attribute='a' LIMIT 10\"\n"
        ),
    )
    parser.add_argument("--version", action="version", version=f"auto_asm {__version__}")
    parser.add_argument("--home", default=None, help="diretório de trabalho (default: $ASM_HOME ou .)")
    parser.add_argument("--config", default=None, help="caminho do config.json")
    parser.add_argument(
        "--set",
        action="append",
        metavar="CHAVE=VALOR",
        help="sobrepõe configuração só nesta execução (repetível; ex.: --set speed_profile=gentle)",
    )
    parser.add_argument("--db", default=None, help="caminho do SQLite canônico")
    parser.add_argument("--data-dir", default=None, help="diretório de dados/evidências")
    parser.add_argument("-v", "--verbose", action="store_true", help="log detalhado")
    parser.add_argument("-q", "--quiet", action="store_true", help="apenas avisos/erros")
    parser.add_argument("--json", action="store_true", help="saída em JSON (quando suportado)")

    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("init", help="cria banco, migrations e arquivos de exemplo")
    p.add_argument("--force", action="store_true", help="sobrescreve os arquivos de exemplo")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("tools", help="lista ferramentas detectadas, tier e versão")
    _add_json(p)
    p.set_defaults(func=cmd_tools)

    p = sub.add_parser("scan", help="executa uma rodada de coleta")
    p.add_argument("--scope", help="arquivo JSON de escopo (dispensável com --resume)")
    p.add_argument("--only", help="lista de passos (ex.: subfinder,dnsx)")
    p.add_argument("--skip", help="passos a pular")
    p.add_argument("--max-tier", type=int, choices=[0, 1, 2, 3], help="limite de agressividade (só reduz)")
    p.add_argument(
        "--resume",
        type=int,
        metavar="RODADA",
        help="retoma uma rodada existente, medindo só os alvos pendentes",
    )
    # também aqui (e não só no global) porque argparse exige opção global ANTES do subcomando,
    # e o uso natural é `asm scan ... --set speed_profile=gentle`
    p.add_argument(
        "--set",
        dest="set_scan",
        action="append",
        metavar="CHAVE=VALOR",
        help="sobrepõe configuração só nesta execução (repetível)",
    )
    p.add_argument("--notes", help="nota livre gravada na rodada")
    p.add_argument("--dry-run", action="store_true", help="não executa nada; registra o plano")
    p.add_argument("--allow-unauthorized", action="store_true", help="permite tier>=1 sem authorization_ref")
    p.add_argument(
        "--allow-public-resolvers",
        action="store_true",
        help="permite que o dnsx use resolvers públicos quando nenhum estiver configurado",
    )
    p.add_argument(
        "--skip-dns-health",
        action="store_true",
        help="desativa o gate de saúde de DNS (não recomendado: ausência de DNS não será validada)",
    )
    p.add_argument("--report", action="store_true", help="gera relatório ao final")
    p.add_argument("--max-rows", type=int, default=200, help="linhas por tabela no relatório")
    _add_json(p)
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("runs", help="lista rodadas")
    p.add_argument("--limit", type=int, default=20)
    _add_json(p)
    p.set_defaults(func=cmd_runs)

    p = sub.add_parser("diff", help="compara duas rodadas")
    p.add_argument("--from", dest="from_run", type=int, help="rodada base")
    p.add_argument("--to", type=int, help="rodada alvo (default: última)")
    _add_json(p)
    p.set_defaults(func=cmd_diff)

    p = sub.add_parser("report", help="gera relatório Markdown de uma rodada")
    p.add_argument("--run", type=int, help="rodada (default: última)")
    p.add_argument("--from", dest="from_run", type=int, help="rodada base do diff")
    p.add_argument("--no-diff", action="store_true", help="não comparar com a rodada anterior")
    p.add_argument("--out", help="caminho do arquivo .md")
    p.add_argument("--max-rows", type=int, default=200)
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("show", help="detalha um ativo (atual + histórico)")
    p.add_argument("term", help="parte do label ou entity_key")
    p.add_argument("--limit", type=int, default=20)
    _add_json(p)
    p.set_defaults(func=cmd_show)

    p = sub.add_parser("sql", help="consulta somente-leitura no banco canônico")
    p.add_argument("query")
    _add_json(p)
    p.set_defaults(func=cmd_sql)

    p = sub.add_parser("export", help="exporta uma rodada para um SQLite autocontido")
    p.add_argument("--run", type=int)
    p.add_argument("--out", help="caminho do .sqlite3 de saída")
    p.set_defaults(func=cmd_export)

    p = sub.add_parser(
        "annotate",
        help="classifica provedor/ASN de rodadas já coletadas (sem recoletar)",
    )
    p.add_argument("--run", type=int, help="rodada específica (default: última)")
    p.add_argument("--all", action="store_true", help="todas as rodadas do banco")
    p.add_argument(
        "--only",
        help=f"derivações a rodar ({', '.join(DERIVATIONS)}); default: todas",
    )
    _add_json(p)
    p.set_defaults(func=cmd_annotate)

    p = sub.add_parser(
        "reset",
        help="zera o banco canônico ARQUIVANDO o atual (exige --yes)",
    )
    p.add_argument("--reason", help="motivo do reset (fica no manifesto)")
    p.add_argument("--yes", action="store_true", help="executa de verdade (padrão: só mostra o plano)")
    _add_json(p)
    p.set_defaults(func=cmd_reset)

    p = sub.add_parser(
        "audit",
        help="audita a medição da rodada (aproveitamento por etapa e veredito)",
    )
    p.add_argument("--run", type=int, help="rodada (padrão: a última com dado)")
    p.add_argument("--all", action="store_true", help="audita todas as rodadas com dado")
    _add_json(p)
    p.set_defaults(func=cmd_audit)

    p = sub.add_parser(
        "import",
        help="importa rodada coletada em outra rede (pacote do `asm export`)",
    )
    p.add_argument("package", help="arquivo .sqlite3 gerado por `asm export --run N`")
    p.add_argument(
        "--evidence-dir",
        help="pasta de evidência da rodada (data/runs/run-NNNN) para copiar junto",
    )
    p.add_argument("--dry-run", action="store_true", help="só conta o que seria importado")
    _add_json(p)
    p.set_defaults(func=cmd_import)

    p = sub.add_parser(
        "rebuild-history",
        help="reconstrói attribute_history por replay de run_observations (derivação)",
    )
    _add_json(p)
    p.set_defaults(func=cmd_rebuild_history)

    p = sub.add_parser(
        "fetch-ranges",
        help="baixa listas de faixas por provedor e a base de ASN (iptoasn)",
    )
    p.add_argument(
        "--source",
        help=f"lista de fontes ({', '.join(SOURCES)}, all) — default: all",
    )
    _add_json(p)
    p.set_defaults(func=cmd_fetch_ranges)

    p = sub.add_parser(
        "serve",
        help="app web do analista (view somente-leitura; venv local — camada opcional)",
    )
    p.add_argument(
        "--host", default="127.0.0.1",
        help="endereço de bind (default: loopback; expor fora é decisão do operador)",
    )
    p.add_argument("--port", type=int, default=8765, help="porta TCP (default: 8765)")
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("suppress", help="gerencia supressões de falso-positivo")
    p.add_argument("action", choices=["add", "list"])
    p.add_argument("pattern", nargs="?", help="glob sobre label ou entity_key")
    p.add_argument("--reason")
    p.add_argument("--attribute")
    p.add_argument("--expires", help="data ISO (YYYY-MM-DD)")
    p.add_argument("--all", action="store_true", help="inclui supressões expiradas")
    p.set_defaults(func=cmd_suppress)

    return parser


def _parse_overrides(pares: Sequence[str] | None) -> dict:
    """`--set chave=valor` — override de configuração por execução (chave precisa existir).

    Existe para o operador não ter de editar `config.json` para uma rodada específica
    (ex.: `--set speed_profile=gentle`, `--set nuclei_mode=findings`). Chave desconhecida é
    ERRO, não aviso: digitar errado e a rodada sair com o valor antigo é pior que falhar.
    """
    from dataclasses import fields as _fields

    validas = {f.name for f in _fields(Config)}
    saida: dict[str, object] = {}
    for par in pares or []:
        chave, _, valor = par.partition("=")
        chave = chave.strip()
        if not chave or "=" not in par:
            raise ConfigError(f"--set espera chave=valor (recebi {par!r})")
        if chave not in validas:
            raise ConfigError(
                f"--set {chave}: chave desconhecida de configuração "
                f"(ex.: speed_profile, nuclei_mode, endpoint_depth)"
            )
        texto = valor.strip()
        if texto.lower() in ("true", "false"):
            saida[chave] = texto.lower() == "true"
        elif texto.lstrip("-").isdigit():
            saida[chave] = int(texto)
        else:
            saida[chave] = texto
    return saida


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _setup_logging(args.verbose, args.quiet)

    try:
        overrides = {"db_path": args.db, "data_dir": args.data_dir}
        pares = list(getattr(args, "set", None) or []) + list(
            getattr(args, "set_scan", None) or []
        )
        overrides.update(_parse_overrides(pares))
        cfg = Config.load(
            home=args.home,
            config_file=args.config,
            overrides=overrides,
        )
    except ConfigError as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 2

    try:
        return int(args.func(args, cfg))
    except (ConfigError, ScopeError, FileNotFoundError, KeyError) as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("interrompido pelo usuário", file=sys.stderr)
        return 130
