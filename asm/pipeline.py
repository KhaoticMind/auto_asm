"""Orquestração da rodada.

Uma rodada = um `run_id` no banco canônico. O pipeline é determinístico e
resumível: cada passo é idempotente (as observações têm chave única por rodada), e
todas as execuções ficam registradas em `tool_runs`.

Ordem atual (tier 0 -> 1): subfinder -> wildcard_dns -> dnsx -> normalização.
Passos de tier 2/3 (nmap/nuclei/...) entram como novos coletores.
"""

from __future__ import annotations

import logging
import sqlite3
from dataclasses import dataclass, field
from typing import Any, Sequence

from .annotate import annotate_run
from .audit import AuditReport, audit_run
from .carryover import seed_endpoints, seed_hosts, seed_ips, seed_services
from .collectors import CollectorContext, all_collectors
from .collectors.base import StepStats
from .collectors.dnsx import DnsxCollector
from .collectors.httpx import HttpxCollector
from .collectors.tlsx import TlsxCollector
from .config import Config
from .health import check_dns, check_tcp, record_health
from .keys import domain_key, host_key
from .normalize import ClassifyStats, classify
from .policy import TIER_NAMES, tier_of
from .runner import Runner
from .scope import Scope, ScopeError
from .store import Store


@dataclass
class ScanSummary:
    run_id: int
    status: str
    scope_name: str
    authorization_ref: str
    tier_max: int
    dry_run: bool
    steps: list[dict[str, Any]] = field(default_factory=list)
    classify: dict[str, Any] = field(default_factory=dict)
    providers: dict[str, Any] = field(default_factory=dict)
    fingerprints: dict[str, Any] = field(default_factory=dict)
    stats: dict[str, Any] = field(default_factory=dict)
    audit: dict[str, Any] = field(default_factory=dict)
    health: dict[str, Any] = field(default_factory=dict)
    tcp_health: dict[str, Any] = field(default_factory=dict)
    db_path: str = ""
    run_dir: str = ""
    warnings: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "status": self.status,
            "scope": self.scope_name,
            "authorization_ref": self.authorization_ref,
            "tier_max": self.tier_max,
            "dry_run": self.dry_run,
            "steps": self.steps,
            "classify": self.classify,
            "providers": self.providers,
            "fingerprints": self.fingerprints,
            "health": self.health,
            "tcp_health": self.tcp_health,
            "stats": self.stats,
            "audit": self.audit,
            "db_path": self.db_path,
            "run_dir": self.run_dir,
            "warnings": self.warnings,
        }


def select_collectors(
    only: Sequence[str] | None = None,
    skip: Sequence[str] | None = None,
) -> list:
    """Seleciona coletores validando dependências de `--only`."""
    available = {c.name: c for c in all_collectors()}
    if only:
        unknown = [name for name in only if name not in available]
        if unknown:
            raise ScopeError(
                f"passo(s) desconhecido(s): {', '.join(unknown)} "
                f"(disponíveis: {', '.join(available)})"
            )
        chosen = list(only)
        # inclui dependências recursivamente, preservando a ordem canônica
        changed = True
        while changed:
            changed = False
            for name in list(chosen):
                for dep in available[name].requires:
                    if dep not in chosen:
                        chosen.append(dep)
                        changed = True
        selected = [c for c in all_collectors() if c.name in chosen]
    else:
        selected = list(all_collectors())
    if skip:
        selected = [c for c in selected if c.name not in set(skip)]
    return selected


def run_scan(
    cfg: Config,
    scope: Scope,
    store: Store,
    *,
    only: Sequence[str] | None = None,
    skip: Sequence[str] | None = None,
    max_tier: int | None = None,
    notes: str | None = None,
    dry_run: bool = False,
    allow_unauthorized: bool = False,
    allow_public_resolvers: bool = False,
    check_health: bool = True,
    resume_run_id: int | None = None,
    logger: logging.Logger | None = None,
) -> ScanSummary:
    log = logger or logging.getLogger("asm")
    cfg.allow_public_dns_resolvers = allow_public_resolvers

    collectors = select_collectors(only, skip)
    if not collectors:
        raise ScopeError("nenhum passo selecionado")

    # tier efetivo: nunca acima do escopo declarado
    effective_tier = min(int(scope.tier_max), int(max_tier)) if max_tier is not None else int(scope.tier_max)
    scope.tier_max = effective_tier

    # passo acima do tier_max é PULADO, não erro: o escopo manda. Só é erro se o
    # operador pediu aquele passo de propósito (`--only`).
    explicitly_requested = set(only or [])
    acima = [c for c in collectors if int(c.tier) > effective_tier]
    if acima:
        pedidos = [c.name for c in acima if c.name in explicitly_requested]
        if pedidos:
            raise ScopeError(
                f"passo(s) {', '.join(pedidos)} são tier "
                f"{acima[0].tier} e o escopo limita a tier {effective_tier}"
            )
        log.info(
            "passos acima do tier_max=%d pulados: %s",
            effective_tier,
            ", ".join(c.name for c in acima),
        )
        collectors = [c for c in collectors if int(c.tier) <= effective_tier]
        # quem depende de um passo pulado também sai (nmap sem varredura não faz sentido)
        nomes = {c.name for c in collectors}
        collectors = [c for c in collectors if all(r in nomes for r in c.requires)]

    _preflight(scope, collectors, allow_unauthorized, cfg)

    retomando = resume_run_id is not None
    if retomando:
        # RETOMAR É CONTINUAR A MESMA RODADA: nada de rodada nova. O que já foi medido nesta
        # rodada fica, e cada etapa recebe apenas os alvos pendentes.
        run_id = int(resume_run_id)
        if not dry_run:
            store.conn.execute(
                "UPDATE runs SET status = 'running', finished_at = NULL WHERE id = ?",
                (run_id,),
            )
            store.conn.commit()
        # dry-run na retomada é permitido de propósito: é o jeito de VER o que está pendente
        # sem medir nada (nenhuma linha de rodada é tocada nesse caso)
        log.info(
            "== retomada da rodada %d%s (cada etapa recebe só os alvos pendentes)",
            run_id,
            " [simulação]" if dry_run else "",
        )
    else:
        run_id = store.start_run(
            scope, effective_tier, notes=notes, config_hash=cfg.hash(),
            status="planned" if dry_run else "running",
        )
    run_dir = cfg.run_dir(run_id)
    runner = Runner(
        store.conn, cfg, scope, run_id, run_dir, logger=log, dry_run=dry_run
    )
    ctx = CollectorContext(
        cfg=cfg, scope=scope, store=store, runner=runner, conn=store.conn,
        run_id=run_id, logger=log, dry_run=dry_run, resume=retomando,
    )

    summary = ScanSummary(
        run_id=run_id,
        status="planned" if dry_run else "running",
        scope_name=scope.name,
        authorization_ref=scope.authorization_ref,
        tier_max=effective_tier,
        dry_run=dry_run,
        db_path=str(cfg.db_path),
        run_dir=str(run_dir),
    )

    _seed_scope_entities(store, scope, run_id)
    _record_run_context(store, scope, cfg, run_id)
    # toda entidade nova herda o domínio-raiz do escopo (agrupamento do relatório)
    store.root_domain_fn = scope.root_domain
    healed = store.backfill_root_domains()
    if healed:
        log.info("root_domain preenchido para %d entidade(s)", healed)
    # o veredito de exclusão vale por rodada: recomeça limpo a cada rodada
    store.reset_exclusions(root_domains=list(scope.domains))

    needs_dns = any(int(c.tier) >= 1 for c in collectors)
    if check_health and needs_dns and not dry_run:
        log.info("== gate de saúde do caminho de DNS (controles obrigatórios)")
        health = check_dns(ctx)
        record_health(ctx, health)
        summary.steps.append(
            {
                "step": "dns_health",
                "tool": "dnsx",
                "tier": 1,
                "status": "ok" if health.ok else "error",
                "inputs": len(health.controls_ok) + len(health.controls_failed),
                "kept": len(health.controls_ok),
                "observations_new": 0,
                "duration_ms": 0,
                "reason": health.reason or None,
                "messages": [f"resolver: {health.resolver_label}"],
            }
        )
        summary.health = health.as_dict()
        if not health.ok:
            log.error("GATE DE DNS REPROVADO: %s", health.reason)
            summary.status = "failed"
            summary.warnings.append(f"rodada abortada pelo gate de DNS: {health.reason}")
            store.finish_run(run_id, "failed", runner.versions())
            summary.stats = store.run_stats(run_id)
            return summary
        if health.reason:
            summary.warnings.append(health.reason)
    elif check_health and needs_dns and dry_run:
        summary.warnings.append("gate de DNS não é executado em --dry-run")
    elif check_health is False and needs_dns:
        log.warning("gate de saúde de DNS desativado explicitamente")
        summary.warnings.append(
            "gate de saúde de DNS desativado (--skip-dns-health): ausência de DNS não foi validada"
        )

    had_errors = False
    tier2_verdict: bool | None = None  # gate de TCP, avaliado uma vez, preguiçosamente
    for collector in collectors:
        # carry-over (memória de candidatos): semeia ANTES do passo que mede —
        # o dnsx re-mede os hosts que a fonte passiva não trouxe; o
        # endpoint_http re-mede os caminhos vivos dos hosts vivos da rodada;
        # o ptr_lookup re-consulta IPs de rodadas anteriores (modo observed);
        # o nmap re-sonda (ip, porta) abertos antes, com o gate de TCP já
        # avaliado pelo nmap_sweep (dependência) — nunca se o gate reprou.
        if collector.name == "dnsx":
            seed_hosts(store, run_id, scope, cfg, log, dry_run=dry_run)
        elif collector.name == "endpoint_http":
            seed_endpoints(store, run_id, scope, cfg, log, dry_run=dry_run)
        elif collector.name == "ptr_lookup":
            seed_ips(store, run_id, scope, cfg, log, dry_run=dry_run)
        elif collector.name == "nmap" and tier2_verdict is not False:
            seed_services(store, run_id, scope, cfg, log, dry_run=dry_run)
        # antes do primeiro passo que VARRE PORTA, provar que o caminho de TCP responde
        if getattr(collector, "needs_tcp_gate", False):
            if tier2_verdict is None:
                tcp = check_tcp(ctx)
                anchor_key, anchor_type, anchor_label = scope.measurement_anchor()
                tier2_verdict = tcp.ok
                summary.tcp_health = tcp.as_dict()
                if not tcp.ok:
                    log.error("GATE DE TCP REPROVADO: %s", tcp.reason)
                    had_errors = True
                    summary.warnings.append(f"varredura de porta abortada: {tcp.reason}")
                    store.observe(
                        run_id,
                        anchor_key,
                        anchor_type,
                        "flag",
                        "tcp_gate_failed",
                    )
                    store.conn.commit()
                else:
                    # o gate não é ferramenta: o veredito dele vira FATO da rodada
                    alvo = anchor_key
                    store.observe(run_id, alvo, anchor_type, "tcp_gate", "ok", label=anchor_label)
                    for controle in tcp.controls_ok:
                        store.observe(run_id, alvo, anchor_type, "tcp_gate_control", controle, label=anchor_label)
                    store.observe(
                        run_id, alvo, anchor_type, "tcp_gate_timeout_s",
                        str(int(cfg.tcp_gate_timeout_s)),
                    )
                    store.conn.commit()
                    if tcp.reason:
                        summary.warnings.append(f"gate de TCP: {tcp.reason}")
                if not tcp.ok:
                    summary.warnings.append(f"gate de TCP: {tcp.reason}")
            if not tier2_verdict:
                summary.steps.append(
                    StepStats(
                        step=collector.name,
                        tool=collector.tool,
                        tier=collector.tier,
                        status="skipped",
                        reason="gate de TCP reprovado (caminho não provado)",
                    ).as_dict()
                )
                continue
        log.info(
            "== passo '%s' (tier %d/%s) — %s",
            collector.name,
            collector.tier,
            TIER_NAMES.get(collector.tier, "?"),
            collector.description,
        )
        try:
            stats: StepStats = collector.run(ctx)
        except Exception as exc:  # um passo não pode derrubar a rodada inteira
            log.exception("passo '%s' falhou", collector.name)
            had_errors = True
            summary.steps.append(
                StepStats(
                    step=collector.name,
                    tool=collector.tool,
                    tier=collector.tier,
                    status="error",
                    reason=f"{type(exc).__name__}: {exc}",
                ).as_dict()
            )
            summary.warnings.append(f"passo '{collector.name}' falhou: {exc}")
            continue
        summary.steps.append(stats.as_dict())
        if stats.status in ("error", "timeout", "denied", "stalled", "done_with_errors"):
            had_errors = True
            summary.warnings.append(
                f"passo '{collector.name}' incompleto: {stats.reason or stats.status}"
            )

    if not dry_run:
        # FECHAR O CICLO DE DESCOBERTA NA MESMA RODADA (D85): nomes sugeridos por fontes
        # que rodam DEPOIS do dnsx (SAN de certificado, caminhada NSEC, promoção de PTR,
        # host alcançado pelo crawl) não recebiam resolução nem caracterização até a
        # rodada seguinte — a fila de execução é linear.
        for st in _close_discovery(ctx):
            summary.steps.append(st.as_dict())
            if st.status in ("error", "timeout", "denied", "stalled", "done_with_errors"):
                had_errors = True
                summary.warnings.append(
                    f"fechamento de descoberta incompleto: {st.reason or st.status}"
                )

        classify_stats: ClassifyStats = classify(store, run_id, scope, cfg, logger_=log)
        summary.classify = classify_stats.as_dict()
        # derivações offline sobre o que já foi coletado (provedor/ASN e atribuição de serviço)
        derived = annotate_run(store, run_id, cfg, logger=log)
        summary.providers = derived["derivations"].get("providers", {})
        summary.fingerprints = derived["derivations"].get("fingerprints", {})
        # Uma seleção de etapas não mede todo o escopo: ausência em coleta parcial não
        # prova desaparecimento. Registrar também para o replay do histórico.
        partial = bool(only or skip or max_tier is not None or had_errors)
        anchor_key, anchor_type, anchor_label = scope.measurement_anchor()
        store.observe(run_id, anchor_key, anchor_type, "history_coverage",
                      "partial" if partial else "full", label=anchor_label)
        closed = 0 if partial else store.close_absent(run_id)
        if partial:
            log.info("coleta parcial ou com erro: ausências não encerram histórico")
        if closed:
            log.info("%d atributo(s) deixaram de ser observados nesta rodada", closed)
        else:
            log.info("nenhum atributo deixou de ser observado nesta rodada")

        # Veredito da MEDIÇÃO, gravado na rodada: sem ele, "o ambiente mudou" e "eu não
        # medi" ficam indistinguíveis — foi o que custou 16 rodadas de histórico.
        audit = audit_run(store, run_id, cfg)
        _record_audit(store, scope, run_id, audit)
        summary.audit = audit.as_dict()
        if not audit.is_ok():
            log.warning("AUDITORIA DA MEDIÇÃO: %s", audit.verdict.upper())
            for reason in audit.reasons:
                log.warning("  - %s", reason)
            summary.warnings.append(
                f"medição {audit.verdict}: " + "; ".join(audit.reasons[:3])
            )

    status = "planned" if dry_run else ("done_with_errors" if had_errors else "done")
    store.finish_run(run_id, status, runner.versions())
    summary.status = status
    summary.stats = store.run_stats(run_id)
    return summary


def _close_discovery(ctx: CollectorContext) -> list[StepStats]:
    """Fechamento do ciclo de descoberta na MESMA rodada (D85).

    A fila de execução é linear: SAN de certificado (tlsx), caminhada NSEC
    (dnssec_walk), promoção de PTR e host alcançado pelo crawl (katana) nascem DEPOIS
    do dnsx — esses nomes ficavam sem resolução/caracterização até a rodada seguinte,
    e em modo contínuo cada ciclo começava com dado velho. Aqui roda um laço limitado:

    1. `dnsx_close` resolve os pendentes (`Store.discovery_pending`: fonte de
       descoberta nesta rodada + sem `dns_status` nela — critério por rodada);
    2. os recém-endereçados recebem caracterização (`httpx_close` + `tlsx_close`) —
       certificado lido aqui pode revelar SAN novo, que volta à fila no passo 1;
    3. repete até `discovery_close_rounds` (0 desliga; o excedente é contado em
       `discovery_close_pendentes`, nunca sumido).

    Um passo falho não derruba a rodada: o veredito dele volta para o chamador.
    """
    store, run_id = ctx.store, ctx.run_id
    rodadas = max(0, int(ctx.cfg.discovery_close_rounds))
    anchor_key, anchor_type, anchor_label = ctx.scope.measurement_anchor()
    passos: list[StepStats] = []
    caracterizados: set[str] = set()
    atendidos = 0

    def _rodar(factory, **kwargs) -> StepStats | None:
        try:
            return factory(**kwargs).run(ctx)
        except Exception as exc:  # o fechamento nunca derruba a rodada
            ctx.logger.exception("fase de fechamento de descoberta falhou")
            return StepStats(
                step=kwargs.get("name", "?"), tool="?", tier=1,
                status="error", reason=f"{type(exc).__name__}: {exc}",
            )

    for i in range(1, rodadas + 1):
        pendentes = store.discovery_pending(run_id)
        if not pendentes:
            break
        ctx.logger.info(
            "== fechamento de descoberta %d/%d: %d nome(s) pendente(s) de DNS",
            i, rodadas, len(pendentes),
        )
        atendidos += len(pendentes)
        st = _rodar(DnsxCollector, name="dnsx_close", only_targets=pendentes)
        if st is not None:
            passos.append(st)
        # recém-endereçados (têm A/AAAA nesta rodada) que ainda não foram caracterizados
        pendentes_set = set(pendentes)
        enderecados = [
            h for h in store.addressed_hosts(run_id, scope=ctx.scope)
            if h in pendentes_set and h not in caracterizados
        ]
        if enderecados:
            for factory, step in ((HttpxCollector, "httpx_close"), (TlsxCollector, "tlsx_close")):
                st = _rodar(factory, name=step, only_targets=enderecados)
                if st is not None:
                    passos.append(st)
            caracterizados.update(enderecados)

    # a política e o resultado do fechamento são registrados SEMPRE (família D59: a
    # política da etapa entra na régua; "0 pendentes" é fato, não silêncio)
    store.observe(run_id, anchor_key, anchor_type, "discovery_close_rounds", str(rodadas))
    store.observe(run_id, anchor_key, anchor_type, "discovery_close_nomes", str(atendidos))
    store.observe(run_id, anchor_key, anchor_type, "discovery_close_caracterizados",
                  str(len(caracterizados)))
    resto = store.discovery_pending(run_id)
    store.observe(run_id, anchor_key, anchor_type, "discovery_close_pendentes", str(len(resto)))
    if resto:
        if rodadas:
            ctx.logger.warning(
                "fechamento de descoberta: %d nome(s) ficaram pendentes "
                "(limite de %d rodada(s))", len(resto), rodadas,
            )
        else:
            ctx.logger.info(
                "fechamento de descoberta desligado: %d nome(s) descoberto(s) tarde "
                "ficam sem resolução nesta rodada", len(resto),
            )
    store.conn.commit()
    return passos


def _preflight(
    scope: Scope, collectors: Sequence, allow_unauthorized: bool, cfg: Config | None = None
) -> None:
    """Falha ANTES de criar a rodada se o escopo não autoriza o que foi pedido."""
    problems: list[str] = []
    # Procedência de faixa: melhor falhar agora do que depois de coletar tier 1 inteiro.
    # Só se aplica quando a rodada realmente vai varrer espaço declarado.
    if cfg is not None:
        # `nmap_sweep` varre o ESPAÇO DECLARADO: faixa sem procedência de autorização é erro
        # de preflight, não surpresa no meio da varredura (D27).
        sweeps_declared = any(
            getattr(c, "sweeps_declared_space", False) for c in collectors
        )
        falta = scope.unauthorized_cidrs()
        if sweeps_declared and falta:
            problems.append(
                "varredura de espaço declarado exige `authorized_by` em cada faixa; "
                f"sem procedência: {', '.join(falta)}"
            )
    for collector in collectors:
        tier = int(collector.tier)
        if tier > scope.tier_max:
            problems.append(
                f"passo '{collector.name}' é tier {tier} ({TIER_NAMES.get(tier)}) "
                f"e o escopo limita a tier {scope.tier_max}"
            )
    needs_auth = any(int(c.tier) >= 1 for c in collectors)
    if needs_auth and not scope.is_authorized() and not allow_unauthorized:
        problems.append(
            "escopo sem 'authorization_ref' e há passos de tier>=1. "
            "Declare a autorização/ROE ou use --allow-unauthorized (laboratório)."
        )
    if problems:
        raise ScopeError("pré-condições não atendidas:\n - " + "\n - ".join(problems))


def _record_run_context(store: Store, scope: Scope, cfg: Config, run_id: int) -> None:
    """Grava DE ONDE e COMO a coleta saiu: vantage e perfil de velocidade.

    Os dois entram na identidade da medição: comparar vantages ou perfis diferentes mistura
    "mudou o ambiente" com "mudei de observador" — foi o que custou 16 rodadas de histórico.
    """
    import socket

    label = (cfg.vantage_label or "").strip() or f"host:{socket.gethostname()}"
    resolvers, source = cfg.effective_resolvers()
    anchors = [(f"domain:{d}", "domain", d) for d in scope.domains]
    if not anchors:
        anchors = [scope.measurement_anchor()]
    for key, entity_type, domain in anchors:
        store.observe(
            run_id, key, entity_type, "vantage", label, label=domain
        )
        store.observe(
            run_id,
            key,
            entity_type,
            "vantage_resolver",
            f"{source}: {','.join(resolvers) or '-'}",
            label=domain,
        )
        store.observe(
            run_id,
            key,
            entity_type,
            "speed_profile",
            str(cfg.speed_profile or "normal").strip().lower(),
            label=domain,
        )
    store.conn.commit()


def _record_audit(store: Store, scope: Scope, run_id: int, audit: AuditReport) -> None:
    """Grava o veredito da medição no escopo da rodada (fato auditável, não log)."""
    key, entity_type, label = scope.measurement_anchor()

    def ob(attribute: str, value: str) -> Observation:
        return (key, entity_type, label, attribute, value)

    observations = [
        ob("measurement_verdict", audit.verdict),
        ob("dns_inconclusive_ratio", f"{audit.inconclusive.get('ratio', 0):.4f}")
        if audit.inconclusive
        else None,
    ]
    for reason in audit.reasons:
        observations.append(ob("measurement_reason", reason))
    for step in audit.steps:
        if step.expectation in ("high", "low", "grow"):
            observations.append(
                ob("step_yield", f"{step.step} {step.ratio:.3f} {step.verdict}")
            )
    store.observe_many(run_id, [o for o in observations if o])
    store.conn.commit()


def _seed_scope_entities(store: Store, scope: Scope, run_id: int) -> None:
    """Materializa o escopo como ativos: domínio-raiz e o apex de cada domínio."""
    for domain in scope.domains:
        dkey = domain_key(domain)
        store.observe(run_id, dkey, "domain", "scope", scope.name, label=domain, root_domain=domain)
        store.observe(
            run_id, dkey, "domain", "authorization_ref", scope.authorization_ref or "(sem)"
        )
        akey = host_key(domain)
        store.observe(run_id, akey, "host", "role", "apex", label=domain, root_domain=domain)
    store.conn.commit()
