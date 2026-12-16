"""Gate de saúde do caminho de DNS.

Motivação real (observada em rodada de validação): com os resolvers públicos
bloqueados no egress da rede, o `dnsx` não resolveu **nada** — nem `one.one.one.one`.
O pipeline, sem essa checagem, concluiu a rodada com sucesso e gravou 25 mil
observações `dns_status = no_answer`, ou seja, um relatório inteiro de falsos
"registro obsoleto / candidato a subdomain takeover".

Regra: antes de coletar, provar que o caminho de resolução funciona usando nomes de
controle que **obrigatoriamente** resolvem. Se não resolverem, a rodada é abortada —
não se registra ausência de DNS que não foi medida.
"""

from __future__ import annotations

import logging
import socket
from dataclasses import dataclass, field
from pathlib import Path

from .collectors.base import CollectorContext
from .keys import canon_host

log = logging.getLogger("asm")


@dataclass
class TcpHealth:
    """Resultado do gate de TCP (varredura de porta)."""

    ok: bool
    reason: str = ""
    checked: bool = False
    controls_ok: list[str] = field(default_factory=list)
    controls_failed: list[str] = field(default_factory=list)
    tool_run_id: int | None = None

    def as_dict(self) -> dict:
        return {
            "ok": self.ok,
            "checked": self.checked,
            "reason": self.reason,
            "controls_ok": self.controls_ok,
            "controls_failed": self.controls_failed,
        }


def check_tcp(ctx: CollectorContext, *, timeout_s: int | None = None) -> TcpHealth:
    """Prova que o caminho de TCP responde ANTES de varrer porta — por **socket**, sem ferramenta.

    Mesma lição do gate de DNS (§6.1) aplicada ao TCP: em rede mediada (WSL com SYN cru, egress
    com allowlist) a varredura devolve "filtrado" para tudo, inclusive para um controle
    comprovadamente aberto. Sem esta prova, o relatório diria "nenhuma porta aberta" quando o
    problema é o meu caminho.

    Controle: `port_scan_control` no config, ex. `203.0.113.x:443`, **dentro do escopo**.
    Sem controle configurado, o gate avisa que não verificou (e a rodada segue).

    **Por que socket e não uma ferramenta** (D70): o gate era o `naabu` e, numa rodada que só
    tinha o gate, o coletor procurava alvo no DNS da rodada (vazio), não invocava nada e
    concluía "controle não respondeu" — abortando TODA varredura de porta. Gate tem de ser
    controle INDEPENDENTE do que ele valida; com `socket.create_connection` ele não depende de
    ferramenta, de coletor nem de dados da rodada — e leva milissegundos.
    """
    controls = [c for c in (ctx.cfg.port_scan_control or []) if c]
    if not controls:
        log.warning(
            "gate de TCP não verificado: `port_scan_control` vazio. Configure um serviço "
            "comprovadamente aberto (dentro do escopo) para validar o caminho de TCP."
        )
        return TcpHealth(ok=True, checked=False, reason="sem controle configurado")
    if not ctx.cfg.tcp_gate_enabled:
        return TcpHealth(ok=True, checked=False, reason="gate desligado na configuração")
    if ctx.dry_run:
        return TcpHealth(
            ok=True, checked=False, reason="simulação (--dry-run): gate de TCP não executado"
        )

    prazo = float(timeout_s or ctx.cfg.tcp_gate_timeout_s)
    ok: list[str] = []
    falhou: list[str] = []
    fora: list[str] = []
    for item in controls:
        host, _, porta = item.partition(":")
        host, porta = host.strip(), (porta.strip() or "443")
        if not host:
            continue
        if not ctx.scope.ip_in_scope(host):
            fora.append(item)
            continue
        try:
            with socket.create_connection((host, int(porta)), timeout=prazo):
                ok.append(item)
        except (OSError, ValueError):
            falhou.append(item)

    if not ok and not falhou:
        return TcpHealth(
            ok=True,
            checked=False,
            reason=(
                "controle de TCP fora do escopo ("
                + ", ".join(fora[:3])
                + ") — não verificado"
            ),
        )
    saude = TcpHealth(
        ok=bool(ok),
        checked=True,
        controls_ok=ok,
        controls_failed=falhou,
        reason=(
            f"{len(ok)} de {len(ok) + len(falhou)} controle(s) responderam em até "
            f"{prazo:.0f}s"
            if ok
            else "nenhum controle respondeu"
        ),
    )
    if ok:
        log.info("gate de TCP OK: %s (%s)", ", ".join(ok), saude.reason)
    else:
        saude.reason = (
            "nenhuma porta do controle respondeu ("
            + ", ".join(falhou[:3])
            + f") em até {prazo:.0f}s. Varredura de porta abortada: 'filtrada' aqui seria "
            "falso negativo do MEU caminho, não fato do alvo."
        )
    return saude


@dataclass
class HealthResult:
    ok: bool
    reason: str = ""
    resolver_source: str = ""
    resolvers: list[str] = field(default_factory=list)
    controls_ok: list[str] = field(default_factory=list)
    controls_failed: list[str] = field(default_factory=list)
    apex_failed: list[str] = field(default_factory=list)
    tool_run_id: int | None = None

    @property
    def resolver_label(self) -> str:
        if self.resolvers:
            return f"{self.resolver_source}: {','.join(self.resolvers)}"
        return self.resolver_source or "desconhecido"

    def as_dict(self) -> dict:
        return {
            "ok": self.ok,
            "reason": self.reason,
            "resolver_source": self.resolver_source,
            "resolvers": self.resolvers,
            "controls_ok": self.controls_ok,
            "controls_failed": self.controls_failed,
            "apex_failed": self.apex_failed,
        }


def check_dns(ctx: CollectorContext, *, timeout_s: int = 120) -> HealthResult:
    """Verifica se o caminho de DNS responde. Roda como passo auditável (`dns_health`)."""
    cfg, scope, runner = ctx.cfg, ctx.scope, ctx.runner
    public_controls = [c for c in (cfg.dns_control_names or []) if c]
    apexes = list(scope.domains)
    controls = list(dict.fromkeys([*apexes, *public_controls]))
    resolvers, source = cfg.effective_resolvers()
    result_health = HealthResult(ok=False, resolver_source=source, resolvers=resolvers)

    if not resolvers and not cfg.allow_public_dns_resolvers:
        result_health.reason = (
            "nenhum resolver DNS configurado e --allow-public-resolvers não foi usado. "
            "O dnsx cairia em resolvers públicos (8.8.8.8/1.1.1.1), o que falha em rede "
            "corporativa isolada e vaza consulta. Configure dnsx_resolvers ou garanta "
            "que /etc/resolv.conf contenha um nameserver."
        )
        return result_health

    input_path, digest, count = runner.write_input("dns_health", controls)
    argv = [
        runner.tool_path("dnsx"),
        "-l",
        str(input_path),
        "-a",
        "-json",
        "-silent",
        "-nc",
        "-duc",
        "-t",
        "10",
        "-timeout",
        str(cfg.dnsx_timeout_s),
        "-retry",
        str(cfg.dnsx_retry),
    ]
    if resolvers:
        argv += ["-r", ",".join(resolvers)]

    run = runner.run(
        step="dns_health",
        tool="dnsx",
        argv=argv,
        tier=1,
        targets=controls,
        target_kind="host",
        allow_targets=public_controls,
        timeout_s=timeout_s,
        input_path=input_path,
        input_sha256=digest,
        input_count=count,
    )
    result_health.tool_run_id = run.tool_run_id

    if run.status != "ok":
        result_health.reason = (
            f"o binário dnsx não executou com sucesso ({run.status}"
            f"{': ' + run.error if run.error else ''})"
        )
        return result_health

    resolved = {canon_host(obj.get("host", "")) for obj in run.json_lines()}
    resolved.discard("")
    result_health.controls_ok = sorted(c for c in controls if canon_host(c) in resolved)
    result_health.controls_failed = sorted(c for c in controls if canon_host(c) not in resolved)

    public_failed = [c for c in public_controls if canon_host(c) not in resolved]
    result_health.apex_failed = [d for d in apexes if canon_host(d) not in resolved]

    if not resolved:
        result_health.reason = (
            "nenhum nome de controle resolveu — o caminho de DNS está quebrado. "
            "Rodada abortada: registrar 'sem DNS' aqui seria falso positivo em massa. "
            f"Resolvers testados: {result_health.resolver_label}"
        )
        return result_health

    if public_failed:
        result_health.reason = (
            f"controle(s) público(s) sem resolução: {', '.join(public_failed)}. "
            "Sinal de resolver bloqueado/instável ou de vazamento de consulta bloqueado. "
            "Rodada abortada para não gravar ausência de DNS não medida."
        )
        return result_health

    result_health.ok = True
    if result_health.apex_failed:
        result_health.reason = (
            f"apex sem resposta DNS: {', '.join(result_health.apex_failed)} "
            "(pode ser legítimo; os controles públicos responderam)"
        )
    log.info(
        "gate de DNS OK (%d/%d controles) via %s",
        len(result_health.controls_ok),
        len(controls),
        result_health.resolver_label,
    )
    return result_health


def record_health(ctx: CollectorContext, health: HealthResult) -> None:
    """Persiste o resultado do gate nos domínios do escopo (auditável e diffável)."""
    value = "ok" if health.ok else "failed"
    anchors = [(f"domain:{d}", "domain", d) for d in ctx.scope.domains]
    if not anchors:
        anchors = [ctx.scope.measurement_anchor()]
    for dkey, entity_type, domain in anchors:
        ctx.store.observe(ctx.run_id, dkey, entity_type, "dns_health", value, label=domain)
        ctx.store.observe(
            ctx.run_id, dkey, entity_type, "dns_resolver", health.resolver_label, label=domain
        )
        if health.apex_failed and domain in health.apex_failed:
            ctx.store.observe(
                ctx.run_id, dkey, "domain", "flag", "apex_sem_dns", label=domain
            )
    ctx.conn.commit()
