"""Auditoria da MEDIÇÃO da rodada: quanto cada etapa conseguiu medir, e o veredito.

Motivo (defeito real, medido): uma rodada gravou **39 respostas HTTP de 868 nomes** e o
banco aceitou isso como fato. Os mesmos nomes, com as **mesmas flags**, devolveram 24–31%
depois. O dado estava fiel ao que foi medido — o problema é que "não medi" ficava
indistinguível de "não existe", e nada avisava.

O veredito é **comparativo** (distribuição das rodadas anteriores do mesmo escopo) e
**declarado pela própria etapa** (`yield_expectation` no coletor), não por conhecimento de
rede específica — nenhuma linha aqui sabe do provedor de ninguém.

Regras:

* `high` — a maioria da entrada deveria produzir saída (resolução DNS, HTTP, TLS);
* `low`  — saída baixa é o esperado (varredura de descoberta: 65k endereços e 3 vivos);
* `grow` — enumeração/descoberta (subfinder, wildcard, crawl, IP): a saída tende a crescer,
  então aproveitamento não é régua. O que se julga aqui é **queda do rendimento absoluto**
  contra o máximo histórico comparável — foi assim que um crawl que devolveu 1.198 linhas
  contra 3.967 passou sem aviso;
* `n/a`  — a saída não é comparável com a entrada (nmap, gate de TCP).

Além do aproveitamento por etapa, um sinal independente de etapa: a fração de **respostas
inconclusivas** de DNS (`no_answer`). Resolver que não responde é falha de medição — um
nome desativado responde NXDOMAIN, que é *resposta*.
"""

from __future__ import annotations

import json

import statistics
from dataclasses import dataclass, field
from typing import Any, Sequence

from .collectors import collectors_by_name
from .config import Config
from .store import Store

# `n/a` = não julgada (política da etapa mudou): NÃO escala o veredito geral, porque não
# houve queda nem ausência dela — houve mudança de desenho, e comparar seria falso alarme.
VERDICT_ORDER = {"ok": 0, "n/a": 0, "suspeita": 1, "colapsada": 2}

EXPECTATION_LABEL = {
    "high": "alta",
    "low": "baixa",
    "grow": "cresce",
    "n/a": "-",
}


@dataclass
class StepYield:
    step: str
    tool: str
    inputs: int
    outputs: int
    expectation: str
    baseline: float | None      # maior aproveitamento já visto nesta etapa (histórico)
    median: float | None
    baseline_outputs: int | None = None
    # "política antiga → política nova" quando a referência foi excluída por política
    policy_changed: str = ""   # maior SAÍDA absoluta (etapa de descoberta)
    verdict: str = "ok"
    note: str = ""

    @property
    def ratio(self) -> float:
        return (self.outputs / self.inputs) if self.inputs else 0.0

    def as_dict(self) -> dict[str, Any]:
        return {
            "step": self.step,
            "tool": self.tool,
            "inputs": self.inputs,
            "outputs": self.outputs,
            "ratio": round(self.ratio, 4),
            "expectation": self.expectation,
            "baseline": round(self.baseline, 4) if self.baseline is not None else None,
            "baseline_outputs": self.baseline_outputs,
            "median": round(self.median, 4) if self.median is not None else None,
            "verdict": self.verdict,
            "note": self.note,
        }


@dataclass
class AuditReport:
    run_id: int
    verdict: str = "ok"
    reasons: list[str] = field(default_factory=list)
    steps: list[StepYield] = field(default_factory=list)
    history_runs: list[int] = field(default_factory=list)
    inconclusive: dict[str, Any] = field(default_factory=dict)
    seed_health: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "verdict": self.verdict,
            "reasons": self.reasons,
            "history_runs": self.history_runs,
            "inconclusive": self.inconclusive,
            "seed_health": self.seed_health,
            "steps": [s.as_dict() for s in self.steps],
        }

    def is_ok(self) -> bool:
        return self.verdict == "ok"


def _history_comparable(
    store: Store, history: list[int], step: str, min_inputs: int, current_inputs: int, tolerance: float
) -> list[tuple[int, int]]:
    """Histórico em ordem de grandeza comparável: `[(inputs, outputs), ...]`.

    Comparar rodada de 297 sementes com histórico de 3 sementes é comparar coisas
    diferentes. Sem este filtro, uma rodada `--only` (entrada pequena por construção)
    apareceria como queda de rendimento — falso alarme que treina o operador a ignorar o
    veredito. "Comparar como com como" é a parte que faltava.
    """
    if not history:
        return []
    marks = ",".join("?" for _ in history)
    # SOMA por rodada: etapa com várias invocações (bloco/lote) é comparada pelo TOTAL —
    # comparar o valor de um bloco com o total da rodada atual seria comparar coisas
    # diferentes (mesma família do "comparar como com como").
    linhas = store.conn.execute(
        f"SELECT SUM(input_count) AS input_count, SUM(stdout_lines) AS stdout_lines "
        f"FROM tool_runs WHERE step = ? AND run_id IN ({marks}) GROUP BY run_id",
        (step, *history),
    ).fetchall()
    tol = max(0.01, float(tolerance))
    piso = int(current_inputs * tol)
    # teto também: "mesma ordem de grandeza" é bidirecional. Sem ele, uma rodada de 3
    # sementes seria comparada com histórico de 293 — que é justamente o falso alarme
    # que este filtro existe para evitar.
    teto = int(current_inputs / tol) if current_inputs else 0
    # O piso ABSOLUTO (`min_inputs`) existe para não julgar entrada minúscula. Mas há etapa
    # cuja entrada é pequena POR DESENHO (o `wayback` tem 1 domínio, o `dnssec_walk` 1 zona):
    # exigir 20 ali desliga o julgamento para sempre — e foi assim que uma fonte de terceiro
    # que devolveu 0 URL (rodada 30) passou como `ok` contra 500 da rodada 29. O piso passa a
    # ser relativo à entrada atual: comparar 1 com 1 é comparável.
    piso_entrada = min(int(min_inputs), int(current_inputs))
    saida: list[tuple[int, int]] = []
    for linha in linhas:
        entradas = linha["input_count"] or 0
        if entradas >= piso_entrada and piso <= entradas <= teto:
            saida.append((entradas, linha["stdout_lines"] or 0))
    return saida


def _history_ratios(
    store: Store, history: list[int], step: str, min_inputs: int
) -> list[float]:
    if not history:
        return []
    marks = ",".join("?" for _ in history)
    # SOMA por rodada (ver `_history_comparable`): a etapa pode ter N invocações.
    rows = store.conn.execute(
        f"SELECT SUM(input_count) AS input_count, SUM(stdout_lines) AS stdout_lines "
        f"FROM tool_runs WHERE step = ? AND run_id IN ({marks}) GROUP BY run_id",
        (step, *history),
    ).fetchall()
    out = []
    for row in rows:
        inputs = row["input_count"] or 0
        # Régua histórica não pode vir de entrada pequena: um tlsx com 15 alvos marcou
        # 100% e passou a fazer toda rodada real parecer suspeita.
        if inputs >= int(min_inputs):
            out.append((row["stdout_lines"] or 0) / inputs)
    return out


def _resumo_politica(politica: dict[str, str]) -> str:
    """Resumo legível da política (para a nota do veredito): `-d=3 -kf=all -> -d=1`."""
    return "; ".join(f"{k}={v}" for k, v in sorted(politica.items()))


def _argv_politica(argv: Sequence[str], apenas: Sequence[str]) -> dict[str, str]:
    """Política derivada do **argv registrado** da etapa (`-d 3 -kf all` x `-d 1`).

    Fonte escolhida por ser retroativa: o argv está em `tool_runs` desde sempre, enquanto
    observação de política só existe depois que alguém a escreve (a rodada 5 foi executada
    antes de `endpoint_policy` nascer — e o falso alarme do `endpoints` estava lá).
    """
    interesse = set(apenas)
    itens: dict[str, str] = {}
    i = 0
    while i < len(argv):
        flag = str(argv[i])
        if flag in interesse:
            seguinte = str(argv[i + 1]) if i + 1 < len(argv) else ""
            if seguinte and not seguinte.startswith("-"):
                itens[flag] = seguinte
                i += 2
            else:
                itens[flag] = "on"     # flag booleana (`-all`, `-a`, `-aaaa`)
                i += 1
            continue
        i += 1
    return itens


def _politica_of(
    store: Store, run_id: int, step: str, collector: object
) -> dict[str, str]:
    """Política efetiva da etapa: argv registrado + atributos de cobertura declarados."""
    politica: dict[str, str] = {}
    apenas = tuple(getattr(collector, "policy_argv_keys", ()))
    row = store.conn.execute(
        "SELECT argv_json FROM tool_runs WHERE run_id = ? AND step = ? "
        "ORDER BY id DESC LIMIT 1",
        (run_id, step),
    ).fetchone()
    if row is not None:
        try:
            argv = json.loads(row["argv_json"] or "[]")
        except (TypeError, ValueError):
            argv = []
        if isinstance(argv, list):
            politica.update(_argv_politica(argv, apenas))
    attrs = tuple(getattr(collector, "policy_attrs", ()))
    if attrs:
        marcas = ",".join("?" * len(attrs))
        for linha in store.conn.execute(
            f"SELECT attribute, value FROM run_observations WHERE run_id = ? "
            f"AND attribute IN ({marcas})",
            (run_id, *attrs),
        ):
            politica.setdefault(str(linha["attribute"]), str(linha["value"]))
    return politica


def _classify(step: StepYield, cfg: Config) -> None:
    """Aplica o veredito da etapa.

    Duas réguas diferentes, de propósito:

    * `high`  — **aproveitamento** (saída/entrada): resolução, HTTP, TLS deveriam responder
      na maior parte da entrada;
    * `grow`  — **queda do rendimento absoluto** contra o máximo histórico comparável:
      enumeração/crawl não têm aproveitamento que sirva de régua, mas despencar de 3.967
      para 1.198 linhas é sinal — e passou sem aviso até agora.
    """
    if step.policy_changed:
        step.verdict = "n/a"
        step.note = (
            f"não julgada: política da etapa mudou ({step.policy_changed}) — comparar "
            "desenhos diferentes chamaria mudança de desenho de queda de medição"
        )
        return
    if step.expectation == "grow":
        base = step.baseline_outputs
        if not base:
            return
        if step.outputs < max(1, int(base * float(cfg.audit_collapse_factor))):
            step.verdict = "colapsada"
            step.note = (
                f"{step.outputs} de saída contra {base} já medido nesta etapa "
                f"({1 - step.outputs / base:.0%} de queda)"
            )
        elif step.outputs < base * float(cfg.audit_suspect_factor):
            step.verdict = "suspeita"
            step.note = f"{step.outputs} de saída contra {base} já medido nesta etapa"
        return
    if step.expectation != "high":
        return
    if step.inputs < int(cfg.audit_min_inputs):
        step.note = (
            f"entrada pequena ({step.inputs} < {int(cfg.audit_min_inputs)}): "
            "aproveitamento não julgado"
        )
        return
    ratio, base = step.ratio, step.baseline
    if base is None:
        # sem histórico: só o piso absoluto evita falso alarme em etapa nova
        if ratio < float(cfg.audit_hard_floor):
            step.verdict = "colapsada"
            step.note = (
                f"aproveitamento {ratio:.1%} abaixo do piso "
                f"{float(cfg.audit_hard_floor):.1%} (sem histórico para comparar)"
            )
        return
    if ratio < max(float(cfg.audit_hard_floor), base * float(cfg.audit_collapse_factor)):
        step.verdict = "colapsada"
        step.note = (
            f"{step.outputs} de {step.inputs} ({ratio:.1%}); esta etapa já mediu "
            f"{base:.1%} — queda de {1 - (ratio / base if base else 0):.0%}"
        )
    elif ratio < base * float(cfg.audit_suspect_factor):
        step.verdict = "suspeita"
        step.note = (
            f"{step.outputs} de {step.inputs} ({ratio:.1%}) contra "
            f"{base:.1%} já medido nesta etapa"
        )


def _inconclusive(store: Store, run_id: int, cfg: Config) -> dict[str, Any]:
    rows = store.conn.execute(
        "SELECT value, COUNT(*) AS n FROM run_observations "
        "WHERE run_id = ? AND attribute = 'dns_status' GROUP BY value",
        (run_id,),
    ).fetchall()
    counts = {row["value"]: row["n"] for row in rows}
    total = sum(counts.values())
    if total < int(cfg.audit_min_inputs):
        return {}
    unanswered = counts.get("no_answer", 0) + counts.get("SERVFAIL", 0)
    ratio = unanswered / total
    verdict = "ok"
    limit = float(cfg.audit_max_inconclusive)
    if ratio > min(0.95, limit * 2):
        verdict = "colapsada"
    elif ratio > limit:
        verdict = "suspeita"
    return {
        "status_counts": counts,
        "unanswered": unanswered,
        "total": total,
        "ratio": round(ratio, 4),
        "limit": limit,
        "verdict": verdict,
    }


def _profile_of(store: Store, run_id: int) -> str:
    linha = store.conn.execute(
        "SELECT value FROM run_observations WHERE run_id = ? AND attribute = 'speed_profile' "
        "ORDER BY rowid LIMIT 1",
        (run_id,),
    ).fetchone()
    return str(linha["value"]) if linha else ""


def _seed_health(store: Store, run_id: int, cfg: Config) -> dict[str, Any]:
    """Fração de sementes que NÃO foram medidas (sinal causal, não sintoma).

    Queda de rendimento pode ser mudança real do alvo; semente não alcançada é falha de
    medição, ponto. É este número que explica a queda — e o que permite dizer no diff
    "não visitei" em vez de "não existe".
    """
    linhas = store.conn.execute(
        "SELECT attribute, value FROM run_observations WHERE run_id = ? "
        "AND attribute IN ('endpoint_seeds_measured', 'endpoint_seeds_not_measured')",
        (run_id,),
    ).fetchall()
    valores = {linha["attribute"]: int(linha["value"]) for linha in linhas if linha["value"].isdigit()}
    if not valores:
        return {}
    medidas = valores.get("endpoint_seeds_measured", 0)
    faltando = valores.get("endpoint_seeds_not_measured", 0)
    total = medidas + faltando
    if not total:
        return {}
    razao = faltando / total
    limite = float(cfg.audit_max_inconclusive)
    verdict = "ok"
    if razao > min(0.95, limite * 2):
        verdict = "colapsada"
    elif razao > limite:
        verdict = "suspeita"
    return {
        "measured": medidas,
        "not_measured": faltando,
        "total": total,
        "ratio": round(razao, 4),
        "limit": limite,
        "verdict": verdict,
    }


def audit_run(store: Store, run_id: int, cfg: Config) -> AuditReport:
    """Audita o aproveitamento da rodada contra o histórico do mesmo escopo."""
    report = AuditReport(run_id=run_id)
    row = store.conn.execute(
        "SELECT scope_id FROM runs WHERE id = ?", (run_id,)
    ).fetchone()
    if row is not None:
        history = [
            r["id"]
            for r in store.conn.execute(
                "SELECT id FROM runs WHERE scope_id = ? AND id < ? "
                "AND status NOT IN ('planned', 'failed', 'stalled') ORDER BY id DESC LIMIT ?",
                (row["scope_id"], run_id, int(cfg.audit_window)),
            )
        ]
        report.history_runs = sorted(history)
        # "comparar como com como" também vale para o PERFIL: rodada `gentle` não é régua de
        # rodada `aggressive` (a diferença de rendimento seria perfil, não medição)
        atual = _profile_of(store, run_id)
        if atual:
            report.history_runs = [
                rid for rid in report.history_runs
                if _profile_of(store, rid) in (None, atual)
            ]

    registry = collectors_by_name()
    # AGREGADO por etapa: a varredura por bloco tem uma invocação por bloco (1.648 numa
    # rodada full) e o audit julgaria 1.648 "etapas" em vez de uma.
    for run in store.tool_runs_aggregated(run_id):
        step = run["step"]
        inputs = run["input_count"] or 0
        if not inputs or step in ("dns_health", "tcp_health"):
            continue
        collector = registry.get(step)
        expectation = getattr(collector, "yield_expectation", "n/a")
        # "comparar como com como" também vale para a POLÍTICA da etapa: crawlar em
        # profundidade 3 x 1, com `-all` x lista, catálogo v1 x v2 — rendimento diferente
        # por desenho. Só a referência COM política igual entra na régua.
        historico = list(report.history_runs)
        mudanca = ""
        atual_pol = _politica_of(store, run_id, step, collector)
        if atual_pol:
            mantidos = []
            for rid in historico:
                ref_pol = _politica_of(store, rid, step, collector)
                # só compara chave que EXISTE nos dois (registro novo não invalida o antigo)
                divergentes = {
                    k: f"{ref_pol[k]} -> {v}"
                    for k, v in atual_pol.items()
                    if k in ref_pol and ref_pol[k] != v
                }
                if divergentes:
                    mudanca = "; ".join(sorted(divergentes.values()))
                    continue          # política diferente: fora da régua
                mantidos.append(rid)  # igual, ou referência sem o dado registrado
            historico = mantidos
        ratios = _history_ratios(store, historico, step, int(cfg.audit_min_inputs))
        comparaveis = _history_comparable(
            store,
            historico,
            step,
            int(cfg.audit_min_inputs),
            inputs,
            float(cfg.audit_input_tolerance),
        )
        saidas = [saida for _entradas, saida in comparaveis if saida >= int(cfg.audit_min_inputs)]
        item = StepYield(
            step=step,
            tool=run["tool"],
            inputs=inputs,
            outputs=run["stdout_lines"] or 0,
            expectation=expectation,
            baseline=max(ratios) if ratios else None,
            median=statistics.median(ratios) if ratios else None,
            baseline_outputs=max(saidas) if saidas else None,
            policy_changed=mudanca if (mudanca and not comparaveis) else "",
        )
        _classify(item, cfg)
        report.steps.append(item)

    report.inconclusive = _inconclusive(store, run_id, cfg)
    report.seed_health = _seed_health(store, run_id, cfg)

    for item in report.steps:
        if item.verdict != "ok":
            report.reasons.append(f"{item.step}: {item.note}")
    sem = report.seed_health
    if sem and sem["verdict"] != "ok":
        report.reasons.append(
            f"sementes não medidas: {sem['not_measured']} de {sem['total']} "
            f"({sem['ratio']:.1%}, limite {sem['limit']:.1%}) — host não respondeu ou o "
            "crawl foi cortado; 'não medi' não é 'não existe'"
        )

    inc = report.inconclusive
    if inc and inc["verdict"] != "ok":
        report.reasons.append(
            f"DNS inconclusivo: {inc['unanswered']} de {inc['total']} nomes sem resposta "
            f"({inc['ratio']:.1%}, limite {inc['limit']:.1%}) — o resolver não respondeu; "
            "nome desativado responde NXDOMAIN, que é resposta"
        )

    worst = "ok"
    for item in report.steps:
        if VERDICT_ORDER[item.verdict] > VERDICT_ORDER[worst]:
            worst = item.verdict
    if inc and VERDICT_ORDER[inc["verdict"]] > VERDICT_ORDER[worst]:
        worst = inc["verdict"]
    if sem and VERDICT_ORDER[sem["verdict"]] > VERDICT_ORDER[worst]:
        worst = sem["verdict"]
    report.verdict = worst
    return report
