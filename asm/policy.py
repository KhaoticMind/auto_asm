"""Política de execução: tiers de agressividade e guarda de escopo.

O tier é uma propriedade da FERRAMENTA, não do usuário. O executor consulta esta
política antes de cada subprocesso — a checagem é central, não confia na disciplina
de quem escreveu o coletor.
"""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass

from .keys import canon_domain, canon_host
from .scope import Scope

TIER_NAMES = {
    0: "passivo",
    1: "leve",
    2: "ativo",
    3: "intrusivo",
}

# tier estimado por ferramenta (0 = não toca o alvo; 3 = tentativa de intrusão)
TIER_BY_TOOL: dict[str, int] = {
    "whatweb": 1,   # fingerprint passivo: 1 requisição por alvo
    "subfinder": 0,   # apenas fontes passivas (CT logs, passive DNS)
    "amass": 0,
    "asnmap": 0,
    "gau": 0,         # só consulta arquivos/passive DNS de terceiros (Wayback, CommonCrawl)
    "waybackurls": 0,
    "dig": 1,         # consulta DNS direta (como o dnsx): lê a zona, não altera nada
    "dnsx": 1,        # consulta DNS direta ao resolver
    "tlsx": 1,
    "httpx": 1,
    "gowitness": 1,
    "nmap": 2,
    "masscan": 2,
    "nuclei": 2,      # templates não-intrusivos; templates intrusive exigem tier 3
    "katana": 2,
    "hydra": 3,
    "medusa": 3,
    "sqlmap": 3,
}

# limites conservadores por tier (requests/segundo) — ajuste consciente
DEFAULT_RATE_LIMIT = {0: 0, 1: 50, 2: 200, 3: 5}


@dataclass
class Decision:
    allowed: bool
    tier: int
    reason: str = ""

    def __bool__(self) -> bool:  # permite `if decision:`
        return self.allowed


def tier_of(tool: str) -> int:
    return TIER_BY_TOOL.get(tool, 2)  # desconhecido => trata como ativo


def check_tool(tool: str, scope: Scope, requested_tier: int | None = None) -> Decision:
    """Autoriza a execução de uma ferramenta dentro do escopo."""
    tier = tier_of(tool) if requested_tier is None else int(requested_tier)
    if not scope.tier_allowed(tier):
        return Decision(
            False,
            tier,
            f"tier {tier} ({TIER_NAMES.get(tier, '?')}) excede tier_max={scope.tier_max} do escopo",
        )
    if tier >= 1 and not scope.is_authorized():
        return Decision(
            False,
            tier,
            "tier>=1 exige authorization_ref no escopo (use --allow-unauthorized só em laboratório)",
        )
    return Decision(True, tier)


def check_targets(
    targets: list[str],
    scope: Scope,
    tier: int,
    *,
    kind: str = "host",
    derived: bool = False,
    allow: Collection[str] = (),
) -> Decision:
    """Autoriza o conjunto de alvos. Qualquer alvo fora do escopo nega o lote.

    `allow` existe para um caso estreito e explícito: os nomes de controle do gate de
    saúde de DNS (`dns_control_names`), que são consultados só para provar que o
    caminho de resolução funciona. Não use para alvos de coleta.
    """
    if allow:
        allowed = {canon_host(a) for a in allow} | {canon_domain(a) for a in allow}
        targets = [
            t for t in targets if canon_host(t) not in allowed and canon_domain(t) not in allowed
        ]
    if not targets:
        return Decision(True, tier)
    if kind == "ip":
        kept, dropped = scope.filter_ips(targets, derived=derived)
    else:
        kept, dropped = scope.filter_hosts(targets)
    if dropped:
        sample = ", ".join(d.target for d in dropped[:3])
        return Decision(
            False,
            tier,
            f"{len(dropped)} alvo(s) fora do escopo (ex.: {sample})",
        )
    return Decision(True, tier)
