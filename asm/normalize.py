"""Normalização e marcação de exclusões (falso-positivo estrutural).

Roda DEPOIS da coleta de DNS: com o quadro completo (A/AAAA/CNAME + fontes + zonas
wildcard) é possível decidir o que é ativo real e o que é ruído de resolução.

Nada é apagado. Tudo é **marcado**:

* `entities.exclusion_reason` — para filtrar em consultas futuras
* observação `flag` — para aparecer no histórico/diff entre rodadas
"""

from __future__ import annotations

import fnmatch
import logging
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from .config import Config
from .keys import canon_host
from .scope import Scope
from .store import Store

logger = logging.getLogger("asm")

WILDCARD_ATTRS = ("a", "aaaa", "cname")
EVIDENCE_ATTRS = ("source", "mx", "ns", "txt", "soa", "caa")


@dataclass
class ClassifyStats:
    hosts_total: int = 0
    wildcard_matches: int = 0
    excluded: dict[str, int] = field(default_factory=dict)
    no_dns: int = 0
    dns_lost: int = 0
    dns_collected: bool = True
    wildcard_zones: list[str] = field(default_factory=list)
    wildcard_probed: list[str] = field(default_factory=list)

    @property
    def kept(self) -> int:
        return self.hosts_total - sum(self.excluded.values())

    def as_dict(self) -> dict[str, Any]:
        return {
            "hosts_total": self.hosts_total,
            "hosts_kept": self.kept,
            "wildcard_matches": self.wildcard_matches,
            "wildcard_zones": self.wildcard_zones,
            "wildcard_probed": self.wildcard_probed,
            "no_dns": self.no_dns,
            "dns_lost": self.dns_lost,
            "dns_collected": self.dns_collected,
            "excluded": dict(self.excluded),
        }


def host_signal_map(store: Store, run_id: int) -> dict[str, dict[str, set[str]]]:
    """`host_key -> {atributo: {valores}}` para os hosts da rodada (1 query)."""
    attrs = WILDCARD_ATTRS + EVIDENCE_ATTRS + ("dns_status",)
    placeholders = ",".join("?" * len(attrs))
    rows = store.conn.execute(
        f"SELECT o.entity_key, o.attribute, o.value FROM run_observations o "
        f"JOIN entities e ON e.entity_key = o.entity_key "
        f"WHERE o.run_id = ? AND e.entity_type = 'host' AND o.attribute IN ({placeholders})",
        (run_id, *attrs),
    )
    out: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    for row in rows:
        out[row["entity_key"]][row["attribute"]].add(row["value"])
    return {k: dict(v) for k, v in out.items()}


def is_wildcard_match(
    signals: dict[str, set[str]], zone: dict[str, Any]
) -> bool:
    """O host só resolve porque a zona tem wildcard?"""
    ips = set()
    for attr in ("a", "aaaa"):
        ips |= signals.get(attr, set())
    cnames = signals.get("cname", set())
    zips = zone.get("ips") or set()
    zcnames = zone.get("cnames") or set()
    if ips and zips and ips.issubset(zips):
        return True
    if cnames and zcnames and (cnames & zcnames):
        return True
    return False


def has_independent_evidence(signals: dict[str, set[str]]) -> bool:
    """Evidência que não vem de resolução: fonte passiva, MX/NS/TXT/SOA/CAA."""
    return any(signals.get(attr) for attr in EVIDENCE_ATTRS)


def suppressed_reason(store: Store, label: str, entity_key: str) -> str | None:
    for row in store.suppressions():
        if fnmatch.fnmatch(label, row["pattern"]) or fnmatch.fnmatch(
            entity_key, row["pattern"]
        ):
            return row["reason"] or "suppressed"
    return None


def classify(
    store: Store,
    run_id: int,
    scope: Scope,
    cfg: Config,
    *,
    logger_: logging.Logger | None = None,
) -> ClassifyStats:
    """Marca flags e exclusões dos hosts da rodada. Idempotente."""
    log = logger_ or logger
    stats = ClassifyStats()
    zones = store.wildcard_zones(run_id)
    detected = store.detected_wildcard_domains(run_id)
    stats.wildcard_zones = sorted(detected)
    stats.wildcard_probed = sorted(zones)
    signals_map = host_signal_map(store, run_id)
    # sem passo de DNS nesta rodada, "não resolve" NÃO foi medido: não pode ser marcado
    stats.dns_collected = (
        store.conn.execute(
            "SELECT 1 FROM run_observations WHERE run_id = ? AND attribute = 'dns_status' LIMIT 1",
            (run_id,),
        ).fetchone()
        is not None
    )
    # nomes que resolviam na rodada anterior: referência para detectar instabilidade
    prev_run = store.previous_run_id(run_id)
    prev_resolved = set(store.resolved_hosts(prev_run)) if prev_run else set()
    if not stats.dns_collected:
        log.warning(
            "nenhuma coleta de DNS nesta rodada: flag 'no_dns' não será aplicada "
            "(ausência não medida não é dado)"
        )

    hosts = store.entities_for_run(run_id, types=["host"], clean_only=False)
    stats.hosts_total = len(hosts)

    # hosts OBSERVADOS nesta rodada (verdade por rodada), não 'vida da entidade'.
    # Sem filtro de escopo: aqui queremos contabilizar também o que foi excluído.
    observed = set(store.run_hosts(run_id, clean_only=False))
    hosts = [row for row in hosts if row["label"] in observed]

    for row in hosts:
        key = row["entity_key"]
        label = canon_host(row["label"])
        signals = signals_map.get(key, {})

        if row["exclusion_reason"]:  # já marcado antes (ex.: fora de escopo)
            stats.excluded[row["exclusion_reason"]] = (
                stats.excluded.get(row["exclusion_reason"], 0) + 1
            )
            continue

        if not scope.domain_in_scope(label):
            _exclude(store, run_id, key, "host", label, "out_of_scope")
            stats.excluded["out_of_scope"] = stats.excluded.get("out_of_scope", 0) + 1
            continue

        reason = suppressed_reason(store, label, key)
        if reason:
            _exclude(store, run_id, key, "host", label, "suppressed")
            stats.excluded["suppressed"] = stats.excluded.get("suppressed", 0) + 1
            continue

        zone = zones.get(scope.root_domain(label))
        matched = (
            bool(zone)
            and scope.root_domain(label) in detected
            and is_wildcard_match(signals, zone)
        )
        if matched:
            stats.wildcard_matches += 1
            store.observe(
                run_id, key, "host", "flag", "wildcard_dns_match", label=label
            )
            keep = cfg.wildcard_keep_sourced and has_independent_evidence(signals)
            if not keep:
                _exclude(store, run_id, key, "host", label, "wildcard_dns")
                stats.excluded["wildcard_dns"] = (
                    stats.excluded.get("wildcard_dns", 0) + 1
                )
                continue

        if stats.dns_collected and not (
            signals.get("a") or signals.get("aaaa") or signals.get("cname")
        ):
            stats.no_dns += 1
            store.observe(run_id, key, "host", "flag", "no_dns", label=label)
            # Resolvia na rodada anterior e agora não resolve: pode ser mudança real OU
            # instabilidade do meu resolver (rede mediada/ISP). O diff precisa saber a
            # diferença entre isso e um nome que nunca resolveu.
            if label in prev_resolved:
                stats.dns_lost += 1
                store.observe(run_id, key, "host", "flag", "dns_lost", label=label)

    store.conn.commit()
    log.info(
        "normalização: %d hosts, %d com match de wildcard, %d sem DNS, exclusões=%s",
        stats.hosts_total,
        stats.wildcard_matches,
        stats.no_dns if stats.dns_collected else 0,
        stats.excluded or "{}",
    )
    return stats


def _exclude(
    store: Store, run_id: int, key: str, etype: str, label: str, reason: str
) -> None:
    store.mark_exclusion(key, reason)
    store.observe(run_id, key, etype, "excluded", reason, label=label)
