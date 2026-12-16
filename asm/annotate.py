"""Derivação de provedor/ASN sobre dados JÁ coletados.

Vive separado dos coletores de propósito: não executa ferramenta nenhuma, só lê
`run_observations` (A/AAAA/CNAME/CDN) e escreve observações novas. Consequência
prática: `asm annotate --run N` enriquece uma rodada antiga **sem recoletar**, e o
relatório passa a mostrar a distribuição por provedor para o histórico que já existe.
"""

from __future__ import annotations

import ipaddress
import logging
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import endpointkind as ek
from . import fingerprints as fp
from .config import Config
from .keys import split_key
from .providers import (
    Verdict,
    cached_ranges,
    classify_host,
    find_asn_db,
    lookup_asns,
    provider_label,
)
from .store import Store

log = logging.getLogger("asm")

HOST_SIGNAL_ATTRS = ("a", "aaaa", "cname", "cdn")

PROVIDER_DERIVATION = "provider@v1"
DERIVATIONS = ("providers", "fingerprints", "endpoint_kind")


@dataclass
class AnnotateStats:
    run_id: int = 0
    hosts_total: int = 0
    hosts_classified: int = 0
    hosts_without_dns: int = 0
    hosts_excluded: int = 0
    by_provider: Counter = field(default_factory=Counter)
    by_method: Counter = field(default_factory=Counter)
    by_asn_org: Counter = field(default_factory=Counter)
    unknown_ranges: Counter = field(default_factory=Counter)
    multi_provider: int = 0
    ranges_loaded: int = 0
    asn_db: str | None = None
    observations_new: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "hosts_total": self.hosts_total,
            "hosts_classified": self.hosts_classified,
            "hosts_without_dns": self.hosts_without_dns,
            "hosts_excluded": self.hosts_excluded,
            "by_provider": dict(self.by_provider),
            "by_method": dict(self.by_method),
            "by_asn_org": dict(self.by_asn_org.most_common(20)),
            "unknown_ranges": dict(self.unknown_ranges.most_common(20)),
            "multi_provider": self.multi_provider,
            "ranges_loaded": self.ranges_loaded,
            "asn_db": self.asn_db,
        }


def host_signals(store: Store, run_id: int) -> dict[str, dict[str, set[str]]]:
    """`host_key -> {a|aaaa|cname|cdn: {valores}}` para a rodada (1 query)."""
    placeholders = ",".join("?" * len(HOST_SIGNAL_ATTRS))
    rows = store.conn.execute(
        f"SELECT o.entity_key, o.attribute, o.value FROM run_observations o "
        f"JOIN entities e ON e.entity_key = o.entity_key "
        f"WHERE o.run_id = ? AND e.entity_type = 'host' AND o.attribute IN ({placeholders})",
        (run_id, *HOST_SIGNAL_ATTRS),
    )
    out: dict[str, dict[str, set[str]]] = {}
    for row in rows:
        out.setdefault(row["entity_key"], {}).setdefault(row["attribute"], set()).add(row["value"])
    return out


def annotate_providers(
    store: Store,
    run_id: int,
    cfg: Config,
    *,
    logger: logging.Logger | None = None,
) -> AnnotateStats:
    log_ = logger or log
    stats = AnnotateStats(run_id=run_id)
    signals = host_signals(store, run_id)
    all_hosts = {
        row["entity_key"]
        for row in store.conn.execute(
            "SELECT DISTINCT o.entity_key FROM run_observations o "
            "JOIN entities e ON e.entity_key = o.entity_key "
            "WHERE o.run_id = ? AND e.entity_type = 'host'",
            (run_id,),
        )
    }
    stats.hosts_total = len(all_hosts)
    # hosts excluídos (wildcard/fora de escopo/suprimido) NÃO entram na distribuição:
    # a exclusão é por rodada, então lemos da observação, não da coluna de estado
    excluded_keys = {
        row["entity_key"]
        for row in store.conn.execute(
            "SELECT entity_key FROM run_observations WHERE run_id = ? AND attribute = 'excluded'",
            (run_id,),
        )
    }

    ranges = cached_ranges(cfg.ranges_dir())
    stats.ranges_loaded = len(ranges)
    asn_db = Path(cfg.asn_db_path()) if cfg.asn_db_path() else None
    if asn_db and asn_db.exists():
        stats.asn_db = str(asn_db)
    else:
        asn_db = None

    all_ips: set[str] = set()
    for sig in signals.values():
        all_ips |= sig.get("a", set()) | sig.get("aaaa", set())
    asn_info = lookup_asns(all_ips, asn_db) if asn_db else {}
    if asn_db and not asn_info and all_ips:
        log_.warning("base de ASN presente (%s) mas nenhuma consulta casou", asn_db)

    verdicts: dict[str, Verdict] = {}
    for entity_key in sorted(all_hosts):
        if entity_key in excluded_keys:
            stats.hosts_excluded += 1
            continue
        sig = signals.get(entity_key)
        if not sig:
            # sem A/AAAA/CNAME: nada a classificar ("não medido" não vira provedor)
            stats.hosts_without_dns += 1
            continue
        ips = sorted(sig.get("a", set()) | sig.get("aaaa", set()))
        cnames = sorted(sig.get("cname", set()))
        cdns = sorted(sig.get("cdn", set()))
        if not ips and not cnames:
            stats.hosts_without_dns += 1
            continue
        verdict = classify_host(
            ips=ips, cnames=cnames, cdn_names=cdns, asn_info=asn_info, ranges=ranges
        )
        verdicts[entity_key] = verdict
        stats.by_provider[verdict.provider] += 1
        stats.by_method[verdict.method] += 1
        if verdict.asn_org:
            stats.by_asn_org[f"{verdict.asn} {verdict.asn_org}".strip()] += 1
        if len(verdict.all_providers) > 1:
            stats.multi_provider += 1
        if verdict.provider == "unknown":
            for ip in ips:
                try:
                    net = ipaddress.ip_network(f"{ip}/24", strict=False)
                except ValueError:
                    continue
                stats.unknown_ranges[str(net)] += 1

    label_by_key = {
        row["entity_key"]: row["label"]
        for row in store.conn.execute(
            "SELECT entity_key, label FROM entities WHERE entity_key IN "
            "(SELECT entity_key FROM run_observations WHERE run_id = ? AND attribute = 'dns_status')",
            (run_id,),
        )
    }

    def put(key: str, label: str, attribute: str, value: str) -> None:
        store.observe(
            run_id,
            key,
            "host",
            attribute,
            value,
            label=label,
            derivation=PROVIDER_DERIVATION,
        )

    for entity_key, verdict in verdicts.items():
        label = label_by_key.get(entity_key) or split_key(entity_key)[1]
        if store.observe(
            run_id,
            entity_key,
            "host",
            "provider",
            verdict.provider,
            label=label,
            derivation=PROVIDER_DERIVATION,
        ):
            stats.observations_new += 1
        put(entity_key, label, "provider_method", verdict.method)
        if verdict.detail:
            put(entity_key, label, "provider_detail", verdict.detail)
        if verdict.asn:
            put(entity_key, label, "asn", str(verdict.asn))
        if verdict.asn_org:
            put(entity_key, label, "asn_org", verdict.asn_org)
        if verdict.asn_country:
            put(entity_key, label, "asn_country", verdict.asn_country)
        if len(verdict.all_providers) > 1:
            put(entity_key, label, "provider_all", ",".join(verdict.all_providers))

    stats.hosts_classified = len(verdicts)
    store.conn.commit()
    log_.info(
        "provedores: %d/%d hosts classificados (%d sem resolução, %d excluídos) | %s | faixas=%d | ASN=%s",
        stats.hosts_classified,
        stats.hosts_total,
        stats.hosts_without_dns,
        stats.hosts_excluded,
        ", ".join(f"{provider_label(k)}={v}" for k, v in stats.by_provider.most_common(6)) or "-",
        stats.ranges_loaded,
        "sim" if asn_db else "não",
    )
    return stats


# ================================================================= atribuição de serviço/SO


@dataclass
class FingerprintStats:
    run_id: int = 0
    hosts_total: int = 0
    hosts_with_fingerprint: int = 0
    by_dimension: Counter = field(default_factory=Counter)
    by_confidence: Counter = field(default_factory=Counter)
    by_value: Counter = field(default_factory=Counter)
    observations_new: int = 0
    rules_version: str = fp.RULES_VERSION

    def as_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "hosts_total": self.hosts_total,
            "hosts_with_fingerprint": self.hosts_with_fingerprint,
            "by_dimension": dict(self.by_dimension),
            "by_confidence": dict(self.by_confidence),
            "by_value": {f"{d}={v}": n for (d, v), n in self.by_value.most_common(25)},
            "observations_new": self.observations_new,
            "rules_version": self.rules_version,
        }


FP_SIGNAL_ATTRS = (
    "http_server", "tech", "http_title", "http_status", "http_content_type",
    "cdn", "cdn_type", "tls_issuer_cn", "tls_issuer_org", "tls_version",
    "jarm_hash", "cname",
)


def annotate_fingerprints(
    store: Store,
    run_id: int,
    cfg: Config,
    *,
    logger: logging.Logger | None = None,
) -> FingerprintStats:
    """Deriva SO/servidor/edge/tipo de serviço do que JÁ foi coletado (zero pacote novo)."""
    log_ = logger or log
    stats = FingerprintStats(run_id=run_id)
    placeholders = ",".join("?" * len(FP_SIGNAL_ATTRS))
    rows = store.conn.execute(
        f"SELECT o.entity_key AS key, e.label AS label, o.attribute AS attribute, "
        f"       o.value AS value FROM run_observations o "
        f"JOIN entities e ON e.entity_key = o.entity_key "
        f"WHERE o.run_id = ? AND e.entity_type = 'host' "
        f"  AND e.exclusion_reason IS NULL AND o.attribute IN ({placeholders})",
        (run_id, *FP_SIGNAL_ATTRS),
    ).fetchall()

    ports_by_ip: dict[str, list[str]] = {}
    for row in store.conn.execute(
        "SELECT o.entity_key AS key, o.value AS port FROM run_observations o "
        "JOIN entities e ON e.entity_key = o.entity_key "
        "WHERE o.run_id = ? AND e.entity_type = 'ip' AND o.attribute = 'open_port'",
        (run_id,),
    ):
        ip = row["key"].split(":", 1)[-1]
        ports_by_ip.setdefault(ip, []).append(row["port"])

    ips_by_host: dict[str, list[str]] = {}
    for row in store.conn.execute(
        "SELECT entity_key AS key, value AS ip FROM run_observations "
        "WHERE run_id = ? AND attribute IN ('a', 'aaaa')",
        (run_id,),
    ):
        ips_by_host.setdefault(row["key"], []).append(row["ip"])

    per_host: dict[str, list[tuple[str, str]]] = {}
    labels: dict[str, str] = {}
    for row in rows:
        per_host.setdefault(row["key"], []).append((row["attribute"], row["value"]))
        labels[row["key"]] = row["label"]

    # TODOS os hosts da rodada entram: a dimensão `service_kind` é por nomenclatura e vale
    # mesmo para host sem HTTP/TLS (ex.: `ns.gte...`, `vpn...`, `homologa...`). Sem isso a
    # triagem cobria só 522 de 868 hosts.
    for label in store.run_hosts(run_id, clean_only=True):
        key = f"host:{label}"
        labels.setdefault(key, label)
        per_host.setdefault(key, [])
    stats.hosts_total = len(per_host)

    def put(key: str, label: str, attribute: str, value: str) -> None:
        if store.observe(
            run_id, key, "host", attribute, value, label=label, derivation=fp.DERIVATION
        ):
            stats.observations_new += 1

    for key, attrs in per_host.items():
        label = labels.get(key) or split_key(key)[1]
        signals = fp.collect_signals(attrs)
        for ip in ips_by_host.get(key, []):
            for port in ports_by_ip.get(ip, []):
                signals.setdefault("port", [])
                port_number = port.split("/")[0]
                if port_number not in signals["port"]:
                    signals["port"].append(port_number)
        verdicts = fp.classify(signals, label=label)
        if not verdicts:
            continue
        stats.hosts_with_fingerprint += 1
        evidence_all: list[str] = []
        for dimension, verdict in sorted(verdicts.items()):
            stats.by_dimension[dimension] += 1
            stats.by_confidence[verdict.confidence] += 1
            stats.by_value[(dimension, verdict.value)] += 1
            put(key, label, f"fingerprint_{dimension}", verdict.value)
            put(key, label, f"fingerprint_{dimension}_confidence", verdict.confidence)
            evidence_all.extend(verdict.evidence)
        if evidence_all:
            put(key, label, "fingerprint_evidence", "|".join(sorted(set(evidence_all)))[:900])
        put(key, label, "fingerprint_rules", fp.DERIVATION)

    store.conn.commit()
    log_.info(
        "atribuição: %d/%d hosts com fingerprint | %s | regras %s | confiança: %s",
        stats.hosts_with_fingerprint,
        stats.hosts_total,
        ", ".join(f"{k}={v}" for k, v in stats.by_dimension.most_common()) or "-",
        fp.RULES_VERSION,
        ", ".join(f"{k}={v}" for k, v in stats.by_confidence.most_common()) or "-",
    )
    return stats


# ================================================================= orquestração


def annotate_run(
    store: Store,
    run_id: int,
    cfg: Config,
    *,
    only: list[str] | None = None,
    rebuild: bool = True,
    logger: logging.Logger | None = None,
) -> dict[str, Any]:
    """Roda as derivações recomputáveis e substitui o resultado anterior (nada de acumular).

    Substituir exige reconstruir `attribute_history` (que é cálculo sobre
    `run_observations`) — só quando houve substituição, para não pagar o custo à toa.
    """
    log_ = logger or log
    selected = [name for name in DERIVATIONS if not only or name in only]
    replaced = 0
    out: dict[str, Any] = {"run_id": run_id, "replaced": 0, "derivations": {}}

    if "providers" in selected:
        replaced += store.replace_derived(run_id, PROVIDER_DERIVATION)
        out["derivations"]["providers"] = annotate_providers(
            store, run_id, cfg, logger=log_
        ).as_dict()
    if "fingerprints" in selected:
        replaced += store.replace_derived(run_id, fp.DERIVATION)
        out["derivations"]["fingerprints"] = annotate_fingerprints(
            store, run_id, cfg, logger=log_
        ).as_dict()
    if "endpoint_kind" in selected:
        replaced += store.replace_derived(run_id, ek.DERIVATION)
        out["derivations"]["endpoint_kind"] = ek.annotate_endpoint_kind(
            store, run_id, cfg, logger=log_
        ).as_dict()

    out["replaced"] = replaced
    if replaced and rebuild:
        log_.info(
            "%d observação(ões) derivada(s) substituída(s): reconstruindo histórico", replaced
        )
        store.rebuild_history(log_)
    return out
