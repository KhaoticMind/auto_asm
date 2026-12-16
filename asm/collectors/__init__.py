"""Registro de coletores. A ordem da lista é a ordem de execução do pipeline."""

from __future__ import annotations

from .base import Collector, CollectorContext, StepStats
from .dnssec_walk import DnssecWalkCollector
from .dnsx import DnsxCollector
from .endpoint_http import EndpointHttpCollector
from .katana import EndpointsCollector
from .httpx import HttpxCollector
from .nmap import NmapCollector
from .nmap_sweep import NmapSweepCollector
from .ptr_axfr import PtrAxfrCollector
from .ptr_lookup import PtrLookupCollector
from .baseline import BaselineCollector
from .known_paths import KnownPathsCollector
from .known_verify import KnownVerifyCollector
from .nuclei import NucleiCollector
from .published import PublishedCollector
from .subfinder import SubfinderCollector
from .tlsx import TlsxCollector
from .ua_gate import UaGateCollector
from .wayback import WaybackCollector
from .whatweb import WhatWebCollector
from .wildcard import WildcardCollector


def all_collectors() -> list[Collector]:
    """Ordem importa: enumeração -> wildcard -> DNS -> HTTP -> TLS -> porta -> serviço.

    Tier 1 termina antes do tier 2 começar: assim o relatório de superfície web/TLS existe
    mesmo se a varredura de porta for bloqueada pelo `tier_max` do escopo.
    """
    return [
        SubfinderCollector(),
        # PASSIVO (tier 0), antes do DNS: nome descoberto no arquivo histórico é resolvido
        # na MESMA rodada — senão entra no diff como "novo ativo sem evidência de DNS".
        WaybackCollector(),
        WildcardCollector(),
        DnsxCollector(),
        HttpxCollector(),
        UaGateCollector(),
        TlsxCollector(),
        EndpointsCollector(),
        BaselineCollector(),
        PublishedCollector(),
        KnownPathsCollector(),
        KnownVerifyCollector(),
        EndpointHttpCollector(),
        WhatWebCollector(),
        NmapSweepCollector(),
        PtrLookupCollector(),
        PtrAxfrCollector(),
        DnssecWalkCollector(),
        NucleiCollector(),
        NmapCollector(),
    ]


def collectors_by_name() -> dict[str, Collector]:
    return {c.name: c for c in all_collectors()}


__all__ = [
    "Collector",
    "CollectorContext",
    "StepStats",
    "DnssecWalkCollector",
    "DnsxCollector",
    "EndpointHttpCollector",
    "EndpointsCollector",
    "HttpxCollector",
    "NmapCollector",
    "BaselineCollector",
    "KnownPathsCollector",
    "PtrAxfrCollector",
    "PtrLookupCollector",
    "NmapSweepCollector",
    "UaGateCollector",
    "KnownVerifyCollector",
    "WhatWebCollector",
    "NucleiCollector",
    "PublishedCollector",
    "SubfinderCollector",
    "TlsxCollector",
    "WaybackCollector",
    "WildcardCollector",
    "all_collectors",
    "collectors_by_name",
]
