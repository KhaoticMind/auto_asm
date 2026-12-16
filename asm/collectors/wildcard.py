"""Coletor: detecção de wildcard DNS (tier 1).

Por quê isso existe: um único `*.cliente.com` apontando para um IP de CDN faz
qualquer nome inventado "resolver". Sem esse gate, a enumeração inventa milhares de
subdomínios falsos e contamina portscan, nuclei e relatório.

Estratégia: resolve N rótulos aleatórios por domínio do escopo. Se >= threshold
responderem (ou todos apontarem para o mesmo IP/CNAME), a zona tem wildcard. Depois
(em `normalize.classify`) host que só tem evidência de wildcard é marcado.
"""

from __future__ import annotations

import secrets
from pathlib import Path
from typing import Iterator, Sequence

from ..keys import canon_domain, canon_host
from ..runner import ToolRunResult
from ..store import Observation
from .base import Collector, CollectorContext

LABEL_PREFIX = "asm-wild"


def as_list(value: object) -> list[str]:
    """Normaliza valores de campo JSON que podem ser escalar ou lista."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple, set)):
        return [str(v) for v in value if v]
    return [str(value)]


def random_labels(count: int, prefix: str = LABEL_PREFIX) -> list[str]:
    return [f"{prefix}-{secrets.token_hex(4)}" for _ in range(count)]


class WildcardCollector(Collector):
    name = "wildcard_dns"
    yield_expectation = "grow"
    batch_parse = False   # decide zona curinga contando rótulos: precisa da saída inteira
    tool = "dnsx"
    tier = 1
    description = "detecção de wildcard DNS por rótulos aleatórios"
    record_dropped = False  # os rótulos aleatórios não viram ativos

    def targets(self, ctx: CollectorContext) -> list[str]:
        resolvers, source = ctx.cfg.effective_resolvers()
        if not resolvers and not ctx.cfg.allow_public_dns_resolvers:
            ctx.logger.warning(
                "wildcard_dns: nenhum resolver DNS configurado e --allow-public-resolvers não foi usado; "
                "passo pulado para evitar vazamento de consulta para resolvers públicos"
            )
            return []
        probe_count = max(1, int(ctx.cfg.wildcard_labels))
        out: list[str] = []
        for domain in ctx.scope.domains:
            for label in random_labels(probe_count):
                out.append(f"{label}.{domain}")
        return out

    def argv(self, ctx: CollectorContext, input_path: Path) -> list[str]:
        cfg = ctx.cfg
        argv = [
            ctx.runner.tool_path(self.tool),
            "-l",
            str(input_path),
            "-a",
            "-cname",
            "-json",
            "-silent",
            "-nc",
            "-or",
            "-duc",
            "-t",
            str(cfg.dnsx_threads),
            "-timeout",
            str(cfg.dnsx_timeout_s),
        ]
        if cfg.dnsx_resolvers:
            argv += ["-r", cfg.dnsx_resolvers]
        else:
            resolvers, _src = cfg.effective_resolvers()
            if resolvers:
                argv += ["-r", ",".join(resolvers)]
        return argv
    def timeout_s(self, ctx: CollectorContext) -> int:
        return min(ctx.cfg.tool_timeout_s, 600)

    def parse(
        self, ctx: CollectorContext, result: ToolRunResult, inputs: Sequence[str]
    ) -> Iterator[Observation]:
        # agrupa respostas por domínio do escopo
        per_domain: dict[str, dict[str, set[str]]] = {
            d: {"ips": set(), "cnames": set(), "labels": set()} for d in ctx.scope.domains
        }
        for obj in result.json_lines():
            host = canon_host(obj.get("host", ""))
            domain = ctx.scope.root_domain(host)
            bucket = per_domain.get(domain)
            if bucket is None:
                continue
            bucket["labels"].add(host)
            for ip in as_list(obj.get("a")):
                bucket["ips"].add(ip)
            for ip in as_list(obj.get("aaaa")):
                bucket["ips"].add(ip)
            for cname in as_list(obj.get("cname")):
                bucket["cnames"].add(canon_domain(str(cname)))

        threshold = max(1, int(ctx.cfg.wildcard_threshold))
        probed = len(inputs) // max(1, len(ctx.scope.domains))
        for domain, bucket in per_domain.items():
            resolved = len(bucket["labels"])
            detected = resolved >= threshold
            ctx.store.record_wildcard_zone(
                ctx.run_id,
                domain,
                ips=bucket["ips"],
                cnames=bucket["cnames"],
                labels=sorted(bucket["labels"]),
                probed=probed,
            )
            # observações no domínio (aparecem no diff entre rodadas)
            yield (
                f"domain:{domain}",
                "domain",
                domain,
                "wildcard_detected",
                "1" if detected else "0",
            )
            yield (
                f"domain:{domain}",
                "domain",
                domain,
                "wildcard_probed",
                str(probed),
            )
            for ip in sorted(bucket["ips"]):
                yield (f"domain:{domain}", "domain", domain, "wildcard_ip", ip)
            for cname in sorted(bucket["cnames"]):
                yield (f"domain:{domain}", "domain", domain, "wildcard_cname", cname)
            if detected:
                ctx.logger.warning(
                    "wildcard DNS detectado em %s (%d/%d rótulos resolveram) — "
                    "hosts sem evidência independente serão excluídos",
                    domain,
                    resolved,
                    probed,
                )
