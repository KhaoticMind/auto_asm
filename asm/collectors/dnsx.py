"""Coletor: dnsx (resolução/enriquecimento DNS — tier 1).

Persiste A/AAAA/CNAME/NS/MX/TXT/SOA/CAA por host, status do DNS, e cria as entidades
`ip:*` (o elo que liga o mundo de nomes ao mundo de portas/serviços do passo 3).

Hosts que não respondem TAMBÉM são registrados — mas com o rótulo **correto**: uma
consulta de RCODE separa `NXDOMAIN` (não existe; registro obsoleto, candidato a subdomain
takeover) de `no_answer` (resolver calado = não medido). Sem isso, nome morto vira alarme
de "DNS colapsado" e "não medido" fica idêntico a "não existe".
"""

from __future__ import annotations

import socket
import struct
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Iterator, Sequence

from ..keys import canon_domain, canon_host, canon_ip, host_key, ip_key
from ..runner import ToolRunResult
from ..store import Observation
from .base import Collector, CollectorContext
from .wildcard import as_list

RECORD_ATTRS = ("a", "aaaa", "cname", "ns", "mx", "txt", "soa", "caa")


class DnsxCollector(Collector):
    name = "dnsx"
    yield_expectation = "high"
    # tipos de registro pedidos definem a cobertura do DNS (o resto é taxa/timeout)
    policy_argv_keys = (
        "-a", "-aaaa", "-cname", "-ns", "-mx", "-txt", "-soa", "-caa", "-cdn",
    )
    tool = "dnsx"
    tier = 1
    requires = ("subfinder",)
    description = "resolução DNS e enriquecimento de registros"

    def __init__(
        self, name: str | None = None, only_targets: Sequence[str] | None = None
    ) -> None:
        """`name`/`only_targets` permitem uma passada extra (ex.: resolver SANs novos)."""
        if name:
            self.name = name
        self._only_targets = list(only_targets) if only_targets else None

    def targets(self, ctx: CollectorContext) -> list[str]:
        resolvers, source = ctx.cfg.effective_resolvers()
        if not resolvers and not ctx.cfg.allow_public_dns_resolvers:
            ctx.logger.warning(
                "dnsx: nenhum resolver DNS configurado e --allow-public-resolvers não foi usado; "
                "passo pulado para evitar vazamento de consulta para resolvers públicos"
            )
            return []
        if self._only_targets is not None:
            return sorted(set(self._only_targets))
        # alvos = hosts OBSERVADOS nesta rodada (não 'vida da entidade'), filtrados por escopo
        return ctx.store.run_hosts(ctx.run_id, scope=ctx.scope)

    def argv(self, ctx: CollectorContext, input_path: Path) -> list[str]:
        cfg = ctx.cfg
        argv = [
            ctx.runner.tool_path(self.tool),
            "-l",
            str(input_path),
            "-json",
            "-silent",
            "-nc",
            "-or",  # omite a resposta DNS crua (o bruto fica no arquivo de evidência)
            "-duc",
            "-t",
            str(cfg.dnsx_threads),
            "-timeout",
            str(cfg.dnsx_timeout_s),
            "-retry",
            str(cfg.dnsx_retry),
        ]
        for rtype in cfg.dnsx_types:
            argv.append(f"-{rtype}")
        if cfg.dnsx_rate_limit:
            argv += ["-rl", str(cfg.dnsx_rate_limit)]
        resolvers, _source = cfg.effective_resolvers()
        if resolvers:
            argv += ["-r", ",".join(resolvers)]
        if cfg.dnsx_asn:
            argv.append("-asn")
        if cfg.dnsx_cdn:
            argv.append("-cdn")
        return argv

    def parse(
        self, ctx: CollectorContext, result: ToolRunResult, inputs: Sequence[str]
    ) -> Iterator[Observation]:
        answered = getattr(self, "_answered", set())
        self._answered = answered
        self._alvos = [canon_host(raw) for raw in inputs if canon_host(raw)]
        for obj in result.json_lines():
            host = canon_host(obj.get("host", ""))
            if not host:
                continue
            answered.add(host)
            key = host_key(host)
            status_code = str(obj.get("status_code") or "unknown").upper()
            yield (key, "host", host, "dns_status", status_code)

            for rtype in RECORD_ATTRS:
                for raw in as_list(obj.get(rtype)):
                    normalized = _normalize_record(rtype, str(raw))
                    if not normalized:
                        continue
                    yield (key, "host", host, rtype, normalized)
                    if rtype in ("a", "aaaa"):
                        yield (
                            ip_key(normalized),
                            "ip",
                            normalized,
                            "family",
                            "ipv4" if rtype == "a" else "ipv6",
                        )
            # enriquecimento opcional (-asn / -cdn)
            yield from _asn_observations(obj, key, host)
            yield from _cdn_observations(obj, key, host)

            # o dnsx sinaliza A/AAAA em faixa privada: endereçamento interno vazado
            # em DNS público é achado, não detalhe
            internal = as_list(obj.get("internal_ips"))
            if obj.get("has_internal_ips") or internal:
                yield (key, "host", host, "flag", "internal_ip")
                for ip in internal:
                    yield (key, "host", host, "internal_ip", str(ip))

        # Hosts sem linha do dnsx: ponto mais delicado do coletor. O dnsx não emite
        # NXDOMAIN para todo nome morto, então "sem linha" NÃO é um fato — pode ser nome
        # inexistente (definitivo) ou resolver calado (não medido). Sem separar os dois,
        # 800 nomes mortos viram alarme de "DNS colapsado" (medido: 117 de 120 amostrados
        # eram NXDOMAIN) e "não medi" fica idêntico a "não existe".
    def extra_observations(self, ctx: CollectorContext) -> Iterator[Observation]:
        """Verificação dos nomes SEM resposta — uma vez, no fim.

        Aqui e não no `parse` por dois motivos: precisa do conjunto completo de respostas
        (contagem parcial de lote daria número errado) e é trabalho de rede — rodar por lote
        multiplicaria a sondagem de RCODE.

        Os agregados por DOMÍNIO (`dns_inputs`/`dns_answered`/`dns_rcode`) pertencem só à
        passada PRINCIPAL: uma passada de fechamento (D85) com outro conjunto de alvos
        regravaria os mesmos atributos e misturaria duas medições num fato só.
        """
        answered = getattr(self, "_answered", set())
        alvos = getattr(self, "_alvos", [])
        unanswered = [host for host in alvos if host not in answered]
        agregados_domino = self.name == "dnsx"
        yield from self._verify_unanswered(
            ctx, unanswered, len(alvos), domain_aggregates=agregados_domino
        )

        # ausência maciça de resposta quase sempre significa resolver degradado,
        # não 'todo mundo saiu do ar' — registra o sinal para o relatório gritar
        if agregados_domino and len(alvos) >= 500 and not answered:
            ctx.logger.warning(
                "dnsx: 0 de %d alvos respondeu — suspeita de resolver degradado "
                "(o gate de saúde passou, mas o volume falhou)",
                len(alvos),
            )
            for domain in ctx.scope.domains:
                yield (
                    f"domain:{domain}",
                    "domain",
                    domain,
                    "flag",
                    "dns_bulk_no_answer",
                )

    def _verify_unanswered(
        self, ctx: CollectorContext, hosts: list[str], total_inputs: int,
        *, domain_aggregates: bool = True,
    ) -> Iterator[Observation]:
        """Classifica por RCODE os nomes que a ferramenta deixou sem resposta.

        * `NXDOMAIN` — não existe. **Resposta** (nome velho de fonte passiva);
        * `NODATA`   — existe, sem registro A. **Resposta**;
        * `no_answer`— resolver calado. **Não medido** — é só isto que o audit acusa.
        """
        if not hosts:
            return
        teto = int(ctx.cfg.dns_verify_max)
        alvos = (hosts if teto <= 0 else hosts[:teto]) if ctx.cfg.dns_verify else []
        restantes = hosts[len(alvos) :]

        contagem: dict[str, int] = {}
        if alvos:
            resolvers, _origem = ctx.cfg.effective_resolvers()
            server = resolvers[0].split(":")[0] if resolvers else "127.0.0.1"
            timeout = float(ctx.cfg.dns_verify_timeout_s)
            workers = max(1, int(ctx.cfg.dns_verify_threads))
            with ThreadPoolExecutor(max_workers=workers) as pool:
                for host, rcode in pool.map(
                    lambda h: (h, _rcode_query(h, server, timeout)), alvos
                ):
                    contagem[rcode] = contagem.get(rcode, 0) + 1
                    yield (host_key(host), "host", host, "dns_status", rcode)
        if restantes:
            ctx.logger.warning(
                "verificação de DNS limitada a %d nome(s) (%d ficaram 'no_answer'): "
                "dns_verify_max=%s",
                len(alvos),
                len(restantes),
                ctx.cfg.dns_verify_max,
            )
            for host in restantes:
                yield (host_key(host), "host", host, "dns_status", "no_answer")
        for domain in (ctx.scope.domains if domain_aggregates else ()):
            key = f"domain:{domain}"
            yield (key, "domain", domain, "dns_inputs", str(total_inputs))
            yield (key, "domain", domain, "dns_answered", str(total_inputs - len(hosts)))
            for rcode, n in sorted(contagem.items()):
                yield (key, "domain", domain, "dns_rcode", f"{rcode}={n}")

    def timeout_s(self, ctx: CollectorContext) -> int:
        return ctx.cfg.tool_timeout_s


def _rcode_query(name: str, server: str, timeout: float = 4.0) -> str:
    """RCODE de uma consulta A por UDP, montando o pacote DNS na mão (sem dependência).

    Usado só para os nomes que a ferramenta deixou em silêncio, para separar o que é
    "não existe" do que é "não medido".
    """
    tid = 0x2A2A
    query = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        query += bytes([len(label)]) + label.encode("ascii", "ignore")
    query += b"\x00" + struct.pack(">HH", 1, 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(max(1.0, float(timeout)))
    try:
        sock.sendto(query, (server, 53))
        data, _ = sock.recvfrom(1024)
    except (OSError, TimeoutError):
        return "no_answer"
    finally:
        sock.close()
    if len(data) < 12 or struct.unpack(">H", data[0:2])[0] != tid:
        return "no_answer"
    rcode = struct.unpack(">H", data[2:4])[0] & 0x000F
    ancount = struct.unpack(">H", data[6:8])[0]
    if rcode == 3:
        return "NXDOMAIN"
    if rcode == 0:
        return "NOERROR" if ancount else "NODATA"
    return {1: "FORMERR", 2: "SERVFAIL", 4: "NOTIMP", 5: "REFUSED"}.get(rcode, f"RCODE{rcode}")


def _normalize_record(rtype: str, value: str) -> str:
    v = value.strip().strip('"').strip()
    if not v or v == ".":
        return ""
    if rtype in ("a", "aaaa"):
        try:
            return canon_ip(v)
        except ValueError:
            return ""
    if rtype in ("cname", "ns"):
        return canon_domain(v)
    if rtype == "mx":
        # "10 mail.exemplo.com." -> "10 mail.exemplo.com"
        parts = v.split()
        if parts and parts[0].isdigit():
            return f"{parts[0]} {canon_domain(parts[-1])}"
        return canon_domain(v)
    if rtype == "txt":
        return " ".join(v.split())
    return canon_domain(v) if rtype in ("soa", "caa") else v


def _asn_observations(obj: dict, key: str, host: str) -> Iterator[Observation]:
    raw = obj.get("asn")
    if not raw:
        return
    entries = raw if isinstance(raw, list) else [raw]
    for entry in entries:
        if isinstance(entry, dict):
            asn = entry.get("asn") or entry.get("number")
            org = entry.get("org") or entry.get("name") or entry.get("description")
            country = entry.get("country")
            if asn:
                yield (key, "host", host, "asn", str(asn))
            if org:
                yield (key, "host", host, "asn_org", str(org))
            if country:
                yield (key, "host", host, "asn_country", str(country))
        elif entry:
            yield (key, "host", host, "asn", str(entry))


def _cdn_observations(obj: dict, key: str, host: str) -> Iterator[Observation]:
    """O dnsx devolve `cdn-name`/`cdn-type` (com hífen) e `cdn: true`.

    Guardar `cdn=true` como se fosse nome de provedor seria ruído; só o nome interessa.
    """
    names: list[str] = []
    raw_name = obj.get("cdn-name") or obj.get("cdn_name")
    if isinstance(raw_name, str) and raw_name:
        names.append(raw_name)
    elif isinstance(raw_name, (list, tuple)):
        names.extend(str(n) for n in raw_name if n)
    raw = obj.get("cdn")
    if isinstance(raw, str) and raw:
        names.append(raw)
    for name in names:
        yield (key, "host", host, "cdn", str(name))
    ctype = obj.get("cdn-type") or obj.get("cdn_type")
    if ctype:
        yield (key, "host", host, "cdn_type", str(ctype))
