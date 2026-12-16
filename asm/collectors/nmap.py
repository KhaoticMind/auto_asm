"""Coletor: nmap (serviço/versão das portas abertas — tier 2).

Por que este coletor **sobrescreve** `Collector.run()`: o nmap não aceita uma lista de
`host:porta`. A forma eficiente e precisa é agrupar por porta e rodar uma invocação por
grupo (`-p <porta> -iL <ips daquela porta> -oX -`). Cada invocação ganha sua própria linha
de proveniência (`step = nmap_<porta>`), então dá para auditar exatamente o que foi enviado.

Alvos: **apenas** os serviços abertos que a varredura por bloco (`nmap_sweep`) encontrou
nesta rodada — o nmap só olha porta comprovadamente aberta. Sem varredura não há
nmap — evita "varrer tudo" por engano.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path
from typing import Iterator, Sequence

from ..config import Config
from ..keys import canon_ip, service_key
from ..ports import SENSITIVE_PORTS
from ..runner import ToolRunResult
from ..store import Observation
from .base import Collector, CollectorContext, StepStats


class NmapCollector(Collector):
    name = "nmap"
    tool = "nmap"
    tier = 2
    # Depende da VARREDURA por bloco: as portas abertas vêm dela (o naabu saiu do projeto).
    requires = ("nmap_sweep",)
    description = "identificação de serviço/versão nas portas abertas (uma invocação por porta)"
    batch_parse = False   # parseia XML: fragmento de lote não é XML válido

    # ------------------------------------------------------------------ alvos

    def services(self, ctx: CollectorContext) -> list[tuple[str, int]]:
        # Inicializa SEMPRE: era atribuído só quando havia pendente, e a leitura no fim
        # da etapa estourava `AttributeError` justamente quando NÃO havia nenhum — ou seja,
        # no caso comum. O dado já tinha sido gravado; a etapa é que se reportava falha.
        self._pendentes = 0
        services = ctx.store.services_for_run(ctx.run_id)
        # fila de identificação pendente: serviço que apareceu em rodada recente e ficou SEM
        # `product`/`version` (o caso do 445 de `203.0.113.166`, que respondeu uma vez e não
        # voltou). Sem isto, a janela de reuso do bloco deixaria ele uma semana sem tentativa.
        pendentes = ctx.store.services_nao_identificados(
            ctx.run_id, days=int(ctx.cfg.nmap_identify_reuse_days)
        )
        # A fila é histórica e pode conter serviços de outro escopo. Um único IP
        # fora da faixa negaria o lote inteiro no Runner, impedindo medir os demais.
        pendentes = [(ip, port) for ip, port in pendentes if ctx.scope.ip_in_scope(ip)]
        if pendentes:
            self._pendentes = len(pendentes)
            ctx.logger.info(
                "%s: %d serviço(s) de rodadas recentes sem identificação entram na fila",
                self.name,
                len(pendentes),
            )
        services = sorted(set(services) | set(pendentes))
        cfg = ctx.cfg
        if cfg.nmap_max_services > 0 and len(services) > cfg.nmap_max_services:
            ctx.logger.warning(
                "nmap: %d serviços acima do teto de %d — priorizando as portas mais comuns",
                len(services),
                cfg.nmap_max_services,
            )
            services.sort(key=lambda item: (item[1] not in SENSITIVE_PORTS, item[1]))
            services = services[: cfg.nmap_max_services]
        return services

    def argv_for(self, ctx: CollectorContext, port: int, input_path: Path) -> list[str]:
        cfg = ctx.cfg
        scan_type = str(cfg.nmap_scan_type or "T").upper()[:1]
        argv = [
            ctx.runner.tool_path(self.tool),
            f"-s{scan_type}",  # T=CONNECT (padrão): SYN cru não volta em WSL/NAT
            "-Pn",
            "-n",              # sem resolução reversa (privacidade e velocidade)
            "-p",
            str(port),
            "-iL",
            str(input_path),
            "-oX",
            "-",               # XML em stdout: parsing confiável
            cfg.nmap_timing,
            "--host-timeout",
            f"{cfg.nmap_host_timeout_s}s",
            "--max-retries",
            str(int(cfg.nmap_max_retries)),
        ]
        if cfg.nmap_service_detection:
            argv.append("-sV")
            if cfg.nmap_version_light:
                argv.append("--version-light")
        return argv

    # ------------------------------------------------------------------ orquestração

    def run(self, ctx: CollectorContext) -> StepStats:  # noqa: D102 (ver docstring do módulo)
        stats = StepStats(step=self.name, tool=self.tool, tier=self.tier)
        services = self.services(ctx)
        stats.inputs = len(services)
        if not services:
            stats.status = "skipped"
            stats.reason = "nenhuma porta aberta nesta rodada (a varredura por bloco não achou)"
            ctx.logger.warning("nmap: %s", stats.reason)
            return stats

        by_port: dict[int, list[str]] = defaultdict(list)
        for ip, port in services:
            by_port[port].append(ip)
        stats.kept = len(services)

        for port in sorted(by_port):
            ips = sorted(set(by_port[port]))
            input_path, digest, count = ctx.runner.write_input(
                f"nmap-{port}", ips
            )
            result = ctx.runner.run(
                # `step` = o COLETOR, não a porta: a granularidade por porta já existe em
                # `tool_runs` (uma linha por invocação, com `-p <porta>` no argv) e no
                # `stdout_path`. Usar `nmap_<porta>` aqui só quebrava o mapa etapa→coletor
                # do audit (que então nunca julgava este passo) e poluía o relatório.
                step=self.name,
                tool=self.tool,
                argv=self.argv_for(ctx, port, input_path),
                tier=self.tier,
                targets=ips,
                target_kind="ip",
                timeout_s=ctx.cfg.nmap_timeout_s,
                input_path=input_path,
                input_sha256=digest,
                input_count=count,
            )
            if result.status == "denied":
                stats.status = "denied"
                stats.reason = result.error
                return stats
            if result.status in ("error", "timeout"):
                stats.status = result.status
                stats.reason = f"porta {port}: {result.error}"
                continue
            observations = list(self.parse_xml(result.stdout_text(), port))
            # marcador: tentou identificar nesta rodada (mesmo sem achar nada, como aqui)
            for ip in ips:
                observations.append(
                    (f"service:{ip}:{port}/tcp", "service", f"{ip}:{port}/tcp",
                     "nmap_identify_attempt", str(port))
                )
            stats.observations_new += ctx.store.observe_many(
                ctx.run_id, observations, tool_run_id=result.tool_run_id
            )
            ctx.conn.commit()

        if self._pendentes:
            stats.note(
                f"{self._pendentes} serviço(s) de rodadas recentes sem identificação entraram "
                "na fila (a varredura por bloco não re-sonda o bloco dentro da janela de reuso)"
            )
        stats.duration_ms = 0
        ctx.logger.info(
            "nmap: %d porta(s), %d serviço(s), %d novas observações",
            len(by_port),
            len(services),
            stats.observations_new,
        )
        return stats

    # ------------------------------------------------------------------ parsing

    def parse_xml(self, xml_text: str, port: int) -> Iterator[Observation]:
        if not xml_text.strip():
            return
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError as exc:  # nmap truncado por timeout, por exemplo
            self._parse_error = str(exc)
            return
        for host in root.findall("host"):
            addr_el = host.find("address")
            if addr_el is None or addr_el.get("addrtype") not in ("ipv4", "ipv6"):
                continue
            try:
                ip = canon_ip(addr_el.get("addr", ""))
            except ValueError:
                continue
            for port_el in host.findall("ports/port"):
                if port_el.get("portid") != str(port):
                    continue
                state_el = port_el.find("state")
                if state_el is None or state_el.get("state") != "open":
                    continue
                proto = port_el.get("protocol", "tcp")
                key = service_key(ip, port, proto)
                label = f"{ip}:{port}/{proto}"
                service_el = port_el.find("service")
                if service_el is None:
                    continue
                fields = {
                    "service": service_el.get("name"),
                    "product": service_el.get("product"),
                    "version": service_el.get("version"),
                    "extrainfo": service_el.get("extrainfo"),
                    "ostype": service_el.get("ostype"),
                    "devicetype": service_el.get("devicetype"),
                }
                for attribute, value in fields.items():
                    if value:
                        yield (key, "service", label, attribute, value)
                for cpe in service_el.findall("cpe"):
                    if cpe.text:
                        yield (key, "service", label, "cpe", cpe.text)
                if port in SENSITIVE_PORTS:
                    yield (key, "service", label, "flag", "porta_sensivel")
