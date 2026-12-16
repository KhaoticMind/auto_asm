"""Coletor: varredura de PORTAS por BLOCO de endereços — `nmap -sT` (tier 2).

Papel no modelo: o `naabu` responde "quais portas estão abertas nas IPs que JÁ conhecemos"; este
passo responde a outra pergunta — **e o espaço declarado, que nunca foi olhado?** (D26: ativo
só-IP é invisível a pipeline orientado a nome). Ele varre o CIDR autorizado em blocos pequenos,
de forma sequencial e retomável.

Por que nmap e não naabu (medido, 2026-10-13, mesmo `/27`, mesma lista de 217 portas):

| ajuste                                        | tempo   | portas abertas |
|-----------------------------------------------|---------|----------------|
| `naabu -top-ports 1000` (100 threads, 1 s)     | ≥300 s  | ≥3             |
| `nmap -T4 --retries 1 --min-parallelism 200`   | 15,6 s  | **5**          |
| `nmap -T4 --retries 3 --min-parallelism 100`   | 28,3 s  | **3**          |
| `nmap -T4 --retries 3 --min-parallelism 50`    | 85,5 s  | **15**         |

O `connect` direto (Python, 3 s) provou que `.48:5060` e `.46:443` estavam **abertos** onde o nmap
agressivo disse `filtered`: o perímetro derruba SYN sob rajada e `--max-retries 1` transforma o
SYN derrubado em falso negativo. **Agressividade compra tempo com mentira.** Daí o default ser
`-T3`, `--max-retries 3`, `--min-parallelism` baixo — e o nmap, que além de mais rápido que o
naabu neste ambiente dá TRÊS estados com motivo (`syn-ack`/`conn-refused`/`no-response`) em vez
de um bit.

Decisões que valem registro:

* **`-sT` (CONNECT) é obrigatório**: SYN cru não retorna neste WSL2 espelhado (D18/§6.23).
* **Nunca `-O`**: exige socket cru e acerta ~60%; o SO vem da correlação com confiança declarada
  (D21). `-sV` também não fica aqui — ele é do passo `nmap`, que só olha o que está aberto.
* **bloco = 32 IPs (`/27`)**, uma invocação por bloco. O motivo é o limite de perda: XML do nmap
  NÃO sobrevive a truncamento (parser é tudo-ou-nada), então bloco pequeno = perda pequena. E é a
  unidade de retomada (`nmap_sweep_block_done_v2`).
* **janela de reuso por bloco** (`nmap_sweep_block_reuse_days`): medido que re-sondar o mesmo
  bloco em sequência perturba a medição (o mesmo `/27` deu 5, 8, 3, 15 abertas). O pacote mais
  barato é o que não se manda.
* **`filtered` é INDETERMINADO**, nunca "fechado" — e por isso não se grava uma observação por
  porta filtrada (seriam milhões): grava-se o FATO por host que tem algo aberto, e o agregado por
  bloco. Nada de estado por porta ausente.
* **ordem**: blocos que contêm endereço JÁ OBSERVADO primeiro, o resto do espaço declarado
  depois. Determinística (retomada previsível) e prioriza o que tem chance de render.
"""

from __future__ import annotations

import ipaddress
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path
from typing import Iterator, Sequence

from ..keys import canon_ip, service_key
from ..portcatalog import describe, resolve
from ..runner import ToolRunResult
from ..store import Observation
from .base import Collector, CollectorContext, StepStats

ESTADOS = ("open", "closed", "filtered")


class NmapSweepCollector(Collector):
    name = "nmap_sweep"
    tool = "nmap"
    tier = 2
    needs_tcp_gate = True       # varredura de porta: silêncio é ambíguo (§6.24 / D19)
    sweeps_declared_space = True  # preflight exige `authorized_by` em cada faixa (D27)
    batch_parse = False         # parseia XML: fragmento de lote não é XML válido
    yield_expectation = "low"
    policy_attrs = (
        "nmap_sweep_ports",
        "nmap_sweep_timing",
        "nmap_sweep_block_prefix",
        "nmap_sweep_min_parallelism",
        "nmap_sweep_max_retries",
    )
    description = "varredura de portas do espaço declarado, em blocos de /27 retomáveis"

    def __init__(self) -> None:
        self._blocos_total = 0
        self._blocos_pendentes = 0
        self._blocos_pulados = 0
        self._blocos_feitos = 0
        self._blocos_erro = 0
        self._blocos_com_aberta = 0
        self._hosts = 0
        self._abertas: dict[tuple[str, int], dict[str, str]] = {}
        self._agregados: list[tuple[str, int, int, int, int]] = []   # cidr, hosts, open, closed, filtr
        self._portas: list[int] = []
        self._ips: dict[str, list[str]] = {}
        self._ignorados: list[tuple[str, str]] = []
        self._teto_blocos = 0
        # revalidação do gate de TCP durante o sweep (o gate inicial não cobre queda no meio)
        self._gate_revalidacoes = 0
        self._gate_falhou = ""

    # ------------------------------------------------------------------ blocos

    def _blocos(self, ctx: CollectorContext) -> tuple[list[str], list[tuple[str, str]]]:
        """Blocos `/27`: os que contêm endereço JÁ OBSERVADO primeiro, resto do declarado depois.

        Reaproveita `Scope.declared_blocks` (blocos + faixas ignoradas COM motivo: nada some em
        silêncio) e mantém as IPs do bloco disponíveis para a expansão.
        """
        prefixo = max(8, min(30, int(ctx.cfg.nmap_sweep_block_prefix)))
        blocos, ignorados = ctx.scope.declared_blocks(
            block_prefix=prefixo, max_addresses=int(ctx.cfg.nmap_sweep_max_addresses)
        )
        self._ips = {cidr: addrs for cidr, addrs in blocos}

        # "observados primeiro": endereços que JÁ vimos, não só nesta rodada. Rodada tier-2-only
        # (`--only nmap_sweep`) não tem observação nenhuma — e era exatamente o caso de uso, então
        # o critério pega as rodadas recentes (as de coleta). Sem isto, a ordem degrada para a
        # ordem do CIDR e os blocos que interessam (os ~340 endereços do parque dentro do /16)
        # poderiam ficar na posição 1.500.
        observados: set[ipaddress.IPv4Network] = set()
        recentes = int(ctx.cfg.nmap_sweep_observed_runs)
        for row in ctx.store.conn.execute(
            "SELECT DISTINCT value FROM run_observations WHERE attribute IN ('a', 'ip') "
            "AND (run_id = ? OR run_id IN ("
            "  SELECT id FROM runs WHERE status NOT IN ('planned', 'failed') "
            "  ORDER BY id DESC LIMIT ?))",
            (ctx.run_id, recentes),
        ):
            try:
                addr = ipaddress.ip_address(str(row["value"]))
            except ValueError:
                continue
            if addr.version != 4 or addr.is_private or addr.is_loopback or addr.is_link_local:
                continue
            observados.add(ipaddress.ip_network(f"{addr}/{prefixo}", strict=False))

        vistos = {cidr for cidr, _addrs in blocos}
        primeiro = sorted(str(r) for r in observados if str(r) in vistos)
        depois = sorted(c for c in vistos if c not in set(primeiro))
        self._blocos_total = len(primeiro) + len(depois)
        return primeiro + depois, ignorados

    def current_policy(self, ctx: CollectorContext) -> dict[str, str]:
        """O catálogo é registrado como CONTAGEM (`241`), então a política também usa a contagem.

        Comparar `core,moderno` (config) com `241` (registrado) nunca casaria e a janela de
        reuso ficaria vazia — inofensivo, mas silenciosamente inútil.
        """
        pol = super().current_policy(ctx)
        if getattr(self, "_portas", None):
            pol["nmap_sweep_ports"] = str(len(self._portas))
        return pol

    def _blocos_ja_feitos(self, ctx: CollectorContext) -> set[str]:
        """Retomada nesta rodada + janela de reuso **da mesma política** (D80).

        Um bloco varrido com `core,moderno` (241 portas) NÃO conta como coberto quando a
        política agora é `ampliado` (1.073): pular seria medir 800 portas a menos e chamar
        isso de "nenhuma porta nova".
        """
        feitos = self.reuse_markers(
            ctx, "nmap_sweep_block_done_v2", int(ctx.cfg.nmap_sweep_block_reuse_days),
            same_scope=True, same_vantage=True
        )
        self._blocos_pulados = len(feitos)
        return feitos

    def _ips_do_bloco(self, bloco: str) -> list[str]:
        """Endereços do bloco, já filtrados por escopo (vêm do `declared_blocks`)."""
        return list(self._ips.get(bloco) or [])

    # ------------------------------------------------------------------ execução

    def run(self, ctx: CollectorContext) -> StepStats:  # noqa: D102 (ver docstring do módulo)
        stats = StepStats(step=self.name, tool=self.tool, tier=self.tier)
        self._portas = resolve(ctx.cfg.nmap_sweep_ports)
        blocos, self._ignorados = self._blocos(ctx)
        feitos = self._blocos_ja_feitos(ctx)
        pendentes = [b for b in blocos if b not in feitos]
        self._blocos_pendentes = len(pendentes)
        teto = int(ctx.cfg.nmap_sweep_max_blocks)
        self._teto_blocos = teto
        if teto > 0 and len(pendentes) > teto:
            stats.reason = f"teto de {teto} bloco(s) por rodada (restam {len(pendentes)-teto})"
            pendentes = pendentes[:teto]

        stats.inputs = len(blocos)
        if not pendentes:
            stats.status = "skipped"
            stats.reason = stats.reason or "nenhum bloco pendente"
            ctx.logger.info("%s: %s", self.name, stats.reason)
            extra = list(self.extra_observations(ctx))
            if extra and not ctx.dry_run:
                stats.observations_new = ctx.store.observe_many(ctx.run_id, extra)
                ctx.conn.commit()
            return stats

        if ctx.dry_run:
            stats.status = "planned"
            stats.kept = len(pendentes)
            stats.note(f"blocos pendentes: {len(pendentes)} (ex.: {', '.join(pendentes[:3])})")
            return stats

        # REVALIDAÇÃO PERIÓDICA DO CAMINHO: o gate roda uma vez no início da rodada; um sweep
        # full leva ~18 h e o caminho pode cair no meio (medido em 2026-10-15: ~2 h fora, com
        # o egress geral funcionando). Sem revalidar, as horas seguintes viram `filtered` —
        # exatamente a mentira que o gate existe para evitar, só espalhada por horas.
        a_cada = int(ctx.cfg.nmap_sweep_gate_every_blocks)
        self._gate_revalidacoes = 0
        self._gate_falhou = ""
        for indice, bloco in enumerate(pendentes, start=1):
            if a_cada > 0 and indice > 1 and (indice - 1) % a_cada == 0:
                from ..health import check_tcp

                saude = check_tcp(ctx)
                self._gate_revalidacoes += 1
                if not saude.ok:
                    self._gate_falhou = saude.reason or "controle não respondeu"
                    stats.status = "done_with_errors"
                    stats.reason = (
                        f"gate de TCP reprovado no bloco {indice} de {len(pendentes)}: "
                        f"{self._gate_falhou} — varredura interrompida com o parcial "
                        "preservado (os blocos feitos ficam marcados; retome depois)"
                    )
                    ctx.logger.error("%s: %s", self.name, stats.reason)
                    break
            self._um_bloco(ctx, bloco, stats)
            stats.kept = indice
            if stats.status == "denied":
                break
        if stats.status == "ok" and self._blocos_erro:
            stats.status = "done_with_errors"
            stats.reason = f"{self._blocos_erro} bloco(s) com erro/truncado (retomáveis)"
        extra = list(self.extra_observations(ctx))
        self.resultado_status = stats.status
        stats.observations_new += ctx.store.observe_many(ctx.run_id, extra)
        ctx.conn.commit()
        ctx.logger.info(
            "%s: %d bloco(s) — %d host(s) com porta aberta, %d porta(s) aberta(s)",
            self.name,
            stats.kept,
            self._blocos_com_aberta,
            len(self._abertas),
        )
        return stats

    def _um_bloco(self, ctx: CollectorContext, bloco: str, stats: StepStats) -> None:
        cfg = ctx.cfg
        ips = self._ips_do_bloco(bloco)
        input_path, digest, count = ctx.runner.write_input(f"nmap-sweep-{bloco.replace('/', '_')}", ips)
        argv = [
            ctx.runner.tool_path(self.tool),
            "-sT",                       # CONNECT: SYN cru não volta em WSL2 (D18)
            "-Pn",                       # sem descoberta de host; silêncio é do passo, não do ICMP
            "-n",                        # sem DNS reverso (privacidade e velocidade)
            "--reason",                  # cada estado vem com o porquê (syn-ack/no-response)
            str(cfg.nmap_sweep_timing),  # T3 por default: agressividade compra tempo com mentira
            "--max-retries",
            str(int(cfg.nmap_sweep_max_retries)),
            "--min-parallelism",
            str(int(cfg.nmap_sweep_min_parallelism)),
            "--host-timeout",
            f"{int(cfg.nmap_sweep_host_timeout_s)}s",
            "-p",
            "1-65535" if len(self._portas) == 65535 else ",".join(str(p) for p in self._portas),
            "-iL",
            str(input_path),
            "-oX",
            "-",                          # XML no stdout: o runner guarda evidência e hash
        ]
        if int(cfg.nmap_sweep_max_rate) > 0:
            argv += ["--max-rate", str(int(cfg.nmap_sweep_max_rate))]
        result = ctx.runner.run(
            step=self.name,
            tool=self.tool,
            argv=argv,
            tier=self.tier,
            targets=ips,
            target_kind="ip",
            timeout_s=int(cfg.nmap_sweep_step_timeout_s),
            input_path=input_path,
            input_sha256=digest,
            input_count=count,
        )
        stats.tool_run_id = stats.tool_run_id or result.tool_run_id
        truncado = self._parse_xml(ctx, result.stdout_text(), bloco, stats,
                                  completed=result.status == "ok")
        if result.status == "denied":
            stats.status = "denied"
            stats.reason = result.error or "negado pela política de escopo"
            return
        if result.status != "ok" or truncado:
            self._blocos_erro += 1
            stats.note(
                f"bloco {bloco}: {result.status}"
                + (f" ({result.error})" if result.error else "")
                + (" — XML ou cobertura incompleta (bloco fica pendente)" if truncado else "")
            )
            return                     # sem marcador: o bloco volta na retomada
        self._blocos_feitos += 1
        ctx.conn.commit()

    # ------------------------------------------------------------------ leitura

    def _parse_xml(
        self, ctx: CollectorContext, xml_text: str, bloco: str, stats: StepStats,
        *, completed: bool = True,
    ) -> bool:
        """Grava fatos do bloco. Devolve True se o XML estava truncado (nada foi gravado)."""
        if not xml_text.strip():
            return True  # sem XML não há prova de cobertura do bloco
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError:
            return True
        observacoes: list[Observation] = []
        # TOTAIS DO BLOCO. Os contadores por host são SEPARADOS: usar o acumulador do bloco
        # como se fosse do host fez `port_indeterminado` sair como soma corrente (o
        # `203.0.113.166` ficou com 1443 em vez dos seus ~240). O número por host é o que o
        # relatório lê para dizer "esta host tem N portas que não deu para decidir".
        hosts = abertas = fechadas = filtradas = 0
        esperados = set(self._ips_do_bloco(bloco))
        recebidos: set[str] = set()
        incompletos: set[str] = set()
        for host in root.findall("host"):
            addr_el = host.find("address")
            if addr_el is None or addr_el.get("addrtype") not in ("ipv4", "ipv6"):
                continue
            try:
                ip = canon_ip(addr_el.get("addr", ""))
            except ValueError:
                continue
            if ip not in esperados or ip in recebidos:
                incompletos.add(ip)
                continue
            recebidos.add(ip)
            port_count = len(host.findall("ports/port")) + sum(
                int(extra.get("count") or 0) for extra in host.findall("ports/extraports")
            )
            if host.get("timedout") == "true" or port_count != len(self._portas):
                incompletos.add(ip)
            hosts += 1
            abertas_do_host: list[str] = []
            fechadas_do_host = filtradas_do_host = 0
            for porta_el in host.findall("ports/port"):
                estado_el = porta_el.find("state")
                if estado_el is None:
                    continue
                estado = estado_el.get("state", "")
                porta = int(porta_el.get("portid") or 0)
                proto = porta_el.get("protocol", "tcp")
                if estado == "open":
                    abertas += 1
                    abertas_do_host.append(str(porta))
                    dados = {"state": "open", "reason": estado_el.get("reason") or "?"}
                    servico = porta_el.find("service")
                    if servico is not None and servico.get("name"):
                        dados["service"] = servico.get("name")
                    self._abertas[(ip, porta)] = dados
                elif estado == "closed":
                    fechadas_do_host += 1
                elif estado == "filtered":
                    filtradas_do_host += 1
            for extra in host.findall("ports/extraports"):
                estado = extra.get("state", "")
                qtd = int(extra.get("count") or 0)
                if estado == "closed":
                    fechadas_do_host += qtd
                elif estado == "filtered":
                    filtradas_do_host += qtd
            fechadas += fechadas_do_host
            filtradas += filtradas_do_host
            if abertas_do_host:
                observacoes.append(
                    (f"ip:{ip}", "ip", ip, "port_open", ",".join(sorted(abertas_do_host)))
                )
                # o que NÃO deu para decidir fica registrado como indeterminado — e não como
                # "fechado": medimos que a nossa própria rajada produz "filtered"
                if filtradas_do_host:
                    observacoes.append(
                        (f"ip:{ip}", "ip", ip, "port_indeterminado", str(filtradas_do_host))
                    )
                observacoes.append((f"ip:{ip}", "ip", ip, "sweep_block", bloco))

        # fatos por serviço aberto (mesmo vocabulário do passo `nmap`, para o relatório e o diff
        # não terem duas fontes para a mesma coisa)
        for (ip, porta), dados in sorted(self._abertas.items()):
            if ipaddress.ip_address(ip) not in ipaddress.ip_network(bloco):
                continue
            chave = service_key(ip, porta, "tcp")
            label = f"{ip}:{porta}/tcp"
            for atributo in ("state", "reason", "service"):
                if dados.get(atributo):
                    observacoes.append((chave, "service", label, atributo, dados[atributo]))
            observacoes.append((chave, "service", label, "sweep_block", bloco))

        if hosts:
            self._agregados.append((bloco, hosts, abertas, fechadas, filtradas))
            if abertas:
                self._blocos_com_aberta += 1
            observacoes.append((f"ipnet:{bloco}", "ip_network", bloco, "sweep_hosts", str(hosts)))
            observacoes.append(
                (f"ipnet:{bloco}", "ip_network", bloco, "sweep_ports_open", str(abertas))
            )
            observacoes.append(
                (f"ipnet:{bloco}", "ip_network", bloco, "sweep_ports_closed", str(fechadas))
            )
            observacoes.append(
                (f"ipnet:{bloco}", "ip_network", bloco, "sweep_ports_filtered", str(filtradas))
            )
        # marcador de retomada: só com o bloco COMPLETO e parseado (D46)
        incompletos.update(esperados - recebidos)
        parcial = bool(incompletos) or not completed
        if parcial:
            observacoes.append((f"ipnet:{bloco}", "ip_network", bloco,
                                "sweep_incomplete_hosts", str(len(incompletos))))
        else:
            observacoes.append(
                (f"ipnet:{bloco}", "ip_network", bloco, "nmap_sweep_block_done_v2", bloco)
            )
        stats.observations_new += ctx.store.observe_many(ctx.run_id, observacoes)
        ctx.conn.commit()
        self._hosts += hosts
        return parcial

    # ------------------------------------------------------------------ contrato mínimo

    def targets(self, ctx: CollectorContext) -> list[str]:
        blocos, _ignorados = self._blocos(ctx)
        return self._ips_do_bloco(blocos[0]) if blocos else []

    def argv(self, ctx: CollectorContext, input_path: Path) -> list[str]:
        return [ctx.runner.tool_path(self.tool), "-sT", "-iL", str(input_path), "-oX", "-"]

    def parse(
        self, ctx: CollectorContext, result: ToolRunResult, inputs: Sequence[str]
    ) -> Iterator[Observation]:
        return iter(())

    # ------------------------------------------------------------------ cobertura

    def extra_observations(self, ctx: CollectorContext) -> Iterator[Observation]:
        escopo, entity_type, domain = ctx.scope.measurement_anchor()
        yield (escopo, entity_type, domain, "nmap_sweep_catalog", describe(ctx.cfg.nmap_sweep_ports))
        yield (escopo, entity_type, domain, "nmap_sweep_ports", str(len(self._portas)))
        yield (escopo, entity_type, domain, "nmap_sweep_timing", str(ctx.cfg.nmap_sweep_timing))
        yield (
            escopo,
            entity_type,
            domain,
            "nmap_sweep_block_prefix",
            str(int(ctx.cfg.nmap_sweep_block_prefix)),
        )
        yield (
            escopo,
            entity_type,
            domain,
            "nmap_sweep_min_parallelism",
            str(int(ctx.cfg.nmap_sweep_min_parallelism)),
        )
        yield (
            escopo,
            entity_type,
            domain,
            "nmap_sweep_max_retries",
            str(int(ctx.cfg.nmap_sweep_max_retries)),
        )
        yield (escopo, entity_type, domain, "nmap_sweep_blocks", str(self._blocos_total))
        # Revalidações do caminho DURANTE o sweep: é o que separa "bloco filtrado" de
        # "meu caminho caiu no meio" numa rodada de horas.
        yield (
            escopo,
            entity_type,
            domain,
            "nmap_sweep_gate_checks",
            str(self._gate_revalidacoes),
        )
        if self._gate_falhou:
            yield (
                escopo,
                entity_type,
                domain,
                "nmap_sweep_gate_failed",
                self._gate_falhou[:200],
            )
        if self._blocos_feitos:
            yield (
                escopo, entity_type, domain, "nmap_sweep_blocks_done", str(self._blocos_feitos)
            )
        if self._blocos_pendentes:
            yield (
                escopo,
                entity_type,
                domain,
                "nmap_sweep_blocks_pending",
                str(max(0, self._blocos_pendentes - self._blocos_feitos)),
            )
        if self._blocos_pulados:
            yield (
                escopo,
                entity_type,
                domain,
                "nmap_sweep_blocks_reused",
                str(self._blocos_pulados),
            )
        if self._teto_blocos:
            yield (
                escopo,
                entity_type,
                domain,
                "nmap_sweep_blocks_capped",
                str(int(ctx.cfg.nmap_sweep_max_blocks)),
            )
        if self._blocos_erro:
            yield (escopo, entity_type, domain, "nmap_sweep_blocks_error", str(self._blocos_erro))
        for faixa, motivo in self._ignorados:
            yield (escopo, entity_type, domain, "nmap_sweep_range_skipped", f"{faixa}: {motivo}")
        if self._hosts:
            yield (escopo, entity_type, domain, "nmap_sweep_hosts", str(self._hosts))
        if self._abertas:
            yield (escopo, entity_type, domain, "nmap_sweep_open_ports", str(len(self._abertas)))
