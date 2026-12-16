"""Coletor: transferência de ZONA reversa (AXFR) — opt-in explícito, tier 1.

Se a zona reversa do alvo está delegada e o servidor autoritativo **permite** transferência, UMA
requisição devolve o inventário de nomes daquela zona inteira — muito mais barato que perguntar
endereço por endereço. Só que:

* **é uma requisição de dump.** Diferente de uma consulta comum, ela pede à autoridade para
  entregar a zona toda; aparece em log/alerta do lado de quem responde, e a resposta esperada é
  **recusa**. Por isso é opção EXPLÍCITA (`ptr_axfr_enabled`, default DESLIGADO), nunca
  automática — e o resultado (permitido ou negado) é FATO da rodada, não silêncio.
* **o pedido vai ao servidor autoritativo da zona**, que em geral é terceiro (registro regional,
  provedor de nuvem, operadora) — não é tráfego no alvo, é tráfego *sobre* a zona do alvo. Tier 1
  pela mesma régua do `dnsx` (consulta DNS direta), e o preflight exige `authorized_by` em cada
  faixa, porque a zona é derivada do espaço declarado.
* **nome vindo de AXFR é INVENTÁRIO**: é declaração de quem administra a zona, não medição nossa.
  Não cria ativo, não entra em lista de alvo (mesma régua do PTR).
* **zona com transferência aberta é achado por si**: expõe o mapa de nomes de uma faixa inteira
  para qualquer um. Vira `flag=axfr_permitido` na zona.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Iterator, Sequence

from ..keys import canon_host
from ..runner import ToolRunResult
from ..store import Observation
from .base import Collector, CollectorContext

ZONA_ATRIBUTO = "ptr_axfr"


class PtrAxfrCollector(Collector):
    name = "ptr_axfr"
    tool = "dnsx"
    tier = 1
    target_kind = "host"
    sweeps_declared_space = True   # a zona é derivada do espaço autorizado: preflight vale
    # a ZONA não é alvo de coleta: é nome de infraestrutura derivado da faixa autorizada
    derived_targets = True
    yield_expectation = "low"      # recusa é o esperado
    policy_attrs = ("ptr_axfr_habilitado", "ptr_axfr_zonas")
    description = "transferência de zona reversa (AXFR) — opt-in; o resultado (ou a recusa) é fato"

    def __init__(self) -> None:
        self._zonas: list[str] = []
        self._zonas_permitidas: set[str] = set()   # ZONAS com transferência permitida
        self._nomes: set[str] = set()

    def _zonas_candidatas(self, ctx: CollectorContext) -> list[str]:
        """Zona de cada faixa declarada, no limite de octeto (delegação não segue CIDR)."""
        zonas: set[str] = set()
        configurada = str(ctx.cfg.ptr_axfr_zone or "").strip().lower().rstrip(".")
        if configurada:
            zonas.add(configurada)
        for faixa in ctx.scope.cidrs:
            try:
                rede = ipaddress.ip_network(str(faixa), strict=False)
            except ValueError:
                continue
            if rede.version != 4:
                continue
            # A zona reversa não segue o CIDR: segue a DELEGAÇÃO. Então geramos candidatas no
            # limite de octeto (quantos octetos o prefixo cobre) e as ANCESTRAIS dela — a
            # delegação pode estar acima do que foi declarado (ex.: faixa /24 sob zona /16).
            octetos = max(1, min(4, (rede.prefixlen + 7) // 8))
            invertido = str(rede.network_address).split(".")[:octetos][::-1]
            for i in range(len(invertido)):
                zonas.add(".".join(invertido[i:]) + ".in-addr.arpa")
        return sorted(zonas)

    def targets(self, ctx: CollectorContext) -> list[str]:
        if not ctx.cfg.ptr_axfr_enabled:
            return []
        resolvers, source = ctx.cfg.effective_resolvers()
        if not resolvers and not ctx.cfg.allow_public_dns_resolvers:
            ctx.logger.warning(
                "ptr_axfr: nenhum resolver DNS configurado e --allow-public-resolvers não foi usado; "
                "passo pulado para evitar vazamento de consulta para resolvers públicos"
            )
            return []
        self._zonas = self._zonas_candidatas(ctx)
        return self._zonas

    def argv(self, ctx: CollectorContext, input_path: Path) -> list[str]:
        cfg = ctx.cfg
        argv = [
            ctx.runner.tool_path(self.tool),
            "-l",
            str(input_path),
            "-axfr",
            "-json",
            "-silent",
            "-nc",
            "-duc",
            "-t",
            "10",
        ]
        resolvers, _origem = cfg.effective_resolvers()
        if resolvers:
            argv += ["-r", ",".join(resolvers)]
        return argv

    def timeout_s(self, ctx: CollectorContext) -> int:
        return min(ctx.cfg.tool_timeout_s, int(ctx.cfg.ptr_axfr_step_timeout_s))

    def parse(
        self, ctx: CollectorContext, result: ToolRunResult, inputs: Sequence[str]
    ) -> Iterator[Observation]:
        for obj in result.json_lines():
            zona = canon_host(str(obj.get("host") or "").lower())
            if not zona.endswith(".in-addr.arpa"):
                continue
            nomes: set[str] = set()
            for chave in ("hostname", "name", "ptr", "all"):
                bruto = obj.get(chave)
                valores = bruto if isinstance(bruto, list) else ([bruto] if bruto else [])
                for valor in valores:
                    texto = str(valor).strip()
                    if not texto:
                        continue
                    # o dnsx pode devolver a linha do registro inteira: pega o último rótulo-nome
                    for parte in texto.split():
                        nome = canon_host(parte.rstrip("."))
                        if nome and "." in nome and not nome.endswith(".in-addr.arpa"):
                            nomes.add(nome)
            if not nomes:
                continue
            # conta ZONA, não linha: o dnsx emite uma linha por nome da zona, e contar linhas
            # dizia "2 zonas permitidas" quando era uma com dois nomes
            self._zonas_permitidas.add(zona)
            self._nomes |= nomes
            yield (f"domain:{zona}", "domain", zona, ZONA_ATRIBUTO, "permitido")
            yield (f"domain:{zona}", "domain", zona, "flag", "axfr_permitido")
            for nome in sorted(nomes):
                yield (f"domain:{zona}", "domain", zona, "axfr_nome", nome[:255])

    def extra_observations(self, ctx: CollectorContext) -> Iterator[Observation]:
        if not ctx.scope.domains:
            return
        domain = ctx.scope.domains[0]
        escopo = f"domain:{domain}"
        yield (
            escopo, "domain", domain, "ptr_axfr_habilitado",
            "true" if ctx.cfg.ptr_axfr_enabled else "false",
        )
        if not ctx.cfg.ptr_axfr_enabled:
            return
        yield (escopo, "domain", domain, "ptr_axfr_zonas", str(len(self._zonas)))
        for zona in self._zonas:
            # tentativa registrada: "perguntei e foi negado" é fato, não ausência. Zona que
            # PERMITIU já foi marcada no parse — não se marca as duas coisas.
            if zona in self._zonas_permitidas:
                continue
            yield (f"domain:{zona}", "domain", zona, ZONA_ATRIBUTO, "negado ou sem resposta")
        if self._zonas_permitidas:
            yield (
                escopo, "domain", domain, "ptr_axfr_permitidas",
                str(len(self._zonas_permitidas)),
            )
            yield (escopo, "domain", domain, "ptr_axfr_nomes", str(len(self._nomes)))
