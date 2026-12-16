"""Coletor: subfinder (enumeração passiva de subdomínios — tier 0).

Fontes: Certificate Transparency, passive DNS, motores de busca. Nada é enviado ao
alvo; o tráfego vai para provedores públicos de dados. Ainda assim, o resultado
pode conter ativos de terceiros — por isso a filtragem de escopo é feita depois.

**Configuração é parte da medição** (mesmo raciocínio do perfil de velocidade): o conjunto
default do subfinder tem ~40 fontes, mas as que exigem chave de API não devolvem nada sem
chave. Medido neste parque: só 10 fontes podiam responder sem chave e, na prática, quase tudo
veio de UMA (`crtname`). Por isso a rodada registra **quais provedores têm chave** — sem isso,
ligar uma chave nova apareceria no diff como "surgiram subdomínios", quando a verdade é
"mudou a fonte". O valor da chave NUNCA é lido, registrado nem vai em `argv` (argv é evidência).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Iterator, Sequence

from ..keys import canon_domain, canon_host, host_key
from ..runner import ToolRunResult
from ..store import Observation
from .base import Collector, CollectorContext


class SubfinderCollector(Collector):
    name = "subfinder"
    yield_expectation = "grow"
    policy_attrs = ("subfinder_all", "subfinder_fontes_solicitadas")
    policy_argv_keys = ("-all", "-sources", "-es", "-recursive")
    tool = "subfinder"
    tier = 0
    description = "enumeração passiva de subdomínios (CT logs, passive DNS)"

    def targets(self, ctx: CollectorContext) -> list[str]:
        # alvos = os domínios do escopo (subfinder expande a partir deles)
        return list(ctx.scope.domains)

    def argv(self, ctx: CollectorContext, input_path: Path) -> list[str]:
        cfg = ctx.cfg
        argv = [
            ctx.runner.tool_path(self.tool),
            "-dL",
            str(input_path),
            "-oJ",
            "-silent",
            "-nc",
            "-duc",  # sem checagem de update (ambiente isolado / determinismo)
            "-t",
            str(cfg.subfinder_threads),
            "-timeout",
            str(cfg.subfinder_timeout_s),
        ]
        if cfg.subfinder_all:
            argv.append("-all")
        if cfg.subfinder_sources:
            argv += ["-sources", ",".join(cfg.subfinder_sources)]
        if cfg.subfinder_exclude_sources:
            argv += ["-es", ",".join(cfg.subfinder_exclude_sources)]
        if cfg.subfinder_provider_config:
            argv += ["-pc", str(cfg.subfinder_provider_config)]
        return argv

    def parse(
        self, ctx: CollectorContext, result: ToolRunResult, inputs: Sequence[str]
    ) -> Iterator[Observation]:
        scope_domains = ctx.scope.domains
        for obj in result.json_lines():
            host = canon_host(obj.get("host", ""))
            if not host:
                continue
            source = str(obj.get("source") or "unknown")
            parent = canon_domain(str(obj.get("input") or ""))
            if parent not in scope_domains:
                parent = ctx.scope.root_domain(host)
            key = host_key(host)
            yield (key, "host", host, "parent_domain", parent)
            yield (key, "host", host, "source", f"subfinder:{source}")
            # a relação domínio->subdomínio é derivável de `parent_domain` no host;
            # mantê-la duplicada no domínio só gerava ruído no diff.

    # ------------------------------------------------------------------ cobertura

    @staticmethod
    def _provedores_com_chave(caminho: Path) -> list[str]:
        """Nomes de provedores que TÊM chave no provider-config. Só o nome; nunca o valor.

        Formato do arquivo (gerado pelo próprio subfinder):

            shodan: [CHAVE]        # ou
            shodan:
              - CHAVE
        """
        try:
            texto = caminho.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return []
        com_chave: list[str] = []
        pendente: str | None = None
        for linha in texto.splitlines():
            limpa = linha.split("#", 1)[0].rstrip()      # comentário fora
            if not limpa.strip():
                continue
            if limpa.lstrip().startswith("-"):           # item de lista do provedor anterior
                valor = limpa.strip()[1:].strip()
                if pendente and valor and valor not in ("[]", "{}", '""', "''"):
                    com_chave.append(pendente)
                continue
            if ":" not in limpa:
                continue
            nome, _, valor = limpa.partition(":")
            nome = nome.strip().lower()
            if not re.fullmatch(r"[a-z0-9_]+", nome):
                continue
            valor = valor.strip()
            if valor and valor not in ("[]", "{}", '""', "''"):
                com_chave.append(nome)     # `shodan: [CHAVE]` / `shodan: CHAVE`
                pendente = None
            else:
                pendente = nome                # `shodan:` — a lista vem nas linhas de baixo
        return sorted(set(com_chave))

    def extra_observations(self, ctx: CollectorContext) -> Iterator[Observation]:
        if not ctx.scope.domains:
            return
        configurado = str(ctx.cfg.subfinder_provider_config or "").strip()
        caminho = (
            Path(configurado).expanduser()
            if configurado
            else Path.home() / ".config" / "subfinder" / "provider-config.yaml"
        )
        provedores = self._provedores_com_chave(caminho)
        domain = ctx.scope.domains[0]
        escopo = f"domain:{domain}"
        yield (escopo, "domain", domain, "subfinder_provider_config", str(caminho))
        # CONJUNTO DE FONTES pedido é parte da medição: `-all` muda a cobertura e a rodada
        # tem de saber disso, senão o diff lê "surgiram subdomínios" onde a verdade é
        # "mudou a fonte". Default do subfinder também muda entre versões.
        yield (
            escopo,
            "domain",
            domain,
            "subfinder_all",
            "true" if ctx.cfg.subfinder_all else "false",
        )
        solicitadas = [s for s in (ctx.cfg.subfinder_sources or []) if str(s).strip()]
        yield (
            escopo,
            "domain",
            domain,
            "subfinder_fontes_solicitadas",
            ",".join(solicitadas) if solicitadas
            else ("todas (-all)" if ctx.cfg.subfinder_all else "default da versão"),
        )
        yield (
            escopo,
            "domain",
            domain,
            "subfinder_provedores_com_chave",
            ",".join(provedores) if provedores else "nenhum",
        )
        if not provedores:
            ctx.logger.info(
                "%s: nenhuma chave de provedor em %s — as fontes que exigem chave não "
                "devolvem nada (a enumeração fica nas gratuitas)",
                self.name,
                caminho,
            )
