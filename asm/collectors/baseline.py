"""Coletor: BASELINE por host — o caminho de controle para separar `200` de `existe`.

Problema medido (rodada 4, dados reais): `agents.txt` apareceu "presente" em 66 hosts, contra
35 de `sitemap.xml`. Não é adesão a spec emergente — é **catch-all**: aplicação que devolve
200 com a mesma página para *qualquer* caminho (SPA, proxy de erro, página de login
genérica). Sem controle, `200` vira "existe" — e isso contamina tudo que se apoia em status:
arquivos declarados, tipo de endpoint, e o crawl.

Aqui se pede **um caminho que sabidamente não existe** (registrado na rodada) e se guarda
status, tamanho e **hash do corpo**. Com isso:

* `200` no controle ⇒ `flag=soft_404` no host: ali, `200` significa "responde", não "existe";
* o hash do controle é comparável com o hash de qualquer resposta: **mesma página, mesmo
  hash** ⇒ a resposta é a página padrão, não conteúdo daquele caminho;
* host que não responde ao controle fica `baseline_not_measured` — é o mesmo princípio de
  sempre: não medido é um fato próprio.

Mesmo desenho dos outros gates (DNS, TCP): controle explícito, resultado registrado, e nada
de afirmar existência a partir de silêncio.
"""

from __future__ import annotations

from pathlib import Path
from typing import Iterator, Sequence

from ..keys import host_key
from ..runner import ToolRunResult
from ..store import Observation
from .base import Collector, CollectorContext
from .httpx import DEFAULT_UA
from .katana import _split_url
from .webtargets import web_seeds


class BaselineCollector(Collector):
    name = "baseline"
    tool = "httpx"
    tier = 1
    requires = ("httpx",)
    target_kind = "host"
    yield_expectation = "n/a"      # 1 alvo por host: aproveitamento não é régua
    description = "caminho de controle por host: separa 'respondeu 200' de 'existe'"

    def __init__(self) -> None:
        self._hosts = 0
        self._truncated = 0
        self._soft = 0
        self._medidos = 0
        self._sem_resposta = 0

    def targets(self, ctx: CollectorContext) -> list[str]:
        caminho = str(ctx.cfg.baseline_path or "/.asm-baseline-nao-existe")
        if not str(ctx.cfg.baseline_enabled):
            return []
        seeds, total, truncados = web_seeds(ctx, limit=int(ctx.cfg.endpoint_max_hosts))
        self._hosts, self._truncated = total, truncados
        return [f"{seed}{caminho}" for seed in seeds]

    def argv(self, ctx: CollectorContext, input_path: Path) -> list[str]:
        cfg = ctx.cfg
        return [
            ctx.runner.tool_path(self.tool),
            "-l",
            str(input_path),
            "-json",
            "-silent",
            "-nc",
            "-duc",
            "-server",
            "-title",
            "-hash",
            "md5",
            "-t",
            str(int(cfg.published_threads)),
            "-rl",
            str(int(cfg.published_rate_limit)),
            "-timeout",
            str(int(cfg.published_timeout_s)),
            "-retries",
            str(int(cfg.published_retries)),
            "-H",
            f"User-Agent: {cfg.http_user_agent or DEFAULT_UA}",
        ]

    def timeout_s(self, ctx: CollectorContext) -> int:
        return min(ctx.cfg.tool_timeout_s, int(ctx.cfg.published_step_timeout_s))

    def parse(
        self, ctx: CollectorContext, result: ToolRunResult, inputs: Sequence[str]
    ) -> Iterator[Observation]:
        self._alvos = [
            partes[0] for url in inputs if (partes := _split_url(url)) is not None
        ]
        vistos = getattr(self, "_vistos", set())
        self._vistos = vistos
        for obj in result.json_lines():
            url = str(obj.get("input") or obj.get("url") or "")
            partes = _split_url(url)
            if partes is None:
                continue
            host = partes[0]
            if not ctx.scope.domain_in_scope(host):
                continue
            vistos.add(host)
            status = obj.get("status_code")
            if not status:
                self._sem_resposta += 1
                yield (
                    host_key(host),
                    "host",
                    host,
                    "baseline_not_measured",
                    "controle sem resposta (host não alcançado deste vantage)",
                )
                continue
            self._medidos += 1
            yield (host_key(host), "host", host, "baseline_status", str(status))
            corpo_md5 = (obj.get("hash") or {}).get("body_md5")
            if corpo_md5:
                yield (host_key(host), "host", host, "baseline_body_md5", str(corpo_md5))
            tamanho = obj.get("content_length")
            if isinstance(tamanho, int):
                yield (host_key(host), "host", host, "baseline_bytes", str(tamanho))
            titulo = obj.get("title")
            if titulo:
                yield (host_key(host), "host", host, "baseline_title", str(titulo)[:120])
            try:
                codigo = int(status)
            except (TypeError, ValueError):
                continue
            if 200 <= codigo < 300:
                # catch-all: um caminho que NÃO existe respondeu 200
                self._soft += 1
                yield (host_key(host), "host", host, "flag", "soft_404")

    def extra_observations(self, ctx: CollectorContext) -> Iterator[Observation]:
        if not ctx.scope.domains:
            return
        # Host SEM LINHA NENHUMA no controle também é "não medido": no httpx real a falha vem
        # como `failed`, mas contar com isso deixaria o silêncio passar — e silêncio é
        # exatamente o que não pode virar "não existe" (lição do status por semente).
        vistos = getattr(self, "_vistos", set())
        for host in sorted(set(getattr(self, "_alvos", [])) - vistos):
            self._sem_resposta += 1
            yield (
                host_key(host),
                "host",
                host,
                "baseline_not_measured",
                "controle sem resposta (host não alcançado deste vantage)",
            )
        domain = ctx.scope.domains[0]
        escopo = f"domain:{domain}"
        yield (escopo, "domain", domain, "baseline_hosts", str(self._hosts))
        yield (escopo, "domain", domain, "baseline_checked", str(self._medidos))
        if self._soft:
            yield (escopo, "domain", domain, "baseline_soft_404", str(self._soft))
        if self._sem_resposta:
            yield (escopo, "domain", domain, "baseline_not_measured", str(self._sem_resposta))
        if self._truncated:
            yield (escopo, "domain", domain, "baseline_hosts_truncated", str(self._truncated))
