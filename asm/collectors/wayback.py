"""Coletor: wayback — superfície **histórica** (Web Archive / Common Crawl).

Pergunta de ASM: **o que já existiu e não está mais linkado?** Um endereço que apareceu
num arquivo público (Wayback Machine, Common Crawl) e hoje ninguém referencia continua
sendo superfície: API antiga, painel esquecido, parâmetro de debug. É a mesma classe de
fonte do `subfinder` — **passiva**: o tráfego vai para o arquivo de terceiro, nunca para
o alvo. Por isso **tier 0**, e por isso ele roda ANTES do `dnsx`: nome descoberto aqui é
resolvido na MESMA rodada (não vira "novo ativo sem evidência de DNS" no diff).

Duas coisas ficam separadas no modelo, porque têm peso diferente:

* **Nome** (``host:``) → candidato a ativo novo, com ``source=gau:wayback``. É o achado
  que interessa: subdomínio que nenhuma fonte de certificado mostrou (host HTTP puro, sem
  cert, é justamente onde o log de CT é cego).
* **Caminho** (``endpoint:``) → **histórico**, marcado com ``historico=sim``. NÃO é
  afirmação de que existe hoje: é um endereço que já existiu. Fica disponível para uma
  medição posterior (``endpoint_http``) sem inflar a leitura de "aplicações".

Guardas de privacidade (as mesmas do katana, porque a origem do dado é a mesma — URL
pública): de query string grava-se **só o NOME do parâmetro** (valor pode ser token),
a URL nunca é gravada inteira, e caminho/valor longo é truncado. O pai do nome
(``parent_domain``) entra para o relatório agrupar.

Sem ``--fp``: colapsar parâmetros diferentes do mesmo caminho jogaria fora justamente o
que se quer ver (parâmetro exposto). Sem ``-ni``/tier: o `gau` não tem esse conceito —
ele não fala com o alvo.

Teto: ``wayback_max_urls`` (default 0 = **sem teto**, D49). O excedente é **contado**
(``wayback_truncated``), nunca sumido.
"""

from __future__ import annotations

from pathlib import Path
from typing import Iterator, Sequence

from ..keys import canon_path, endpoint_key, host_key
from ..runner import ToolRunResult
from ..store import Observation
from .base import Collector, CollectorContext, StepStats

# providers do `gau` que não exigem chave: wayback e commoncrawl. otx/urlscan ficam de fora
# do default (sem chave não devolvem nada — e "fonte que não responde" viraria falso
# "não existe histórico", o erro de sempre com outra roupa).
PROVIDERS_SEM_CHAVE = ("wayback", "commoncrawl")


class WaybackCollector(Collector):
    name = "wayback"
    tool = "gau"
    tier = 0                    # passivo: só consulta arquivos de terceiros
    entity_type = "host"
    yield_expectation = "grow"  # enumeração: o rendimento cresce em relação à semente
    policy_attrs = ("wayback_providers", "wayback_include_paths", "wayback_max_urls", "wayback_max_hosts")
    policy_argv_keys = ("--providers", "--subs")
    description = "URLs históricas (Web Archive/Common Crawl): nomes e caminhos já publicados"

    def __init__(self) -> None:
        self._urls = 0
        self._hosts: set[str] = set()
        self._hosts_excedentes: set[str] = set()
        self._caminhos: set[str] = set()
        self._fora = 0
        self._ilegiveis = 0
        self._truncados = 0
        self._emitidos = 0
        # O arquivo REPETE a mesma URL (vários snapshots ao longo dos anos): sem dedup, o
        # teto gastaria com duplicata e o contador de truncamento viraria número inflado.
        self._vistos: set[str] = set()
        self._dominios: list[str] = []
        self._por_dominio: dict[str, dict] = {}

    # ------------------------------------------------------------------ alvos

    def targets(self, ctx: CollectorContext) -> list[str]:
        if not ctx.cfg.wayback_enabled:
            return []
        return [d for d in ctx.scope.domains if d]

    # ------------------------------------------------------------------ execução

    def run(self, ctx: CollectorContext) -> StepStats:  # noqa: D102 (ver docstring do módulo)
        """Uma invocação por DOMÍNIO: o `gau` recebe o domínio em argv (não tem lista/stdin)."""
        stats = StepStats(step=self.name, tool=self.tool, tier=self.tier)
        self._dominios = self.targets(ctx)
        self._por_dominio = {d: {"urls": 0, "hosts": set(), "paths": set(),
                                  "hosts_excedentes": set(), "fora": 0, "truncados": 0}
                             for d in self._dominios}
        stats.inputs = len(self._dominios)
        if not self._dominios:
            stats.status = "skipped"
            stats.reason = "sem domínio no escopo"
            return stats
        if ctx.dry_run:
            stats.status = "planned"
            stats.kept = len(self._dominios)
            stats.note(f"domínios: {', '.join(self._dominios)}")
            return stats

        for dominio in self._dominios:
            self._um_dominio(ctx, dominio, stats)
            if stats.status == "denied":
                break
        stats.kept = len(self._dominios) if stats.status == "ok" else 0
        self.resultado_status = stats.status
        stats.observations_new += ctx.store.observe_many(
            ctx.run_id, list(self.extra_observations(ctx))
        )
        ctx.conn.commit()
        ctx.logger.info(
            "%s: %d URL(s) histórica(s) — %d nome(s), %d caminho(s) %s",
            self.name,
            self._urls,
            len(self._hosts),
            len(self._caminhos),
            f"({self._fora} fora de escopo)" if self._fora else "",
        )
        return stats

    def _um_dominio(self, ctx: CollectorContext, dominio: str, stats: StepStats) -> None:
        input_path, digest, count = ctx.runner.write_input(
            f"wayback-{dominio.replace('.', '_')}", [dominio]
        )
        argv = [
            ctx.runner.tool_path(self.tool),
            "--subs",                       # nomes sob o domínio: é o achado que interessa
            "--threads",
            str(int(ctx.cfg.wayback_threads)),
            "--timeout",
            str(int(ctx.cfg.wayback_timeout_s)),
            "--providers",
            str(ctx.cfg.wayback_providers or ",".join(PROVIDERS_SEM_CHAVE)),
            "--json",                       # `{"url": ...}` — sem isso o parse seria por texto
            dominio,
        ]

        def _observar_lote(linhas: list[str], tool_run_id: int) -> None:
            parcial = ToolRunResult(
                tool_run_id=tool_run_id,
                step=self.name,
                tool=self.tool,
                tool_version=None,
                tier=self.tier,
                argv=[],
                status="ok",
                stdout="".join(linhas),
            )
            observacoes = list(self.parse(ctx, parcial, [dominio]))
            self._linhas_observadas += len(linhas)
            stats.observations_new += ctx.store.observe_many(
                ctx.run_id, observacoes, tool_run_id=tool_run_id
            )
            ctx.conn.commit()

        # contador usado por `_parcial` para saber o que ainda não virou observação (D60)
        self._linhas_observadas = 0
        result = ctx.runner.run(
            step=self.name,
            tool=self.tool,
            argv=argv,
            tier=self.tier,
            targets=[dominio],
            target_kind="host",
            timeout_s=int(ctx.cfg.wayback_step_timeout_s),
            input_path=input_path,
            input_sha256=digest,
            input_count=count,
            on_lines=_observar_lote,
        )
        stats.tool_run_id = stats.tool_run_id or result.tool_run_id
        if result.status == "denied":
            stats.status = "denied"
            stats.reason = result.error or "negado pela política de escopo"
            return
        if result.status != "ok":
            # Parcial preservado (D47): o que já passou por lote está gravado. Aqui só se
            # reinterpreta o RESTANTE (`_parcial`, nunca a saída inteira — D60).
            restante = list(self.parse(ctx, self._parcial(result), [dominio]))
            if restante:
                stats.observations_new += ctx.store.observe_many(
                    ctx.run_id, restante, tool_run_id=result.tool_run_id
                )
                ctx.conn.commit()
            stats.status = result.status
            stats.reason = f"{dominio}: {result.error or result.status}"
            return

    # ------------------------------------------------------------------ leitura

    def parse(
        self, ctx: CollectorContext, result: ToolRunResult, inputs: Sequence[str]
    ) -> Iterator[Observation]:
        teto = int(ctx.cfg.wayback_max_urls)
        teto_hosts = int(ctx.cfg.wayback_max_hosts)
        incluir_caminhos = bool(ctx.cfg.wayback_include_paths)
        dominio = inputs[0]
        contagem = self._por_dominio[dominio]
        for obj in result.json_lines():
            url = str(obj.get("url") or obj.get("endpoint") or "")
            partes = _split_url(url)
            if partes is None:
                self._ilegiveis += 1
                continue
            host, porta, caminho_bruto, scheme, query_keys = partes
            if not ctx.scope.domain_in_scope(host):
                self._fora += 1
                contagem["fora"] += 1
                continue
            if host not in self._hosts and teto_hosts and len(self._hosts) >= teto_hosts:
                self._hosts_excedentes.add(host)
                contagem["hosts_excedentes"].add(host)
                continue
            caminho = canon_path(caminho_bruto)
            chave = endpoint_key(host, caminho, porta)
            if chave in self._vistos:
                continue                    # repetição do arquivo: nem gasta teto nem conta
            self._vistos.add(chave)
            if teto and self._emitidos >= teto:
                self._truncados += 1
                contagem["truncados"] += 1
                continue
            self._emitidos += 1
            self._urls += 1
            contagem["urls"] += 1
            self._hosts.add(host)
            contagem["hosts"].add(host)
            parent = ctx.scope.root_domain(host)
            yield (host_key(host), "host", host, "source", "gau:wayback")
            yield (host_key(host), "host", host, "parent_domain", parent)
            if not incluir_caminhos:
                continue
            label = chave.split(":", 1)[1]
            self._caminhos.add(chave)
            contagem["paths"].add(chave)
            yield (chave, "endpoint", label, "source", "gau:wayback")
            # HISTÓRICO, não medição: separa "já existiu" de "existe hoje"
            yield (chave, "endpoint", label, "historico", "sim")
            yield (chave, "endpoint", label, "http_scheme", scheme)
            if caminho_bruto and caminho_bruto != caminho:
                yield (chave, "endpoint", label, "path_raw", caminho_bruto[:200])
            if query_keys:
                yield (chave, "endpoint", label, "query_keys", ",".join(query_keys[:10]))

    # ------------------------------------------------------------------ contrato mínimo

    def argv(self, ctx: CollectorContext, input_path: Path) -> list[str]:
        return [ctx.runner.tool_path(self.tool), "--version"]

    # ------------------------------------------------------------------ cobertura

    def extra_observations(self, ctx: CollectorContext) -> Iterator[Observation]:
        for dominio in self._dominios:
            chave = f"domain:{dominio}"
            contagem = self._por_dominio[dominio]
            yield (chave, "domain", dominio, "wayback_urls", str(contagem["urls"]))
            yield (chave, "domain", dominio, "wayback_hosts", str(len(contagem["hosts"])))
            yield (chave, "domain", dominio, "wayback_max_hosts", str(ctx.cfg.wayback_max_hosts))
            yield (chave, "domain", dominio, "wayback_max_urls", str(ctx.cfg.wayback_max_urls))
            yield (chave, "domain", dominio, "wayback_include_paths", str(ctx.cfg.wayback_include_paths).lower())
            yield (chave, "domain", dominio, "wayback_hosts_truncated", str(len(contagem["hosts_excedentes"])))
            yield (chave, "domain", dominio, "wayback_paths", str(len(contagem["paths"])))
            yield (
                chave,
                "domain",
                dominio,
                "wayback_providers",
                str(ctx.cfg.wayback_providers or ",".join(PROVIDERS_SEM_CHAVE)),
            )
            if contagem["fora"]:
                yield (chave, "domain", dominio, "wayback_out_of_scope", str(contagem["fora"]))
            if contagem["truncados"]:
                yield (
                    chave,
                    "domain",
                    dominio,
                    "wayback_truncated",
                    str(contagem["truncados"]),
                )


def _split_url(url: str):
    """`https://h:8443/a/b?x=1` -> `(h, 8443, '/a/b', 'https', ['x'])`.

    Reusa a MESMA implementação do katana: as regras de privacidade (só o NOME do
    parâmetro de query; nada de valor) têm de existir num lugar só.
    """
    from .katana import _split_url as _katana_split

    return _katana_split(url)
