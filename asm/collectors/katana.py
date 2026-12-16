"""Coletor: enumeração de CAMINHO (endpoint) — tier 1, via katana.

Tecnologia não é atributo do host: `/` pode ser IIS, `/api` Tomcat e `/portal` outra coisa.
Antes de qualquer detecção, o caminho precisa existir como entidade — e o que dá caminho é
o que a **própria aplicação publica**:

* links, recursos e formulários da página — crawl configurável, restrito aos
  domínios declarados (`-cs`, `-cos`) e sem seguir redirects (`-dr`).

Os arquivos declarados (`robots.txt`, `sitemap.xml`, `security.txt`…) **não** são desta etapa:
quem os busca, de forma determinística, é o passo `published`. Isso tirou o acoplamento
`-kf all` ↔ profundidade ≥ 3 que empurrava o crawl para um percurso que não terminava.

Cortes deliberados (não são economia silenciosa: o modo vai registrado na rodada):

* **`-aff` (preenchimento automático de formulário) desligado.** Submeter formulário é
  *escrita* no alvo, não leitura — é tier 3 no desenho do projeto. `-fx` (extrair) é
  leitura e entra no modo `crawl`;
* profundidade zero na configuração significa sem teto prático; o prazo ainda limita a etapa;
* taxa/concorrência baixas: enumeração de caminho é o passo que mais aparece em log de WAF;
* **só nome de parâmetro de query** é gravado (`query_keys`), nunca o valor — valor de
  query carrega token/sessão, e o banco não guarda credencial nem PII;
* a forma **bruta** do caminho é preservada quando difere da canônica (`path_raw`), porque
  normalizar barra final pode esconder rota real de alguns frameworks.

Semente = host com serviço web **confirmado** (`http_scheme` medido pelo httpx). Diferente
do defeito do tlsx (que dependia do *sucesso* de outro passo), aqui a dependência é da
camada que define o alvo: não faz sentido pedir crawl de host que não serve HTTP. Se o
httpx colapsar, o audit acusa a queda dele — e o crawl encolhe de forma **visível**, não
silenciosa.

**Fila justa por aplicação (D86).** O escalonador do katana é dele: numa única invocação
com todas as sementes, o host que gera muitos links consome o orçamento e os demais ficam
com cobertura rasa — e quando o prazo corta, o que fica de fora é sempre o fim da fila
(amostra enviesada, não fatia previsível). No modo `fair` (default) quem agenda somos
nós: **uma invocação por aplicação** (a semente é `(host, porta)` desde o D85), em ordem
determinística, com o orçamento da etapa **repartido igualmente** entre as aplicações
pendentes — o que uma aplicação não usa volta para o pool (a fatia é recomputada a cada
agendamento). O total NÃO muda: é o mesmo `endpoint_step_timeout_s` de sempre (D49/D53 —
nenhum teto novo); o que existe é divisão justa do que já existe. Aplicações não iniciadas
por orçamento esgotado são **contadas** (`endpoint_seeds_not_attempted`), nunca sumidas
(D29), e a retomada continua por aplicação. `endpoint_queue_mode=sequential` mantém o
comportamento antigo (uma invocação com todas as sementes) como saída explícita do
operador. O modo vai registrado na política da rodada (`endpoint_policy`), então o audit
trata a troca como mudança de desenho (família D59), não como queda de rendimento.
"""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Iterator, Sequence
from urllib.parse import parse_qsl, urlsplit

from ..keys import canon_host, canon_path, endpoint_key, host_key
from ..runner import ToolRunResult
from ..store import Observation
from .base import Collector, CollectorContext, StepStats
from .webtargets import web_seeds

MODES = ("published", "crawl", "off")
QUEUE_MODES = ("fair", "sequential")


def _fatia_de_orcamento(disponivel: float, faltam: int) -> int | None:
    """Fatia justa: orçamento restante dividido pelas aplicações que faltam.

    `None` quando sobra menos de 1 s — invocação sub-segundo não mede nada, e o que
    restou é CONTADO como pendente (retomável), não executado à pressa. O piso de 1 s
    é sanidade de agendamento, não teto de investigação (o total da etapa não muda).
    """
    if disponivel < 1 or faltam <= 0:
        return None
    return max(1, int(disponivel / faltam))


def _katana_scope(scope) -> tuple[str, list[str]]:
    """Regex RE2 para limitar requisições do próprio crawler, antes da coleta."""
    domains = "|".join(re.escape(domain) for domain in scope.domains)
    allowed = rf"(?i)^https?://([a-z0-9_-]+\.)*({domains})(:[0-9]+)?([/?#]|$)"
    excluded = []
    for pattern in scope.exclude_hosts:
        pattern = pattern.removeprefix("host:")
        if "[" in pattern or "]" in pattern:
            raise ValueError("padrão de exclusão com colchetes não é suportado pelo Katana")
        host_regex = "".join("[^/:?#@]*" if char == "*" else
                             "[^/:?#@]" if char == "?" else re.escape(char)
                             for char in pattern)
        excluded.append(rf"(?i)^https?://{host_regex}(:[0-9]+)?([/?#]|$)")
    return allowed, excluded


def _split_url(url: str):
    """`https://h:8443/a/b?x=1#f` -> `(h, 8443, '/a/b', 'https', ['x'])`."""
    try:
        partes = urlsplit(url)
        porta = partes.port
    except ValueError:
        return None
    host = canon_host(partes.hostname or "")
    if not host:
        return None
    # só os NOMES dos parâmetros: valor de query pode ser token/sessão
    chaves = sorted({nome for nome, _valor in parse_qsl(partes.query, keep_blank_values=True)})
    return host, porta, (partes.path or "/"), (partes.scheme or "https").lower(), chaves


class EndpointsCollector(Collector):
    name = "endpoints"
    tool = "katana"
    tier = 1
    requires = ("httpx",)
    target_kind = "host"
    # Etapa de DESCOBERTA: a saída cresce em relação às sementes (como o subfinder), então
    # aproveitamento não é régua de saúde — o número absoluto vai para a cobertura.
    yield_expectation = "grow"
    policy_attrs = ("endpoint_discovery_mode", "endpoint_policy")
    policy_argv_keys = ("-d", "-kf", "-s", "-fs", "-jsl", "-xhr", "-fx")
    description = "enumeração de caminho publicado pelo app (robots/sitemap/crawl raso)"

    def __init__(self) -> None:
        self._mode = "off"
        self._queue = "fair"
        self._seeds = 0
        self._truncated = 0
        # estado da fila justa (§6.31: TODOS os atributos inicializados aqui — a etapa não
        # pode morrer com AttributeError exatamente quando não há o que fazer)
        self._fair = False
        self._apps: list[str] = []
        self._app_status: dict[str, str] = {}
        self._app_medido: dict[str, bool] = {}
        self._app_timeouts = 0
        self._nao_tentadas = 0
        self._hosts_chamada: set[str] = set()

    # ------------------------------------------------------------------ alvos

    @staticmethod
    def discovery_mode(cfg) -> str:
        modo = str(cfg.endpoint_discovery_mode or "").strip().lower()
        return modo if modo in MODES else "off"

    @staticmethod
    def queue_mode(cfg) -> str:
        modo = str(getattr(cfg, "endpoint_queue_mode", "fair") or "").strip().lower()
        return modo if modo in QUEUE_MODES else "fair"

    def targets(self, ctx: CollectorContext) -> list[str]:
        modo = self.discovery_mode(ctx.cfg)
        self._mode = modo
        self._queue = self.queue_mode(ctx.cfg)
        if modo == "off":
            return []
        seeds, total, truncados = web_seeds(ctx, limit=int(ctx.cfg.endpoint_max_hosts))
        self._seeds = total
        self._truncated = truncados
        if self._truncated:
            ctx.logger.warning(
                "%s: %d semente(s) além de endpoint_max_hosts=%d ficaram de fora "
                "(registrado na cobertura)",
                self.name,
                self._truncated,
                ctx.cfg.endpoint_max_hosts,
            )
        return seeds

    def argv(self, ctx: CollectorContext, input_path: Path) -> list[str]:
        cfg = ctx.cfg
        allowed, excluded = _katana_scope(ctx.scope)
        # Katana 0 significa não executar o crawl; usar o maior inteiro de 32 bits
        # representa ausência de teto prático, limitada pelo prazo da etapa.
        depth = int(cfg.endpoint_depth) or 2147483647
        argv = [
            ctx.runner.tool_path(self.tool),
            "-list",
            str(input_path),
            "-jsonl",
            "-silent",
            "-nc",
            "-duc",
            "-d",
            str(depth),
            "-fs",
            "rdn",
            "-cs",
            allowed,
            "-dr",  # o filtro -cs sozinho NÃO impede redirects para fora de escopo
            "-rl",
            str(int(cfg.endpoint_rate_limit)),
            "-hrl",
            str(int(cfg.endpoint_host_rate_limit)),
            "-c",
            str(int(cfg.endpoint_concurrency)),
            "-timeout",
            str(int(cfg.endpoint_request_timeout_s)),
            "-retry",
            str(int(cfg.endpoint_retry)),
            "-s",
            str(cfg.endpoint_strategy),
        ]
        for pattern in excluded:
            argv += ["-cos", pattern]
        if self._mode == "crawl":
            argv += ["-jsl", "-xhr", "-fx"]   # leitura; `-aff` (escrita) fica de fora
        resolvers, _origem = cfg.effective_resolvers()
        if resolvers:
            argv += ["-r", ",".join(resolvers)]
        return argv

    def timeout_s(self, ctx: CollectorContext) -> int:
        return min(ctx.cfg.tool_timeout_s, int(ctx.cfg.endpoint_step_timeout_s))

    # ------------------------------------------------------------------ fila justa (D86)

    def run(self, ctx: CollectorContext) -> StepStats:  # noqa: D102 (ver docstring do módulo)
        """Despacha: `sequential` é o template antigo; `fair` agenda por aplicação."""
        self._queue = self.queue_mode(ctx.cfg)
        if self._queue == "sequential":
            return super().run(ctx)
        return self._run_fair(ctx)

    def _run_fair(self, ctx: CollectorContext) -> StepStats:
        stats = StepStats(step=self.name, tool=self.tool, tier=self.tier)
        started = time.monotonic()
        raw = self.targets_pendentes(ctx) if ctx.resume else self.targets(ctx)
        stats.inputs = len(raw)
        targets = self.filter_targets(ctx, raw, stats)
        stats.kept = len(targets)
        if not targets:
            stats.status = "skipped"
            stats.reason = stats.reason or "nenhum alvo em escopo"
            stats.duration_ms = int((time.monotonic() - started) * 1000)
            extra = list(self.extra_observations(ctx))
            if extra and not ctx.dry_run:
                stats.observations_new = ctx.store.observe_many(ctx.run_id, extra)
                ctx.conn.commit()
            ctx.logger.warning("%s: nada a fazer (%s)", self.name, stats.reason)
            return stats

        self._fair = True
        self._apps = list(targets)
        self._app_status = {}
        self._app_medido = {}
        self._app_timeouts = 0
        self._nao_tentadas = 0

        if ctx.dry_run:
            stats.status = "planned"
            stats.note(
                f"apps pendentes: {len(targets)} (fila justa; ex.: {', '.join(targets[:3])})"
            )
            stats.duration_ms = int((time.monotonic() - started) * 1000)
            return stats

        # Orçamento da etapa (o MESMO de sempre — nenhum teto novo) repartido igualmente
        # entre as aplicações pendentes; o que uma aplicação não usa volta para o pool.
        orcamento = self.timeout_s(ctx)
        inicio = time.monotonic()
        for indice, seed in enumerate(targets):
            disponivel = orcamento - (time.monotonic() - inicio)
            fatia = _fatia_de_orcamento(disponivel, len(targets) - indice)
            if fatia is None:
                self._nao_tentadas = len(targets) - indice
                break
            ctx.logger.info(
                "%s: app %s — fatia de orçamento %ds (restam %d de %d)",
                self.name, seed, fatia, len(targets) - indice, len(targets),
            )
            self._um_app(ctx, seed, stats, fatia)
            if stats.status == "denied":
                break

        if self._nao_tentadas:
            stats.status = "done_with_errors"
            stats.reason = (
                f"orçamento da etapa esgotado: {self._nao_tentadas} aplicação(ões) não "
                "iniciada(s) — retomáveis com --resume (a fila é justa por aplicação)"
            )
            ctx.logger.warning("%s: %s", self.name, stats.reason)
        elif self._app_timeouts:
            stats.status = "done_with_errors"
            stats.reason = (
                f"{self._app_timeouts} aplicação(ões) com timeout (parcial preservado, "
                "retomável por aplicação)"
            )
        self.resultado_status = stats.status
        extra = list(self.extra_observations(ctx))
        stats.observations_new += ctx.store.observe_many(ctx.run_id, extra)
        ctx.conn.commit()
        stats.duration_ms = int((time.monotonic() - started) * 1000)
        ctx.logger.info(
            "%s: fila justa — %d de %d app(s) agendada(s), %d novas observações em %.1fs",
            self.name, len(self._app_status), len(targets),
            stats.observations_new, stats.duration_ms / 1000,
        )
        return stats

    def _um_app(self, ctx: CollectorContext, seed: str, stats: StepStats, fatia: int) -> None:
        """Uma invocação do katana para UMA aplicação (a semente), com a fatia de orçamento.

        O motor continua sendo o katana (escopo, taxa, profundidade); quem agenda somos
        nós. Uma invocação por vez: a taxa global (`-rl`) vale por processo e só uma
        crawl roda por instante — a cortesia do passo não muda.
        """
        partes = _split_url(seed)
        host = partes[0] if partes is not None else seed
        slug = re.sub(r"[^A-Za-z0-9.-]", "_", seed)
        input_path, digest, count = ctx.runner.write_input(f"{self.name}-{slug}", [seed])
        argv = self.argv(ctx, input_path)
        # Lotes em fluxo (D45): cada lote vira fato assim que chega; o estado de lote é
        # POR invocação (a etapa morta no meio deixa o que já coletou — D47)
        self._linhas_observadas = 0
        self._hosts_chamada = set()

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
            observacoes = list(self.parse(ctx, parcial, [seed]))
            self._linhas_observadas += len(linhas)
            stats.observations_new += ctx.store.observe_many(
                ctx.run_id, observacoes, tool_run_id=tool_run_id
            )
            ctx.conn.commit()

        result = ctx.runner.run(
            step=self.name,
            tool=self.tool,
            argv=argv,
            tier=self.tier,
            targets=[seed],
            target_kind=self.target_kind,
            timeout_s=fatia,
            input_path=input_path,
            input_sha256=digest,
            input_count=count,
            on_lines=_observar_lote if self.batch_parse else None,
            cwd=getattr(self, "cwd", None),
        )
        stats.tool_run_id = stats.tool_run_id or result.tool_run_id
        self._app_status[seed] = result.status
        if result.status == "denied":
            stats.status = "denied"
            stats.reason = result.error or "negado pela política de escopo"
            return
        if result.status in ("timeout", "error", "stalled"):
            # Parcial é evidência (D47) — mas app incompleto NÃO vira marcado: a retomada
            # refaz ele inteiro (a unidade de retomada é a aplicação)
            self._app_timeouts += 1
            observacoes = list(self.parse(ctx, self._parcial(result), [seed]))
            if observacoes:
                stats.observations_new += ctx.store.observe_many(
                    ctx.run_id, observacoes, tool_run_id=result.tool_run_id
                )
            stats.note(f"app {seed}: {result.status} — parcial aproveitado")
            return
        # aplicação medida = o host da semente apareceu nas linhas DESTA invocação
        # (`_hosts_chamada` é por invocação: o mesmo host com dois serviços web não pode
        # herdar a medição de um app para o outro)
        self._app_medido[seed] = host in self._hosts_chamada

    # ------------------------------------------------------------------ leitura

    def parse(
        self, ctx: CollectorContext, result: ToolRunResult, inputs: Sequence[str]
    ) -> Iterator[Observation]:
        chaves_vistas = getattr(self, "_chaves_vistas", set())
        hosts_vistos = getattr(self, "_hosts_vistos", set())
        self._chaves_vistas, self._hosts_vistos = chaves_vistas, hosts_vistos
        fora = getattr(self, "_fora", 0)
        ilegiveis = getattr(self, "_ilegiveis", 0)
        # Sementes que o crawl deveria visitar. O katana emite uma linha por URL
        # BUSCADA — então semente sem linha nenhuma = **não medida** (host não respondeu,
        # recusou, ou o crawl foi cortado pelo orçamento). Sem esta distinção, "não visitei"
        # entra no diff como "não existe": foi assim que 411 endpoints "sumiram" na rodada 2.
        # A unidade é a SEMENTE (app = `host:porta`, D85/D86), não o host: um host com dois
        # serviços web tem duas medições independentes.
        sementes = getattr(self, "_sementes_set", set())
        for url in inputs:
            url = str(url).strip()
            if url:
                sementes.add(url)
        self._sementes_set = sementes

        for obj in result.json_lines():
            requisicao = obj.get("request") or {}
            url = (
                requisicao.get("endpoint")
                or obj.get("endpoint")
                or obj.get("url")
                or ""
            )
            partes = _split_url(str(url))
            if partes is None:
                ilegiveis += 1
                continue
            host, porta, caminho_bruto, scheme, query_keys = partes
            if not ctx.scope.domain_in_scope(host):
                fora += 1
                continue

            caminho = canon_path(caminho_bruto)
            chave = endpoint_key(host, caminho, porta)
            label = chave.split(":", 1)[1]
            chaves_vistas.add(chave)
            hosts_vistos.add(host)
            if getattr(self, "_fair", False):
                # medição POR invocação: só as linhas DESTA app contam para o marcador dela
                self._hosts_chamada.add(host)

            yield (chave, "endpoint", label, "source", f"katana:{self._mode}")
            yield (chave, "endpoint", label, "http_scheme", scheme)
            if caminho_bruto and caminho_bruto != caminho:
                yield (chave, "endpoint", label, "path_raw", caminho_bruto[:200])
            if query_keys:
                yield (chave, "endpoint", label, "query_keys", ",".join(query_keys[:10]))

            resposta = obj.get("response") or {}
            status = resposta.get("status_code") or obj.get("status_code")
            if status not in (None, ""):
                yield (chave, "endpoint", label, "http_status", str(status))
            tipo = resposta.get("content_type") or obj.get("content_type")
            if tipo:
                yield (chave, "endpoint", label, "content_type", str(tipo)[:120])
            origem = requisicao.get("attribute") or requisicao.get("tag")
            if origem and str(origem).strip():
                yield (chave, "endpoint", label, "discovered_by", str(origem)[:60])

            # um host alcançado pelo crawl é evidência de existência (o app linkou ele)
            yield (host_key(host), "host", host, "source", f"katana:{self._mode}")

        self._fora, self._ilegiveis = fora, ilegiveis

    def targets_pendentes(self, ctx: CollectorContext) -> list[str]:
        """Retomada por SEMENTE (app): só as que não foram medidas nesta rodada.

        O marcador é a própria semente (`scheme://host[:porta]`) — a unidade de retomada é
        a aplicação, não o host: um host com dois serviços web tem retomada independente
        (D86). Em rodada antiga (marcador por host) nada casa e a etapa re-executa tudo —
        direção segura (desperdiça, não perde).
        """
        seeds = self.targets(ctx)
        if not seeds:
            return []
        feitos = {
            row["value"]
            for row in ctx.store.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? "
                "AND attribute = 'endpoint_seed_measured'",
                (ctx.run_id,),
            )
        }
        pendentes = [seed for seed in seeds if seed not in feitos]
        if pendentes != seeds:
            ctx.logger.info(
                "%s: retomada — %d de %d semente(s) já medidas nesta rodada",
                self.name,
                len(seeds) - len(pendentes),
                len(seeds),
            )
        return pendentes

    def extra_observations(self, ctx: CollectorContext) -> Iterator[Observation]:
        """Cobertura da enumeração: alcançado, não alcançado, e o que se achou.

        A unidade é a SEMENTE (app = `host:porta`), nos dois modos de fila — antes a
        contagem misturava unidade: `endpoint_seeds` contava apps e `endpoint_seeds_measured`
        contava hosts. Na retomada, a cobertura é a UNIÃO dos passados (marcadores já no
        banco) com os desta passada — senão a segunda passada contava só a fatia pendente e
        o total da rodada ficava errado.
        """
        sementes = getattr(self, "_sementes_set", set())
        hosts_vistos = getattr(self, "_hosts_vistos", set())
        chaves_vistas = getattr(self, "_chaves_vistas", set())
        fora = getattr(self, "_fora", 0)
        ilegiveis = getattr(self, "_ilegiveis", 0)
        fair = getattr(self, "_fair", False)

        # marcadores de passadas ANTERIORES (a desta passada ainda não foi persistida)
        feitos = {
            row["value"]
            for row in ctx.store.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? "
                "AND attribute = 'endpoint_seed_measured'",
                (ctx.run_id,),
            )
        }

        def _host_da_semente(semente: str) -> str | None:
            partes = _split_url(semente)
            return partes[0] if partes is not None else None

        if fair:
            # app medido = a própria invocação dele COMPLETOU e o host apareceu nela
            medidos_passada = {s for s in self._apps if self._app_medido.get(s)}
            todos = feitos | set(self._apps)
            marcados = medidos_passada          # um app completo valida a rodada dele,
        else:                                    # ainda que OUTRO app tenha sido cortado
            medidos_passada = {
                s for s in sementes if _host_da_semente(s) in hosts_vistos
            }
            todos = feitos | sementes
            marcados = medidos_passada if getattr(self, "resultado_status", "") == "ok" else set()
        medidos = feitos | marcados
        nao_medidas = sorted(todos - medidos)

        # semente sem medição: marca o HOST (é o host que não foi alcançado) e conta no escopo
        hosts_sem_medicao = sorted(
            {h for s in nao_medidas if (h := _host_da_semente(s)) and h not in hosts_vistos}
        )
        for host in hosts_sem_medicao:
            yield (host_key(host), "host", host, "flag", "endpoint_seed_nao_medido")

        for domain in ctx.scope.domains:
            escopo = f"domain:{domain}"
            yield (escopo, "domain", domain, "endpoint_found", str(len(chaves_vistas)))
            yield (escopo, "domain", domain, "endpoint_hosts_reached", str(len(hosts_vistos)))
            if todos:
                # marcador POSITIVO por semente: é ele que permite retomar sem refazer
                for semente in sorted(marcados):
                    yield (escopo, "domain", domain, "endpoint_seed_measured", semente)
                yield (
                    escopo,
                    "domain",
                    domain,
                    "endpoint_seeds_measured",
                    str(len(medidos)),
                )
                yield (
                    escopo,
                    "domain",
                    domain,
                    "endpoint_seeds_not_measured",
                    str(len(nao_medidas)),
                )
                yield (
                    escopo,
                    "domain",
                    domain,
                    "endpoint_seed_fail_ratio",
                    f"{len(nao_medidas) / len(todos):.4f}",
                )
            if fair and self._nao_tentadas:
                # orçamento esgotado: "não camei" é fato registrado (D29), não silêncio
                yield (
                    escopo,
                    "domain",
                    domain,
                    "endpoint_seeds_not_attempted",
                    str(self._nao_tentadas),
                )
            if fora:
                yield (escopo, "domain", domain, "endpoint_out_of_scope", str(fora))
            if ilegiveis:
                yield (escopo, "domain", domain, "endpoint_unparsed", str(ilegiveis))

        # modo e sementes: valem também quando não há alvo (modo `off` ou sem host web)
        if not ctx.scope.domains:
            return
        domain = ctx.scope.domains[0]
        escopo = f"domain:{domain}"
        yield (escopo, "domain", domain, "endpoint_discovery_mode", self._mode)
        yield (escopo, "domain", domain, "endpoint_queue", self._queue)
        cfg = ctx.cfg
        yield (
            escopo,
            "domain",
            domain,
            "endpoint_policy",
            f"mode={self._mode};depth={int(cfg.endpoint_depth)};"
            f"strategy={cfg.endpoint_strategy};scope=declared;redirects=off;"
            f"queue={self._queue}",
        )
        yield (escopo, "domain", domain, "endpoint_seeds", str(self._seeds))
        if self._truncated:
            yield (
                escopo,
                "domain",
                domain,
                "endpoint_seeds_truncated",
                str(self._truncated),
            )
