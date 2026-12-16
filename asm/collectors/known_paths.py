"""Coletor: caminhos **básicos/conhecidos**, curados e versionados (`known@v1`).

Diferente do crawl (que descobre o que o app linka) e do `published` (que lê o que o dono
declara), aqui se pergunta por um **conjunto curado e pequeno** de caminhos que, quando
existem, *são* o achado: arquivo de segredo exposto, console de diagnóstico acessível, painel
administrativo publicado, documentação de API aberta.

O crawl é meio, não fim (D50): não queremos mapa do site, queremos tecnologia e
vulnerabilidade. Este passo é o oposto de mapa — são ~37 perguntas certeiras por host.

**Este passo NÃO afirma existência** — ele TRIAGA. A afirmação é do passo `known_verify`, por
**assinatura de conteúdo**. Motivo medido na rodada 5: dos 2.143 caminhos que a triagem por
status havia marcado como "existentes", 1.289 tinham corpo idêntico ao controle, 209 eram de
host sem controle medido, e dos 645 restantes **5 de 5 verificados ao vivo eram página
genérica** (index.html de SPA Angular, página de erro do IIS devolvendo `200`, corpo vazio).

Classificação da triagem:

* `200`+ (corpo diferente do controle) ⇒ **candidato** (`known_candidate`), a confirmar;
* `401`/`403` ⇒ **`acesso_bloqueado`** — o WAF diz "não vou te dizer", não "existe";
* `3xx` ⇒ redirecionamento (não é "existe");
* `404`/`410` ⇒ ausente (registrado no host, contado);
* corpo **igual ao do caminho de controle** ⇒ página padrão do host (`known_soft_404`);
* **sem controle medido** ⇒ `known_indeterminado`: não se afirma nada (é a lição de sempre:
  "não medido" não é "existe" nem "não existe").

Nenhuma tentativa de autenticação, nenhum payload: sondagem de **existência**, como qualquer
ASM. Só GET.
"""

from __future__ import annotations

from pathlib import Path
from typing import Iterator, Sequence

from ..keys import canon_path, endpoint_key, host_key
from ..runner import ToolRunResult
from ..store import Observation
from .base import Collector, CollectorContext
from .httpx import DEFAULT_UA
from .katana import _split_url
from .webtargets import web_seeds

CATALOG_VERSION = "v1"

# `(caminho, grupo, razão)` — curado, revisado item a item pelo operador
KNOWN_PATHS: tuple[tuple[str, str, str], ...] = (
    # A. exposição de arquivo/segredo: quando aparece, é o achado de maior severidade
    ("/.env", "exposicao", "variáveis de ambiente (credencial de banco, chave de API)"),
    ("/.env.local", "exposicao", "idem, variação comum em deploy"),
    ("/.git/HEAD", "exposicao", "repositório git exposto (código-fonte completo)"),
    ("/.svn/entries", "exposicao", "SVN exposto (código-fonte)"),
    ("/.DS_Store", "exposicao", "listagem de diretório (metadado de macOS)"),
    ("/web.config", "exposicao", "config de IIS (connection string, auth)"),
    ("/appsettings.json", "exposicao", "config .NET (connection string, segredo)"),
    # B. diagnóstico/console: é aqui que mora achado real
    ("/actuator/health", "diagnostico", "Spring Boot Actuator exposto"),
    ("/actuator/env", "diagnostico", "Actuator env: variáveis e propriedades"),
    ("/server-status", "diagnostico", "status do Apache (URLs internas)"),
    ("/nginx_status", "diagnostico", "status do nginx"),
    ("/metrics", "diagnostico", "métricas Prometheus (topologia interna)"),
    ("/debug/pprof/", "diagnostico", "profiler do Go exposto"),
    ("/console", "diagnostico", "console H2 / admin de app Java"),
    ("/phpinfo.php", "diagnostico", "phpinfo: ambiente, caminhos, módulos"),
    ("/trace.axd", "diagnostico", "stack trace do ASP.NET (vaza código e dados)"),
    ("/elmah.axd", "diagnostico", "log de erro do .NET (vaza exceção e dados)"),
    # C. interfaces administrativas: presença e código, SEM tentativa de credencial
    ("/admin", "admin", "painel administrativo publicado"),
    ("/manager/html", "admin", "Tomcat Manager (deploy de aplicação)"),
    ("/wp-admin/", "admin", "WordPress admin"),
    ("/wp-login.php", "admin", "WordPress login"),
    ("/login", "admin", "ponto de autenticação"),
    ("/user/login", "admin", "ponto de autenticação (padrão comum)"),
    ("/jenkins/", "admin", "Jenkins (execução de código por design)"),
    ("/gitlab/", "admin", "GitLab"),
    ("/grafana/", "admin", "Grafana"),
    # D. superfície de API e documentação: tecnologia e interface de máquina
    ("/api", "api", "raiz de API"),
    ("/api/v1", "api", "versão de API"),
    ("/swagger-ui.html", "api", "documentação interativa da API"),
    ("/v2/api-docs", "api", "descritor OpenAPI/Swagger"),
    ("/openapi.json", "api", "descritor OpenAPI"),
    ("/graphql", "api", "endpoint GraphQL (introspecção)"),
    ("/ws", "api", "endpoint de WebSocket"),
    ("/services?wsdl", "api", "descritor SOAP"),
    # E. estado/versão
    ("/health", "estado", "endpoint de saúde"),
    ("/status", "estado", "página de status"),
    ("/version", "estado", "versão da aplicação/serviço"),
)

PRESENTE = (200, 201, 202, 203, 204, 206)
PROTEGIDO = (401, 403)


class KnownPathsCollector(Collector):
    name = "known_paths"
    tool = "httpx"
    tier = 1
    requires = ("baseline",)
    target_kind = "host"
    yield_expectation = "low"
    policy_attrs = ("known_catalog", "known_groups")
    policy_argv_keys = ("-H",)
    description = "caminhos básicos/conhecidos (segredo, console, admin, API) por host"

    def __init__(self) -> None:
        self._candidatos = 0
        self._bloqueados = 0
        self._hosts = 0
        self._truncated = 0
        self._checked = 0
        self._ausentes = 0
        self._redirects = 0
        self._soft = 0
        self._grupos = ""
        self._vistos: set[str] = set()

    def _catalogo(self, ctx: CollectorContext) -> list[tuple[str, str, str]]:
        grupos = {
            g.strip().lower()
            for g in str(ctx.cfg.known_groups or "").split(",")
            if g.strip()
        }
        self._grupos = ",".join(sorted(grupos))
        return [(c, g, r) for c, g, r in KNOWN_PATHS if g in grupos]

    def targets(self, ctx: CollectorContext) -> list[str]:
        if not ctx.cfg.known_paths_enabled:
            return []
        catalogo = self._catalogo(ctx)
        if not catalogo:
            return []
        seeds, total, truncados = web_seeds(ctx, limit=int(ctx.cfg.endpoint_max_hosts))
        self._hosts, self._truncated = total, truncados
        return [f"{seed}{caminho}" for seed in seeds for caminho, _g, _r in catalogo]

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
            "md5",          # comparação com o controle (soft-404), sem trazer corpo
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

    def _baseline_md5(self, ctx: CollectorContext) -> dict[str, str]:
        cache = getattr(self, "_baseline_cache", None)
        if cache is None:
            cache = {
                row["entity_key"].split(":", 1)[1]: row["value"]
                for row in ctx.store.conn.execute(
                    "SELECT entity_key, value FROM run_observations WHERE run_id = ? "
                    "AND attribute = 'baseline_body_md5'",
                    (ctx.run_id,),
                )
            }
            self._baseline_cache = cache
        return cache

    def parse(
        self, ctx: CollectorContext, result: ToolRunResult, inputs: Sequence[str]
    ) -> Iterator[Observation]:
        self._alvos = [p[0] for url in inputs if (p := _split_url(url)) is not None]
        catalogo = {c: (g, r) for c, g, r in self._catalogo(ctx)}
        referencia = self._baseline_md5(ctx)

        for obj in result.json_lines():
            url = str(obj.get("input") or obj.get("url") or "")
            partes = _split_url(url)
            if partes is None:
                continue
            host, porta, caminho_bruto, scheme, _chaves = partes
            if not ctx.scope.domain_in_scope(host):
                continue
            self._vistos.add(host)
            caminho = canon_path(caminho_bruto)
            registro = catalogo.get(caminho)
            if registro is None:
                continue
            grupo, razao = registro
            status = obj.get("status_code")
            if not status:
                continue
            self._checked += 1
            try:
                codigo = int(status)
            except (TypeError, ValueError):
                continue

            chave = endpoint_key(host, caminho, porta)
            label = chave.split(":", 1)[1]

            # SEMÂNTICA (decidida com o operador): este passo NÃO afirma existência.
            # `200` num parque cheio de SPA com roteamento no cliente, página de erro do IIS
            # com 200 e catch-all de borda não é evidência de que o caminho existe — medido:
            # 5 de 5 respostas verificadas ao vivo eram página genérica. Quem afirma é o passo
            # seguinte (`known_verify`), por ASSINATURA DE CONTEÚDO.
            if codigo in PROTEGIDO:
                # 401/403 do WAF diz "não vou te dizer", não "existe": fica como BLOQUEIO
                self._bloqueados += 1
                yield (chave, "endpoint", label, "acesso_bloqueado", str(codigo))
                yield (chave, "endpoint", label, "known_by", f"catalogo@{CATALOG_VERSION}")
                yield (chave, "endpoint", label, "known_group", grupo)
                yield (chave, "endpoint", label, "known_reason", razao)
                yield (chave, "endpoint", label, "known_path_raw", caminho)
                yield (chave, "endpoint", label, "http_status", str(codigo))
                yield (chave, "endpoint", label, "http_scheme", scheme)
                continue
            if codigo >= 400:
                self._ausentes += 1
                yield (
                    host_key(host),
                    "host",
                    host,
                    "known_absent",
                    f"{caminho} status={codigo}",
                )
                continue
            if codigo >= 300:
                self._redirects += 1
                yield (
                    host_key(host),
                    "host",
                    host,
                    "known_redirect",
                    f"{caminho} status={codigo}",
                )
                continue
            # 2xx pode ser a página padrão do host (catch-all) — o controle decide
            corpo_md5 = (obj.get("hash") or {}).get("body_md5")
            if (
                corpo_md5
                and referencia.get(host)
                and str(corpo_md5) == referencia[host]
            ):
                self._soft += 1
                yield (
                    host_key(host),
                    "host",
                    host,
                    "known_soft_404",
                    f"{caminho} é a página padrão do host",
                )
                continue
            # sem controle medido NÃO se afirma nada: é indeterminado, não "existe"
            if not referencia.get(host):
                yield (chave, "endpoint", label, "known_by", f"catalogo@{CATALOG_VERSION}")
                yield (chave, "endpoint", label, "known_group", grupo)
                yield (chave, "endpoint", label, "known_reason", razao)
                yield (chave, "endpoint", label, "known_path_raw", caminho)
                yield (chave, "endpoint", label, "http_status", str(codigo))
                yield (chave, "endpoint", label, "http_scheme", scheme)
                yield (chave, "endpoint", label, "known_indeterminado", "1")
                continue

            self._candidatos += 1
            yield (chave, "endpoint", label, "known_by", f"catalogo@{CATALOG_VERSION}")
            yield (chave, "endpoint", label, "known_group", grupo)
            yield (chave, "endpoint", label, "known_reason", razao)
            yield (chave, "endpoint", label, "known_path_raw", caminho)
            yield (chave, "endpoint", label, "known_candidate", "1")
            yield (chave, "endpoint", label, "http_status", str(codigo))
            yield (chave, "endpoint", label, "http_scheme", scheme)
            servidor = obj.get("webserver")
            if servidor:
                yield (chave, "endpoint", label, "http_server", str(servidor)[:120])
            titulo = obj.get("title")
            if titulo:
                yield (chave, "endpoint", label, "http_title", str(titulo)[:120])

    def extra_observations(self, ctx: CollectorContext) -> Iterator[Observation]:
        if not ctx.scope.domains:
            return
        # host sem linha nenhuma também é "não medido" (mesma lição do status por semente)
        for host in sorted(set(getattr(self, "_alvos", [])) - self._vistos):
            yield (
                host_key(host),
                "host",
                host,
                "known_not_measured",
                "nenhuma resposta para os caminhos conhecidos (host não alcançado)",
            )
        domain = ctx.scope.domains[0]
        escopo = f"domain:{domain}"
        yield (escopo, "domain", domain, "known_catalog", CATALOG_VERSION)
        yield (escopo, "domain", domain, "known_groups", self._grupos)
        yield (escopo, "domain", domain, "known_hosts", str(self._hosts))
        yield (escopo, "domain", domain, "known_paths_checked", str(self._checked))
        if self._candidatos:
            yield (escopo, "domain", domain, "known_candidate", str(self._candidatos))
        if self._bloqueados:
            yield (escopo, "domain", domain, "known_bloqueado", str(self._bloqueados))
        if self._ausentes:
            yield (escopo, "domain", domain, "known_absent", str(self._ausentes))
        if self._redirects:
            yield (escopo, "domain", domain, "known_redirect", str(self._redirects))
        if self._soft:
            yield (escopo, "domain", domain, "known_soft_404", str(self._soft))
        if self._truncated:
            yield (escopo, "domain", domain, "known_hosts_truncated", str(self._truncated))
