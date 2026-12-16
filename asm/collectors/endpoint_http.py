"""Coletor: caracterização de CAMINHO (endpoint) — tier 1, `httpx` por URL.

Fecha a Etapa C do modelo em camadas: o passo `endpoints` **enumera** o caminho; aqui o
caminho é **medido** (status, título, servidor, tecnologias, headers, hash do corpo) e o
fato fica na camada `endpoint:` — **nunca copiado para o host**. É o que permite responder
"`/` é IIS, `/api` é Tomcat" sem inventar que o nome tem uma plataforma só.

Decisões que valem registro:

* **reaproveita o parser do `httpx` de host** (mesmo `_item_observations`): as regras de
  privacidade (cookie só nome, header por allowlist, valor saneado) são sutis demais para
  existirem em dois lugares. Camada diferente, parser único.
* **sem `-jarm` e sem `-cname`**: são fatos de TLS e de DNS, de outras camadas. Repetir
  aqui criaria duas fontes para o mesmo fato.
* **sonda a forma BRUTA do caminho** quando a enumeração registrou `path_raw`: é a forma que
  a aplicação publicou, e normalizar barra final pode transformar rota válida em 404 (falso
  negativo é o erro caro).
* **orçamento declarado** (`endpoint_http_max`, taxa, concorrência, tempo): o teto não vem
  do tamanho observado de nenhum alvo — vem de política. O que passar do teto é **contado**
  (`endpoint_http_truncated`), nunca sumido.
* **qualificador de borda**: resposta 403/406/429/451/503, curta e sem título é
  provavelmente página do WAF/edge, não da aplicação. Sem isso, um `Server` de borda seria
  atribuído ao app — e o relatório mentiria com dado verdadeiro.
"""

from __future__ import annotations

from pathlib import Path
from typing import Iterator, Sequence

from ..keys import canon_path, endpoint_key, split_endpoint
from ..runner import ToolRunResult
from ..store import Observation
from .base import CollectorContext
from .httpx import DEFAULT_UA, HttpxCollector
from .katana import _split_url

# status típicos de página de bloqueio/limite (não da aplicação)
EDGE_STATUS = (403, 406, 429, 451, 503)


def endpoint_urls(ctx: CollectorContext) -> list[str]:
    """URLs a medir, a partir do FATO da camada `endpoint` (esquema/porta/path_raw).

    Compartilhada com o `whatweb`: dois motores de fingerprint sobre a MESMA lista — se cada
    um montasse a sua, uma divergência de alvo viraria "tecnologia diferente" na comparação.
    """
    rows = ctx.store.conn.execute(
        "SELECT e.label AS label, o.attribute AS attribute, o.value AS value "
        "FROM run_observations o "
        "JOIN entities e ON e.entity_key = o.entity_key "
        "WHERE o.run_id = ? AND e.entity_type = 'endpoint' AND e.exclusion_reason IS NULL "
        "AND o.attribute IN ('http_scheme', 'http_port', 'path_raw')",
        (ctx.run_id,),
    )
    dados: dict[str, dict[str, str]] = {}
    for row in rows:
        dados.setdefault(row["label"], {})[row["attribute"]] = row["value"]

    urls: list[str] = []
    for label in sorted(dados):     # ordem determinística: teto reprodutível
        info = dados[label]
        host, porta_label, caminho = split_endpoint(label)
        if not host:
            continue
        scheme = (info.get("http_scheme") or "https").lower()
        if scheme not in ("http", "https"):
            scheme = "https"
        # a forma bruta é a que a aplicação publicou — é ela que se sonda
        caminho = info.get("path_raw") or caminho
        porta = info.get("http_port") or (str(porta_label) if porta_label else "")
        padrao = (scheme == "https" and porta in ("", "443")) or (
            scheme == "http" and porta in ("", "80")
        )
        base = f"[{host}]" if ":" in host else host
        if porta and not padrao:
            base += f":{porta}"
        urls.append(f"{scheme}://{base}{caminho}")
    return urls


class EndpointHttpCollector(HttpxCollector):
    name = "endpoint_http"
    tool = "httpx"
    tier = 1
    requires = ("endpoints",)
    entity_type = "endpoint"
    description = "caracterização por caminho: status, servidor, tecnologias e headers por URL"
    yield_expectation = "low"
    policy_argv_keys = ("-H",)   # caminho que não responde é comum; o número absoluto importa

    def __init__(self) -> None:
        self._seeds = 0
        self._truncated = 0
        self._probed = 0
        self._answered = 0
        self._unparsed = 0
        self._soft = 0

    def targets(self, ctx: CollectorContext) -> list[str]:
        urls = endpoint_urls(ctx)
        self._seeds = len(urls)
        limite = int(ctx.cfg.endpoint_http_max)
        if limite <= 0:      # sem teto
            self._truncated = 0
            return urls
        self._truncated = max(0, len(urls) - limite)
        if self._truncated:
            ctx.logger.warning(
                "%s: %d endpoint(s) além de endpoint_http_max=%d ficaram fora da "
                "caracterização (registrado na cobertura)",
                self.name,
                self._truncated,
                limite,
            )
        return urls[:limite]

    def argv(self, ctx: CollectorContext, input_path: Path) -> list[str]:
        cfg = ctx.cfg
        argv = [
            ctx.runner.tool_path(self.tool),
            "-l",
            str(input_path),
            "-json",
            "-silent",
            "-nc",
            "-duc",
            "-td",
            "-server",
            "-title",
            "-location",
            "-favicon",
            "-hash",
            "md5",
            "-t",
            str(int(cfg.endpoint_http_threads)),
            "-rl",
            str(int(cfg.endpoint_http_rate_limit)),
            "-timeout",
            str(int(cfg.endpoint_http_timeout_s)),
            "-retries",
            str(int(cfg.endpoint_http_retries)),
        ]
        if cfg.http_include_headers:
            argv.append("-irh")
        argv += ["-H", f"User-Agent: {cfg.http_user_agent or DEFAULT_UA}"]
        return argv

    def timeout_s(self, ctx: CollectorContext) -> int:
        return min(ctx.cfg.tool_timeout_s, int(ctx.cfg.endpoint_http_step_timeout_s))

    # ------------------------------------------------------------------ leitura

    def parse(
        self, ctx: CollectorContext, result: ToolRunResult, inputs: Sequence[str]
    ) -> Iterator[Observation]:
        self._fonte_tech = f"httpx@{ctx.runner.version('httpx') or '?'}"
        for obj in result.json_lines():
            url = str(obj.get("input") or obj.get("url") or "")
            partes = _split_url(url)
            if partes is None:
                self._unparsed += 1
                continue
            host, porta, caminho_bruto, _scheme, _chaves = partes
            chave = endpoint_key(host, canon_path(caminho_bruto), porta)
            label = chave.split(":", 1)[1]
            self._probed += 1
            if not obj.get("failed"):
                self._answered += 1
            yield from self._item_observations(obj, chave, "endpoint", label)
            yield from self._edge_observations(ctx, obj, chave, label)
            # resposta idêntica à do caminho de controle = página padrão, não conteúdo
            corpo_md5 = (obj.get("hash") or {}).get("body_md5")
            referencia = self._baseline_md5(ctx).get(host)
            if corpo_md5 and referencia and str(corpo_md5) == referencia:
                self._soft += 1
                yield (chave, "endpoint", label, "flag", "soft_404")

    def _baseline_md5(self, ctx: CollectorContext) -> dict[str, str]:
        """Hash do corpo do caminho de controle por host (passo `baseline`)."""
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

    def _edge_observations(
        self, ctx: CollectorContext, obj: dict, key: str, label: str
    ) -> Iterator[Observation]:
        """Marca resposta que provavelmente veio da BORDA, não da aplicação."""
        try:
            status = int(obj.get("status_code") or 0)
        except (TypeError, ValueError):
            return
        if status not in EDGE_STATUS:
            return
        if obj.get("title"):
            return
        try:
            tamanho = int(obj.get("content_length") or 0)
        except (TypeError, ValueError):
            tamanho = 0
        if not 0 < tamanho < int(ctx.cfg.endpoint_edge_max_bytes):
            return
        yield (key, "endpoint", label, "edge_response", "1")
        yield (
            key,
            "endpoint",
            label,
            "edge_evidence",
            f"status={status} bytes={tamanho} sem título (provável página de borda)",
        )

    def extra_observations(self, ctx: CollectorContext) -> Iterator[Observation]:
        """Sementes e teto — valem também quando não há alvo (nada a caracterizar)."""
        if not ctx.scope.domains:
            return
        domain = ctx.scope.domains[0]
        escopo = f"domain:{domain}"
        yield (escopo, "domain", domain, "endpoint_http_seeds", str(self._seeds))
        yield (escopo, "domain", domain, "endpoint_http_probed", str(self._probed))
        yield (escopo, "domain", domain, "endpoint_http_answered", str(self._answered))
        if self._unparsed:
            yield (escopo, "domain", domain, "endpoint_http_unparsed", str(self._unparsed))
        if self._soft:
            yield (escopo, "domain", domain, "endpoint_http_soft_404", str(self._soft))
        if self._truncated:
            yield (
                escopo,
                "domain",
                domain,
                "endpoint_http_truncated",
                str(self._truncated),
            )
