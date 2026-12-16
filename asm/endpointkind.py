"""Derivação: que **tipo** de coisa é um caminho (aplicação, API, estático, erro, bloqueio).

Motivo: o modelo de endereço está certo em criar entidade para cada caminho, mas contar um
bundle JS como "aplicação" distorce o inventário. Medido na primeira rodada do modelo em
camadas: 999 endpoints, boa parte deles `*.js`/`*.css` de bundle, e nenhum host com dois
`Server` — porque a **borda normaliza o `Server`** e é nos *produtos* que a diferença
aparece. Sem separar "aplicação" de "arquivo", a pergunta "quantas aplicações este nome
serve?" não tem resposta confiável.

É **derivação** (como provedor e fingerprint), não fato de coletor: lê o que já foi coletado
(status, content-type, qualificador de borda, caminho) e escreve. Zero pacote novo, e
recomputável com `asm annotate --only endpoint_kind` quando as regras mudarem.

Ordem de precedência (documentada de propósito — precedência implícita é bug esperando):

0. `catch_all` — a resposta é a **página padrão** do host (mesmo corpo do caminho de controle
   que não existe): `200` aqui significa "responde", não "existe";
0-bis. `metadado` — o caminho é um **arquivo de declaração** do dono (robots/sitemap/security.txt/
   openid/agents): não é aplicação nem recurso estático; é declaração;
1. `bloqueio` — a resposta tem o qualificador de borda: quem respondeu foi o WAF, não o app;
2. `api`      — content-type de máquina (json/xml): continua sendo API mesmo com 401/404,
   porque interface de máquina é interface de máquina;
3. `estatico` — content-type de recurso ou extensão de recurso (bundle, imagem, fonte, mídia);
4. `api`      — caminho sob prefixo de API (`/api`, `/rest`, `/graphql`, `/services`…);
5. `erro`     — status >= 400 ou falha de conexão;
6. `aplicacao`— o resto (HTML/texto 2xx/3xx);
7. `desconhecido` — **nenhuma medição** (não respondeu e não há status nem content-type).
   Vem primeiro na checagem: "não medido" não pode virar "aplicação".

A ordem entre 3 e 4 é deliberada: extensão é sinal mais forte que prefixo de caminho (o dado
real trouxe `/v2/assets/index-*.css`, que o prefixo de versão classificava como API).
"""

from __future__ import annotations

import logging
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Iterable

from .config import Config
from .keys import canon_path, split_endpoint
from .store import Store

log = logging.getLogger("asm")

RULES_VERSION = "v1"
DERIVATION = f"endpointkind@{RULES_VERSION}"

KINDS = (
    "aplicacao",
    "api",
    "metadado",
    "catch_all",
    "estatico",
    "erro",
    "bloqueio",
    "desconhecido",
)
# "aplicação" de verdade, para efeito de inventário (o que alguém precisa operar)
APPLICATION_KINDS = ("aplicacao", "api")

# extensões de arquivo servido como recurso, não como rota de aplicação
STATIC_EXT = frozenset(
    {
        "js", "mjs", "css", "map", "png", "jpg", "jpeg", "gif", "svg", "ico", "webp",
        "avif", "bmp", "woff", "woff2", "ttf", "otf", "eot", "mp4", "webm", "mp3",
        "wav", "ogg", "pdf", "zip", "gz", "tgz", "rar", "7z", "csv", "xls", "xlsx",
        "doc", "docx", "ppt", "pptx", "swf", "wasm",
    }
)
# content-types de máquina (interface de API)
API_CONTENT = ("application/json", "application/xml", "text/xml", "application/soap+xml",
               "application/x-ndjson", "application/graphql")
# content-types de recurso
STATIC_CONTENT = ("text/css", "application/javascript", "text/javascript",
                  "application/x-javascript", "image/", "font/", "audio/", "video/",
                  "application/font", "application/vnd.ms-fontobject")
# prefixos de caminho que denunciam interface de máquina
API_PREFIXES = ("/api", "/rest", "/graphql", "graphiql", "/ws", "/wsdl", "/soap",
                "/services", "/swagger", "/openapi", "/odata")
# `/v1`, `/v2`, `/v3` sozinhos ficaram DE FORA: o dado mostrou `/v2/assets/index-*.css`
# classificado como API por causa do prefixo de versão. Prefixo de versão é comum a API e a
# raiz de estático — não distingue nada.


@dataclass
class EndpointKindStats:
    run_id: int = 0
    endpoints: int = 0
    by_kind: Counter = field(default_factory=Counter)
    observations_new: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "endpoints": self.endpoints,
            "by_kind": dict(self.by_kind),
            "rules": RULES_VERSION,
            "observations_new": self.observations_new,
        }


def classify(attrs: dict[str, str]) -> tuple[str, str]:
    """Classifica um endpoint a partir dos fatos já coletados. Devolve (tipo, evidência)."""
    # Sem medição não há classificação: "não medido" não é "aplicação". Sem isto, endpoint
    # que não respondeu entrava como aplicação no relatório e como alvo do nuclei.
    if not any(
        attrs.get(chave)
        for chave in ("http_status", "http_content_type", "flag", "edge_response")
    ):
        return "desconhecido", "sem medição nesta rodada (nem status, nem content-type)"
    if attrs.get("flag") == "soft_404":
        return "catch_all", "resposta idêntica à do caminho de controle (página padrão do host)"
    if attrs.get("flag") == "arquivo_de_declaracao":
        return "metadado", "arquivo de declaração do dono (robots/sitemap/security/openid)"
    if attrs.get("edge_response"):
        return "bloqueio", "edge_response=1 (quem respondeu foi a borda)"

    content_type = (attrs.get("http_content_type") or "").lower()
    caminho = (attrs.get("path") or "/").lower()

    # precedência: content-type de máquina > arquivo (por content-type ou extensão) >
    # prefixo de caminho. Extensão vem ANTES do prefixo porque é sinal mais forte: o dado
    # real trouxe `/v2/assets/index-*.css` que o prefixo de versão classificava como API.
    if any(tipo in content_type for tipo in API_CONTENT):
        return "api", f"content-type={content_type}"
    if any(tipo in content_type for tipo in STATIC_CONTENT):
        return "estatico", f"content-type={content_type}"
    extensao = canon_path(caminho).rsplit("/", 1)[-1].rsplit(".", 1)
    if len(extensao) == 2 and extensao[1] in STATIC_EXT:
        return "estatico", f"extensão .{extensao[1]}"
    if caminho != "/" and any(
        caminho == p or caminho.startswith(p + "/") for p in API_PREFIXES
    ):
        return "api", f"prefixo de API no caminho ({caminho})"

    status = attrs.get("http_status")
    if status:
        try:
            if int(status) >= 400:
                return "erro", f"status={status}"
        except ValueError:
            pass
    if attrs.get("flag") == "http_falhou":
        return "erro", "conexão falhou"
    return "aplicacao", f"status={status or '-'} content-type={content_type or '-'}"


def annotate_endpoint_kind(
    store: Store,
    run_id: int,
    cfg: Config,
    *,
    logger: logging.Logger | None = None,
) -> EndpointKindStats:
    """Deriva `endpoint_kind` para os endpoints da rodada (substituível, zero pacote novo)."""
    log_ = logger or log
    stats = EndpointKindStats(run_id=run_id)
    linhas = store.conn.execute(
        "SELECT o.entity_key AS key, e.label AS label, o.attribute AS attribute, "
        "       o.value AS value FROM run_observations o "
        "JOIN entities e ON e.entity_key = o.entity_key "
        "WHERE o.run_id = ? AND e.entity_type = 'endpoint' AND e.exclusion_reason IS NULL "
        # `http_scheme` entra na lista para que endpoint NUNCA MEDIDO (além do teto da
        # caracterização) receba o rótulo honesto `desconhecido`, em vez de ficar sem tipo
        # nenhum no relatório ("?" lê-se como bug, não como "não medido")
        "AND o.attribute IN ('http_status', 'http_content_type', 'edge_response', 'flag', "
        "                    'http_scheme')",
        (run_id,),
    ).fetchall()

    por_endpoint: dict[str, dict[str, str]] = {}
    labels: dict[str, str] = {}
    for row in linhas:
        label = row["label"]
        labels[row["key"]] = label
        _host, _porta, caminho = split_endpoint(label)
        dados = por_endpoint.setdefault(row["key"], {"path": caminho})
        dados[row["attribute"]] = str(row["value"])

    if not por_endpoint:
        log_.info("nenhum endpoint para classificar nesta rodada")
        return stats

    observacoes: list[tuple[str, str, str, str, str]] = []
    for key, attrs in sorted(por_endpoint.items()):
        label = labels[key]
        tipo, evidencia = classify(attrs)
        stats.by_kind[tipo] += 1
        observacoes.append((key, "endpoint", label, "endpoint_kind", tipo))
        observacoes.append((key, "endpoint", label, "endpoint_kind_evidence", evidencia[:200]))

    # resumo por escopo: quantas aplicações, quanto arquivo, quanto bloqueio
    for domain in store.conn.execute(
        "SELECT DISTINCT value FROM run_observations WHERE run_id = ? AND attribute = 'scope'",
        (run_id,),
    ).fetchall():
        nome = domain["value"]
        for tipo in KINDS:
            if stats.by_kind.get(tipo):
                observacoes.append(
                    (f"domain:{nome}", "domain", nome, "endpoint_kind_count",
                     f"{tipo}={stats.by_kind[tipo]}")
                )

    stats.endpoints = len(por_endpoint)
    stats.observations_new = store.observe_many(
        run_id, observacoes, derivation=DERIVATION
    )
    store.conn.commit()
    log_.info(
        "endpoint_kind: %d endpoint(s) -> %s",
        stats.endpoints,
        ", ".join(f"{k}={v}" for k, v in stats.by_kind.most_common()),
    )
    return stats
