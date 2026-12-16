"""Semente web compartilhada: host com serviço HTTP **confirmado** (`http_scheme`).

Existe para que duas etapas que endereçam a mesma camada (o crawl de caminhos e a busca dos
arquivos declarados) não construam a lista de sementes cada uma do seu jeito — duas regras
para a mesma pergunta é como se cria divergência silenciosa.

A dependência aqui é da camada que define o alvo (não há o que buscar/pedir a host que não
serve HTTP), e o rendimento do passo que alimenta é auditado: se o `httpx` colapsar, o
encurtamento é visível, não silencioso.

**A semente é por `(host, porta)`, não por host** (D85): um host que serve HTTP em 443 e
em 8443 tem DOIS serviços web — colapsar num valor por host (o defeito antigo: o dict
guardava um valor por atributo e o último ganhava) mandaria o crawl para só um deles, e o
serviço esquecido desapareceria da medição sem ruído nenhum. O par exato vem do
`http_url` (scheme+host+porta na MESMA linha de fato); host sem `http_url` (evidência
antiga ou fixture simples) cai no agregado por host, comportamento anterior.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from .base import CollectorContext


def web_seeds(ctx: CollectorContext, *, limit: int) -> tuple[list[str], int, int]:
    """URLs de semente (`scheme://host[:porta]`), o total e quantas ficaram de fora.

    Ordenado para ser determinístico: ordem estável ⇒ teto reprodutível ⇒ cobertura
    comparável entre rodadas.
    """
    linhas = ctx.store.conn.execute(
        "SELECT e.label AS label, o.attribute AS attribute, o.value AS value "
        "FROM run_observations o "
        "JOIN entities e ON e.entity_key = o.entity_key "
        "WHERE o.run_id = ? AND e.entity_type = 'host' AND e.exclusion_reason IS NULL "
        "AND o.attribute IN ('http_scheme', 'http_port', 'http_url')",
        (ctx.run_id,),
    ).fetchall()

    # pares exatos (scheme, host, porta) vindos do http_url — um fato, um par
    servicos: set[tuple[str, str, str]] = set()
    hosts_com_url: set[str] = set()
    # fallback (host sem http_url): agregado por host, como antes
    info: dict[str, dict[str, str]] = {}
    for linha in linhas:
        label, attr, value = linha["label"], linha["attribute"], linha["value"]
        if attr == "http_url":
            partes = _par_url(value)
            if partes is None:
                continue
            scheme, host, porta = partes
            servicos.add((scheme, host, porta))
            hosts_com_url.add(host)
        else:
            info.setdefault(label, {})[attr] = value

    seeds: set[str] = set()
    for scheme, host, porta in sorted(servicos):
        seeds.add(_seeds(scheme, host, porta))
    for label in sorted(info):
        if label in hosts_com_url:
            continue
        dados = info[label]
        scheme = (dados.get("http_scheme") or "").lower()
        if scheme not in ("http", "https"):
            continue
        porta = (dados.get("http_port") or "").strip()
        seeds.add(_seeds(scheme, label, porta))

    total = len(seeds)
    # `limit <= 0` = SEM TETO (regra do projeto: dentro do escopo mede-se tudo; limitar
    # investigação é decisão explícita do operador, não default da ferramenta)
    if int(limit) <= 0:
        ordenadas = sorted(seeds)
        return ordenadas, total, 0
    limite = int(limit)
    ordenadas = sorted(seeds)
    return ordenadas[:limite], total, max(0, total - limite)


def _seeds(scheme: str, host: str, porta: str) -> str:
    """`scheme://host` quando a porta é a padrão do scheme; explícita quando não é."""
    porta = (porta or "").strip()
    padrao = (scheme == "https" and porta in ("", "443")) or (
        scheme == "http" and porta in ("", "80")
    )
    return f"{scheme}://{host}" if padrao else f"{scheme}://{host}:{porta}"


def _par_url(url: str) -> tuple[str, str, str] | None:
    """`(scheme, host, porta)` de um `http_url`; None se não for HTTP(S) parseável.

    Porta vazia vira a padrão do scheme (o httpx omite porta default na URL).
    """
    try:
        partes = urlsplit(url)
        host = (partes.hostname or "").lower()
        if partes.scheme not in ("http", "https") or not host:
            return None
        try:
            porta = str(partes.port or (443 if partes.scheme == "https" else 80))
        except ValueError:
            porta = "443" if partes.scheme == "https" else "80"
        return partes.scheme, host, porta
    except ValueError:
        return None
