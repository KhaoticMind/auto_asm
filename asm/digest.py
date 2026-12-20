"""Digest prático de mudança entre duas rodadas (view pura do banco).

O diff bruto (`asm.diff`) responde "qual é a diferença de conjuntos". O analista
faz outra pergunta: **"o que aconteceu na prática?"**. Este módulo classifica o
mesmo dado em classes acionáveis, sempre como VIEW de `run_observations`
(invariante 10) e com semântica de conjunto (invariante 9 — nunca valor-a-valor):

- mudança só é **medida nas duas rodadas** quando a entidade existe com
  medição nas duas; descoberta de um lado só é classificada como tal (a confiança
  da classe diz ao analista o peso da linha);
- nada é escondido: ruído (caminhos históricos do wayback, chunks de bundle com
  hash de conteúdo, troca de fonte passiva) é **contado e rotulado**, nunca
  filtrado dos totais — critério 1 do projeto (nunca falso negativo silencioso).

Módulo de cálculo puro: recebe a conexão (read-only basta) e os ids das rodadas;
não executa ferramenta nenhuma e não escreve no banco.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

# chunks de bundle com hash de conteúdo (chunk-ABCD1234.js, main-ABCD1234.js):
# mudam a cada deploy de front — presença/ausência não é mudança de superfície.
_CHUNK_RE = re.compile(r"(?:chunk-|[A-Za-z0-9]+-)[A-Z0-9]{8}\.(?:js|css)$")

# atributos que o digest lê por host (conjunto por atributo — invariante 9)
_ATTR_HOST = (
    "dns_status", "a", "aaaa", "source", "provider", "http_status",
    "server", "tech", "cdn", "tls_issuer_dn", "tls_not_after", "tls_san",
)
_ATTR_ENDPOINT = ("historico", "endpoint_kind", "http_status")


def _conjuntos(conn, run_id: int, prefixo: str, attrs: tuple[str, ...]) -> dict[str, dict[str, set[str]]]:
    """`{entity_key: {attribute: {valores}}}` para uma rodada — UMA varredura."""
    marca = ",".join("?" for _ in attrs)
    sql = (
        "SELECT entity_key, attribute, value FROM run_observations "
        f"WHERE run_id = ? AND entity_key LIKE ? AND attribute IN ({marca})"
    )
    out: dict[str, dict[str, set[str]]] = {}
    for key, attr, val in conn.execute(sql, (run_id, prefixo + "%", *attrs)):
        out.setdefault(key, {}).setdefault(attr, set()).add(str(val))
    return out


def _label(entity_key: str) -> str:
    return entity_key.split(":", 1)[1] if ":" in entity_key else entity_key


def _dias_ate(iso: str | None) -> int | None:
    if not iso:
        return None
    try:
        dt = datetime.fromisoformat(str(iso).strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return (dt - datetime.now(timezone.utc)).days


def _itens(itens: list[dict]) -> dict[str, Any]:
    # lista COMPLETA: a paginação é da view (`/api/diff/classe`); truncar aqui
    # esconderia dados do analista (ele precisa conseguir ver tudo que mudou)
    return {"total": len(itens), "itens": itens}


def digest_par(conn, de: int, para: int) -> dict[str, Any]:
    """Classifica o par (de → para) em classes acionáveis para o analista.

    Chaves devolvidas: `veredito`, `superficie_nova`, `superficie_perdida`,
    `rotacao`, `postura`, `tls`, `stack`, `medida`, `ruido`.
    """
    hosts_de = _conjuntos(conn, de, "host:", _ATTR_HOST)
    hosts_para = _conjuntos(conn, para, "host:", _ATTR_HOST)
    eps_de = _conjuntos(conn, de, "endpoint:", _ATTR_ENDPOINT)
    eps_para = _conjuntos(conn, para, "endpoint:", _ATTR_ENDPOINT)

    ambas = sorted(set(hosts_de) & set(hosts_para))

    def dns(d: dict[str, dict[str, set[str]]], k: str) -> set[str]:
        return d.get(k, {}).get("dns_status", set())

    # ---------------------------------------------------- superfície nova/perdida
    nova_descoberta = []
    for k in sorted(set(hosts_para) - set(hosts_de)):
        if "NOERROR" in dns(hosts_para, k):
            nova_descoberta.append({
                "label": _label(k),
                "fonte": ", ".join(sorted(hosts_para[k].get("source", set()))) or "—",
            })
    virou_liga = []
    virou_desliga, nao_redescoberto = [], []
    for k in ambas:
        d, p = dns(hosts_de, k), dns(hosts_para, k)
        if "NOERROR" in d and "NOERROR" not in p:
            virou_desliga.append({"label": _label(k), "de": ", ".join(sorted(d)) or "—",
                                  "para": ", ".join(sorted(p)) or "—"})
        elif "NOERROR" not in d and "NOERROR" in p:
            virou_liga.append({"label": _label(k), "de": ", ".join(sorted(d)) or "—",
                               "para": ", ".join(sorted(p)) or "—"})
    for k in sorted(set(hosts_de) - set(hosts_para)):
        if "NOERROR" in dns(hosts_de, k):
            nao_redescoberto.append({"label": _label(k)})

    superficie_nova = virou_liga + nova_descoberta
    # ordenação: o que foi MEDIDO nas duas rodadas primeiro (confiança)
    superficie_nova.sort(key=lambda x: (x.get("de") is None, x["label"]))

    # ---------------------------------------------------- rotação de endereços
    rotacao, mesmo_provedor, provedor_trocado = [], 0, []
    for k in ambas:
        h_de, h_para = hosts_de[k], hosts_para[k]
        # rotação exige medição nos DOIS lados: host que não resolvia antes e
        # resolve agora é superfície NOVA (classe própria), não rotação.
        mudou_a = bool(h_de.get("a")) and bool(h_para.get("a")) \
            and h_de.get("a", set()) != h_para.get("a", set())
        mudou_aaaa = bool(h_de.get("aaaa")) and bool(h_para.get("aaaa")) \
            and h_de.get("aaaa", set()) != h_para.get("aaaa", set())
        if not (mudou_a or mudou_aaaa):
            continue
        prov_de = sorted(h_de.get("provider", set()))
        prov_para = sorted(h_para.get("provider", set()))
        item = {
            "label": _label(k),
            "de": sorted(h_de.get("a", set()) | h_de.get("aaaa", set())),
            "para": sorted(h_para.get("a", set()) | h_para.get("aaaa", set())),
            "provedor": ", ".join(prov_para) or "—",
        }
        rotacao.append(item)
        if prov_de == prov_para and prov_para:
            mesmo_provedor += 1
        else:
            provedor_trocado.append(item["label"])

    # ---------------------------------------------------- postura HTTP (flips)
    postura = []
    # flip de postura exige status medido nos DOIS lados: "— → 200" é mudança
    # de cobertura de medição (o host antes nem era sondado), não postura.
    for k in ambas:
        hs_de = hosts_de[k].get("http_status", set())
        hs_para = hosts_para[k].get("http_status", set())
        if hs_de and hs_para and hs_de != hs_para:
            postura.append({"label": _label(k), "tipo": "host",
                            "de": ", ".join(sorted(hs_de)),
                            "para": ", ".join(sorted(hs_para))})
    for k in sorted(set(eps_de) & set(eps_para)):
        hs_de = eps_de[k].get("http_status", set())
        hs_para = eps_para[k].get("http_status", set())
        if hs_de and hs_para and hs_de != hs_para:
            postura.append({"label": _label(k), "tipo": "endpoint",
                            "de": ", ".join(sorted(hs_de)),
                            "para": ", ".join(sorted(hs_para))})

    # ---------------------------------------------------- TLS
    tls_trocados, tls_vencendo = [], []
    for k in ambas:
        h_de, h_para = hosts_de[k], hosts_para[k]
        # cert trocado exige cert medido nos DOIS lados (tlsx falhou de um
        # lado = volatilidade, não mudança — §6.18)
        issuer_mudou = bool(h_de.get("tls_issuer_dn")) and bool(h_para.get("tls_issuer_dn")) \
            and h_de.get("tls_issuer_dn", set()) != h_para.get("tls_issuer_dn", set())
        not_after_mudou = bool(h_de.get("tls_not_after")) and bool(h_para.get("tls_not_after")) \
            and h_de.get("tls_not_after", set()) != h_para.get("tls_not_after", set())
        if issuer_mudou or not_after_mudou:
            tls_trocados.append({
                "label": _label(k),
                "de": ", ".join(sorted(h_de.get("tls_issuer_dn", set()))) or "—",
                "para": ", ".join(sorted(h_para.get("tls_issuer_dn", set()))) or "—",
            })
        dias = min((_dias_ate(v) for v in h_para.get("tls_not_after", set())
                    if _dias_ate(v) is not None), default=None)
        if dias is not None and dias <= 30:
            tls_vencendo.append({"label": _label(k), "dias": dias})
    tls_vencendo.sort(key=lambda x: x["dias"])

    # ---------------------------------------------------- stack (server/tech/cdn)
    stack = []
    for k in ambas:
        for attr in ("server", "tech", "cdn"):
            v_de, v_para = hosts_de[k].get(attr, set()), hosts_para[k].get(attr, set())
            # mudança de stack exige fingerprint nos DOIS lados
            if v_de and v_para and v_de != v_para:
                stack.append({"label": _label(k), "atributo": attr,
                              "de": ", ".join(sorted(v_de)) or "—",
                              "para": ", ".join(sorted(v_para)) or "—"})

    # ---------------------------------------------------- superfície medida (paths)
    eps_novos = set(eps_para) - set(eps_de)
    historicos = {k for k in eps_novos if "sim" in eps_para[k].get("historico", set())}
    vivos = sorted(eps_novos - historicos)
    # chunk de bundle NOVO também é ruído de deploy de front (mesma classe dos
    # que sumiram) — conta no ruído, não na superfície medida
    chunks_novos = sum(1 for k in vivos if _CHUNK_RE.search(k))
    vivos = [k for k in vivos if not _CHUNK_RE.search(k)]
    kinds: dict[str, int] = {}
    for k in vivos:
        for kind in sorted(eps_para[k].get("endpoint_kind", set())) or ["—"]:
            kinds[kind] = kinds.get(kind, 0) + 1
    medida_itens = [{"label": _label(k),
                     "kind": ", ".join(sorted(eps_para[k].get("endpoint_kind", set())) or ["—"])}
                    for k in vivos]

    # ---------------------------------------------------- ruído (contado, não escondido)
    sumiram_ep = set(eps_de) - set(eps_para)
    chunks = sum(1 for k in sumiram_ep if _CHUNK_RE.search(k))
    fonte_churn = sum(
        1 for k in ambas
        if hosts_de[k].get("source", set()) != hosts_para[k].get("source", set())
        and (hosts_de[k].get("source") or hosts_para[k].get("source"))
    )
    ruido = {
        "caminhos_historicos": len(historicos),
        "chunks_bundle": chunks + chunks_novos,
        "fonte_descoberta": fonte_churn,
        "novos_sem_dns": sum(1 for k in set(hosts_para) - set(hosts_de)
                             if "NOERROR" not in dns(hosts_para, k)),
        "desaparecidos_sem_dns": sum(1 for k in set(hosts_de) - set(hosts_para)
                                     if "NOERROR" not in dns(hosts_de, k)),
    }

    # ---------------------------------------------------- veredito
    dns_estaveis = sum(1 for k in ambas if dns(hosts_de, k) == dns(hosts_para, k))
    perdas = len(virou_desliga) + len(nao_redescoberto)
    estavel = perdas == 0 and len(postura) == 0 and len(tls_trocados) == 0
    texto = (
        f"{dns_estaveis}/{len(ambas)} hosts medidos nas duas rodadas sem virada de DNS; "
        f"{len(virou_desliga)} desligaram e {len(nao_redescoberto)} não foram redescobertos; "
        f"{len(virou_liga) + len(nova_descoberta)} passaram a resolver; "
        f"{len(rotacao)} rotações de endereço ({mesmo_provedor} mesmo provedor); "
        f"{len(postura)} flips de status HTTP; {len(tls_trocados)} certs trocados; "
        f"{len(vivos)} caminhos medidos novos ({len(historicos)} históricos à parte)."
    )

    return {
        "veredito": {"texto": texto, "estavel": estavel,
                     "medidos_ambas": len(ambas)},
        "superficie_nova": _itens(superficie_nova),
        "superficie_perdida": {
            "virou": _itens(virou_desliga),
            "nao_redescoberto": _itens(nao_redescoberto),
        },
        "rotacao": {"total": len(rotacao), "mesmo_provedor": mesmo_provedor,
                    "provedor_trocado": provedor_trocado,
                    "itens": rotacao},
        "postura": _itens(postura),
        "tls": {"trocados": _itens(tls_trocados), "vencendo": _itens(tls_vencendo)},
        "stack": _itens(stack),
        "medida": {"novos_vivos": len(vivos), "historicos": len(historicos),
                   "kinds": dict(sorted(kinds.items(), key=lambda kv: -kv[1])),
                   "itens": medida_itens},
        "ruido": ruido,
    }