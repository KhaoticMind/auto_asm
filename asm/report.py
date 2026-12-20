"""Geração de relatório Markdown a partir do banco canônico.

O relatório é uma *view* do banco, não um arquivo de resultado: qualquer número
aqui pode ser reconferido com `asm sql "..."`.
"""

from __future__ import annotations

import ipaddress
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence

from .config import Config
from .keys import split_endpoint
from .diff import DiffResult, diff_runs, group_by_attribute
from .keys import canon_domain
from .ports import sensitive_label
from .providers import is_platform_name, provider_label
from .scope import Scope
from .store import Store

HOST_ATTRS = ("a", "aaaa", "cname", "dns_status", "source", "cdn", "flag")
DNS_INTEREST = ("ns", "mx", "txt", "soa", "caa")


def _md_escape(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def _table(headers: Sequence[str], rows: Iterable[Sequence[Any]]) -> str:
    rows = list(rows)
    if not rows:
        return "_(vazio)_\n"
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    for row in rows:
        out.append("| " + " | ".join(_md_escape(c) for c in row) + " |")
    return "\n".join(out) + "\n"


def _limit(rows: list, max_rows: int) -> tuple[list, str]:
    if len(rows) <= max_rows:
        return rows, ""
    return rows[:max_rows], f"\n_(exibindo {max_rows} de {len(rows)} linhas)_\n"


def host_rows(store: Store, run_id: int) -> list[dict[str, Any]]:
    """Hosts limpos da rodada com os atributos pivoteados (1 query)."""
    sql = (
        "SELECT e.entity_key, e.label, e.root_domain, o.attribute, "
        "       GROUP_CONCAT(o.value, ' | ') AS vals "
        "FROM entities e JOIN run_observations o ON o.entity_key = e.entity_key "
        "WHERE o.run_id = ? AND e.entity_type = 'host' AND e.exclusion_reason IS NULL "
        "  AND o.attribute IN ({}) "
        "GROUP BY e.entity_key, o.attribute"
    ).format(",".join("?" * len(HOST_ATTRS)))
    hosts: dict[str, dict[str, Any]] = {}
    for row in store.conn.execute(sql, (run_id, *HOST_ATTRS)):
        entry = hosts.setdefault(
            row["entity_key"],
            {
                "key": row["entity_key"],
                "label": row["label"],
                "root_domain": row["root_domain"],
            },
        )
        entry[row["attribute"]] = row["vals"]
    return sorted(hosts.values(), key=lambda h: (h["root_domain"] or "", h["label"]))


def excluded_rows(store: Store, run_id: int) -> list[dict[str, Any]]:
    """Exclusões DESTA rodada (lidas das observações, não da coluna de estado)."""
    rows = store.conn.execute(
        "SELECT e.entity_type AS entity_type, e.label AS label, o.value AS exclusion_reason "
        "FROM run_observations o JOIN entities e ON e.entity_key = o.entity_key "
        "WHERE o.run_id = ? AND o.attribute = 'excluded' "
        "ORDER BY o.value, e.label",
        (run_id,),
    )
    return [dict(r) for r in rows]


def hosts_with_dns_evidence(store: Store, run_id: int) -> set[str]:
    """Entidades com algum registro DNS real na rodada (evidência, não só nome).

    É o que separa "ativo novo" de "nome novo em fonte passiva volátil": numa rodada
    real, ~13% dos nomes descobertos trocaram entre duas execuções idênticas.
    """
    rows = store.conn.execute(
        "SELECT DISTINCT entity_key FROM run_observations WHERE run_id = ? "
        "AND attribute IN ('a','aaaa','cname','ns','mx','txt','soa','caa')",
        (run_id,),
    )
    return {row["entity_key"] for row in rows}


def internal_ip_hosts(store: Store, run_id: int) -> list[tuple[str, str]]:
    """Hosts que resolvem para faixa privada (RFC1918) em DNS público."""
    rows = store.conn.execute(
        "SELECT e.label AS host, o.value AS ip FROM entities e "
        "JOIN run_observations o ON o.entity_key = e.entity_key "
        "WHERE o.run_id = ? AND o.attribute = 'internal_ip' ORDER BY e.label",
        (run_id,),
    )
    return [(row["host"], row["ip"]) for row in rows]


def missing_dns(store: Store, run_id: int) -> list[str]:
    """Hosts marcados com `flag = no_dns` na rodada."""
    rows = store.conn.execute(
        "SELECT e.label FROM entities e JOIN run_observations o ON o.entity_key = e.entity_key "
        "WHERE o.run_id = ? AND o.attribute = 'flag' AND o.value = 'no_dns' "
        "AND e.exclusion_reason IS NULL ORDER BY e.label",
        (run_id,),
    )
    return [r["label"] for r in rows]


def email_posture(store: Store, run_id: int) -> dict[str, list[str]]:
    """SPF/DMARC presentes? (leitura barata de TXT já coletado)"""
    out = {"spf": [], "dmarc": [], "outros_txt": []}
    rows = store.conn.execute(
        "SELECT e.label, o.value FROM entities e "
        "JOIN run_observations o ON o.entity_key = e.entity_key "
        "WHERE o.run_id = ? AND o.attribute = 'txt' ORDER BY e.label",
        (run_id,),
    )
    for row in rows:
        value = row["value"]
        if "v=spf1" in value:
            out["spf"].append(row["label"])
        elif "v=DMARC1" in value or "v=dmarc1" in value:
            out["dmarc"].append(row["label"])
        else:
            out["outros_txt"].append(f"{row['label']}: {value[:120]}")
    return out


def _parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


def web_summary(store: Store, run_id: int) -> dict[str, Any]:
    """Fatos de HTTP da rodada (httpx): status, esquema, servidor, tecnologias."""
    out: dict[str, Any] = {
        "hosts_with_http": 0,
        "by_status_class": [],
        "schemes": [],
        "top_servers": [],
        "top_tech": [],
        "failed": 0,
        "urls": {},
        "certs": {},
    }
    attrs = (
        "http_status", "http_scheme", "http_server", "tech", "tech_whatweb", "http_url",
        "http_title", "tech_by"
    )
    placeholders = ",".join("?" * len(attrs))
    rows = store.conn.execute(
        f"SELECT e.label AS label, o.attribute AS attribute, o.value AS value "
        f"FROM run_observations o JOIN entities e ON e.entity_key = o.entity_key "
        f"WHERE o.run_id = ? AND e.entity_type = 'host' AND e.exclusion_reason IS NULL "
        f"AND o.attribute IN ({placeholders})",
        (run_id, *attrs),
    )
    status_class: Counter = Counter()
    schemes: Counter = Counter()
    servers: Counter = Counter()
    techs: Counter = Counter()
    hosts: set[str] = set()
    for row in rows:
        label, attr, value = row["label"], row["attribute"], row["value"]
        hosts.add(label)
        if attr == "http_status":
            try:
                status_class[f"{int(value) // 100}xx"] += 1
            except ValueError:
                pass
        elif attr == "http_scheme":
            schemes[value] += 1
        elif attr == "http_server":
            servers[value] += 1
        elif attr in ("tech", "tech_whatweb"):
            techs[value] += 1
        elif attr == "tech_by":
            out.setdefault("tech_engines", set()).add(value)
        elif attr == "http_url":
            out["urls"][label] = value
    out["hosts_with_http"] = len(hosts)
    # falhas são contadas à parte: `flag` tem muitos significados nesta tabela
    out["failed"] = store.conn.execute(
        "SELECT COUNT(DISTINCT entity_key) c FROM run_observations WHERE run_id = ? "
        "AND attribute = 'flag' AND value = 'http_falhou'",
        (run_id,),
    ).fetchone()["c"]
    out["by_status_class"] = sorted(status_class.items(), key=lambda kv: kv[0])
    out["schemes"] = sorted(schemes.items(), key=lambda kv: -kv[1])
    out["top_servers"] = servers.most_common(10)
    out["top_tech"] = techs.most_common(15)
    return out


def certificate_summary(store: Store, run_id: int, *, soon_days: tuple[int, ...] = (30, 90)) -> dict[str, Any]:
    """Certificados TLS da rodada (tlsx). Expiração é **derivada agora**, não armazenada."""
    out: dict[str, Any] = {
        "total": 0,
        "expired": [],
        "expiring": {days: [] for days in soon_days},
        "self_signed": 0,
        "wildcard": 0,
        "issuers": [],
        "failed": 0,
    }
    attrs = (
        "tls_not_after", "tls_issuer_cn", "tls_issuer_org", "tls_subject_cn",
        "tls_version", "tls_wildcard", "tls_port", "flag",
    )
    placeholders = ",".join("?" * len(attrs))
    rows = store.conn.execute(
        f"SELECT e.label AS label, o.attribute AS attribute, o.value AS value "
        f"FROM run_observations o JOIN entities e ON o.entity_key = e.entity_key "
        f"WHERE o.run_id = ? AND e.entity_type = 'host' AND e.exclusion_reason IS NULL "
        f"AND o.attribute IN ({placeholders})",
        (run_id, *attrs),
    )
    per_host: dict[str, dict[str, Any]] = {}
    issuers: Counter = Counter()
    now = datetime.now(timezone.utc)
    for row in rows:
        label, attr, value = row["label"], row["attribute"], row["value"]
        if attr == "flag" and value == "tls_self_signed":
            per_host.setdefault(label, {})["self_signed"] = True
            continue
        if attr == "flag" and value == "tls_falhou":
            out["failed"] += 1
            continue
        info = per_host.setdefault(label, {})
        if attr == "tls_issuer_org" and not info.get("issuer"):
            info["issuer"] = value
        elif attr != "tls_issuer_org":
            info[attr] = value

    for label, info in per_host.items():
        if not info.get("tls_not_after"):
            continue
        out["total"] += 1
        issuer = info.get("tls_issuer_cn") or info.get("issuer") or "desconhecido"
        issuers[issuer] += 1
        if info.get("self_signed"):
            out["self_signed"] += 1
        if info.get("tls_wildcard"):
            out["wildcard"] += 1
        expires = _parse_ts(info.get("tls_not_after"))
        if expires is None:
            continue
        days = (expires - now).days
        entry = (label, info.get("tls_not_after", "")[:10], days, issuer)
        if days < 0:
            out["expired"].append(entry)
        else:
            for limit in soon_days:
                if days <= limit:
                    out["expiring"][limit].append(entry)
    out["issuers"] = issuers.most_common(10)
    for days in soon_days:
        out["expiring"][days].sort(key=lambda item: item[2])
    out["expired"].sort(key=lambda item: item[2])
    return out


def san_discoveries(store: Store, run_id: int, scope=None) -> dict[str, Any]:
    """Nomes descobertos em certificado (SAN) e o que aconteceu com eles."""
    out: dict[str, Any] = {
        "total": 0,
        "resolved": [],
        "unresolved": [],
        "out_of_scope": 0,
        "out_of_scope_names": [],
        "platform_names": [],
        "platform_count": 0,
        "sans_recorded": 0,
    }
    san_rows = store.conn.execute(
        "SELECT DISTINCT o.value AS name FROM run_observations o "
        "JOIN entities e ON e.entity_key = o.entity_key "
        "WHERE o.run_id = ? AND o.attribute = 'tls_san' AND e.exclusion_reason IS NULL",
        (run_id,),
    )
    sans = {row["name"] for row in san_rows}
    out["sans_recorded"] = len(sans)
    if scope is not None:
        # separa evidência ÚTIL de nome de plataforma: certificado compartilhado do
        # provedor (ex.: *.azurewebsites.net) não é dependência do cliente
        candidatos = sorted(name for name in sans if not scope.domain_in_scope(name))
        out["platform_names"] = [n for n in candidatos if is_platform_name(n)]
        out["out_of_scope_names"] = [n for n in candidatos if not is_platform_name(n)]
        out["platform_count"] = len(out["platform_names"])
        out["out_of_scope"] = len(out["out_of_scope_names"])

    known = {
        row["label"]
        for row in store.conn.execute(
            "SELECT DISTINCT e.label AS label FROM run_observations o "
            "JOIN entities e ON o.entity_key = e.entity_key "
            "WHERE o.run_id = ? AND o.attribute = 'source' AND o.value = 'tlsx:san'",
            (run_id,),
        )
    }
    out["total"] = len(known)
    if not known:
        return out
    resolved: dict[str, str] = {}
    rows = store.conn.execute(
        "SELECT e.label AS label, o.value AS ip FROM run_observations o "
        "JOIN entities e ON o.entity_key = e.entity_key "
        "WHERE o.run_id = ? AND o.attribute = 'a'",
        (run_id,),
    )
    for row in rows:
        if row["label"] in known:
            resolved.setdefault(row["label"], row["ip"])
    out["resolved"] = sorted(resolved.items())
    out["unresolved"] = sorted(name for name in known if name not in resolved)
    return out


def fingerprint_summary(store: Store, run_id: int) -> dict[str, Any]:
    """Atribuição de serviço/SO derivada (asm/fingerprints.py) com confiança e evidência."""
    out: dict[str, Any] = {
        "available": False,
        "hosts": 0,
        "rules_version": None,
        "by_dimension": {},
        "by_confidence": [],
    }
    rows = store.conn.execute(
        "SELECT e.label AS label, o.attribute AS attribute, o.value AS value "
        "FROM run_observations o JOIN entities e ON e.entity_key = o.entity_key "
        "WHERE o.run_id = ? AND o.attribute LIKE 'fingerprint_%'",
        (run_id,),
    )
    # host -> {dimensão: (valor, confiança)}
    per_host: dict[str, dict[str, list[str]]] = {}
    version = None
    for row in rows:
        attribute, value, label = row["attribute"], row["value"], row["label"]
        if attribute == "fingerprint_rules":
            version = value
            continue
        if attribute == "fingerprint_evidence":
            continue
        host = per_host.setdefault(label, {})
        if attribute.endswith("_confidence"):
            dim = attribute[len("fingerprint_"):-len("_confidence")]
            host.setdefault(dim, ["", ""])[1] = value
        else:
            dim = attribute[len("fingerprint_"):]
            host.setdefault(dim, ["", ""])[0] = value

    values: dict[tuple[str, str], dict[str, Any]] = {}
    conf_counter: Counter = Counter()
    for label, dims in per_host.items():
        for dim, (value, confidence) in dims.items():
            if not value:
                continue
            entry = values.setdefault((dim, value), {"hosts": 0, "examples": [], "conf": Counter()})
            entry["hosts"] += 1
            entry["conf"][confidence or "-"] += 1
            conf_counter[confidence or "-"] += 1
            if len(entry["examples"]) < 4:
                entry["examples"].append(label)
    if not values:
        return out
    out["available"] = True
    out["hosts"] = len(per_host)
    out["rules_version"] = version
    by_dim: dict[str, list[tuple]] = {}
    for (dim, value), info in values.items():
        confidence = info["conf"].most_common(1)[0][0]
        by_dim.setdefault(dim, []).append(
            (value, info["hosts"], confidence, ", ".join(info["examples"]))
        )
    for dim in by_dim:
        by_dim[dim].sort(key=lambda item: -item[1])
    out["by_dimension"] = by_dim
    out["by_confidence"] = conf_counter.most_common()
    return out


def endpoint_summary(store: Store, run_id: int, scope=None) -> dict[str, Any]:
    """Aplicações por **caminho**: o que está atrás de cada host/rota.

    Existe porque tecnologia não é do host: `/` pode ser IIS, `/api` Tomcat e `/portal`
    outra coisa — e `app_platform` no host esconde isso. Aqui o fato é por endpoint, e a
    visão "host com mais de uma aplicação" sai daí.
    """
    rows = store.conn.execute(
        "SELECT e.entity_key AS key, e.label AS label, o.attribute AS attribute, "
        "       o.value AS value, e.exclusion_reason AS exclusion "
        "FROM run_observations o "
        "JOIN entities e ON e.entity_key = o.entity_key "
        "WHERE o.run_id = ? AND e.entity_type = 'endpoint'",
        (run_id,),
    ).fetchall()

    cobertura = {
        row["attribute"]: row["value"]
        for row in store.conn.execute(
            "SELECT attribute, value FROM run_observations WHERE run_id = ? "
            "AND attribute LIKE 'endpoint_%' AND entity_key LIKE 'domain:%'",
            (run_id,),
        )
    }

    itens: dict[str, dict[str, Any]] = {}
    for row in rows:
        if row["exclusion"]:
            continue
        item = itens.setdefault(
            row["key"], {"label": row["label"], "attrs": {}, "multi": {}}
        )
        atributo, valor = row["attribute"], row["value"]
        if atributo in (
            "tech", "tech_whatweb", "app_platform", "fingerprint_service_kind", "server"
        ):
            item["multi"].setdefault(atributo, set()).add(valor)
        else:
            item["attrs"][atributo] = valor
    # "aplicação" não é sinônimo de "caminho": bundle JS, CSS e imagem são ativos, mas não
    # aplicações. O tipo vem de derivação (`endpoint_kind`), não de palpite do relatório.
    for item in itens.values():
        item["kind"] = item["attrs"].get("endpoint_kind", "?")
    if not itens:
        return {
            "available": False,
            "total": 0,
            "hosts": 0,
            "linhas": [],
            "multi": [],
            "coverage": cobertura,
        }

    produtos: dict[str, set[str]] = {}
    linhas = []
    por_tipo: Counter = Counter()
    for key, item in itens.items():
        host, _porta, caminho = split_endpoint(item["label"])
        kind = item["kind"]
        por_tipo[kind] += 1
        tech = sorted(
            item["multi"].get("tech", set())
            | item["multi"].get("tech_whatweb", set())      # vocabulário do WhatWeb
            | item["multi"].get("app_platform", set())
        )
        if kind in ("aplicacao", "api"):
            for nome in tech or [item["attrs"].get("server", "-")]:
                produtos.setdefault(host, set()).add(nome)
        linhas.append(
            {
                "key": key,
                "host": host,
                "path": caminho,
                "kind": kind,
                "status": item["attrs"].get("http_status", "-"),
                "server": ", ".join(sorted(item["multi"].get("server", set()))) or "-",
                "tech": ", ".join(tech[:4]) or "-",
                "source": item["attrs"].get("source", "-"),
            }
        )

    caminhos_por_host: Counter = Counter(linha["host"] for linha in linhas)
    multi = sorted(
        (
            (host, caminhos_por_host[host], sorted(produtos[host]))
            for host in produtos
        ),
        key=lambda item: (-item[1], item[0]),
    )
    ordem = {
        "aplicacao": 0,
        "api": 1,
        "bloqueio": 2,
        "metadado": 3,
        "catch_all": 4,
        "erro": 5,
        "estatico": 6,
        "desconhecido": 7,
    }
    linhas.sort(key=lambda x: (ordem.get(x["kind"], 9), x["host"], x["path"]))
    return {
        "available": True,
        "total": len(linhas),
        "by_kind": dict(por_tipo),
        "classified": any(linha["kind"] != "?" for linha in linhas),
        "hosts_total": len({linha["host"] for linha in linhas}),
        "hosts": len(produtos),
        "linhas": linhas,
        "multi": [(h, n, p) for h, n, p in multi if n > 1][:15],
        "coverage": cobertura,
    }


def ua_gate_summary(store: Store, run_id: int) -> dict[str, Any]:
    """Gate de identidade: quem NEGOU o nosso UA e serviu um UA de navegador.

    Cuidado aprendido na marra (rodada 7): o passo emite `ua_gate_detail` para DOIS casos
    opostos — "o navegador viu o que nós não vimos" (`restrito_ao_cliente`) e "nem o TCP
    completou" (`inalcancavel`, que também é `ua_gate_detail`). Montar a lista por presença de
    atributo misturou 691 hosts sem SYN-ACK como se fossem visíveis a navegador. A lista sai do
    **veredito**, e só dele.
    """
    out: dict[str, Any] = {"identidade": "", "restrito": [], "negado": 0, "inalcancavel": 0}
    identidade = store.conn.execute(
        "SELECT value FROM run_observations WHERE run_id = ? AND attribute = "
        "'ua_gate_identidade' AND entity_key LIKE 'domain:%' LIMIT 1",
        (run_id,),
    ).fetchone()
    out["identidade"] = identidade["value"] if identidade is not None else ""

    # contadores: SOMA as invocações (resume mede lote novo, nunca o mesmo) — pegar só o
    # primeiro valor dizia "negado para todos: 1" quando eram 56.
    for chave, campo in (
        ("ua_gate_negado_para_todos", "negado"),
        ("ua_gate_inalcancavel", "inalcancavel"),
    ):
        total = 0
        for row in store.conn.execute(
            "SELECT value FROM run_observations WHERE run_id = ? AND attribute = ? "
            "AND entity_key LIKE 'domain:%'",
            (run_id, chave),
        ):
            try:
                total += int(row["value"])
            except (TypeError, ValueError):
                continue
        out[campo] = total

    restritos = {
        row["entity_key"]
        for row in store.conn.execute(
            "SELECT entity_key FROM run_observations WHERE run_id = ? "
            "AND attribute = 'ua_gate_verdict' AND value = 'restrito_ao_cliente'",
            (run_id,),
        )
    }
    if restritos:
        marcas = ",".join("?" * len(restritos))
        linhas = store.conn.execute(
            f"SELECT e.label AS label, o.attribute AS attribute, o.value AS value "
            f"FROM run_observations o JOIN entities e ON e.entity_key = o.entity_key "
            f"WHERE o.run_id = ? AND e.exclusion_reason IS NULL "
            f"AND o.attribute IN ('ua_gate_tech', 'ua_gate_server', 'ua_gate_title', "
            f"       'ua_gate_status', 'ua_gate_detail') AND e.entity_key IN ({marcas})",
            (run_id, *sorted(restritos)),
        ).fetchall()
        itens: dict[str, dict[str, set[str]]] = {}
        for row in linhas:
            itens.setdefault(row["label"], {}).setdefault(row["attribute"], set()).add(
                str(row["value"])
            )
        for label, info in sorted(itens.items()):
            out["restrito"].append(
                {
                    "host": label,
                    "status": ", ".join(sorted(info.get("ua_gate_status", set()))) or "-",
                    "server": ", ".join(sorted(info.get("ua_gate_server", set()))) or "-",
                    "title": ", ".join(sorted(info.get("ua_gate_title", set())))[:60] or "-",
                    "tech": ", ".join(sorted(info.get("ua_gate_tech", set())))[:80] or "-",
                }
            )
    return out


def known_paths_summary(store: Store, run_id: int) -> dict[str, Any]:
    """Caminhos do catálogo curado: o que foi AFIRMADO e o que ficou bloqueado/indeterminado.

    A triagem (`known_paths`) lê status e classifica; quem afirma é o `known_verify`, por
    assinatura de conteúdo. `existe` aqui é "2xx E o corpo casa o formato esperado".
    """
    out: dict[str, Any] = {
        "existe": [],
        "resumo": {},
        "bloqueado": 0,
        "indeterminado": 0,
        "pagina_padrao": 0,
        "soft_404": 0,
        "candidatos": 0,
        "signatures": "",
    }
    attrs = ("known_verdict", "known_evidence", "known_expected", "known_group")
    marcas = ",".join("?" * len(attrs))
    linhas = store.conn.execute(
        f"SELECT e.label AS label, o.attribute AS attribute, o.value AS value, "
        f"       e.exclusion_reason AS exclusion "
        f"FROM run_observations o JOIN entities e ON e.entity_key = o.entity_key "
        f"WHERE o.run_id = ? AND o.attribute IN ({marcas})",
        (run_id, *attrs),
    ).fetchall()
    itens: dict[str, dict[str, str]] = {}
    for row in linhas:
        if row["exclusion"]:
            continue
        itens.setdefault(row["label"], {})[row["attribute"]] = str(row["value"])
    for label, info in sorted(itens.items()):
        veredito = info.get("known_verdict", "")
        if not veredito:
            # rodada anterior ao passo de confirmação: tem o fato da triagem e nada mais
            out["resumo"]["sem confirmação (rodada sem `known_verify`)"] = (
                out["resumo"].get("sem confirmação (rodada sem `known_verify`)", 0) + 1
            )
            continue
        out["resumo"][veredito] = out["resumo"].get(veredito, 0) + 1
        if veredito == "existe":
            host, _porta, caminho = split_endpoint(label)
            out["existe"].append(
                {
                    "host": host,
                    "path": caminho,
                    "group": info.get("known_group", "-"),
                    "evidence": info.get("known_evidence", ""),
                    "expected": info.get("known_expected", ""),
                }
            )
    for chave, campo in (
        ("known_verify_bloqueado", "bloqueado"),
        ("known_verify_indeterminado", "indeterminado"),
        ("known_verify_pagina_padrao", "pagina_padrao"),
        ("known_hosts", "candidatos"),
    ):
        row = store.conn.execute(
            "SELECT value FROM run_observations WHERE run_id = ? AND attribute = ? "
            "AND entity_key LIKE 'domain:%'",
            (run_id, chave),
        ).fetchone()
        if row is not None:
            try:
                out[campo] = int(row["value"])
            except (TypeError, ValueError):
                pass
    row = store.conn.execute(
        "SELECT value FROM run_observations WHERE run_id = ? AND attribute = "
        "'known_verify_signatures' AND entity_key LIKE 'domain:%'",
        (run_id,),
    ).fetchone()
    out["signatures"] = row["value"] if row is not None else ""
    row = store.conn.execute(
        "SELECT COUNT(*) c FROM run_observations WHERE run_id = ? AND attribute = 'known_soft_404'",
        (run_id,),
    ).fetchone()
    out["soft_404"] = row["c"] if row is not None else 0
    return out


def service_summary(store: Store, run_id: int, scope) -> dict[str, Any]:
    """Serviços descobertos por varredura de porta (varredura por bloco + nmap): top e produtos.

    Junta o serviço ao nome do host que resolveu para o IP, porque "porta 3389 aberta em
    203.0.113.x" só vira achado acionável quando se sabe qual sistema é.
    """
    out: dict[str, Any] = {
        "available": False,
        "services": 0,
        "ips": 0,
        "top_ports": [],
        "sensitive": [],
        "top_products": [],
        "ips_observed": 0,
        "ips_outside_cidr": [],
    }
    observed = [
        row["ip"]
        for row in store.conn.execute(
            "SELECT DISTINCT value AS ip FROM run_observations WHERE run_id = ? "
            "AND attribute IN ('a', 'aaaa')",
            (run_id,),
        )
        if row["ip"]
    ]
    out["ips_observed"] = len(set(observed))
    if scope is not None:
        fora: list[str] = []
        for ip in sorted(set(observed)):
            try:
                if not scope.ip_in_scope(ip):
                    fora.append(ip)
            except ValueError:
                continue
        out["ips_outside_cidr"] = fora
    rows = store.conn.execute(
        "SELECT e.entity_key AS entity_key, e.label AS label, o.attribute AS attribute, "
        "       o.value AS value FROM run_observations o "
        "JOIN entities e ON e.entity_key = o.entity_key "
        "WHERE o.run_id = ? AND e.entity_type = 'service'",
        (run_id,),
    )
    per_service: dict[str, dict[str, Any]] = {}
    for row in rows:
        info = per_service.setdefault(row["entity_key"], {"label": row["label"]})
        attribute = row["attribute"]
        if attribute in ("cpe", "flag"):
            info.setdefault(attribute, []).append(row["value"])
        else:
            info[attribute] = row["value"]
    if not per_service:
        return out
    out["available"] = True
    out["services"] = len(per_service)

    host_by_ip: dict[str, str] = {}
    for row in store.conn.execute(
        "SELECT e.label AS host, o.value AS ip FROM run_observations o "
        "JOIN entities e ON e.entity_key = o.entity_key "
        "WHERE o.run_id = ? AND o.attribute = 'a' AND e.entity_type = 'host'",
        (run_id,),
    ):
        host_by_ip.setdefault(row["ip"], row["host"])

    port_counter: Counter = Counter()
    products: Counter = Counter()
    ips: set[str] = set()
    sensitive: list[tuple[str, str, str, str]] = []
    for info in per_service.values():
        # porta/proto SAEM DO LABEL (`ip:porta/proto`): nenhum coletor grava atributo
        # `port` no serviço, e o relatório mostrava "?/tcp" para TODOS (bug achado ao
        # validar a rodada 16 — a contagem por porta agregava tudo numa linha só).
        # rpartition preserva IPv6 e labels de host (`host:porta/proto`).
        label = str(info.get("label") or "")
        ip_porta, barra, proto = label.rpartition("/")
        if barra:
            ip, _, porta = ip_porta.rpartition(":")
        else:
            ip = label.split(":")[0]
            porta = ""
        port = porta or str(info.get("port", "?"))
        proto = proto or str(info.get("proto") or "tcp")
        product = info.get("product") or info.get("service") or "?"
        version = info.get("version") or ""
        ips.add(ip)
        # TODA porta aberta entra na contagem: se o nmap não classificou (tcpwrapped/WAF),
        # a porta continua sendo achado e não pode desaparecer do relatório
        rotulo = info.get("service") or info.get("product") or info.get("sensitive_hint")
        port_counter[f"{port}/{proto}" + (f" ({rotulo})" if rotulo else "")] += 1
        if info.get("service") or info.get("product"):
            products[f"{product} {version}".strip()] += 1
        # sensibilidade é DERIVADA da porta (não do flag de quem coletou): assim rodada
        # já coletada também ganha a classificação, sem recoleta
        try:
            hint = sensitive_label(int(port))
        except (TypeError, ValueError):
            hint = None
        if hint or (info.get("flag") and "porta_sensivel" in info["flag"]):
            sensitive.append(
                (
                    host_by_ip.get(ip, "-"),
                    ip,
                    f"{port}/{proto}",
                    f"{product} {version}".strip() or (hint or "-"),
                )
            )
    out["ips"] = len(ips)
    out["top_ports"] = port_counter.most_common(25)
    out["top_products"] = products.most_common(20)
    out["sensitive"] = sorted(sensitive)
    return out


def sweep_summary(store: Store, run_id: int) -> dict[str, Any]:
    """Varredura por bloco (`nmap_sweep`): cobertura, abertos com motivo e o INDETERMINADO.

    `filtered` não é "fechado": medido na prática, a nossa própria rajada faz o perímetro
    derrubar SYN (o mesmo /27 deu 5, 8, 3 e 15 portas abertas em varreduras seguidas). Quem não
    respondeu é indeterminado — e é isso que o relatório precisa dizer.
    """
    out: dict[str, Any] = {
        "available": False,
        "blocks": 0,
        "done": 0,
        "pending": 0,
        "reused": 0,
        "errors": 0,
        "hosts": 0,
        "open_ports": 0,
        "indeterminado": 0,
        "catalog": "",
        "timing": "",
        "block_prefix": "",
        "abertos": [],
        "skipped_ranges": [],
    }
    for chave, campo in (
        ("nmap_sweep_blocks", "blocks"),
        ("nmap_sweep_blocks_done", "done"),
        ("nmap_sweep_blocks_pending", "pending"),
        ("nmap_sweep_blocks_reused", "reused"),
        ("nmap_sweep_blocks_error", "errors"),
        ("nmap_sweep_hosts", "hosts"),
        ("nmap_sweep_open_ports", "open_ports"),
    ):
        row = store.conn.execute(
            "SELECT value FROM run_observations WHERE run_id = ? AND attribute = ? "
            "AND (entity_key LIKE 'domain:%' OR entity_key LIKE 'ipnet:%') LIMIT 1",
            (run_id, chave),
        ).fetchone()
        if row is not None:
            out["available"] = True
            try:
                out[campo] = int(row["value"])
            except (TypeError, ValueError):
                pass
    for chave, campo in (("nmap_sweep_catalog", "catalog"), ("nmap_sweep_timing", "timing"),
                         ("nmap_sweep_block_prefix", "block_prefix")):
        row = store.conn.execute(
            "SELECT value FROM run_observations WHERE run_id = ? AND attribute = ? "
            "AND (entity_key LIKE 'domain:%' OR entity_key LIKE 'ipnet:%') LIMIT 1",
            (run_id, chave),
        ).fetchone()
        if row is not None:
            out[campo] = row["value"]
    for row in store.conn.execute(
        "SELECT value FROM run_observations WHERE run_id = ? "
        "AND attribute = 'nmap_sweep_range_skipped'",
        (run_id,),
    ):
        out["skipped_ranges"].append(str(row["value"]))

    linhas = store.conn.execute(
        "SELECT e.label AS label, o.attribute AS attribute, o.value AS value "
        "FROM run_observations o JOIN entities e ON e.entity_key = o.entity_key "
        "WHERE o.run_id = ? AND o.attribute IN ('state', 'reason', 'service', 'product', "
        "       'version') AND e.entity_type = 'service' AND e.exclusion_reason IS NULL",
        (run_id,),
    ).fetchall()
    por_servico: dict[str, dict[str, str]] = {}
    for row in linhas:
        por_servico.setdefault(row["label"], {})[row["attribute"]] = str(row["value"])
    for label, info in sorted(por_servico.items()):
        if info.get("state") != "open":
            continue
        # `service` sem `product`/`version` é o NOME PADRÃO da porta na tabela do nmap, não uma
        # medição do serviço (o caso do `445` de `203.0.113.166`: respondeu `syn-ack` uma vez e
        # o `-sV` não conseguiu nada). Marcar evita ler "445 = SMB" como fato medido.
        nome = info.get("service", "?")
        confirmado = bool(info.get("product") or info.get("version"))
        out["abertos"].append(
            {
                "label": label,
                "reason": info.get("reason", "?"),
                "service": nome if confirmado else f"{nome} (nome da porta, não confirmado)",
            }
        )
    for row in store.conn.execute(
        "SELECT COUNT(*) c FROM run_observations WHERE run_id = ? "
        "AND attribute = 'port_indeterminado'",
        (run_id,),
    ):
        out["indeterminado"] = int(row["c"] or 0)
    return out


def vantage_of(store: Store, run_id: int) -> str:
    """Rótulo do vantage da rodada (de onde a coleta saiu)."""
    rows = store.conn.execute(
        "SELECT DISTINCT value FROM run_observations WHERE run_id = ? AND attribute = 'vantage'",
        (run_id,),
    )
    return ", ".join(sorted({row["value"] for row in rows}))


def dns_context(store: Store, run_id: int) -> dict[str, Any]:
    """Saúde do caminho de DNS e sinais de degradação, na rodada."""
    out: dict[str, Any] = {
        "health": set(),
        "resolver": set(),
        "vantage": set(),
        "verdict": set(),
        "profile": set(),
        "vantage_from": set(),
        "bulk_no_answer": False,
    }
    for row in store.conn.execute(
        "SELECT attribute, value FROM run_observations WHERE run_id = ? "
        "AND attribute IN ('dns_health', 'dns_resolver', 'vantage', 'measurement_verdict', "
        "                    'speed_profile')",
        (run_id,),
    ):
        key = {
            "dns_health": "health",
            "dns_resolver": "resolver",
            "vantage": "vantage",
            "measurement_verdict": "verdict",
        }.get(row["attribute"], "profile")
        out[key].add(row["value"])
    out["collected"] = (
        store.conn.execute(
            "SELECT 1 FROM run_observations WHERE run_id = ? AND attribute = 'dns_status' LIMIT 1",
            (run_id,),
        ).fetchone()
        is not None
    )
    out["bulk_no_answer"] = (
        store.conn.execute(
            "SELECT 1 FROM run_observations WHERE run_id = ? AND attribute = 'flag' "
            "AND value = 'dns_bulk_no_answer' LIMIT 1",
            (run_id,),
        ).fetchone()
        is not None
    )
    return out


def _pct(part: int, total: int) -> str:
    if not total:
        return "-"
    return f"{part * 100.0 / total:.1f}".replace(".", ",") + "%"


def provider_distribution(store: Store, run_id: int) -> dict[str, Any]:
    """Distribuição de provedor/ASN da rodada, pronta para o relatório."""
    out: dict[str, Any] = {
        "available": False,
        "by_provider": [],
        "by_method": [],
        "by_asn_org": [],
        "unknown_ranges": [],
        "total": 0,
        "multi_provider": 0,
        "hosts_discovered": 0,
        "hosts_without_dns": 0,
    }
    prov_rows = list(
        store.conn.execute(
            "SELECT value AS provider, COUNT(*) AS hosts FROM run_observations "
            "WHERE run_id = ? AND attribute = 'provider' GROUP BY 1 ORDER BY 2 DESC",
            (run_id,),
        )
    )
    if not prov_rows:
        return out
    out["available"] = True
    out["total"] = sum(row["hosts"] for row in prov_rows)
    out["by_provider"] = [(row["provider"], row["hosts"]) for row in prov_rows]
    out["hosts_discovered"] = store.conn.execute(
        "SELECT COUNT(DISTINCT o.entity_key) c FROM run_observations o "
        "JOIN entities e ON e.entity_key = o.entity_key "
        "WHERE o.run_id = ? AND e.entity_type = 'host'",
        (run_id,),
    ).fetchone()["c"]
    out["hosts_without_dns"] = store.conn.execute(
        "SELECT COUNT(DISTINCT entity_key) c FROM run_observations WHERE run_id = ? "
        "AND attribute = 'flag' AND value = 'no_dns'",
        (run_id,),
    ).fetchone()["c"]
    out["by_method"] = [
        (row["method"], row["hosts"])
        for row in store.conn.execute(
            "SELECT value AS method, COUNT(*) AS hosts FROM run_observations "
            "WHERE run_id = ? AND attribute = 'provider_method' GROUP BY 1 ORDER BY 2 DESC",
            (run_id,),
        )
    ]
    out["multi_provider"] = store.conn.execute(
        "SELECT COUNT(*) c FROM run_observations WHERE run_id = ? "
        "AND attribute = 'provider_all'",
        (run_id,),
    ).fetchone()["c"]

    asn_rows = list(
        store.conn.execute(
            "SELECT entity_key, attribute, value FROM run_observations WHERE run_id = ? "
            "AND attribute IN ('asn', 'asn_org', 'asn_country')",
            (run_id,),
        )
    )
    per_entity: dict[str, dict[str, str]] = {}
    for row in asn_rows:
        per_entity.setdefault(row["entity_key"], {})[row["attribute"]] = row["value"]
    org_counter: Counter = Counter()
    for attrs in per_entity.values():
        org = attrs.get("asn_org")
        if not org:
            continue
        asn = attrs.get("asn", "")
        if asn in ("", "0"):
            asn = "-"  # faixa não roteável: a base traz ASN 0
        org_counter[(asn, org, attrs.get("asn_country", "") or "")] += 1
    out["by_asn_org"] = [
        (f"{asn} {org}".strip(), country, hosts)
        for (asn, org, country), hosts in org_counter.most_common(15)
    ]

    # faixas /24 que ficaram sem classificação: pista de qual lista falta cobrir
    unknown_keys = [
        row["entity_key"]
        for row in store.conn.execute(
            "SELECT entity_key FROM run_observations WHERE run_id = ? "
            "AND attribute = 'provider' AND value = 'unknown'",
            (run_id,),
        )
    ]
    if unknown_keys:
        placeholders = ",".join("?" * len(unknown_keys))
        ips = [
            row["value"]
            for row in store.conn.execute(
                f"SELECT DISTINCT value FROM run_observations WHERE run_id = ? "
                f"AND attribute IN ('a','aaaa') AND entity_key IN ({placeholders})",
                (run_id, *unknown_keys),
            )
        ]
        nets: Counter = Counter()
        for ip in ips:
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            prefix = 24 if addr.version == 4 else 48
            nets[str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))] += 1
        out["unknown_ranges"] = nets.most_common(12)
    return out


def build_report(
    store: Store,
    cfg: Config,
    run_id: int,
    *,
    diff_from: int | None = None,
    max_rows: int = 200,
    max_diff_rows: int = 100,
) -> str:
    run = store.get_run(run_id)
    stats = store.run_stats(run_id)
    try:
        run_scope = Scope.from_dict(json.loads(run["definition_json"] or "{}"))
    except (ValueError, TypeError, KeyError):
        run_scope = None
    internal_ips = internal_ip_hosts(store, run_id)
    zones = store.wildcard_zones(run_id)
    wildcard_detected = store.detected_wildcard_domains(run_id)
    dns_ctx = dns_context(store, run_id)
    lines: list[str] = []

    lines.append(f"# Relatório ASM — rodada {run_id}")
    lines.append("")
    lines.append(f"Gerado em {datetime.now(timezone.utc).isoformat(timespec='seconds')} (UTC).")
    lines.append("")
    lines.append(
        _table(
            ["campo", "valor"],
            [
                ("escopo", run["scope_name"]),
                ("autorização (ROE)", run["authorization_ref"] or "**não declarada**"),
                ("tier máximo", run["tier_max"]),
                ("status", run["status"]),
                ("início", run["started_at"]),
                ("fim", run["finished_at"] or "-"),
                ("hash de configuração", run["config_hash"] or "-"),
                ("gate de saúde DNS", ", ".join(sorted(dns_ctx["health"])) or "não executado"),
                ("coleta de DNS", "sim" if dns_ctx["collected"] else "NÃO (ausência não medida)"),
                ("resolver de DNS", ", ".join(sorted(dns_ctx["resolver"])) or "-"),
                ("vantage da coleta", ", ".join(sorted(dns_ctx["vantage"])) or "-"),
                ("medição (veredito)", ", ".join(sorted(dns_ctx["verdict"])) or "-"),
                ("perfil de velocidade", ", ".join(sorted(dns_ctx["profile"])) or "-"),
                ("banco canônico", str(cfg.db_path)),
                ("evidências brutas", str(cfg.run_dir(run_id))),
            ],
        )
    )

    # ------------------------------------------------------------------ resumo
    lines.append("## Resumo")
    lines.append("")
    lines.append(
        _table(
            ["métrica", "valor"],
            [
                ("observações na rodada", stats["observations"]),
                ("entidades presentes", stats["entities"]),
                ("hosts", stats["by_type"].get("host", 0)),
                ("endereços IP", stats["by_type"].get("ip", 0)),
                ("endpoints (caminhos)", stats["by_type"].get("endpoint", 0)),
                ("domínios", stats["by_type"].get("domain", 0)),
                ("zonas sondadas p/ wildcard", len(zones)),
                ("zonas COM wildcard DNS", len(wildcard_detected)),
                ("exclusões", ", ".join(f"{k}={v}" for k, v in stats["excluded"].items()) or "nenhuma"),
                ("carry-over (memória)", ", ".join(f"{k}={v}" for k, v in stats["carryover"].items()) or "nenhum"),
                ("passos executados", ", ".join(f"{k}={v}" for k, v in stats["tool_runs"].items()) or "-"),
                ("⚠ hosts com IP interno exposto", len(internal_ips)),
            ],
        )
    )
    if stats["dns_status"]:
        lines.append(
            "Status de resolução DNS: "
            + ", ".join(f"`{k}`={v}" for k, v in sorted(stats["dns_status"].items()))
            + "."
        )
        lines.append("")

    # ------------------------------------------------------------------ diff
    lines.append("## Mudanças observadas")
    lines.append("")
    if diff_from is None:
        lines.append("_Rodada inicial para este escopo: não há base de comparação._")
        lines.append("")
    else:
        delta = diff_runs(store, diff_from, run_id)
        v_antes, v_agora = vantage_of(store, diff_from), vantage_of(store, run_id)
        if v_antes and v_agora and v_antes != v_agora:
            lines.append(
                f"> ⚠️ **Vantages diferentes.** Rodada {diff_from} coletada de `{v_antes}`; "
                f"rodada {run_id} de `{v_agora}`. Parte da diferença abaixo pode ser do "
                "**ponto de observação** (DNS/GeoDNS, allowlist de WAF, proxy), não do "
                "ambiente. Para comparar ambiente, compare rodadas do mesmo vantage."
            )
            lines.append("")
        lines.append(f"Comparação com a rodada **{diff_from}**:")
        lines.append("")
        lines.append(
            _table(
                ["mudança", "quantidade"],
                [(k.replace("_", " "), v) for k, v in delta.counts.items()],
            )
        )
        if delta.added_entities:
            evidence = hosts_with_dns_evidence(store, run_id)
            com_evidencia = [
                d
                for d in delta.added_entities
                if d.entity_type != "host" or d.entity_key in evidence
            ]
            sem_evidencia = [
                d
                for d in delta.added_entities
                if d.entity_type == "host" and d.entity_key not in evidence
            ]
            lines.append(f"### Novos ativos ({len(delta.added_entities)})")
            lines.append("")
            lines.append(
                f"* **com registro DNS — prioridade de análise: {len(com_evidencia)}**\n"
                f"* sem registro DNS (nome novo em fonte passiva, tipicamente volátil): "
                f"{len(sem_evidencia)}"
            )
            lines.append("")
            rows, note = _limit(
                [(d.label, d.entity_type, d.attribute, d.value) for d in com_evidencia],
                max_diff_rows,
            )
            lines.append(_table(["ativo", "tipo", "atributo", "valor"], rows) + note)
            if sem_evidencia:
                lines.append(
                    f"_(+{len(sem_evidencia)} nome(s) sem DNS omitido(s) da tabela: ruído de "
                    "fonte passiva — comparar com a seção de ativos sem resolução)_"
                )
                lines.append("")
        if delta.removed_entities:
            rows, note = _limit(
                [(d.label, d.entity_type, d.attribute, d.value) for d in delta.removed_entities],
                max_diff_rows,
            )
            lines.append(f"### Ativos que desapareceram ({len(delta.removed_entities)})")
            lines.append("")
            lines.append(_table(["ativo", "tipo", "atributo", "valor"], rows) + note)
        if delta.changed:
            rows, note = _limit(
                [
                    (c.label, c.attribute, ", ".join(c.removed) or "-", ", ".join(c.added) or "-")
                    for c in delta.changed
                ],
                max_diff_rows,
            )
            lines.append(f"### Atributos cujo conjunto de valores mudou ({len(delta.changed)})")
            lines.append("")
            lines.append(_table(["ativo", "atributo", "removidos", "adicionados"], rows) + note)
        if delta.removed_values:
            grouped = group_by_attribute(delta.removed_values)
            lines.append("### Valores removidos por atributo")
            lines.append("")
            lines.append(
                _table(
                    ["atributo", "quantidade"],
                    [(attr, len(items)) for attr, items in grouped],
                )
            )

    # ------------------------------------------------------------------ identidade
    identidade = ua_gate_summary(store, run_id)
    if identidade["restrito"] or identidade["negado"] or identidade["inalcancavel"]:
        lines.append("## Medição e identidade do cliente (User-Agent)")
        lines.append("")
        lines.append(
            "A resposta pode depender de **quem pergunta**: medido no parque, o mesmo host "
            "responde `403` ao UA de um scanner conhecido e `200` (nginx) a um UA de navegador. "
            "Por isso os hosts onde o nosso UA foi negado são **re-sondados com uma identidade "
            "de navegador declarada** (gravada nesta rodada"
            + (
                f": `{identidade['identidade']}`"
                if identidade["identidade"]
                else ""
            )
            + "). Três leituras possíveis:"
        )
        lines.append("")
        lines.append(
            _table(
                ["leitura", "hosts", "o que significa"],
                [
                    (
                        "restrito ao cliente",
                        len(identidade["restrito"]),
                        "o navegador viu conteúdo onde nós fomos negados — a medição desses "
                        "hosts feita com o nosso UA está **incompleta**",
                    ),
                    (
                        "negado para todos",
                        identidade["negado"],
                        "o navegador também foi negado: a recusa é do vhost, não da identidade",
                    ),
                    (
                        "inalcançável",
                        identidade["inalcancavel"],
                        "nem o navegador chegou: o problema é o caminho/vantage — "
                        "'não medido' não é 'não existe'",
                    ),
                ],
            )
        )
        if identidade["restrito"]:
            lines.append("")
            lines.append("**Só visíveis para um navegador** (tecnologia medida atrás do filtro):")
            lines.append("")
            rows, note = _limit(
                [
                    (i["host"], i["status"], i["server"], i["title"], i["tech"])
                    for i in identidade["restrito"]
                ],
                40,
            )
            lines.append(_table(["host", "status", "servidor (atrás do filtro)", "título", "tech"], rows))
            if note:
                lines.append(note)
        lines.append("")

    # ------------------------------------------------------------------ proveniência
    lines.append("## Cobertura e proveniência")
    lines.append("")
    # AGREGADO por etapa: a varredura por bloco tem uma invocação por bloco (1.648 numa
    # rodada full). Uma linha por invocação tornaria esta tabela ilegível — e a proveniência
    # por invocação continua em `tool_runs` (é lá que se audita o argv de cada bloco).
    tool_rows = []
    for tr in store.tool_runs_aggregated(run_id):
        n = int(tr["invocations"])
        tool_rows.append(
            (
                tr["step"],
                tr["tool"],
                tr["tool_version"] or "-",
                tr["tier"],
                tr["status"],
                tr["input_count"],
                tr["stdout_lines"],
                f"{tr['duration_ms']} ms",
                (tr["stdout_sha256"] or "-")[:12] if n == 1 else f"({n} inv.)",
                tr["error"] or "-",
            )
        )
    lines.append(
        _table(
            ["passo", "ferramenta", "versão", "tier", "status", "alvos", "linhas", "duração", "sha256(out)", "erro"],
            tool_rows,
        )
    )
    lines.append("Conversão de agressividade: tier 0 = passivo, 1 = leve, 2 = ativo, 3 = intrusivo.")
    multi = [tr for tr in store.tool_runs_aggregated(run_id) if int(tr["invocations"]) > 1]
    if multi:
        lines.append("")
        lines.append(
            "Etapa com **várias invocações** (bloco/lote) tem os números somados e o status do "
            "**pior caso**; o `sha256` de uma invocação não representa a etapa. "
            "O `argv` de cada invocação continua em `tool_runs` (rodada "
            f"{run_id}), que é onde se audita bloco a bloco."
        )
    lines.append("")

    # ------------------------------------------------------------------ provedores
    providers = provider_distribution(store, run_id)
    lines.append("## Distribuição por provedor / ASN")
    lines.append("")
    if not providers["available"]:
        lines.append(
            "_Não calculado para esta rodada._ Derivação offline (não recoleta): "
            f"`asm annotate --run {run_id}`"
        )
        lines.append("")
    else:
        total = providers["total"]
        lines.append(
            f"Denominador: **{total} hosts com resolução DNS** "
            f"(de {providers['hosts_discovered']} hosts descobertos; "
            f"{providers['hosts_without_dns']} sem resolução ficam fora do cálculo)."
        )
        lines.append("")
        lines.append(
            "_Ordem de precedência: IP interno → CNAME → CDN (base embutida no dnsx) → "
            "organização do ASN → faixa publicada pelo provedor._"
        )
        lines.append("")
        lines.append(
            _table(
                ["provedor", "hosts", "%"],
                [
                    (provider_label(slug) if slug != "unknown" else "não classificado", n, _pct(n, total))
                    for slug, n in providers["by_provider"]
                ],
            )
        )
        if providers["multi_provider"]:
            lines.append(
                f"_{providers['multi_provider']} host(s) têm mais de um provedor associado "
                "(atributo `provider_all`) — a contagem acima usa o provedor primário._"
            )
            lines.append("")
        lines.append("_Percentuais arredondados; a soma pode não fechar exatamente 100%._")
        lines.append("")
        lines.append("**Como foi classificado** (auditoria do método):")
        lines.append("")
        method_meaning = {
            "internal": "IP em faixa não roteável (RFC1918/CGNAT/ULA)",
            "reserved": "faixa reservada/documentação (loopback, TEST-NET)",
            "cname": "sufixo do CNAME (ex.: `.elb.amazonaws.com`) — offline",
            "cdn": "base de CDNs embutida no `dnsx` (sem rede)",
            "asn_org": "organização do ASN (base local `iptoasn`)",
            "ip_range": "faixa publicada pelo provedor (`asm fetch-ranges`)",
            "unknown": "nenhuma evidência bateu",
        }
        lines.append(
            _table(
                ["método", "hosts", "%", "o que significa"],
                [
                    (method, n, _pct(n, total), method_meaning.get(method, "-"))
                    for method, n in providers["by_method"]
                ],
            )
        )
        if providers["by_asn_org"]:
            lines.append("**Organizações (ASN)**")
            lines.append("")
            lines.append(
                _table(
                    ["ASN e organização", "país", "hosts"],
                    [(org, country or "-", n) for org, country, n in providers["by_asn_org"]],
                )
            )
        else:
            lines.append(
                "_Sem dados de ASN. Baixe a base com `asm fetch-ranges --source asn` "
                "(offline depois; ~30 MB)._",
            )
            lines.append("")
        if providers["unknown_ranges"]:
            lines.append(
                "**Faixas não classificadas** (candidatas a entrar via `asm fetch-ranges`):"
            )
            lines.append("")
            lines.append(_table(["/24 ou /48", "hosts"], providers["unknown_ranges"]))

    # ------------------------------------------------------------------ wildcard
    if zones:
        lines.append("## Wildcard DNS")
        lines.append("")
        if not wildcard_detected:
            lines.append(
                f"Nenhuma zona com wildcard. {len(zones)} zona(s) sondada(s) com rótulos "
                "aleatórios: qualquer nome inventado NÃO resolve."
            )
            lines.append("")
        else:
            lines.append(
                "Zonas em que qualquer nome inventado resolve. Hosts cujo **único** sinal é o "
                "wildcard foram marcados como `wildcard_dns` e não entram na análise principal."
            )
            lines.append("")
            lines.append(
                _table(
                    ["domínio", "rótulos resolvidos", "IPs do wildcard", "CNAMEs do wildcard"],
                    [
                        (
                            domain,
                            f"{zones[domain]['resolved']}/{zones[domain]['probed']}",
                            ", ".join(sorted(zones[domain]["ips"])) or "-",
                            ", ".join(sorted(zones[domain]["cnames"])) or "-",
                        )
                        for domain in sorted(wildcard_detected)
                        if domain in zones
                    ],
                )
            )

    # ------------------------------------------------------------------ ativos
    hosts = host_rows(store, run_id)
    lines.append(f"## Ativos por domínio-raiz ({len(hosts)} hosts)")
    lines.append("")
    grouped: dict[str, list[dict[str, Any]]] = {}
    for host in hosts:
        grouped.setdefault(host["root_domain"] or "(sem domínio-raiz)", []).append(host)
    for root, items in sorted(grouped.items()):
        lines.append(f"### {root} ({len(items)} hosts)")
        lines.append("")
        rows, note = _limit(
            [
                (
                    f"`{h['label']}`",
                    h.get("a", "-"),
                    h.get("cname", "-"),
                    h.get("dns_status", "-"),
                    h.get("cdn", "-"),
                    h.get("source", "-"),
                    h.get("flag", "-"),
                )
                for h in items
            ],
            max_rows,
        )
        lines.append(_table(["host", "A", "CNAME", "status", "CDN", "fontes", "flags"], rows) + note)

    # ------------------------------------------------------------------ DNS
    ptr_attrs = (
        "ptr_lookup_mode", "ptr_targets", "ptr_consultas", "ptr_nomes_propostos",
        "ptr_nomes_novos", "ptr_nomes_novos_em_escopo", "ptr_nomes_confirmados",
        "ptr_nomes_sem_destino", "ptr_nomes_fora_de_escopo", "ptr_nomes_novos_uteis",
        "ptr_consultas_por_nome_novo", "ptr_promovidos", "ptr_out_of_scope",
        "ptr_lookup_verifica", "ptr_lookup_promove", "ptr_blocos_truncados",
        "ptr_lookup_blocos", "ptr_lookup_blocos_reusados",
    )
    marcas = ",".join("?" * len(ptr_attrs))
    ptr_resumo = {
        row["attribute"]: row["value"]
        for row in store.conn.execute(
            f"SELECT attribute, value FROM run_observations WHERE run_id = ? "
            f"AND (entity_key LIKE 'domain:%' OR entity_key LIKE 'ipnet:%') AND attribute IN ({marcas})",
            (run_id, *ptr_attrs),
        )
    }
    zonas = [
        r["value"]
        for r in store.conn.execute(
            "SELECT value FROM run_observations WHERE run_id = ? "
            "AND attribute = 'ptr_zona_reversa' AND (entity_key LIKE 'domain:%' OR entity_key LIKE 'ipnet:%')",
            (run_id,),
        )
    ]
    vereditos = store.conn.execute(
        "SELECT e.label AS ip, o.value AS par FROM run_observations o "
        "JOIN entities e ON e.entity_key = o.entity_key "
        "WHERE o.run_id = ? AND o.attribute = 'ptr_veredito' ORDER BY e.label",
        (run_id,),
    ).fetchall()
    nomes_ptr = store.conn.execute(
        "SELECT e.label AS ip, o.value AS nome FROM run_observations o "
        "JOIN entities e ON e.entity_key = o.entity_key "
        "WHERE o.run_id = ? AND o.attribute = 'ptr' ORDER BY e.label",
        (run_id,),
    ).fetchall()
    if ptr_resumo or nomes_ptr:
        lines.append("## Nomes obtidos por PTR (DNS reverso)")
        lines.append("")
        lines.append(
            f"Modo **{ptr_resumo.get('ptr_lookup_mode', '?')}**"
            + (
                " (enriquecimento: reverso dos endereços que já conhecemos)"
                if ptr_resumo.get("ptr_lookup_mode") == "observed"
                else " (descoberta: reverso de todo o espaço autorizado, em blocos retomáveis)"
                if ptr_resumo.get("ptr_lookup_mode") == "declared"
                else ""
            )
            + ". O `nmap` roda com `-n` de propósito: o nome no PTR é **declaração de quem "
            "administra o endereço**, e a relação é **N:N** (um nome cobre vários endereços) — "
            "por isso o nome é inventário, e a **relação** só é afirmada com ida e volta "
            f"({'verificada nesta rodada' if ptr_resumo.get('ptr_lookup_verifica') == 'true' else 'NÃO verificada'})."
        )
        lines.append("")
        if ptr_resumo:
            linhas_resumo = [
                ("endereços consultados", ptr_resumo.get("ptr_targets", "0")),
                ("nomes propostos", ptr_resumo.get("ptr_nomes_propostos", "0")),
                ("desses, novos (não conhecíamos)", ptr_resumo.get("ptr_nomes_novos", "0")),
                ("novos em domínio declarado", ptr_resumo.get("ptr_nomes_novos_em_escopo", "0")),
                ("confirmados (ida e volta)", ptr_resumo.get("ptr_nomes_confirmados", "0")),
                ("confirmação: novos em escopo e úteis", ptr_resumo.get("ptr_nomes_novos_uteis", "0")),
                ("custo: consultas por nome novo útil", ptr_resumo.get("ptr_consultas_por_nome_novo", "-")),
                ("sem destino (reverso morto)", ptr_resumo.get("ptr_nomes_sem_destino", "0")),
                ("nome de terceiro (não consultado)", ptr_resumo.get("ptr_nomes_fora_de_escopo", "0")),
            ]
            if ptr_resumo.get("ptr_promovidos"):
                linhas_resumo.append(("PROMOVIDOS a ativo (política ligada)", ptr_resumo["ptr_promovidos"]))
            elif ptr_resumo.get("ptr_lookup_promove") == "false":
                linhas_resumo.append(("promoção a ativo", "desligada (nenhum nome virou ativo)"))
            lines.append(_table(["leitura", "valor"], linhas_resumo))
            if ptr_resumo.get("ptr_out_of_scope"):
                lines.append("")
                lines.append(
                    f"{ptr_resumo['ptr_out_of_scope']} IP(s) fora do escopo não foram consultados."
                )
        if zonas:
            lines.append("")
            lines.append(
                "**De quem é a zona reversa** (procedência da afirmação — PTR de zona do próprio "
                "alvo pesa mais que PTR de provedor):"
            )
            lines.append("")
            lines.append(_table(["zona reversa", "servidor autoritativo (SOA)"], [[z.split("=", 1)[0], z.split("=", 1)[1]] if "=" in z else [z, "-"] for z in sorted(set(zonas))]))
        if vereditos:
            lines.append("")
            confirmados = [(v["ip"], v["par"].split(":", 1)[1]) for v in vereditos if v["par"].startswith("confirmado:")]
            if confirmados:
                lines.append("**Relação IP↔nome confirmada (ida e volta):**")
                lines.append("")
                rows, note = _limit(confirmados, 40)
                lines.append(_table(["IP", "nome que aponta de volta"], rows))
                if note:
                    lines.append(note)
            outros = [v for v in vereditos if not v["par"].startswith("confirmado:")]
            if outros:
                contagem: dict[str, int] = {}
                for item in outros:
                    veredito = item["par"].split(":", 1)[0]
                    contagem[veredito] = contagem.get(veredito, 0) + 1
                lines.append("")
                lines.append(
                    "Relações **não** confirmadas (o reverso afirma, o direto não confirma): "
                    + ", ".join(f"{k}={v}" for k, v in sorted(contagem.items()))
                    + "."
                )
        if nomes_ptr and not vereditos:
            lines.append("")
            rows, note = _limit([(r["ip"], r["nome"]) for r in nomes_ptr], 40)
            lines.append(_table(["IP", "nome no PTR"], rows))
            if note:
                lines.append(note)
        lines.append("")

    # AXFR: opt-in; o resultado (permitido ou negado) é fato
    axfr_habilitado = store.conn.execute(
        "SELECT value FROM run_observations WHERE run_id = ? "
        "AND attribute = 'ptr_axfr_habilitado' AND entity_key LIKE 'domain:%'",
        (run_id,),
    ).fetchone()
    axfr_zonas = store.conn.execute(
        "SELECT e.label AS zona, o.value AS estado FROM run_observations o "
        "JOIN entities e ON e.entity_key = o.entity_key "
        "WHERE o.run_id = ? AND o.attribute = 'ptr_axfr' ORDER BY e.label",
        (run_id,),
    ).fetchall()
    if axfr_zonas:
        lines.append("## Transferência de zona (AXFR) — opt-in")
        lines.append("")
        lines.append(
            "Requisição que pede à autoridade da zona para entregar o mapa de nomes inteiro. É "
            "**desligada por default** e nunca automática: aparece do lado de quem responde, e a "
            "recusa é o resultado esperado. Zona que **permite** é achado por si — expõe o mapa "
            "de nomes daquela faixa para qualquer um."
        )
        lines.append("")
        lines.append(
            _table(
                ["zona reversa", "resultado da tentativa"],
                sorted((r["zona"], r["estado"]) for r in axfr_zonas),
            )
        )
        nomes_axfr = [
            r["value"]
            for r in store.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND attribute = 'axfr_nome'",
                (run_id,),
            )
        ]
        if nomes_axfr:
            lines.append("")
            rows, note = _limit([(n,) for n in sorted(nomes_axfr)], 40)
            lines.append(_table(["nome obtido pela transferência (inventário)"], rows))
            if note:
                lines.append(note)
        lines.append("")
    elif axfr_habilitado and axfr_habilitado["value"] == "false":
        pass

    lines.append("## Registros DNS (visão geral)")
    lines.append("")
    lines.append(
        _table(
            ["tipo", "ocorrências"],
            sorted(stats["dns_records"].items(), key=lambda kv: -kv[1]),
        )
    )
    posture = email_posture(store, run_id)
    lines.append(
        f"SPF encontrado em {len(posture['spf'])} registro(s); DMARC em {len(posture['dmarc'])}. "
        "Avaliar postura de e-mail (SPF/DMARC/DKIM) é trabalho de acompanhamento."
    )
    lines.append("")

    no_dns = missing_dns(store, run_id)
    dns_lost_hosts = store.hosts_with_flag(run_id, "dns_lost")
    if internal_ips:
        lines.append(f"## ⚠ Endereçamento interno exposto em DNS público ({len(internal_ips)})")
        lines.append("")
        lines.append(
            "Estes nomes publicam registros A/AAAA em faixa **privada (RFC1918)**: expõem o "
            "endereçamento e a nomenclatura de sistemas internos a qualquer consulta pública, "
            "e indicam serviços internos cujo nome foi publicado sem necessidade."
        )
        lines.append("")
        rows, note = _limit([(h, ip) for h, ip in internal_ips], max_rows)
        lines.append(_table(["host", "IP privado"], rows) + note)

    # ------------------------------------------------------------------ web / TLS
    web = web_summary(store, run_id)
    certs = certificate_summary(store, run_id)
    lines.append("## Web exposto (HTTP/TLS)")
    lines.append("")
    if not web["hosts_with_http"]:
        lines.append(
            "_Sem coleta HTTP nesta rodada_ (passo `httpx` ausente ou fora da seleção). "
            "Rode a rodada completa ou `--only httpx,tlsx`."
        )
        lines.append("")
    else:
        lines.append(
            f"Hosts com resposta HTTP: **{web['hosts_with_http']}** "
            f"(de {len(hosts)} resolvidos). Falhas de conexão: {web['failed']}."
        )
        lines.append("")
        lines.append(_table(["classe de status", "hosts"], web["by_status_class"]))
        lines.append(_table(["esquema", "hosts"], web["schemes"]))
        if web["top_servers"]:
            lines.append(_table(["servidor web", "hosts"], web["top_servers"]))
        if web["top_tech"]:
            lines.append(
                _table(
                    ["tecnologia (httpx/wappalyzer + WhatWeb)", "hosts"], web["top_tech"]
                )
            )
            if web.get("tech_engines"):
                lines.append(
                    f"Motores de fingerprint que mediram: {', '.join(sorted(web['tech_engines']))}."
                )

        lines.append(f"### Certificados TLS ({certs['total']})")
        lines.append("")
        if not certs["total"]:
            lines.append("_Sem dados de certificado nesta rodada_ (passo `tlsx` ausente).")
            lines.append("")
        else:
            metrics = [
                ("certificados avaliados", certs["total"]),
                ("expirados", len(certs["expired"])),
                ("expirando em até 30 dias", len(certs["expiring"].get(30, []))),
                ("expirando em até 90 dias", len(certs["expiring"].get(90, []))),
                ("self-signed", certs["self_signed"]),
                ("certificado wildcard", certs["wildcard"]),
                ("falha de handshake TLS", certs["failed"]),
            ]
            lines.append(_table(["métrica", "valor"], metrics))
            if certs["failed"]:
                lines.append(
                    "_Handshake sem resposta é **inconclusivo**, não 'certificado inválido': "
                    "WAF/F5 atrasa ou bloqueia handshake de cliente não-navegador. Suba "
                    "`tls_timeout_s`/`tls_retry` antes de tratar como achado._"
                )
                lines.append("")
            if certs["issuers"]:
                lines.append(_table(["emissor (CA)", "certificados"], certs["issuers"]))
            soon = sorted(
                certs["expired"] + certs["expiring"].get(30, []), key=lambda item: item[2]
            )
            if soon:
                rows, note = _limit([(h, exp, d, ca) for h, exp, d, ca in soon], max_rows)
                lines.append("**Expirados ou expirando em até 30 dias:**")
                lines.append("")
                lines.append(_table(["host", "expira em", "dias", "emissor"], rows) + note)
            lines.append(
                "_Dias restantes são derivados agora de `tls_not_after` (fato observado), "
                "então um relatório antigo continua verdadeiro._"
            )
            lines.append("")

        sans = san_discoveries(store, run_id, run_scope)
        lines.append(f"## Nomes descobertos em certificado (SAN) — {sans['total']}")
        lines.append("")
        lines.append(
            f"SANs distintos observados: {sans['sans_recorded']} "
            f"({sans['out_of_scope']} de terceiros e {sans.get('platform_count', 0)} de "
            f"plataforma do provedor, mantidos como evidência). "
            f"Dos nomes **no escopo** que não conhecíamos: "
            f"**{len(sans['resolved'])} resolveram** e {len(sans['unresolved'])} não resolveram."
        )
        lines.append("")
        if sans["resolved"]:
            rows, note = _limit([(h, ip) for h, ip in sans["resolved"]], max_rows)
            lines.append("**Resolvidos — ativos novos vindos de certificado:**")
            lines.append("")
            lines.append(_table(["host", "IP"], rows) + note)
        if sans["unresolved"]:
            rows, note = _limit([(h,) for h in sans["unresolved"]], max_rows)
            lines.append("**Não resolvem hoje** (revisar certificado/registro DNS):")
            lines.append("")
            lines.append(_table(["host"], rows) + note)
        if sans.get("out_of_scope_names"):
            rows, note = _limit([(n,) for n in sans["out_of_scope_names"]], max_rows)
            lines.append(
                "**SAN de terceiro / fora do escopo** (evidência de dependência — NÃO é "
                "ativo nosso, decisão humana):"
            )
            lines.append("")
            lines.append(_table(["nome no certificado"], rows) + note)
        if sans.get("platform_count"):
            lines.append(
                f"_Também havia {sans['platform_count']} nome(s) de **plataforma do provedor** "
                "no certificado (ex.: `*.azurewebsites.net`): certificado compartilhado do "
                "provedor, não dependência sua — omitidos de propósito._"
            )
            lines.append("")
    # ------------------------------------------------------------------ atribuição de serviço/SO
    fingerprints = fingerprint_summary(store, run_id)
    # ------------------------------------------------------------------ aplicações por caminho
    endpoints = endpoint_summary(store, run_id, run_scope)
    conhecidos = known_paths_summary(store, run_id)
    if any(conhecidos["resumo"].values()) or conhecidos["soft_404"] or conhecidos["bloqueado"]:
        lines.append("## Caminhos conhecidos (catálogo curado)")
        lines.append("")
        lines.append(
            "`200` **não** é evidência de existência: SPA com roteamento no cliente, página de "
            "erro do IIS devolvendo `200` e catch-all de borda respondem 200 para qualquer "
            "caminho. Por isso o relatório só afirma **`existe`** quando o **conteúdo casa o "
            "formato esperado** do caminho"
            + (f" (assinaturas `{conhecidos['signatures']}`)" if conhecidos["signatures"] else "")
            + ". `403` de borda fica como **bloqueado** (não é existência); `2xx` sem o "
            "conteúdo esperado fica **indeterminado**."
        )
        lines.append("")
        resumo = conhecidos["resumo"]
        lines.append(
            _table(
                ["veredito", "caminhos"],
                [(v, qtd) for v, qtd in sorted(resumo.items(), key=lambda kv: -kv[1])]
                + [("bloqueado (403/401)", conhecidos["bloqueado"])]
                + [("página padrão do host", conhecidos["soft_404"])],
            )
        )
        if conhecidos["existe"]:
            lines.append("")
            lines.append("**Confirmados por conteúdo** — o título é o formato que casou:")
            lines.append("")
            rows, note = _limit(
                [
                    (
                        item["host"],
                        item["path"],
                        item["group"],
                        item["evidence"] or "-",
                        item["expected"],
                    )
                    for item in conhecidos["existe"]
                ],
                60,
            )
            lines.append(
                _table(["host", "caminho", "grupo", "evidência (trecho casado)", "esperado"], rows)
            )
            if note:
                lines.append(note)
        lines.append("")

    lines.append("## Aplicações por endpoint (caminho)")
    lines.append("")
    cobertura = endpoints.get("coverage") or {}
    if not endpoints["available"]:
        modo = cobertura.get("endpoint_discovery_mode", "não registrado")
        lines.append(
            f"_Nenhum endpoint enumerado nesta rodada_ (modo "
            f"`{modo}`; o passo de enumeração de caminho não rodou ou não achou caminho). "
            "Tecnologia medida só na home page é meia verdade: `/` pode ser IIS, `/api` "
            "Tomcat e `/portal` outra coisa."
        )
        lines.append("")
    else:
        lines.append(
            f"**{endpoints['total']} endpoint(s)** em {endpoints.get('hosts_total', 0)} host(s)"
            + (
                f" — {endpoints['hosts']} host(s) com aplicação de verdade."
                if endpoints.get("classified")
                else "."
            )
            + " O fato é por caminho, não por host: o mesmo nome pode servir aplicações "
            "diferentes em rotas diferentes."
        )
        if cobertura:
            detalhe = (
                f"modo `{cobertura.get('endpoint_discovery_mode', '?')}` · "
                f"fila `{cobertura.get('endpoint_queue', 'fair')}` · "
                f"sementes {cobertura.get('endpoint_seeds', '?')}"
            )
            if cobertura.get("endpoint_seeds_truncated"):
                detalhe += f" ({cobertura['endpoint_seeds_truncated']} além do teto)"
            if cobertura.get("endpoint_seeds_not_measured"):
                detalhe += (
                    f" · **{cobertura['endpoint_seeds_not_measured']} semente(s) não medidas**"
                    " nesta rodada (host não respondeu ou crawl cortado — não é o mesmo que"
                    " 'sem caminhos')"
                )
            if cobertura.get("endpoint_seeds_not_attempted"):
                detalhe += (
                    f" · **{cobertura['endpoint_seeds_not_attempted']} aplicação(ões) além do"
                    " orçamento da etapa** (fila justa: retomáveis com `--resume`)"
                )
            if cobertura.get("endpoint_out_of_scope"):
                detalhe += f" · {cobertura['endpoint_out_of_scope']} link(s) fora do escopo descartado(s)"
            lines.append(f"_{detalhe}._")
        lines.append("")
        tipos = endpoints.get("by_kind") or {}
        if not endpoints.get("classified"):
            lines.append(
                "_Tipo por caminho não classificado nesta rodada_ — rode "
                "`asm annotate --run %d --only endpoint_kind` (derivação, não recoleta)."
                % run_id
            )
            lines.append("")
        if tipos and endpoints.get("classified"):
            lines.append(
                "Por tipo: "
                + " · ".join(
                    f"**{tipo}** {qtd}"
                    for tipo, qtd in sorted(tipos.items(), key=lambda kv: -kv[1])
                )
                + ". Só `aplicacao` e `api` contam como aplicação; `estatico` é bundle, "
                "imagem, fonte ou mídia (ativo, não aplicação)."
            )
            lines.append("")
        rows, note = _limit(
            [
                (
                    linha["host"],
                    linha["path"],
                    "não classificado" if linha["kind"] == "?" else linha["kind"],
                    linha["status"],
                    linha["server"],
                    linha["tech"],
                )
                for linha in endpoints["linhas"]
            ],
            40,
        )
        lines.append(
            _table(["host", "caminho", "tipo", "status", "servidor", "produto/tech"], rows)
        )
        if note:
            lines.append(note)
        if endpoints["multi"]:
            lines.append("")
            lines.append("**Hosts com mais de uma aplicação** (o motivo de o fato ser por caminho):")
            lines.append("")
            lines.append(
                _table(
                    ["host", "caminhos", "produtos distintos"],
                    [
                        (host, str(qtd), ", ".join(prods[:5]) or "-")
                        for host, qtd, prods in endpoints["multi"]
                    ],
                )
            )
        lines.append("")

    lines.append("## Atribuição de serviço / SO (derivada)")
    lines.append("")
    if not fingerprints["available"]:
        lines.append(
            "_Não calculado para esta rodada._ Derivação offline (não recoleta): "
            f"`asm annotate --run {run_id} --only fingerprints`"
        )
        lines.append("")
    else:
        labels_pt = {
            "os": "Sistema operacional (inferido)",
            "app_server": "Servidor de aplicação",
            "edge": "Borda / WAF / balanceador",
            "service_kind": "Tipo de serviço (triagem)",
        }
        total_hosts_run = len(hosts)
        lines.append(
            f"**{fingerprints['hosts']} de {total_hosts_run} hosts** da rodada receberam "
            "atribuição (o resto não tem sinal de HTTP/TLS nem nome reconhecível). "
            "Isto é **correlação de sinais, não medição**: cada linha traz a confiança e a "
            "evidência; `low` significa indício, não fato. "
            f"_(regras `{fingerprints['rules_version']}`)_"
        )
        lines.append("")
        for dim in ("os", "app_server", "edge", "service_kind"):
            items = fingerprints["by_dimension"].get(dim)
            if not items:
                continue
            rows, note = _limit(
                [
                    (f"{value} ({confidence})", hosts, examples)
                    for value, hosts, confidence, examples in items
                ],
                max_rows,
            )
            lines.append(f"### {labels_pt.get(dim, dim)}")
            lines.append("")
            lines.append(_table(["valor (confiança)", "hosts", "exemplos"], rows) + note)
        lines.append("**Confiança do conjunto:** " + ", ".join(
            f"`{conf}`={n}" for conf, n in fingerprints["by_confidence"]
        ) + ". Principais evidências disponíveis em `fingerprint_evidence` por host "
            "(`asm show <host>`).")
        lines.append("")

    # ------------------------------------------------------------------ serviços/portas
    services = service_summary(store, run_id, run_scope)
    sweep = sweep_summary(store, run_id)
    if sweep["available"]:
        lines.append("## Varredura de portas por bloco (espaço declarado)")
        lines.append("")
        lines.append(
            f"Blocos de prefixo **/{sweep['block_prefix'] or '?'}**, "
            f"`nmap -sT` (CONNECT) com `{sweep['timing'] or '-'}`, catálogo "
            f"`{sweep['catalog'] or '-'}`. A varredura é **sequencial e retomável**: bloco é a "
            "unidade de retomada, e bloco já sondado dentro da janela de reuso não é re-sondado "
            "(re-sondar o mesmo bloco em sequência perturba a medição — foi medido)."
        )
        lines.append("")
        lines.append(
            _table(
                ["cobertura", "blocos"],
                [
                    ("no espaço declarado", sweep["blocks"]),
                    ("concluídos", sweep["done"]),
                    ("pendentes", sweep["pending"]),
                    ("pulados na janela de reuso", sweep["reused"]),
                    ("com erro/XML truncado (retomáveis)", sweep["errors"]),
                ],
            )
        )
        linhas_abertas = sorted(
            {item["label"] for item in sweep["abertos"]}
        )
        if linhas_abertas:
            lines.append("")
            lines.append(f"**Portas abertas ({len(linhas_abertas)})** — estado e motivo medidos:")
            lines.append("")
            rows, note = _limit(
                [
                    (item["label"], item["service"], item["reason"])
                    for item in sorted(sweep["abertos"], key=lambda i: i["label"])
                ],
                60,
            )
            lines.append(_table(["endereço:porta", "serviço", "motivo (nmap --reason)"], rows))
            if note:
                lines.append(note)
        lines.append("")
        lines.append(
            f"**{sweep['indeterminado']} host(s) com porta em estado indeterminado**: o "
            "perímetro derruba SYN sob rajada (medido: o mesmo bloco deu 5, 8, 3 e 15 portas "
            "abertas conforme o ajuste), então `no-response` **não** é 'fechado' — é "
            "'não deu para decidir'. Estas são as portas que a segunda passada (lista "
            "`ampliado`) ou uma re-sondagem fora da janela precisam resolver."
        )
        if sweep["skipped_ranges"]:
            lines.append("")
            lines.append("Faixas **não** varridas (com motivo, nunca em silêncio):")
            lines.append("")
            lines.append(
                _table(["faixa", "motivo"], [[s.split(": ", 1)[0], s.split(": ", 1)[1]] if ": " in s else [s, "-"] for s in sweep["skipped_ranges"]])
            )
        lines.append("")

    lines.append("## Serviços expostos (varredura de porta)")
    lines.append("")
    if not services["available"]:
        lines.append(
            "_Sem varredura de porta nesta rodada_ (passos `nmap_sweep`/`nmap` ausentes, ou "
            "`tier_max` do escopo abaixo de 2 — varredura de porta exige CIDR declarado)."
        )
        lines.append("")
    else:
        lines.append(
            f"**{services['services']} serviço(s) aberto(s)** em {services['ips']} IP(s) "
            "dentro dos CIDRs declarados no escopo."
        )
        lines.append("")
        fora = services.get("ips_outside_cidr") or []
        lines.append(
            f"Dos {services['ips_observed']} IPs observados por DNS, **{len(fora)} ficaram "
            "fora dos CIDRs declarados e NÃO foram varridos**"
            + (
                " (decisão de escopo: confirmar propriedade no RIR/CMDB antes de ampliar): "
                + ", ".join(f"`{ip}`" for ip in fora[:12])
                + ("…" if len(fora) > 12 else "")
                if fora
                else "."
            )
        )
        lines.append("")
        if services["top_ports"]:
            lines.append(_table(["porta (serviço)", "ocorrências"], services["top_ports"]))
        if services["sensitive"]:
            rows, note = _limit(
                [
                    (host, ip, port, product or "-")
                    for host, ip, port, product in services["sensitive"]
                ],
                max_rows,
            )
            lines.append(
                "**Portas sensíveis** (acesso remoto, banco, cache — prioridade de exposição):"
            )
            lines.append("")
            lines.append(_table(["host", "IP", "porta", "produto/versão"], rows) + note)
        if services["top_products"]:
            lines.append(_table(["produto/versão (inventário)", "serviços"], services["top_products"]))

    lines.append(f"## Ativos sem resolução DNS ({len(no_dns)})")
    lines.append("")
    if not dns_ctx["collected"]:
        lines.append(
            "**Não houve coleta de DNS nesta rodada** (passo ausente ou fora da seleção). "
            "Ausência de resolução não foi medida e portanto não é reportada como achado."
        )
        lines.append("")
    else:
        lines.append(
            "Registro descoberto em fonte passiva que hoje não resolve. Candidatos a "
            "**subdomain takeover** e a limpeza de DNS obsoleto — validação manual recomendada."
        )
        lines.append("")
        if dns_lost_hosts:
            rows, note = _limit([(h,) for h in dns_lost_hosts], max_rows)
            lines.append(
                f"**{len(dns_lost_hosts)} destes resolviam na rodada anterior** — é a lista "
                "que importa. Pode ser mudança real (registro removido, ativo desligado) ou "
                "**instabilidade do resolver/rede** (`flag=dns_lost`): confirme com uma "
                "consulta manual antes de tratar como 'desaparecido'."
            )
            lines.append("")
            lines.append(_table(["host (resolvia e agora não)"], rows) + note)
        if dns_ctx["bulk_no_answer"] or len(no_dns) >= 500:
            lines.append(
                "> ⚠️ **Atenção:** ausência de DNS em massa. Em bases de passive DNS muito "
                "poluídas isso é normal, mas também é a assinatura de resolver "
                "bloqueado/degradado. Confirme o gate de DNS acima antes de tratar esta lista "
                "como achado."
            )
            lines.append("")
        lines.append(_table(["host"], [(h,) for h in no_dns[:max_rows]]))

    # ------------------------------------------------------------------ achados nuclei
    findings = []
    for row in store.conn.execute(
        "SELECT e.label, o.value FROM run_observations o "
        "JOIN entities e ON e.entity_key = o.entity_key "
        "WHERE o.run_id = ? AND o.attribute = 'nuclei_finding' ORDER BY e.label, o.value",
        (run_id,),
    ):
        try:
            finding = json.loads(row["value"])
            findings.append((row["label"], finding.get("severity", "unknown"),
                             finding.get("template", ""), finding.get("name", "")))
        except (ValueError, AttributeError):
            continue
    legacy = store.conn.execute(
        "SELECT count(DISTINCT entity_key) FROM run_observations "
        "WHERE run_id = ? AND attribute = 'nuclei_template' "
        "AND entity_key NOT IN (SELECT entity_key FROM run_observations "
        "WHERE run_id = ? AND attribute = 'nuclei_finding')", (run_id, run_id),
    ).fetchone()[0]
    if findings or legacy:
        lines.extend(["## Achados do Nuclei", ""])
        for label, subset in (("Crítico a baixo", [f for f in findings if f[1] not in ("info", "unknown")]),
                              ("Informativos e severidade desconhecida", [f for f in findings if f[1] in ("info", "unknown")])):
            lines.extend([f"### {label} ({len(subset)})", "",
                          _table(["endpoint", "severidade", "template", "nome"], subset[:max_rows])])
        if legacy:
            lines.append(f"_{legacy} endpoint(s) têm achados antigos sem associação individual "
                         "de template e severidade; consulte as observações ou evidências brutas._")
            lines.append("")

    # ------------------------------------------------------------------ exclusões
    excluded = excluded_rows(store, run_id)
    lines.append(f"## Ativos excluídos da análise ({len(excluded)})")
    lines.append("")
    if excluded:
        by_reason: dict[str, list[str]] = {}
        for row in excluded:
            by_reason.setdefault(row["exclusion_reason"], []).append(row["label"])
        for reason, labels in sorted(by_reason.items()):
            lines.append(f"* **{reason}** — {len(labels)}: " + ", ".join(f"`{x}`" for x in labels[:15]) + ("…" if len(labels) > 15 else ""))
        lines.append("")
    else:
        lines.append("_Nenhuma exclusão._")
        lines.append("")

    # ------------------------------------------------------------------ apêndice
    lines.append("## Apêndice — reprodutibilidade e limites")
    lines.append("")
    lines.append("Comandos exatos executados nesta rodada (auditoria):")
    lines.append("")
    lines.append("```text")
    # Uma linha por ETAPA. Etapa com N invocações (bloco/lote) mostra a primeira e diz
    # quantas são — despejar 1.648 linhas de nmap aqui não é auditoria, é ruído.
    for tr in store.tool_runs_aggregated(run_id):
        n = int(tr["invocations"])
        sufixo = f"    # + {n - 1} invocação(ões) desta etapa em tool_runs" if n > 1 else ""
        lines.append(" ".join(json.loads(tr["argv_json"])) + sufixo)
    lines.append("```")
    lines.append("")
    lines.append(
        f"Estado da rodada exportável de forma autocontida: "
        f"`asm export --run {run_id} --out rodada-{run_id}.sqlite3`"
    )
    lines.append("")
    lines.append("Limites desta rodada (por desenho, tier máximo = %s):" % run["tier_max"])
    lines.append("")
    lines.append("* A cobertura depende das etapas efetivamente executadas e dos limites registrados acima.")
    lines.append("* 'Sem DNS' não distingue NXDOMAIN de NODATA de timeout do resolver.")
    lines.append("* Atribuição de dono e criticidade de negócio não é fornecida pelo ASM externo.")
    lines.append("* Nenhuma exploração, autenticação ou tentativa de credencial é realizada em nenhuma fase.")
    lines.append("")
    return "\n".join(lines)


def write_report(
    store: Store,
    cfg: Config,
    run_id: int,
    *,
    out: str | Path | None = None,
    diff_from: int | None = None,
    max_rows: int = 200,
) -> Path:
    content = build_report(store, cfg, run_id, diff_from=diff_from, max_rows=max_rows)
    path = Path(out) if out else cfg.reports_dir / f"run-{run_id:04d}.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path
