"""API JSON do app web: as MESMAS queries do relatório, somente-leitura (D87).

Cada número devolvido aqui é reconferível por SQL (invariante 10) — a tela é
view do banco, nunca uma segunda fonte de verdade. Nada aqui escreve: a
conexão é aberta com ``mode=ro`` (``asm.webapp.open_readonly``).
"""

from __future__ import annotations

import csv
import ipaddress
import io
import json
import logging
import re
from datetime import datetime, timezone
from typing import Any, Sequence

from flask import Blueprint, Response, abort, current_app, g, jsonify, request

from asm.diff import diff_runs
from asm.digest import digest_par
from asm.keys import host_key
from asm.ports import sensitive_label
from asm.report import certificate_summary
from asm.store import Store
from asm.webapp import open_readonly

api = Blueprint("api", __name__, url_prefix="/api")

# Atributos de rodada que valem aparecer no painel de cobertura (contados, nunca sumidos).
COVERAGE_ATTRS = (
    "discovery_close_pendentes",
    "discovery_close_rounds",
    "endpoint_seeds_not_attempted",
    "endpoint_seeds_not_measured",
    "published_sitemap_failed",
    "published_sitemap_skipped",
    "wayback_hosts_truncated",
    "dns_inconclusive_ratio",
)

# Meta da rodada (entidade âncora): postura, vantage, veredito.
META_ATTRS = (
    "dns_health",
    "dns_resolver",
    "vantage",
    "measurement_verdict",
    "speed_profile",
    "history_coverage",
)

# Atributos pivotados na lista de ativos (o relatório usa HOST_ATTRS; aqui a
# tela do analista também quer provedor, HTTP e TLS no resumo da linha).
HOST_LIST_ATTRS = (
    "a", "aaaa", "cname", "dns_status", "source", "cdn", "flag",
    "provider", "asn_org", "http_status", "http_title", "http_server",
    "tls_not_after", "tls_issuer_cn", "ua_gate_verdict",
)
HOST_MULTI = {"a", "aaaa", "cname", "source", "flag"}

# Seções do dossiê, na ordem de leitura de um analista.
SECTION_ORDER = (
    ("dns", "DNS"),
    ("http", "HTTP"),
    ("tls", "TLS / certificado"),
    ("fingerprint", "Fingerprint"),
    ("ua_gate", "Gate de identidade"),
    ("known", "Caminhos conhecidos"),
    ("declared", "Superfície declarada"),
    ("provider", "Provedor / ASN"),
    ("fontes", "Fontes (proveniência da descoberta)"),
    ("flags", "Flags"),
    ("outros", "Outros fatos"),
)
_DNS_ATTRS = {"a", "aaaa", "cname", "ns", "mx", "txt", "soa", "caa", "dns_status", "parent_domain"}
_PROVIDER_ATTRS = {
    "provider", "provider_method", "provider_detail", "provider_all",
    "asn", "asn_org", "asn_country",
}


def _log() -> logging.Logger:
    return current_app.config["ASM_LOG"]


def _store() -> Store:
    """Store da request (conexão ro por request; SQLite não atravessa thread)."""
    if "asm_store" not in g:
        cfg = current_app.config["ASM_CFG"]
        g.asm_store = Store(
            open_readonly(cfg.db_path),
            _log(),
            max_value_len=cfg.max_value_len,
        )
    return g.asm_store


# A conexão por request é fechada no teardown registrado em `create_app`
# (teardown_appcontext é do APP, não do Blueprint).


# ---------------------------------------------------------------- helpers

def _all_run_ids(store: Store) -> list[int]:
    return [r["id"] for r in store.conn.execute("SELECT id FROM runs ORDER BY id")]


def _latest_measured(store: Store) -> int | None:
    row = store.conn.execute(
        "SELECT id FROM runs WHERE status IN ('done', 'done_with_errors') "
        "ORDER BY id DESC LIMIT 1"
    ).fetchone()
    if row:
        return int(row["id"])
    row = store.conn.execute(
        "SELECT run_id FROM run_observations GROUP BY run_id ORDER BY run_id DESC LIMIT 1"
    ).fetchone()
    return int(row["run_id"]) if row else None


def _resolve_run(store: Store) -> int:
    """Rodada pedida (?run=N) ou a mais recente COM medição. 404 honesto."""
    pedido = request.args.get("run", type=int)
    run_id = pedido if pedido is not None else _latest_measured(store)
    if run_id is None or run_id not in _all_run_ids(store):
        abort(404, description="rodada inexistente (rode `python -m asm init` / `asm scan`)")
    return run_id


def _run_meta(store: Store, run_id: int) -> dict[str, Any]:
    row = store.conn.execute(
        "SELECT r.id, r.status, r.started_at, r.finished_at, r.tier_max, "
        "       s.name AS scope_name, s.authorization_ref, "
        "       (SELECT COUNT(*) FROM run_observations o WHERE o.run_id = r.id) AS observations "
        "FROM runs r JOIN scopes s ON s.id = r.scope_id WHERE r.id = ?",
        (run_id,),
    ).fetchone()
    meta: dict[str, Any] = dict(row) if row else {"id": run_id}
    attrs: dict[str, list[str]] = {}
    for r in store.conn.execute(
        "SELECT attribute, value FROM run_observations "
        "WHERE run_id = ? AND attribute IN ({}) ORDER BY attribute".format(
            ",".join("?" * len(META_ATTRS))
        ),
        (run_id, *META_ATTRS),
    ):
        attrs.setdefault(r["attribute"], []).append(r["value"])
    meta["meta"] = {k: (v if len(v) > 1 else v[0]) for k, v in attrs.items()}
    return meta


def _count_entities(store: Store, run_id: int, etype: str, *, clean: bool = False) -> int:
    sql = (
        "SELECT COUNT(DISTINCT o.entity_key) FROM run_observations o "
        "JOIN entities e ON e.entity_key = o.entity_key "
        "WHERE o.run_id = ? AND e.entity_type = ?"
    )
    if clean:
        sql += " AND e.exclusion_reason IS NULL"
    return int(store.conn.execute(sql, (run_id, etype)).fetchone()[0])


def _days_until(iso: str | None, now: datetime | None = None) -> int | None:
    """Dias até a data (negativo = vencido). Derivado NA HORA (invariante 15)."""
    if not iso:
        return None
    try:
        expira = datetime.fromisoformat(str(iso).strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if expira.tzinfo is None:
        expira = expira.replace(tzinfo=timezone.utc)
    return (expira - (now or datetime.now(timezone.utc))).days


def _like_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


_MAX_ITENS_ACHADO = 60


def _pivo(store: Store, run_id: int, etype: str, attrs: Sequence[str]) -> dict[str, dict]:
    """{entity_key: {"label": ..., "v": {atributo: [valores]}}} — um passe por tipo."""
    placeholders = ",".join("?" * len(attrs))
    host: dict[str, dict] = {}
    for r in store.conn.execute(
        "SELECT e.entity_key, e.label, o.attribute, o.value "
        "FROM run_observations o JOIN entities e ON e.entity_key = o.entity_key "
        "WHERE o.run_id = ? AND e.entity_type = ? AND e.exclusion_reason IS NULL "
        "  AND o.attribute IN ({})".format(placeholders),
        (run_id, etype, *attrs),
    ):
        d = host.setdefault(r["entity_key"], {"label": r["label"], "v": {}})
        d["v"].setdefault(r["attribute"], []).append(r["value"])
    return host


def _achados(store: Store, run_id: int) -> list[dict[str, Any]]:
    """Achados da superfície de ataque, estruturados (tela 4 do app web).

    Cada tipo traz severidade, resumo do que foi medido, SQL de reconferência
    (invariante 10) e itens com `entity_key` — o deep link para o dossiê.
    A visão geral deriva os SEUS alertas daqui: alerta e achado não podem
    divergir.
    """
    agora = datetime.now(timezone.utc)
    out: list[dict[str, Any]] = []

    def add(tipo: str, severidade: str, titulo: str, resumo: str, sql: str,
            itens: list[dict]) -> None:
        out.append({
            "tipo": tipo, "severidade": severidade, "titulo": titulo,
            "resumo": resumo, "sql": sql, "total": len(itens),
            "itens": itens[:_MAX_ITENS_ACHADO],
        })

    # ---- IP interno exposto em DNS público (maior prioridade, §9)
    pivot = _pivo(store, run_id, "host", ("internal_ip", "flag", "ua_gate_verdict",
                                          "fingerprint_service_kind",
                                          "fingerprint_service_kind_confidence"))
    itens = []
    for key, d in sorted(pivot.items()):
        ips = d["v"].get("internal_ip") or []
        if ips or "internal_ip" in (d["v"].get("flag") or []):
            itens.append({"label": d["label"], "entity_key": key,
                          "detalhe": ", ".join(ips) or "flag internal_ip"})
    add("ip_interno_exposto", "alta", "IP interno exposto em DNS público",
        "Registros A resolvendo para faixas não roteáveis (RFC1918/CGNAT/ULA): "
        "topologia interna vazando por DNS público.",
        "SELECT value FROM run_observations WHERE run_id=? AND attribute='internal_ip'",
        itens)

    # ---- certificados por vencimento (derivado na hora, invariante 15)
    certs = _pivo(store, run_id, "host", ("tls_not_after", "tls_issuer_cn"))
    buckets: dict[str, list[dict]] = {"vencido": [], "30": [], "90": []}
    for key, d in sorted(certs.items()):
        not_after = (d["v"].get("tls_not_after") or [""])[0]
        dias = _days_until(not_after, agora)
        if dias is None:
            continue
        emissor = (d["v"].get("tls_issuer_cn") or ["?"])[0]
        item = {"label": d["label"], "entity_key": key,
                "detalhe": f"validade {not_after[:10]} ({dias:+d} d) · {emissor}"}
        if dias < 0:
            buckets["vencido"].append(item)
        elif dias <= 30:
            buckets["30"].append(item)
        elif dias <= 90:
            buckets["90"].append(item)
    sql_cert = ("SELECT value FROM run_observations WHERE run_id=? "
                "AND attribute='tls_not_after'  (derivar dias na hora)")
    add("cert_vencido", "alta", "Certificados TLS vencidos",
        "Certificado expirado: clientes rejeitam a conexão (ou aceitam risco).",
        sql_cert, buckets["vencido"])
    add("cert_vencendo_30d", "alta", "Certificados TLS vencendo em até 30 dias",
        "Janela crítica de renovação.", sql_cert, buckets["30"])
    add("cert_vencendo_90d", "media", "Certificados TLS vencendo em até 90 dias",
        "Planejar renovação.", sql_cert, buckets["90"])

    # ---- portas sensíveis (tier 2; vazio enquanto não há varredura)
    servis = list(store.conn.execute(
        "SELECT DISTINCT e.entity_key, e.label FROM entities e "
        "JOIN run_observations o ON o.entity_key = e.entity_key "
        "WHERE o.run_id = ? AND e.entity_type = 'service' AND e.exclusion_reason IS NULL",
        (run_id,),
    ))
    itens = []
    for s in servis:
        try:
            porta = int(s["entity_key"].split(":")[2].split("/")[0])
        except (IndexError, ValueError):
            continue
        rotulo = sensitive_label(porta)
        if rotulo:
            itens.append({"label": s["label"], "entity_key": s["entity_key"],
                          "detalhe": f"porta {porta}/tcp — {rotulo}"})
    add("porta_sensivel", "alta", "Porta sensível aberta em serviço do escopo",
        "Serviço do catálogo sensível (asm/ports.py) medido aberto na rodada.",
        "entidades service com porta em SENSITIVE_PORTS", itens)

    # ---- CNAME dangling (candidato a takeover): nome aponta, nada resolve
    pivot = _pivo(store, run_id, "host", ("cname", "a", "aaaa"))
    itens = []
    for key, d in sorted(pivot.items()):
        cnames = d["v"].get("cname") or []
        if cnames and not (d["v"].get("a") or d["v"].get("aaaa")):
            itens.append({"label": d["label"], "entity_key": key,
                          "detalhe": "→ " + ", ".join(cnames)})
    add("cname_dangling", "media", "CNAME sem resolução (candidato a takeover)",
        "Nome aponta para recurso de nuvem que não responde: se o recurso foi "
        "liberado, terceiros podem reivindicá-lo.",
        "host com cname sem a/aaaa na rodada", itens)

    # ---- fingerprint: acesso remoto e staging (inferência por nome — confiança vai no detalhe)
    for tipo, kind, sev, titulo, resumo in (
        ("acesso_remoto_vpn", "acesso remoto / VPN", "media",
         "Acesso remoto/VPN inferido no inventário",
         "Nome atribuído a acesso remoto (inferência de nomenclatura; confiança gravada): confirmar se deve estar público."),
        ("nomes_staging", "homologação / teste", "media",
         "Nomes de homologação/teste na superfície pública",
         "Ambientes de não-produção respondendo na Internet: superfície de ataque sem o controle de produção."),
    ):
        itens = []
        fp = _pivo(store, run_id, "host",
                   ("fingerprint_service_kind", "fingerprint_service_kind_confidence"))
        for key, d in sorted(fp.items()):
            kinds = d["v"].get("fingerprint_service_kind") or []
            if kind in kinds:
                conf = (d["v"].get("fingerprint_service_kind_confidence") or ["?"])[0]
                itens.append({"label": d["label"], "entity_key": key,
                              "detalhe": f"fingerprint: {kind} (confiança {conf})"})
        add(tipo, sev, titulo, resumo,
            "attribute='fingerprint_service_kind' (derivação annotate, regras v1)", itens)

    # ---- security.txt expirado (RFC 9116)
    itens = []
    for key, d in sorted(_pivo(store, run_id, "endpoint",
                               ("flag",)).items()):
        if "security_txt_expirado" in (d["v"].get("flag") or []):
            itens.append({"label": d["label"], "entity_key": key,
                          "detalhe": "flag security_txt_expirado"})
    add("security_txt_expirado", "media", "security.txt expirado",
        "Contato de segurança fora da data declarada (RFC 9116).",
        "flag='security_txt_expirado' na camada endpoint:", itens)

    # ---- postura de e-mail e DNSSEC por zona
    dominios = _pivo(store, run_id, "domain", ("txt", "dnssec_status", "caa"))
    itens = []
    for key, d in sorted(dominios.items()):
        txt = " ".join(d["v"].get("txt") or [])
        if "v=dmarc1" in txt.lower():
            m = re.search(r"[;:\s]p\s*=\s*([a-z]+)", txt, re.I)
            p = (m.group(1) if m else "?").lower()
            if p != "reject":
                itens.append({"label": d["label"], "entity_key": key,
                              "detalhe": f"DMARC p={p} (não 'reject')"})
    add("dmarc_fraco", "media", "Política DMARC permissiva",
        "p != reject: spoofing do domínio continua entregável por política.",
        "txt do domain com v=DMARC1 e p=", itens)

    itens = [
        {"label": d["label"], "entity_key": key, "detalhe": "sem registro CAA"}
        for key, d in sorted(dominios.items()) if not (d["v"].get("caa") or [])
    ]
    add("caa_ausente", "info", "Zona sem registro CAA",
        "Qualquer CA pode emitir para o domínio (postura, não falha ativa).",
        "attribute='caa' ausente por domain na rodada", itens)

    itens = [
        {"label": d["label"], "entity_key": key,
         "detalhe": f"dnssec_status={(d['v'].get('dnssec_status') or ['?'])[0]}"}
        for key, d in sorted(dominios.items()) if d["v"].get("dnssec_status")
    ]
    add("dnssec_postura", "info", "Postura DNSSEC das zonas",
        "black_lies/nsec3: zona não enumerável por desenho (D79) — fato de postura.",
        "attribute='dnssec_status' por domain", itens)

    # ---- hosts visíveis só a navegador
    itens = []
    for key, d in sorted(pivot.items()):
        if "ua_restricted" in (d["v"].get("flag") or []):
            itens.append({"label": d["label"], "entity_key": key,
                          "detalhe": "restrito ao cliente: tecnologia medida atrás do filtro"})
    add("ua_restrito", "info", "Hosts visíveis só a navegador",
        "Nosso UA foi negado e o navegador vê (gate de identidade, D62): a medição "
        "desses hosts com UA identificado é incompleta.",
        "flag='ua_restricted' na rodada", itens)

    return out


# ---------------------------------------------------------------- rounds

@api.get("/rounds")
def rounds() -> Any:
    store = _store()
    rows = list(
        store.conn.execute(
            "SELECT r.id, r.status, r.started_at, r.finished_at, r.tier_max, "
            "       s.name AS scope_name, s.authorization_ref, "
            "       (SELECT COUNT(*) FROM run_observations o WHERE o.run_id = r.id) AS observations, "
            "       (SELECT value FROM run_observations o WHERE o.run_id = r.id "
            "        AND o.attribute = 'measurement_verdict' LIMIT 1) AS verdict, "
            "       (SELECT value FROM run_observations o WHERE o.run_id = r.id "
            "        AND o.attribute = 'vantage' LIMIT 1) AS vantage "
            "FROM runs r JOIN scopes s ON s.id = r.scope_id ORDER BY r.id DESC"
        )
    )
    return jsonify({"rodadas": [dict(r) for r in rows]})


# ---------------------------------------------------------------- filtros

@api.get("/filters")
def filters() -> Any:
    """Facetas para os <select> da tela de ativos (contagem por valor)."""
    store = _store()
    run_id = _resolve_run(store)
    base = (
        "SELECT o.value AS v, COUNT(DISTINCT o.entity_key) AS n "
        "FROM run_observations o JOIN entities e ON e.entity_key = o.entity_key "
        "WHERE o.run_id = ? AND e.entity_type = 'host' AND e.exclusion_reason IS NULL "
        "AND o.attribute = ? GROUP BY o.value ORDER BY n DESC LIMIT 40"
    )
    return jsonify({
        "run": run_id,
        "dns_status": [dict(r) for r in store.conn.execute(base, (run_id, "dns_status"))],
        "provider": [dict(r) for r in store.conn.execute(base, (run_id, "provider"))],
        "flag": [dict(r) for r in store.conn.execute(base, (run_id, "flag"))],
    })


# ---------------------------------------------------------------- visão geral

@api.get("/overview")
def overview() -> Any:
    store = _store()
    run_id = _resolve_run(store)
    now = datetime.now(timezone.utc)

    meta = _run_meta(store, run_id)

    resolvidos = int(store.conn.execute(
        "SELECT COUNT(DISTINCT o.entity_key) FROM run_observations o "
        "JOIN entities e ON e.entity_key = o.entity_key "
        "WHERE o.run_id = ? AND e.entity_type = 'host' AND e.exclusion_reason IS NULL "
        "AND o.attribute IN ('a', 'aaaa', 'cname')",
        (run_id,),
    ).fetchone()[0])
    hosts = _count_entities(store, run_id, "host", clean=True)
    certs = certificate_summary(store, run_id)

    dns_status = {
        r["v"]: r["n"] for r in store.conn.execute(
            "SELECT o.value AS v, COUNT(DISTINCT o.entity_key) AS n "
            "FROM run_observations o WHERE o.run_id = ? AND o.attribute = 'dns_status' "
            "GROUP BY o.value ORDER BY n DESC",
            (run_id,),
        )
    }

    # ---- alertas = RESUMO dos achados: alerta e achado não podem divergir
    alertas: list[dict[str, Any]] = [
        {
            "tipo": a["tipo"], "severidade": a["severidade"], "titulo": a["titulo"],
            "contagem": a["total"],
            "exemplos": [i["label"] for i in a["itens"][:8]],
            "sql": a["sql"],
        }
        for a in _achados(store, run_id) if a["total"]
    ]

    # passos incompletos da rodada (contados, nunca escondidos)
    etapas = store.tool_runs_aggregated(run_id)
    incompletos = [
        {"step": t["step"], "status": t["status"], "erro": t.get("error") or ""}
        for t in etapas if t["status"] not in ("ok", "skipped", "planned")
    ]
    if incompletos:
        alertas.append({
            "tipo": "passo_incompleto",
            "severidade": "media",
            "titulo": "Passo(s) de coleta incompleto(s) — medição parcial",
            "contagem": len(incompletos),
            "exemplos": [f"{i['step']}: {i['status']} {i['erro']}".strip() for i in incompletos[:8]],
            "sql": "tool_runs agregado por etapa (D81)",
        })

    # ---- distribuição por provedor (mesma query do relatório)
    prov = [
        {"provedor": r["provider"], "hosts": r["hosts"]}
        for r in store.conn.execute(
            "SELECT value AS provider, COUNT(*) AS hosts FROM run_observations "
            "WHERE run_id = ? AND attribute = 'provider' GROUP BY 1 ORDER BY 2 DESC",
            (run_id,),
        )
    ]

    cobertura = {
        r["attribute"]: r["value"] for r in store.conn.execute(
            "SELECT attribute, value FROM run_observations "
            "WHERE run_id = ? AND attribute IN ({}) ORDER BY attribute".format(
                ",".join("?" * len(COVERAGE_ATTRS))
            ),
            (run_id, *COVERAGE_ATTRS),
        )
    }

    return jsonify({
        "run": meta,
        "counts": {
            "hosts": hosts,
            "resolvidos": resolvidos,
            "ips": _count_entities(store, run_id, "ip"),
            "endpoints": _count_entities(store, run_id, "endpoint"),
            "servicos": _count_entities(store, run_id, "service"),
            "dominios": _count_entities(store, run_id, "domain"),
            "certificados": certs.get("total", 0),
            "observacoes": meta.get("observations", 0),
        },
        "dns_status": dns_status,
        "alertas": alertas,
        "provedores": prov,
        "cobertura": cobertura,
        "etapas": [
            {
                "step": t["step"], "tool": t["tool"], "tool_version": t["tool_version"],
                "tier": t["tier"], "status": t["status"], "error": t.get("error"),
                "input_count": t.get("input_count"), "stdout_lines": t.get("stdout_lines"),
                "duration_ms": t.get("duration_ms"), "invocations": t.get("invocations"),
            }
            for t in etapas
        ],
        "gerado_em": now.isoformat(timespec="seconds"),
    })


@api.get("/findings")
def findings() -> Any:
    """Achados estruturados (tela 4): os MESMO dados que alimentam os alertas."""
    store = _store()
    run_id = _resolve_run(store)
    return jsonify({"run": run_id, "achados": _achados(store, run_id)})


# ---------------------------------------------------------------- ativos

def _host_fatos(store: Store, run_id: int) -> dict[str, dict[str, Any]]:
    """Um passe só: {entity_key: {attribute: valor(s)}} (padrão do host_rows)."""
    placeholders = ",".join("?" * len(HOST_LIST_ATTRS))
    host: dict[str, dict[str, Any]] = {}
    for r in store.conn.execute(
        "SELECT e.entity_key, e.label, e.root_domain, e.first_seen_run, e.last_seen_run, "
        "       o.attribute, o.value "
        "FROM entities e JOIN run_observations o ON o.entity_key = e.entity_key "
        "WHERE o.run_id = ? AND e.entity_type = 'host' AND e.exclusion_reason IS NULL "
        "  AND o.attribute IN ({}) ORDER BY e.label, o.attribute".format(placeholders),
        (run_id, *HOST_LIST_ATTRS),
    ):
        entry = host.setdefault(r["entity_key"], {
            "key": r["entity_key"], "label": r["label"], "root_domain": r["root_domain"],
            "first_seen_run": r["first_seen_run"], "last_seen_run": r["last_seen_run"],
        })
        attr, val = r["attribute"], r["value"]
        if attr in HOST_MULTI:
            entry.setdefault(attr, []).append(val)
        elif attr not in entry:
            entry[attr] = val
    return host


def _hosts_filtrados(store: Store, run_id: int, args) -> list[dict[str, Any]]:
    """Linhas de ativos com os filtros/ordenação da tela — fonte única de
    `/hosts` (paginado) e `/hosts.csv` (exportação): o que se vê é o que se
    exporta, sem uma segunda implementação de filtro para divergir.

    `args` é qualquer objeto com `.get` (o `request.args` do Flask).
    """
    q = (args.get("q") or "").strip().lower()
    status = args.get("status") or ""
    provider = args.get("provider") or ""
    flag = args.get("flag") or ""
    sort = args.get("sort") or "label"
    reverse = args.get("dir") == "desc"

    itens = []
    for entry in _host_fatos(store, run_id).values():
        dns_status = entry.get("dns_status", "")
        if q and q not in entry["label"].lower():
            continue
        if status and dns_status != status:
            continue
        if provider and entry.get("provider", "") != provider:
            continue
        if flag and flag not in (entry.get("flag") or []):
            continue
        itens.append({
            "key": entry["key"],
            "label": entry["label"],
            "dns_status": dns_status,
            "a": entry.get("a", []),
            "aaaa": entry.get("aaaa", []),
            "cname": entry.get("cname", []),
            "cdn": entry.get("cdn", ""),
            "provider": entry.get("provider", ""),
            "asn_org": entry.get("asn_org", ""),
            "flags": entry.get("flag", []),
            "sources": entry.get("source", []),
            "http_status": entry.get("http_status", ""),
            "http_title": entry.get("http_title", ""),
            "tls_not_after": entry.get("tls_not_after", ""),
            "tls_days": _days_until(entry.get("tls_not_after")),
            "ua_gate_verdict": entry.get("ua_gate_verdict", ""),
            "first_seen_run": entry["first_seen_run"],
            "last_seen_run": entry["last_seen_run"],
        })

    chaves = {
        "label": lambda h: h["label"],
        "status": lambda h: h["dns_status"],
        "provider": lambda h: h["provider"],
        "first_seen": lambda h: h["first_seen_run"],
    }
    keyfn = chaves.get(sort, chaves["label"])
    itens.sort(key=keyfn, reverse=reverse)
    return itens


# Colunas da exportação CSV: (cabeçalho pt-BR, chave da linha). Multivalorados
# (a, aaaa, cname, flags) saem unidos por vírgula; o delimitador é `;` porque
# é o padrão do Excel pt-BR (com `,` o arquivo abriria numa coluna só).
_CSV_COLUNAS = (
    ("chave", "key"),
    ("rotulo", "label"),
    ("status_dns", "dns_status"),
    ("a", "a"),
    ("aaaa", "aaaa"),
    ("cname", "cname"),
    ("cdn", "cdn"),
    ("provedor", "provider"),
    ("asn_org", "asn_org"),
    ("flags", "flags"),
    ("http_status", "http_status"),
    ("http_titulo", "http_title"),
    ("tls_validade", "tls_not_after"),
    ("tls_dias", "tls_days"),
    ("ua_gate", "ua_gate_verdict"),
    ("primeira_rodada", "first_seen_run"),
    ("ultima_rodada", "last_seen_run"),
)


@api.get("/hosts.csv")
def hosts_csv() -> Response:
    """Exportação da tela de ativos: TODAS as linhas com os filtros ativos
    (não só a página visível). Mesma função de filtro do endpoint JSON.
    """
    store = _store()
    run_id = _resolve_run(store)
    itens = _hosts_filtrados(store, run_id, request.args)

    buf = io.StringIO()
    writer = csv.writer(buf, delimiter=";", lineterminator="\r\n")
    writer.writerow([cab for cab, _ in _CSV_COLUNAS])
    for h in itens:
        writer.writerow([
            ",".join(str(v) for v in h[chave]) if isinstance(h[chave], list)
            else ("" if h[chave] is None else str(h[chave]))
            for _, chave in _CSV_COLUNAS
        ])
    # BOM: sem ele o Excel pt-BR lê o UTF-8 como ANSI e quebra acentos
    dados = "\ufeff" + buf.getvalue()

    resp = Response(dados, status=200)
    resp.headers["Content-Type"] = "text/csv; charset=utf-8"
    resp.headers["Content-Disposition"] = f'attachment; filename="ativos-rodada-{run_id}.csv"'
    return resp


@api.get("/hosts")
def hosts() -> Any:
    store = _store()
    run_id = _resolve_run(store)
    try:
        page = max(1, int(request.args.get("page", 1)))
        size = min(200, max(10, int(request.args.get("size", 50))))
    except ValueError:
        abort(400, description="page/size devem ser inteiros")

    itens = _hosts_filtrados(store, run_id, request.args)
    total = len(itens)
    pages = max(1, (total + size - 1) // size)
    page = min(page, pages)
    fatia = itens[(page - 1) * size: page * size]
    return jsonify({
        "run": run_id, "total": total, "page": page, "pages": pages, "size": size,
        "itens": fatia,
    })


# ---------------------------------------------------------------- ips (tela 7)

_IP_ATTRS = (
    "family", "port_open", "port_indeterminado", "sweep_block",
    "ptr", "ptr_veredito", "ptr_promovido", "ptr_in_scope_domain",
)
_SERVICE_ATTRS = ("state", "reason", "service", "product", "version", "cpe", "flag")


def _prefixo_bloco(store: Store, run_id: int) -> int:
    """Prefixo de bloco REGISTRADO NA RODADA (`nmap_sweep_block_prefix` — a política
    da rodada, não a config de hoje): fallback 27."""
    row = store.conn.execute(
        "SELECT value FROM run_observations WHERE run_id = ? "
        "AND attribute = 'nmap_sweep_block_prefix' LIMIT 1", (run_id,),
    ).fetchone()
    try:
        return int(row["value"]) if row else 27
    except (TypeError, ValueError):
        return 27


def _servicos_por_ip(store: Store, run_id: int) -> dict[str, dict[str, dict[str, str]]]:
    """{ip: {porta: {porta, proto, state, service, product, version, ...}}} —
    entidades `service:`. A chave é `service:<ip>:<porta>/<proto>`; o parse usa
    rsplit no último dois-pontos (IPv6 tem colons no meio do endereço)."""
    out: dict[str, dict[str, dict[str, str]]] = {}
    qs = ",".join("?" * len(_SERVICE_ATTRS))
    for r in store.conn.execute(
        f"SELECT o.entity_key, o.attribute, o.value FROM run_observations o "
        f"WHERE o.run_id = ? AND o.attribute IN ({qs})",
        (run_id, *_SERVICE_ATTRS),
    ):
        key = r["entity_key"]
        if not key.startswith("service:") or ":" not in key[len("service:") + 1:]:
            continue
        resto, porta_proto = key.rsplit(":", 1)
        ip = resto.split(":", 1)[1]
        porta, _, proto = porta_proto.partition("/")
        serv = out.setdefault(ip, {}).setdefault(
            porta, {"porta": porta, "proto": proto or "tcp"}
        )
        serv[r["attribute"]] = r["value"]
    return out


def _nomes_por_ip(store: Store, run_id: int) -> dict[str, list[str]]:
    """Índice reverso: observações `a`/`aaaa` de hosts → {ip: [rótulos]}. Host
    excluído não aparece (consistente com a tela de ativos); a evidência continua
    nas observações — isso é uma view, não outra verdade."""
    out: dict[str, list[str]] = {}
    for r in store.conn.execute(
        "SELECT e.label, o.value FROM run_observations o "
        "JOIN entities e ON e.entity_key = o.entity_key "
        "WHERE o.run_id = ? AND o.attribute IN ('a', 'aaaa') "
        "  AND e.entity_type = 'host' AND e.exclusion_reason IS NULL",
        (run_id,),
    ):
        out.setdefault(r["value"], []).append(r["label"])
    return out


def _espaco_declarado(store: Store, run_id: int) -> dict[str, Any]:
    """Faixas declaradas do SNAPSHOT da rodada (não do arquivo de hoje): total de
    endereços + CIDRs — a base do contador de cobertura da tela."""
    row = store.conn.execute(
        "SELECT scope_snapshot_json FROM runs WHERE id = ?", (run_id,)
    ).fetchone()
    try:
        snap = json.loads(row["scope_snapshot_json"]) if row and row["scope_snapshot_json"] else {}
    except ValueError:
        snap = {}
    total, faixas = 0, []
    for c in snap.get("cidrs") or []:
        try:
            net = ipaddress.ip_network(str(c.get("range", "")), strict=False)
        except ValueError:
            continue
        total += net.num_addresses
        faixas.append(str(net))
    return {"enderecos": total, "faixas": faixas}


def _ips_fatos(store: Store, run_id: int) -> dict[str, Any]:
    """A camada `ip:` da rodada: linhas por IP + cobertura.

    COBERTURA × RESULTADO (invariante "não medido ≠ não existe"): fato por IP
    (`port_open`) só existe quando algo abriu; "medido, nada aberto" sai do
    marcador de bloco (`ip_network`/`nmap_sweep_block_done_v2`) com o prefixo
    registrado na própria rodada. `medido=None` quando não dá para determiná-las.
    """
    prefixo = _prefixo_bloco(store, run_id)
    pivot: dict[str, dict[str, list[str]]] = {}
    qs = ",".join("?" * len(_IP_ATTRS))
    for r in store.conn.execute(
        f"SELECT e.label AS ip, o.attribute, o.value FROM run_observations o "
        f"JOIN entities e ON e.entity_key = o.entity_key "
        f"WHERE o.run_id = ? AND e.entity_type = 'ip' AND o.attribute IN ({qs})",
        (run_id, *_IP_ATTRS),
    ):
        pivot.setdefault(r["ip"], {}).setdefault(r["attribute"], []).append(r["value"])

    servis = _servicos_por_ip(store, run_id)
    nomes = _nomes_por_ip(store, run_id)
    blocos_medidos = {
        r["value"] for r in store.conn.execute(
            "SELECT o.value FROM run_observations o "
            "JOIN entities e ON e.entity_key = o.entity_key "
            "WHERE o.run_id = ? AND e.entity_type = 'ip_network' "
            "AND o.attribute = 'nmap_sweep_block_done_v2'", (run_id,),
        )
    }

    ips: dict[str, dict[str, Any]] = {}
    for ip, d in sorted(pivot.items()):
        abertas_raw = (d.get("port_open") or [""])[0]
        portas = [p for p in abertas_raw.split(",") if p]
        try:
            indet = int((d.get("port_indeterminado") or ["0"])[0])
        except ValueError:
            indet = 0
        bloco = (d.get("sweep_block") or [""])[0]
        if not bloco:
            try:
                bloco = str(ipaddress.ip_network(f"{ip}/{prefixo}", strict=False))
            except ValueError:
                bloco = ""
        medido: bool | None = (bloco in blocos_medidos) if bloco else None
        interno = _ip_interno(ip)
        nomes_ip = sorted(nomes.get(ip, []))
        ptrs = d.get("ptr") or []
        ips[ip] = {
            "key": f"ip:{ip}",
            "ip": ip,
            "family": (d.get("family") or [""])[0],
            "interno": interno,
            "ptr": ptrs[0] if ptrs else "",
            "ptr_veredito": (d.get("ptr_veredito") or [""])[0],
            "ptr_promovido": (d.get("ptr_promovido") or [""])[0],
            "portas_abertas": portas,
            "portas_indeterminadas": indet,
            "servicos": sorted(
                servis.get(ip, {}).values(),
                key=lambda s: int(s["porta"]) if s["porta"].isdigit() else 0,
            ),
            "nomes": nomes_ip[:20],
            "nomes_total": len(nomes_ip),
            "bloco": bloco,
            "medido": medido,
        }
    cobertura = _espaco_declarado(store, run_id)
    cobertura.update({
        "ips_com_fato": len(ips),
        "blocos_sweep": len(blocos_medidos),
        "com_porta_aberta": sum(1 for i in ips.values() if i["portas_abertas"]),
        "com_ptr": sum(1 for i in ips.values() if i["ptr"]),
    })
    return {"ips": ips, "cobertura": cobertura}


def _ip_interno(ip: str) -> bool:
    """Interno no vocabulário do projeto (RFC1918/CGNAT/ULA + loopback/link-local),
    NÃO `is_private` do stdlib — que marca faixas especiais de documentação
    (203.0.113/24 etc.) como privadas e poluiria o facet de "interno"."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.version == 4:
        return any(a in net for net in (
            ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("172.16.0.0/12"),
            ipaddress.ip_network("192.168.0.0/16"), ipaddress.ip_network("100.64.0.0/10"),
        )) or a.is_loopback or a.is_link_local
    return a.is_private  # IPv6: ULA fc00::/7 e especiais


def _ip_ordenacao(ip: str) -> tuple[int, Any]:
    try:
        a = ipaddress.ip_address(ip)
        return (a.version, a)
    except ValueError:
        return (2, ip)


def _ips_filtrados(ips: dict[str, dict[str, Any]], args) -> list[dict[str, Any]]:
    """Filtros/ordenação da tela de IPs — fonte única de `/ips` e `/ips.csv`
    (o que se vê é o que se exporta; mesmo padrão dos hosts)."""
    q = (args.get("q") or "").strip().lower()
    nome = args.get("nome") or ""
    porta = args.get("porta") or ""
    interno = args.get("interno") or ""
    medido = args.get("medido") or ""
    sort = args.get("sort") or "ip"
    reverse = args.get("dir") == "desc"

    out = []
    for row in ips.values():
        if q and q not in row["ip"].lower():
            continue
        tem_nome = bool(row["ptr"] or row["nomes_total"])
        if nome == "sim" and not tem_nome:
            continue
        if nome == "nao" and tem_nome:
            continue
        if porta == "sim" and not row["portas_abertas"]:
            continue
        if porta == "nao" and row["portas_abertas"]:
            continue
        if porta.isdigit() and porta not in row["portas_abertas"]:
            continue
        if interno == "sim" and not row["interno"]:
            continue
        if interno == "nao" and row["interno"]:
            continue
        if medido == "sim" and row["medido"] is not True:
            continue
        if medido == "nao" and row["medido"] is not False:
            continue
        out.append(row)

    if sort == "portas":
        keyfn = lambda r: (len(r["portas_abertas"]), r["ip"])  # noqa: E731
    elif sort == "nomes":
        keyfn = lambda r: (r["nomes_total"], r["ip"])  # noqa: E731
    else:
        keyfn = lambda r: _ip_ordenacao(r["ip"])  # noqa: E731
    out.sort(key=keyfn, reverse=reverse)
    return out


@api.get("/ips")
def ips_lista() -> Any:
    store = _store()
    run_id = _resolve_run(store)
    try:
        page = max(1, int(request.args.get("page", 1)))
        size = min(200, max(10, int(request.args.get("size", 50))))
    except ValueError:
        abort(400, description="page/size devem ser inteiros")
    dados = _ips_fatos(store, run_id)
    itens = _ips_filtrados(dados["ips"], request.args)
    total = len(itens)
    pages = max(1, (total + size - 1) // size)
    page = min(page, pages)
    return jsonify({
        "run": run_id, "total": total, "page": page, "pages": pages, "size": size,
        "cobertura": dados["cobertura"],
        "itens": itens[(page - 1) * size: page * size],
    })


@api.get("/ips.csv")
def ips_csv() -> Response:
    """Exportação da tela de IPs: todas as linhas com os filtros ativos.
    Formato pt-BR igual ao dos ativos (`;` + BOM UTF-8)."""
    store = _store()
    run_id = _resolve_run(store)
    dados = _ips_fatos(store, run_id)
    itens = _ips_filtrados(dados["ips"], request.args)

    buf = io.StringIO()
    writer = csv.writer(buf, delimiter=";", lineterminator="\r\n")
    writer.writerow([
        "ip", "familia", "interno", "ptr", "ptr_veredito", "ptr_promovido",
        "portas_abertas", "portas_indeterminadas", "servicos",
        "nomes_apontando", "bloco", "medido",
    ])
    medido_rot = {True: "sim", False: "não", None: "—"}
    for r in itens:
        servis = " | ".join(
            " ".join(x for x in (
                f"{s['porta']}/{s.get('proto', 'tcp')}",
                s.get("service", ""), s.get("product", ""), s.get("version", ""),
            ) if x.strip()).strip()
            for s in r["servicos"]
        )
        nomes = ",".join(r["nomes"])
        if r["nomes_total"] > len(r["nomes"]):
            nomes += f" (+{r['nomes_total'] - len(r['nomes'])})"
        writer.writerow([
            r["ip"], r["family"], "sim" if r["interno"] else "não",
            r["ptr"], r["ptr_veredito"], r["ptr_promovido"],
            ",".join(r["portas_abertas"]), str(r["portas_indeterminadas"]),
            servis, nomes, r["bloco"], medido_rot[r["medido"]],
        ])
    resp = Response("\ufeff" + buf.getvalue(), status=200)
    resp.headers["Content-Type"] = "text/csv; charset=utf-8"
    resp.headers["Content-Disposition"] = f'attachment; filename="ips-rodada-{run_id}.csv"'
    return resp


@api.get("/ip/<path:key>")
def ip_dossie(key: str) -> Any:
    """Dossiê de IP: identificação + cobertura de bloco, DNS reverso, nomes que
    apontam para cá (com a medição de cada host), portas/serviços, histórico
    SCD2 e proveniência (entidades `ip:` + `service:` deste IP)."""
    store = _store()
    run_id = _resolve_run(store)
    entity = store.conn.execute(
        "SELECT * FROM entities WHERE entity_key = ?", (key,)
    ).fetchone()
    if entity is None:
        abort(404, description=f"entidade desconhecida: {key}")
    ip = key.split(":", 1)[1] if key.startswith("ip:") else ""
    dados = _ips_fatos(store, run_id)
    row = dados["ips"].get(ip)
    if row is None:
        abort(404, description=f"IP sem fatos na rodada {run_id}: {ip}")

    cobertura_bloco: dict[str, str] = {}
    if row["bloco"]:
        for r in store.conn.execute(
            "SELECT o.attribute, o.value FROM run_observations o "
            "JOIN entities e ON e.entity_key = o.entity_key "
            "WHERE o.run_id = ? AND e.entity_type = 'ip_network' AND e.label = ?",
            (run_id, row["bloco"]),
        ):
            cobertura_bloco[r["attribute"]] = r["value"]

    historico = [
        dict(r) for r in store.conn.execute(
            "SELECT attribute, value, valid_from_run, valid_to_run, times_seen "
            "FROM attribute_history WHERE entity_key = ? "
            "ORDER BY attribute, valid_from_run", (key,),
        )
    ]

    pad = f"service:{_like_escape(ip)}:%"
    prov_rows = list(store.conn.execute(
        "SELECT tr.id, tr.step, tr.tool, tr.tool_version, tr.status, tr.duration_ms, "
        "       COUNT(*) AS obs "
        "FROM run_observations o JOIN tool_runs tr ON tr.id = o.tool_run_id "
        "WHERE o.run_id = ? AND (o.entity_key = ? OR o.entity_key LIKE ? ESCAPE '\\') "
        "GROUP BY tr.id ORDER BY tr.id",
        (run_id, key, pad),
    ))
    provenance = [dict(r) for r in prov_rows]
    derivados = int(store.conn.execute(
        "SELECT COUNT(*) FROM run_observations WHERE run_id = ? AND tool_run_id IS NULL "
        "AND (entity_key = ? OR entity_key LIKE ? ESCAPE '\\')", (run_id, key, pad),
    ).fetchone()[0])
    if derivados:
        provenance.append({
            "id": None, "step": "derivação (normalize/annotate)", "tool": "asm",
            "tool_version": None, "status": "derive", "duration_ms": None, "obs": derivados,
        })

    # nomes que apontam para cá, com a medição de cada host (link pro dossiê)
    chaves = []
    for rotulo in row["nomes"]:
        try:
            chaves.append(host_key(rotulo))
        except Exception:
            chaves.append("")
    facts_por_host: dict[str, dict[str, str]] = {}
    chaves_validas = [c for c in chaves if c]
    if chaves_validas:
        qs = ",".join("?" * len(chaves_validas))
        for r in store.conn.execute(
            f"SELECT entity_key, attribute, value FROM run_observations "
            f"WHERE run_id = ? AND attribute IN ('dns_status', 'http_status', 'provider') "
            f"AND entity_key IN ({qs})", (run_id, *chaves_validas),
        ):
            facts_por_host.setdefault(r["entity_key"], {})[r["attribute"]] = r["value"]
    nomes_com_fatos = [
        {"key": k, "label": rot, **facts_por_host.get(k, {})}
        for k, rot in zip(chaves, row["nomes"])
    ]

    return jsonify({
        "entity": {
            "label": entity["label"], "entity_key": key,
            "exclusion_reason": entity["exclusion_reason"],
        },
        "run": {"id": run_id},
        "ip": row,
        "cobertura_bloco": cobertura_bloco,
        "nomes": nomes_com_fatos,
        "historico": historico,
        "provenance": provenance,
    })


# ---------------------------------------------------------------- mudanças (tela 5)

def _valor_rodada(store: Store, run_id: int, attr: str) -> str:
    row = store.conn.execute(
        "SELECT value FROM run_observations WHERE run_id = ? AND attribute = ? LIMIT 1",
        (run_id, attr),
    ).fetchone()
    return row["value"] if row else ""


def _comparabilidade(store: Store, de: int, para: int) -> list[dict[str, Any]]:
    """O que DIFERE entre duas rodadas — para a tela não passar diff de rodadas
    incomparáveis por "o que mudou no ambiente" (D4: política é parte da
    identidade da rodada; escopo é snapshot por rodada)."""
    def meta(run_id: int) -> dict[str, str]:
        row = store.conn.execute(
            "SELECT r.tier_max, r.config_hash, r.scope_hash, s.name AS scope_name "
            "FROM runs r JOIN scopes s ON s.id = r.scope_id WHERE r.id = ?",
            (run_id,),
        ).fetchone()
        if row is None:
            base = {"scope": "?", "tier": "?", "config": "?", "scope_hash": "?",
                    "vantage": "?", "portas": "?"}
        else:
            base = {
                "scope": row["scope_name"] or "", "tier": str(row["tier_max"]),
                "config": (row["config_hash"] or "")[:12],
                "scope_hash": (row["scope_hash"] or "")[:12],
                "vantage": _valor_rodada(store, run_id, "vantage"),
                "portas": _valor_rodada(store, run_id, "nmap_sweep_catalog"),
            }
        return base

    a, b = meta(de), meta(para)
    rotulos = [
        ("scope", "escopo"), ("scope_hash", "snapshot de escopo"), ("tier", "tier"),
        ("config", "config (hash)"), ("vantage", "vantage"),
        ("portas", "política de portas"),
    ]
    out = []
    for campo, rotulo in rotulos:
        if a[campo] != b[campo]:
            out.append({"campo": rotulo, "de": a[campo] or "—", "para": b[campo] or "—"})
    return out


# cache do digest por IDENTIDADE do banco (mtime + tamanho): rodada é
# append-only, mas qualquer escrita (annotate, close) invalida — o cache
# nunca serve dado velho. Um par por vez: o analista compara um par.
_DIGEST_CACHE: dict[tuple, dict] = {}


def _digest_cached(store, de: int, para: int) -> dict:
    import os
    row = store.conn.execute("PRAGMA database_list").fetchone()
    path = row[2] if row else ""
    try:
        st = os.stat(path)
        chave = (de, para, st.st_mtime_ns, st.st_size)
    except OSError:
        chave = (de, para, 0, 0)
    d = _DIGEST_CACHE.get(chave)
    if d is None:
        d = digest_par(store.conn, de, para)
        _DIGEST_CACHE.clear()
        _DIGEST_CACHE[chave] = d
    return d


def _resumo_pratica(d: dict) -> dict:
    """Veredito + contagens para o bloco principal; as LISTAS completas ficam
    no endpoint paginado `/api/diff/classe` (a resposta principal não carrega
    dezenas de milhares de linhas que a UI só mostra paginadas)."""
    def sem(lista: dict) -> dict:
        return {**lista, "itens": []}
    out = dict(d)
    out["superficie_nova"] = sem(d["superficie_nova"])
    out["superficie_perdida"] = {
        "virou": sem(d["superficie_perdida"]["virou"]),
        "nao_redescoberto": sem(d["superficie_perdida"]["nao_redescoberto"]),
    }
    out["rotacao"] = {**d["rotacao"], "itens": []}
    out["postura"] = sem(d["postura"])
    out["tls"] = {"trocados": sem(d["tls"]["trocados"]),
                  "vencendo": sem(d["tls"]["vencendo"])}
    out["stack"] = sem(d["stack"])
    out["medida"] = {**d["medida"], "itens": []}
    return out


_CLASSES_DIGEST = {
    "nova": lambda d: (d["superficie_nova"]["total"], d["superficie_nova"]["itens"], {}),
    "perdida-virou": lambda d: (d["superficie_perdida"]["virou"]["total"],
                                d["superficie_perdida"]["virou"]["itens"], {}),
    "perdida-nrd": lambda d: (d["superficie_perdida"]["nao_redescoberto"]["total"],
                              d["superficie_perdida"]["nao_redescoberto"]["itens"], {}),
    "rotacao": lambda d: (d["rotacao"]["total"], d["rotacao"]["itens"],
                          {"mesmo_provedor": d["rotacao"]["mesmo_provedor"],
                           "provedor_trocado": d["rotacao"]["provedor_trocado"]}),
    "postura": lambda d: (d["postura"]["total"], d["postura"]["itens"], {}),
    "tls-trocados": lambda d: (d["tls"]["trocados"]["total"], d["tls"]["trocados"]["itens"], {}),
    "tls-vencendo": lambda d: (d["tls"]["vencendo"]["total"], d["tls"]["vencendo"]["itens"], {}),
    "stack": lambda d: (d["stack"]["total"], d["stack"]["itens"], {}),
    "medida": lambda d: (d["medida"]["novos_vivos"], d["medida"]["itens"],
                         {"kinds": d["medida"]["kinds"]}),
}


@api.get("/diff/classe")
def diff_classe() -> Any:
    """Lista PAGINADA de uma classe do digest (painel da tela 5).

    O analista precisa conseguir ver TUDO que mudou: contagem completa +
    páginas de `por_pagina` itens. `classe` fora do catálogo é 404 honesto.
    """
    store = _store()
    de = request.args.get("de", type=int)
    para = request.args.get("para", type=int)
    if de is None or para is None:
        abort(404, description="informe de e para")
    for rid in (de, para):
        if not store.conn.execute("SELECT 1 FROM runs WHERE id = ?", (rid,)).fetchone():
            abort(404, description=f"rodada inexistente: {rid}")
    classe = request.args.get("classe", "nova")
    if classe not in _CLASSES_DIGEST:
        abort(404, description=f"classe desconhecida: {classe}")
    pagina = max(1, int(request.args.get("pagina", 1)))
    por_pagina = min(max(int(request.args.get("por_pagina", 50)), 1), 200)
    total, itens, extra = _CLASSES_DIGEST[classe](_digest_cached(store, de, para))
    ini = (pagina - 1) * por_pagina
    return jsonify({
        "de": de, "para": para, "classe": classe,
        "total": total, "pagina": pagina, "por_pagina": por_pagina,
        "itens": itens[ini:ini + por_pagina], "extras": extra,
    })


@api.get("/diff")
def diff_rodadas() -> Any:
    """Mudanças N vs M — view da MESMA lógica do `asm diff` (invariante 10);
    atributos comparados por CONJUNTO (invariante 9 — nunca valor-a-valor).

    Listas vêm truncadas com total (diff de rodadas grandes tem milhares de
    linhas); `por_tipo`/`por_atributo` dão a forma do diff mesmo assim.
    """
    store = _store()
    completas = [
        int(r["id"]) for r in store.conn.execute(
            "SELECT id FROM runs WHERE status IN ('done', 'done_with_errors') ORDER BY id DESC"
        )
    ]
    de = request.args.get("de", type=int)
    para = request.args.get("para", type=int)
    if de is None or para is None:
        if len(completas) >= 2:
            de, para = completas[1], completas[0]  # mais antiga → mais nova
        elif completas:
            de = para = completas[0]
        else:
            abort(404, description="sem rodadas medidas para comparar")
    for rid in (de, para):
        if not store.conn.execute("SELECT 1 FROM runs WHERE id = ?", (rid,)).fetchone():
            abort(404, description=f"rodada inexistente: {rid}")

    d = diff_runs(store, de, para)
    pratica = _resumo_pratica(_digest_cached(store, de, para))

    por_tipo: dict[str, dict[str, int]] = {}
    for nome, deltas in (
        ("novos", d.added_entities),
        ("desaparecidos", d.removed_entities),
        ("alterados", d.changed),
    ):
        for delta in deltas:
            tipo = getattr(delta, "entity_type", "?")
            por_tipo.setdefault(tipo, {}).setdefault(nome, 0)
            por_tipo[tipo][nome] += 1
    por_atributo: dict[str, int] = {}
    for c in d.changed:
        por_atributo[c.attribute] = por_atributo.get(c.attribute, 0) + 1
    top_attr = sorted(por_atributo.items(), key=lambda kv: (-kv[1], kv[0]))[:15]

    # A amostra sai por PRIORIDADE DE TIPO, não pela ordem do SQL: num diff
    # grande as primeiras linhas seriam todas `endpoint` (a camada mais
    # volumosa) e os hosts/IPs — o que o analista investiga — ficariam atrás
    # do corte. A ordenação é da view; `asm.diff` continua com a semântica
    # de conjunto (invariante 9) intacta.
    prioridade_tipo = {
        "host": 0, "ip": 1, "service": 2, "domain": 3, "endpoint": 4, "ip_network": 5,
    }

    def ordena_por_relevancia(deltas: list) -> list:
        return sorted(
            deltas,
            key=lambda x: (prioridade_tipo.get(x.entity_type, 9), x.label),
        )

    def amostra(deltas: list, n: int = 80) -> dict[str, Any]:
        ordenados = ordena_por_relevancia(deltas)
        return {"total": len(ordenados), "itens": [x.as_dict() for x in ordenados[:n]]}

    return jsonify({
        "de": de, "para": para, "same_run": d.same_run,
        "counts": d.counts,
        "comparabilidade": _comparabilidade(store, de, para),
        "por_tipo": por_tipo,
        "por_atributo": [{"atributo": a, "n": n} for a, n in top_attr],
        "novos": amostra(d.added_entities),
        "desaparecidos": amostra(d.removed_entities),
        "alterados": amostra(d.changed, n=80),
        "observacoes": {"de": d.observations_from, "para": d.observations_to},
        "pratica": pratica,
    })


# ---------------------------------------------------------------- histórico global (Entrega 3, D88)

_HISTORICO_TIPOS = ("host", "ip", "service", "endpoint")
# Mesmos conjuntos do carry-over: status HTTP que prova caminho vivo/morto.
_HISTORICO_HTTP_VIVO = {"200", "201", "204", "301", "302", "307", "308",
                        "401", "403", "405", "429", "500", "502", "503"}
_HISTORICO_HTTP_MORTO = {"404", "410"}


def _historico_itens(store: Store) -> tuple[list[dict[str, Any]], int | None]:
    """Tudo que já foi medido, uma linha por entidade (D88, Entrega 3).

    Âncora: `run_observations` de rodadas medidas (`done`/`done_with_errors`) —
    nunca `entities.last_seen_run` (estado derivado/mutável, §6.21). O estado é
    derivado da ÚLTIMA MEDIÇÃO do tipo (dns_status/ptr/state/http_status);
    entidade sem medição do tipo vai para `nunca_medido`/`sem_medicao` —
    nunca "limpo" por omissão. `na_ultima_rodada` e `carryover` dizem se a
    entidade apareceu (e se foi re-medida por memória) na rodada mais recente.
    """
    rodadas = {
        int(r["id"]): r["started_at"]
        for r in store.conn.execute(
            "SELECT id, started_at FROM runs "
            "WHERE status IN ('done', 'done_with_errors') ORDER BY id")
    }
    if not rodadas:
        return [], None
    ultima = max(rodadas)
    marc = ",".join("?" * len(rodadas))
    ids = list(rodadas)

    base: dict[str, dict[str, Any]] = {}
    for r in store.conn.execute(
        "SELECT e.entity_key AS key, e.label AS label, e.entity_type AS tipo, "
        "       MIN(o.run_id) AS primeira, MAX(o.run_id) AS ultima "
        "FROM run_observations o JOIN entities e ON e.entity_key = o.entity_key "
        f"WHERE o.run_id IN ({marc}) AND e.entity_type IN "
        "('host', 'ip', 'service', 'endpoint') GROUP BY e.entity_key",
        ids,
    ):
        base[r["key"]] = {"key": r["key"], "label": r["label"], "tipo": r["tipo"],
                          "primeira_rodada": r["primeira"], "ultima_rodada": r["ultima"]}

    def _ultimas(attr: str) -> dict[str, tuple[int, str]]:
        out: dict[str, tuple[int, str]] = {}
        for r in store.conn.execute(
            "SELECT o.entity_key AS key, o.run_id AS rid, o.value AS v "
            f"FROM run_observations o WHERE o.run_id IN ({marc}) AND o.attribute = ? "
            "ORDER BY o.run_id", (*ids, attr)):
            out[r["key"]] = (r["rid"], r["v"])
        return out

    dns = _ultimas("dns_status")
    ptr = _ultimas("ptr")
    estado_svc = _ultimas("state")
    tentativa = _ultimas("nmap_identify_attempt")
    http = _ultimas("http_status")
    carry = {r[0] for r in store.conn.execute(
        "SELECT DISTINCT entity_key FROM run_observations "
        "WHERE run_id = ? AND attribute = 'source' AND value LIKE 'carryover:%'",
        (ultima,))}

    def _medicao(ult: tuple[int, str] | None) -> tuple[int | None, str | None, str | None]:
        if not ult:
            return None, None, None
        return ult[0], rodadas.get(ult[0]), ult[1]

    itens: list[dict[str, Any]] = []
    for key, item in base.items():
        tipo, estado = item["tipo"], "sem_medicao"
        med_run, med_em, med_valor = None, None, None
        if tipo == "host":
            if key in dns:
                med_run, med_em, med_valor = _medicao(dns[key])
                estado = "resolvendo" if med_valor == "NOERROR" else "nao_resolvendo"
            else:
                estado = "nunca_medido"
        elif tipo == "ip":
            if key in ptr:
                med_run, med_em, med_valor = _medicao(ptr[key])
                estado = "com_reverso"
            else:
                estado = "sem_reverso"
        elif tipo == "service":
            aberta = key in estado_svc and estado_svc[key][1] == "open"
            if aberta and (key not in tentativa or tentativa[key][0] <= estado_svc[key][0]):
                med_run, med_em, med_valor = _medicao(estado_svc[key])
                estado = "aberta"
            elif key in tentativa:
                med_run, med_em, med_valor = _medicao(tentativa[key])
                estado = "fechada" if aberta else "tentada_sem_abertura"
            else:
                estado = "sem_medicao"
        elif tipo == "endpoint":
            if key in http:
                med_run, med_em, med_valor = _medicao(http[key])
                estado = ("respondendo" if med_valor in _HISTORICO_HTTP_VIVO
                          else "morta" if med_valor in _HISTORICO_HTTP_MORTO
                          else "outro_status")
            else:
                estado = "sem_medicao"
        itens.append({
            **item, "estado": estado,
            "ultima_medicao_rodada": med_run, "ultima_medicao_em": med_em,
            "ultima_medicao_valor": med_valor,
            "na_ultima_rodada": item["ultima_rodada"] == ultima,
            "carryover": key in carry,
        })
    return itens, ultima


@api.get("/historico")
def historico() -> Any:
    """Consolidado global (D88, Entrega 3): tudo que já foi medido, por tipo
    e estado, com a última medição — não depende de uma única rodada."""
    store = _store()
    itens, ultima = _historico_itens(store)
    if ultima is None:
        return jsonify({"ultima_rodada": None, "total": 0, "page": 1, "pages": 1,
                        "size": 50, "itens": [], "resumo": {"por_tipo": {}, "por_estado": {}}})
    resumo = {
        "por_tipo": {t: sum(1 for i in itens if i["tipo"] == t) for t in _HISTORICO_TIPOS},
        "por_estado": {e: sum(1 for i in itens if i["estado"] == e)
                       for e in sorted({i["estado"] for i in itens})},
    }
    q = (request.args.get("q") or "").strip().lower()
    tipo = request.args.get("tipo") or ""
    estado = request.args.get("estado") or ""
    if q:
        itens = [i for i in itens if q in i["label"].lower()]
    if tipo in _HISTORICO_TIPOS:
        itens = [i for i in itens if i["tipo"] == tipo]
    if estado:
        itens = [i for i in itens if i["estado"] == estado]
    sort = request.args.get("sort") or "label"
    reverse = request.args.get("dir") == "desc"
    if sort == "ultima_medicao":
        itens.sort(key=lambda i: (i["ultima_medicao_rodada"] or -1, i["label"]),
                   reverse=reverse)
    elif sort == "primeira_rodada":
        itens.sort(key=lambda i: (i["primeira_rodada"], i["label"]), reverse=reverse)
    else:
        itens.sort(key=lambda i: i["label"], reverse=reverse)
    try:
        page = max(1, int(request.args.get("page", 1)))
        size = min(200, max(10, int(request.args.get("size", 50))))
    except ValueError:
        abort(400, description="page/size devem ser inteiros")
    total = len(itens)
    pages = max(1, (total + size - 1) // size)
    page = min(page, pages)
    return jsonify({
        "ultima_rodada": ultima, "total": total, "page": page, "pages": pages,
        "size": size, "itens": itens[(page - 1) * size: page * size],
        "resumo": resumo,
    })


# ---------------------------------------------------------------- dossiê

def _secao(attr: str) -> str:
    if attr in _DNS_ATTRS:
        return "dns"
    if attr.startswith("tls_"):
        return "tls"
    if attr.startswith("http_") or attr in ("tech", "tech_whatweb", "tech_by", "cdn"):
        return "http"
    if attr.startswith("fingerprint_"):
        return "fingerprint"
    if attr.startswith("ua_gate"):
        return "ua_gate"
    if attr.startswith("known_"):
        return "known"
    if attr.startswith("published_") or attr.startswith("declared_"):
        return "declared"
    if attr in _PROVIDER_ATTRS:
        return "provider"
    if attr == "source":
        return "fontes"
    if attr == "flag":
        return "flags"
    return "outros"


@api.get("/host/<path:key>")
def host_dossie(key: str) -> Any:
    store = _store()
    run_id = _resolve_run(store)
    entity = store.conn.execute(
        "SELECT * FROM entities WHERE entity_key = ?", (key,)
    ).fetchone()
    if entity is None:
        abort(404, description=f"entidade desconhecida: {key}")

    fatos: dict[str, dict[str, list[str]]] = {}
    for r in store.conn.execute(
        "SELECT attribute, value FROM run_observations "
        "WHERE run_id = ? AND entity_key = ? ORDER BY attribute, value",
        (run_id, key),
    ):
        fatos.setdefault(_secao(r["attribute"]), {}).setdefault(
            r["attribute"], []
        ).append(r["value"])

    historico = [
        dict(r) for r in store.conn.execute(
            "SELECT attribute, value, valid_from_run, valid_to_run, times_seen "
            "FROM attribute_history WHERE entity_key = ? "
            "ORDER BY attribute, valid_from_run",
            (key,),
        )
    ]

    prov_rows = list(store.conn.execute(
        "SELECT tr.id, tr.step, tr.tool, tr.tool_version, tr.status, tr.duration_ms, "
        "       COUNT(*) AS obs "
        "FROM run_observations o JOIN tool_runs tr ON tr.id = o.tool_run_id "
        "WHERE o.run_id = ? AND o.entity_key = ? GROUP BY tr.id ORDER BY tr.id",
        (run_id, key),
    ))
    provenance = [dict(r) for r in prov_rows]
    derivados = int(store.conn.execute(
        "SELECT COUNT(*) FROM run_observations "
        "WHERE run_id = ? AND entity_key = ? AND tool_run_id IS NULL",
        (run_id, key),
    ).fetchone()[0])
    if derivados:
        provenance.append({
            "id": None, "step": "derivação (normalize/annotate)", "tool": "asm",
            "tool_version": None, "status": "derive", "duration_ms": None, "obs": derivados,
        })

    # endpoints deste host (chave `endpoint:<host>[:porta]<caminho>` — D85)
    esc = _like_escape(entity["label"])
    padroes = (f"endpoint:{esc}/%", f"endpoint:{esc}:%")
    total_ep = int(store.conn.execute(
        "SELECT COUNT(DISTINCT entity_key) FROM entities "
        "WHERE entity_key LIKE ? ESCAPE '\\' OR entity_key LIKE ? ESCAPE '\\'",
        padroes,
    ).fetchone()[0])
    ep_fatos: dict[str, dict[str, Any]] = {}
    for r in store.conn.execute(
        "SELECT o.entity_key, e.label, o.attribute, o.value "
        "FROM run_observations o JOIN entities e ON e.entity_key = o.entity_key "
        "WHERE o.run_id = ? AND o.attribute IN ('endpoint_kind', 'http_status', 'http_url') "
        "AND (o.entity_key LIKE ? ESCAPE '\\' OR o.entity_key LIKE ? ESCAPE '\\') "
        "ORDER BY o.entity_key LIMIT 400",
        (run_id, *padroes),
    ):
        item = ep_fatos.setdefault(r["entity_key"], {"key": r["entity_key"], "label": r["label"]})
        item[r["attribute"]] = r["value"]

    # serviços nas IPs deste host (tier 2; vazio enquanto não houver varredura)
    ips = (fatos.get("dns", {}).get("a", []) + fatos.get("dns", {}).get("aaaa", []))
    servis: list[dict[str, Any]] = []
    if ips:
        conditions = " OR ".join(["o.entity_key LIKE ? ESCAPE '\\'"] * len(ips))
        params: list[Any] = [run_id] + [f"service:{_like_escape(ip)}:%" for ip in ips]
        for r in store.conn.execute(
            f"SELECT o.entity_key, e.label, o.attribute, o.value "
            f"FROM run_observations o JOIN entities e ON e.entity_key = o.entity_key "
            f"WHERE o.run_id = ? AND e.entity_type = 'service' AND ({conditions}) "
            f"AND o.attribute IN ('state', 'service', 'product', 'version', 'reason') "
            f"LIMIT 400",
            tuple(params),
        ):
            servis_item = next((s for s in servis if s["key"] == r["entity_key"]), None)
            if servis_item is None:
                servis_item = {"key": r["entity_key"], "label": r["label"], "facts": {}}
                servis.append(servis_item)
            servis_item["facts"][r["attribute"]] = r["value"]
        for s in servis:
            try:
                porta = int(s["key"].split(":")[2].split("/")[0])
                s["porta"] = porta
                s["sensivel"] = sensitive_label(porta) or ""
            except (IndexError, ValueError):
                s["porta"] = None
                s["sensivel"] = ""

    return jsonify({
        "run": _run_meta(store, run_id),
        "entity": dict(entity),
        "sections": [
            {"id": sid, "label": rotulo, "facts": fatos.get(sid, {})}
            for sid, rotulo in SECTION_ORDER if fatos.get(sid)
        ],
        "endpoints": {"total": total_ep, "itens": list(ep_fatos.values())[:100]},
        "servicos": {"total": len(servis), "itens": servis},
        "historico": historico,
        "provenance": provenance,
    })
