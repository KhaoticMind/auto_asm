"""API JSON do app web: as MESMAS queries do relatório, somente-leitura (D87).

Cada número devolvido aqui é reconferível por SQL (invariante 10) — a tela é
view do banco, nunca uma segunda fonte de verdade. Nada aqui escreve: a
conexão é aberta com ``mode=ro`` (``asm.webapp.open_readonly``).
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from flask import Blueprint, abort, current_app, g, jsonify, request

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

    # ---- alertas (o que o analista precisa ver primeiro)
    alertas: list[dict[str, Any]] = []

    internos = [r["label"] for r in store.conn.execute(
        "SELECT DISTINCT e.label FROM run_observations o "
        "JOIN entities e ON e.entity_key = o.entity_key "
        "WHERE o.run_id = ? AND e.entity_type = 'host' AND e.exclusion_reason IS NULL "
        "AND ((o.attribute = 'flag' AND o.value = 'internal_ip') OR o.attribute = 'internal_ip') "
        "ORDER BY e.label",
        (run_id,),
    )]
    if internos:
        alertas.append({
            "tipo": "ip_interno_exposto",
            "severidade": "alta",
            "titulo": "IP interno exposto em DNS público",
            "contagem": len(internos),
            "exemplos": internos[:8],
            "sql": "attribute IN ('internal_ip') OU flag='internal_ip' na rodada",
        })

    vencidos = certs.get("expired") or []
    if vencidos:
        alertas.append({
            "tipo": "cert_vencido",
            "severidade": "alta",
            "titulo": "Certificados TLS vencidos",
            "contagem": len(vencidos),
            "exemplos": [f"{lab} (venceu há {-d} d)" for lab, _na, d, _iss in vencidos[:8]],
            "sql": "tls_not_after derivado na hora (invariante 15)",
        })
    proximos = (certs.get("expiring") or {}).get(30) or []
    if proximos:
        alertas.append({
            "tipo": "cert_vencendo_30d",
            "severidade": "alta",
            "titulo": "Certificados TLS vencendo em até 30 dias",
            "contagem": len(proximos),
            "exemplos": [f"{lab} ({d} d)" for lab, _na, d, _iss in proximos[:8]],
            "sql": "tls_not_after derivado na hora (invariante 15)",
        })
    medio = (certs.get("expiring") or {}).get(90) or []
    if medio:
        alertas.append({
            "tipo": "cert_vencendo_90d",
            "severidade": "media",
            "titulo": "Certificados TLS vencendo em até 90 dias",
            "contagem": len(medio),
            "exemplos": [f"{lab} ({d} d)" for lab, _na, d, _iss in medio[:8]],
            "sql": "tls_not_after derivado na hora (invariante 15)",
        })

    # portas sensíveis em serviços da rodada (tier 2; vazio hoje, correto)
    servis = list(store.conn.execute(
        "SELECT DISTINCT e.entity_key, e.label FROM entities e "
        "JOIN run_observations o ON o.entity_key = e.entity_key "
        "WHERE o.run_id = ? AND e.entity_type = 'service' AND e.exclusion_reason IS NULL",
        (run_id,),
    ))
    sensiveis: list[str] = []
    for s in servis:
        partes = s["entity_key"].split(":")
        try:
            porta = int(partes[2].split("/")[0])
        except (IndexError, ValueError):
            continue
        rotulo = sensitive_label(porta)
        if rotulo:
            sensiveis.append(f"{s['label']} ({rotulo})")
    if sensiveis:
        alertas.append({
            "tipo": "porta_sensivel",
            "severidade": "alta",
            "titulo": "Porta sensível aberta em serviço do escopo",
            "contagem": len(sensiveis),
            "exemplos": sensiveis[:8],
            "sql": "asm/ports.py SENSITIVE_PORTS sobre entidades service",
        })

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

    # postura DNSSEC das zonas (fato de postura, D79)
    dnssec = [
        f"{r['label']}={r['v']}" for r in store.conn.execute(
            "SELECT e.label, o.value AS v FROM run_observations o "
            "JOIN entities e ON e.entity_key = o.entity_key "
            "WHERE o.run_id = ? AND o.attribute = 'dnssec_status' AND e.entity_type = 'domain'",
            (run_id,),
        )
    ]
    if dnssec:
        alertas.append({
            "tipo": "dnssec",
            "severidade": "info",
            "titulo": "Postura DNSSEC das zonas",
            "contagem": len(dnssec),
            "exemplos": dnssec[:8],
            "sql": "dnssec_status por domínio (D79)",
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


@api.get("/hosts")
def hosts() -> Any:
    store = _store()
    run_id = _resolve_run(store)
    q = (request.args.get("q") or "").strip().lower()
    status = request.args.get("status") or ""
    provider = request.args.get("provider") or ""
    flag = request.args.get("flag") or ""
    sort = request.args.get("sort") or "label"
    reverse = request.args.get("dir") == "desc"
    try:
        page = max(1, int(request.args.get("page", 1)))
        size = min(200, max(10, int(request.args.get("size", 50))))
    except ValueError:
        abort(400, description="page/size devem ser inteiros")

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
        row = {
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
        }
        itens.append(row)

    chaves = {
        "label": lambda h: h["label"],
        "status": lambda h: h["dns_status"],
        "provider": lambda h: h["provider"],
        "first_seen": lambda h: h["first_seen_run"],
    }
    keyfn = chaves.get(sort, chaves["label"])
    itens.sort(key=keyfn, reverse=reverse)

    total = len(itens)
    pages = max(1, (total + size - 1) // size)
    page = min(page, pages)
    fatia = itens[(page - 1) * size: page * size]
    return jsonify({
        "run": run_id, "total": total, "page": page, "pages": pages, "size": size,
        "itens": fatia,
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
