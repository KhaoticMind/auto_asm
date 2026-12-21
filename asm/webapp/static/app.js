"use strict";
/* auto_asm · app web do analista — view SOMENTE-LEITURA do banco (D87).
   Sem build e sem CDN em runtime: a única biblioteca é o Chart.js
   vendorizado (opcional — sem ele, a distribuição vira barras CSS). */

const $ = (sel, raiz = document) => raiz.querySelector(sel);
const $$ = (sel, raiz = document) => Array.from(raiz.querySelectorAll(sel));

const estado = {
  tab: "overview",
  run: null,
  rodadas: [],   // lista de /rounds (status por rodada — base do aviso de parcial)
  overview: null,
  filters: { dns_status: [], provider: [], flag: [] },
  hosts: { q: "", status: "", provider: "", flag: "", sort: "label", dir: "asc", page: 1, size: 50, total: 0, pages: 1 },
  achados: [],
  achadosCarregados: false,
  sev: "",
  ips: { q: "", nome: "", porta: "", interno: "", medido: "", sort: "ip", dir: "asc",
         page: 1, size: 50, total: 0, pages: 1, carregado: false },
  mud: { de: null, para: null, dados: null, carregado: false },
  historico: { q: "", tipo: "", estado: "", sort: "label", dir: "asc", page: 1, size: 50, total: 0, pages: 1, carregado: false },
  host: "",          // deep link do dossiê aberto (#/…?host=…)
  ip: "",            // deep link do dossiê de IP (#/…?ip=…)
  chartProv: null,
  debounce: null,
  debounceIps: null,
  ultimoFoco: null,
};

/* ---------------------------------------------------------------- deep links
   A URL é o estado compartilhável: `#/TAB?run&q&status&provider&flag&sort&dir
   &page&sev&host`. Trocar de filtro/aba/dossiê reescreve a URL (replaceState —
   sem poluir histórico); colar um link restaura tudo (hashchange). */

const ROTAS = ["overview", "hosts", "ips", "achados", "mudancas", "historico"];

function lerHash() {
  const bruto = location.hash.replace(/^#\/?/, "");
  const [tab, qs] = bruto.split("?");
  const p = new URLSearchParams(qs || "");
  estado.tab = ROTAS.includes(tab) ? tab : "overview";
  const run = parseInt(p.get("run") || "", 10);
  if (run) estado.run = run;
  const h = estado.hosts;
  h.q = p.get("q") || "";
  h.status = p.get("status") || "";
  h.provider = p.get("provider") || "";
  h.flag = p.get("flag") || "";
  h.sort = p.get("sort") || "label";
  h.dir = p.get("dir") === "desc" ? "desc" : "asc";
  h.page = Math.max(1, parseInt(p.get("page") || "1", 10) || 1);
  const r = estado.ips;
  r.q = p.get("ipq") || "";
  r.nome = p.get("ipnome") || "";
  r.porta = p.get("ipporta") || "";
  r.interno = p.get("ipinterno") || "";
  r.medido = p.get("ipmedido") || "";
  r.sort = p.get("ipsort") || "ip";
  r.dir = p.get("ipsdir") === "desc" ? "desc" : "asc";
  r.page = Math.max(1, parseInt(p.get("ippage") || "1", 10) || 1);
  const de = parseInt(p.get("de") || "", 10);
  if (de) estado.mud.de = de;
  const para = parseInt(p.get("para") || "", 10);
  if (para) estado.mud.para = para;
  const hist = estado.historico;
  hist.q = p.get("hq") || "";
  hist.tipo = p.get("htipo") || "";
  hist.estado = p.get("hestado") || "";
  hist.sort = p.get("hsort") || "label";
  hist.dir = p.get("hsdir") === "desc" ? "desc" : "asc";
  hist.page = Math.max(1, parseInt(p.get("hpage") || "1", 10) || 1);
  estado.sev = p.get("sev") || "";
  estado.host = p.get("host") || "";
  estado.ip = p.get("ip") || "";
}

function paramsDaRota() {
  const p = new URLSearchParams();
  if (estado.run) p.set("run", estado.run);
  if (estado.tab === "hosts") {
    const h = estado.hosts;
    if (h.q) p.set("q", h.q);
    if (h.status) p.set("status", h.status);
    if (h.provider) p.set("provider", h.provider);
    if (h.flag) p.set("flag", h.flag);
    if (h.sort !== "label") p.set("sort", h.sort);
    if (h.dir !== "asc") p.set("dir", h.dir);
    if (h.page > 1) p.set("page", h.page);
  }
  if (estado.tab === "ips") {
    const r = estado.ips;
    if (r.q) p.set("ipq", r.q);
    if (r.nome) p.set("ipnome", r.nome);
    if (r.porta) p.set("ipporta", r.porta);
    if (r.interno) p.set("ipinterno", r.interno);
    if (r.medido) p.set("ipmedido", r.medido);
    if (r.sort !== "ip") p.set("ipsort", r.sort);
    if (r.dir !== "asc") p.set("ipsdir", r.dir);
    if (r.page > 1) p.set("ippage", r.page);
  }
  if (estado.tab === "achados" && estado.sev) p.set("sev", estado.sev);
  if (estado.tab === "mudancas") {
    if (estado.mud.de) p.set("de", estado.mud.de);
    if (estado.mud.para) p.set("para", estado.mud.para);
  }
  if (estado.tab === "historico") {
    const hist = estado.historico;
    if (hist.q) p.set("hq", hist.q);
    if (hist.tipo) p.set("htipo", hist.tipo);
    if (hist.estado) p.set("hestado", hist.estado);
    if (hist.sort !== "label") p.set("hsort", hist.sort);
    if (hist.dir !== "asc") p.set("hsdir", hist.dir);
    if (hist.page > 1) p.set("hpage", hist.page);
  }
  if (estado.host) p.set("host", estado.host);
  if (estado.ip) p.set("ip", estado.ip);
  return p;
}

function escreverHash() {
  const qs = paramsDaRota().toString();
  const novo = `#/${estado.tab}${qs ? "?" + qs : ""}`;
  if (location.hash === novo) return;
  history.replaceState(null, "", novo);  // replaceState não dispara hashchange
}

function aplicarRotaUI() {
  $$(".tabs button").forEach((b) => {
    const ativa = b.dataset.tab === estado.tab;
    b.classList.toggle("active", ativa);
    b.setAttribute("aria-selected", String(ativa));
  });
  $("#tab-overview").hidden = estado.tab !== "overview";
  $("#tab-hosts").hidden = estado.tab !== "hosts";
  $("#tab-ips").hidden = estado.tab !== "ips";
  $("#tab-achados").hidden = estado.tab !== "achados";
  $("#tab-mudancas").hidden = estado.tab !== "mudancas";
  $("#tab-historico").hidden = estado.tab !== "historico";
  $("#hist-q").value = estado.historico.q;
  $("#hist-tipo").value = estado.historico.tipo;
  $("#hist-estado").value = estado.historico.estado;
  $("#q").value = estado.hosts.q;
  $("#f-status").value = estado.hosts.status;
  $("#f-provider").value = estado.hosts.provider;
  $("#f-flag").value = estado.hosts.flag;
  $("#ips-q").value = estado.ips.q;
  $("#ips-nome").value = estado.ips.nome;
  $("#ips-porta").value = estado.ips.porta;
  $("#ips-interno").value = estado.ips.interno;
  $("#ips-medido").value = estado.ips.medido;
  if (estado.mud.de) $("#diff-de").value = String(estado.mud.de);
  if (estado.mud.para) $("#diff-para").value = String(estado.mud.para);
  renderChipsSev();
}

/* ---------------------------------------------------------------- helpers */

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => (
    { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]
  ));
}

function fmtNum(n) { return Number(n ?? 0).toLocaleString("pt-BR"); }

function fmtDur(ms) {
  if (ms == null) return "—";
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}min ${String(s % 60).padStart(2, "0")}s`;
  return `${Math.floor(m / 60)}h ${String(m % 60).padStart(2, "0")}min`;
}

function fmtData(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleDateString("pt-BR") + " " + d.toLocaleTimeString("pt-BR", { hour: "2-digit", minute: "2-digit" });
}

function badge(cls, texto, title) {
  return `<span class="badge ${cls}"${title ? ` title="${esc(title)}"` : ""}>${esc(texto)}</span>`;
}

const DNS_CLS = { NOERROR: "b-ok", SERVFAIL: "b-danger", NODATA: "b-warn", NXDOMAIN: "b-muted" };
function dnsBadge(st) { return st ? badge(DNS_CLS[st] || "b-muted", st) : badge("b-muted", "—"); }

const ETAPA_CLS = {
  ok: "b-ok", done_with_errors: "b-warn", stalled: "b-danger", error: "b-danger",
  timeout: "b-danger", denied: "b-warn", running: "b-info", planned: "b-muted", skipped: "b-muted",
};
function etapaBadge(st) { return badge(ETAPA_CLS[st] || "b-muted", st || "—", st === "ok" ? "" : "status da etapa"); }

const VEREDITO_CLS = { ok: "b-ok", suspeita: "b-warn", colapsada: "b-danger", "não julgada": "b-muted" };

async function apiGet(caminho) {
  const r = await fetch("/api" + caminho);
  if (!r.ok) {
    let msg = `HTTP ${r.status}`;
    try { const j = await r.json(); msg = j.description || j.error || msg; } catch { /* corpo não-JSON */ }
    throw new Error(msg);
  }
  return r.json();
}

function banner(msg) {
  const b = $("#banner");
  if (!msg) { b.hidden = true; b.textContent = ""; return; }
  b.textContent = msg;
  b.hidden = false;
}

/* Status de rodada em pt-BR: o seletor e o aviso de medição parcial não podem
   deixar o status cru ("interrupted") falar por si. E rodada parcial SEM aviso
   é falso negativo silencioso: "0 achados ✓" numa rodada interrompida lê-se
   como ambiente limpo (critério 1 do AGENTS). */
const ROT_STATUS = {
  done: "concluída",
  done_with_errors: "concluída com erros",
  interrupted: "interrompida",
  planned: "planejada",
  running: "em andamento",
  failed: "falhou",
};
const rotStatus = (s) => ROT_STATUS[s] || s;
const EH_COMPLETA = (s) => s === "done" || s === "done_with_errors";

function statusDaRodada(id) {
  const r = estado.rodadas.find((x) => x.id === id);
  return r ? r.status : "";
}

/* Aviso quando a rodada selecionada não é uma medição completa. */
function avisoRodadaParcial() {
  const st = statusDaRodada(estado.run);
  if (EH_COMPLETA(st)) { banner(null); return; }
  let msg;
  if (st === "running") {
    msg = `rodada #${estado.run} em andamento: os números abaixo são PARCIAIS — a medição ainda está em curso.`;
  } else if (st === "planned") {
    msg = `rodada #${estado.run} planejada, nunca executada: não há medição — o que aparece é artefato do plano.`;
  } else {
    const etapa = ((estado.overview || {}).etapas || [])
      .find((e) => e.status === "interrupted" || e.status === "failed");
    const onde = etapa ? ` na etapa '${etapa.step}'` : "";
    msg = `rodada #${estado.run} ${rotStatus(st)}${onde}: medição PARCIAL — os números abaixo não `
        + `representam a superfície de ataque e não servem de base para comparação.`;
  }
  banner(msg);
}

function coresCss() {
  const cs = getComputedStyle(document.documentElement);
  const v = (nome, fallback) => (cs.getPropertyValue(nome) || fallback).trim() || fallback;
  return {
    texto: v("--text", "#e3eaf3"), suave: v("--muted", "#8296ad"),
    grade: v("--border-soft", "#16202d"), accent: v("--accent", "#2dd4a7"),
    accent2: v("--accent-2", "#38bdf8"), painel: v("--panel", "#111926"),
  };
}

/* ---------------------------------------------------------------- rótulos de atributo */

const ROT_ATRIB = {
  a: "registro A", aaaa: "registro AAAA", cname: "CNAME", ns: "NS", mx: "MX",
  txt: "TXT", soa: "SOA", caa: "CAA", dns_status: "status DNS", parent_domain: "domínio-mãe",
  http_status: "status HTTP", http_scheme: "esquema", http_server: "servidor",
  http_title: "título", http_url: "URL", http_port: "porta", http_content_type: "content-type",
  cdn: "CDN", cdn_type: "tipo de CDN", tech: "tecnologia", tech_whatweb: "tecnologia (whatweb)",
  tech_by: "motor do fingerprint", tls_issuer_cn: "emissor (CN)", tls_issuer_org: "emissor (org)",
  tls_subject_cn: "sujeito (CN)", tls_not_after: "válido até", tls_not_before: "válido desde",
  tls_san: "SANs do certificado", tls_version: "versão TLS", tls_wildcard: "certificado wildcard",
  tls_port: "porta medida", tls_cipher: "cipher", tls_sni: "SNI",
  provider: "provedor", provider_method: "método da classificação", provider_detail: "detalhe",
  provider_all: "provedores (todos)", asn: "ASN", asn_org: "organização (ASN)", asn_country: "país (ASN)",
  source: "fonte da descoberta", flag: "flag", ua_gate_verdict: "veredito do gate de identidade",
  ua_gate_detail: "detalhe do gate", endpoint_kind: "tipo de endpoint", endpoint_kind_evidence: "evidência do tipo",
  state: "estado da porta", service: "serviço", product: "produto", version: "versão", reason: "motivo",
  known_present: "presente (confirmado)", known_bloqueado: "bloqueado (401/403)",
  known_indeterminado: "indeterminado", http_header: "headers (allowlist)",
};
function rotAttr(a) {
  if (ROT_ATRIB[a]) return ROT_ATRIB[a];
  if (a.startsWith("fingerprint_")) return a.slice("fingerprint_".length).replace(/_/g, " ");
  if (a.startsWith("published_")) return a.slice("published_".length).replace(/_/g, " ");
  if (a.startsWith("known_")) return a.slice("known_".length).replace(/_/g, " ");
  return a.replace(/_/g, " ");
}
const ATRIB_CHIPS = new Set([
  "a", "aaaa", "cname", "ns", "mx", "txt", "source", "flag", "tech", "tech_whatweb",
  "tls_san", "http_header", "fingerprint_evidence", "provider_all",
]);
function valHtml(attr, vals) {
  const chips = ATRIB_CHIPS.has(attr) || (Array.isArray(vals) && vals.length > 1);
  const lista = Array.isArray(vals) ? vals : [vals];
  if (!chips) return `<span class="v">${esc(lista.join(", "))}</span>`;
  return lista.map((v) => `<span class="v">${esc(v)}</span>`).join("");
}

/* ---------------------------------------------------------------- meta da rodada */

function renderMeta(run) {
  const meta = run.meta || {};
  const partes = [];
  if (meta.vantage) partes.push(badge("b-info", `vantage: ${meta.vantage}`));
  if (run.scope_name) partes.push(badge("b-muted", `escopo: ${run.scope_name}`));
  if (run.tier_max != null) partes.push(badge("b-muted", `tier ≤ ${run.tier_max}`));
  if (meta.measurement_verdict) {
    partes.push(badge(VEREDITO_CLS[meta.measurement_verdict] || "b-muted", `medição: ${meta.measurement_verdict}`));
  }
  if (meta.dns_health) partes.push(badge(meta.dns_health === "ok" ? "b-ok" : "b-danger", `DNS: ${meta.dns_health}`));
  if (run.authorization_ref) partes.push(badge("b-muted", "ROE", run.authorization_ref));
  partes.push(badge("b-muted", fmtData(run.started_at), run.finished_at ? `fim: ${fmtData(run.finished_at)}` : ""));
  $("#run-meta").innerHTML = partes.join("");
}

/* ---------------------------------------------------------------- visão geral */

function card(num, lbl, sub, accent) {
  return `<div class="card${accent ? " accent" : ""}"><div class="num">${num}</div><div class="lbl">${esc(lbl)}</div>${sub ? `<div class="sub">${esc(sub)}</div>` : ""}</div>`;
}

function renderCards(c, run) {
  $("#cards").innerHTML = [
    card(fmtNum(c.hosts), "hosts ativos", "limpos (exclusões marcadas no banco)"),
    card(fmtNum(c.resolvidos), "resolvidos", `de ${fmtNum(c.hosts)} hosts · A/AAAA/CNAME`),
    card(fmtNum(c.ips), "endereços IP", "camada ip: do banco"),
    card(fmtNum(c.endpoints), "endpoints (caminhos)", "camada endpoint: do banco", true),
    card(fmtNum(c.certificados), "certificados TLS", "medidos via tlsx"),
    card(fmtNum(c.servicos), "serviços", c.servicos ? "varredura de portas (tier 2)" : "sem varredura nesta rodada", false),
    card(fmtNum(c.dominios), "domínios", ""),
    card(fmtNum(c.observacoes), "observações", `na rodada #${run.id}`),
  ].join("");
}

function renderAlertas(alertas) {
  const el = $("#alertas");
  if (!alertas.length) {
    el.innerHTML = `<div class="vazio">nenhum alerta para esta rodada ✓</div>`;
    return;
  }
  el.innerHTML = alertas.map((a) => `
    <div class="alerta ${esc(a.severidade)}">
      <div style="flex:1;min-width:0">
        <div class="titulo">${esc(a.titulo)}</div>
        ${a.exemplos && a.exemplos.length ? `<div class="exemplos">${a.exemplos.map((e) => `<code>${esc(e)}</code>`).join("")}</div>` : ""}
        ${a.sql ? `<div class="sql">reconferível: ${esc(a.sql)}</div>` : ""}
      </div>
      <div class="qtd">${fmtNum(a.contagem)}</div>
    </div>`).join("");
}

function renderProvedores(prov) {
  const el = $("#provedores");
  if (!prov.length) {
    el.innerHTML = `<div class="vazio">sem classificação de provedor nesta rodada</div>`;
    return;
  }
  if (window.Chart) {
    if (estado.chartProv) { estado.chartProv.destroy(); estado.chartProv = null; }
    const altura = Math.max(150, prov.length * 26 + 30);
    el.innerHTML = `<div style="position:relative;height:${altura}px"><canvas id="chart-prov" aria-label="Distribuição por provedor" role="img"></canvas></div>`;
    const c = coresCss();
    estado.chartProv = new window.Chart($("#chart-prov"), {
      type: "bar",  // hook de depuração: window.__chartProv
      data: {
        labels: prov.map((p) => p.provedor),
        datasets: [{
          data: prov.map((p) => p.hosts),
          backgroundColor: c.accent,
          hoverBackgroundColor: c.accent2,
          borderRadius: 3,
          barThickness: 14,
        }],
      },
      options: {
        indexAxis: "y",
        responsive: true,
        maintainAspectRatio: false,
        animation: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? false : { duration: 400 },
        plugins: {
          legend: { display: false },
          tooltip: {
            callbacks: {
              label: (item) => ` ${fmtNum(item.parsed.x)} host(s)`,
            },
          },
        },
        scales: {
          x: {
            grid: { color: c.grade },
            ticks: { color: c.suave, precision: 0 },
            title: { display: true, text: "hosts", color: c.suave },
          },
          y: {
            grid: { display: false },
            ticks: { color: c.texto, font: { size: 11 } },
          },
        },
      },
    });
    window.__chartProv = estado.chartProv;
  } else {
    const max = prov.reduce((m, p) => Math.max(m, p.hosts), 0);
    el.innerHTML = prov.map((p) => `
      <div class="prov-linha">
        <span class="nome" title="${esc(p.provedor)}">${esc(p.provedor)}</span>
        <span class="barra"><span class="fill" style="width:${Math.round((p.hosts / max) * 100)}%"></span></span>
        <span class="n">${fmtNum(p.hosts)}</span>
      </div>`).join("");
  }
}

function renderDnsStatus(dns) {
  const el = $("#dns-status");
  const entradas = Object.entries(dns || {});
  el.innerHTML = entradas.length
    ? entradas.map(([st, n]) => `<span title="${esc(st)}">${dnsBadge(st)} <strong>${fmtNum(n)}</strong></span>`).join(" ")
    : `<span class="vazio">sem medição de DNS nesta rodada</span>`;
}

const ROT_COBERTURA = {
  discovery_close_pendentes: "fechamento de descoberta pendente",
  discovery_close_rounds: "rodadas de fechamento (limite)",
  endpoint_seeds_not_attempted: "apps de crawl não iniciadas",
  endpoint_seeds_not_measured: "sementes não medidas",
  published_sitemap_failed: "sitemaps falhos",
  published_sitemap_skipped: "sitemaps pulados",
  wayback_hosts_truncated: "hosts wayback truncados",
  dns_inconclusive_ratio: "razão de DNS inconclusivo",
};

function renderCobertura(cob) {
  const el = $("#cobertura");
  const entradas = Object.entries(cob || {});
  el.innerHTML = entradas.length
    ? entradas.map(([k, v]) => `<span class="mini-badge" title="${esc(k)}">${esc(ROT_COBERTURA[k] || k)}: <strong>${esc(String(v))}</strong></span>`).join("")
    : `<span class="vazio">sem contadores de cobertura registrados</span>`;
}

function renderEtapas(etapas) {
  const tb = $("#etapas tbody");
  tb.innerHTML = etapas.map((t) => `
    <tr${t.error ? ` title="${esc(t.error)}"` : ""}>
      <td class="host">${esc(t.step)}${t.invocations > 1 ? ` <span class="dim">(${t.invocations} inv.)</span>` : ""}</td>
      <td class="dim">${esc(t.tool)}${t.tool_version ? ` ${esc(t.tool_version)}` : ""}</td>
      <td>${etapaBadge(t.status)}</td>
      <td>${fmtNum(t.input_count)}</td>
      <td>${fmtNum(t.stdout_lines)}</td>
      <td>${fmtDur(t.duration_ms)}</td>
    </tr>`).join("") || `<tr><td colspan="6" class="vazio">nenhuma etapa registrada</td></tr>`;
}

async function loadOverview() {
  $("#cards").innerHTML = `<div class="carregando">carregando visão geral</div>`;
  const data = await apiGet(`/overview?run=${estado.run}`);
  estado.overview = data;
  renderMeta(data.run);
  renderCards(data.counts, data.run);
  renderAlertas(data.alertas);
  renderProvedores(data.provedores);
  renderDnsStatus(data.dns_status);
  renderCobertura(data.cobertura);
  renderEtapas(data.etapas);
}

/* ---------------------------------------------------------------- ativos */

function fillOptions(sel, itens, rotuloVazio, prefixo) {
  const el = $(sel);
  const valor = el.value;
  el.innerHTML = `<option value="">${rotuloVazio}</option>` +
    itens.map((i) => `<option value="${esc(i.v)}">${esc(i.v)} (${fmtNum(i.n)})</option>`).join("");
  el.value = valor;
  if (prefixo) el.value = prefixo;
}

async function loadFilters() {
  const f = await apiGet(`/filters?run=${estado.run}`);
  estado.filters = f;
  fillOptions("#f-status", f.dns_status, "status DNS: todos");
  fillOptions("#f-provider", f.provider, "provedor: todos");
  fillOptions("#f-flag", f.flag, "flag: nenhuma");
  $("#f-status").value = estado.hosts.status;
  $("#f-provider").value = estado.hosts.provider;
  $("#f-flag").value = estado.hosts.flag;
}

function tlsCell(h) {
  if (h.tls_days == null) return `<span class="dim">—</span>`;
  const cls = h.tls_days < 0 ? "b-danger" : h.tls_days <= 30 ? "b-warn" : "b-muted";
  const rotulo = h.tls_days < 0 ? `venceu há ${-h.tls_days}d` : `${h.tls_days}d`;
  return `<span class="badge ${cls}" title="${esc(h.tls_not_after)}">${rotulo}</span>`;
}

function flagMini(f) {
  const cls = f === "internal_ip" ? "danger" : (f === "ua_restricted" || f === "http_falhou" || f === "tls_falhou") ? "warn" : "";
  return `<span class="mini-badge ${cls}">${esc(f)}</span>`;
}

function renderHosts(data) {
  // O estado é a fonte do guard de paginação: sem sincronizar aqui, o clique
  // em "próxima" compara 1 < 1 e morre em silêncio (bug medido pelo operador).
  estado.hosts.total = data.total;
  estado.hosts.pages = data.pages;
  estado.hosts.page = data.page;
  const tb = $("#tabela-hosts tbody");
  if (!data.itens.length) {
    tb.innerHTML = `<tr><td colspan="8" class="vazio">nenhum host com esses filtros</td></tr>`;
  } else {
    tb.innerHTML = data.itens.map((h) => `
      <tr data-key="${esc(h.key)}" tabindex="0" role="button" aria-label="Abrir dossiê de ${esc(h.label)}">
        <td><span class="host">${esc(h.label)}</span>${h.http_title ? `<br><span class="dim">${esc(String(h.http_title).slice(0, 60))}</span>` : ""}</td>
        <td>${dnsBadge(h.dns_status)}</td>
        <td class="mono">${h.a.length ? esc(h.a.join(", ")) : `<span class="dim">${h.cname.length ? "→ " + esc(h.cname.join(", ")) : "—"}</span>`}</td>
        <td class="opcional">${esc(h.provider || "—")}${h.asn_org ? `<br><span class="dim">${esc(h.asn_org)}</span>` : ""}</td>
        <td><div class="flags-cell">${(h.flags || []).map(flagMini).join("")}</div></td>
        <td class="opcional">${h.http_status ? `<span class="mono">${esc(h.http_status)}</span>` : `<span class="dim">—</span>`}${h.ua_gate_verdict && h.ua_gate_verdict !== "negado_para_todos" ? `<br><span class="dim">${esc(h.ua_gate_verdict)}</span>` : ""}</td>
        <td class="opcional">${tlsCell(h)}</td>
        <td class="dim opcional" title="primeira vista: rodada ${h.first_seen_run} · última: rodada ${h.last_seen_run}">#${h.first_seen_run}</td>
      </tr>`).join("");
  }
  $("#hosts-count").textContent = `${fmtNum(data.total)} host(s) · rodada #${data.run}`;
  $("#page-info").textContent = `página ${data.page} de ${data.pages}`;
  $("#page-prev").disabled = data.page <= 1;
  $("#page-next").disabled = data.page >= data.pages;
  $$("#tabela-hosts th.sortable").forEach((th) => {
    th.classList.toggle("sorted-asc", th.dataset.sort === estado.hosts.sort && estado.hosts.dir === "asc");
    th.classList.toggle("sorted-desc", th.dataset.sort === estado.hosts.sort && estado.hosts.dir === "desc");
  });
}

async function loadHosts() {
  const h = estado.hosts;
  const params = new URLSearchParams({
    run: estado.run, q: h.q, status: h.status, provider: h.provider, flag: h.flag,
    sort: h.sort, dir: h.dir, page: h.page, size: h.size,
  });
  $("#tabela-hosts tbody").innerHTML = `<tr><td colspan="8" class="carregando">carregando ativos</td></tr>`;
  const data = await apiGet(`/hosts?${params}`);
  renderHosts(data);
}

/* ---------------------------------------------------------------- roteamento de entidades
   Um `entity_key` nem sempre tem dossiê: host: abre o dossiê de host; ip: e
   service:<ip>:… abrem o dossiê de IP; domain/endpoint/ip_network ainda não
   têm (fica como texto — nunca um link que 404). */

function abrirEntidade(entity) {
  if (!entity) return;
  if (entity.startsWith("host:")) { openDossier(entity); return; }
  if (entity.startsWith("ip:")) { openIpDossier(entity); return; }
  if (entity.startsWith("service:")) {
    // service:<ip>:<porta>/<proto> → dossiê do IP (rsplit no último dois-pontos:
    // IPv6 tem colons no endereço, a porta é sempre o último segmento)
    const resto = entity.slice("service:".length);
    const idx = resto.lastIndexOf(":");
    if (idx > 0) openIpDossier(`ip:${resto.slice(0, idx)}`);
    return;
  }
}

function bindAbrirEntidades(raiz) {
  $$(".link-alvo[data-entity]", raiz).forEach((b) =>
    b.addEventListener("click", (ev) => { ev.stopPropagation(); abrirEntidade(b.dataset.entity); }));
}

function linkEntidade(entity, label) {
  if (entity.startsWith("host:") || entity.startsWith("ip:") || entity.startsWith("service:")) {
    return `<button type="button" class="link-alvo" data-entity="${esc(entity)}" title="abrir dossiê">${esc(label)}</button>`;
  }
  return esc(label);
}

/* ---------------------------------------------------------------- ips (tela 7) */

function renderIps(data) {
  // igual aos hosts: o estado é a fonte do guard de paginação (§6.34)
  estado.ips.total = data.total;
  estado.ips.pages = data.pages;
  estado.ips.page = data.page;
  const tb = $("#tabela-ips tbody");
  if (!data.itens.length) {
    tb.innerHTML = `<tr><td colspan="6" class="vazio">nenhum IP com esses filtros</td></tr>`;
  } else {
    tb.innerHTML = data.itens.map((r) => `
      <tr data-key="${esc(r.key)}" tabindex="0" role="button" aria-label="Abrir dossiê de IP ${esc(r.ip)}">
        <td><span class="host mono">${esc(r.ip)}</span>${r.ptr ? `<br><span class="dim">${esc(r.ptr)}${r.ptr_promovido ? " (promovido)" : ""}</span>` : ""}</td>
        <td>${r.nomes_total
          ? `${r.nomes_total} nome(s)${r.nomes.length ? `<br><span class="dim">${esc(r.nomes.slice(0, 2).join(", "))}${r.nomes_total > 2 ? "…" : ""}</span>` : ""}`
          : `<span class="dim">sem nome</span>`}</td>
        <td class="mono">${r.portas_abertas.length ? esc(r.portas_abertas.join(", ")) : `<span class="dim">—</span>`}${r.portas_indeterminadas ? `<br><span class="dim" title="filtrado ≠ fechado: o perímetro derruba SYN">${r.portas_indeterminadas} indeterminada(s)</span>` : ""}</td>
        <td>${r.servicos.length
          ? `<div class="flags-cell">${r.servicos.map((s) => `<span class="mini-badge" title="${esc([s.state, s.service, s.product, s.version].filter(Boolean).join(" · "))}">${esc(s.porta)}${s.service ? " " + esc(s.service) : ""}${s.product ? " " + esc(s.product) : ""}</span>`).join("")}</div>`
          : `<span class="dim">—</span>`}</td>
        <td>${r.interno ? badge("b-danger", "interno") : `<span class="dim">público</span>`}</td>
        <td>${r.medido === true
          ? `<span class="mini-badge">varrido</span> <span class="mono dim">${esc(r.bloco)}</span>`
          : r.medido === false
            ? `<span class="dim">não varrido</span>`
            : `<span class="dim">—</span>`}</td>
      </tr>`).join("");
  }
  $("#ips-count").textContent = `${fmtNum(data.total)} IP(s) · rodada #${data.run}`;
  const cov = data.cobertura || {};
  $("#ips-cobertura").textContent = cov.enderecos
    ? `espaço declarado: ${fmtNum(cov.enderecos)} endereço(s) (${(cov.faixas || []).join(", ")}) · blocos varridos: ${cov.blocos_sweep} · IPs com fato: ${fmtNum(cov.ips_com_fato)} · com porta aberta: ${cov.com_porta_aberta} · com PTR: ${cov.com_ptr}`
    : `IPs com fato nesta rodada: ${fmtNum(cov.ips_com_fato)} · com porta aberta: ${cov.com_porta_aberta} · com PTR: ${cov.com_ptr}`;
  $("#ips-page-info").textContent = `página ${data.page} de ${data.pages}`;
  $("#ips-page-prev").disabled = data.page <= 1;
  $("#ips-page-next").disabled = data.page >= data.pages;
  $$("#tabela-ips th.sortable").forEach((th) => {
    th.classList.toggle("sorted-asc", th.dataset.sort === estado.ips.sort && estado.ips.dir === "asc");
    th.classList.toggle("sorted-desc", th.dataset.sort === estado.ips.sort && estado.ips.dir === "desc");
  });
}

async function loadIps() {
  const r = estado.ips;
  const params = new URLSearchParams({
    run: estado.run, q: r.q, nome: r.nome, porta: r.porta, interno: r.interno,
    medido: r.medido, sort: r.sort, dir: r.dir, page: r.page, size: r.size,
  });
  $("#tabela-ips tbody").innerHTML = `<tr><td colspan="6" class="carregando">carregando IPs</td></tr>`;
  const data = await apiGet(`/ips?${params}`);
  estado.ips.carregado = true;
  renderIps(data);
}

/* ---------------------------------------------------------------- dossiê (drawer) */

function secaoHtml(sec) {
  const linhas = Object.entries(sec.facts).map(([attr, vals]) => `
    <dt>${esc(rotAttr(attr))}</dt>
    <dd class="${ATRIB_CHIPS.has(attr) ? "chips" : ""}">${valHtml(attr, vals)}</dd>`).join("");
  return `<div class="secao"><h3>${esc(sec.label)}</h3><dl class="fatos">${linhas}</dl></div>`;
}

function renderDossie(d) {
  const e = d.entity;
  $("#drawer-title").textContent = e.label;
  const badges = [dnsBadge((d.sections.find((s) => s.id === "dns")?.facts.dns_status || [])[0])];
  const provedor = d.sections.find((s) => s.id === "provider")?.facts.provider?.[0];
  if (provedor) badges.push(badge("b-accent", provedor));
  (d.sections.find((s) => s.id === "flags")?.facts.flag || []).forEach((f) => badges.push(flagMini(f)));
  if (e.exclusion_reason) badges.push(badge("b-danger", `excluído: ${e.exclusion_reason}`));
  badges.push(badge("b-muted", `rodada #${d.run.id}`));

  const endpoints = d.endpoints.itens.map((ep) => `
    <tr>
      <td class="host">${esc(ep.label || ep.key)}</td>
      <td>${ep.endpoint_kind ? `<span class="mini-badge">${esc(ep.endpoint_kind)}</span>` : "—"}</td>
      <td class="mono">${esc(ep.http_status || "—")}</td>
    </tr>`).join("");

  const servicos = d.servicos.itens.map((s) => `
    <div class="prov-card">
      <span class="step mono">${esc(s.key)}</span>
      ${s.sensivel ? badge("b-danger", s.sensivel) : ""}
      <span class="dim">${Object.entries(s.facts).map(([k, v]) => `${esc(rotAttr(k))}: ${esc(v)}`).join(" · ")}</span>
      <span class="n"></span>
    </div>`).join("");

  const historico = d.historico.slice(0, 60).map((h) => `
    <div class="linha-timeline">
      <span class="attr">${esc(rotAttr(h.attribute))}</span>
      <span class="val">${esc(h.value)}</span>
      <span class="quando">${h.valid_to_run == null ? "vigente" : `#${h.valid_from_run}..#${h.valid_to_run}`} · ${h.times_seen}×</span>
    </div>`).join("");

  const provenance = d.provenance.map((p) => `
    <div class="prov-card">
      <span class="step">${esc(p.step)}</span>
      <span class="dim">${esc(p.tool || "")}${p.tool_version ? ` ${esc(p.tool_version)}` : ""}</span>
      ${etapaBadge(p.status)}
      <span class="n">${fmtNum(p.obs)} fato(s)</span>
    </div>`).join("");

  $("#drawer-body").innerHTML = `
    <div class="dossie-badges">${badges.join("")}</div>
    <div class="dossie-key">${esc(e.entity_key)}</div>
    ${d.sections.map(secaoHtml).join("") || `<div class="vazio">nenhum fato medido nesta rodada para esta entidade</div>`}
    ${d.endpoints.total ? `
      <div class="secao"><h3>Endpoints (${fmtNum(d.endpoints.total)})</h3>
        <div class="table-wrap"><table class="tabela compacta">
          <thead><tr><th>caminho</th><th>tipo</th><th>HTTP</th></tr></thead>
          <tbody>${endpoints}</tbody>
        </table></div>
        ${d.endpoints.total > d.endpoints.itens.length ? `<div class="dim">exibindo ${d.endpoints.itens.length} de ${fmtNum(d.endpoints.total)}</div>` : ""}
      </div>` : ""}
    ${d.servicos.total ? `<div class="secao"><h3>Serviços nas IPs deste host</h3>${servicos}</div>` : ""}
    ${historico ? `
      <div class="secao"><h3>Histórico (SCD2 — vigência por valor)</h3>${historico}
        ${d.historico.length > 60 ? `<div class="dim">exibindo 60 de ${d.historico.length} spans</div>` : ""}
      </div>` : ""}
    ${provenance ? `
      <div class="secao"><h3>Proveniência (quem mediu o quê nesta rodada)</h3>${provenance}</div>` : ""}
    <div class="dica-sql">
      Todo número acima é reconferível por SQL — invariante 10 do projeto:<br>
      <code>asm show ${esc(e.label)}</code> · <code>asm sql "SELECT attribute, value FROM run_observations WHERE run_id = ${d.run.id} AND entity_key = '${esc(e.entity_key)}'"</code>
    </div>`;
}

async function openDossier(key, silent) {
  const drawer = $("#drawer"), backdrop = $("#backdrop");
  if (!silent) {
    estado.host = key;
    estado.ip = "";
    escreverHash();
  }
  estado.ultimoFoco = document.activeElement;
  $("#drawer-body").innerHTML = `<div class="carregando">carregando dossiê</div>`;
  $("#drawer-title").textContent = key;
  drawer.hidden = false; backdrop.hidden = false;
  requestAnimationFrame(() => { drawer.classList.add("show"); backdrop.classList.add("show"); });
  $("#drawer-close").focus();
  try {
    const d = await apiGet(`/host/${encodeURIComponent(key)}?run=${estado.run}`);
    renderDossie(d);
  } catch (e) {
    $("#drawer-body").innerHTML = `<div class="banner">falha ao carregar: ${esc(e.message)}</div>`;
  }
}

async function openIpDossier(key, silent) {
  const drawer = $("#drawer"), backdrop = $("#backdrop");
  if (!silent) {
    estado.ip = key;
    estado.host = "";
    escreverHash();
  }
  estado.ultimoFoco = document.activeElement;
  $("#drawer-body").innerHTML = `<div class="carregando">carregando dossiê de IP</div>`;
  $("#drawer-title").textContent = key;
  drawer.hidden = false; backdrop.hidden = false;
  requestAnimationFrame(() => { drawer.classList.add("show"); backdrop.classList.add("show"); });
  $("#drawer-close").focus();
  try {
    const d = await apiGet(`/ip/${encodeURIComponent(key)}?run=${estado.run}`);
    renderIpDossie(d);
  } catch (e) {
    $("#drawer-body").innerHTML = `<div class="banner">falha ao carregar: ${esc(e.message)}</div>`;
  }
}

function renderIpDossie(d) {
  const ip = d.ip;
  $("#drawer-title").textContent = ip.ip;
  const badges = [badge("b-muted", `rodada #${d.run.id}`)];
  if (ip.interno) badges.push(badge("b-danger", "IP interno (não roteável)"));
  if (ip.ptr_promovido) badges.push(badge("b-accent", "PTR promovido"));
  if (ip.portas_abertas.length) badges.push(badge("b-warn", `${ip.portas_abertas.length} porta(s) aberta(s)`));
  if (ip.medido === true) badges.push(badge("b-info", `bloco varrido`));
  else if (ip.medido === false) badges.push(badge("b-muted", "bloco não varrido"));

  const identificacao = `
    <div class="secao"><h3>Identificação</h3>
      <dl class="fatos">
        <dt>IP</dt><dd class="mono">${esc(ip.ip)}</dd>
        <dt>família</dt><dd>${esc(ip.family || "—")}</dd>
        <dt>interno</dt><dd>${ip.interno ? "sim (não roteável — topologia vazando)" : "não"}</dd>
      </dl>
    </div>`;

  const reverso = (ip.ptr || ip.ptr_veredito) ? `
    <div class="secao"><h3>DNS reverso (PTR)</h3>
      <dl class="fatos">
        ${ip.ptr ? `<dt>PTR</dt><dd class="mono">${esc(ip.ptr)}</dd>` : ""}
        ${ip.ptr_veredito ? `<dt>veredito ida-e-volta</dt><dd>${esc(ip.ptr_veredito)}</dd>` : ""}
        ${ip.ptr_promovido ? `<dt>promovido</dt><dd>sim (política de promoção — D72)</dd>` : ""}
      </dl>
    </div>` : "";

  const portas = `
    <div class="secao"><h3>Portas e varredura</h3>
      <dl class="fatos">
        <dt>abertas</dt><dd class="chips">${ip.portas_abertas.length
          ? ip.portas_abertas.map((p) => `<span class="mini-badge">${esc(p)}</span>`).join("")
          : `<span class="dim">nenhuma registrada — se o bloco foi varrido é fato; senão, não foi medido</span>`}</dd>
        <dt>indeterminadas</dt><dd>${ip.portas_indeterminadas
          ? `${ip.portas_indeterminadas} porta(s) filtrada(s) — <strong>filtrado ≠ fechado</strong> (a rajada própria derruba SYN no perímetro)`
          : "—"}</dd>
        <dt>bloco</dt><dd class="mono">${esc(ip.bloco || "—")} ${ip.medido === true ? "(varrido)" : ip.medido === false ? "(não varrido)" : ""}</dd>
        ${Object.keys(d.cobertura_bloco).length
          ? `<dt>cobertura do bloco</dt><dd class="mono">${esc(Object.entries(d.cobertura_bloco).map(([k, v]) => `${rotAttr(k)}=${v}`).join(" · "))}</dd>`
          : ""}
      </dl>
    </div>`;

  const nomes = d.nomes.length ? `
    <div class="secao"><h3>Nomes que apontam para cá (${d.nomes.length})</h3>
      <div class="table-wrap"><table class="tabela compacta">
        <thead><tr><th>nome</th><th>DNS</th><th>HTTP</th><th>provedor</th></tr></thead>
        <tbody>${d.nomes.map((n) => `
          <tr>
            <td>${linkEntidade(n.key, n.label)}</td>
            <td>${n.dns_status ? dnsBadge(n.dns_status) : "—"}</td>
            <td class="mono">${esc(n.http_status || "—")}</td>
            <td>${esc(n.provider || "—")}</td>
          </tr>`).join("")}</tbody>
      </table></div>
    </div>` : "";

  const servis = ip.servicos.length ? `
    <div class="secao"><h3>Serviços medidos nas portas</h3>
      ${ip.servicos.map((s) => `
        <div class="prov-card">
          <span class="step mono">${esc(s.porta)}/${esc(s.proto || "tcp")}</span>
          <span class="dim">${esc([s.state && `state=${s.state}`, s.service && `service=${s.service}`, s.product && `product=${s.product}`, s.version && `version=${s.version}`, s.reason && `reason=${s.reason}`].filter(Boolean).join(" · "))}</span>
          <span class="n"></span>
        </div>`).join("")}
    </div>` : "";

  const historico = d.historico.length ? `
    <div class="secao"><h3>Histórico (SCD2 — vigência por valor)</h3>
      ${d.historico.slice(0, 40).map((h) => `
        <div class="linha-timeline">
          <span class="attr">${esc(rotAttr(h.attribute))}</span>
          <span class="val">${esc(h.value)}</span>
          <span class="quando">${h.valid_to_run == null ? "vigente" : `#${h.valid_from_run}..#${h.valid_to_run}`} · ${h.times_seen}×</span>
        </div>`).join("")}
      ${d.historico.length > 40 ? `<div class="dim">exibindo 40 de ${d.historico.length} spans</div>` : ""}
    </div>` : "";

  const provenance = d.provenance.length ? `
    <div class="secao"><h3>Proveniência (quem mediu o quê nesta rodada)</h3>
      ${d.provenance.map((p) => `
        <div class="prov-card">
          <span class="step">${esc(p.step)}</span>
          <span class="dim">${esc(p.tool || "")}${p.tool_version ? ` ${esc(p.tool_version)}` : ""}</span>
          ${etapaBadge(p.status)}
          <span class="n">${fmtNum(p.obs)} fato(s)</span>
        </div>`).join("")}
    </div>` : "";

  $("#drawer-body").innerHTML = `
    <div class="dossie-badges">${badges.join("")}</div>
    <div class="dossie-key">${esc(d.entity.entity_key)}</div>
    ${identificacao}${reverso}${portas}${nomes}${servis}${historico}${provenance}
    <div class="dica-sql">
      Todo número acima é reconferível por SQL — invariante 10 do projeto:<br>
      <code>asm sql "SELECT attribute, value FROM run_observations WHERE run_id = ${d.run.id} AND (entity_key = '${esc(d.entity.entity_key)}' OR entity_key LIKE 'service:${esc(ip.ip)}:%')"</code>
    </div>`;
  bindAbrirEntidades($("#drawer-body"));
}

function closeDossier(silent) {
  const drawer = $("#drawer"), backdrop = $("#backdrop");
  if (!silent) {
    estado.host = "";
    estado.ip = "";
    escreverHash();
  }
  drawer.classList.remove("show"); backdrop.classList.remove("show");
  setTimeout(() => { drawer.hidden = true; backdrop.hidden = true; }, 220);
  if (estado.ultimoFoco && estado.ultimoFoco.focus) estado.ultimoFoco.focus();
}

/* ---------------------------------------------------------------- achados */

const SEV_ROT = { alta: "alta", media: "média", info: "info" };
const SEV_CLS = { alta: "b-danger", media: "b-warn", info: "b-info" };

function renderChipsSev() {
  $$("#sev-chips .chip").forEach((b) => {
    b.classList.toggle("active", (b.dataset.sev || "") === estado.sev);
  });
}

function renderAchados() {
  const el = $("#achados-lista");
  const visiveis = estado.achados.filter(
    (a) => a.total > 0 && (!estado.sev || a.severidade === estado.sev)
  );
  const totalItens = visiveis.reduce((s, a) => s + a.total, 0);
  $("#achados-count").textContent =
    `${visiveis.length} tipo(s) de achado · ${fmtNum(totalItens)} item(ns) · rodada #${estado.run}`;
  if (!visiveis.length) {
    const st = statusDaRodada(estado.run);
    el.innerHTML = !EH_COMPLETA(st)
      ? `<div class="vazio">rodada ${esc(rotStatus(st))}: medição PARCIAL — a ausência de achados aqui NÃO é "ambiente limpo"</div>`
      : `<div class="vazio">nenhum achado com esses filtros para esta rodada ✓</div>`;
    return;
  }
  el.innerHTML = visiveis.map((a) => `
    <div class="achado ${esc(a.severidade)}">
      <button type="button" class="achado-head" aria-expanded="false">
        <span class="ponto" aria-hidden="true"></span>
        <span class="achado-titulo">${esc(a.titulo)}</span>
        ${badge(SEV_CLS[a.severidade] || "b-muted", SEV_ROT[a.severidade] || a.severidade)}
        <span class="achado-total">${fmtNum(a.total)}</span>
        <span class="seta" aria-hidden="true">▾</span>
      </button>
      <div class="achado-corpo" hidden>
        <p class="resumo">${esc(a.resumo)}</p>
        <div class="table-wrap"><table class="tabela compacta">
          <thead><tr><th>alvo</th><th>evidência</th></tr></thead>
          <tbody>${a.itens.map((it) => `
            <tr>
              <td><button type="button" class="link-alvo" data-key="${esc(it.entity_key)}" title="Abrir dossiê">${esc(it.label)}</button></td>
              <td>${esc(it.detalhe)}</td>
            </tr>`).join("")}</tbody>
        </table></div>
        ${a.total > a.itens.length ? `<div class="dim">exibindo ${a.itens.length} de ${fmtNum(a.total)}</div>` : ""}
        <div class="sql-achado">reconferir por SQL: <code>${esc(a.sql)}</code></div>
      </div>
    </div>`).join("");

  $$(".achado-head", el).forEach((h) => h.addEventListener("click", () => {
    const corpo = h.nextElementSibling;
    const aberto = !corpo.hidden;
    corpo.hidden = aberto;
    h.setAttribute("aria-expanded", String(!aberto));
  }));
  $$(".link-alvo", el).forEach((b) =>
    b.addEventListener("click", () => abrirEntidade(b.dataset.key)));
}

async function loadAchados() {
  $("#achados-lista").innerHTML = `<div class="carregando">carregando achados</div>`;
  const data = await apiGet(`/findings?run=${estado.run}`);
  estado.achados = data.achados || [];
  estado.achadosCarregados = true;
  renderAchados();
}

/* ---------------------------------------------------------------- mudanças (tela 5)
   View da mesma lógica do `asm diff` (invariante 10); o par é selecionável e a
   tela AVISA quando o par não é comparável (D4: política/escopo são parte da
   identidade da rodada — sem o aviso, o diff mede a medição, não o ambiente). */

function rotuloRodada(r) {
  return `#${r.id} · ${rotStatus(r.status)}${r.observations ? ` · ${fmtNum(r.observations)} obs` : ""}`;
}

async function loadMudancas() {
  const selDe = $("#diff-de"), selPara = $("#diff-para");
  if (selDe.options.length === 0 && estado.rodadas.length) {
    const opts = estado.rodadas.map((r) => `<option value="${r.id}">${esc(rotuloRodada(r))}</option>`).join("");
    selDe.innerHTML = opts;
    selPara.innerHTML = opts;
  }
  if (!estado.mud.de || !estado.mud.para) {
    // default: as duas rodadas COMPLETAS mais recentes (mais antiga → mais nova)
    const completas = estado.rodadas.filter((r) => EH_COMPLETA(r.status) && r.observations > 0);
    estado.mud.para = estado.mud.para || (completas[0] || {}).id || null;
    estado.mud.de = estado.mud.de || (completas[1] || {}).id || estado.mud.para;
  }
  if (!estado.mud.de || !estado.mud.para) {
    $("#diff-corpo").innerHTML = `<div class="vazio">sem rodadas medidas para comparar</div>`;
    return;
  }
  selDe.value = String(estado.mud.de);
  selPara.value = String(estado.mud.para);
  $("#diff-corpo").innerHTML = `<div class="carregando">calculando diff #${estado.mud.de} → #${estado.mud.para} (rodadas grandes levam alguns segundos)</div>`;
  const d = await apiGet(`/diff?de=${estado.mud.de}&para=${estado.mud.para}`);
  estado.mud.dados = d;
  estado.mud.classe = null;   // par novo: aba default e página 1 de novo
  estado.mud.pagina = 1;
  estado.mud.carregado = true;
  renderMudancas();
}

/* ------------------------------------------------ digest prático (tela 5)

   O diff bruto responde "qual é a diferença de conjuntos"; o analista pergunta
   "o que aconteceu na prática?". `d.pratica` (asm/digest.py) classifica o mesmo
   dado em classes acionáveis — superfície nova/perdida, rotação de endereços,
   postura HTTP, TLS, stack, superfície medida — e conta o ruído À PARTE
   (nunca esconde: critério 1 do projeto). */

function digestTabela(cols, linhas) {
  if (!linhas.length) return "";
  return `<div class="table-wrap"><table class="tabela compacta">
    <thead><tr>${cols.map((c) => `<th>${esc(c)}</th>`).join("")}</tr></thead>
    <tbody>${linhas.join("")}</tbody></table></div>`;
}

/* Uma classe por ABA, tabela em largura total e PAGINADA no painel: o analista
   precisa conseguir ver TUDO que mudou (a lista completa vem de
   `/api/diff/classe`, página por página). Ruído é aba própria — contado à
   parte, nunca escondido (critério 1). */
const DIGEST_DEFS = [
  ["nova", "Superfície nova", "b-ok"],
  ["perdida-virou", "Desligou (virada)", "b-danger"],
  ["perdida-nrd", "Não redescoberto", "b-warn"],
  ["rotacao", "Rotação de endereços", "b-muted"],
  ["postura", "Postura HTTP", "b-warn"],
  ["tls-trocados", "TLS trocados", "b-warn"],
  ["tls-vencendo", "TLS vencendo", "b-warn"],
  ["stack", "Stack (server/tech/CDN)", "b-muted"],
  ["medida", "Superfície medida (caminhos)", "b-muted"],
  ["ruido", "Ruído", "b-muted"],
  ["bruto", "Diff bruto", "b-muted"],
];

function digestContagem(p, id, d) {
  switch (id) {
    case "nova": return p.superficie_nova.total;
    case "perdida-virou": return p.superficie_perdida.virou.total;
    case "perdida-nrd": return p.superficie_perdida.nao_redescoberto.total;
    case "rotacao": return p.rotacao.total;
    case "postura": return p.postura.total;
    case "tls-trocados": return p.tls.trocados.total;
    case "tls-vencendo": return p.tls.vencendo.total;
    case "stack": return p.stack.total;
    case "medida": return p.medida.novos_vivos;
    case "ruido": return Object.values(p.ruido).reduce((a, b) => a + b, 0);
    case "bruto": {
      const c = (d && d.counts) || {};
      return (c.entidades_novas || 0) + (c.entidades_removidas || 0) + (c.atributos_alterados || 0);
    }
    default: return 0;
  }
}

function digestPager(meta) {
  const paginas = Math.max(1, Math.ceil(meta.total / meta.por_pagina));
  const ini = meta.total ? (meta.pagina - 1) * meta.por_pagina + 1 : 0;
  const fim = Math.min(meta.pagina * meta.por_pagina, meta.total);
  return `<div class="digest-pager">
    <button type="button" data-dpagina="${meta.pagina - 1}" ${meta.pagina <= 1 ? "disabled" : ""}>‹ anterior</button>
    <span class="dim">exibindo ${fmtNum(ini)}–${fmtNum(fim)} de ${fmtNum(meta.total)} · página ${meta.pagina}/${paginas}</span>
    <button type="button" data-dpagina="${meta.pagina + 1}" ${meta.pagina >= paginas ? "disabled" : ""}>próxima ›</button>
  </div>`;
}

/* painel de uma aba: `meta` é a página vinda de `/api/diff/classe`
   (ou null para a aba de ruído, que é contagem estática do bloco principal). */
function digestPanelHtml(classe, meta, pratica) {
  const host = (x) => linkEntidade("host:" + x.label, x.label);
  const sub = (t) => `<div class="digest-porque dim">${esc(t)}</div>`;
  const resumoIps = (lst) => lst.length > 2
    ? `${lst.slice(0, 2).join(", ")} +${lst.length - 2}`
    : lst.join(", ") || "—";

  if (classe === "ruido") {
    const r = pratica.ruido;
    const chips = [
      ["caminhos históricos do wayback (não é medição)", r.caminhos_historicos],
      ["chunks de bundle (deploy de front, ambos os lados)", r.chunks_bundle],
      ["troca de fonte passiva (medição)", r.fonte_descoberta],
      ["nomes novos sem DNS", r.novos_sem_dns],
      ["nomes sumidos sem DNS", r.desaparecidos_sem_dns],
    ].map(([t, n]) => `<span class="mini-badge">${esc(t)}: ${fmtNum(n)}</span>`).join(" ");
    return sub("Ruído contado à parte (não é mudança de superfície): nada disto é mudança "
      + "de superfície — é a fonte passiva mudando de humor, deploy de front ou medição "
      + "que cobre mais/menos.")
      + `<div class="flags-cell">${chips}</div>`;
  }

  const itens = meta.itens;
  let corpo = "";
  switch (classe) {
    case "nova":
      corpo = sub("hosts que resolvem agora e não resolviam antes — viradas medidas nas duas rodadas primeiro (confiança).")
        + digestTabela(["host", "fonte da descoberta", "DNS"], itens.map((x) => `
          <tr>
            <td>${host(x)}</td>
            <td class="mono dim">${esc(x.fonte || "—")}</td>
            <td class="mono">${x.de
              ? `${esc(x.de)} → ${esc(x.para)}`
              : `<span class="dim">não descoberto na rodada anterior</span>`}</td>
          </tr>`));
      break;
    case "perdida-virou":
      corpo = sub("virada medida nas duas rodadas = sinal de desligamento — investigar.")
        + digestTabela(["host", "DNS de → para"], itens.map((x) => `
          <tr><td>${host(x)}</td><td class="mono">${esc(x.de)} → ${esc(x.para)}</td></tr>`));
      break;
    case "perdida-nrd":
      corpo = sub("resolvia antes e não foi redescoberto: a fonte passiva pode ter mudado de "
        + "humor (§6.2/13) — re-checar, não é alarme.")
        + digestTabela(["host", ""], itens.map((x) => `
          <tr><td>${host(x)}</td><td class="dim">resolvia antes; não foi redescoberto</td></tr>`));
      break;
    case "rotacao":
      corpo = (meta.extras.provedor_trocado.length
        ? `<div class="digest-porque"><span class="mini-badge danger">provedor trocado: ${esc(meta.extras.provedor_trocado.join(", "))}</span></div>`
        : sub("mesmo provedor = rotação esperada (AWS/CDN); faixa/provedor novo pede investigação."))
        + digestTabela(["host", "antes → depois", "provedor"], itens.map((x) => `
          <tr><td>${host(x)}</td>
              <td class="mono dim">${esc(resumoIps(x.de))} → ${esc(resumoIps(x.para))}</td>
              <td class="mono">${esc(x.provedor)}</td></tr>`));
      break;
    case "postura":
      corpo = sub("403→200 = bloqueio caiu; 200→404/410 = desligou; 200→403 = filtro novo. Mudança de status é mudança de postura.")
        + digestTabela(["entidade", "tipo", "status de → para"], itens.map((x) => `
          <tr><td>${linkEntidade(x.tipo + ":" + x.label, x.label)}</td>
              <td class="mono dim">${esc(x.tipo)}</td>
              <td class="mono">${esc(x.de)} → ${esc(x.para)}</td></tr>`));
      break;
    case "tls-trocados":
      corpo = sub("cert trocado = mudança de infra (ou takeover — conferir emissor).")
        + digestTabela(["host", "emissor de → para"], itens.map((x) => `
          <tr><td>${host(x)}</td><td class="mono dim">${esc(x.de)} → ${esc(x.para)}</td></tr>`));
      break;
    case "tls-vencendo":
      corpo = sub("vencendo/vencidos (dias derivados na hora da view — inv. 15).")
        + digestTabela(["host", ""], itens.map((x) => `
          <tr><td>${host(x)}</td>
              <td><span class="badge ${x.dias < 0 ? "b-danger" : "b-warn"}">${x.dias < 0 ? `venceu há ${-x.dias}d` : `${x.dias}d`}</span></td></tr>`));
      break;
    case "stack":
      corpo = sub("mudança de servidor/tecnologia/CDN = migração de infra — contexto para ler os demais cards.")
        + digestTabela(["host", "atributo", "de → para"], itens.map((x) => `
          <tr><td>${host(x)}</td>
              <td class="mono dim">${esc(rotAttr(x.atributo))}</td>
              <td class="mono">${esc(x.de)} → ${esc(x.para)}</td></tr>`));
      break;
    case "medida": {
      const chipsKinds = Object.entries(meta.extras.kinds)
        .map(([k, n]) => `<span class="mini-badge">${esc(rotAttr(k))} ${fmtNum(n)}</span>`).join(" ");
      corpo = sub("caminhos medidos nesta rodada que não existiam antes; históricos do "
        + "wayback e chunks de bundle (deploy de front) contam À PARTE na aba Ruído.")
        + (chipsKinds ? `<div class="digest-porque flags-cell">${chipsKinds}</div>` : "")
        + digestTabela(["caminho", "tipo"], itens.map((x) => `
          <tr><td class="mono">${esc(x.label)}</td><td class="mono dim">${esc(x.kind)}</td></tr>`));
      break;
    }
    default:
      return "";
  }
  return corpo + digestPager(meta);
}

function diffBrutoHtml(d) {
  const c = d.counts;
  const porTipo = Object.entries(d.por_tipo || {}).map(([tipo, v]) => `
    <tr>
      <td class="mono">${esc(tipo)}</td>
      <td>${fmtNum(v.novos || 0)}</td>
      <td>${fmtNum(v.desaparecidos || 0)}</td>
      <td>${fmtNum(v.alterados || 0)}</td>
    </tr>`).join("");

  const porAttr = (d.por_atributo || []).map((a) =>
    `<span class="mini-badge">${esc(rotAttr(a.atributo))} ${a.n}</span>`).join(" ");

  const linhaNovo = (x) => `
    <tr>
      <td>${linkEntidade(x.entity, x.label)}</td>
      <td class="mono dim">${esc(x.type)}</td>
      <td class="mono">${esc(rotAttr(x.attribute))}=${esc(x.value)}</td>
    </tr>`;
  const linhaAlterado = (x) => `
    <tr>
      <td>${linkEntidade(x.entity, x.label)}</td>
      <td class="mono">${esc(rotAttr(x.attribute))}</td>
      <td class="mono">${x.single_swap
        ? `${esc(x.removed[0])} → ${esc(x.added[0])}`
        : `<span class="dim">−${esc(x.removed.join(", "))}</span> · <span>+${esc(x.added.join(", "))}</span>`}</td>
    </tr>`;
  const nota = (sec) => sec.total > sec.itens.length
    ? `<div class="dim">exibindo ${sec.itens.length} de ${fmtNum(sec.total)}</div>` : "";

  return `
    <div class="digest-porque dim">diferença bruta de conjuntos entre rodadas (mesma lógica do <code>asm diff</code>, invariante 9 — inclui caminhos históricos e mudanças de instrumento).</div>
    <div class="cards">
      ${card(fmtNum(c.entidades_novas), "entidades novas")}
      ${card(fmtNum(c.entidades_removidas), "desaparecidas")}
      ${card(fmtNum(c.atributos_alterados), "atributos alterados")}
      ${card(fmtNum(c.valores_novos), "valores novos")}
      ${card(fmtNum(c.valores_removidos), "valores removidos")}
      ${card(fmtNum(c.spans_abertos), "spans de vigência abertos")}
    </div>
    ${porTipo ? `
      <div class="secao"><h3>Forma do diff por tipo de entidade</h3>
        <div class="table-wrap"><table class="tabela compacta">
          <thead><tr><th>tipo</th><th>novos</th><th>desaparecidos</th><th>alterados</th></tr></thead>
          <tbody>${porTipo}</tbody>
        </table></div>
      </div>` : ""}
    ${porAttr ? `<div class="secao"><h3>Atributos mais alterados</h3><div class="flags-cell">${porAttr}</div></div>` : ""}
    <div class="secao"><h3>Entidades novas (${fmtNum(d.novos.total)})</h3>
      ${d.novos.itens.length ? `
        <div class="table-wrap"><table class="tabela compacta">
          <thead><tr><th>entidade</th><th>tipo</th><th>fato</th></tr></thead>
          <tbody>${d.novos.itens.map(linhaNovo).join("")}</tbody>
        </table></div>${nota(d.novos)}` : `<div class="vazio">nenhuma</div>`}
    </div>
    <div class="secao"><h3>Entidades desaparecidas (${fmtNum(d.desaparecidos.total)})</h3>
      ${d.desaparecidos.itens.length ? `
        <div class="table-wrap"><table class="tabela compacta">
          <thead><tr><th>entidade</th><th>tipo</th><th>último fato</th></tr></thead>
          <tbody>${d.desaparecidos.itens.map(linhaNovo).join("")}</tbody>
        </table></div>${nota(d.desaparecidos)}` : `<div class="vazio">nenhuma</div>`}
    </div>
    <div class="secao"><h3>Atributos que mudaram de conjunto (${fmtNum(d.alterados.total)})</h3>
      ${d.alterados.itens.length ? `
        <div class="table-wrap"><table class="tabela compacta">
          <thead><tr><th>entidade</th><th>atributo</th><th>antes → depois (por conjunto — invariante 9)</th></tr></thead>
          <tbody>${d.alterados.itens.map(linhaAlterado).join("")}</tbody>
        </table></div>${nota(d.alterados)}` : `<div class="vazio">nenhum</div>`}
    </div>`;
}

async function loadDigestClasse(classe, pagina) {
  const painel = $("#digest-painel");
  if (!painel) return;
  const d = estado.mud.dados;
  if (classe === "ruido") {
    painel.innerHTML = digestPanelHtml("ruido", null, d.pratica);
    return;
  }
  if (classe === "bruto") {
    painel.innerHTML = diffBrutoHtml(d);
    bindAbrirEntidades(painel);
    return;
  }
  painel.innerHTML = `<div class="carregando">carregando lista…</div>`;
  try {
    const meta = await apiGet(`/diff/classe?de=${d.de}&para=${d.para}`
      + `&classe=${classe}&pagina=${pagina}&por_pagina=50`);
    estado.mud.pagina = meta.pagina;
    painel.innerHTML = digestPanelHtml(classe, meta, d.pratica);
    bindAbrirEntidades(painel);
    painel.querySelectorAll("[data-dpagina]").forEach((b) => b.addEventListener("click", () => {
      loadDigestClasse(classe, parseInt(b.dataset.dpagina, 10));
    }));
  } catch (e) {
    painel.innerHTML = `<div class="banner">falha ao carregar a lista: ${esc(e.message)}</div>`;
  }
}

function digestHtml(p, classe, d) {
  if (!p || !p.veredito) return "";
  const v = p.veredito;
  const botoes = DIGEST_DEFS.map(([id, rot, tom]) => `
    <button type="button" role="tab" data-dclass="${id}" aria-selected="${id === classe}"
      class="${id === classe ? "active" : ""}">${esc(rot)}
      <span class="badge ${tom}">${fmtNum(digestContagem(p, id, d))}</span></button>`).join("");

  return `
    <div class="secao"><h3>Mudança prática — o que aconteceu de verdade</h3>
      <div class="banner ${v.estavel ? "ok" : ""}"><strong>${v.estavel ? "Ambiente estável:" : "Movimento no ambiente:"}</strong> ${esc(v.texto)}</div>
      <div class="digest-tabs" role="tablist" aria-label="Classes de mudança">${botoes}</div>
      <div id="digest-painel" class="digest-painel"><div class="carregando">carregando lista…</div></div>
    </div>`;
}

function renderMudancas() {
  const d = estado.mud.dados;
  if (!d) return;
  const aviso = $("#diff-aviso");
  const corpo = $("#diff-corpo");

  if (d.same_run) {
    aviso.innerHTML = "";
    $("#diff-count").textContent = "";
    corpo.innerHTML = `<div class="vazio">rodada #${d.para} comparada com ela mesma — escolha duas rodadas diferentes</div>`;
    return;
  }

  if (d.comparabilidade && d.comparabilidade.length) {
    aviso.innerHTML = `<div class="banner">⚠ par <strong>não comparável</strong>: `
      + d.comparabilidade.map((c) => `${esc(c.campo)} (${esc(c.de)} → ${esc(c.para)})`).join(" · ")
      + ` — este diff mede também a mudança de <strong>medição</strong>, não só a do ambiente (D4).</div>`;
  } else {
    aviso.innerHTML = `<div class="dim">par comparável: mesmo escopo, tier, política e vantage — o diff reflete o ambiente.</div>`;
  }

  const c = d.counts;
  $("#diff-count").textContent =
    `${fmtNum(c.entidades_novas)} nova(s) · ${fmtNum(c.entidades_removidas)} desaparecida(s) · ${fmtNum(c.atributos_alterados)} atributo(s) alterado(s)`;

  const pratica = d.pratica || {};
  if (pratica.veredito && !DIGEST_DEFS.some(([id]) => id === estado.mud.classe)) {
    // default: primeira classe de SINAL com movimento (nunca abrir em ruído/bruto)
    const sinais = DIGEST_DEFS.filter(([id]) => id !== "ruido" && id !== "bruto");
    estado.mud.classe = (sinais.find(([id]) => digestContagem(pratica, id, d) > 0)
      || DIGEST_DEFS[0])[0];
  }
  corpo.innerHTML = (pratica.veredito ? digestHtml(pratica, estado.mud.classe, d) : diffBrutoHtml(d))
    + `<div class="dim">observações medidas: rodada #${d.de} = ${fmtNum(d.observacoes.de)} · rodada #${d.para} = ${fmtNum(d.observacoes.para)} — reconferível por <code>asm diff --from ${d.de} --to ${d.para}</code></div>`;
  bindAbrirEntidades(corpo);
  corpo.querySelectorAll(".digest-tabs button").forEach((b) => b.addEventListener("click", () => {
    estado.mud.classe = b.dataset.dclass;
    corpo.querySelectorAll(".digest-tabs button").forEach((x) => {
      const on = x === b;
      x.classList.toggle("active", on);
      x.setAttribute("aria-selected", String(on));
    });
    loadDigestClasse(estado.mud.classe, 1);
  }));
  if (pratica.veredito) loadDigestClasse(estado.mud.classe, estado.mud.pagina || 1);
}

/* ---------------------------------------------------------------- histórico global */

const HIST_ESTADO_CLS = {
  resolvendo: "b-ok", com_reverso: "b-ok", aberta: "b-ok", respondendo: "b-ok",
  nao_resolvendo: "b-danger", morta: "b-danger", fechada: "b-warn",
  sem_reverso: "b-muted", sem_medicao: "b-muted", nunca_medido: "b-muted",
  tentada_sem_abertura: "b-warn", outro_status: "b-muted",
};

function renderHistorico(data) {
  const hist = estado.historico;
  hist.total = data.total;
  hist.pages = data.pages;
  hist.page = data.page;
  const tb = $("#tabela-historico tbody");
  if (!data.itens.length) {
    tb.innerHTML = `<tr><td colspan="7" class="vazio">nenhuma entidade com esses filtros</td></tr>`;
  } else {
    tb.innerHTML = data.itens.map((i) => `
      <tr>
        <td><span class="host">${esc(i.label)}</span></td>
        <td>${esc(i.tipo)}</td>
        <td>${badge(HIST_ESTADO_CLS[i.estado] || "b-muted", i.estado)}</td>
        <td class="dim">${i.ultima_medicao_rodada ? `#${i.ultima_medicao_rodada}${i.ultima_medicao_em ? " · " + esc(fmtData(i.ultima_medicao_em)) : ""}` : "nunca"}</td>
        <td class="dim">#${i.primeira_rodada} → #${i.ultima_rodada}</td>
        <td>${i.na_ultima_rodada ? "sim" : "não"}</td>
        <td>${i.carryover ? "sim" : "—"}</td>
      </tr>`).join("");
  }
  const resumo = data.resumo || {};
  const porTipo = Object.entries(resumo.por_tipo || {})
    .map(([t, n]) => `${t}: ${fmtNum(n)}`).join(" · ");
  $("#hist-resumo").textContent = data.ultima_rodada
    ? `todas as rodadas medidas (última: #${data.ultima_rodada}) — ${porTipo}`
    : "nenhuma rodada medida ainda";
  $("#hist-count").textContent = `${fmtNum(data.total)} entidade(s)`;
  $("#hist-page-info").textContent = `página ${data.page} de ${data.pages}`;
  $("#hist-page-prev").disabled = data.page <= 1;
  $("#hist-page-next").disabled = data.page >= data.pages;
  // facetas de estado vindas do resumo (sem segunda fonte de verdade)
  const sel = $("#hist-estado");
  const atual = sel.value;
  sel.innerHTML = `<option value="">estado: todos</option>` +
    Object.entries(resumo.por_estado || {})
      .map(([e, n]) => `<option value="${esc(e)}">${esc(e)} (${fmtNum(n)})</option>`).join("");
  sel.value = hist.estado;
  void atual;
}

async function loadHistorico() {
  const hist = estado.historico;
  const params = new URLSearchParams({
    q: hist.q, tipo: hist.tipo, estado: hist.estado,
    sort: hist.sort, dir: hist.dir, page: hist.page, size: hist.size,
  });
  const data = await apiGet(`/historico?${params}`);
  renderHistorico(data);
}

/* ---------------------------------------------------------------- navegação */

function trocarTab(nome) {
  estado.tab = nome;
  aplicarRotaUI();
  escreverHash();
  if (nome === "hosts" && !estado.hostsCarregados) {
    estado.hostsCarregados = true;
    loadHosts().catch((e) => banner(`falha ao carregar ativos: ${e.message}`));
  }
  if (nome === "achados") {
    if (!estado.achadosCarregados) {
      loadAchados().catch((e) => banner(`falha ao carregar achados: ${e.message}`));
    } else {
      renderAchados();
    }
  }
  if (nome === "ips" && !estado.ips.carregado) {
    loadIps().catch((e) => banner(`falha ao carregar IPs: ${e.message}`));
  }
  if (nome === "mudancas") {
    if (!estado.mud.carregado) {
      loadMudancas().catch((e) => banner(`falha ao carregar mudanças: ${e.message}`));
    } else {
      renderMudancas();
    }
  }
  if (nome === "historico" && !estado.historico.carregado) {
    estado.historico.carregado = true;
    loadHistorico().catch((e) => banner(`falha ao carregar histórico: ${e.message}`));
  }
}

async function trocarRun(novoRun) {
  estado.run = novoRun;
  estado.hosts.page = 1;
  estado.achadosCarregados = false;
  estado.ips.carregado = false;
  estado.ips.page = 1;
  estado.mud.carregado = false;  // o par default acompanha a lista de rodadas
  banner(null);
  escreverHash();
  try {
    await Promise.all([loadOverview(), loadFilters()]);
    avisoRodadaParcial();
    aplicarRotaUI();
    if (estado.tab === "hosts" && estado.hostsCarregados) await loadHosts();
    if (estado.tab === "ips") await loadIps();
    if (estado.tab === "achados") await loadAchados();
    if (estado.tab === "mudancas") await loadMudancas();
  } catch (e) {
    banner(`falha ao carregar rodada #${novoRun}: ${e.message}`);
  }
}

function bindEvents() {
  $$(".tabs button").forEach((b) => b.addEventListener("click", () => trocarTab(b.dataset.tab)));

  $("#run-select").addEventListener("change", (ev) => trocarRun(parseInt(ev.target.value, 10)));

  $("#q").addEventListener("input", (ev) => {
    clearTimeout(estado.debounce);
    estado.debounce = setTimeout(() => {
      estado.hosts.q = ev.target.value.trim();
      estado.hosts.page = 1;
      escreverHash();
      loadHosts().catch((e) => banner(`falha: ${e.message}`));
    }, 250);
  });

  for (const [sel, chave] of [["#f-status", "status"], ["#f-provider", "provider"], ["#f-flag", "flag"]]) {
    $(sel).addEventListener("change", (ev) => {
      estado.hosts[chave] = ev.target.value;
      estado.hosts.page = 1;
      escreverHash();
      loadHosts().catch((e) => banner(`falha: ${e.message}`));
    });
  }

  $$("#tabela-hosts th.sortable").forEach((th) => th.addEventListener("click", () => {
    const s = th.dataset.sort;
    if (estado.hosts.sort === s) estado.hosts.dir = estado.hosts.dir === "asc" ? "desc" : "asc";
    else { estado.hosts.sort = s; estado.hosts.dir = "asc"; }
    escreverHash();
    loadHosts().catch((e) => banner(`falha: ${e.message}`));
  }));

  $("#page-prev").addEventListener("click", () => { if (estado.hosts.page > 1) { estado.hosts.page--; escreverHash(); loadHosts().catch((e) => banner(`falha: ${e.message}`)); } });
  $("#page-next").addEventListener("click", () => { if (estado.hosts.page < estado.hosts.pages) { estado.hosts.page++; escreverHash(); loadHosts().catch((e) => banner(`falha: ${e.message}`)); } });

  // exportação: MESMOS filtros do estado visível (não só a página atual);
  // GET com Content-Disposition: attachment — o browser baixa sem navegar
  $("#exportar-csv").addEventListener("click", () => {
    const p = new URLSearchParams();
    if (estado.run) p.set("run", estado.run);
    const h = estado.hosts;
    if (h.q) p.set("q", h.q);
    if (h.status) p.set("status", h.status);
    if (h.provider) p.set("provider", h.provider);
    if (h.flag) p.set("flag", h.flag);
    p.set("sort", h.sort);
    p.set("dir", h.dir);
    location.href = `/api/hosts.csv?${p.toString()}`;
  });

  $$("#sev-chips .chip").forEach((b) => b.addEventListener("click", () => {
    estado.sev = b.dataset.sev || "";
    renderChipsSev();
    renderAchados();
    escreverHash();
  }));

  $("#achados-expandir").addEventListener("click", () => {
    const corpos = $$(".achado-corpo");
    const abrir = corpos.some((c) => c.hidden);
    corpos.forEach((c) => { c.hidden = !abrir; });
    $$(".achado-head").forEach((h) => h.setAttribute("aria-expanded", String(abrir)));
    $("#achados-expandir").textContent = abrir ? "recolher tudo" : "expandir tudo";
  });

  $("#tabela-hosts tbody").addEventListener("click", (ev) => {
    const tr = ev.target.closest("tr[data-key]");
    if (tr) openDossier(tr.dataset.key);
  });
  $("#tabela-hosts tbody").addEventListener("keydown", (ev) => {
    if (ev.key !== "Enter" && ev.key !== " ") return;
    const tr = ev.target.closest("tr[data-key]");
    if (tr) { ev.preventDefault(); openDossier(tr.dataset.key); }
  });

  // ---- tela de IPs (mesmos padrões dos hosts: estado é a fonte do guard)
  $("#ips-q").addEventListener("input", (ev) => {
    clearTimeout(estado.debounceIps);
    estado.debounceIps = setTimeout(() => {
      estado.ips.q = ev.target.value.trim();
      estado.ips.page = 1;
      escreverHash();
      loadIps().catch((e) => banner(`falha: ${e.message}`));
    }, 250);
  });

  for (const [sel, chave] of [
    ["#ips-nome", "nome"], ["#ips-porta", "porta"],
    ["#ips-interno", "interno"], ["#ips-medido", "medido"],
  ]) {
    $(sel).addEventListener("change", (ev) => {
      estado.ips[chave] = ev.target.value;
      estado.ips.page = 1;
      escreverHash();
      loadIps().catch((e) => banner(`falha: ${e.message}`));
    });
  }

  $$("#tabela-ips th.sortable").forEach((th) => th.addEventListener("click", () => {
    const s = th.dataset.sort;
    if (estado.ips.sort === s) estado.ips.dir = estado.ips.dir === "asc" ? "desc" : "asc";
    else { estado.ips.sort = s; estado.ips.dir = "asc"; }
    escreverHash();
    loadIps().catch((e) => banner(`falha: ${e.message}`));
  }));

  $("#ips-page-prev").addEventListener("click", () => {
    if (estado.ips.page > 1) { estado.ips.page--; escreverHash(); loadIps().catch((e) => banner(`falha: ${e.message}`)); }
  });
  $("#ips-page-next").addEventListener("click", () => {
    if (estado.ips.page < estado.ips.pages) { estado.ips.page++; escreverHash(); loadIps().catch((e) => banner(`falha: ${e.message}`)); }
  });

  $("#ips-exportar").addEventListener("click", () => {
    const p = new URLSearchParams();
    if (estado.run) p.set("run", estado.run);
    const r = estado.ips;
    if (r.q) p.set("q", r.q);
    if (r.nome) p.set("nome", r.nome);
    if (r.porta) p.set("porta", r.porta);
    if (r.interno) p.set("interno", r.interno);
    if (r.medido) p.set("medido", r.medido);
    p.set("sort", r.sort);
    p.set("dir", r.dir);
    location.href = `/api/ips.csv?${p.toString()}`;
  });

  $("#tabela-ips tbody").addEventListener("click", (ev) => {
    const tr = ev.target.closest("tr[data-key]");
    if (tr) openIpDossier(tr.dataset.key);
  });
  $("#tabela-ips tbody").addEventListener("keydown", (ev) => {
    if (ev.key !== "Enter" && ev.key !== " ") return;
    const tr = ev.target.closest("tr[data-key]");
    if (tr) { ev.preventDefault(); openIpDossier(tr.dataset.key); }
  });

  // ---- tela de mudanças (par selecionável; deep link de/para)
  for (const [sel, chave] of [["#diff-de", "de"], ["#diff-para", "para"]]) {
    $(sel).addEventListener("change", (ev) => {
      estado.mud[chave] = parseInt(ev.target.value, 10);
      estado.mud.carregado = false;
      escreverHash();
      loadMudancas().catch((e) => banner(`falha: ${e.message}`));
    });
  }

  // ---- tela de histórico global (independe da rodada selecionada)
  $("#hist-q").addEventListener("input", (ev) => {
    clearTimeout(estado.debounce);
    estado.debounce = setTimeout(() => {
      estado.historico.q = ev.target.value.trim();
      estado.historico.page = 1;
      escreverHash();
      loadHistorico().catch((e) => banner(`falha: ${e.message}`));
    }, 250);
  });
  for (const [sel, chave] of [["#hist-tipo", "tipo"], ["#hist-estado", "estado"]]) {
    $(sel).addEventListener("change", (ev) => {
      estado.historico[chave] = ev.target.value;
      estado.historico.page = 1;
      escreverHash();
      loadHistorico().catch((e) => banner(`falha: ${e.message}`));
    });
  }
  $$("#tabela-historico th.sortable").forEach((th) => th.addEventListener("click", () => {
    const s = th.dataset.sort;
    if (estado.historico.sort === s) estado.historico.dir = estado.historico.dir === "asc" ? "desc" : "asc";
    else { estado.historico.sort = s; estado.historico.dir = "asc"; }
    escreverHash();
    loadHistorico().catch((e) => banner(`falha: ${e.message}`));
  }));
  $("#hist-page-prev").addEventListener("click", () => {
    if (estado.historico.page > 1) { estado.historico.page--; escreverHash(); loadHistorico().catch((e) => banner(`falha: ${e.message}`)); }
  });
  $("#hist-page-next").addEventListener("click", () => {
    if (estado.historico.page < estado.historico.pages) { estado.historico.page++; escreverHash(); loadHistorico().catch((e) => banner(`falha: ${e.message}`)); }
  });

  $("#drawer-close").addEventListener("click", () => closeDossier());
  $("#backdrop").addEventListener("click", () => closeDossier());

  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && !$("#drawer").hidden) { closeDossier(); return; }
    if (ev.key === "/" && !ev.target.matches("input, select, textarea")) {
      ev.preventDefault();
      trocarTab("hosts");
      $("#q").focus();
    }
  });

  $("#theme-toggle").addEventListener("click", alternarTema);

  // sem preferência salva, segue o SO; com salva, o toggle manda
  window.matchMedia("(prefers-color-scheme: light)").addEventListener("change", (ev) => {
    let salvo = null;
    try { salvo = localStorage.getItem("asm-theme"); } catch (e) { /* sem storage */ }
    if (salvo) return;
    document.documentElement.setAttribute("data-theme", ev.matches ? "light" : "dark");
    pintaToggle();
    if (estado.overview) renderProvedores(estado.overview.provedores);
  });

  // colar/editar um link restaura estado (deep link entra pela URL)
  window.addEventListener("hashchange", () => {
    const tabAntes = estado.tab;
    const runAntes = estado.run;
    lerHash();
    aplicarRotaUI();
    if (estado.run !== runAntes) { trocarRun(estado.run); return; }
    if (estado.tab !== tabAntes) { trocarTab(estado.tab); return; }
    if (estado.tab === "hosts" && estado.hostsCarregados) {
      loadHosts().catch((e) => banner(`falha: ${e.message}`));
    }
    if (estado.tab === "achados") {
      if (!estado.achadosCarregados) loadAchados().catch((e) => banner(`falha: ${e.message}`));
      else renderAchados();
    }
    if (estado.tab === "ips" && !estado.ips.carregado) {
      loadIps().catch((e) => banner(`falha: ${e.message}`));
    }
    if (estado.tab === "mudancas") {
      if (!estado.mud.carregado) loadMudancas().catch((e) => banner(`falha: ${e.message}`));
      else renderMudancas();
    }
    if (estado.tab === "historico" && !estado.historico.carregado) {
      estado.historico.carregado = true;
      loadHistorico().catch((e) => banner(`falha: ${e.message}`));
    }
    const drawerAberto = !$("#drawer").hidden;
    if (estado.host && !drawerAberto) openDossier(estado.host, true);
    else if (estado.ip && !drawerAberto) openIpDossier(estado.ip, true);
    else if (!estado.host && !estado.ip && drawerAberto) closeDossier(true);
  });
}

const SVG_LINK = '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7"/><path d="M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7"/></svg>';

function pintaLinkBotao() {
  $("#drawer-link").innerHTML = SVG_LINK;
  $("#drawer-link").addEventListener("click", async () => {
    const btn = $("#drawer-link");
    const titulo = btn.title;
    try {
      await navigator.clipboard.writeText(location.href);
      btn.title = "Link copiado ✓";
      setTimeout(() => { btn.title = titulo; }, 1600);
    } catch (e) {
      btn.title = `Não deu para copiar (${e.message})`;
    }
  });
}

/* ---------------------------------------------------------------- tema */

const SVG_SOL = '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>';
const SVG_LUA = '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg>';

function temaAtual() {
  return document.documentElement.getAttribute("data-theme") || "dark";
}

function pintaToggle() {
  const escuro = temaAtual() === "dark";
  $("#theme-toggle").innerHTML = escuro ? SVG_SOL : SVG_LUA;
  $("#theme-toggle").title = escuro ? "Mudar para tema claro" : "Mudar para tema escuro";
}

function alternarTema() {
  const novo = temaAtual() === "dark" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", novo);
  try { localStorage.setItem("asm-theme", novo); } catch (e) { /* sem storage */ }
  pintaToggle();
  // as cores do gráfico leem as variáveis CSS — repinta com o tema novo
  if (estado.overview) renderProvedores(estado.overview.provedores);
}

/* ---------------------------------------------------------------- init */

async function init() {
  bindEvents();
  pintaToggle();
  pintaLinkBotao();
  lerHash();  // deep link manda no estado inicial
  try {
    const { rodadas } = await apiGet("/rounds");
    const sel = $("#run-select");
    if (!rodadas.length) {
      sel.innerHTML = `<option value="">sem rodadas</option>`;
      banner("banco sem rodadas — rode `python -m asm scan` (ou `asm init` para um banco vazio)");
      return;
    }
    estado.rodadas = rodadas;
    sel.innerHTML = rodadas.map((r) =>
      `<option value="${r.id}">#${r.id} · ${esc(rotStatus(r.status))}${r.observations ? ` · ${fmtNum(r.observations)} obs` : ""} · ${fmtData(r.started_at)}</option>`
    ).join("");
    if (!rodadas.some((r) => r.id === estado.run)) {
      const primeira =
        rodadas.find((r) => EH_COMPLETA(r.status) && r.observations > 0) ||
        rodadas[0];
      estado.run = primeira.id;
    }
    sel.value = String(estado.run);
    await Promise.all([loadOverview(), loadFilters()]);
    avisoRodadaParcial();
    aplicarRotaUI();
    escreverHash();
    if (estado.tab === "hosts") {
      estado.hostsCarregados = true;
      await loadHosts();
    }
    // deep link direto (#/ips, #/mudancas): escreverHash usa replaceState, que
    // NÃO dispara hashchange — cada aba lazy precisa do próprio ramo aqui
    if (estado.tab === "ips") await loadIps();
    if (estado.tab === "achados") await loadAchados();
    if (estado.tab === "mudancas") await loadMudancas();
    if (estado.tab === "historico") { estado.historico.carregado = true; await loadHistorico(); }
    if (estado.host) openDossier(estado.host, true);
    if (estado.ip) openIpDossier(estado.ip, true);
  } catch (e) {
    banner(`falha ao carregar: ${e.message}`);
  }
}

init();
