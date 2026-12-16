"""Atribuição de serviço/SO por correlação de sinais — derivação, zero pacote novo.

Por que não `nmap -O`: fingerprint de SO por varredura externa exige socket cru (que não
funciona em WSL2/NAT, §6.23), acerta ~60-70% e é barulhento. Em vez disso, correlacionamos
o que **já foi coletado** — e registramos a confiança e a evidência de cada conclusão.

Sinais usados (todos de `run_observations`):
  server (http_server), tech[], title (http_title), status (http_status),
  content_type, cdn/cdn_type, tls_issuer_cn, tls_issuer_org, tls_version, jarm_hash,
  cname, service/product/version (nmap, quando houver), label (FQDN) e portas.

Dimensões: `os`, `app_server`, `edge` (WAF/LB/CDN) e `service_kind` (o que o ativo *é*,
inclusive por nomenclatura — útil para triagem).

**Confiança é parte do resultado** (`high` = identificação direta por header/produto,
`medium` = correlação forte, `low` = indício). O relatório mostra a distribuição por
confiança: um "SO" com confiança `low` é palpite, e deve ser lido como tal.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable

RULES_VERSION = "v1"
DERIVATION = f"fingerprint@{RULES_VERSION}"

CONFIDENCE_RANK = {"high": 3, "medium": 2, "low": 1}
DIMENSIONS = ("os", "app_server", "edge", "app_platform", "service_kind")


@dataclass(frozen=True)
class Rule:
    dimension: str
    value: str
    confidence: str
    any_of: dict[str, tuple[str, ...]]
    note: str = ""

    def matches(self, signals: dict[str, list[str]]) -> list[str]:
        """Sinais que casaram (a evidência), ou lista vazia.

        `label` (FQDN) casa por **token**, não substring: com substring, `git` casava com
        "di**git**al" e `ci` com "assis**tê**ncia" — inflou "CI/CD" para 41 hosts.

        Sintaxe das agulhas de `label`:
          `=x`   token exato                       (`=dev` pega `dev-abc`, não `device`)
          `x`    prefixo de token (>=3) ou substring (>=5)   (`git` pega `gitlab`)
        Tokens saem de `[.\-_]` e da fronteira letra/dígito (`ns1` -> `ns`,`1`).
        """
        evidence: list[str] = []
        for signal, needles in self.any_of.items():
            for value in signals.get(signal, []):
                low = value.lower()
                if signal == "label":
                    tokens = [t for t in re.split(r"[.\-_]+|(?<=\D)(?=\d)|(?<=\d)(?=\D)", low) if t]
                    hit = False
                    for needle in needles:
                        if needle.startswith("="):
                            alvo = needle[1:]
                            if alvo in tokens:
                                hit = True
                                break
                        elif len(needle) >= 3 and any(t.startswith(needle) for t in tokens):
                            hit = True
                            break
                        elif len(needle) >= 5 and needle in low:
                            hit = True
                            break
                else:
                    hit = any(needle in low for needle in needles)
                if hit:
                    evidence.append(f"{signal}={value}")
        return evidence


@dataclass
class Verdict:
    dimension: str
    value: str
    confidence: str
    evidence: list[str] = field(default_factory=list)
    note: str = ""


# ---------------------------------------------------------------- catálogo de regras

RULES: tuple[Rule, ...] = (
    # ---------------------------------------------------------------- os
    Rule("os", "Windows Server", "medium",
         {"server": ("microsoft-iis",), "tech": ("windows server", "iis", "asp.net")},
         note="cadeia IIS/ASP.NET é sinal forte de janela"),
    Rule("os", "Linux/Unix (provável)", "low",
         {"server": ("nginx", "apache", "openresty", "kestrel"), "tech": ("node.js", "php")},
         note="inferência: servidor web típico de Unix (pode estar em Windows)"),
    Rule("os", "Appliance de rede", "medium",
         {"server": ("bigip",), "tech": ("f5 bigip",)},
         note="F5/BIG-IP é appliance, não SO de propósito geral"),
    # ---------------------------------------------------------------- app_server
    Rule("app_server", "IIS", "high", {"server": ("microsoft-iis",)}),
    Rule("app_server", "nginx", "high", {"server": ("nginx",)}),
    Rule("app_server", "Apache httpd", "high", {"server": ("apache",)}),
    Rule("app_server", "OpenResty", "high", {"server": ("openresty",)}),
    Rule("app_server", "Kestrel (ASP.NET Core)", "high", {"server": ("kestrel",)}),
    Rule("app_server", "Tomcat/Jetty", "high", {"server": ("tomcat", "jetty")}),
    Rule("app_server", "Node.js", "medium", {"tech": ("node.js",)}),
    Rule("app_server", "OutSystems", "high", {"tech": ("outsystems",)}),
    Rule("app_server", "Microsoft SharePoint", "high", {"tech": ("sharepoint",)}),
    # ---------------------------------------------------------------- edge (WAF/LB/CDN)
    # Cada regra reúne TODAS as evidências do mesmo veredito: Server/tech (quando o alvo
    # expõe) **e** cookie/header (quando o WAF reescreve o Server). Sem duplicar regra.
    Rule("edge", "F5 BIG-IP", "high",
         {"server": ("bigip",), "tech": ("f5 bigip",),
          "cookie": ("bigipserver", "ts0"), "xheader": ("x_waf_status",)}),
    Rule("edge", "AWS ELB/ALB", "high",
         {"server": ("awselb",), "tech": ("amazon elb",), "cookie": ("awsalb",)}),
    Rule("edge", "AWS CloudFront", "high",
         {"server": ("cloudfront",), "cdn": ("cloudfront",), "tech": ("amazon cloudfront",),
          "xheader": ("x_amz_cf_id", "x_cache: hit from cloudfront")}),
    Rule("edge", "Cloudflare", "high",
         {"cdn": ("cloudflare",), "server": ("cloudflare",), "cookie": ("cf_clearance",),
          "xheader": ("cf_ray",)}),
    Rule("edge", "Akamai", "high",
         {"server": ("akamaighost",), "cdn": ("akamai",), "cookie": ("ak_bmsc", "bm_sz"),
          "xheader": ("x_akamai",)}),
    Rule("edge", "Azure Front Door", "high",
         {"tech": ("azure front door",), "xheader": ("x_azure_ref", "x_fd_")}),
    Rule("edge", "Azure Application Gateway", "high",
         {"server": ("microsoft-azure-application-gateway",)}),
    Rule("edge", "Azure App Service", "high",
         {"server": ("microsoft-iis", "kestrel"), "tech": ("azure",)},
         note="IIS/Kestrel atrás de Azure"),
    Rule("edge", "Amazon S3", "high",
         {"server": ("amazons3",), "tech": ("amazon s3",), "xheader": ("x_amz_request_id",)}),
    Rule("edge", "Imperva/Incapsula", "high",
         {"cookie": ("incap_ses_", "visid_incap_"), "xheader": ("x_iinfo",)}),
    Rule("edge", "Fastly", "high", {"xheader": ("x_served_by: cache-", "fastly")}),
    Rule("edge", "Varnish", "medium", {"xheader": ("x_varnish", "via: 1.1 varnish")}),
    Rule("edge", "Sucuri", "high", {"xheader": ("x_sucuri_id",)}),
    # ---- plataforma da APLICAÇÃO: revela o que está atrás do WAF (cookie/header) --------
    Rule("app_platform", "Java (servlet/JSP)", "high",
         {"cookie": ("jsessionid", "jsessionidssoserver")},
         note="JSESSIONID é do container Java — a app é Java mesmo com Server reescrito"),
    Rule("app_platform", ".NET / ASP.NET", "high",
         {"cookie": ("asp.net_sessionid", ".aspxauth"),
          "xheader": ("x_aspnet_version", "x_powered_by: asp.net", "x_aspnetmvc_version")}),
    Rule("app_platform", "PHP", "high", {"cookie": ("phpsessid",), "xheader": ("x_powered_by: php",)}),
    Rule("app_platform", "Oracle APEX / ORDS", "high", {"cookie": ("ora_wwv_",)}),
    Rule("app_platform", "OutSystems", "high",
         {"cookie": ("osvisitor", "outsystemsui"), "xheader": ("x_outsystems",)}),
    Rule("app_platform", "Microsoft SharePoint", "high",
         {"cookie": ("fedauth",), "xheader": ("sprequestguid", "x_sharepointhealthscore")}),
    Rule("app_platform", "SAP", "high",
         {"cookie": ("sap-usercontext",), "xheader": ("sap_", "x_sap")}),
    Rule("app_platform", "Atlassian (Jira/Confluence)", "high",
         {"cookie": ("atlassian", "seraph.confluence"), "xheader": ("x_confluence", "x_atlassian")}),
    Rule("app_platform", "GitLab", "high", {"cookie": ("_gitlab_session",), "xheader": ("x_gitlab",)}),
    Rule("app_platform", "Jenkins", "high", {"xheader": ("x_jenkins",)}),
    Rule("app_platform", "Grafana", "high", {"cookie": ("grafana_session",)}),
    Rule("app_platform", "Zabbix", "high", {"cookie": ("zbx_session",)}),
    Rule("app_platform", "WordPress", "high",
         {"cookie": ("wordpress_", "wp-settings"), "xheader": ("x_powered_by: wordpress",)}),
    Rule("app_platform", "Drupal", "high",
         {"xheader": ("x_generator: drupal", "x_drupal_cache",)}),
    Rule("app_platform", "Moodle", "high", {"cookie": ("moodlesession",)}),
    Rule("app_platform", "IBM Domino/Lotus", "high", {"cookie": ("domauthsessid", "ltpatoken")}),
    Rule("app_platform", "Citrix NetScaler/ADC", "high",
         {"cookie": ("citrix_ns_id", "nsc_"), "xheader": ("x_citrix",)}),
    Rule("app_platform", "VMware Horizon", "medium", {"label": ("horizon",)}),
    # ---------------------------------------------------------------- service_kind
    Rule("service_kind", "acesso remoto / VPN", "medium",
         {"label": ("vpn", "sslvpn", "aovpn", "openvpn", "globalprotect", "fortinet",
                    "citrix", "netscaler", "rdweb", "remote", "acesso"),
          "title": ("globalprotect", "vpn", "citrix", "remote")}),
    Rule("service_kind", "webmail / e-mail", "medium",
         {"label": ("webmail", "mail", "smtp", "imap", "pop", "exchange", "owa", "mta"),
          "title": ("webmail", "outlook", "roundcube")}),
    Rule("service_kind", "API / integração", "medium",
         {"label": ("api", "apigw", "gateway", "srv"), "content_type": ("json",)}),
    Rule("service_kind", "homologação / teste", "medium",
         {"label": ("hml", "homolog", "teste", "=test", "=dev", "staging", "=qa", "=lab",
                    "sandbox", "nprd", "=des", "preprod")},
         note="ambiente não produtivo exposto — prioridade de análise"),
    Rule("service_kind", "painel / administração", "medium",
         {"label": ("admin", "painel", "console", "manager", "gestao", "monitor"),
          "title": ("login", "sign in", "entrar", "acesso")}),
    Rule("service_kind", "CI/CD / código", "medium",
         {"label": ("git", "jenkins", "=ci", "=cd", "registry", "nexus", "artifactory",
                    "sonar", "gitea", "bitbucket")}),
    Rule("service_kind", "observabilidade", "high",
         {"label": ("grafana", "kibana", "zabbix", "prometheus", "dynatrace", "splunk"),
          "tech": ("grafana", "kibana", "dynatrace", "elastic")}),
    Rule("service_kind", "CMS / site", "low",
         {"label": ("www", "site", "sites", "blog", "noticias", "agencia"),
          "tech": ("wordpress", "drupal", "joomla", "liferay", "plone")}),
    Rule("service_kind", "DNS", "high", {"label": ("=ns", "=ns1", "=ns2", "=dns"), "port": ("53",)}),
    Rule("service_kind", "transferência de arquivo", "medium",
         {"label": ("ftp", "sftp", "files", "share", "webdav")}),
    Rule("service_kind", "intranet / portal", "low",
         {"label": ("intranet", "portal", "interno", "corp")}),
)


# ---------------------------------------------------------------- motor


def collect_signals(rows: Iterable[tuple[str, str]]) -> dict[str, list[str]]:
    """`[(atributo, valor)]` -> sinais já normalizados para casar as regras."""
    mapping = {
        "http_server": "server",
        "tech": "tech",
        # `tech_whatweb` é o vocabulário do WhatWeb (JQuery x jQuery): evidência do mesmo
        # sinal, normalizada em minúscula pelo `matches`. Guardar em atributo separado é
        # procedência; juntar no casamento é o que faz a regra ver os dois motores.
        "tech_whatweb": "tech",
        "http_title": "title",
        "http_status": "status",
        "http_content_type": "content_type",
        "cdn": "cdn",
        "cdn_type": "cdn_type",
        "http_cookie": "cookie",
        "http_header": "xheader",
        "http_favicon_hash": "favicon",
        "http_body_md5": "body_md5",
        "tls_issuer_cn": "tls_issuer_cn",
        "tls_issuer_org": "tls_issuer_org",
        "tls_version": "tls_version",
        "jarm_hash": "jarm_hash",
        "cname": "cname",
        "service": "service",
        "product": "product",
        "version": "version",
        "port": "port",
        "open_port": "port",
    }
    signals: dict[str, list[str]] = {}
    for attribute, value in rows:
        signal = mapping.get(attribute)
        if signal and value:
            signals.setdefault(signal, [])
            if value not in signals[signal]:
                signals[signal].append(value)
    return signals


def classify(signals: dict[str, list[str]], *, label: str = "") -> dict[str, Verdict]:
    """Melhor veredito por dimensão. `label` (FQDN) entra como sinal de nomenclatura."""
    enriched = dict(signals)
    if label:
        enriched.setdefault("label", [])
        if label not in enriched["label"]:
            enriched["label"] = [label, *enriched["label"]]

    best: dict[str, Verdict] = {}
    for rule in RULES:
        evidence = rule.matches(enriched)
        if not evidence:
            continue
        current = best.get(rule.dimension)
        candidate_rank = CONFIDENCE_RANK.get(rule.confidence, 0)
        if current is None or candidate_rank > CONFIDENCE_RANK.get(current.confidence, 0):
            best[rule.dimension] = Verdict(
                dimension=rule.dimension,
                value=rule.value,
                confidence=rule.confidence,
                evidence=evidence[:6],
                note=rule.note,
            )
        elif current is not None and len(evidence) > len(current.evidence):
            # empate de confiança: mais evidência vence (determinístico)
            if candidate_rank == CONFIDENCE_RANK.get(current.confidence, 0):
                current.evidence = evidence[:6]
                current.value = rule.value
                current.note = rule.note
    return best
