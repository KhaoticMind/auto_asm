"""Classificação de provedor/ASN — offline, determinística e auditável.

Por que não usar `dnsx -asn`: ele **falha em silêncio**. Em teste real, o JSON saiu sem
nenhum campo `asn` e sem erro — um relatório baseado nisso diria "0 provedores" como se
fosse medição. O mesmo vale para qualquer enriquecimento por API em rede corporativa.

Estratégia (em ordem de precedência, sempre registrando o MÉTODO):

1. `internal`  — IP em faixa não roteável (RFC1918/CGNAT/ULA...), pelo próprio IP;
2. `cname`     — sufixo do CNAME (`.elb.amazonaws.com` → aws), offline e alta confiança;
3. `cdn`       — `dnsx -cdn` (base de CDNs embutida no binário, não usa rede);
4. `asn_org`   — organização do ASN (base `iptoasn`, consulta local);
5. `ip_range`  — faixa publicada pelo provedor (AWS/GCP/Cloudflare/Azure);
6. `unknown`   — não classificado (o relatório mostra quais faixas faltam cobrir).

Tudo é derivado de dados que **já estão no banco** (A/AAAA/CNAME), então a classificação
pode ser recalculada a qualquer momento com `asm annotate --run N`, sem recoletar.
"""

from __future__ import annotations

import gzip
import ipaddress
import json
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Sequence

from .keys import canon_domain

log = logging.getLogger("asm")

# ---------------------------------------------------------------- faixas internas

_INTERNAL_KINDS = ("rfc1918", "cgnat", "ula")

# (faixa, tipo). `rfc1918/cgnat/ula` = endereçamento interno de verdade;
# o resto é "reservado" (loopback, link-local, documentação, multicast...) e NÃO deve
# ser somado com interno: em ASM isso muda a leitura do achado.
_INTERNAL = [
    ("10.0.0.0/8", "rfc1918"),
    ("172.16.0.0/12", "rfc1918"),
    ("192.168.0.0/16", "rfc1918"),
    ("100.64.0.0/10", "cgnat"),
    ("169.254.0.0/16", "link-local"),
    ("127.0.0.0/8", "loopback"),
    ("0.0.0.0/8", "reservado"),
    ("192.0.0.0/24", "reservado"),
    ("192.0.2.0/24", "documentacao"),
    ("198.18.0.0/15", "benchmark"),
    ("198.51.100.0/24", "documentacao"),
    ("203.0.113.0/24", "documentacao"),
    ("224.0.0.0/4", "multicast"),
    ("240.0.0.0/4", "reservado"),
    ("::1/128", "loopback"),
    ("fc00::/7", "ula"),
    ("fe80::/10", "link-local"),
    ("2001:db8::/32", "documentacao"),
    ("ff00::/8", "multicast"),
]
_INTERNAL_NETS = [(ipaddress.ip_network(c), kind) for c, kind in _INTERNAL]

# ---------------------------------------------------------------- CNAME → provedor

# Mapa curado e best-effort: cresce conforme aparece em rodada real. O método fica
# registrado (`provider_method = cname`), então dá para auditar caso a caso.
CNAME_SUFFIX_MAP: dict[str, str] = {
    # AWS
    ".amazonaws.com": "aws",
    ".cloudfront.net": "aws",
    ".awsdns-": "aws",
    # Azure / Microsoft
    ".azurewebsites.net": "azure",
    ".cloudapp.azure.com": "azure",
    ".cloudapp.net": "azure",
    ".azurefd.net": "azure",
    ".trafficmanager.net": "azure",
    ".azurestaticapps.net": "azure",
    ".blob.core.windows.net": "azure",
    ".azure.com": "azure",
    ".azure-mobile.net": "azure",
    ".azureedge.net": "azure",
    ".windows.net": "azure",
    ".microsoftonline.com": "microsoft",
    ".sharepoint.com": "microsoft",
    ".office365.com": "microsoft",
    ".lync.com": "microsoft",
    ".outlook.com": "microsoft",
    ".microsoft.com": "microsoft",
    # Google
    ".googleusercontent.com": "gcp",
    ".googleapis.com": "gcp",
    ".appspot.com": "gcp",
    ".run.app": "gcp",
    ".cloud.goog": "gcp",
    ".firebaseapp.com": "gcp",
    ".web.app": "gcp",
    ".withgoogle.com": "gcp",
    ".1e100.net": "gcp",
    ".gvt1.com": "gcp",
    # CDNs
    ".cloudflare.net": "cloudflare",
    ".cloudflare.com": "cloudflare",
    ".workers.dev": "cloudflare",
    ".pages.dev": "cloudflare",
    ".akamai.net": "akamai",
    ".akamaiedge.net": "akamai",
    ".akamaitechnologies.com": "akamai",
    ".edgekey.net": "akamai",
    ".edgesuite.net": "akamai",
    ".akamaized.net": "akamai",
    ".fastly.net": "fastly",
    ".fastlylb.net": "fastly",
    ".azionedge.net": "azion",
    ".azioncdn.net": "azion",
    ".azion.com": "azion",
    ".stackpathdns.com": "stackpath",
    ".llnwd.net": "limelight",
    ".incapdns.net": "imperva",
    ".sucuri.net": "sucuri",
    # SaaS / PaaS
    ".salesforce.com": "salesforce",
    ".force.com": "salesforce",
    ".documentforce.com": "salesforce",
    ".my.salesforce.com": "salesforce",
    ".ondemand.com": "sap",
    ".sap.com": "sap",
    ".oraclecloud.com": "oracle",
    ".oracle.com": "oracle",
    ".cloud.ibm.com": "ibm",
    ".softlayer.com": "ibm",
    ".vmwarehorizon.com": "vmware",
    ".cloud.vmware.com": "vmware",
    ".github.io": "github",
    ".herokuapp.com": "heroku",
    ".vercel.app": "vercel",
    ".netlify.app": "netlify",
    ".ondigitalocean.app": "digitalocean",
    ".digitaloceanspaces.com": "digitalocean",
}

# ---------------------------------------------------------------- nome de CDN do dnsx

CDN_NAME_MAP: dict[str, str] = {
    "google": "gcp",
    "googlecloud": "gcp",
    "cloudflare": "cloudflare",
    "amazon": "aws",
    "aws": "aws",
    "cloudfront": "aws",
    "azure": "azure",
    "microsoft": "azure",
    "akamai": "akamai",
    "fastly": "fastly",
    "azion": "azion",
    "imperva": "imperva",
    "incapsula": "imperva",
    "sucuri": "sucuri",
    "stackpath": "stackpath",
    "limelight": "limelight",
    "cdn77": "cdn77",
    "bunny": "bunny",
    "gcore": "gcore",
    "keycdn": "keycdn",
    "edgecast": "edgecast",
    "verizon": "edgecast",
    "tencent": "tencent",
    "alibaba": "alibaba",
    "huawei": "huawei",
    "quantil": "quantil",
}

# ---------------------------------------------------------------- ASN org → provedor

ASN_ORG_KEYWORDS: list[tuple[str, str]] = [
    ("amazon", "aws"),
    ("amazonaws", "aws"),
    ("cloudfront", "aws"),
    ("microsoft", "azure"),
    ("azure", "azure"),
    ("google", "gcp"),
    ("cloudflare", "cloudflare"),
    ("akamai", "akamai"),
    ("fastly", "fastly"),
    ("azion", "azion"),
    ("salesforce", "salesforce"),
    ("sap se", "sap"),
    ("sap ", "sap"),
    ("oracle", "oracle"),
    ("softlayer", "ibm"),
    ("ibm", "ibm"),
    ("vmware", "vmware"),
    ("digitalocean", "digitalocean"),
    ("heroku", "heroku"),
    ("vercel", "vercel"),
    ("netlify", "netlify"),
    ("limelight", "limelight"),
    ("incapsula", "imperva"),
    ("imperva", "imperva"),
    ("sucuri", "sucuri"),
    ("tencent", "tencent"),
    ("alibaba", "alibaba"),
    ("huawei", "huawei"),
    ("tivit", "tivit"),
    ("vultr", "vultr"),
    ("scala data centers", "scala"),
    ("equinix", "equinix"),
    ("telefonica", "telefonica"),
    ("algar", "algar"),
    ("embratel", "embratel"),
    ("claro", "claro"),
    ("tim celular", "tim"),
    ("lumen", "lumen"),
    ("level 3", "lumen"),
    ("centurylink", "lumen"),
    ("cogent", "cogent"),
    ("ntt ", "ntt"),
    ("gtt ", "gtt"),
    ("seaborn", "seaborn"),
    ("globo", "globo"),
    ("uol", "uol"),
    ("nic.br", "nic.br"),
    ("registro.br", "nic.br"),
    ("universidade", "academico"),
    ("federal", "academico"),
]

PROVIDER_LABELS: dict[str, str] = {
    "internal": "IP interno (não roteável)",
    "reservado": "faixa reservada/documentação",
    "aws": "AWS",
    "azure": "Microsoft Azure",
    "gcp": "Google Cloud",
    "cloudflare": "Cloudflare",
    "akamai": "Akamai",
    "fastly": "Fastly",
    "azion": "Azion",
    "microsoft": "Microsoft 365",
    "salesforce": "Salesforce",
    "sap": "SAP",
    "oracle": "Oracle Cloud",
    "ibm": "IBM Cloud",
    "vmware": "VMware",
    "github": "GitHub",
    "heroku": "Heroku",
    "vercel": "Vercel",
    "netlify": "Netlify",
    "digitalocean": "DigitalOcean",
    "imperva": "Imperva",
    "sucuri": "Sucuri",
    "stackpath": "StackPath",
    "limelight": "Limelight",
    "tivit": "TIVIT",
    "vultr": "Vultr",
    "scala": "Scala Data Centers",
    "claro": "Claro",
    "tim": "TIM",
    "telefonica": "Telefônica/Vivo",
    "algar": "Algar Telecom",
    "embratel": "Embratel",
    "lumen": "Lumen/Level3",
    "cogent": "Cogent",
    "ntt": "NTT",
    "gtt": "GTT",
    "seaborn": "Seaborn",
    "globo": "Globo",
    "uol": "UOL",
    "nic.br": "NIC.br",
    "academico": "rede acadêmica",
    "unknown": "não classificado",
}


def provider_label(slug: str) -> str:
    """Rótulo legível; slug desconhecido vira forma apresentável (nunca inventa provedor)."""
    if slug in PROVIDER_LABELS:
        return PROVIDER_LABELS[slug]
    if len(slug) <= 5:
        return slug.upper()
    return slug.replace("-", " ").replace("_", " ").title()


# ---------------------------------------------------------------- veredito


@dataclass
class Verdict:
    provider: str = "unknown"
    method: str = "unknown"
    detail: str | None = None
    asn: int | None = None
    asn_org: str | None = None
    asn_country: str | None = None
    all_providers: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "provider": self.provider,
            "method": self.method,
            "detail": self.detail,
            "asn": self.asn,
            "asn_org": self.asn_org,
            "asn_country": self.asn_country,
            "all_providers": self.all_providers,
        }


def classify_ip(ip: str) -> tuple[str, str] | None:
    """(`internal`|`reservado`, tipo) se o IP não for roteável globalmente."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for net, kind in _INTERNAL_NETS:
        if addr.version == net.version and addr in net:
            return ("internal" if kind in _INTERNAL_KINDS else "reservado"), kind
    return None


def provider_from_cname(value: str) -> str | None:
    v = (value or "").strip().lower().rstrip(".")
    for suffix, provider in CNAME_SUFFIX_MAP.items():
        if v.endswith(suffix):
            return provider
    return None


def provider_from_cdn_name(name: str | None) -> str | None:
    if not name:
        return None
    slug = re.sub(r"[^a-z0-9]", "", str(name).lower())
    if not slug:
        return None
    if slug in CDN_NAME_MAP:
        return CDN_NAME_MAP[slug]
    for key, provider in CDN_NAME_MAP.items():
        if key in slug:
            return provider
    return slug  # nome desconhecido: usa o próprio rótulo do dnsx


def provider_from_asn_org(org: str | None) -> str | None:
    if not org:
        return None
    low = org.lower()
    for keyword, provider in ASN_ORG_KEYWORDS:
        if keyword in low:
            return provider
    return None


# ---------------------------------------------------------------- ASN (iptoasn)

ASN_DB_CANDIDATES = (
    "asn.tsv",
    "asn.tsv.gz",
    "ip2asn-v4.tsv",
    "ip2asn-v4.tsv.gz",
)


def find_asn_db(directory: Path) -> Path | None:
    for name in ASN_DB_CANDIDATES:
        path = Path(directory) / name
        if path.exists():
            return path
    return None


def lookup_asns(ips: Iterable[str], tsv_path: Path) -> dict[str, tuple[int, str, str]]:
    """`ip -> (asn, país, organização)`. Streaming com merge-join: não carrega 30 MB.

    O arquivo do iptoasn é ordenado por IP inicial, então basta percorrê-lo uma vez
    enquanto avançamos por uma lista ordenada de IPs consultados.
    """
    queries: list[tuple[int, str]] = []
    for raw in set(ips or ()):
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError:
            continue
        if addr.version == 4:
            queries.append((int(addr), raw))
    if not queries:
        return {}
    queries.sort()

    path = Path(tsv_path)
    opener = gzip.open if path.suffix == ".gz" else open
    out: dict[str, tuple[int, str, str]] = {}
    idx = 0
    try:
        with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                parts = line.rstrip("\n").split("\t")
                if len(parts) < 3:
                    continue
                try:
                    start = int(ipaddress.ip_address(parts[0]))
                    end = int(ipaddress.ip_address(parts[1]))
                except ValueError:
                    continue
                # consultas que ficaram em buraco não têm ASN
                while idx < len(queries) and queries[idx][0] < start:
                    idx += 1
                if idx >= len(queries):
                    break
                j = idx
                while j < len(queries) and queries[j][0] <= end:
                    try:
                        asn = int(parts[2])
                    except ValueError:
                        asn = 0
                    country = parts[3] if len(parts) > 3 else ""
                    if country.lower() in ("none", "-", "unknown"):
                        country = ""  # iptoasn usa 'None' para espaço não roteável
                    org = parts[4].strip() if len(parts) > 4 else ""
                    out[queries[j][1]] = (asn, country, org)
                    j += 1
                idx = j
                if idx >= len(queries):
                    break
    except OSError as exc:
        log.warning("base de ASN ilegível (%s): %s", path, exc)
        return {}
    return out


# ---------------------------------------------------------------- faixas publicadas


def _iter_range_entries(payload: dict, default_provider: str) -> Iterable[tuple[str, str, str | None]]:
    """Suporta os formatos oficiais: AWS, GCP, Cloudflare e Azure ServiceTags."""
    if "prefixes" in payload:  # AWS ip-ranges.json / GCP cloud.json
        for item in payload.get("prefixes") or []:
            cidr = item.get("ip_prefix") or item.get("ipv4Prefix") or item.get("ipv6_prefix") or item.get("ipv6Prefix")
            if not cidr:
                continue
            service = item.get("service") or item.get("service_name") or item.get("scope")
            provider = default_provider
            if default_provider == "aws" and service:
                provider = "aws"
            yield cidr, provider, str(service) if service else None
        for item in payload.get("ipv6_prefixes") or []:
            cidr = item.get("ipv6_prefix")
            if cidr:
                yield cidr, default_provider, str(item.get("service") or "") or None
    elif "result" in payload and isinstance(payload["result"], dict):  # Cloudflare API
        for key in ("ipv4_cidrs", "ipv6_cidrs"):
            for cidr in payload["result"].get(key) or []:
                yield cidr, default_provider, None
    elif "values" in payload:  # Azure ServiceTags
        for item in payload.get("values") or []:
            props = item.get("properties") or {}
            for cidr in props.get("addressPrefixes") or []:
                yield cidr, default_provider, str(item.get("name") or "") or None
    else:
        # mapa simples: {"aws": ["1.2.3.0/24", ...]}
        for provider, cidrs in payload.items():
            if isinstance(cidrs, list):
                for cidr in cidrs:
                    yield str(cidr), str(provider).lower(), None


# Ordem importa: o padrão mais específico vem primeiro (`cloudflare` antes de `cloud`).
_FILENAME_HINTS: tuple[tuple[str, str], ...] = (
    ("cloudflare", "cloudflare"),
    ("akamai", "akamai"),
    ("fastly", "fastly"),
    ("azion", "azion"),
    ("salesforce", "salesforce"),
    ("oracle", "oracle"),
    ("digitalocean", "digitalocean"),
    ("servicetags", "azure"),
    ("azure", "azure"),
    ("microsoft", "azure"),
    ("amazon", "aws"),
    ("aws", "aws"),
    ("gcp", "gcp"),
    ("google", "gcp"),
    ("cloud", "gcp"),  # genérico: sempre por último
)


def _provider_from_filename(name: str) -> str:
    low = name.lower()
    for needle, provider in _FILENAME_HINTS:
        if needle in low:
            return provider
    return Path(name).stem.lower()


def load_range_files(directory: str | Path | None) -> list[tuple[ipaddress._BaseNetwork, str, str | None]]:
    """Carrega faixas publicadas de `*.json`, `*.txt` (`cidr<TAB>provedor`) e `*.csv`."""
    out: list[tuple[ipaddress._BaseNetwork, str, str | None]] = []
    if not directory:
        return out
    folder = Path(directory)
    if not folder.is_dir():
        return out
    for path in sorted(folder.iterdir()):
        if path.name.startswith(("asn", "ip2asn")):
            continue
        provider = _provider_from_filename(path.name)
        entries: list[tuple[str, str, str | None]] = []
        try:
            if path.suffix == ".json":
                entries = list(_iter_range_entries(json.loads(path.read_text(encoding="utf-8")), provider))
            elif path.suffix in (".txt", ".tsv", ".csv"):
                for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = re.split(r"[\t,; ]+", line)
                    if len(parts) >= 2:
                        entries.append((parts[0], parts[1].lower(), None))
                    elif len(parts) == 1:
                        entries.append((parts[0], provider, None))
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            log.warning("faixas de provedor ignoradas (%s): %s", path, exc)
            continue
        for cidr, prov, detail in entries:
            try:
                out.append((ipaddress.ip_network(cidr, strict=False), prov, detail))
            except ValueError:
                continue
    return out


def is_platform_name(name: str) -> str | None:
    """Se o nome pertence ao espaço de um provedor de nuvem/plataforma, devolve o provedor.

    Ex.: `brazilsouth-01.azurewebsites.net` e `azurewebsites.net` são **da Microsoft**, não
    do cliente: certificado compartilhado de App Service não é dependência do cliente e
    não deve poluir a lista de evidências de terceiros.
    """
    n = canon_domain(name)
    if not n:
        return None
    return provider_from_cname(n) or provider_from_cname("." + n)


def provider_from_ip(ip: str, ranges: Sequence[tuple]) -> tuple[str, str | None] | None:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for net, provider, detail in ranges:
        if addr.version == net.version and addr in net:
            return provider, detail
    return None


# ---------------------------------------------------------------- classificação


def classify_host(
    *,
    ips: Iterable[str] = (),
    cnames: Iterable[str] = (),
    cdn_names: Iterable[str] = (),
    asn_info: dict[str, tuple[int, str, str]] | None = None,
    ranges: Sequence[tuple] = (),
) -> Verdict:
    """Classifica o host por evidência, na ordem de precedência documentada."""
    verdict = Verdict()
    ips = [i for i in ips if i]
    cnames = [c for c in cnames if c]
    found: list[tuple[str, str, str | None]] = []  # (provider, method, detail)

    # 1) interno tem prioridade absoluta: é o achado de maior risco
    for ip in ips:
        hit = classify_ip(ip)
        if hit:
            kind = hit[1]
            found.append((hit[0], "internal" if hit[0] == "internal" else "reserved", kind))
            break

    # 2) CNAME (alta confiança, offline)
    for cname in cnames:
        prov = provider_from_cname(cname)
        if prov:
            found.append((prov, "cname", cname))
            break

    # 3) CDN detectado pelo dnsx (base embutida, sem rede)
    for name in cdn_names:
        prov = provider_from_cdn_name(name)
        if prov:
            found.append((prov, "cdn", str(name)))
            break

    # 4) organização do ASN
    if asn_info:
        for ip in ips:
            info = asn_info.get(ip)
            if info:
                verdict.asn, verdict.asn_country, verdict.asn_org = info[0], info[1], info[2]
                prov = provider_from_asn_org(verdict.asn_org)
                if prov:
                    found.append((prov, "asn_org", verdict.asn_org))
                break

    # 5) faixa publicada pelo provedor
    for ip in ips:
        hit = provider_from_ip(ip, ranges)
        if hit:
            found.append((hit[0], "ip_range", hit[1]))
            break

    if found:
        verdict.provider, verdict.method, verdict.detail = found[0]
    verdict.all_providers = sorted({p for p, _m, _d in found})
    return verdict


# ---------------------------------------------------------------- cache de faixas

_RANGE_CACHE: dict[str, tuple[float, list]] = {}


def cached_ranges(directory: str | Path | None) -> list:
    """Carrega as faixas uma vez por processo (arquivos mudam raramente)."""
    if not directory:
        return []
    key = str(directory)
    folder = Path(directory)
    stamp = 0.0
    if folder.is_dir():
        stamp = max((p.stat().st_mtime for p in folder.iterdir()), default=0.0)
    cached = _RANGE_CACHE.get(key)
    if cached and cached[0] == stamp:
        return cached[1]
    ranges = load_range_files(folder)
    _RANGE_CACHE[key] = (stamp, ranges)
    return ranges
