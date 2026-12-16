"""Download das listas públicas usadas na classificação de provedor.

A classificação precisa de duas bases, ambas offline depois de baixadas:
  * faixas publicadas por provedor (AWS/GCP/Cloudflare/Azure) → `ip_range`
  * tabela de ASN (`iptoasn`) → número, país e organização → `asn_org`

Rode `asm fetch-ranges` em máquina com internet e copie `data/provider_ranges/` para o
ambiente isolado. Sem esses arquivos a ferramenta continua funcionando: cai para CNAME,
CDN (base embutida no dnsx) e IP interno.
"""

from __future__ import annotations

import json
import logging
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

log = logging.getLogger("asm")

USER_AGENT = "auto-asm/0.1 (+uso interno; contato: equipe de seguranca)"

# nome → (url, arquivo de destino, descrição)
SOURCES: dict[str, tuple[str, str, str]] = {
    "aws": (
        "https://ip-ranges.amazonaws.com/ip-ranges.json",
        "aws-ip-ranges.json",
        "faixas da AWS (formato ip-ranges.json)",
    ),
    "gcp": (
        "https://www.gstatic.com/ipranges/cloud.json",
        "gcp-cloud.json",
        "faixas do Google Cloud",
    ),
    "cloudflare": (
        "https://api.cloudflare.com/client/v4/ips",
        "cloudflare-ips.json",
        "faixas da Cloudflare (API oficial)",
    ),
    "azure": (
        "https://www.microsoft.com/en-us/download/details.aspx?id=56519",
        "azure-servicetags.json",
        "faixas do Azure (ServiceTags)",
    ),
    "asn": (
        "https://iptoasn.com/data/ip2asn-v4.tsv.gz",
        "asn.tsv.gz",
        "tabela de ASN (iptoasn): número, país e organização",
    ),
}


MANUAL_HINTS: dict[str, str] = {}

_AZURE_LINK = re.compile(
    r'https://download\.microsoft\.com/download/[A-Za-z0-9/-]+/ServiceTags_Public_\d+\.json',
    re.IGNORECASE,
)


@dataclass
class FetchResult:
    source: str
    path: Path
    bytes_written: int
    ok: bool
    error: str | None = None
    duration_ms: int = 0

    def as_dict(self) -> dict:
        return {
            "source": self.source,
            "path": str(self.path),
            "bytes": self.bytes_written,
            "ok": self.ok,
            "error": self.error,
            "duration_ms": self.duration_ms,
        }


def _validate(source: str, payload: bytes) -> str | None:
    """Confere que o arquivo baixado é o que esperamos (evita salvar página de erro)."""
    try:
        if source == "asn":
            if payload[:2] != b"\x1f\x8b":
                return "não parece gzip"
            return None
        data = json.loads(payload.decode("utf-8", errors="replace"))
    except (ValueError, UnicodeDecodeError) as exc:
        return f"JSON inválido: {exc}"
    if source == "cloudflare":
        if not isinstance(data, dict) or "result" not in data:
            return "resposta sem 'result'"
    elif source in ("aws", "gcp"):
        if not isinstance(data, dict) or "prefixes" not in data:
            return "resposta sem 'prefixes'"
    elif source == "azure":
        if not isinstance(data, dict) or "values" not in data:
            return "resposta sem 'values' (ServiceTags)"
    return None


def fetch_source(source: str, dest_dir: str | Path, *, timeout_s: int = 180) -> FetchResult:
    if source not in SOURCES:
        raise ValueError(f"fonte desconhecida: {source} (use: {', '.join(SOURCES)})")
    url, filename, _desc = SOURCES[source]
    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)
    path = dest / filename
    started = time.monotonic()
    try:
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(request, timeout=timeout_s) as response:
            payload = response.read()
        if source == "azure":
            links = _AZURE_LINK.findall(payload.decode("utf-8", errors="replace"))
            if not links:
                return FetchResult(source, path, 0, False,
                                   error="link oficial ServiceTags não encontrado na página Microsoft",
                                   duration_ms=int((time.monotonic() - started) * 1000))
            request = urllib.request.Request(links[0], headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(request, timeout=timeout_s) as response:
                payload = response.read()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return FetchResult(
            source,
            path,
            0,
            False,
            error=f"{type(exc).__name__}: {exc}",
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    problem = _validate(source, payload)
    if problem:
        return FetchResult(
            source,
            path,
            0,
            False,
            error=problem,
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    path.write_bytes(payload)
    return FetchResult(
        source,
        path,
        len(payload),
        True,
        duration_ms=int((time.monotonic() - started) * 1000),
    )


def fetch_all(dest_dir: str | Path, *, sources: list[str] | None = None, timeout_s: int = 180) -> list[FetchResult]:
    names = sources or list(SOURCES)
    return [fetch_source(name, dest_dir, timeout_s=timeout_s) for name in names]
