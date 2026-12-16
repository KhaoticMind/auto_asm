"""Coletor: httpx (sondagem HTTP — tier 1).

Divisão de responsabilidade entre httpx e tlsx (evita dado duplicado):
  * **httpx** = fatos de HTTP (status, título, tecnologias, servidor, CDN, hashes);
  * **tlsx**  = fatos de TLS/certificado (emissor, validade, SANs, serial).

Alvos: apenas hosts **já resolvidos** (A/AAAA/CNAME). Host que não resolve não recebe
requisição HTTP — não faz sentido e não gastaria tráfego com o alvo.

Princípio aplicado: grava-se **fato estável**, não medição volátil. `response time` e
`timestamp` de propósito NÃO viram observação — mudariam a cada rodada e poluiriam o
diff (o diff deve mostrar mudança de ambiente, não variação de latência).
"""

from __future__ import annotations

import re
import re
from pathlib import Path
from typing import Iterator, Sequence

from .. import __version__
from ..keys import canon_host, host_key
from ..runner import ToolRunResult
from ..store import Observation
from .base import Collector, CollectorContext

DEFAULT_UA = f"auto-asm/{__version__} (ASM interno autorizado)"


class HttpxCollector(Collector):
    name = "httpx"
    yield_expectation = "high"
    policy_argv_keys = ("-H",)   # o UA é identidade: muda o que o alvo responde
    tool = "httpx"
    tier = 1
    requires = ("dnsx",)
    description = "sondagem HTTP: status, título, tecnologias, servidor, CDN, hashes"

    def __init__(
        self, name: str | None = None, only_targets: Sequence[str] | None = None
    ) -> None:
        """`name`/`only_targets` permitem a passada da fase de fechamento (D85):
        caracterizar só os hosts recém-resolvidos, sem re-sondar os já medidos."""
        if name:
            self.name = name
        self._only_targets = {t for t in (only_targets or []) if t} or None

    # default de classe: subclasses que não chamam `super().__init__` (ex.:
    # EndpointHttpCollector) ainda precisam encontrar o atributo
    _only_targets: set[str] | None = None

    def targets(self, ctx: CollectorContext) -> list[str]:
        # só host que RESOLVEU: sem DNS não há o que sondar (e insistir custa timeout)
        hosts = ctx.store.resolved_hosts(ctx.run_id, scope=ctx.scope)
        if self._only_targets is not None:
            hosts = [h for h in hosts if h in self._only_targets]
        return hosts

    def argv(self, ctx: CollectorContext, input_path: Path) -> list[str]:
        cfg = ctx.cfg
        argv = [
            ctx.runner.tool_path(self.tool),
            "-l",
            str(input_path),
            "-json",
            "-silent",
            "-nc",
            "-duc",
            "-td",          # tecnologias (wappalyzer)
            "-server",
            "-title",
            "-location",    # cabeçalho Location (redirect)
            "-favicon",
            "-jarm",
            "-hash",
            "md5",
            "-cname",
            "-t",
            str(cfg.http_threads),
            "-rl",
            str(cfg.http_rate_limit),
            "-timeout",
            str(cfg.http_timeout_s),
            "-retries",
            str(cfg.http_retries),
        ]
        if cfg.http_probe_ports:
            argv += ["-p", cfg.http_probe_ports]
        if cfg.http_follow_redirects:
            argv.append("-fr")
        if cfg.http_tls_grab:
            argv.append("-tls-grab")
        if cfg.http_include_headers:
            # sem isto não há como ver a aplicação atrás de WAF/F5 (o Server é reescrito)
            argv.append("-irh")
        if cfg.http_include_chain:
            argv.append("-include-chain")
        ua = cfg.http_user_agent or DEFAULT_UA
        argv += ["-H", f"User-Agent: {ua}"]
        return argv

    # Camada em que esta instância grava. O `httpx` mede HOST (`/`) por padrão; a subclasse
    # de endpoint mede CAMINHO — e usa exatamente o mesmo parser, com as mesmas regras de
    # privacidade. Reimplementar isso seria criar duas verdades sobre header/cookie.
    entity_type = "host"

    def key_for(self, host: str, obj: dict) -> str:
        return host_key(host)

    def label_for(self, host: str, obj: dict) -> str:
        return host

    def parse(
        self, ctx: CollectorContext, result: ToolRunResult, inputs: Sequence[str]
    ) -> Iterator[Observation]:
        self._fonte_tech = f"httpx@{ctx.runner.version('httpx') or '?'}"
        for obj in result.json_lines():
            host = canon_host(obj.get("input") or obj.get("host") or "")
            if not host:
                continue
            yield from self.parse_item(ctx, obj, host)

    def parse_item(
        self, ctx: CollectorContext, obj: dict, host: str
    ) -> Iterator[Observation]:
        key = self.key_for(host, obj)
        entity_type = self.entity_type
        label = self.label_for(host, obj)
        for observacao in self._item_observations(obj, key, entity_type, label):
            yield observacao

    def _item_observations(
        self, obj: dict, key: str, entity_type: str, label: str
    ) -> Iterator[Observation]:
        stack = (key, entity_type, label)
        url = obj.get("url")
        if url:
            # `http_url` passa pelo sanitizador: URL de CAMINHO pode trazer query, e query
            # carrega token/sessão (`/login?token=...`). Ficou visível quando o passo de
            # endpoint começou a sondar URL em vez de host.
            yield (*stack, "http_url", _sanitize_value("http_url", str(url)))
        scheme = obj.get("scheme")
        if scheme:
            yield (*stack, "http_scheme", str(scheme))
        port = obj.get("port")
        if port:
            yield (*stack, "http_port", str(port))
        if obj.get("failed"):
            yield (*stack, "flag", "http_falhou")
            return

        for field, attribute in (
            ("status_code", "http_status"),
            ("title", "http_title"),
            ("webserver", "http_server"),
            ("content_type", "http_content_type"),
            ("content_length", "http_content_length"),
            ("location", "http_location"),
            ("favicon", "http_favicon_hash"),
            ("jarm_hash", "jarm_hash"),
            ("cdn_name", "cdn"),
            ("cdn_type", "cdn_type"),
        ):
            value = obj.get(field)
            if value in (None, "", 0):
                continue
            texto = str(value) if not isinstance(value, str) else value
            if attribute in _URL_ATTRS:
                # `location` de redirect carrega query com token (`/login?token=...`).
                # Estes campos ficavam FORA do sanitizador dos headers — falha antiga que
                # a camada de endpoint expôs ao sondar URL em vez de host.
                texto = _sanitize_value(attribute, texto)
            yield (*stack, attribute, texto)

        for tech in obj.get("tech") or []:
            if tech:
                yield (*stack, "tech", str(tech))
        if obj.get("tech"):
            # procedência do motor de fingerprint (dois motores, um fato): o relatório
            # mostra quem mediu, e o audit consegue separar "mudou a tecnologia" de
            # "mudou o motor que mede"
            yield (*stack, "tech_by", getattr(self, "_fonte_tech", "httpx"))

        body_md5 = (obj.get("hash") or {}).get("body_md5")
        if body_md5:
            yield (*stack, "http_body_md5", body_md5)

        # cadeia de redirects (quando -fr está ativo)
        for code in obj.get("chain_status_codes") or []:
            yield (*stack, "http_chain_status", str(code))
        yield from _header_observations(obj, key, entity_type, label)


# Headers que identificam a APLICAÇÃO/infra e sobrevivem a WAF que reescreve o `Server`.
# Lista EXPLÍCITA de propósito: prefixo genérico tipo `x_` acabaria guardando header
# customizado que pode carregar PII (`x_user_email`, `x_forwarded_user`).
_HEADER_ALLOW_EXACT = frozenset(
    {
        "server", "via", "location", "www_authenticate", "alt_svc",
        "strict_transport_security", "x_frame_options", "x_content_type_options",
        "x_powered_by", "x_generator", "x_aspnet_version", "x_aspnetmvc_version",
        "x_drupal_cache", "x_served_by", "x_cache", "x_cache_hits", "x_amz_cf_id",
        "x_amz_request_id", "x_azure_ref", "x_sharepointhealthscore", "sprequestguid",
        "x_jenkins", "x_sucuri_id", "x_iinfo", "x_varnish", "x_litespeed_cache",
        "x_turbo_charged_by", "x_waf_status", "cf_ray", "cf_cache_status",
        "x_ua_compatible", "x_aspnetmvc_version",
    }
)
# prefixos precisos (ferramentas/infra): continuam sendo nome de produto, não do cliente
_HEADER_ALLOW_PREFIXES = (
    "akamai", "x_akamai", "x_gitlab", "x_nexus", "x_confluence", "x_atlassian",
    "x_sap", "x_citrix", "x_nextjs", "x_vercel", "x_netlify", "x_outsystems",
    "x_drupal", "x_fd_", "x_horizon", "x_ords", "sap_",
)
# NUNCA gravar valor que possa ser credencial/sessão. Cookie vira só NOME.
_HEADER_DENY_SUBSTRINGS = (
    "token", "secret", "password", "passwd", "auth", "apikey", "api_key",
    "credential", "private", "session_id", "jwt", "bearer", "signature",
)
_MAX_HEADER_VALUE = 200
# campos que são URL e portanto passam pelo sanitizador de query
_URL_ATTRS = frozenset({"http_location", "http_url"})


def _cookie_name(set_cookie: str) -> str:
    """Só o NOME do cookie (o valor é sessão/credencial)."""
    first = set_cookie.split(";", 1)[0].strip()
    name = first.split("=", 1)[0].strip().lower()
    return name if name and len(name) <= 64 else ""


_LONG_TOKEN = re.compile(r"[A-Za-z0-9_\-\.]{24,}")


def _sanitize_value(name: str, text: str) -> str:
    """Redige o que pode ser credencial: query string de URL e string longa aleatória.

    Caso real: `location` de redirect com `?token=...`, e `x_amz_*` com assinatura. Guardar
    isso no banco seria transformar o ASM num vazadouro de credencial.
    """
    if "://" in text or text.startswith("/"):
        for sep in ("?", "#"):
            if sep in text:
                text = text.split(sep, 1)[0] + "?<redigido>"
                break
    return _LONG_TOKEN.sub("<redigido>", text)


def _header_observations(
    obj: dict, key: str, entity_type: str, label: str
) -> Iterator[Observation]:
    header = obj.get("header")
    if not isinstance(header, dict):
        return
    for raw_name, raw_value in sorted(header.items()):
        name = str(raw_name).strip().lower()
        values = raw_value if isinstance(raw_value, list) else [raw_value]
        if name == "set_cookie":
            for item in values:
                cookie = _cookie_name(str(item))
                if cookie:
                    yield (key, entity_type, label, "http_cookie", cookie)
            continue
        if any(bad in name for bad in _HEADER_DENY_SUBSTRINGS):
            continue
        if name not in _HEADER_ALLOW_EXACT and not any(
            name.startswith(prefix) for prefix in _HEADER_ALLOW_PREFIXES
        ):
            continue
        for item in values:
            text = " ".join(str(item).split())[:_MAX_HEADER_VALUE]
            text = _sanitize_value(name, text)
            if text:
                yield (key, entity_type, label, "http_header", f"{name}: {text}")
