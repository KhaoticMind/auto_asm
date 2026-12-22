"""Coletor: superfície **DECLARADA** pelo dono — tier 1 (decisões D41/D42).

Busca, **1× por host por rodada**, uma lista versionada de arquivos que a própria
organização publica:

* **core** — `/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt`;
* **ampliado** — `/.well-known/openid-configuration`, `/crossdomain.xml`;
* **emergente** — `/agents.txt`, `/.well-known/agents.txt`, `/agents.json`, `/llms.txt`,
  `/ai.txt`.

Por que isto é um passo próprio, e não parte do crawl:

* **determinístico** — 2 a 10 requisições por host, sem escalonador de crawl. O crawl é uma
  *amostra* (medido: 38–43% das sementes nunca alcançadas, e 3× de variação de profundidade
  por host alcançado); este passo é *censo* do que é declarado;
* **tira o acoplamento** `-kf all` ↔ profundidade ≥ 3, que empurrou o crawl para um percurso
  que não termina;
* **é o sinal mais forte que existe** — o dono dizendo onde estão as coisas.

Decisões que valem registro:

* **`declared_by` é PROCEDÊNCIA, não tipo** (D42): o caminho vindo de arquivo declarado ganha
  `declared_by = robots|sitemap|openid` e o `endpoint_kind` continua **medido** — é o que
  preserva a pergunta *"quais caminhos que o dono declarou respondem 200?"*;
* **2xx é "existe"; 3xx é redirecionamento, não arquivo** — contar redirect como encontrado
  inventou 432 "arquivos" numa rodada real (login/home devolvendo 302 para qualquer caminho);
* **hash, não conteúdo**: do arquivo guardamos `declared_sha256` + tamanho (o corpo não entra
  no banco) — "o robots mudou" fica diffável sem inflar o banco;
* **privacidade**: do `security.txt` guardamos **tipo** de contato (`contact:mailto`), nunca o
  valor — endereço é PII e o banco não guarda PII;
* **regra com curinga não vira endpoint** (`Disallow: /admin/*` não é um caminho concreto);
  ela é contada, não inventada;
* **sitemaps declarados** (dentro do robots, e índices aninhados) são buscados por HTTP
  **stdlib** de forma limitada (`published_max_sitemap_fetches`), com descompressão `gzip`.
  Isso é trabalho de rede dentro do `parse`, como o probe de RCODE do `dnsx`: o que ficar de
  fora é **contado**, nunca omitido.
"""

from __future__ import annotations

import gzip
import codecs
import contextlib
import hashlib
import json
import re
import signal
import threading
import time
import urllib.error
import urllib.request
import zlib
from collections import deque
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Iterator, Sequence
from urllib.parse import urlsplit

from ..keys import canon_path, endpoint_key, host_key
from ..runner import ToolRunResult
from ..store import Observation
from .base import Collector, CollectorContext
from .httpx import DEFAULT_UA
from .katana import _split_url
from .webtargets import web_seeds

CATALOG_VERSION = "v1"

# `(caminho, grupo, nome)` — nome é a procedência gravada em `declared_by`
DECLARED_FILES: tuple[tuple[str, str, str], ...] = (
    ("/robots.txt", "core", "robots"),
    ("/sitemap.xml", "core", "sitemap"),
    ("/.well-known/security.txt", "core", "security"),
    ("/.well-known/openid-configuration", "extended", "openid"),
    ("/crossdomain.xml", "extended", "crossdomain"),
    ("/agents.txt", "emerging", "agents"),
    ("/.well-known/agents.txt", "emerging", "agents"),
    ("/agents.json", "emerging", "agents"),
    ("/llms.txt", "emerging", "llms"),
    ("/ai.txt", "emerging", "ai"),
)

_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)
_SITEMAP_BLOCK_RE = re.compile(r"<sitemap\b.*?</sitemap>", re.I | re.S)
_CROSSDOMAIN_WILD_RE = re.compile(
    r"""allow-access-from[^>]*domain\s*=\s*["']\s*\*\s*["']""", re.I
)
_OIDC_CAMPOS = (
    "issuer",
    "authorization_endpoint",
    "token_endpoint",
    "jwks_uri",
    "userinfo_endpoint",
    "end_session_endpoint",
    "registration_endpoint",
    "device_authorization_endpoint",
    "introspection_endpoint",
)
_OIDC_ENDPOINTS = (
    "authorization_endpoint",
    "token_endpoint",
    "jwks_uri",
    "userinfo_endpoint",
    "end_session_endpoint",
)


# ------------------------------------------------------------------ parsers (puros)


def parse_robots(texto: str) -> tuple[list[tuple[str, str]], list[str], int]:
    """(caminhos com regra, sitemaps declarados, regras com curinga ignoradas)."""
    caminhos: list[tuple[str, str]] = []
    sitemaps: list[str] = []
    curinga = 0
    for linha in texto.splitlines():
        linha = linha.split("#", 1)[0].strip()
        if not linha:
            continue
        campo, _, valor = linha.partition(":")
        campo, valor = campo.strip().lower(), valor.strip()
        if campo in ("disallow", "allow") and valor:
            if not valor.startswith("/") or "*" in valor or "$" in valor:
                curinga += 1
                continue
            caminhos.append((valor, campo))
        elif campo == "sitemap" and valor:
            sitemaps.append(valor)
    return caminhos, sitemaps, curinga


def parse_sitemap(texto: str) -> tuple[list[str], list[str]]:
    """(URLs publicadas, sitemaps aninhados). Regex tolerante: erro de parse = menos
    caminho declarado, nunca fato inventado."""
    aninhados: list[str] = []
    for bloco in _SITEMAP_BLOCK_RE.findall(texto):
        aninhados.extend(_LOC_RE.findall(bloco))
    todas = _LOC_RE.findall(texto)
    urls = [url for url in todas if url not in aninhados]
    return urls, aninhados


def parse_security_txt(texto: str) -> dict[str, str]:
    """`Expires` e **tipo** de contato (nunca o valor: endereço é PII)."""
    # campos REPETÍVEIS (o RFC 9116 permite vários `Contact:`): acumular, não sobrescrever —
    # sobrescrever esconderia um segundo canal de contato
    campos: dict[str, list[str]] = {}
    for linha in texto.splitlines():
        linha = linha.split("#", 1)[0].strip()
        if not linha or ":" not in linha:
            continue
        campo, _, valor = linha.partition(":")
        campos.setdefault(campo.strip().lower(), []).append(valor.strip())
    saida: dict[str, str] = {}
    if campos.get("expires"):
        saida["expires"] = campos["expires"][-1]
    tipos = set()
    for campo in ("contact", "canonical", "policy", "encryption", "acknowledgments", "hiring"):
        for valor in campos.get(campo, []):
            _tipo_seguranca(campo, valor, tipos)
    if tipos:
        saida["contato_tipos"] = ",".join(sorted(tipos))
    return saida


def _tipo_seguranca(campo: str, valor: str, tipos: set[str]) -> None:
    """Só o TIPO do alvo (mailto/url/tel), nunca o valor: o banco não guarda PII."""
    baixo = valor.lower()
    if baixo.startswith("mailto:"):
        tipos.add(f"{campo}:mailto")
    elif baixo.startswith(("http://", "https://")):
        tipos.add(f"{campo}:url")
    elif baixo.startswith("tel:"):
        tipos.add(f"{campo}:tel")
    else:
        tipos.add(f"{campo}:outro")


def parse_openid(texto: str) -> dict[str, str]:
    try:
        dados = json.loads(texto)
    except (TypeError, ValueError):
        return {}
    if not isinstance(dados, dict):
        return {}
    return {
        campo: str(dados[campo])
        for campo in _OIDC_CAMPOS
        if isinstance(dados.get(campo), (str, int))
    }


def crossdomain_wildcard(texto: str) -> bool:
    return bool(_CROSSDOMAIN_WILD_RE.search(texto))


def _expirado(valor: str) -> bool:
    texto = valor.strip().replace("Z", "+00:00")
    try:
        quando = datetime.fromisoformat(texto)
    except ValueError:
        return False
    if quando.tzinfo is None:
        quando = quando.replace(tzinfo=timezone.utc)
    return quando < datetime.now(timezone.utc)


def _sitemap_in_scope(url: str, scope) -> bool:
    try:
        parsed = urlsplit(url)
        parts = _split_url(url)
        return bool(parsed.scheme.lower() in ("http", "https") and not parsed.username
                    and not parsed.password and parts and scope.domain_in_scope(parts[0]))
    except ValueError:
        return False


class _ScopedRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self, scope):
        self.scope = scope

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not _sitemap_in_scope(newurl, self.scope):
            raise urllib.error.HTTPError(newurl, code, "redirect fora do escopo", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class _SitemapStream(HTMLParser):
    """Extrai loc incrementalmente, sem materializar o documento XML inteiro."""
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack = []
        self.buffer = None
        self.nested = False
        self.urls = []
        self.indexes = []

    def handle_starttag(self, tag, attrs):
        tag = tag.rsplit(":", 1)[-1]
        if tag == "loc":
            self.buffer = []
            self.nested = "sitemap" in self.stack
        self.stack.append(tag)

    def handle_data(self, data):
        if self.buffer is not None:
            self.buffer.append(data)

    def handle_endtag(self, tag):
        tag = tag.rsplit(":", 1)[-1]
        if tag == "loc" and self.buffer is not None:
            value = "".join(self.buffer).strip()
            if value:
                (self.indexes if self.nested else self.urls).append(value)
            self.buffer = None
        if tag in self.stack:
            del self.stack[len(self.stack) - 1 - self.stack[::-1].index(tag):]


class _PrefixReader:
    def __init__(self, prefix, stream):
        self.prefix = prefix
        self.stream = stream

    def read(self, size=-1):
        if size < 0:
            data, self.prefix = self.prefix, b""
            return data + self.stream.read()
        head, self.prefix = self.prefix[:size], self.prefix[size:]
        read = getattr(self.stream, "read1", self.stream.read)
        return head + (read(size - len(head)) if len(head) < size else b"")

    def read1(self, size=-1):
        return self.read(size)


@contextlib.contextmanager
def _sitemap_deadline(deadline):
    """No POSIX/CLI, interrompe inclusive servidor que envia cabeçalhos lentamente."""
    supported = (hasattr(signal, "setitimer") and hasattr(signal, "SIGALRM")
                 and threading.current_thread() is threading.main_thread())
    if not supported or signal.getitimer(signal.ITIMER_REAL)[0] > 0:
        yield
        return
    previous = signal.getsignal(signal.SIGALRM)

    def expired(_signum, _frame):
        raise TimeoutError("prazo de sitemap atingido")

    signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, max(0.001, deadline - time.monotonic()))
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def _fetch_sitemap(url: str, *, timeout: float, max_bytes: int, scope, deadline: float):
    """Lê sitemap em fluxo; 0 remove o teto de bytes, mantendo prazo e escopo.

    Devolve `(urls, indexes, completo, motivo)`: quando incompleto, `motivo` diz
    POR QUÊ (prazo/teto/parse/exceção) — a contagem de falhas já existia, mas
    "2 sitemaps falharam" sem QUAIS repetiu por 4 rodadas (§10.3/16) e ação exige
    saber se são os mesmos todo mês.
    """
    if not _sitemap_in_scope(url, scope):
        return None
    parser = _SitemapStream()

    def partial(motivo: str):
        return parser.urls, parser.indexes, False, motivo

    pedido = urllib.request.Request(url, headers={"User-Agent": DEFAULT_UA,
        "Accept": "application/xml,text/xml,text/plain,*/*", "Accept-Encoding": "gzip"})
    try:
        with _sitemap_deadline(deadline), contextlib.ExitStack() as stack:
            response = stack.enter_context(
                urllib.request.build_opener(_ScopedRedirect(scope)).open(pedido, timeout=timeout)
            )
            prefix = response.read(2)
            source = _PrefixReader(prefix, response)
            if response.headers.get("Content-Encoding", "").lower() == "gzip" or prefix == b"\x1f\x8b":
                source = stack.enter_context(gzip.GzipFile(fileobj=source))
            decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
            size = 0
            while True:
                if time.monotonic() >= deadline:
                    return partial("prazo de leitura atingido")
                data = getattr(source, "read1", source.read)(65536)
                if not data:
                    break
                size += len(data)
                if max_bytes > 0 and size > max_bytes:
                    keep = max(0, len(data) - (size - max_bytes))
                    parser.feed(decoder.decode(data[:keep]))
                    return partial("teto de bytes (published_max_bytes)")
                parser.feed(decoder.decode(data))
            parser.feed(decoder.decode(b"", final=True))
            parser.close()
            if parser.buffer is not None:
                return partial("XML truncado (parse incompleto)")
            return parser.urls, parser.indexes, True, None
    except (urllib.error.URLError, OSError, ValueError, EOFError, zlib.error) as exc:
        # TimeoutError (prazo via SIGALRM) é subclasse de OSError: o texto do
        # próprio erro ("prazo de sitemap atingido") já diz o motivo.
        return partial(f"{type(exc).__name__}: {str(exc)[:160]}")


# ------------------------------------------------------------------ coletor


class PublishedCollector(Collector):
    name = "published"
    tool = "httpx"
    tier = 1

    def run(self, ctx: CollectorContext):
        stats = super().run(ctx)
        incomplete = getattr(self, "_sitemap_incomplete", 0)
        if incomplete and stats.status == "ok":
            stats.status = "done_with_errors"
            stats.reason = f"{incomplete} sitemap(s) falharam ou ficaram pendentes"
        return stats
    requires = ("httpx",)
    target_kind = "host"
    policy_attrs = ("published_catalog", "published_groups")
    policy_argv_keys = ("-H",)
    yield_expectation = "low"
    description = "arquivos declarados pelo dono (robots/sitemap/security/openid/agents)"

    def __init__(self) -> None:
        self._catalogo: list[tuple[str, str, str]] = []
        self._grupos = ""
        self._seeds = 0
        self._truncated = 0
        self._medidos = 0
        self._presentes = 0
        self._ausentes = 0
        self._redirects = 0
        self._soft = 0
        self._sem_resposta = 0
        self._regras_amplas = 0
        self._sitemaps: list[str] = []
        self._sitemaps_buscados = 0
        self._declarados: set[str] = set()
        self._fora = 0

    def _selecionados(self, ctx: CollectorContext) -> list[tuple[str, str, str]]:
        grupos = {
            g.strip().lower()
            for g in str(ctx.cfg.published_groups or "").split(",")
            if g.strip()
        }
        self._grupos = ",".join(sorted(grupos))
        return [(c, g, n) for c, g, n in DECLARED_FILES if g in grupos]

    def targets(self, ctx: CollectorContext) -> list[str]:
        self._catalogo = self._selecionados(ctx)
        if not self._catalogo:
            return []
        seeds, total, truncados = web_seeds(ctx, limit=int(ctx.cfg.endpoint_max_hosts))
        self._seeds, self._truncated = total, truncados
        if truncados:
            ctx.logger.warning(
                "%s: %d host(s) além de endpoint_max_hosts ficaram fora "
                "(registrado na cobertura)",
                self.name,
                truncados,
            )
        urls: list[str] = []
        for seed in seeds:
            for caminho, _grupo, _nome in self._catalogo:
                urls.append(f"{seed}{caminho}")
        return urls

    def argv(self, ctx: CollectorContext, input_path: Path) -> list[str]:
        cfg = ctx.cfg
        # `-irr` inclui o corpo no JSON do httpx (verificado): o parser precisa do conteúdo
        # para extrair caminhos, e a proveniência continua sendo um tool_run do httpx.
        argv = [
            ctx.runner.tool_path(self.tool),
            "-l",
            str(input_path),
            "-json",
            "-irr",
            "-silent",
            "-nc",
            "-duc",
            "-hash",
            "md5",           # mesmo hash do controle (`baseline`), para comparar página padrão
            "-t",
            str(int(cfg.published_threads)),
            "-rl",
            str(int(cfg.published_rate_limit)),
            "-timeout",
            str(int(cfg.published_timeout_s)),
            "-retries",
            str(int(cfg.published_retries)),
            "-H",
            f"User-Agent: {cfg.http_user_agent or DEFAULT_UA}",
        ]
        return argv

    def timeout_s(self, ctx: CollectorContext) -> int:
        return min(ctx.cfg.tool_timeout_s, int(ctx.cfg.published_step_timeout_s))

    # ------------------------------------------------------------------ leitura

    def parse(
        self, ctx: CollectorContext, result: ToolRunResult, inputs: Sequence[str]
    ) -> Iterator[Observation]:
        catalogo = {caminho: (grupo, nome) for caminho, grupo, nome in self._catalogo}
        medidos: set[str] = set()

        for obj in result.json_lines():
            url = str(obj.get("input") or obj.get("url") or "")
            partes = _split_url(url)
            if partes is None:
                continue
            host, porta, caminho_bruto, scheme, _chaves = partes
            if not ctx.scope.domain_in_scope(host):
                self._fora += 1
                continue
            caminho = canon_path(caminho_bruto)
            registro = catalogo.get(caminho)
            if registro is None:
                # sitemap declarado (dentro do robots ou índice) que não está no catálogo
                if caminho.endswith(".xml") or caminho.endswith(".xml.gz"):
                    registro = ("core", "sitemap")
                else:
                    continue
            grupo, nome = registro
            self._medidos += 1
            medidos.add(f"{host}{caminho}")
            status = obj.get("status_code")
            corpo = obj.get("body") if isinstance(obj.get("body"), str) else ""

            if not status:
                self._sem_resposta += 1
                yield (
                    host_key(host),
                    "host",
                    host,
                    "declared_not_measured",
                    f"{caminho} (sem resposta; não é o mesmo que não existir)",
                )
                continue
            try:
                codigo = int(status)
            except (TypeError, ValueError):
                continue

            if codigo >= 400:
                self._ausentes += 1
                yield (host_key(host), "host", host, "declared_absent", f"{caminho} status={codigo}")
                continue
            if codigo >= 300:
                # 3xx NÃO é "o arquivo existe": é redirecionamento (login, home, página de
                # erro). Contar como encontrado inventou 432 arquivos numa rodada real — e o
                # corpo do redirect não pode ser lido como robots/sitemap.
                self._redirects += 1
                yield (
                    host_key(host),
                    "host",
                    host,
                    "declared_redirect",
                    f"{caminho} status={codigo}",
                )
                continue

            # página padrão: se o arquivo tem o MESMO corpo do caminho que não existe, ele
            # não existe — o host responde isso para qualquer coisa. Sem esta comparação,
            # 66 "agents.txt" apareceram numa rodada real por catch-all.
            corpo_md5 = (obj.get("hash") or {}).get("body_md5")
            referencia = self._baseline_md5(ctx).get(host)
            if corpo_md5 and referencia and str(corpo_md5) == referencia:
                self._soft += 1
                yield (
                    host_key(host),
                    "host",
                    host,
                    "declared_soft_404",
                    f"{caminho} é a página padrão do host (mesmo corpo do caminho de controle)",
                )
                continue

            self._presentes += 1
            chave = endpoint_key(host, caminho, porta)
            label = chave.split(":", 1)[1]
            yield (chave, "endpoint", label, "declared_by", nome)
            yield (chave, "endpoint", label, "declared_group", grupo)
            yield (chave, "endpoint", label, "flag", "arquivo_de_declaracao")
            yield (chave, "endpoint", label, "http_status", str(codigo))
            yield (chave, "endpoint", label, "http_scheme", scheme)
            tipo = obj.get("content_type")
            if tipo:
                yield (chave, "endpoint", label, "http_content_type", str(tipo)[:120])
            tamanho = obj.get("content_length")
            if isinstance(tamanho, int):
                yield (chave, "endpoint", label, "declared_bytes", str(tamanho))
            if corpo:
                digest = hashlib.sha256(corpo.encode("utf-8", "replace")).hexdigest()
                yield (chave, "endpoint", label, "declared_sha256", digest)
                yield from self._derivar_corpo(ctx, host, porta, scheme, nome, corpo, chave, label)

        vistos = getattr(self, "_hosts_vistos", set())
        vistos.update((_split_url(u) or ("",))[0] for u in inputs)
        self._hosts_vistos = {h for h in vistos if h}
        arquivos = getattr(self, "_medidos_arquivos", set())
        arquivos.update(medidos)
        self._medidos_arquivos = arquivos

    def _cobertura(self, ctx: CollectorContext) -> Iterator[Observation]:
        """Agregados: host sem medição, sitemaps declarados (busca limitada) e contadores."""
        arquivos = getattr(self, "_medidos_arquivos", set())
        for host in sorted(getattr(self, "_hosts_vistos", set())):
            if not any(f"{host}{caminho}" in arquivos for caminho, _g, _n in self._catalogo):
                yield (
                    host_key(host),
                    "host",
                    host,
                    "declared_not_measured",
                    "nenhum arquivo do catálogo foi medido neste host",
                )
        yield from self._buscar_sitemaps(ctx)
        for domain in ctx.scope.domains:
            escopo = f"domain:{domain}"
            yield (escopo, "domain", domain, "published_catalog", CATALOG_VERSION)
            yield (escopo, "domain", domain, "published_groups", self._grupos)
            yield (escopo, "domain", domain, "published_hosts", str(self._seeds))
            yield (escopo, "domain", domain, "published_files_checked", str(self._medidos))
            yield (escopo, "domain", domain, "published_files_found", str(self._presentes))
            if self._ausentes:
                yield (escopo, "domain", domain, "published_files_absent", str(self._ausentes))
            if self._redirects:
                yield (escopo, "domain", domain, "published_files_redirect", str(self._redirects))
            if self._soft:
                yield (escopo, "domain", domain, "published_files_soft_404", str(self._soft))
            if self._sem_resposta:
                yield (escopo, "domain", domain, "published_files_not_measured", str(self._sem_resposta))
            if self._regras_amplas:
                yield (escopo, "domain", domain, "published_wide_rules", str(self._regras_amplas))
            if self._fora:
                yield (escopo, "domain", domain, "published_out_of_scope", str(self._fora))
            yield (escopo, "domain", domain, "published_declared_endpoints", str(len(self._declarados)))

    def _baseline_md5(self, ctx: CollectorContext) -> dict[str, str]:
        """Hash do corpo do CAMINHO DE CONTROLE por host (passo `baseline`)."""
        cache = getattr(self, "_baseline_cache", None)
        if cache is None:
            cache = {
                row["entity_key"].split(":", 1)[1]: row["value"]
                for row in ctx.store.conn.execute(
                    "SELECT entity_key, value FROM run_observations WHERE run_id = ? "
                    "AND attribute = 'baseline_body_md5'",
                    (ctx.run_id,),
                )
            }
            self._baseline_cache = cache
        return cache

    def _derivar_corpo(
        self,
        ctx: CollectorContext,
        host: str,
        porta,
        scheme: str,
        nome: str,
        corpo: str,
        chave: str,
        label: str,
    ) -> Iterator[Observation]:
        if nome == "robots":
            caminhos, sitemaps, curinga = parse_robots(corpo)
            self._regras_amplas += curinga
            for caminho_bruto, regra in caminhos:
                chave_e, label_e = self._endpoint_de(host, caminho_bruto, porta)
                if chave_e == chave:
                    continue
                yield (chave_e, "endpoint", label_e, "declared_by", "robots")
                yield (chave_e, "endpoint", label_e, "declared_rule", regra)
                yield (chave_e, "endpoint", label_e, "http_scheme", scheme)
                self._declarados.add(chave_e)
            for url in sitemaps:
                partes = _split_url(url)
                if partes is None or not ctx.scope.domain_in_scope(partes[0]):
                    continue
                self._sitemaps.append(url)
                yield (host_key(host), "host", host, "declared_sitemap", url)
            return

        if nome == "sitemap":
            urls, aninhados = parse_sitemap(corpo)
            for url in urls:
                partes = _split_url(url)
                if partes is None or not ctx.scope.domain_in_scope(partes[0]):
                    self._fora += 1
                    continue
                chave_e, label_e = self._endpoint_de(partes[0], partes[2], partes[1])
                if chave_e == chave:
                    continue
                yield (chave_e, "endpoint", label_e, "declared_by", "sitemap")
                yield (chave_e, "endpoint", label_e, "http_scheme", partes[3])
                self._declarados.add(chave_e)
            self._sitemaps.extend(aninhados)
            return

        if nome == "security":
            campos = parse_security_txt(corpo)
            if campos.get("expires"):
                yield (chave, "endpoint", label, "security_txt_expires", campos["expires"][:64])
                if _expirado(campos["expires"]):
                    yield (chave, "endpoint", label, "flag", "security_txt_expirado")
            if campos.get("contato_tipos"):
                yield (
                    chave,
                    "endpoint",
                    label,
                    "security_txt_contato",
                    campos["contato_tipos"][:200],
                )
            return

        if nome == "openid":
            dados = parse_openid(corpo)
            for campo, valor in sorted(dados.items()):
                yield (chave, "endpoint", label, f"oidc_{campo}", valor[:200])
            for campo in _OIDC_ENDPOINTS:
                valor = dados.get(campo)
                if not valor:
                    continue
                partes = _split_url(valor)
                if partes is None or not ctx.scope.domain_in_scope(partes[0]):
                    continue
                chave_e, label_e = self._endpoint_de(partes[0], partes[2], partes[1])
                yield (chave_e, "endpoint", label_e, "declared_by", "openid")
                yield (chave_e, "endpoint", label_e, "declared_rule", campo)
                yield (chave_e, "endpoint", label_e, "http_scheme", partes[3])
                self._declarados.add(chave_e)
            return

        if nome == "crossdomain" and crossdomain_wildcard(corpo):
            yield (chave, "endpoint", label, "flag", "crossdomain_wildcard")
            return

        if nome == "agents":
            try:
                dados = json.loads(corpo)
            except (TypeError, ValueError):
                return
            if isinstance(dados, dict):
                yield (
                    chave,
                    "endpoint",
                    label,
                    "agents_keys",
                    ",".join(sorted(str(k) for k in dados)[:20])[:200],
                )

    @staticmethod
    def _endpoint_de(host: str, caminho: str, porta) -> tuple[str, str]:
        chave = endpoint_key(host, caminho, porta)
        return chave, chave.split(":", 1)[1]

    def _buscar_sitemaps(self, ctx: CollectorContext) -> Iterator[Observation]:
        """Sitemaps declarados (robots/índice): busca limitada, com registro do que sobrou."""
        fila = list(dict.fromkeys(self._sitemaps))     # único, ordem estável
        if not fila:
            return
        if not ctx.cfg.published_fetch_sitemaps:
            for domain in ctx.scope.domains:
                yield (f"domain:{domain}", "domain", domain, "published_sitemap_skipped", str(len(fila)))
            return
        limite = int(ctx.cfg.published_max_sitemap_fetches)  # 0 = sem teto
        timeout = float(ctx.cfg.published_timeout_s)
        max_bytes = int(ctx.cfg.published_max_bytes)
        prazo = time.monotonic() + int(ctx.cfg.published_step_timeout_s)
        pendentes = deque(fila)
        vistos = set(fila)
        fora = falhas = 0
        falha_detalhe: list[str] = []     # "url: motivo" — §10.3/16 (qual sitemap, por quê)
        while pendentes:
            if (limite > 0 and self._sitemaps_buscados >= limite) or time.monotonic() >= prazo:
                break
            url = pendentes.popleft()
            if not _sitemap_in_scope(url, ctx.scope):
                fora += 1
                continue
            resultado = _fetch_sitemap(url, timeout=timeout, max_bytes=max_bytes,
                                      scope=ctx.scope, deadline=prazo)
            self._sitemaps_buscados += 1
            if resultado is None:
                falhas += 1
                falha_detalhe.append(f"{url}: fora de escopo no fetch")
                continue
            urls, aninhados, completo, motivo = resultado
            if not completo:
                falhas += 1
                falha_detalhe.append(f"{url}: {motivo or 'incompleto (motivo não informado)'}")
            for alvo in urls:
                p = _split_url(alvo)
                if p is None or not ctx.scope.domain_in_scope(p[0]):
                    continue
                chave_e, label_e = self._endpoint_de(p[0], p[2], p[1])
                yield (chave_e, "endpoint", label_e, "declared_by", "sitemap")
                yield (chave_e, "endpoint", label_e, "http_scheme", p[3])
                self._declarados.add(chave_e)
            for aninhado in aninhados:
                if aninhado not in vistos:
                    vistos.add(aninhado)
                    if _sitemap_in_scope(aninhado, ctx.scope):
                        pendentes.append(aninhado)
                    else:
                        fora += 1
        restantes = len(pendentes)
        self._sitemap_incomplete = restantes + falhas
        for domain in ctx.scope.domains:
            escopo = f"domain:{domain}"
            yield (escopo, "domain", domain, "published_sitemap_fetched", str(self._sitemaps_buscados))
            if restantes > 0:
                yield (escopo, "domain", domain, "published_sitemap_skipped", str(restantes))
            if fora:
                yield (escopo, "domain", domain, "published_sitemap_out_of_scope", str(fora))
            if falhas:
                yield (escopo, "domain", domain, "published_sitemap_failed", str(falhas))
                # QUAIS falharam e por quê (a contagem não é silêncio, mas a ação
                # exige saber se são os mesmos URLs todo mês — §10.3/16)
                for detalhe in falha_detalhe:
                    yield (escopo, "domain", domain, "published_sitemap_fail", detalhe)
            yield (escopo, "domain", domain, "published_declared_endpoints", str(len(self._declarados)))

    def extra_observations(self, ctx: CollectorContext) -> Iterator[Observation]:
        """Catálogo e cobertura valem mesmo sem alvo (nada a buscar)."""
        if not ctx.scope.domains:
            return
        domain = ctx.scope.domains[0]
        escopo = f"domain:{domain}"
        yield (escopo, "domain", domain, "published_catalog", CATALOG_VERSION)
        yield (escopo, "domain", domain, "published_groups", self._grupos)
        yield from self._cobertura(ctx)
        yield (escopo, "domain", domain, "published_hosts", str(self._seeds))
        if self._truncated:
            yield (escopo, "domain", domain, "published_hosts_truncated", str(self._truncated))


__all__ = [
    "CATALOG_VERSION",
    "DECLARED_FILES",
    "PublishedCollector",
    "parse_robots",
    "parse_security_txt",
    "parse_sitemap",
    "parse_openid",
    "crossdomain_wildcard",
]
