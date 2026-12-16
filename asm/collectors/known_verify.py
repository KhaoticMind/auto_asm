"""Coletor: confirmação de caminho conhecido por **ASSINATURA DE CONTEÚDO** (tier 1).

Por que existe: a triagem do `known_paths` lê **status**, e status não é evidência de
existência neste parque. Medido na rodada 5 — dos 2.143 caminhos "existentes" por status,
1.289 tinham corpo idêntico ao caminho de controle, 209 eram de host sem controle medido, e
dos 645 restantes **5 de 5 verificados ao vivo eram página genérica**: `index.html` de SPA
Angular (roteamento no cliente responde 200 para qualquer rota), página de erro do IIS
devolvendo `200`, e corpo vazio. Ou seja: `200` é o comportamento do **host**, não prova do
**caminho**; e `403` de WAF diz "não vou te dizer", não "existe".

Aqui a pergunta é de conteúdo: `/.git/HEAD` é `ref: refs/...`? `/phpinfo.php` tem
`PHP Version`? `/.env` tem linhas `CHAVE=valor`? Sem casar assinatura, o veredito é
`indeterminado` — nunca "existe".

Decisões que valem registro:

* **só os candidatos** (2xx com corpo diferente do controle) são buscados: ~centenas de
  requisições, não as 10.878 da triagem. O corpo é lido (`-irr`) e descartado — do conteúdo
  sobra só a evidência da assinatura, saneada e truncada.
* **`403` nunca vira existência**: vira `acesso_bloqueado` (decisão do operador: negar tudo
  que não está mapeado faria "tudo existe").
* **privacidade**: em arquivo de segredo, a evidência é o **nome da chave** até o `=`
  (`DB_PASSWORD=<redigido>`); valor nunca entra no banco. Toda evidência passa pelo sanitizador.
* **assinaturas versionadas** (`SIGNATURES_VERSION`): melhorar a régua tem de ser um diff de
  código, e a rodada registra qual versão julgou (`policy_attrs`).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Iterator, Sequence

from ..keys import canon_path, endpoint_key, split_endpoint
from ..runner import ToolRunResult
from ..store import Observation
from .base import Collector, CollectorContext
from .httpx import DEFAULT_UA, _sanitize_value
from .katana import _split_url

SIGNATURES_VERSION = "knownsig@v1"

# Flags de TODAS as assinaturas: IGNORECASE (cabeçalho HTTP não tem caixa fixa) e MULTILINE
# (as assinaturas usam ^/$ por linha). Ficam AQUI, não inline: `(?m)` no meio da alternação
# é erro de compilação — o teste `test_toda_assinatura_compila` existe para isso não voltar.
_FLAGS = re.IGNORECASE | re.MULTILINE

# caminho (como no catálogo `known@v1`) -> (regex, mínimo de ocorrências, o que se espera ver)
SIGNATURES: dict[str, tuple[str, int, str]] = {
    # A. exposição de arquivo/segredo — a assinatura é o FORMATO do arquivo, não a palavra
    "/.env": (r"^\s*[A-Za-z_][A-Za-z0-9_]{2,}\s*=", 2, "linhas CHAVE=valor"),
    "/.env.local": (r"^\s*[A-Za-z_][A-Za-z0-9_]{2,}\s*=", 2, "linhas CHAVE=valor"),
    "/.git/HEAD": (r"^\s*(?:ref:\s*refs/\S+|[0-9a-f]{40})\s*$", 1,
                    "ref: refs/... (HEAD de repositório)"),
    "/.svn/entries": (r"^\s*(dir|\d{1,2})\s*$", 2, "formato do índice do SVN"),
    "/.DS_Store": (r"Bud1", 1, "assinatura binária do .DS_Store"),
    "/web.config": (r"<configuration[\s>]", 1, "XML de configuração do IIS"),
    "/appsettings.json": (r'"(ConnectionStrings|Logging|AllowedHosts|Kestrel)"\s*:', 1, "JSON de configuração .NET"),
    # B. diagnóstico/console — casar a assinatura aqui JÁ é o achado
    "/actuator/health": (r'"status"\s*:\s*"(UP|DOWN|OUT_OF_SERVICE|UNKNOWN)"', 1, "resposta do Actuator"),
    "/actuator/env": (r'"(propertySources|activeProfiles|systemProperties)"', 1, "propriedades do Actuator"),
    "/server-status": (r"Apache Server Status|Current Time:|Total accesses", 1, "mod_status do Apache"),
    "/nginx_status": (r"Active connections:|server accepts handled requests", 1, "stub_status do nginx"),
    "/metrics": (r"^#\s+(HELP|TYPE)\s", 2, "formato de exposição Prometheus"),
    "/debug/pprof/": (r"Types of profiles available|goroutine profile|/debug/pprof/", 1, "índice do pprof"),
    "/console": (r"H2 Console|h2-console", 1, "console H2"),
    "/phpinfo.php": (r"PHP Version|phpinfo\(\)|<title>phpinfo", 1, "saída do phpinfo"),
    "/trace.axd": (r"Application Trace|Request Details|trace\.axd", 1, "traço de requisições do ASP.NET"),
    "/elmah.axd": (r"Error Log for|ELMAH|elmah\.axd", 1, "log de erro do ELMAH"),
    # C. administrativo — assinatura de PÁGINA DE AUTENTICAÇÃO/painel
    "/admin": (r'type=["\']password|<input[^>]+name=["\'](user|username|login|email)', 1, "formulário de autenticação"),
    "/manager/html": (r"Tomcat Web Application Manager|Tomcat Manager Application|/manager/status", 1, "Tomcat Manager"),
    "/wp-admin/": (r"wp-login|wp-admin|wordpress", 1, "área administrativa do WordPress"),
    "/wp-login.php": (r"wp-submit|user_login|wp-login|wordpress", 1, "login do WordPress"),
    "/login": (r'type=["\']password', 1, "formulário de autenticação"),
    "/user/login": (r'type=["\']password', 1, "formulário de autenticação"),
    "/jenkins/": (r"Jenkins|hudson", 1, "Jenkins"),
    "/gitlab/": (r"GitLab|gitlab", 1, "GitLab"),
    "/grafana/": (r"Grafana|grafana", 1, "Grafana"),
    # D. API/documentação
    "/api": (r"^\s*[\[{]", 1, "resposta JSON"),
    "/api/v1": (r"^\s*[\[{]", 1, "resposta JSON"),
    "/swagger-ui.html": (r"swagger-ui|Swagger UI", 1, "Swagger UI"),
    "/v2/api-docs": (r'"swagger"\s*:|"openapi"\s*:', 1, "descritor Swagger/OpenAPI"),
    "/openapi.json": (r'"openapi"\s*:\s*"', 1, "descritor OpenAPI"),
    "/graphql": (r"graphql|GraphiQL|\"errors\"\s*:|\"data\"\s*:", 1, "endpoint GraphQL"),
    "/ws": (r"websocket|Upgrade", 1, "handshake de WebSocket"),
    "/services?wsdl": (r"<wsdl:|<definitions|<soap", 1, "descritor WSDL"),
    # E. estado/versão — assinatura FRACA de propósito: sem casar, o veredito é indeterminado
    "/health": (r'"status"|healthy|^\s*(OK|UP)\s*$', 1, "resposta de saúde"),
    "/status": (r'status|uptime|healthy|^\s*(OK|UP)\s*$', 1, "página de status"),
    "/version": (r'"version"|^\s*v?\d+\.\d+', 1, "número de versão"),
}

BLOQUEIO = (401, 403)


class KnownVerifyCollector(Collector):
    name = "known_verify"
    tool = "httpx"
    tier = 1
    # Depende dos FATOS da triagem (`known_candidate`, `known_path_raw`, `baseline_body_md5`
    # da MESMA rodada), não de a triagem ter rodado nesta invocação. Assim dá para re-rodar só
    # este passo (`--resume N --only known_verify`) sem refazer os 34 min do `known_paths` —
    # que foi exatamente o que a falha de regex da rodada 7 exigiu. A ORDEM no pipeline vem do
    # registro (`known_paths` vem antes) e a existência dos fatos é conferida em `targets()`.
    requires: tuple[str, ...] = ()
    entity_type = "endpoint"
    yield_expectation = "low"
    policy_attrs = ("known_verify_signatures",)
    policy_argv_keys = ("-H",)
    description = "confirma caminho candidato por assinatura de conteúdo (2xx + formato)"

    def __init__(self) -> None:
        self._seeds = 0
        self._truncated = 0
        self._measured = 0
        self._existe = 0
        self._indeterminado = 0
        self._bloqueado = 0
        self._padrao = 0
        self._ausente = 0

    # ------------------------------------------------------------------ alvos

    def targets(self, ctx: CollectorContext) -> list[str]:
        linhas = ctx.store.conn.execute(
            "SELECT o.entity_key AS key, o.attribute AS attribute, o.value AS value "
            "FROM run_observations o "
            "JOIN entities e ON e.entity_key = o.entity_key "
            "WHERE o.run_id = ? AND e.entity_type = 'endpoint' AND e.exclusion_reason IS NULL "
            "AND o.attribute IN ('known_candidate', 'known_path_raw', 'http_scheme', "
            "                    'http_port')",
            (ctx.run_id,),
        ).fetchall()
        dados: dict[str, dict[str, str]] = {}
        for row in linhas:
            dados.setdefault(row["key"], {})[row["attribute"]] = str(row["value"])

        urls: list[str] = []
        for key in sorted(dados):      # ordem determinística: teto reprodutível
            info = dados[key]
            if not info.get("known_candidate"):
                continue               # só CANDIDATO (2xx): bloqueado/ausente não se confirma
            caminho = info.get("known_path_raw")
            if not caminho:
                continue               # sem a forma exata pedida não se confirma nada
            host, porta_label, _caminho = split_endpoint(key.split(":", 1)[1])
            if not host:
                continue
            scheme = (info.get("http_scheme") or "https").lower()
            if scheme not in ("http", "https"):
                scheme = "https"
            porta = info.get("http_port") or (str(porta_label) if porta_label else "")
            padrao = (scheme == "https" and porta in ("", "443")) or (
                scheme == "http" and porta in ("", "80")
            )
            base = f"[{host}]" if ":" in host else host
            if porta and not padrao:
                base += f":{porta}"
            urls.append(f"{scheme}://{base}{caminho}")

        self._seeds = len(urls)
        limite = int(ctx.cfg.known_verify_max)
        if limite <= 0:      # 0 = SEM TETO (D49)
            self._truncated = 0
            return urls
        self._truncated = max(0, len(urls) - limite)
        return urls[:limite]

    def targets_pendentes(self, ctx: CollectorContext) -> list[str]:
        todos = self.targets(ctx)
        if not todos:
            return []
        feitos = {
            row["value"]
            for row in ctx.store.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? "
                "AND attribute = 'known_verified'",
                (ctx.run_id,),
            )
        }
        return [url for url in todos if url not in feitos]

    def argv(self, ctx: CollectorContext, input_path: Path) -> list[str]:
        cfg = ctx.cfg
        return [
            ctx.runner.tool_path(self.tool),
            "-l",
            str(input_path),
            "-json",
            "-silent",
            "-nc",
            "-duc",
            "-irr",              # corpo no JSONL: é ele que carrega a assinatura
            "-hash",
            "md5",
            "-server",
            "-title",
            "-t",
            str(int(cfg.known_verify_threads)),
            "-rl",
            str(int(cfg.known_verify_rate_limit)),
            "-timeout",
            str(int(cfg.known_verify_timeout_s)),
            "-retries",
            str(int(cfg.known_verify_retries)),
            "-H",
            f"User-Agent: {cfg.http_user_agent or DEFAULT_UA}",
        ]

    def timeout_s(self, ctx: CollectorContext) -> int:
        return min(ctx.cfg.tool_timeout_s, int(ctx.cfg.known_verify_step_timeout_s))

    # ------------------------------------------------------------------ leitura

    def parse(
        self, ctx: CollectorContext, result: ToolRunResult, inputs: Sequence[str]
    ) -> Iterator[Observation]:
        self._alvos_do_lote = list(inputs)
        referencia = self._baseline_md5(ctx)
        for obj in result.json_lines():
            partes = _split_url(str(obj.get("input") or obj.get("url") or ""))
            if partes is None:
                continue
            host, porta, caminho_bruto, scheme, _chaves = partes
            if not ctx.scope.domain_in_scope(host):
                continue
            chave = endpoint_key(host, canon_path(caminho_bruto), porta)
            label = chave.split(":", 1)[1]
            grupo = self._grupo(ctx, chave)
            self._measured += 1
            status = obj.get("status_code")
            try:
                codigo = int(status)
            except (TypeError, ValueError):
                codigo = 0
            corpo = obj.get("body") or ""
            if not isinstance(corpo, str):
                corpo = ""
            corpo_md5 = (obj.get("hash") or {}).get("body_md5")

            yield (chave, "endpoint", label, "known_verified", str(self._url_do_obj(obj, scheme)))
            yield (chave, "endpoint", label, "known_verify_signatures", SIGNATURES_VERSION)

            if codigo in BLOQUEIO:
                self._bloqueado += 1
                yield (chave, "endpoint", label, "known_verdict", "acesso_bloqueado")
                continue
            if codigo >= 400:
                self._ausente += 1
                yield (chave, "endpoint", label, "known_verdict", "ausente")
                continue
            if codigo >= 300:
                yield (chave, "endpoint", label, "known_verdict", "redireciona")
                continue
            # 2xx: a pergunta agora é CONTEÚDO
            if corpo_md5 and referencia.get(host) and str(corpo_md5) == referencia[host]:
                self._padrao += 1
                yield (chave, "endpoint", label, "known_verdict", "pagina_padrao")
                continue
            assinatura = self._assinatura(caminho_bruto)
            if assinatura is None:
                self._indeterminado += 1
                yield (chave, "endpoint", label, "known_verdict", "indeterminado")
                yield (
                    chave,
                    "endpoint",
                    label,
                    "known_detail",
                    "sem assinatura definida para este caminho no catálogo",
                )
                continue
            regex, minimo, esperado = assinatura
            # MULTILINE explícito AQUI, nunca `(?m)` dentro da expressão: flag inline no meio
            # da alternação é `re.PatternError` em Python 3.11+ — e derrubou o passo inteiro
            # na rodada 7 (`/health`, `/status`, `/version` tinham `(?m)` depois de `|`).
            casados = re.findall(regex, corpo, flags=_FLAGS)
            if len(casados) >= minimo:
                self._existe += 1
                yield (chave, "endpoint", label, "known_verdict", "existe")
                yield (
                    chave,
                    "endpoint",
                    label,
                    "known_evidence",
                    _evidencia(regex, corpo, grupo),
                )
                yield (chave, "endpoint", label, "known_expected", esperado)
            else:
                self._indeterminado += 1
                yield (chave, "endpoint", label, "known_verdict", "indeterminado")
                yield (
                    chave,
                    "endpoint",
                    label,
                    "known_detail",
                    f"2xx sem o conteúdo esperado ({esperado})",
                )

    @staticmethod
    def _url_do_obj(obj: dict, scheme: str) -> str:
        return str(obj.get("input") or obj.get("url") or scheme)

    def _grupo(self, ctx: CollectorContext, chave: str) -> str:
        cache = getattr(self, "_grupos_cache", None)
        if cache is None:
            cache = {
                row["entity_key"]: str(row["value"])
                for row in ctx.store.conn.execute(
                    "SELECT entity_key, value FROM run_observations WHERE run_id = ? "
                    "AND attribute = 'known_group'",
                    (ctx.run_id,),
                )
            }
            self._grupos_cache = cache
        return cache.get(chave, "")

    @staticmethod
    def _assinatura(caminho: str) -> tuple[str, int, str] | None:
        """Assinatura do caminho: tenta a forma exata (`/services?wsdl`) e depois sem query."""
        if caminho in SIGNATURES:
            return SIGNATURES[caminho]
        return SIGNATURES.get(caminho.split("?", 1)[0])

    def _baseline_md5(self, ctx: CollectorContext) -> dict[str, str]:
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

    # ------------------------------------------------------------------ cobertura

    def extra_observations(self, ctx: CollectorContext) -> Iterator[Observation]:
        if not ctx.scope.domains:
            return
        domain = ctx.scope.domains[0]
        escopo = f"domain:{domain}"
        yield (escopo, "domain", domain, "known_verify_signatures", SIGNATURES_VERSION)
        yield (escopo, "domain", domain, "known_verify_targets", str(self._seeds))
        yield (escopo, "domain", domain, "known_verify_measured", str(self._measured))
        for nome, valor in (
            ("known_verify_existe", self._existe),
            ("known_verify_indeterminado", self._indeterminado),
            ("known_verify_bloqueado", self._bloqueado),
            ("known_verify_pagina_padrao", self._padrao),
            ("known_verify_ausente", self._ausente),
        ):
            if valor:
                yield (escopo, "domain", domain, nome, str(valor))
        if self._truncated:
            yield (escopo, "domain", domain, "known_verify_truncated", str(self._truncated))
        # cobertura só é AFIRMADA se a etapa completou (D46)
        if getattr(self, "resultado_status", "") == "ok":
            for url in getattr(self, "_alvos_do_lote", []):
                yield (escopo, "domain", domain, "known_verified", url)


def _evidencia(regex: str, corpo: str, grupo: str) -> str:
    """Trecho que casou a assinatura — saneado, curto, e SEM valor de segredo.

    Em `exposicao`, o que interessa é *qual chave* está publicada (`DB_PASSWORD=`), não o
    valor dela: guardar o valor seria transformar o ASM em vazadouro de credencial.
    """
    achado = re.search(regex, corpo, flags=_FLAGS)
    if not achado:
        return "assinatura casada"
    trecho = achado.group(0)
    if grupo == "exposicao" and "=" in trecho:
        trecho = trecho.split("=", 1)[0] + "=<redigido>"
    limpo = " ".join(trecho.split())
    limpo = "".join(c for c in limpo if c.isprintable())[:120]
    return _sanitize_value("known_evidence", limpo) or "assinatura casada"
