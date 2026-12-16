"""Coletor: `whatweb` — fingerprint de tecnologia **especializado** (tier 1).

Por que ele existe (medido, não achismo). Rodando contra um servidor local que servia
`Server: nginx/1.24.0`, `X-Powered-By: PHP/8.1.2`, `<meta generator="WordPress 6.4.3">` e um
`<script src=".../jquery.min.js">` — a MESMA resposta, quatro motores:

| motor                                  | requisições | resultado                                  |
|----------------------------------------|-------------|--------------------------------------------|
| `nuclei -tags tech` (1216 templates)   | ≥800 e **não terminou** em 180 s contra UM endpoint | — |
| `nuclei -t tech-detect.yaml`           | 1           | python, nginx, php — **perdeu WordPress e jQuery** |
| `httpx -td` (wappalyzergo)             | 1           | MySQL, Nginx:1.24.0, PHP:8.1.2, WordPress:6.4.3 |
| `whatweb -a 1`                         | 1           | 13 plugins, COM versão (WordPress 6.4.3, PHP 8.1.2, JQuery…) |

O `tech-detect` do nuclei é o port do Wappalyzer e está parado há anos (issue
projectdiscovery/nuclei#6336 — o próprio projeto pede migrar para o `wappalyzergo`). O
nuclei faz **uma requisição por template**: é a arquitetura dele para *confirmar*
vulnerabilidade, e é caro para *descobrir* tecnologia. Descoberta passa a ser trabalho de
fingerprint especializado; o nuclei volta a ser confirmação dirigida (`nuclei_mode=product`).

O que está NO escopo deste passo:

* **`-a 1`**: exatamente UMA requisição por alvo, casando ~1849 assinaturas contra ela.
  `-a 3` faria requisições extras só para plugins que já casaram (workflow embutido) — é
  decisão de política (`whatweb_aggression`), não default.
* **vocabulário separado**: as tecnologias entram como `tech_whatweb`, não como `tech`. O
  `tech` é o vocabulário do Wappalyzer (httpx); o WhatWeb tem o dele (`JQuery` × `jQuery`).
  Misturar os dois num atributo só criaria duas grafias do mesmo produto sem procedência.
  A procedência vai em `tech_by` (`whatweb@0.6.4`).
* **privacidade**: grava-se NOME do plugin + versão verificada. Os valores de `string` do
  WhatWeb são texto casado na página (pode trazer token, e-mail, ID) e NÃO são gravados;
  `Email`/`Account`/`PasswordField` são ignorados por princípio. Cookie vira só nome.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterator, Sequence

from ..keys import canon_path, endpoint_key
from ..runner import ToolRunResult
from ..store import Observation
from .base import Collector, CollectorContext
from .endpoint_http import endpoint_urls
from .httpx import DEFAULT_UA, _HEADER_ALLOW_EXACT, _cookie_name, _sanitize_value
from .katana import _split_url

# plugin do WhatWeb -> atributo canônico NOSSO (mesmo nome que o httpx grava: dois motores,
# um fato). O que não está aqui e não está em `_IGNORAR` é tecnologia.
_META_ATRIBUTO = {
    "httpserver": "http_server",
    "title": "http_title",
    "cookies": "http_cookie",
    "metagenerator": "http_generator",
    "redirectlocation": "http_location",
}
# ruído, ou fato que pertence a OUTRA camada, ou PII/credencial (nunca gravados)
_IGNORAR = frozenset(
    {
        "ip", "country", "script", "email", "account", "passwordfield", "html5", "frame",
        "uncommonheaders", "httpheaders", "open-graph-protocol", "robots", "robots_txt",
        "md5", "object", "meta-refresh-redirect",
        # atributo de cookie, não tecnologia
        "httponly", "secure-cookie", "samesite",
        # plugins de HEADER: o NOME do plugin é o nome do header (o valor é o valor dele).
        # Medido na rodada 5: 1182 das 1698 linhas de `tech_whatweb` eram isto
        # (`Via-Proxy` 587, `Strict-Transport-Security` 535, `X-Frame-Options` 60).
        # Header já é medido pelo httpx (allowlist); aqui a pergunta é tecnologia.
        "via-proxy", "strict-transport-security", "x-frame-options", "x-xss-protection",
        "x-content-type-options", "x-ua-compatible", "content-security-policy",
        "referrer-policy", "permissions-policy", "x-dns-prefetch-control",
        "access-control-allow-origin", "cross-origin-opener-policy",
    }
)
# versão que o WhatWeb extraiu: formato de versão, não texto livre da página
_VERSAO = re.compile(r"^[0-9][0-9A-Za-z._+\-]{0,39}$")
# nome de plugin aceitável como nome de tecnologia (sem e-mail, sem URL, sem frase)
_NOME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._+\-/()&]{0,59}$")


def _e_header(nome_baixo: str) -> bool:
    """Nome de plugin que é nome de HEADER conhecido (`content-security-policy`…).

    Reaproveita a allowlist do httpx de propósito: uma lista de headers, não duas.
    """
    return nome_baixo.replace("-", "_") in _HEADER_ALLOW_EXACT


class WhatWebCollector(Collector):
    name = "whatweb"
    tool = "whatweb"
    tier = 1
    requires = ("endpoints",)
    entity_type = "endpoint"
    yield_expectation = "low"
    policy_attrs = ("whatweb_aggression",)
    policy_argv_keys = ("-a", "-U")   # `-U` = identidade enviada ao alvo
    description = "fingerprint de tecnologia por caminho (1 requisição por alvo, 1849 plugins)"

    def __init__(self) -> None:
        self._targets = 0
        self._measured = 0
        self._plugins = 0
        self._techs = 0
        self._unparsed = 0
        self._truncated = 0
        self._aggression = 1

    def targets(self, ctx: CollectorContext) -> list[str]:
        if not ctx.cfg.whatweb_enabled:
            return []
        urls = endpoint_urls(ctx)
        self._targets = len(urls)
        limite = int(ctx.cfg.whatweb_max)
        if limite <= 0:      # 0 = SEM TETO (D49)
            self._truncated = 0
            return urls
        self._truncated = max(0, len(urls) - limite)
        if self._truncated:
            ctx.logger.warning(
                "%s: %d endpoint(s) além de whatweb_max=%d ficaram sem fingerprint "
                "(registrado na cobertura)",
                self.name,
                self._truncated,
                limite,
            )
        return urls[:limite]

    def targets_pendentes(self, ctx: CollectorContext) -> list[str]:
        """Retomada por ENDPOINT: pula o que já foi medido NESTA rodada."""
        todos = self.targets(ctx)
        if not todos:
            return []
        feitos = {
            row["value"]
            for row in ctx.store.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? "
                "AND attribute = 'whatweb_probed'",
                (ctx.run_id,),
            )
        }
        return [url for url in todos if url not in feitos]

    def argv(self, ctx: CollectorContext, input_path: Path) -> list[str]:
        cfg = ctx.cfg
        self._aggression = max(1, min(4, int(cfg.whatweb_aggression)))
        return [
            ctx.runner.tool_path(self.tool),
            "-a",
            str(self._aggression),
            "-q",                       # sem o resumo de uma linha: stdout é SÓ o JSON
            "--no-errors",
            "--color=never",
            "--log-json=/dev/stdout",   # evidência, sha256 e contagem saem pelo fluxo do runner
            "-i",
            str(input_path),
            "-t",
            str(int(cfg.whatweb_threads)),
            "--open-timeout",
            str(int(cfg.whatweb_open_timeout_s)),
            "--read-timeout",
            str(int(cfg.whatweb_read_timeout_s)),
            "-U",
            str(cfg.http_user_agent or DEFAULT_UA),
        ]

    def timeout_s(self, ctx: CollectorContext) -> int:
        return min(ctx.cfg.tool_timeout_s, int(ctx.cfg.whatweb_step_timeout_s))

    # ------------------------------------------------------------------ leitura

    def parse(
        self, ctx: CollectorContext, result: ToolRunResult, inputs: Sequence[str]
    ) -> Iterator[Observation]:
        self._alvos_do_lote = list(inputs)   # `extra_observations` marca cobertura
        fonte = f"whatweb@{ctx.runner.version('whatweb') or '?'}"
        for linha in result.stdout_text().splitlines():
            texto = linha.strip().rstrip(",")
            if not texto.startswith("{"):
                continue            # `[`, `]`, `,` e o resumo: não é objeto
            try:
                obj = json.loads(texto)
            except json.JSONDecodeError:
                self._unparsed += 1
                continue
            partes = _split_url(str(obj.get("target") or ""))
            if partes is None:
                continue
            host, porta, caminho_bruto, _scheme, _chaves = partes
            if not ctx.scope.domain_in_scope(host):
                continue
            chave = endpoint_key(host, canon_path(caminho_bruto), porta)
            label = chave.split(":", 1)[1]
            self._measured += 1
            plugins = obj.get("plugins")
            if not isinstance(plugins, dict):
                continue
            for nome_bruto in sorted(plugins):
                dados = plugins[nome_bruto]
                if not isinstance(dados, dict):
                    dados = {}
                baixo = str(nome_bruto).strip().lower()
                if baixo in _IGNORAR or _e_header(baixo):
                    continue
                self._plugins += 1
                if baixo in _META_ATRIBUTO:
                    yield from self._meta(chave, label, baixo, dados)
                    continue
                nome = str(nome_bruto).strip()
                if not _NOME.match(nome):
                    continue
                versoes = self._versoes(dados)
                if versoes:
                    for versao in versoes:
                        self._techs += 1
                        yield (chave, "endpoint", label, "tech_whatweb", f"{nome}:{versao}")
                else:
                    self._techs += 1
                    yield (chave, "endpoint", label, "tech_whatweb", nome)
                yield (chave, "endpoint", label, "tech_by", fonte)

    def _meta(
        self, chave: str, label: str, plugin: str, dados: dict
    ) -> Iterator[Observation]:
        """Plugin do WhatWeb que é fato de OUTRA camada (servidor, título, cookie…)."""
        atributo = _META_ATRIBUTO[plugin]
        for valor in self._valores(dados, "string"):
            if plugin == "cookies":
                nome = _cookie_name(valor)
                if nome:
                    yield (chave, "endpoint", label, "http_cookie", nome[:120])
                continue
            texto = _sanitize_value(atributo, " ".join(valor.split())[:200])
            if texto:
                yield (chave, "endpoint", label, atributo, texto)

    @staticmethod
    def _valores(dados: dict, campo: str) -> list[str]:
        bruto = dados.get(campo)
        if not isinstance(bruto, list):
            return []
        return [str(x) for x in bruto if str(x).strip()]

    def _versoes(self, dados: dict) -> list[str]:
        """Só o que PARECE versão. Texto casado na página fica fora (pode ser token/PII)."""
        limpas: list[str] = []
        for bruto in self._valores(dados, "version"):
            candidato = bruto.strip().strip(",;")
            if _VERSAO.match(candidato) and candidato not in limpas:
                limpas.append(candidato)
        return limpas

    def extra_observations(self, ctx: CollectorContext) -> Iterator[Observation]:
        if not ctx.scope.domains:
            return
        domain = ctx.scope.domains[0]
        escopo = f"domain:{domain}"
        yield (escopo, "domain", domain, "whatweb_targets", str(self._targets))
        yield (escopo, "domain", domain, "whatweb_measured", str(self._measured))
        yield (escopo, "domain", domain, "whatweb_aggression", str(self._aggression))
        if self._plugins:
            yield (escopo, "domain", domain, "whatweb_plugins", str(self._plugins))
        if self._techs:
            yield (escopo, "domain", domain, "whatweb_tech", str(self._techs))
        if self._unparsed:
            yield (escopo, "domain", domain, "whatweb_unparsed", str(self._unparsed))
        if self._truncated:
            yield (escopo, "domain", domain, "whatweb_truncated", str(self._truncated))
        # cobertura só é AFIRMADA se a etapa completou (parcial não é "medido")
        if getattr(self, "resultado_status", "") == "ok":
            for url in getattr(self, "_alvos_do_lote", []):
                partes = _split_url(url)
                if partes is None:
                    continue
                host, porta, caminho, _scheme, _chaves = partes
                chave = endpoint_key(host, canon_path(caminho), porta)
                yield (chave, "endpoint", chave.split(":", 1)[1], "whatweb_probed", url)
                yield (escopo, "domain", domain, "whatweb_probed", url)
