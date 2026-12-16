"""Coletor: gate de IDENTIDADE (User-Agent) — a recusa é do cliente ou do alvo? (tier 1).

Mesma família do gate de DNS e do gate de TCP: provar o caminho antes de concluir pelo
silêncio. Aqui o caminho a provar é **quem pergunta**.

Medição que criou este passo (operador, 2026-10-13): `portal.exemplo.com.br` responde
`403 Forbidden` de `awselb/2.0` (AWS ALB) ao UA `WhatWeb/0.6.4` e **`200` com `nginx/1.27.5`**
a um UA de navegador — mesmo IP, mesma URL. O 403 era sobre o cliente, não sobre o alvo. E o
nosso UA (`auto-asm/0.1 (…; contato: …)`) passou: a lista de "known bad user-agents" pega a
string do scanner conhecido, não um UA próprio. Em outros três hosts testados, navegador e nós
levamos 403 igual — ou seja, **é por host, não regra geral**, e só se sabe medindo.

Antes de gastar requisição, uma pergunta mais barata: **o TCP completa handshake?** Medido na
rodada 7: dos 699 hosts "nunca medidos", as conexões ficavam em `SYN-SENT` — nenhum SYN-ACK — e
o `-timeout` do httpx (e do WhatWeb) **não** limita a fase de connect, que pendura no prazo do
kernel. Um WAF que bloqueia identidade **completa** o handshake e depois nega; SYN sem resposta
é **caminho/vantage**, não cliente. Então o gate tem duas fases:

1. **liveness TCP** (connect com prazo curto, em paralelo): falhou ⇒ `inalcancavel` com prova
   (`ip:porta` sem SYN-ACK) — nenhuma identidade veria esse host;
2. **identidade** (httpx com UA de navegador, UMA requisição) só nos que completaram o TCP.

O que o passo faz com UMA requisição por host suspeito (identidade de navegador):

* **`restrito_ao_cliente`** — o navegador vê 2xx/3xx onde nós tomamos 401/403 (ou não
  recebemos resposta): a recusa é sobre a nossa identidade, e a medição daquele host, feita
  com o nosso UA, está **incompleta**. Vira `flag=ua_restricted` no host e, junto, a
  tecnologia/servidor/título vistos **atrás** do filtro (`ua_gate_tech`…), que é a resposta
  a "o que tem por trás deste host".
* **`negado_para_todos`** — o navegador também é negado: a recusa é do vhost como um todo,
  não da nossa identidade (a leitura correta de `acesso_bloqueado`).
* **`inalcancavel`** — nem o navegador chega: o problema é o **caminho/vantage**, não o
  cliente. É o que sustenta "não medido ≠ não existe" nas 41,8% de sementes não alcançadas.

Decisões que valem registro:

* **o UA identificado continua o default** dos outros passos; a identidade de navegador existe
  só aqui, é **declarada na configuração, gravada na rodada e citada no relatório** — não é
  disfarce, é medição de identidade (e o UA entra na régua de política do audit).
* **não mistura com o inventário**: a tecnologia vista atrás do filtro entra em
  `ua_gate_tech`, com procedência — misturar faria host que só existe para navegador inflar a
  distribuição de tecnologia do parque.
* **nunca escreve nada** (GET apenas) e não tenta credencial.
"""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Iterator, Sequence

from ..keys import canon_path, endpoint_key, host_key
from ..runner import ToolRunResult
from ..store import Observation
from .base import Collector, CollectorContext
from .httpx import DEFAULT_UA
from .katana import _split_url

# status de recusa/limite: é onde a identidade pode ser a causa
NEGADO = (401, 403, 407, 429, 451, 503)
# UA de navegador usada SÓ por este passo, declarada na configuração e gravada na rodada
UA_NAVEGADOR = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/125.0.0.0 Safari/537.36"
)


class UaGateCollector(Collector):
    name = "ua_gate"
    tool = "httpx"
    tier = 1
    # dependência é dos FATOS do httpx na MESMA rodada, não de o httpx rodar de novo agora:
    # assim `--resume N --only ua_gate` fecha a lacuna sem refazer 18 min de httpx
    requires: tuple[str, ...] = ()
    entity_type = "host"
    yield_expectation = "low"
    policy_argv_keys = ("-H", "-timeout")
    description = "gate de identidade: o 403 é do cliente ou do alvo? (1 req/host suspeito)"

    def __init__(self) -> None:
        self._targets = 0
        self._measured = 0
        self._restrito = 0
        self._negado = 0
        self._inalcancavel = 0
        self._truncated = 0
        self._vistos: set[str] = set()
        self._tcp_mortos: list[tuple[str, str, str]] = []   # (host, ip, porta)
        self._tcp_vivos: set[str] = set()

    # ------------------------------------------------------------------ alvos

    def targets(self, ctx: CollectorContext) -> list[str]:
        if not ctx.cfg.ua_gate_enabled:
            return []
        linhas = ctx.store.conn.execute(
            "SELECT o.entity_key AS key, e.label AS label, o.attribute AS attribute, "
            "       o.value AS value FROM run_observations o "
            "JOIN entities e ON e.entity_key = o.entity_key "
            "WHERE o.run_id = ? AND e.entity_type = 'host' AND e.exclusion_reason IS NULL "
            "AND o.attribute IN ('http_status', 'http_port', 'flag', 'a', 'aaaa')",
            (ctx.run_id,),
        ).fetchall()
        dados: dict[str, dict[str, set[str]]] = {}
        for row in linhas:
            balde = dados.setdefault(row["label"], {})
            balde.setdefault(row["attribute"], set()).add(str(row["value"]))

        alvos: list[str] = []
        for label in sorted(dados):      # ordem determinística: teto reprodutível
            info = dados[label]
            negado = any(
                str(s).isdigit() and int(str(s)) in NEGADO
                for s in info.get("http_status", set())
            )
            # host que não respondeu a nós: pode ser a identidade OU o caminho (vantage)
            sem_resposta = "http_falhou" in info.get("flag", set())
            # host que tem endereço mas NUNCA produziu medição de HTTP para nós: é o grosso
            # dos "não medidos" (41,8% das sementes). Sem entrar aqui, a pergunta que mais
            # importa — "é o cliente ou é o caminho?" — ficaria sem resposta justamente onde
            # ela é decisiva.
            nunca_medido = not info.get("http_status") and not sem_resposta and bool(
                info.get("a") or info.get("aaaa")
            )
            if not (negado or sem_resposta or nunca_medido):
                continue                 # 2xx/3xx: não há restrição a investigar
            portas = {p for p in info.get("http_port", set()) if p.isdigit()}
            alvo = label if not portas or portas & {"80", "443"} else f"{label}:{sorted(portas)[0]}"
            alvos.append(alvo)

        # ---- fase 1: liveness TCP (só para quem NUNCA produziu medição de HTTP)
        if alvos and bool(ctx.cfg.ua_gate_tcp_probe) and not ctx.dry_run:
            alvos = self._liveness_tcp(ctx, dados, alvos)

        self._targets = len(alvos)
        limite = int(ctx.cfg.ua_gate_max)
        if limite <= 0:      # 0 = SEM TETO (D49)
            self._truncated = 0
            return alvos
        self._truncated = max(0, len(alvos) - limite)
        return alvos[:limite]

    def _liveness_tcp(
        self,
        ctx: CollectorContext,
        dados: dict[str, dict[str, set[str]]],
        alvos: list[str],
    ) -> list[str]:
        """Um connect com prazo CURTO por host nunca medido: separa caminho de cliente."""
        nunca = []
        for alvo in alvos:
            host = alvo.split(":")[0]
            info = dados.get(host, {})
            if info.get("http_status") or "http_falhou" in info.get("flag", set()):
                continue                       # já respondeu (negado) ou já falhou com prova
            if not (info.get("a") or info.get("aaaa")):
                continue
            nunca.append(host)
        if not nunca:
            return alvos

        timeout = float(int(ctx.cfg.ua_gate_connect_timeout_s))
        portas = (443, 80)

        def vivo(host: str) -> tuple[str, bool, str, str]:
            info = dados.get(host, {})
            ip = next(iter(info.get("aaaa", set())), "") or next(iter(info.get("a", set())), "")
            if not ip:
                return host, False, "", ""
            for porta in portas:
                try:
                    with socket.create_connection((ip, porta), timeout=timeout):
                        return host, True, ip, str(porta)
                except OSError:
                    continue
            return host, False, ip, ",".join(str(p) for p in portas)

        with ThreadPoolExecutor(max_workers=max(1, int(ctx.cfg.ua_gate_probe_threads))) as pool:
            for host, ok, ip, porta in pool.map(vivo, nunca):
                if ok:
                    self._tcp_vivos.add(host)
                else:
                    self._tcp_mortos.append((host, ip, porta))
        mortos = {h for h, _ip, _p in self._tcp_mortos}
        restantes = [
            alvo for alvo in alvos
            if not (alvo.split(":")[0] in nunca and alvo.split(":")[0] not in self._tcp_vivos)
        ]
        ctx.logger.info(
            "%s: liveness TCP — %d host(s) sem SYN-ACK (não é identidade: é caminho); "
            "%d seguem para a sondagem de identidade",
            self.name,
            len(mortos),
            len(restantes),
        )
        return restantes

    def targets_pendentes(self, ctx: CollectorContext) -> list[str]:
        todos = self.targets(ctx)
        if not todos:
            return []
        feitos = {
            row["value"]
            for row in ctx.store.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? "
                "AND attribute = 'ua_gate_probed'",
                (ctx.run_id,),
            )
        }
        return [alvo for alvo in todos if alvo not in feitos]

    def identidade(self, ctx: CollectorContext) -> str:
        return str(ctx.cfg.ua_gate_user_agent or UA_NAVEGADOR)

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
            "-td",              # a tecnologia ATRÁS do filtro é o que interessa
            "-server",
            "-title",
            "-t",
            str(int(cfg.ua_gate_threads)),
            "-rl",
            str(int(cfg.ua_gate_rate_limit)),
            "-timeout",
            str(int(cfg.ua_gate_timeout_s)),
            "-retries",
            str(int(cfg.ua_gate_retries)),
            "-H",
            f"User-Agent: {self.identidade(ctx)}",
        ]

    def timeout_s(self, ctx: CollectorContext) -> int:
        return min(ctx.cfg.tool_timeout_s, int(ctx.cfg.ua_gate_step_timeout_s))

    # ------------------------------------------------------------------ leitura

    def parse(
        self, ctx: CollectorContext, result: ToolRunResult, inputs: Sequence[str]
    ) -> Iterator[Observation]:
        self._alvos_do_lote = list(inputs)
        nosso = self._status_nosso(ctx)
        identidade = self.identidade(ctx)

        for obj in result.json_lines():
            # `url` primeiro: o alvo deste passo é HOST puro (`www.x.com`), e o `input` volta
            # sem esquema — `_split_url("www.x.com")` é None e o fato se perderia em silêncio
            partes = _split_url(str(obj.get("url") or obj.get("input") or ""))
            if partes is None:
                continue
            host, _porta, _caminho, _scheme, _chaves = partes
            if not ctx.scope.domain_in_scope(host):
                continue
            chave = host_key(host)
            self._vistos.add(host)
            self._measured += 1
            url = str(obj.get("url") or obj.get("input") or "")
            yield (chave, "host", host, "ua_gate_probed", host)
            yield (chave, "host", host, "ua_gate_identidade", identidade)
            yield (chave, "host", host, "ua_gate_url", url)

            try:
                codigo = int(obj.get("status_code") or 0)
            except (TypeError, ValueError):
                codigo = 0
            respondeu = bool(codigo) and not obj.get("failed")
            anterior = nosso.get(host, "")

            if respondeu and codigo in NEGADO:
                # o navegador TAMBÉM foi negado: a recusa é do vhost, não do cliente
                self._negado += 1
                yield (chave, "host", host, "ua_gate_verdict", "negado_para_todos")
                yield (chave, "host", host, "ua_gate_status", str(codigo))
                continue
            if not respondeu:
                # nem o navegador chega: o problema é o caminho/vantage, não a identidade
                self._inalcancavel += 1
                yield (chave, "host", host, "ua_gate_verdict", "inalcancavel")
                continue

            # o navegador passou onde nós fomos negados (ou não recebemos resposta)
            self._restrito += 1
            yield (chave, "host", host, "ua_gate_verdict", "restrito_ao_cliente")
            yield (chave, "host", host, "flag", "ua_restricted")
            yield (chave, "host", host, "ua_gate_status", str(codigo))
            yield (
                chave,
                "host",
                host,
                "ua_gate_detail",
                f"nosso UA respondeu {anterior or 'sem resposta'}; identidade de navegador "
                f"respondeu {codigo}",
            )
            for campo, atributo in (
                ("webserver", "ua_gate_server"),
                ("title", "ua_gate_title"),
            ):
                valor = obj.get(campo)
                if valor:
                    yield (chave, "host", host, atributo, str(valor)[:160])
            for tech in obj.get("tech") or []:
                if tech:
                    yield (chave, "host", host, "ua_gate_tech", str(tech)[:80])

    def _status_nosso(self, ctx: CollectorContext) -> dict[str, str]:
        """O que NÓS recebemos do host (identidade identificada) nesta rodada."""
        cache = getattr(self, "_nosso_cache", None)
        if cache is None:
            cache: dict[str, str] = {}
            for row in ctx.store.conn.execute(
                "SELECT entity_key, value FROM run_observations WHERE run_id = ? "
                "AND attribute = 'http_status' AND entity_key LIKE 'host:%'",
                (ctx.run_id,),
            ):
                host = str(row["entity_key"]).split(":", 1)[1]
                atual = cache.get(host)
                valor = str(row["value"])
                # guarda o "pior" (recusa primeiro): é o que caracteriza a negação
                if atual is None or (valor.isdigit() and int(valor) in NEGADO):
                    cache[host] = valor
            self._nosso_cache = cache
        return cache

    # ------------------------------------------------------------------ cobertura

    def extra_observations(self, ctx: CollectorContext) -> Iterator[Observation]:
        if not ctx.scope.domains:
            return
        domain = ctx.scope.domains[0]
        escopo = f"domain:{domain}"
        yield (escopo, "domain", domain, "ua_gate_identidade", self.identidade(ctx))
        yield (escopo, "domain", domain, "ua_gate_targets", str(self._targets))
        # o timeout da sondagem é parte da MEDIÇÃO: `inalcancavel` diz "não respondeu
        # dentro deste prazo", então trocar o prazo muda a leitura
        yield (escopo, "domain", domain, "ua_gate_timeout",
               str(int(ctx.cfg.ua_gate_timeout_s)))
        yield (escopo, "domain", domain, "ua_gate_measured", str(self._measured))

        # O httpx NÃO emite linha para alvo que não responde, então "sem linha" é o único
        # sinal de que nem a identidade de navegador chegou — e essa é a informação mais
        # importante das três ("não é o cliente; é o caminho/vantage", D40). Tem de rodar
        # ANTES dos contadores: contagem emitida antes do fato é contagem errada.
        if getattr(self, "resultado_status", "") == "ok":
            for alvo in getattr(self, "_alvos_do_lote", []):
                texto = str(alvo)
                partes = _split_url(texto if "://" in texto else f"https://{texto}")
                host = partes[0] if partes else texto
                if host not in self._vistos:
                    self._inalcancavel += 1
                    yield (host_key(host), "host", host, "ua_gate_verdict", "inalcancavel")
                    yield (
                        host_key(host),
                        "host",
                        host,
                        "ua_gate_identidade",
                        self.identidade(ctx),
                    )
                yield (escopo, "domain", domain, "ua_gate_probed", alvo)

        for host, ip, porta in self._tcp_mortos:
            yield (host_key(host), "host", host, "ua_gate_verdict", "inalcancavel")
            yield (
                host_key(host),
                "host",
                host,
                "ua_gate_detail",
                f"TCP {ip}:{porta} sem SYN-ACK em "
                f"{int(ctx.cfg.ua_gate_connect_timeout_s)}s — nenhuma identidade veria este "
                "host; é o caminho/vantage, não o cliente",
            )
        for nome, valor in (
            ("ua_gate_restrito_ao_cliente", self._restrito),
            ("ua_gate_negado_para_todos", self._negado),
            ("ua_gate_inalcancavel", self._inalcancavel + len(self._tcp_mortos)),
            ("ua_gate_tcp_sem_synack", len(self._tcp_mortos)),
        ):
            if valor:
                yield (escopo, "domain", domain, nome, str(valor))
        if self._truncated:
            yield (escopo, "domain", domain, "ua_gate_truncated", str(self._truncated))
