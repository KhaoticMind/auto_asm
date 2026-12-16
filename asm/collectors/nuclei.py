"""Coletor: nuclei — **confirmação dirigida** de produto/versão e exposição (tier 2).

Papel no modelo em camadas, depois da medição que mudou o desenho: o `httpx`/`whatweb`
**descobrem** tecnologia (1 requisição por alvo, casando milhares de assinaturas contra a
resposta que já se tem); o nuclei **confirma**, e confirma só o que os fingerprints já
apontaram (`nuclei_mode=product`), usando o **workflow do produto**.

O modo antigo (`-tags tech`, 1216 templates) fazia descoberta com a ferramenta errada e foi
aposentado com número na mão: contra UM endpoint local foram ≥800 requisições e a varredura
não terminou em 180 s, enquanto `httpx -td` e `whatweb -a 1` resolveram o mesmo alvo com UMA
requisição cada. Pior: o `tech-detect.yaml` do nuclei (port do Wappalyzer) perdeu WordPress e
jQuery numa página que gritava WordPress (issue projectdiscovery/nuclei#6336).

`product` não inventa lista de templates: casa o nome da tecnologia detectada com os
**workflows instalados** (`<produto>-workflow.yaml`), que por construção rodam o detector do
produto e só então os templates daquele produto. Produto detectado SEM workflow não é
silêncio: vira `nuclei_produtos_sem_workflow` na cobertura.

Cortes deliberados, e todos registrados na rodada:

* **`-ni` (sem interactsh) é obrigatório.** OAST manda dado do alvo para um serviço de
  terceiro; isso não é uma decisão de agressividade, é vazamento — e não é reversível.
* **`-etags intrusive,dos,fuzz,brute-force` sempre**, independente de configuração: escrever
  no alvo, derrubar serviço, fuzz e força bruta são tier 3 e estão fora do projeto.
* **orçamento por ALVO, não por template.** 760 templates de tecnologia × 400 endpoints são
  centenas de milhares de requisições: nenhum WAF perdoa isso. O passo mede um **lote de
  `nuclei_max_targets`** endpoints por rodada e **retoma na rodada seguinte** (mesmo desenho
  dos blocos da varredura de IP). O tamanho do lote é política (`nuclei_max_targets`), não
  consequência do tamanho de um alvo.
* **sem modo headless/code/file**: exigiria browser e executa código; fica fora.

Alvo = endpoint com tipo `aplicacao` ou `api` (a mesma função de regra do `endpoint_kind`,
sem duplicar tabela): não faz sentido rodar template de produto contra bundle `.css` nem
contra página de bloqueio do WAF — a resposta seria do edge.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterable, Iterator, Sequence

from ..config import Config
from ..endpointkind import APPLICATION_KINDS, classify
from ..keys import endpoint_key, split_endpoint
from ..runner import ToolRunResult
from ..store import Observation
from .base import Collector, CollectorContext

MODES = ("product", "findings", "off")

# Exclusões que NÃO dependem de configuração: são tier 3 por natureza.
EXCLUSAO_FIXA = "intrusive,dos,fuzz,brute-force,headless,file,code"


# palavras que aparecem em NOME de template e não identificam produto
_GENERICO = frozenset({"detect", "detection", "detect2", "tech", "technology", "workflow", "yaml"})
_VERSAO_TOKEN = re.compile(r"^v?\d+(\.\d+)*[a-z]*$")


def _tokens(texto: str) -> tuple[str, ...]:
    """Tokens de um nome, sem versão: `Nginx:1.24.0` -> ('nginx',)."""
    partes = [p for p in re.split(r"[^a-z0-9]+", str(texto).lower()) if p]
    return tuple(p for p in partes if not _VERSAO_TOKEN.match(p))


def _workflow_index(raiz: Path) -> list[tuple[str, tuple[str, ...], Path]]:
    """`[(id, tokens, caminho)]` a partir de `<templates>/workflows/*-workflow.yaml`.

    O primeiro token-set é o do próprio id (`apache-workflow` -> `apache`). O segundo, quando
    existe, vem do detector citado dentro do workflow (`{{BaseURL}}`... `<produto>/<x>-detect
    .yaml`): é ele que liga o vocabulário do httpx ao do nuclei quando os nomes divergem.
    """
    base = Path(raiz).expanduser() / "workflows"
    if not base.is_dir():
        return []
    indice: list[tuple[str, tuple[str, ...], Path]] = []
    for arq in sorted(base.glob("*-workflow.yaml")):
        slug = arq.name[: -len("-workflow.yaml")]
        tokens = _tokens(slug)
        if not tokens:
            continue
        try:
            texto = arq.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        alias: set[tuple[str, ...]] = set()
        for bruto in re.findall(r"^\s*-?\s*template:\s*(\S+)\s*$", texto, re.M):
            nome = bruto.rsplit("/", 1)[-1]
            if nome.lower().endswith((".yaml", ".yml")):
                nome = nome[: -len(".yaml")] if nome.lower().endswith(".yaml") else nome[:-4]
            limpos = tuple(t for t in _tokens(nome) if t not in _GENERICO)
            if limpos:
                alias.add(limpos)
        indice.append((slug, tokens, arq))
        for limpos in sorted(alias):
            if limpos != tokens:
                indice.append((slug, limpos, arq))
    return indice


def match_workflows(
    techs: Iterable[str], indice: Sequence[tuple[str, tuple[str, ...], Path]]
) -> dict[str, Path]:
    """Workflows cujo nome está CONTIDO nos tokens da tecnologia detectada.

    Ex.: tech `F5 BigIP` -> tokens {f5, bigip} casa `bigip-workflow` (todos os tokens do
    produto estão no nome medido). `Apache HTTP Server` casa `apache-workflow`. Nada de
    substring solta: token inteiro, senão `os` casaria dentro de `postgres`.
    """
    selecionados: dict[str, Path] = {}
    for tech in techs:
        tokens = set(_tokens(tech))
        if not tokens:
            continue
        melhor: tuple[int, str, Path] | None = None
        for slug, produto, caminho in indice:
            if len(produto) > 3 or not all(len(p) >= 3 for p in produto):
                continue          # token minúsculo (id, v2) não identifica produto
            if not set(produto) <= tokens:
                continue
            peso = len(produto)
            if melhor is None or peso > melhor[0]:
                melhor = (peso, slug, caminho)
        if melhor is not None:
            selecionados.setdefault(melhor[1], melhor[2])
    return selecionados


class NucleiCollector(Collector):
    name = "nuclei"
    tool = "nuclei"
    tier = 2
    requires = ("endpoints",)
    entity_type = "endpoint"
    # O gate de TCP existe para provar o caminho antes de uma varredura de porta (onde
    # silêncio é ambíguo). Aqui os endpoints já responderam HTTP: não precisa.
    needs_tcp_gate = False
    yield_expectation = "low"
    # A política do `findings` inclui tags e severidade: mudar qualquer uma muda o que é
    # medido, então a janela de reuso tem de invalidar (D80).
    policy_attrs = ("nuclei_mode", "nuclei_findings_tags", "nuclei_findings_severity")
    policy_argv_keys = ("-tags", "-severity")   # `-w` varia com o produto detectado
    description = "nuclei: confirmação de tecnologia/versão e exposição por caminho"

    def __init__(self) -> None:
        self._mode = "off"
        self._seeds = 0
        self._truncated = 0
        self._fresh = 0
        self._probed: set[str] = set()
        self._findings = 0
        # modo `product`: workflows escolhidos pelo que foi DETECTADO, e o que não tem
        # workflow (produto medido sem cobertura de confirmação — fato, não silêncio)
        self._workflows: list[str] = []
        self._workflow_ids: list[str] = []
        self._detectados: set[str] = set()
        self._sem_workflow: set[str] = set()
        self._templates_dir = ""
        self._candidatos_aplicacao = 0
        self.cwd: str | None = None

    @staticmethod
    def discovery_mode(cfg: Config) -> str:
        modo = str(cfg.nuclei_mode or "").strip().lower()
        return modo if modo in MODES else "off"

    def targets(self, ctx: CollectorContext) -> list[str]:
        modo = self.discovery_mode(ctx.cfg)
        self._mode = modo
        if modo == "off":
            return []

        linhas = ctx.store.conn.execute(
            "SELECT o.entity_key AS key, e.label AS label, o.attribute AS attribute, "
            "       o.value AS value FROM run_observations o "
            "JOIN entities e ON e.entity_key = o.entity_key "
            "WHERE o.run_id = ? AND e.entity_type = 'endpoint' AND e.exclusion_reason IS NULL "
            "AND o.attribute IN ('http_status', 'http_content_type', 'edge_response', 'flag', "
            "                    'http_scheme', 'http_port', 'path_raw')",
            (ctx.run_id,),
        ).fetchall()

        dados: dict[str, dict[str, str]] = {}
        for row in linhas:
            _host, _porta, caminho = split_endpoint(row["label"])
            item = dados.setdefault(row["key"], {"path": caminho})
            item[row["attribute"]] = str(row["value"])

        candidatos: list[tuple[int, str, str]] = []
        for key in sorted(dados):
            attrs = dados[key]
            # mesma função de regra do `endpoint_kind`: uma tabela de regra, não duas
            tipo, _evidencia = classify(attrs)
            if tipo not in APPLICATION_KINDS:
                continue
            # raiz primeiro: caminho mais curto é mais provável ser entrada de aplicação.
            # É política de priorização (genérica), não amostragem — o que ficar de fora é
            # contado, e a rodada seguinte continua de onde parou.
            profundidade = len([p for p in (attrs.get("path") or "/").split("/") if p])
            candidatos.append((profundidade, self._url(key, attrs), key))
        candidatos.sort()

        self._candidatos_aplicacao = len(candidatos)
        if modo == "product":
            # Descoberta é do fingerprint (httpx/whatweb); aqui só se CONFIRMA o que já foi
            # medido — e só onde há workflow do produto. Endpoint sem produto com workflow
            # não recebe template: rodar template de produto onde ele não foi visto é o
            # desperdício que este modo existe para eliminar.
            candidatos = self._recorte_por_produto(ctx, candidatos)

        alvos = [url for _prof, url, _key in candidatos]
        self._seeds = len(alvos)

        # A janela de reuso é por POLÍTICA (D80): `product` e `findings` medem coisas
        # diferentes (workflow do produto x tags/severidade de exposição), então medir num
        # desenho NÃO torna o endpoint "fresco" no outro — senão a passada de `findings`
        # pularia em silêncio os endpoints que `product` acabou de tocar.
        frescos = self.reuse_markers(
            ctx, "nuclei_probed", int(ctx.cfg.nuclei_reuse_days)
        )
        pendentes = [url for url in alvos if url not in frescos]
        self._fresh = len(candidatos) - len(pendentes)

        limite = int(ctx.cfg.nuclei_max_targets)
        if limite <= 0:      # sem teto: o operador não limitou a investigação
            self._truncated = 0
            return pendentes
        self._truncated = max(0, len(pendentes) - limite)
        if self._truncated:
            ctx.logger.info(
                "%s: lote de %d endpoint(s) nesta rodada (%d ficam para a próxima; "
                "%d já medidos na janela de %d dia(s))",
                self.name,
                min(limite, len(pendentes)),
                self._truncated,
                self._fresh,
                ctx.cfg.nuclei_reuse_days,
            )
        return pendentes[:limite]

    def _recorte_por_produto(
        self, ctx: CollectorContext, candidatos: list[tuple[int, str, str]]
    ) -> list[tuple[int, str, str]]:
        configurado = str(ctx.cfg.nuclei_templates_dir or "").strip()
        raiz = Path(configurado).expanduser() if configurado else Path.home() / "nuclei-templates"
        self._templates_dir = str(raiz)
        self.cwd = str(raiz)  # nuclei resolve templates relativos ao CWD
        indice = _workflow_index(raiz)
        if not indice:
            ctx.logger.warning(
                "%s: modo product — nenhum workflow em %s (rode `nuclei -update-templates` "
                "ou aponte nuclei_templates_dir); a etapa não mede nada e registra isso",
                self.name,
                raiz,
            )
            return []

        linhas = ctx.store.conn.execute(
            "SELECT entity_key, value FROM run_observations WHERE run_id = ? "
            "AND attribute IN ('tech', 'tech_whatweb')",
            (ctx.run_id,),
        ).fetchall()
        techs_por_host: dict[str, set[str]] = {}
        techs_por_endpoint_diretas: dict[str, set[str]] = {}
        for row in linhas:
            # tech pode estar no HOST (httpx/whatweb medem por host) ou no endpoint (testes)
            key = row["entity_key"]
            if key.startswith("host:"):
                techs_por_host.setdefault(key, set()).add(row["value"])
            else:
                techs_por_endpoint_diretas.setdefault(key, set()).add(row["value"])

        def _host_from_endpoint(key: str) -> str:
            label = key.split(":", 1)[1] if ":" in key else key
            host = label.split("/", 1)[0]
            if ":" in host:
                host = host.rsplit(":", 1)[0]
            return f"host:{host}"

        techs_por_endpoint: dict[str, set[str]] = {}
        for prof, url, key in candidatos:
            host_key = _host_from_endpoint(key)
            techs = set()
            techs |= techs_por_endpoint_diretas.get(key, set())
            techs |= techs_por_host.get(host_key, set())
            if techs:
                techs_por_endpoint[key] = techs

        selecionados: dict[str, Path] = {}
        mantidos: list[tuple[int, str, str]] = []
        vistos: set[str] = set()
        for profundidade, url, key in candidatos:
            techs = techs_por_endpoint.get(key) or set()
            vistos |= {t for t in techs if _tokens(t)}
            casados = match_workflows(techs, indice)
            if not casados:
                continue
            selecionados.update(casados)
            mantidos.append((profundidade, url, key))

        # produto detectado que NÃO tem workflow: fica na cobertura, não no silêncio
        for tech in sorted(vistos):
            if not match_workflows([tech], indice):
                self._sem_workflow.add(tech)
        self._detectados = vistos
        self._workflow_ids = sorted(selecionados)
        self._workflows = [str(selecionados[slug]) for slug in self._workflow_ids]
        if self._workflow_ids:
            ctx.logger.info(
                "%s: modo product — %d workflow(s) para %d endpoint(s): %s",
                self.name,
                len(self._workflow_ids),
                len(mantidos),
                ", ".join(self._workflow_ids[:10]),
            )
        else:
            ctx.logger.warning(
                "%s: modo product — nenhum produto detectado tem workflow instalado "
                "(%d tecnologia(s) medida(s); ver nuclei_produtos_sem_workflow)",
                self.name,
                len(vistos),
            )
        return mantidos

    def targets_pendentes(self, ctx: CollectorContext) -> list[str]:
        """Retomada por ENDPOINT: pula o que já tem o marcador DESTE modo nesta rodada."""
        todos = self.targets(ctx)
        if not todos:
            return []
        feitos = {
            row["value"]
            for row in ctx.store.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND attribute = 'nuclei_probed'",
                (ctx.run_id,),
            )
        }
        pendentes = [url for url in todos if url not in feitos]
        if pendentes != todos:
            ctx.logger.info(
                "%s: retomada — %d de %d alvo(s) já medidos nesta rodada",
                self.name,
                len(todos) - len(pendentes),
                len(todos),
            )
        return pendentes

    @staticmethod
    def _url(key: str, attrs: dict[str, str]) -> str:
        """URL a partir do FATO da camada (esquema/porta/path_raw), não de suposição."""
        label = key.split(":", 1)[1]
        host, porta_label, caminho = split_endpoint(label)
        scheme = (attrs.get("http_scheme") or "https").lower()
        if scheme not in ("http", "https"):
            scheme = "https"
        caminho = attrs.get("path_raw") or caminho
        porta = attrs.get("http_port") or (str(porta_label) if porta_label else "")
        padrao = (scheme == "https" and porta in ("", "443")) or (
            scheme == "http" and porta in ("", "80")
        )
        base = f"[{host}]" if ":" in host else host
        if porta and not padrao:
            base += f":{porta}"
        return f"{scheme}://{base}{caminho}"

    def argv(self, ctx: CollectorContext, input_path: Path) -> list[str]:
        cfg = ctx.cfg
        argv = [
            ctx.runner.tool_path(self.tool),
            "-l",
            str(input_path),
            "-jsonl",
            "-silent",
            "-nc",
            "-duc",
            "-ni",                      # sem interactsh: nada de dado do alvo para terceiro
            "-stats",                   # progresso vai para o stderr (evidência de avanço)
            "-rl",
            str(int(cfg.nuclei_rate_limit)),
            "-c",
            str(int(cfg.nuclei_concurrency)),
            "-timeout",
            str(int(cfg.nuclei_timeout_s)),
            "-retries",
            str(int(cfg.nuclei_retries)),
            "-etags",
            EXCLUSAO_FIXA,
        ]
        if self._mode == "findings":
            argv += [
                "-tags",
                str(cfg.nuclei_findings_tags),
                "-severity",
                str(cfg.nuclei_findings_severity),
            ]
        else:
            # `product`: o workflow roda o detector do produto e, SÓ onde ele casar, os
            # templates daquele produto (é assim que o nuclei evita o dilúvio de requisição).
            # Com CWD = nuclei-templates, os workflows são relativos: workflows/apache-workflow.yaml
            base = Path(self.cwd or ".")
            for caminho in self._workflows:
                argv += ["-w", str(Path(caminho).relative_to(base))]
        return argv

    def timeout_s(self, ctx: CollectorContext) -> int:
        return min(ctx.cfg.tool_timeout_s, int(ctx.cfg.nuclei_step_timeout_s))

    # ------------------------------------------------------------------ leitura

    def parse(
        self, ctx: CollectorContext, result: ToolRunResult, inputs: Sequence[str]
    ) -> Iterator[Observation]:
        # Marca o LOTE inteiro como medido — inclusive alvo sem achado. Sem isto, um lote
        # silencioso nunca entra na janela de reuso e a mesma leva é medida toda rodada.
        # O valor gravado é a URL pedida: é o que a janela de reuso vai comparar (guardar
        # rótulo aqui e comparar URL lá foi um bug real — nunca casava).
        self._alvos_do_lote = list(inputs)

        for obj in result.json_lines():
            alvo = str(obj.get("matched-at") or obj.get("host") or "")
            info = obj.get("info") or {}
            template = str(obj.get("template-id") or obj.get("template") or "").strip()
            if not template:
                continue
            partes = self._endpoint_of(ctx, alvo, obj.get("host"))
            if partes is None:
                continue
            host, porta, caminho_bruto = partes
            key = endpoint_key(host, caminho_bruto.split("?", 1)[0], porta)
            label = key.split(":", 1)[1]
            self._findings += 1
            severidade = str(info.get("severity") or "unknown").lower()
            # Agrupar os campos do mesmo achado impede associar a severidade de um
            # template a outro quando há múltiplos resultados no mesmo endpoint.
            yield (key, "endpoint", label, "nuclei_finding", json.dumps(
                {"template": template[:160], "severity": severidade[:32],
                 "name": str(info.get("name") or "")[:160]},
                ensure_ascii=False, sort_keys=True,
            ))
            yield (key, "endpoint", label, "nuclei_template", template)
            yield (key, "endpoint", label, "nuclei_severity", severidade)
            if info.get("name"):
                yield (key, "endpoint", label, "nuclei_name", str(info["name"])[:160])
            extraidos = obj.get("extracted-results") or []
            if isinstance(extraidos, list) and extraidos:
                for item in extraidos[:4]:
                    yield (key, "endpoint", label, "nuclei_extracted", str(item)[:80])
                # confirmação de versão entra no MESMO conjunto de produtos do httpx
                versao = next(
                    (str(x) for x in extraidos if any(c.isdigit() for c in str(x))), None
                )
                if versao and "tech" in str(info.get("tags") or "").lower():
                    yield (
                        key,
                        "endpoint",
                        label,
                        "tech",
                        f"{info.get('name') or template}:{versao[:40]}",
                    )
            if obj.get("matcher-name"):
                yield (key, "endpoint", label, "nuclei_matcher", str(obj["matcher-name"])[:80])

    def _cobertura(self, ctx: CollectorContext) -> Iterator[Observation]:
        # Cobertura só é AFIRMADA se a etapa completou: marcar todo o lote como medido numa
        # saída parcial faria a janela de reuso pular alvo que nunca recebeu template.
        if getattr(self, "resultado_status", "") == "ok":
            escopo = f"domain:{ctx.scope.domains[0]}" if ctx.scope.domains else None
            for url in getattr(self, "_alvos_do_lote", []):
                partes = self._endpoint_of(ctx, url, None)
                if partes is None:
                    continue
                host, porta, caminho = partes
                chave = endpoint_key(host, caminho, porta)
                label = chave.split(":", 1)[1]
                self._probed.add(url)
                yield (chave, "endpoint", label, "source", f"nuclei:{self._mode}")
                if escopo:
                    # Marcador simples: quem qualifica a política é a janela de reuso, que
                    # compara a política REGISTRADA da rodada que gravou (D80).
                    yield (escopo, "domain", ctx.scope.domains[0], "nuclei_probed", url)
        for domain in ctx.scope.domains:
            escopo = f"domain:{domain}"
            yield (escopo, "domain", domain, "nuclei_findings", str(self._findings))
            yield (escopo, "domain", domain, "nuclei_targets", str(len(self._probed)))

    @staticmethod
    def _endpoint_of(ctx: CollectorContext, alvo: str, host_fallback) -> tuple | None:
        from .katana import _split_url

        partes = _split_url(alvo)
        if partes is None and host_fallback:
            partes = _split_url(str(host_fallback))
        if partes is None:
            return None
        host, porta, caminho, _scheme, _chaves = partes
        if not ctx.scope.domain_in_scope(host):
            return None
        return host, porta, caminho

    def extra_observations(self, ctx: CollectorContext) -> Iterator[Observation]:
        if not ctx.scope.domains:
            return
        domain = ctx.scope.domains[0]
        escopo = f"domain:{domain}"
        yield from self._cobertura(ctx)
        yield (escopo, "domain", domain, "nuclei_mode", self._mode)
        yield (escopo, "domain", domain, "nuclei_candidates", str(self._seeds))
        if self._mode == "findings":
            # A política FINA vai registrada: é ela que a janela de reuso compara para não
            # pular endpoint já medido sob outro desenho (D80).
            yield (
                escopo,
                "domain",
                domain,
                "nuclei_findings_tags",
                str(ctx.cfg.nuclei_findings_tags),
            )
            yield (
                escopo,
                "domain",
                domain,
                "nuclei_findings_severity",
                str(ctx.cfg.nuclei_findings_severity),
            )
        if self._mode == "product":
            yield (escopo, "domain", domain, "nuclei_templates_dir", self._templates_dir)
            yield (
                escopo,
                "domain",
                domain,
                "nuclei_candidatos_aplicacao",
                str(self._candidatos_aplicacao),
            )
            yield (
                escopo,
                "domain",
                domain,
                "nuclei_produtos_detectados",
                str(len(getattr(self, "_detectados", ()))),
            )
            for slug in self._workflow_ids:
                yield (escopo, "domain", domain, "nuclei_workflow", slug)
            for tech in sorted(self._sem_workflow):
                # medido, porém sem cobertura de confirmação no nuclei — registrado
                yield (escopo, "domain", domain, "nuclei_produtos_sem_workflow", tech)
        if self._fresh:
            yield (escopo, "domain", domain, "nuclei_skipped_fresh", str(self._fresh))
        if self._truncated:
            yield (escopo, "domain", domain, "nuclei_truncated", str(self._truncated))
