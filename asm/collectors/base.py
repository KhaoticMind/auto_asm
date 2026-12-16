"""Interface de coletor.

Um coletor é **declarativo**: ele só diz quais alvos quer, como montar o argv e como
traduzir o JSONL de saída em observações. Filtragem de escopo, execução, timeout,
proveniência e persistência do bruto são responsabilidade do `Runner`/`Store`.

Adicionar uma ferramenta nova = criar uma subclasse e registrá-la em
`asm/collectors/__init__.py`. ~40 linhas.
"""

from __future__ import annotations

import fnmatch
import logging
import sqlite3
import time
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Iterator, Sequence

from ..config import Config
from ..keys import canon_host, canon_ip, root_domain_for
from ..runner import Runner, ToolRunResult
from ..scope import Scope
from ..store import Observation, Store


@dataclass
class CollectorContext:
    cfg: Config
    scope: Scope
    store: Store
    runner: Runner
    conn: sqlite3.Connection
    run_id: int
    logger: logging.Logger
    dry_run: bool = False
    # Retomada: em vez de `targets()`, a etapa usa `targets_pendentes()` (o que ainda não tem
    # resultado registrado NESTA rodada). Unidade de retomada = a que a etapa já usa.
    resume: bool = False


@dataclass
class StepStats:
    step: str
    tool: str
    tier: int
    status: str = "ok"
    inputs: int = 0
    kept: int = 0
    observations_new: int = 0
    duration_ms: int = 0
    tool_run_id: int | None = None
    reason: str | None = None
    messages: list[str] = field(default_factory=list)

    def note(self, message: str) -> None:
        self.messages.append(message)

    def as_dict(self) -> dict:
        return {
            "step": self.step,
            "tool": self.tool,
            "tier": self.tier,
            "status": self.status,
            "inputs": self.inputs,
            "kept": self.kept,
            "observations_new": self.observations_new,
            "duration_ms": self.duration_ms,
            "reason": self.reason,
            "messages": self.messages,
        }


class Collector:
    """Template method: subclasses implementam `targets`, `argv` e `parse`."""

    name: str = "coletor"
    tool: str = ""
    tier: int = 1
    requires: tuple[str, ...] = ()
    description: str = ""
    target_kind: str = "host"  # "host" | "ip"
    # Flags do argv que DEFINEM A COBERTURA da etapa (o resto — taxa, timeout, retry,
    # evidência — não muda o que se mede; `-hash md5` no published não é mudança de política).
    # Declarar a lista é dizer "isto aqui é o desenho da etapa"; quem não declara não tem
    # política derivada de argv (o `published`, por exemplo, é definido pelo CATÁLOGO, que
    # vai no arquivo de alvos e é registrado como observação).
    policy_argv_keys: tuple[str, ...] = ()
    # Atributos de cobertura que descrevem a POLÍTICA da etapa (não o resultado dela).
    # O audit só compara etapas com a MESMA política: crawlar em profundidade 3 e em
    # profundidade 1 dá rendimento diferente por desenho, e chamar isso de "colapsada" é
    # falso alarme (medido na rodada 5: 3402 linhas contra 50863 — era a D50, não o alvo).
    policy_attrs: tuple[str, ...] = ()
    # O que a etapa espera de si mesma (usado pelo `asm audit`, não pelo escopo):
    #   "high" = a maioria da entrada DEVERIA produzir saída (resolução, HTTP, TLS)
    #   "low"  = saída baixa é o esperado (descoberta de espaço declarado)
    #   "grow" = enumeração; a saída tende a crescer
    #   "n/a"  = saída não comparável com a entrada
    yield_expectation: str = "n/a"
    # O gate de TCP prova o caminho antes de uma varredura de PORTA (onde silêncio é
    # ambíguo: "filtrado" pode ser o meu caminho, não o alvo). Passo que já fala HTTP com
    # URL conhecida não precisa dessa prova — e não pode ser bloqueado por ela.
    needs_tcp_gate: bool = False
    # `parse` é por item e pode rodar em LOTES durante a execução. Coletor cujo parse
    # precisa da saída inteira (XML, contagem de rótulos) declara False.
    batch_parse: bool = True
    # Passo cujo alvo é NOME DE INFRAESTRUTURA derivado do escopo (zona reversa `in-addr.arpa`,
    # nome de controle de gate) — não alvo de coleta. Sem isto, o guardrail de escopo nega o lote
    # e o passo nunca roda. Use só para isso: o alvo tem de ser DERIVADO de faixa já autorizada.
    derived_targets: bool = False
    record_dropped: bool = True  # registra alvos fora de escopo como entidade excluída

    # ------------------------------------------------------------------ contrato

    def targets(self, ctx: CollectorContext) -> list[str]:
        raise NotImplementedError

    def targets_pendentes(self, ctx: CollectorContext) -> list[str]:
        """Alvos ainda SEM resultado nesta rodada (retomada).

        Padrão: tudo — etapa sem marcador de cobertura re-executa inteira (seguro, só
        desperdiça). Quem tem unidade de retomada (bloco, endpoint, semente) sobrescreve.
        """
        return self.targets(ctx)

    def argv(self, ctx: CollectorContext, input_path: Path) -> list[str]:
        raise NotImplementedError

    def parse(
        self, ctx: CollectorContext, result: ToolRunResult, inputs: Sequence[str]
    ) -> Iterator[Observation]:
        raise NotImplementedError

    def timeout_s(self, ctx: CollectorContext) -> int:
        return ctx.cfg.tool_timeout_s

    # Preenchido pelo `run()` antes de chamar `extra_observations`: coletor que declara
    # cobertura ("medido") precisa saber se a etapa COMPLETOU — afirmar cobertura sobre
    # saída parcial é o mesmo erro de sempre, com outra roupa.
    resultado_status: str = ""

    def extra_observations(self, ctx: CollectorContext) -> Iterator[Observation]:
        """Observações que **não** vêm da saída da ferramenta.

        Existe para que o que a varredura *não* conseguiu medir também vire fato (ex.:
        "declarei 65.536 endereços, sondei 8.192, 256 blocos"): ausência de alvo não
        pode virar ausência de registro. Chamado mesmo quando não há alvo nenhum — só
        não é chamado quando o lote falhou/expirou (aí marcar cobertura seria mentira).
        """
        return iter(())

    # ------------------------------------------------------------------ orquestração

    def run(self, ctx: CollectorContext) -> StepStats:
        stats = StepStats(step=self.name, tool=self.tool, tier=self.tier)
        started = time.monotonic()

        raw_targets = (
            self.targets_pendentes(ctx) if ctx.resume else self.targets(ctx)
        )
        stats.inputs = len(raw_targets)
        targets = self.filter_targets(ctx, raw_targets, stats)
        stats.kept = len(targets)
        if not targets:
            stats.status = "skipped"
            stats.reason = stats.reason or "nenhum alvo em escopo"
            stats.duration_ms = int((time.monotonic() - started) * 1000)
            extra = list(self.extra_observations(ctx))
            if extra and not ctx.dry_run:
                stats.observations_new = ctx.store.observe_many(ctx.run_id, extra)
                ctx.conn.commit()
            ctx.logger.warning("%s: nada a fazer (%s)", self.name, stats.reason)
            return stats

        input_path, digest, count = ctx.runner.write_input(self.name, targets)
        argv = self.argv(ctx, input_path)

        # Observação EM LOTES: cada lote vira fato assim que chega, em vez de esperar o fim.
        # Etapa morta no meio deixa o que já coletou (o "salvar em etapas" pedido).
        self._linhas_observadas = 0

        def _observar_lote(linhas: list[str], tool_run_id: int) -> None:
            parcial = ToolRunResult(
                tool_run_id=tool_run_id,
                step=self.name,
                tool=self.tool,
                tool_version=None,
                tier=self.tier,
                argv=[],
                status="ok",
                stdout="".join(linhas),
            )
            observacoes = list(self.parse(ctx, parcial, targets))
            self._linhas_observadas += len(linhas)
            stats.observations_new += ctx.store.observe_many(
                ctx.run_id, observacoes, tool_run_id=tool_run_id
            )
            ctx.conn.commit()

        result = ctx.runner.run(
            step=self.name,
            tool=self.tool,
            argv=argv,
            tier=self.tier,
            targets=targets,
            target_kind=self.target_kind,
            timeout_s=self.timeout_s(ctx),
            input_path=input_path,
            input_sha256=digest,
            input_count=count,
            allow_targets=targets if self.derived_targets else None,
            on_lines=_observar_lote if self.batch_parse else None,
            cwd=getattr(self, "cwd", None),
        )
        stats.tool_run_id = result.tool_run_id
        if result.status in ("denied", "error", "timeout", "stalled", "planned"):
            stats.status = result.status
            stats.reason = result.error
            # Saída PARCIAL de timeout/erro ainda é evidência: uma varredura que estourou o
            # tempo já pode ter achado portas (aconteceu em rodada real: 7 portas
            # descartadas). Só não se aproveita nada quando o lote foi negado.
            if result.status in ("timeout", "error", "stalled"):
                # ATENÇÃO: `_parcial` (restante), NUNCA `result` inteiro. Lotes já observados
                # durante a execução incrementam contadores de estado dentro do `parse`;
                # reparsear tudo DOBRAVAM-se os agregados (medido na rodada 5: known_present
                # 4286 contra 2143 fatos no banco, whatweb_measured 3268 contra ~1634).
                observacoes = list(self.parse(ctx, self._parcial(result), targets))
                if observacoes:
                    stats.observations_new = ctx.store.observe_many(
                        ctx.run_id, observacoes, tool_run_id=result.tool_run_id
                    )
                agregados = list(self.extra_observations(ctx))
                if agregados:
                    stats.observations_new += ctx.store.observe_many(
                        ctx.run_id, agregados
                    )
                if stats.observations_new:
                    stats.note(
                        f"resultado PARCIAL aproveitado: {stats.observations_new} "
                        "observação(ões) antes do timeout/erro"
                    )
                ctx.conn.commit()
            self.resultado_status = result.status
            stats.duration_ms = int((time.monotonic() - started) * 1000)
            return stats

        # 1) sobra do fluxo (o que não caiu em lote): fatos por item. Re-parsear a saída
        #    inteira dobraria contadores de estado (medido: `probed` contado 2×).
        observations = list(self.parse(ctx, self._parcial(result), targets))
        # 2) agregados da etapa (cobertura, resumo, verificação de negativos) — UMA vez, no
        #    fim, porque contagem parcial de lote seria número errado
        self.resultado_status = result.status
        observations += list(self.extra_observations(ctx))
        # SOMA com o que os lotes já gravaram: atribuir aqui zeraria a contagem do que foi
        # persistido durante a execução (o dado estava certo, o número mentia)
        stats.observations_new += ctx.store.observe_many(
            ctx.run_id, observations, tool_run_id=result.tool_run_id
        )
        if result.parse_errors:
            stats.note(f"{result.parse_errors} linha(s) JSONL inválida(s)")
        ctx.conn.commit()
        stats.duration_ms = int((time.monotonic() - started) * 1000)
        ctx.logger.info(
            "%s: %d alvos -> %d novas observações em %.1fs",
            self.name,
            stats.kept,
            stats.observations_new,
            stats.duration_ms / 1000,
        )
        return stats

    # ------------------------------------------------------------------ politica e reuso

    # Nome da OBSERVAÇÃO de política -> campo de config, quando diferem. Existe porque a
    # observação é a interface do audit (nome estável, em pt-BR) e o campo é o do operador:
    # `ptr_lookup_verifica` (observação) x `ptr_lookup_verify` (campo). Sem este mapa o knob
    # era silenciosamente ignorado na comparação de política.
    policy_fields: dict[str, str] = {}

    @staticmethod
    def _policy_repr(valor) -> str:
        """Representação da política IGUAL à que a rodada registra.

        Booleano vira `true`/`false` minúsculo (é assim que as observações gravam); `str()`
        do Python daria `True`/`False` e a comparação nunca casaria — o que faria a janela
        de reuso ficar vazia para sempre (inofensivo) ou pior, mascarar mudança de valor.
        """
        if isinstance(valor, bool):
            return "true" if valor else "false"
        return str(valor)

    def current_policy(self, ctx: CollectorContext) -> dict[str, str]:
        """Política ATUAL da etapa, no MESMO formato em que ela é registrada na rodada.

        Coletor cuja política é DERIVADA sobrescreve: o catálogo de portas da varredura é
        registrado como CONTAGEM (`241`), e comparar `core,moderno` com `241` nunca casaria.
        """
        pol: dict[str, str] = {}
        for nome in self.policy_attrs:
            campo = self.policy_fields.get(nome, nome)
            if hasattr(ctx.cfg, campo):
                pol[nome] = self._policy_repr(getattr(ctx.cfg, campo))
        return pol

    def _policy_of_run(self, ctx: CollectorContext, run_id: int) -> dict[str, str]:
        """Política que a rodada REGISTROU para esta etapa (observações de `policy_attrs`)."""
        nomes = list(self.policy_attrs)
        if not nomes:
            return {}
        marcas = ",".join("?" for _ in nomes)
        linhas = ctx.store.conn.execute(
            f"SELECT attribute, value FROM run_observations "
            f"WHERE run_id = ? AND attribute IN ({marcas})",
            (run_id, *nomes),
        ).fetchall()
        return {str(linha["attribute"]): str(linha["value"]) for linha in linhas}

    def reuse_markers(self, ctx: CollectorContext, attribute: str, days: int,
                      *, same_scope: bool = False, same_vantage: bool = False) -> set[str]:
        """Valores cobertos NESTA rodada + os de rodadas recentes com a MESMA política.

        A política é parte da medição (D59/D77): pular o que foi medido sob outro desenho é
        falso negativo silencioso — `produto` x `findings` no nuclei, catálogo
        `core,moderno` x `ampliado` na varredura, modo `observed` x `declared` no PTR. O
        caso medido: o catálogo `ampliado` (1.073 portas) pularia TODOS os blocos que a
        passada `core,moderno` (241) marcou, e o relatório diria "nenhuma porta nova".

        Comparar a política REGISTRADA de quem gravou o marcador (em vez de renomear o
        atributo) mantém o dado antigo utilizável e é auditável por SQL.
        """
        conn = ctx.store.conn
        feitos = {
            str(linha["value"])
            for linha in conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND attribute = ?",
                (ctx.run_id, attribute),
            )
        }
        if int(days) <= 0:
            return feitos
        desde = datetime.now(timezone.utc).timestamp() - int(days) * 86400
        atual = self.current_policy(ctx)
        row = conn.execute("SELECT scope_hash FROM runs WHERE id = ?", (ctx.run_id,)).fetchone()
        scope_hash = row["scope_hash"] if row else None
        vantage = {r["value"] for r in conn.execute(
            "SELECT value FROM run_observations WHERE run_id = ? AND attribute = 'vantage'",
            (ctx.run_id,),
        )} if same_vantage else set()
        cache: dict[int, dict[str, str]] = {}
        vantage_cache: dict[int, set[str]] = {}
        for linha in conn.execute(
            "SELECT o.run_id AS run_id, o.value AS value, r.started_at AS started_at, r.scope_hash AS scope_hash "
            "FROM run_observations o JOIN runs r ON r.id = o.run_id "
            "WHERE o.attribute = ? AND o.run_id != ?",
            (attribute, ctx.run_id),
        ):
            if same_scope and (not scope_hash or linha["scope_hash"] != scope_hash):
                continue
            try:
                quando = datetime.fromisoformat(str(linha["started_at"])).timestamp()
            except (TypeError, ValueError):
                continue
            if quando < desde:
                continue
            rid = int(linha["run_id"])
            if same_vantage:
                if rid not in vantage_cache:
                    vantage_cache[rid] = {r["value"] for r in conn.execute(
                        "SELECT value FROM run_observations WHERE run_id = ? AND attribute = 'vantage'",
                        (rid,),
                    )}
                if not vantage or vantage_cache[rid] != vantage:
                    continue
            if rid not in cache:
                cache[rid] = self._policy_of_run(ctx, rid)
            ref = cache[rid]
            # Compara só a chave que EXISTE nos dois — mesmo critério do audit: atributo de
            # política criado depois não invalida o dado antigo (senão toda a história vira
            # "política diferente" no dia em que um knob novo nasce).
            if any(ref[k] != v for k, v in atual.items() if k in ref):
                continue          # desenho diferente: pular seria falso negativo
            feitos.add(str(linha["value"]))
        return feitos

    # ------------------------------------------------------------------ helpers

    def filter_targets(
        self, ctx: CollectorContext, targets: Sequence[str], stats: StepStats
    ) -> list[str]:
        """Filtra por escopo **preservando a forma original do alvo**.

        Importante: `host:porta` (ex.: `www.x.com:443` para o tlsx) não pode perder a porta.
        `Scope.filter_hosts` devolve valores canônicos (sem porta), então usamos o
        resultado só como conjunto de decisão e mantemos o texto original.
        """
        scope = ctx.scope
        if self.derived_targets:
            # O filtro de escopo é para ALVO DE COLETA. Quando o alvo é nome de infraestrutura
            # DERIVADO de faixa já autorizada (zona reversa `in-addr.arpa`), ele nunca casa com
            # os domínios declarados e seria descartado em silêncio — o passo nunca rodaria. O
            # preflight já exigiu `authorized_by` na faixa que gerou o derivado.
            return list(targets)
        if self.target_kind == "ip":
            kept, dropped = scope.filter_ips(targets, derived=False)

            def key(raw: str) -> str:
                try:
                    return canon_ip(raw)
                except ValueError:
                    return raw.strip()
        else:
            kept, dropped = scope.filter_hosts(targets)

            def key(raw: str) -> str:
                return canon_host(raw)

        if dropped:
            stats.note(f"{len(dropped)} alvo(s) fora do escopo")
            if self.record_dropped and not ctx.dry_run:
                self._record_dropped(ctx, dropped)
        kept_set = set(kept)
        out: list[str] = []
        # A identidade do ALVO é o texto endereçado, não o host canônico: `www.x.com:443` e
        # `www.x.com:8443` são dois alvos, e `www.x.com/` e `www.x.com/api` são dois
        # caminhos. Deduplicar pelo host colapsava os dois num só — em silêncio (medido:
        # o passo de caracterização recebia 1 de 2 endpoints). O canônico serve para a
        # DECISÃO de escopo; para identidade, vale o que foi pedido.
        seen: set[str] = set()
        for raw in targets:
            canonical = key(raw)
            identidade = raw.strip().lower()
            if canonical in kept_set and identidade not in seen:
                seen.add(identidade)
                out.append(raw.strip())
        return out

    def _parcial(self, result: ToolRunResult) -> ToolRunResult:
        """Resultado com apenas as linhas que ainda não passaram por observação de lote."""
        if not self.batch_parse:
            return result
        restante = self._linhas_restantes(result)
        # `stdout_path=None` é ESSENCIAL quando não há mais nada a parsear: com o caminho
        # presente, `json_lines()` volta a ler o ARQUIVO inteiro e tudo é contado duas vezes
        # (o contador dobrava — 15 testes pegaram). O parcial é só para `parse`, nunca para
        # persistir, então perder o caminho aqui não custa proveniência.
        if restante <= 0:
            return replace(result, stdout="", stdout_path=None)
        # Só a CAUDA, lida do arquivo com memória O(restante) — nunca a saída inteira: um
        # crawl de 869 MB pediria ~8 GB de RAM e derrubava o processo (ver `tail_lines`).
        return replace(result, stdout=result.tail_lines(restante), stdout_path=None)

    def _linhas_restantes(self, result: ToolRunResult) -> int:
        """Quantas linhas da saída ainda não passaram por observação de lote."""
        if not self.batch_parse:
            return result.stdout_lines
        return max(0, (result.stdout_lines or 0) - getattr(self, "_linhas_observadas", 0))

    def _record_dropped(self, ctx: CollectorContext, dropped: Iterable) -> None:
        """Persiste alvos descartados como entidades marcadas (evidência, não lixo)."""
        for drop in dropped:
            if drop.reason == "invalid_ip":
                continue
            if self.target_kind == "ip":
                key, etype = f"ip:{drop.target}", "ip"
            else:
                key, etype = f"host:{canon_host(drop.target)}", "host"
            ctx.store.upsert_entity(
                key,
                etype,
                drop.target,
                root_domain=root_domain_for(drop.target, ctx.scope.domains),
                run_id=ctx.run_id,
            )
            ctx.store.mark_exclusion(key, drop.reason)
            ctx.store.observe(
                ctx.run_id, key, etype, "excluded", drop.reason, label=drop.target
            )

    @staticmethod
    def is_suppressed(ctx: CollectorContext, label: str, entity_key: str) -> str | None:
        for row in ctx.store.suppressions():
            pattern = row["pattern"]
            if fnmatch.fnmatch(label, pattern) or fnmatch.fnmatch(entity_key, pattern):
                return row["reason"] or "suppressed"
        return None
