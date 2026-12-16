"""Coletor: dnssec_walk — a zona DNS do alvo é **enumerável**?

Pergunta de ASM: uma zona assinada com DNSSEC pode permitir listar TODO o seu conteúdo
por consulta legítima (o clássico *NSEC walk*): cada resposta NSEC carrega o **próximo
nome** da zona, então seguir a corrente enumera a zona sem força bruta — sem wordlist,
sem ruído, sem centenas de milhares de consultas.

Isso deixou de ser verdade na maioria das zonas modernas, e o coletor **diz qual é o
caso** — porque "não é enumerável" também é achado (postura de DNSSEC, não falha de
medição). Ver editos:

* ``sem_dnssec`` — a zona não é assinada (nenhum ``DNSKEY``): não há NSEC/NSEC3.
* ``nsec3`` — a zona usa NSEC3: os nomes são substituídos por hashes; a corrente só é
  percorrível com **dicionário** (não é enumeração direta). Não se anda.
* ``black_lies`` — a zona usa NSEC, mas o servidor responde com **cobertura mínima
  sintetizada** (RFC 4470): o ``next`` vem com prefixo nulo (``\\000.``), o que prova a
  inexistência sem revelar o vizinho. É defesa anti-walk explícita — Route53 e Cloudflare
  fazem isso. Também não se anda.
* ``nsec`` — NSEC "de verdade": a corrente é percorrível e o coletor **anda**, gravando os
  nomes como ``host:`` com ``source=dnssec_walk`` (e a zona recebe a contagem).
* ``indeterminado`` — não deu para decidir (``dig`` falhou, autoritativo inalcançável).
  Nunca é silêncio: fica registrado com o motivo, como todo "não medido" deste projeto.

**Camada:** ``domain:`` (a zona) → nomes descobertos viram ``host:``.

**Tier 1:** é consulta DNS direta ao servidor autoritativo do alvo, e só LÊ (mesma classe
do ``dnsx`` e do PTR). Não altera nada.

**Alvo = zona** (o apex declarado no escopo). Zona **delegada** (``x.y.exemplo.com`` com
NS próprio) não é andada: o fato é registrado só para o apex. É limitação declarada, não
silêncio — o relatório diz "andada: apex", não "nada encontrado".

Uma consulta por nome da corrente, ao autoritativo. `dnssec_walk_max_steps=0` elimina
o teto de nomes; o prazo por zona continua valendo. Uma interrupção marca a caminhada
incompleta, pois não é possível saber quantos nomes ainda faltavam.
"""

from __future__ import annotations

import secrets
import time
from pathlib import Path
from typing import Iterator, Sequence

from ..keys import canon_domain, host_key
from ..runner import ToolRunResult
from ..store import Observation
from .base import Collector, CollectorContext, StepStats

STATUSES = ("sem_dnssec", "nsec", "nsec3", "black_lies", "indeterminado")


def _classifica(texto: str) -> tuple[str, str, str]:
    """Lê a prova de inexistência e devolve ``(status, dono, proximo)``.

    ``NSEC3`` tem de ser testado ANTES de ``NSEC``: ``IN NSEC3`` contém ``IN NSEC`` como
    substring e a ordem invertida classificaria toda zona NSEC3 como NSEC.

    O **dono** importa: a prova é o NSEC do nome que antecede o consultado, então ele é
    um nome real da zona e ponto de partida da corrente (senão um nome escaparia).
    """
    for linha in texto.splitlines():
        campos = linha.split()
        if "NSEC3" in campos:
            return "nsec3", "", ""
        if "NSEC" in campos:
            i = campos.index("NSEC")
            if i + 1 >= len(campos):
                continue
            dono = campos[0] if campos else ""
            proximo = campos[i + 1]
            # `\000` (byte nulo escapado pelo dig) = cobertura mínima sintetizada
            if proximo.startswith("\\000") or proximo.startswith("\x00"):
                return "black_lies", dono, ""
            return "nsec", dono, proximo
    return "sem_dnssec", "", ""


def _dentro(nome: str, zona: str) -> bool:
    h, z = canon_domain(nome), canon_domain(zona)
    return bool(h) and bool(z) and (h == z or h.endswith("." + z))


class DnssecWalkCollector(Collector):
    name = "dnssec_walk"
    tool = "dig"
    tier = 1
    requires = ("dnsx",)          # precisa dos NS observados para falar com o autoritativo
    entity_type = "domain"
    target_kind = "host"
    yield_expectation = "low"     # a maioria das zonas modernas NÃO é enumerável
    # A política da etapa que muda o que se mede: o teto de passos da corrente.
    policy_attrs = ("dnssec_walk_max_steps",)
    description = "DNSSEC: a zona é enumerável (NSEC walk) ou protegida (NSEC3/black lies)?"

    def __init__(self) -> None:
        self._status: dict[str, str] = {}     # zona -> status
        self._ns: dict[str, str] = {}         # zona -> NS usado
        self._nomeados: dict[str, list[str]] = {}
        self._truncados: dict[str, int] = {}
        self._motivos: dict[str, str] = {}
        self._indeterminadas: list[str] = []

    # ------------------------------------------------------------------ alvos

    def targets(self, ctx: CollectorContext) -> list[str]:
        if not ctx.cfg.dnssec_walk_enabled:
            return []
        return [canon_domain(d) for d in ctx.scope.domains if canon_domain(d)]

    def _ns_da_zona(self, ctx: CollectorContext, zona: str) -> str:
        """NS autoritativo observado pelo dnsx (``attribute='ns'``).

        O `dnsx` grava os registros do apex na entidade ``host:`` (é o rótulo que ele
        endereça), enquanto o fato do domínio fica em ``domain:``. Olhar só uma das duas
        deixava a etapa sem NS — e um passo que não mede não pode se calar.
        """
        chaves = (f"host:{zona}", f"domain:{zona}")
        nomes: list[str] = []
        for chave in chaves:
            linhas = ctx.store.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND entity_key = ? "
                "AND attribute = 'ns' ORDER BY value",
                (ctx.run_id, chave),
            ).fetchall()
            nomes += [canon_domain(str(r["value"])) for r in linhas]
        nomes = [n for n in nomes if n]
        if not nomes:
            # sem NS nesta rodada, cai para o da entidade em rodadas recentes
            for chave in chaves:
                linhas = ctx.store.conn.execute(
                    "SELECT value FROM run_observations WHERE entity_key = ? AND attribute = 'ns' "
                    "ORDER BY run_id DESC LIMIT 8",
                    (chave,),
                ).fetchall()
                nomes += [canon_domain(str(r["value"])) for r in linhas]
            nomes = [n for n in nomes if n]
        return nomes[0] if nomes else ""

    # ------------------------------------------------------------------ execução

    def run(self, ctx: CollectorContext) -> StepStats:  # noqa: D102 (ver docstring do módulo)
        stats = StepStats(step=self.name, tool=self.tool, tier=self.tier)
        zonas = self.targets(ctx)
        stats.inputs = len(zonas)
        if not zonas:
            stats.status = "skipped"
            stats.reason = "sem zona declarada no escopo"
            extra = list(self.extra_observations(ctx))
            if extra and not ctx.dry_run:
                stats.observations_new = ctx.store.observe_many(ctx.run_id, extra)
                ctx.conn.commit()
            return stats

        if ctx.dry_run:
            stats.status = "planned"
            stats.kept = len(zonas)
            stats.note(f"zonas a verificar: {', '.join(zonas)}")
            return stats

        for zona in zonas:
            self._uma_zona(ctx, zona, stats)
        stats.kept = len(zonas)
        if stats.status == "ok" and self._indeterminadas:
            stats.status = "done_with_errors"
            stats.reason = f"{len(self._indeterminadas)} zona(s) indeterminada(s) ou com coleta incompleta"
        self.resultado_status = stats.status
        extra = list(self.extra_observations(ctx))
        stats.observations_new += ctx.store.observe_many(ctx.run_id, extra)
        ctx.conn.commit()
        ctx.logger.info(
            "%s: %d zona(s) — %s",
            self.name,
            len(zonas),
            ", ".join(f"{z}={self._status.get(z, '?')}" for z in zonas),
        )
        return stats

    def _uma_zona(self, ctx: CollectorContext, zona: str, stats: StepStats) -> None:
        ns = self._ns_da_zona(ctx, zona)
        self._ns[zona] = ns
        if not ns:
            self._status[zona] = "indeterminado"
            self._motivos[zona] = "nenhum NS observado (dnsx não mediu a zona nesta rodada)"
            self._indeterminadas.append(zona)
            return

        # 1) a zona é assinada? (DNSKEY no apex, perguntado ao autoritativo)
        resultado = self._dig(ctx, zona, ns, zona, "DNSKEY", "dnskey")
        if resultado is None:
            self._status[zona] = "indeterminado"
            self._motivos[zona] = "dig falhou na consulta de DNSKEY"
            self._indeterminadas.append(zona)
            return
        if resultado.status != "ok":
            self._status[zona] = "indeterminado"
            self._motivos[zona] = f"DNSKEY: {resultado.error or resultado.status}"
            self._indeterminadas.append(zona)
            return
        stats.observations_new += self._observar(
            ctx, resultado.tool_run_id, [(self._zkey(zona), "domain", zona, "dnssec_dnskey_consulta", "sim")]
        )
        if not resultado.stdout_text().strip():
            self._status[zona] = "sem_dnssec"
            return

        # 2) prova de inexistência: nome aleatório sob a zona, perguntado AO AUTORITATIVO.
        #    `+norecurse` é essencial: recursivo esconde/reescreve o NSEC.
        rotulo = f"asm-nao-existe-{secrets.token_hex(4)}"
        resultado = self._dig(ctx, zona, ns, f"{rotulo}.{zona}", "NSEC", f"prova-{rotulo}")
        if resultado is None or resultado.status != "ok":
            self._status[zona] = "indeterminado"
            self._motivos[zona] = (
                f"NSEC: {(resultado.error or resultado.status) if resultado else 'dig falhou'}"
            )
            self._indeterminadas.append(zona)
            return
        status, dono, proximo = _classifica(resultado.stdout_text())
        if status == "sem_dnssec":
            # DNSKEY existe mas a prova não veio: autoritativo que não assina a resposta,
            # ou caminho que filtra DNSSEC. Não é "zona sem DNSSEC" — é indeterminado.
            self._status[zona] = "indeterminado"
            self._motivos[zona] = "DNSKEY presente, mas a prova NSEC/NSEC3 não veio"
            self._indeterminadas.append(zona)
            return
        self._status[zona] = status
        if status != "nsec":
            return

        # 3) NSEC real: a zona é enumerável — seguir a corrente a partir do DONO da prova
        self._anda(ctx, zona, ns, dono or proximo, stats)

    def _anda(
        self, ctx: CollectorContext, zona: str, ns: str, primeiro: str, stats: StepStats
    ) -> None:
        teto = int(ctx.cfg.dnssec_walk_max_steps)
        deadline = time.monotonic() + int(ctx.cfg.dnssec_walk_step_timeout_s)
        nomes: list[str] = []
        vistos: set[str] = set()
        atual = primeiro
        while atual and atual not in vistos:
            if not _dentro(atual, zona):
                break
            if (teto > 0 and len(vistos) >= teto) or time.monotonic() >= deadline:
                self._truncados[zona] = 1
                self._motivos[zona] = "limite de passos ou prazo da caminhada atingido"
                self._indeterminadas.append(zona)
                break
            vistos.add(atual)
            resultado = self._dig(ctx, zona, ns, atual, "NSEC", f"walk-{len(vistos)}")
            if resultado is None or resultado.status != "ok":
                self._truncados[zona] = 1
                self._motivos[zona] = "consulta NSEC falhou durante a caminhada"
                self._indeterminadas.append(zona)
                break
            status, _dono, proximo = _classifica(resultado.stdout_text())
            if status != "nsec":
                self._truncados[zona] = 1
                self._motivos[zona] = "cadeia NSEC não pôde ser continuada"
                self._indeterminadas.append(zona)
                break
            nome = canon_domain(atual)
            if nome and nome != zona:
                nomes.append(nome)
            seguinte = canon_domain(proximo) if proximo else ""
            if not seguinte or seguinte == zona or seguinte == canon_domain(primeiro):
                break                    # a corrente fechou (apex ou voltou ao início)
            atual = seguinte
        self._nomeados[zona] = sorted(set(nomes))

    def _dig(
        self,
        ctx: CollectorContext,
        zona: str,
        ns: str,
        consulta: str,
        tipo: str,
        rotulo: str,
    ) -> ToolRunResult | None:
        """Uma consulta ao autoritativo da zona. Devolve o resultado (com stdout/proveniência).

        `+norecurse` é obrigatório e é o coração da etapa: o recursivo ESCONDE/reescreve o
        NSEC (responde SOA), então a prova só existe se a pergunta for feita ao autoritativo.
        """
        sufixo = f"{rotulo}-{zona.replace('.', '_')}"[:60]
        input_path, digest, count = ctx.runner.write_input(
            f"dnssec-{sufixo}", [f"{consulta} {tipo}"]
        )
        argv = [
            ctx.runner.tool_path(self.tool),
            "+norecurse",
            f"@{ns.rstrip('.')}",
            consulta,
            tipo,
        ]
        if tipo == "DNSKEY":
            argv.append("+short")
        else:
            argv += ["+dnssec", "+noall", "+answer", "+authority"]
        try:
            return ctx.runner.run(
                step=self.name,
                tool=self.tool,
                argv=argv,
                tier=self.tier,
                targets=[zona],
                target_kind="host",
                timeout_s=int(ctx.cfg.dnssec_walk_timeout_s),
                input_path=input_path,
                input_sha256=digest,
                input_count=count,
            )
        except FileNotFoundError:
            return None

    def _observar(
        self, ctx: CollectorContext, tool_run_id: int | None, observacoes: list[Observation]
    ) -> int:
        if ctx.dry_run or not observacoes:
            return 0
        return ctx.store.observe_many(ctx.run_id, observacoes, tool_run_id=tool_run_id)

    @staticmethod
    def _zkey(zona: str) -> str:
        return f"domain:{zona}"

    # ------------------------------------------------------------------ contrato mínimo

    def argv(self, ctx: CollectorContext, input_path: Path) -> list[str]:
        return [ctx.runner.tool_path(self.tool), "+version"]

    def parse(
        self, ctx: CollectorContext, result: ToolRunResult, inputs: Sequence[str]
    ) -> Iterator[Observation]:
        return iter(())

    # ------------------------------------------------------------------ cobertura

    def extra_observations(self, ctx: CollectorContext) -> Iterator[Observation]:
        for zona in self.targets(ctx):
            yield (self._zkey(zona), "domain", zona, "dnssec_walk_max_steps", str(ctx.cfg.dnssec_walk_max_steps))
            yield (self._zkey(zona), "domain", zona, "dnssec_walk_step_timeout_s", str(ctx.cfg.dnssec_walk_step_timeout_s))
            status = self._status.get(zona)
            if not status:
                # a etapa não completou: NÃO se afirma o que não foi medido
                yield (self._zkey(zona), "domain", zona, "dnssec_status", "nao_medido")
                continue
            yield (self._zkey(zona), "domain", zona, "dnssec_status", status)
            if self._ns.get(zona):
                yield (self._zkey(zona), "domain", zona, "dnssec_ns", self._ns[zona])
            if self._motivos.get(zona):
                yield (self._zkey(zona), "domain", zona, "dnssec_motivo", self._motivos[zona])
            nomes = self._nomeados.get(zona)
            if nomes:
                yield (
                    self._zkey(zona),
                    "domain",
                    zona,
                    "dnssec_walk_names",
                    str(len(nomes)),
                )
                for nome in nomes:
                    yield (host_key(nome), "host", nome, "source", "dnssec_walk")
                    yield (host_key(nome), "host", nome, "parent_domain", zona)
            if self._truncados.get(zona):
                yield (self._zkey(zona), "domain", zona, "dnssec_walk_truncated", "sim")
