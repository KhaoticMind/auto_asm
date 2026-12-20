"""Coletor: DNS reverso (PTR) — nome para ativo só-IP, com verificação de ida e volta.

Por que existe: ativo que aparece SÓ pela varredura do espaço declarado não tem nome em lugar
nenhum (não veio de enumeração passiva, não tem CNAME, não está em certificado). O único
caminho é o PTR — a zona reversa de quem administra o endereço.

## As três decisões que definem este passo

**1. Tier 1, não 0.** O critério do projeto não é "o alvo recebe pacote?", é "é consulta direta
à superfície do alvo?" — o `dnsx` é tier 1 por isso, e PTR é a mesma classe. Consequência real:
tier ≥ 1 exige `authorization_ref` no escopo. Classificar isso como passivo abriria uma consulta
sobre o alvo em escopo **sem autorização** — exatamente o guardrail que existe para o caso.

**2. Modo, não passo novo** (`ptr_lookup_mode: observed | declared | off`), o mesmo padrão de
`endpoints`. Em `observed` (default) pergunta o reverso dos endereços que **já conhecemos**
(enriquecimento: centenas de consultas, linha de base intacta). Em `declared` pergunta de **todo
o espaço autorizado** — isso é DESCOBERTA: escala com o espaço (65 k num /16), é política
explícita, retomável por BLOCO (`ptr_lookup_block_done_v2`) e com janela de reuso. Optar por
descoberta muda a superfície medida; por isso o modo vai gravado na rodada e entra na régua do
audit (D59).

**3. PTR é AFIRMAÇÃO, não medição.** A zona reversa é administrada por quem detém o endereço —
pode ser o próprio alvo (o SOA diz quem: `hostmaster.<alvo>`), o provedor de nuvem, o ISP. E a
relação é **N:N** na prática: um nome cobre vários endereços (LB, anycast, pool, "nome de
papel") e vários endereços declaram o mesmo nome. Então:

* o nome é gravado sempre, com procedência (`ptr` + `ptr_zona_reversa` = quem administra a
  zona + `ptr_resolver` = quem respondeu);
* a **relação** IP↔nome só é afirmada com **ida e volta** (`ptr_veredito`): `confirmado` (o IP
  está no A/AAAA do nome), `aponta_outro_ip`, `sem_destino` (NXDOMAIN/NODATA) ou
  `fora_de_escopo` (nome de terceiro — não se consulta);
* **promoção a ativo é política explícita** (`ptr_lookup_promote`, default DESLIGADO até medir),
  e mesmo ligada exige nome dentro de domínio declarado **e** dupla prova;
* **nunca** deriva alvo de varredura de porta (a varredura é por CIDR declarado).

E o instrumento de medição da fonte, em modo observação: quantos nomes ela propõe, quantos são
novos, quantos são novos em escopo, quantos confirmam, quantos estão mortos — e quantas consultas
custou cada nome novo. Zero hipótese: é o mesmo critério com que medimos `-all` do subfinder e o
filtro de header do whatweb antes de adotar.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Iterator, Sequence

from ..keys import canon_domain, canon_host, canon_ip, host_key, ip_key
from ..runner import ToolRunResult
from ..store import Observation
from .base import Collector, CollectorContext

MODOS = ("observed", "declared", "off")
# marcadores de nome "de dentro" aparecendo no DNS reverso público
MARCADORES_INTERNOS = (
    "internal", "intranet", "interno", "interna", "corp", "local", "lan", "dmz",
    "homolog", "hmg", "teste", "test", "dev", "hom", "qa", "staging", "backup",
)


class PtrLookupCollector(Collector):
    name = "ptr_lookup"
    tool = "dnsx"
    tier = 1                    # consulta DNS direta à superfície do alvo (como o dnsx)
    target_kind = "ip"
    yield_expectation = "low"   # a maioria dos endereços não publica reverso
    policy_attrs = (
        "ptr_lookup_mode",
        "ptr_lookup_verifica",
        "ptr_lookup_promove",
        "ptr_lookup_block_prefix",
    )
    # a observação usa nome em pt-BR; o campo de config é o do operador
    policy_fields = {
        "ptr_lookup_verifica": "ptr_lookup_verify",
        "ptr_lookup_promove": "ptr_lookup_promote",
    }
    description = "DNS reverso: nome de ativo só-IP, com verificação de ida e volta"

    def __init__(self) -> None:
        self._modo = "off"
        self._alvos = 0
        self._fora = 0
        self._propostos: set[str] = set()
        self._pares: dict[tuple[str, str], str] = {}      # (ip, nome) -> ip que afirmou
        self._vereditos: dict[str, str] = {}              # nome -> veredito
        self._resolvidos: dict[str, tuple[list[str], list[str], list[str]]] = {}
        self._zonas: dict[str, str] = {}                  # zona -> soa
        self._promovidos = 0
        self._blocos: list[str] = []
        self._blocos_pulados = 0
        self._blocos_feitos = 0
        self._truncados = 0
        self._verificacao_truncada = 0
        self._consultas = 0
        self._conhecidos_antes: set[str] = set()

    # ------------------------------------------------------------------ alvos

    def _modo_ativo(self, ctx: CollectorContext) -> str:
        if not ctx.cfg.ptr_lookup_enabled:
            return "off"
        modo = str(ctx.cfg.ptr_lookup_mode or "").strip().lower()
        return modo if modo in MODOS else "off"

    def targets(self, ctx: CollectorContext) -> list[str]:
        self._modo = self._modo_ativo(ctx)
        if self._modo == "off":
            return []
        resolvers, source = ctx.cfg.effective_resolvers()
        if not resolvers and not ctx.cfg.allow_public_dns_resolvers:
            ctx.logger.warning(
                "ptr_lookup: nenhum resolver DNS configurado e --allow-public-resolvers não foi usado; "
                "passo pulado para evitar vazamento de consulta para resolvers públicos"
            )
            return []
        # nomes já conhecidos ANTES deste passo: é contra esse conjunto que se mede novidade
        self._conhecidos_antes = {
            str(row["label"]).lower()
            for row in ctx.store.conn.execute(
                "SELECT label FROM entities WHERE entity_type = 'host'"
            )
        }
        if self._modo == "observed":
            return self._alvos_observados(ctx)
        return self._alvos_declarados(ctx)

    def _ips_das_rodadas(self, ctx: CollectorContext) -> list[str]:
        """IPs que JÁ conhecemos: a rodada atual + janela de rodadas recentes.

        Rodada que roda só parte do pipeline (`--only nmap_sweep`) não tem medição de DNS, então
        olhar só a rodada atual deixaria o enriquecimento vazio justamente nas rodadas parciais —
        e rodar parte do pipeline é a regra, não a exceção.
        """
        linhas = ctx.store.conn.execute(
            "SELECT DISTINCT value FROM run_observations WHERE attribute IN ('a', 'aaaa', 'ip') "
            "AND (run_id = ? OR run_id IN ("
            "  SELECT id FROM runs WHERE status NOT IN ('planned', 'failed') "
            "  ORDER BY id DESC LIMIT ?))",
            (ctx.run_id, int(ctx.cfg.ptr_lookup_observed_runs)),
        )
        dentro, fora = [], []
        for row in linhas:
            try:
                ip = canon_ip(str(row["value"]))
            except ValueError:
                continue
            if ":" in ip:                       # IPv6 (ip6.arpa) fica fora deste passo
                continue
            (dentro if ctx.scope.ip_in_scope(ip) else fora).append(ip)
        self._fora = len(set(fora))
        return sorted(set(dentro))

    def _alvos_observados(self, ctx: CollectorContext) -> list[str]:
        alvos = self._ips_das_rodadas(ctx)
        # carry-over (D88, Entrega 2): IPs que já tiveram reverso e saíram da
        # janela de rodadas recentes voltam para a consulta — re-medir, não
        # copiar o reverso antigo. A marca é escrita por `seed_ips` antes
        # deste passo; o filtro de escopo é o mesmo (CIDR explícito).
        extra = []
        for (key,) in ctx.store.conn.execute(
            "SELECT DISTINCT entity_key FROM run_observations "
            "WHERE run_id = ? AND attribute = 'source' AND value LIKE 'carryover:%' "
            "AND entity_key LIKE 'ip:%'", (ctx.run_id,),
        ):
            try:
                ip = canon_ip(key.split(":", 1)[1])
            except (ValueError, IndexError):
                continue
            if ":" not in ip and ctx.scope.ip_in_scope(ip) and ip not in alvos:
                extra.append(ip)
        if extra:
            ctx.logger.info(
                "%s: %d IP(s) de carry-over entram na consulta de reverso",
                self.name, len(extra))
        alvos = sorted(set(alvos) | set(extra))
        self._alvos = len(alvos)
        return alvos

    def _alvos_declarados(self, ctx: CollectorContext) -> list[str]:
        """DESCOBERTA: todo o espaço autorizado, em blocos retomáveis (como a varredura de porta)."""
        prefixo = max(8, min(30, int(ctx.cfg.ptr_lookup_block_prefix)))
        blocos, ignorados = ctx.scope.declared_blocks(
            block_prefix=prefixo, max_addresses=int(ctx.cfg.ptr_lookup_max_addresses)
        )
        self._ignorados = list(ignorados)
        feitos = self._blocos_ja_feitos(ctx)
        pendentes = [(cidr, addrs) for cidr, addrs in blocos if cidr not in feitos]
        self._blocos = [cidr for cidr, _a in pendentes]
        teto = int(ctx.cfg.ptr_lookup_max_blocks)
        if teto > 0 and len(pendentes) > teto:
            self._truncados = len(pendentes) - teto
            pendentes = pendentes[:teto]
            self._blocos = [cidr for cidr, _a in pendentes]
        alvos = [ip for _cidr, addrs in pendentes for ip in addrs]
        self._alvos = len(alvos)
        return alvos

    def _blocos_ja_feitos(self, ctx: CollectorContext) -> set[str]:
        """Retomada nesta rodada + janela de reuso **da mesma política** (D80).

        `declared` e `observed` medem coisas diferentes (espaço inteiro x o que já
        conhecemos), e verificar a ida e volta muda o custo e o significado do veredito:
        bloco coberto sob outro desenho não conta como coberto.
        """
        feitos = self.reuse_markers(
            ctx, "ptr_lookup_block_done_v2", int(ctx.cfg.ptr_lookup_block_reuse_days),
            same_scope=True, same_vantage=True
        )
        self._blocos_pulados = len(feitos)
        return feitos

    # ------------------------------------------------------------------ execução

    def run(self, ctx: CollectorContext):  # noqa: ANN201 (docstring do módulo explica)
        from .base import StepStats

        stats = StepStats(step=self.name, tool=self.tool, tier=self.tier)
        alvos = self.targets(ctx)
        stats.inputs = len(alvos)
        if not alvos:
            stats.status = "skipped"
            stats.reason = (
                "nenhum endereço para consultar reverso "
                f"(modo={self._modo}, {self._blocos_pulados} bloco(s) já coberto(s))"
            )
            stats.observations_new = ctx.store.observe_many(
                ctx.run_id, list(self.extra_observations(ctx))
            )
            ctx.conn.commit()
            return stats
        if ctx.dry_run:
            stats.status = "planned"
            stats.kept = len(alvos)
            stats.note(f"modo {self._modo}: {len(alvos)} endereço(s)")
            return stats

        input_path, digest, count = ctx.runner.write_input(self.name, alvos)
        fase1 = ctx.runner.run(
            step=self.name,
            tool=self.tool,
            argv=self.argv(ctx, input_path),
            tier=self.tier,
            targets=alvos,
            target_kind="ip",
            timeout_s=self.timeout_s(ctx),
            input_path=input_path,
            input_sha256=digest,
            input_count=count,
        )
        stats.tool_run_id = fase1.tool_run_id
        stats.kept = len(alvos)
        self._consultas = len(alvos)
        observacoes = list(self.parse(ctx, fase1, alvos))
        if fase1.status != "ok":
            stats.status = fase1.status
            stats.reason = fase1.error or "falha na consulta de reverso"
        # fase 2 e 3 só fazem sentido com o reverso já lido
        observacoes += list(self._verificar(ctx))
        observacoes += list(self._procedencia_da_zona(ctx, alvos))
        observacoes += list(self._promover(ctx))
        # marcadores de bloco (modo declared): só com a etapa COMPLETA (D46)
        self.resultado_status = stats.status
        if self._modo == "declared" and fase1.status == "ok":
            for cidr in self._blocos:
                observacoes.append(
                    (f"ipnet:{cidr}", "ip_network", cidr, "ptr_lookup_block_done_v2", cidr)
                )
                self._blocos_feitos += 1
        observacoes += list(self.extra_observations(ctx))
        stats.observations_new = ctx.store.observe_many(ctx.run_id, observacoes)
        ctx.conn.commit()
        ctx.logger.info(
            "%s: modo %s, %d endereço(s) → %d nome(s), %d confirmado(s), %d promovido(s)",
            self.name,
            self._modo,
            self._consultas,
            len(self._propostos),
            sum(1 for v in self._vereditos.values() if v == "confirmado"),
            self._promovidos,
        )
        return stats

    def argv(self, ctx: CollectorContext, input_path: Path) -> list[str]:
        cfg = ctx.cfg
        argv = [
            ctx.runner.tool_path(self.tool),
            "-l",
            str(input_path),
            "-ptr",              # só funciona com IP na entrada (medido: hostname devolve nada)
            "-json",
            "-silent",
            "-nc",
            "-duc",
            "-t",
            str(int(cfg.ptr_lookup_threads)),
        ]
        if int(cfg.ptr_lookup_rate_limit) > 0:
            argv += ["-rl", str(int(cfg.ptr_lookup_rate_limit))]
        resolvers, _origem = cfg.effective_resolvers()
        if resolvers:
            argv += ["-r", ",".join(resolvers)]
        return argv

    def timeout_s(self, ctx: CollectorContext) -> int:
        return min(ctx.cfg.tool_timeout_s, int(ctx.cfg.ptr_lookup_step_timeout_s))

    # ------------------------------------------------------------------ fase 1: o reverso

    def parse(
        self, ctx: CollectorContext, result: ToolRunResult, inputs: Sequence[str]
    ) -> Iterator[Observation]:
        for obj in result.json_lines():
            ip_bruto = str(obj.get("host") or "")
            nomes = [
                canon_host(str(n).strip().rstrip("."))
                for n in (obj.get("ptr") or [])
                if str(n).strip()
            ]
            if not ip_bruto or not nomes:
                continue
            try:
                ip = canon_ip(ip_bruto)
            except ValueError:
                continue
            if not ctx.scope.ip_in_scope(ip):
                continue
            chave = ip_key(ip)
            for nome in sorted(set(nomes)):
                if not nome:
                    continue
                self._propostos.add(nome)
                self._pares[(ip, nome)] = ip
                yield (chave, "ip", ip, "ptr", nome[:255])
                raiz = ctx.scope.root_domain(nome)
                if raiz:
                    yield (chave, "ip", ip, "ptr_in_scope_domain", raiz)
                if any(m in nome.lower().split(".")[0] for m in MARCADORES_INTERNOS):
                    yield (chave, "ip", ip, "flag", "ptr_nome_interno")

    # ------------------------------------------------------------------ fase 2: ida e volta

    def _verificar(self, ctx: CollectorContext) -> Iterator[Observation]:
        """O dono do IP afirmou o nome; o direto confirma? Sem isto, a RELAÇÃO é fé."""
        if not self._pares or not ctx.cfg.ptr_lookup_verify:
            return
        em_escopo = sorted({nome for (_ip, nome) in self._pares if ctx.scope.domain_in_scope(nome)})
        for (ip, nome) in list(self._pares):
            if nome not in em_escopo:
                self._vereditos[nome] = "fora_de_escopo"

        limite = int(ctx.cfg.ptr_lookup_verify_max)
        if limite > 0 and len(em_escopo) > limite:
            self._verificacao_truncada = len(em_escopo) - limite
            em_escopo = em_escopo[:limite]

        if em_escopo:
            input_path, digest, count = ctx.runner.write_input(f"{self.name}-verify", em_escopo)
            argv = [
                ctx.runner.tool_path(self.tool),
                "-l",
                str(input_path),
                "-a",
                "-aaaa",
                "-cname",
                "-json",
                "-silent",
                "-nc",
                "-duc",
                "-t",
                str(int(ctx.cfg.ptr_lookup_threads)),
            ]
            resolvers, _origem = ctx.cfg.effective_resolvers()
            if resolvers:
                argv += ["-r", ",".join(resolvers)]
            resultado = ctx.runner.run(
                step=f"{self.name}_verificar",
                tool=self.tool,
                argv=argv,
                tier=self.tier,
                targets=em_escopo,
                target_kind="host",
                timeout_s=self.timeout_s(ctx),
                input_path=input_path,
                input_sha256=digest,
                input_count=count,
            )
            for obj in resultado.json_lines():
                nome = canon_host(str(obj.get("host") or ""))
                if not nome:
                    continue
                enderecos = [str(v) for v in (obj.get("a") or []) + (obj.get("aaaa") or [])]
                cnames = [canon_host(str(v)) for v in (obj.get("cname") or [])]
                self._resolvidos[nome] = (enderecos, [str(v) for v in (obj.get("aaaa") or [])], cnames)
            for nome in em_escopo:
                resolvido = nome in self._resolvidos
                if not resolvido:
                    self._vereditos[nome] = "sem_destino"
                    continue
                enderecos = self._resolvidos[nome][0]
                donos = {ip for (ip, n) in self._pares if n == nome}
                self._vereditos[nome] = (
                    "confirmado" if donos & set(enderecos) else "aponta_outro_ip"
                )

        for (ip, nome) in sorted(self._pares):
            veredito = self._vereditos.get(nome, "fora_de_escopo")
            yield (ip_key(ip), "ip", ip, "ptr_veredito", f"{veredito}:{nome}")

    # ------------------------------------------------------------------ fase 3: de quem é a zona

    def _procedencia_da_zona(
        self, ctx: CollectorContext, alvos: Sequence[str]
    ) -> Iterator[Observation]:
        """O peso da afirmação depende de QUEM administra a zona reversa: o SOA diz."""
        zonas: set[str] = set()
        for ip in alvos:
            partes = str(ip).split(".")
            if len(partes) == 4:
                zonas.add(f"{partes[2]}.{partes[1]}.{partes[0]}.in-addr.arpa")
        if not zonas:
            return
        input_path, digest, count = ctx.runner.write_input(f"{self.name}-soa", sorted(zonas))
        argv = [
            ctx.runner.tool_path(self.tool),
            "-l",
            str(input_path),
            "-soa",
            "-json",
            "-silent",
            "-nc",
            "-duc",
            "-t",
            str(min(20, int(ctx.cfg.ptr_lookup_threads))),
        ]
        resolvers, _origem = ctx.cfg.effective_resolvers()
        if resolvers:
            argv += ["-r", ",".join(resolvers)]
        resultado = ctx.runner.run(
            step=f"{self.name}_soa",
            tool=self.tool,
            argv=argv,
            tier=self.tier,
            targets=sorted(zonas),
            target_kind="host",
            # `allow_targets`: a zona reversa NÃO é alvo de coleta — é nome de infraestrutura
            # cuja única função aqui é dizer QUEM administra a zona (procedência da afirmação).
            # Mesmo caso dos nomes de controle do gate de DNS.
            allow_targets=sorted(zonas),
            timeout_s=self.timeout_s(ctx),
            input_path=input_path,
            input_sha256=digest,
            input_count=count,
        )
        for obj in resultado.json_lines():
            zona = str(obj.get("host") or "").strip().lower()
            servidor = next((str(s) for s in (obj.get("soa") or []) if str(s).strip()), "")
            if not zona or not servidor:
                continue
            self._zonas[zona] = servidor
            yield (
                f"domain:zona-reversa",
                "domain",
                zona,
                "ptr_zona_reversa",
                f"{zona}={servidor}",
            )
        for ip in alvos[:1]:      # âncora: a procedência também serve para auditoria por IP
            for zona, servidor in sorted(self._zonas.items()):
                yield (ip_key(ip), "ip", ip, "ptr_zona_reversa", f"{zona}={servidor}")

    # ------------------------------------------------------------------ fase 4: promoção (política)

    def _promover(self, ctx: CollectorContext) -> Iterator[Observation]:
        """Promoção é POLÍTICA: nome em domínio declarado **e** dupla prova. Default desligado."""
        if not ctx.cfg.ptr_lookup_promote or not self._pares:
            return
        limite = int(ctx.cfg.ptr_lookup_promote_max)
        candidatos = sorted(
            {
                nome
                for (_ip, nome) in self._pares
                if self._vereditos.get(nome) == "confirmado"
                and ctx.scope.domain_in_scope(nome)
            }
        )
        if limite > 0:
            candidatos = candidatos[:limite]
        for nome in candidatos:
            donos = sorted({ip for (ip, n) in self._pares if n == nome})
            enderecos, v6, cnames = self._resolvidos.get(nome, ([], [], []))
            chave = host_key(nome)
            yield (chave, "host", nome, "source", "ptr")
            raiz = ctx.scope.root_domain(nome)
            if raiz:
                yield (chave, "host", nome, "parent_domain", raiz)
            for endereco in enderecos:
                atributo = "aaaa" if ":" in endereco else "a"
                yield (chave, "host", nome, atributo, endereco)
            for cname in cnames:
                yield (chave, "host", nome, "cname", cname)
            for ip in donos:
                yield (ip_key(ip), "ip", ip, "ptr_promovido", nome)
            self._promovidos += 1

    # ------------------------------------------------------------------ cobertura e instrumento

    def extra_observations(self, ctx: CollectorContext) -> Iterator[Observation]:
        escopo, entity_type, domain = ctx.scope.measurement_anchor()
        yield (escopo, entity_type, domain, "ptr_lookup_mode", self._modo)
        yield (
            escopo, entity_type, domain, "ptr_lookup_verifica",
            "true" if ctx.cfg.ptr_lookup_verify else "false",
        )
        yield (
            escopo, entity_type, domain, "ptr_lookup_promove",
            "true" if ctx.cfg.ptr_lookup_promote else "false",
        )
        if self._modo == "declared":
            yield (
                escopo, entity_type, domain, "ptr_lookup_block_prefix",
                str(int(ctx.cfg.ptr_lookup_block_prefix)),
            )
            yield (escopo, entity_type, domain, "ptr_lookup_blocos", str(len(self._blocos)))
            if self._blocos_pulados:
                yield (
                    escopo, entity_type, domain, "ptr_lookup_blocos_reusados",
                    str(self._blocos_pulados),
                )
            for faixa, motivo in getattr(self, "_ignorados", []):
                yield (
                    escopo, entity_type, domain, "ptr_lookup_faixa_pulada",
                    f"{faixa}: {motivo}",
                )
        yield (escopo, entity_type, domain, "ptr_targets", str(self._alvos))
        yield (escopo, entity_type, domain, "ptr_consultas", str(self._consultas))
        if self._fora:
            yield (escopo, entity_type, domain, "ptr_out_of_scope", str(self._fora))

        # INSTRUMENTO da fonte: novidade, escopo, prova e ruído — medir antes de adotar
        novos = {n for n in self._propostos if n.lower() not in self._conhecidos_antes}
        novos_escopo = {n for n in novos if ctx.scope.domain_in_scope(n)}
        confirmados = {n for n, v in self._vereditos.items() if v == "confirmado"}
        mortos = {n for n, v in self._vereditos.items() if v == "sem_destino"}
        fora = {n for n, v in self._vereditos.items() if v == "fora_de_escopo"}
        if self._propostos:
            yield (escopo, entity_type, domain, "ptr_nomes_propostos", str(len(self._propostos)))
            yield (escopo, entity_type, domain, "ptr_nomes_novos", str(len(novos)))
            yield (escopo, entity_type, domain, "ptr_nomes_novos_em_escopo", str(len(novos_escopo)))
            yield (escopo, entity_type, domain, "ptr_nomes_confirmados", str(len(confirmados)))
            if mortos:
                yield (escopo, entity_type, domain, "ptr_nomes_sem_destino", str(len(mortos)))
            if fora:
                yield (escopo, entity_type, domain, "ptr_nomes_fora_de_escopo", str(len(fora)))
            uteis = len(novos_escopo & confirmados)
            yield (escopo, entity_type, domain, "ptr_nomes_novos_uteis", str(uteis))
            if self._consultas:
                yield (
                    escopo, entity_type, domain, "ptr_consultas_por_nome_novo",
                    f"{(self._consultas / uteis):.1f}" if uteis else "n/a (nenhum nome novo útil)",
                )
        if self._promovidos:
            yield (escopo, entity_type, domain, "ptr_promovidos", str(self._promovidos))
        if self._verificacao_truncada:
            yield (
                escopo, entity_type, domain, "ptr_verificacao_truncada",
                str(self._verificacao_truncada),
            )
        if self._truncados:
            yield (escopo, entity_type, domain, "ptr_blocos_truncados", str(self._truncados))
        if self._zonas:
            for zona, servidor in sorted(self._zonas.items()):
                yield (escopo, entity_type, domain, "ptr_zona_reversa", f"{zona}={servidor}")
