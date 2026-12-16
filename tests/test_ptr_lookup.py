"""PTR: nome para ativo só-IP — com verificação de ida e volta, modos e política de promoção.

Três princípios que os testes travam:
1. **tier 1** (não 0): é consulta DNS direta à superfície do alvo, como o `dnsx` — e tier ≥ 1
   exige `authorization_ref`. Como passivo, rodaria em escopo sem autorização.
2. **a relação IP↔nome não é fé**: o dono do IP afirmou; o direto confirma (ou não). Sem isso,
   PTR obsoleto vira identidade falsa (e a relação é N:N na prática).
3. **promoção é política explícita**: nome em domínio declarado E dupla prova, e a rodada
   registra se promoveu.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from asm.collectors.ptr_lookup import PtrLookupCollector
from asm.pipeline import run_scan
from tests.helpers import Sandbox, run_fixtures_v1

CIDR = {"range": "52.10.20.0/26", "authorized_by": "ROE-TESTE-001"}


class PtrLookupTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def _fixtures(self, ptr: dict[str, str] = None, resolver: dict[str, dict] = None,
                  soa: dict[str, str] = None) -> None:
        """`ptr` = ip→nome no reverso; `resolver` = nome→{a:[...]} no direto; `soa` = zona→servidor."""
        (self.sb.fixture_dir / "ptr.tsv").write_text(
            "".join(f"{ip}\t{nome}\n" for ip, nome in (ptr or {}).items()), encoding="utf-8"
        )
        (self.sb.fixture_dir / "soa.tsv").write_text(
            "".join(f"{z}\t{s}\n" for z, s in (soa or {}).items()), encoding="utf-8"
        )
        linhas = []
        for nome, dados in (resolver or {}).items():
            linhas.append(f"{nome}\t{json.dumps(dados)}")
        (self.sb.fixture_dir / "direto.tsv").write_text("\n".join(linhas) + "\n", encoding="utf-8")

    def _scan(self, **cfg):
        cfg.setdefault("ptr_lookup_enabled", True)
        self.cfg = self.sb.write_config(**cfg)
        subs, dns = run_fixtures_v1()
        # o direto inclui as fixtures do DNS + o que o teste declarar para a verificação
        direto = {h: rec for h, rec in dns.items()}
        extra = self.sb.fixture_dir / "direto.tsv"
        if extra.exists():
            for linha in extra.read_text(encoding="utf-8").splitlines():
                if linha.strip():
                    host, _, blob = linha.partition("\t")
                    direto[host] = json.loads(blob)
        self.sb.write_fixtures(subs, direto)
        self.sb.write_web_fixtures({}, {})
        scope = self.sb.scope("exemplo", tier_max=2, cidrs=[CIDR])
        self.scope = scope
        return run_scan(self.cfg, scope, self.store)

    def _ip(self, run_id: int, ip: str, attribute: str) -> set[str]:
        return {
            r["value"]
            for r in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND entity_key = ? "
                "AND attribute = ?",
                (run_id, f"ip:{ip}", attribute),
            )
        }

    def _dominio(self, run_id: int, attribute: str) -> set[str]:
        return {
            r["value"]
            for r in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND attribute = ? "
                "AND entity_key LIKE 'domain:%'",
                (run_id, attribute),
            )
        }

    # ------------------------------------------------------------------ tier e fatos básicos

    def test_tier_1_consulta_dns_direta_nao_passivo(self) -> None:
        """Como passivo (tier 0) rodaria em escopo sem autorização — o guardrail que existe."""
        self.assertEqual(PtrLookupCollector.tier, 1)

    def test_reverso_vira_fato_do_ip_com_resolver(self) -> None:
        self._fixtures(ptr={"52.10.20.30": "srv.example.com"},
                       resolver={"srv.example.com": {"a": ["52.10.20.30"]}})
        summary = self._scan()
        self.assertEqual(self._ip(summary.run_id, "52.10.20.30", "ptr"), {"srv.example.com"})
        self.assertEqual(self._dominio(summary.run_id, "ptr_lookup_mode"), {"observed"})
        self.assertEqual(
            self._dominio(summary.run_id, "ptr_lookup_verifica"), {"true"}
        )

    def test_nome_com_cara_de_interno_recebe_flag(self) -> None:
        self._fixtures(ptr={"52.10.20.30": "srv-backup-intranet.example.com",
                            "52.10.20.31": "www.example.com"},
                       resolver={"srv-backup-intranet.example.com": {"a": ["52.10.20.30"]},
                                 "www.example.com": {"a": ["52.10.20.31"]}})
        summary = self._scan()
        self.assertIn("ptr_nome_interno", self._ip(summary.run_id, "52.10.20.30", "flag"))
        self.assertEqual(self._ip(summary.run_id, "52.10.20.31", "flag"), set())

    # ------------------------------------------------------------------ ida e volta (veredito)

    def test_ida_e_volta_confirmada(self) -> None:
        self._fixtures(ptr={"52.10.20.30": "srv.example.com"},
                       resolver={"srv.example.com": {"a": ["52.10.20.30", "52.10.20.31"]}})
        summary = self._scan()
        self.assertEqual(
            self._ip(summary.run_id, "52.10.20.30", "ptr_veredito"),
            {"confirmado:srv.example.com"},
        )
        self.assertEqual(self._dominio(summary.run_id, "ptr_nomes_confirmados"), {"1"})

    def test_nome_que_aponta_para_outro_ip_nao_confirma_a_relacao(self) -> None:
        """Relação N:N: o nome existe, mas não é daquele endereço → não se afirma identidade."""
        self._fixtures(ptr={"52.10.20.30": "inet-pool.example.com"},
                       resolver={"inet-pool.example.com": {"a": ["52.10.20.33"]}})
        summary = self._scan()
        self.assertEqual(
            self._ip(summary.run_id, "52.10.20.30", "ptr_veredito"),
            {"aponta_outro_ip:inet-pool.example.com"},
        )

    def test_nome_morto_no_reverso_e_registrado_como_sem_destino(self) -> None:
        self._fixtures(ptr={"52.10.20.30": "sumiu.example.com"})     # não resolve no direto
        summary = self._scan()
        self.assertEqual(
            self._ip(summary.run_id, "52.10.20.30", "ptr_veredito"),
            {"sem_destino:sumiu.example.com"},
        )
        self.assertEqual(self._dominio(summary.run_id, "ptr_nomes_sem_destino"), {"1"})

    def test_nome_de_terceiro_nao_e_consultado(self) -> None:
        self._fixtures(ptr={"52.10.20.30": "ec2-1-2-3-4.compute.amazonaws.com"})
        summary = self._scan()
        self.assertEqual(
            self._ip(summary.run_id, "52.10.20.30", "ptr_veredito"),
            {"fora_de_escopo:ec2-1-2-3-4.compute.amazonaws.com"},
        )
        # e o direto não foi consultado para nome de terceiro
        entradas = list(Path(summary.run_dir).glob("*ptr_lookup-verify*.in"))
        if entradas:
            self.assertNotIn("amazonaws", entradas[0].read_text())

    # ------------------------------------------------------------------ procedência da zona

    def test_zona_reversa_fica_registrada_com_soa(self) -> None:
        self._fixtures(ptr={"52.10.20.30": "srv.example.com"},
                       resolver={"srv.example.com": {"a": ["52.10.20.30"]}},
                       soa={"20.10.52.in-addr.arpa": "ns1.exemplo.net"})
        summary = self._scan()
        zonas = self._dominio(summary.run_id, "ptr_zona_reversa")
        self.assertIn("20.10.52.in-addr.arpa=ns1.exemplo.net", zonas)

    # ------------------------------------------------------------------ promoção (política)

    def test_promocao_desligada_nao_cria_ativo(self) -> None:
        self._fixtures(ptr={"52.10.20.30": "novo.example.com"},
                       resolver={"novo.example.com": {"a": ["52.10.20.30"]}})
        summary = self._scan()      # promote default = False
        self.assertEqual(self._dominio(summary.run_id, "ptr_lookup_promove"), {"false"})
        hosts = {
            r["label"]
            for r in self.conn.execute(
                "SELECT label FROM entities WHERE entity_type = 'host' AND label LIKE '%novo.example.com%'"
            )
        }
        self.assertEqual(hosts, set(), "promoção desligada não pode criar ativo")

    def test_promocao_ligada_cria_ativo_so_com_dupla_prova(self) -> None:
        self._fixtures(ptr={"52.10.20.30": "novo.example.com",
                            "52.10.20.31": "velho.example.com"},
                       resolver={"novo.example.com": {"a": ["52.10.20.30"]},
                                 "velho.example.com": {"a": ["52.10.20.33"]}})
        summary = self._scan(ptr_lookup_promote=True)
        self.assertEqual(self._dominio(summary.run_id, "ptr_lookup_promove"), {"true"})
        self.assertEqual(self._dominio(summary.run_id, "ptr_promovidos"), {"1"})
        # o confirmado entra como ativo, com procedência e endereço (resolvido na mesma rodada)
        attrs = {
            r["attribute"]: r["value"]
            for r in self.conn.execute(
                "SELECT attribute, value FROM run_observations WHERE run_id = ? "
                "AND entity_key = 'host:novo.example.com'",
                (summary.run_id,),
            )
        }
        self.assertEqual(attrs.get("source"), "ptr")
        self.assertEqual(attrs.get("a"), "52.10.20.30")
        # o que aponta para outro IP NÃO vira ativo
        outros = {
            r["label"]
            for r in self.conn.execute(
                "SELECT label FROM entities WHERE entity_type = 'host' AND label LIKE '%velho.example.com%'"
            )
        }
        self.assertEqual(outros, set())

    # ------------------------------------------------------------------ instrumento da fonte

    def test_instrumento_conta_novidade_escopo_e_utilidade(self) -> None:
        self._fixtures(ptr={"52.10.20.30": "novo.example.com",
                            "52.10.20.31": "www.example.com",
                            "52.10.20.32": "x.terceiro.net"},
                       resolver={"novo.example.com": {"a": ["52.10.20.30"]},
                                 "www.example.com": {"a": ["52.10.20.31"]}})
        summary = self._scan()
        self.assertTrue(self._dominio(summary.run_id, "ptr_nomes_propostos"))
        # 3 propostos; novidade medida contra os hosts já conhecidos (www já existia)
        self.assertEqual(self._dominio(summary.run_id, "ptr_nomes_novos"), {"2"})
        self.assertEqual(self._dominio(summary.run_id, "ptr_nomes_novos_em_escopo"), {"1"})
        self.assertEqual(self._dominio(summary.run_id, "ptr_nomes_novos_uteis"), {"1"})
        self.assertTrue(self._dominio(summary.run_id, "ptr_consultas_por_nome_novo"))
        self.assertEqual(self._dominio(summary.run_id, "ptr_nomes_fora_de_escopo"), {"1"})

    # ------------------------------------------------------------------ modos

    def test_modo_off_nao_roda(self) -> None:
        self._fixtures()
        summary = self._scan(ptr_lookup_enabled=False)
        passos = [r["step"] for r in self.store.tool_runs_for(summary.run_id)]
        self.assertNotIn("ptr_lookup", passos)

    def test_modo_declared_pergunta_o_espaco_e_marca_blocos(self) -> None:
        """DESCOBERTA: escala com o espaço, retomável por bloco, com janela de reuso."""
        self._fixtures(ptr={"52.10.20.30": "srv.example.com"},
                       resolver={"srv.example.com": {"a": ["52.10.20.30"]}})
        summary = self._scan(ptr_lookup_mode="declared")
        self.assertEqual(self._dominio(summary.run_id, "ptr_lookup_mode"), {"declared"})
        # /26 com bloco /24: o bloco cobre a faixa declarada (declared_blocks usa o prefixo maior)
        blocos = {
            r["value"]
            for r in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? "
                "AND attribute = 'ptr_lookup_block_done_v2'",
                (summary.run_id,),
            )
        }
        self.assertTrue(blocos)
        # segunda rodada: bloco já coberto não é re-consultado (janela de reuso)
        segunda = self._scan(ptr_lookup_mode="declared")
        self.assertEqual(self._dominio(segunda.run_id, "ptr_lookup_blocos_reusados"), {"1"})
        self.assertEqual(
            self._dominio(segunda.run_id, "ptr_lookup_block_done_v2"), set()
        )

    def test_argv_usa_ptr_e_resolver_do_sistema(self) -> None:
        self._fixtures(ptr={"52.10.20.30": "srv.example.com"},
                       resolver={"srv.example.com": {"a": ["52.10.20.30"]}})
        summary = self._scan()
        argv = json.loads(
            next(
                r["argv_json"]
                for r in self.store.tool_runs_for(summary.run_id)
                if r["step"] == "ptr_lookup"
            )
        )
        self.assertIn("-ptr", argv)
        self.assertIn("-r", argv)          # resolver explícito, nunca público em silêncio
        entrada = Path(argv[argv.index("-l") + 1]).read_text()
        self.assertIn("52.10.20", entrada)


if __name__ == "__main__":
    unittest.main()
