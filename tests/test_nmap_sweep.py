"""Varredura por BLOCO: pequena o bastante para limitar a perda, grande o bastante para valer.

Medido (2026-10-13, mesmo /27, mesma lista de 217 portas): o nmap agressivo achou MENOS portas
abertas que o conservador (5 com `--min-parallelism 200 --max-retries 1` contra 15 com 50/3), e o
`connect` direto provou que duas das "filtered" estavam abertas. Daí: `-T3`, retries 3,
paralelismo baixo, e `filtered` = INDETERMINADO (nunca "fechado").
"""

from __future__ import annotations

import json
import sqlite3
import unittest
from unittest.mock import patch
from pathlib import Path

from asm.pipeline import run_scan
from tests.helpers import Sandbox, run_fixtures_v1

CIDR = {"range": "52.10.20.0/26", "authorized_by": "ROE-TESTE-001"}   # 2 blocos de /27


class NmapSweepTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def _fixtures(self, linhas: list[tuple[str, str, str, str, str]] = (), truncado=False) -> None:
        (self.sb.fixture_dir / "sweep.tsv").write_text(
            "\n".join("\t".join(x) for x in linhas) + ("\n" if linhas else ""), encoding="utf-8"
        )
        marca = self.sb.fixture_dir / "sweep_truncado"
        if truncado:
            marca.write_text("1", encoding="utf-8")
        elif marca.exists():
            marca.unlink()

    def _scan(self, **cfg_extra):
        self.cfg = self.sb.write_config(**cfg_extra)
        subs, dns = run_fixtures_v1()
        self.sb.write_fixtures(subs, dns)
        self.sb.write_web_fixtures({}, {})
        scope = self.sb.scope("exemplo", tier_max=2, cidrs=[CIDR])
        self.scope = scope
        return run_scan(self.cfg, scope, self.store)

    def _passo(self, summary, nome: str) -> dict:
        return next(p for p in summary.steps if p["step"] == nome)

    def _dominio(self, run_id: int, attribute: str) -> set[str]:
        return {
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND attribute = ? "
                "AND entity_key LIKE 'domain:%'",
                (run_id, attribute),
            )
        }

    def _servico(self, run_id: int, label: str, attribute: str) -> set[str]:
        return {
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND entity_key = ? "
                "AND attribute = ?",
                (run_id, f"service:{label}", attribute),
            )
        }

    def test_varre_so_os_blocos_do_espaco_declarado_e_marca_cada_um(self) -> None:
        self._fixtures([("52.10.20.5", "443", "open", "syn-ack", "https")])
        summary = self._scan()
        # 52.10.20.0/26 -> dois blocos de /27
        self.assertEqual(self._dominio(summary.run_id, "nmap_sweep_blocks"), {"2"})
        self.assertEqual(self._dominio(summary.run_id, "nmap_sweep_blocks_done"), {"2"})
        marcados = {
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? "
                "AND attribute = 'nmap_sweep_block_done_v2'",
                (summary.run_id,),
            )
        }
        self.assertEqual(marcados, {"52.10.20.0/27", "52.10.20.32/27"})
        # fato do serviço aberto, no MESMO vocabulário do passo `nmap`
        self.assertEqual(self._servico(summary.run_id, "52.10.20.5:443/tcp", "state"), {"open"})
        self.assertEqual(self._servico(summary.run_id, "52.10.20.5:443/tcp", "reason"), {"syn-ack"})
        self.assertEqual(self._servico(summary.run_id, "52.10.20.5:443/tcp", "service"), {"https"})
        self.assertEqual(self._dominio(summary.run_id, "nmap_sweep_open_ports"), {"1"})

    def test_rede_sem_dominio_registra_gate_vantage_e_cobertura(self) -> None:
        self._fixtures([("52.10.20.5", "443", "open", "syn-ack", "https")])
        cfg = self.sb.write_config(dns_control_names=["example.com"],
                                   port_scan_control=["52.10.20.5:443"],
                                   vantage_label="externo-teste")
        subs, dns = run_fixtures_v1()
        self.sb.write_fixtures(subs, dns)
        scope = self.sb.scope("somente-rede", domains=[], tier_max=2, cidrs=[CIDR])
        with patch("asm.health.socket.create_connection"):
            summary = run_scan(cfg, scope, self.store, only=["nmap_sweep", "nmap"])
        attrs = {row["attribute"]: row["value"] for row in self.conn.execute(
            "SELECT attribute, value FROM run_observations WHERE run_id = ? "
            "AND entity_key = ?", (summary.run_id, "ipnet:52.10.20.0/26"))}
        self.assertEqual(attrs["dns_health"], "ok")
        self.assertEqual(attrs["tcp_gate"], "ok")
        self.assertEqual(attrs["vantage"], "externo-teste")
        self.assertEqual(attrs["nmap_sweep_blocks_done"], "2")
        self.assertIn("measurement_verdict", attrs)
        from asm.report import build_report
        report = build_report(self.store, cfg, summary.run_id)
        self.assertIn("externo-teste", report)
        self.assertIn("## Varredura de portas por bloco", report)
        self.assertIn("Blocos de prefixo **/27**", report)
        self.assertIn("| concluídos | 2 |", report)
        self.assertNotIn("domain:-", {r["entity_key"] for r in self.conn.execute(
            "SELECT entity_key FROM run_observations WHERE run_id = ?", (summary.run_id,))})

    def test_agressividade_nao_entra_e_timing_e_politica_da_rodada(self) -> None:
        self._fixtures()
        summary = self._scan()
        argv = json.loads(
            next(
                row["argv_json"]
                for row in self.store.tool_runs_for(summary.run_id)
                if row["step"] == "nmap_sweep"
            )
        )
        self.assertIn("-sT", argv)                     # CONNECT: SYN cru não volta aqui (D18)
        self.assertNotIn("-O", argv)                   # SO é por correlação (D21)
        self.assertIn("-T3", argv)                     # medido: agressividade compra tempo com mentira
        self.assertEqual(argv[argv.index("--max-retries") + 1], "3")
        self.assertIn("--reason", argv)                # o porquê de cada estado
        self.assertIn("-oX", argv)
        # política registrada na rodada (e na régua do audit)
        self.assertEqual(self._dominio(summary.run_id, "nmap_sweep_timing"), {"-T3"})
        self.assertEqual(self._dominio(summary.run_id, "nmap_sweep_block_prefix"), {"27"})
        self.assertIn("ports@v1", next(iter(self._dominio(summary.run_id, "nmap_sweep_catalog"))))

    def test_filtrado_e_indeterminado_e_nunca_fechado(self) -> None:
        self._fixtures([
            ("52.10.20.9", "443", "open", "syn-ack", "https"),
            ("52.10.20.9", "22", "closed", "conn-refused", ""),
        ])
        summary = self._scan()
        # o host com porta aberta registra o que NÃO deu para decidir
        self.assertTrue(self._dominio(summary.run_id, "nmap_sweep_open_ports"))
        indeterminado = {
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? "
                "AND attribute = 'port_indeterminado'",
                (summary.run_id,),
            )
        }
        self.assertTrue(indeterminado, "o indeterminado não foi registrado")
        # e NÃO existe observação dizendo que as portas filtradas estão fechadas
        fechadas = {
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND attribute = 'state' "
                "AND value = 'closed'",
                (summary.run_id,),
            )
        }
        self.assertEqual(fechadas, set())
        # agregado por bloco separa as três leituras
        por_bloco = {
            row["attribute"]: row["value"]
            for row in self.conn.execute(
                "SELECT attribute, value FROM run_observations WHERE run_id = ? "
                "AND entity_key = 'ipnet:52.10.20.0/27'",
                (summary.run_id,),
            )
        }
        self.assertGreater(int(por_bloco["sweep_ports_filtered"]), 200)
        self.assertEqual(por_bloco["sweep_ports_open"], "1")
        self.assertEqual(por_bloco["sweep_ports_closed"], "1")

    def test_xml_truncado_nao_grava_fato_nem_marca_bloco(self) -> None:
        """Bloco é a unidade de retomada: XML quebrado volta na próxima, sem mentir cobertura."""
        self._fixtures([("52.10.20.5", "443", "open", "syn-ack", "https")], truncado=True)
        summary = self._scan()
        self.assertEqual(self._dominio(summary.run_id, "nmap_sweep_blocks_done"), set())
        self.assertEqual(self._dominio(summary.run_id, "nmap_sweep_open_ports"), set())
        self.assertEqual(self._dominio(summary.run_id, "nmap_sweep_blocks_error"), {"2"})
        self.assertNotEqual(self._passo(summary, "nmap_sweep")["status"], "ok")

    def test_host_ausente_do_xml_mantem_bloco_pendente(self) -> None:
        self._fixtures([("52.10.20.5", "443", "open", "syn-ack", "https")])
        (self.sb.fixture_dir / "sweep_incompleto").touch()
        summary = self._scan()
        self.assertEqual(self._dominio(summary.run_id, "nmap_sweep_blocks_done"), set())
        self.assertEqual(self._dominio(summary.run_id, "nmap_sweep_blocks_error"), {"2"})
        self.assertEqual(self._servico(summary.run_id, "52.10.20.5:443/tcp", "state"), {"open"})
        self.assertEqual(summary.status, "done_with_errors")

    def test_todas_portas_usam_intervalo_compacto(self) -> None:
        self._fixtures()
        summary = self._scan(nmap_sweep_ports="full", nmap_sweep_max_blocks=1)
        row = next(r for r in self.store.tool_runs_for(summary.run_id) if r["step"] == "nmap_sweep")
        argv = json.loads(row["argv_json"])
        self.assertEqual(argv[argv.index("-p") + 1], "1-65535")
        self.assertEqual(self._dominio(summary.run_id, "nmap_sweep_ports"), {"65535"})
        self.assertEqual(self._dominio(summary.run_id, "nmap_sweep_blocks_done"), {"1"})

    def test_retomada_nao_re_varre_bloco_e_teto_conta_o_excedente(self) -> None:
        self._fixtures([("52.10.20.5", "443", "open", "syn-ack", "https")])
        primeira = self._scan(nmap_sweep_max_blocks=1)
        self.assertEqual(self._dominio(primeira.run_id, "nmap_sweep_blocks_done"), {"1"})
        self.assertEqual(
            self._dominio(primeira.run_id, "nmap_sweep_blocks_pending"), {"1"}
        )
        self.assertTrue(
            self._passo(primeira, "nmap_sweep")["reason"], "o teto precisa estar registrado"
        )
        # retomada: o bloco já feito não é re-sondado, o pendente sim
        segunda = run_scan(self.cfg, self.scope, self.store, resume_run_id=primeira.run_id)
        feitos = {
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? "
                "AND attribute = 'nmap_sweep_block_done_v2'",
                (primeira.run_id,),
            )
        }
        self.assertEqual(feitos, {"52.10.20.0/27", "52.10.20.32/27"})
        self.assertEqual(self._passo(segunda, "nmap_sweep")["status"], "ok")

    def test_janela_de_reuso_entre_rodadas(self) -> None:
        """Re-sondar o mesmo bloco em sequência PERTURBA a medição (medido). Não re-sonda."""
        self._fixtures([("52.10.20.5", "443", "open", "syn-ack", "https")])
        primeira = self._scan()
        self.assertEqual(self._dominio(primeira.run_id, "nmap_sweep_blocks_done"), {"2"})
        segunda = self._scan()          # rodada nova, sem resume
        self.assertEqual(self._dominio(segunda.run_id, "nmap_sweep_blocks_reused"), {"2"})
        self.assertEqual(self._dominio(segunda.run_id, "nmap_sweep_blocks_done"), set())
        self.assertEqual(self._passo(segunda, "nmap_sweep")["status"], "skipped")

    def test_gate_de_tcp_bloqueia_a_varredura(self) -> None:
        """Silêncio em varredura de porta é ambíguo: sem controle comprovado, não se varre.

        O gate é SOCKET (stdlib) — aqui simulado com mock: teste não abre conexão real (D17).
        """
        from unittest import mock

        self._fixtures()
        with mock.patch("asm.health.socket.create_connection", side_effect=OSError("timeout")):
            summary = self._scan(port_scan_control=["52.10.20.63:443"])   # controle morto
        passo = self._passo(summary, "nmap_sweep")
        self.assertEqual(passo["status"], "skipped")
        self.assertIn("gate de TCP", passo["reason"])

    def test_gate_revalidado_durante_o_sweep(self) -> None:
        """O gate do INÍCIO não cobre o caminho cair no MEIO de um sweep de horas.

        Medido em 2026-10-15: o caminho ao alvo ficou ~2 h fora (com o egress geral ok).
        Num sweep de ~18 h, sem revalidar, as horas seguintes viram `filtered` — a mesma
        mentira que o gate existe para evitar, só espalhada. Aqui o gate inicial passa e a
        revalidação reprova: a varredura para com o parcial preservado.
        """
        from unittest import mock

        from asm.health import TcpHealth

        self._fixtures()
        conexao = mock.MagicMock()
        conexao.__enter__ = lambda s: s
        conexao.__exit__ = lambda *a: False
        with mock.patch("asm.health.socket.create_connection", return_value=conexao):
            # o gate inicial (chamado pelo pipeline) usa o `check_tcp` REAL e passa…
            with mock.patch(
                "asm.health.check_tcp",
                return_value=TcpHealth(ok=False, reason="caminho caiu", checked=True),
            ):
                summary = self._scan(
                    port_scan_control=["52.10.20.63:443"],
                    nmap_sweep_gate_every_blocks=1,
                    nmap_sweep_max_blocks=5,
                )
        passo = self._passo(summary, "nmap_sweep")
        self.assertEqual(passo["status"], "done_with_errors")
        self.assertIn("gate de TCP reprovado", passo["reason"])
        self.assertEqual(
            self._dominio(summary.run_id, "nmap_sweep_gate_failed"), {"caminho caiu"}
        )
        self.assertEqual(self._dominio(summary.run_id, "nmap_sweep_gate_checks"), {"1"})


if __name__ == "__main__":
    unittest.main()


class SweepPoliticaTest(unittest.TestCase):
    """Casos portados do antigo `naabu_discover`: janela de reuso e teto de expansão."""

    def setUp(self) -> None:
        self.sb = Sandbox()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def _scan(self, **cfg):
        self.cfg = self.sb.write_config(**cfg)
        subs, dns = run_fixtures_v1()
        self.sb.write_fixtures(subs, dns)
        self.sb.write_web_fixtures({}, {})
        scope = self.sb.scope("exemplo", tier_max=2, cidrs=[CIDR])
        return run_scan(self.cfg, scope, self.store)

    def _dominio(self, run_id: int, attribute: str) -> set[str]:
        return {
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND attribute = ? "
                "AND entity_key LIKE 'domain:%'",
                (run_id, attribute),
            )
        }

    def test_janela_zero_forca_nova_varredura(self) -> None:
        """`reuse_days=0` = sem janela: varre de novo (decisão explícita do operador)."""
        (self.sb.fixture_dir / "sweep.tsv").write_text("", encoding="utf-8")
        self._scan(nmap_sweep_block_reuse_days=0)
        segunda = self._scan(nmap_sweep_block_reuse_days=0)
        self.assertEqual(self._dominio(segunda.run_id, "nmap_sweep_blocks_done"), {"2"})
        self.assertEqual(self._dominio(segunda.run_id, "nmap_sweep_blocks_reused"), set())

    def test_faixa_grande_demais_registra_o_motivo(self) -> None:
        """Guarda de EXPANSÃO: faixa acima do teto é PULADA com motivo registrado (nunca muda)."""
        (self.sb.fixture_dir / "sweep.tsv").write_text("", encoding="utf-8")
        # /26 = 64 endereços; teto de 32 => a faixa é pulada com o motivo no banco
        summary = self._scan(nmap_sweep_max_addresses=32)
        motivos = self._dominio(summary.run_id, "nmap_sweep_range_skipped")
        self.assertEqual(len(motivos), 1)
        self.assertIn("32", next(iter(motivos)))
        self.assertEqual(self._dominio(summary.run_id, "nmap_sweep_blocks_done"), set())


class ContagemPorHostTest(unittest.TestCase):
    """`port_indeterminado` é do HOST, não soma corrente do bloco.

    Bug real: os contadores por host usavam o acumulador do bloco, então o primeiro host com
    porta aberta recebia a soma de tudo que veio antes (`203.0.113.166` ficou com 1443 no lugar
    dos seus ~240). O total do bloco estava certo; o número por host mentia.
    """

    def setUp(self) -> None:
        self.sb = Sandbox()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def test_indeterminado_do_host_nao_e_soma_do_bloco(self) -> None:
        # .5 (fechada, sem aberta) vem ANTES de .9 (aberta) na ordem dos alvos: se o contador
        # for o do bloco, o .9 herda o que veio antes dele
        (self.sb.fixture_dir / "sweep.tsv").write_text(
            "52.10.20.5\t80\tclosed\tconn-refused\t\n"
            "52.10.20.9\t443\topen\tsyn-ack\thttps\n",
            encoding="utf-8",
        )
        cfg = self.sb.write_config(endpoint_discovery_mode="off")
        subs, dns = run_fixtures_v1()
        self.sb.write_fixtures(subs, dns)
        self.sb.write_web_fixtures({}, {})
        scope = self.sb.scope("exemplo", tier_max=2, cidrs=[CIDR])
        summary = run_scan(cfg, scope, self.store)

        def valor(entity_key: str, attribute: str) -> list[str]:
            return [
                r["value"]
                for r in self.conn.execute(
                    "SELECT value FROM run_observations WHERE run_id = ? AND entity_key = ? "
                    "AND attribute = ?",
                    (summary.run_id, entity_key, attribute),
                )
            ]

        # .9 tem 1 aberta + 240 filtradas (o fake agrupa o resto em extraports)
        self.assertEqual(valor("ip:52.10.20.9", "port_indeterminado"), ["240"])
        # .5 não tem aberta: não recebe o indicador (só quem tem aberta precisa dele)
        self.assertEqual(valor("ip:52.10.20.5", "port_indeterminado"), [])
        # Cada bloco da faixa autorizada tem 32 endereços; extremos também são alvos.
        # .5 e .9 têm 240 filtradas cada, os outros 30 têm 241.
        self.assertEqual(
            valor("ipnet:52.10.20.0/27", "sweep_ports_filtered"), [str(30 * 241 + 240 * 2)]
        )
        self.assertEqual(valor("ipnet:52.10.20.0/27", "sweep_ports_closed"), ["1"])
        self.assertEqual(valor("ipnet:52.10.20.0/27", "sweep_ports_open"), ["1"])
