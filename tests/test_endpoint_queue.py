"""Fila justa por aplicação no crawl (D86).

O escalonador do katana é dele: numa invocação única com todas as sementes, o host que
gera muitos links consome o orçamento e os demais ficam rasos — e quando o prazo corta o
que fica de fora é sempre o fim da fila (amostra enviesada). No modo `fair` quem agenda
somos nós: **uma invocação por aplicação** (semente `host:porta`, D85), com o orçamento da
etapa repartido igualmente entre as apps pendentes. O total NÃO muda — é divisão do que já
existe, não teto novo (D49/D53). O que não foi iniciado por orçamento é CONTADO, não some.
"""

from __future__ import annotations

import unittest

from asm.collectors.katana import _fatia_de_orcamento
from asm.config import ConfigError
from asm.pipeline import run_scan
from tests.helpers import Sandbox, run_fixtures_v1


class FatiaDeOrcamentoTest(unittest.TestCase):
    """A divisão justa é aritmética pura — testável sem rede nem relógio."""

    def test_reparte_igualmente_entre_as_apps(self) -> None:
        self.assertEqual(_fatia_de_orcamento(100, 4), 25)
        self.assertEqual(_fatia_de_orcamento(100, 1), 100)
        self.assertEqual(_fatia_de_orcamento(7, 3), 2)   # 7/3 = 2.33 -> 2

    def test_o_que_sobra_volta_para_o_pool(self) -> None:
        # uma app usou só parte: a fatia seguinte é recomputada sobre o RESTANTE
        self.assertEqual(_fatia_de_orcamento(60, 3), 20)

    def test_piso_de_1_segundo_nao_cria_fatia_inutil(self) -> None:
        # fração de segundo não mede nada: o piso é 1 s (sanidade de agendamento)
        self.assertEqual(_fatia_de_orcamento(2, 3), 1)   # int(2/3)=0 -> max(1,0)=1

    def test_orcamento_esgotado_devolve_none(self) -> None:
        # menos de 1 s não inicia invocação: o que restou é CONTADO como pendente
        self.assertIsNone(_fatia_de_orcamento(0.5, 3))
        self.assertIsNone(_fatia_de_orcamento(0, 1))


class FilaJustaTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
        self.scope = self.sb.scope()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    # -- helpers --------------------------------------------------------------

    def _web(self, hosts=("www.example.com", "api.example.com")) -> None:
        self.sb.write_web_fixtures(
            {
                host: {
                    "url": f"https://{host}", "scheme": "https", "port": "443",
                    "status_code": 200,
                }
                for host in hosts
            },
            {},
        )

    def _scan(self, **cfg_extra):
        cfg_extra.setdefault("endpoint_discovery_mode", "published")
        self.cfg = self.sb.write_config(**cfg_extra)
        subs, dns = run_fixtures_v1()
        self.sb.write_fixtures(subs, dns)
        self._web()
        # uma linha por app: cada invocação (filtro por semente do fake) alcança o seu host
        self.sb.write_endpoint_fixtures(
            [
                {"request": {"endpoint": "https://www.example.com/"}},
                {"request": {"endpoint": "https://api.example.com/"}},
            ]
        )
        return run_scan(self.cfg, self.scope, self.store)

    def _invocacoes(self, run_id: int, step: str = "endpoints") -> int:
        return self.conn.execute(
            "SELECT COUNT(*) c FROM tool_runs WHERE run_id = ? AND step = ?",
            (run_id, step),
        ).fetchone()["c"]

    def _dominio(self, run_id: int, attribute: str) -> set[str]:
        return {
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND attribute = ? "
                "AND entity_key LIKE 'domain:%'",
                (run_id, attribute),
            )
        }

    def _passo(self, summary, step: str) -> dict:
        return next(s for s in summary.steps if s["step"] == step)

    # -- casos ----------------------------------------------------------------

    def test_uma_invocacao_por_aplicacao(self) -> None:
        """2 apps (sementes) => 2 invocações do katana — cada app é agendada à parte."""
        summary = self._scan()
        self.assertEqual(summary.status, "done", summary.warnings)
        self.assertEqual(self._dominio(summary.run_id, "endpoint_seeds"), {"2"})
        self.assertEqual(self._invocacoes(summary.run_id), 2)

    def test_modo_sequential_e_invocacao_unica(self) -> None:
        """`sequential` mantém o comportamento antigo: UMA invocação com todas as sementes."""
        summary = self._scan(endpoint_queue_mode="sequential")
        self.assertEqual(summary.status, "done", summary.warnings)
        self.assertEqual(self._dominio(summary.run_id, "endpoint_seeds"), {"2"})
        self.assertEqual(self._invocacoes(summary.run_id), 1)

    def test_politica_registra_o_modo_da_fila(self) -> None:
        """O modo vai na política da rodada (família D59): a troca não é 'queda de rendimento'."""
        fair = self._scan()
        self.assertEqual(self._dominio(fair.run_id, "endpoint_queue"), {"fair"})
        politica = self._dominio(fair.run_id, "endpoint_policy")
        self.assertTrue(any("queue=fair" in p for p in politica), politica)

        seq = self._scan(endpoint_queue_mode="sequential")
        self.assertEqual(self._dominio(seq.run_id, "endpoint_queue"), {"sequential"})
        self.assertTrue(
            any("queue=sequential" in p for p in self._dominio(seq.run_id, "endpoint_policy"))
        )

    def test_modo_de_fila_invalido_e_erro_de_config(self) -> None:
        with self.assertRaises(ConfigError):
            self.sb.write_config(endpoint_discovery_mode="published",
                                 endpoint_queue_mode="aleatoria")

    def test_retomada_refaz_so_a_app_pendente(self) -> None:
        """A unidade de retomada é a APLICAÇÃO: apagar o marcador de uma faz refazer só ela."""
        primeira = self._scan()
        self.assertEqual(self._invocacoes(primeira.run_id), 2)
        marcados = self._dominio(primeira.run_id, "endpoint_seed_measured")
        self.assertEqual(len(marcados), 2)   # as duas apps medidas

        # simula interrupção: remove o marcador de UMA app
        alvo = sorted(marcados)[0]
        self.conn.execute(
            "DELETE FROM run_observations WHERE run_id = ? "
            "AND attribute = 'endpoint_seed_measured' AND value = ?",
            (primeira.run_id, alvo),
        )
        self.conn.commit()

        retomada = run_scan(self.cfg, self.scope, self.store,
                            resume_run_id=primeira.run_id)
        self.assertEqual(retomada.run_id, primeira.run_id)
        # 2 (primeira) + 1 (só a app pendente) = 3 invocações no total
        self.assertEqual(self._invocacoes(primeira.run_id), 3)
        self.assertNotEqual(self._passo(retomada, "endpoints")["status"], "skipped")

    def test_orcamento_esgotado_conta_apps_nao_iniciados(self) -> None:
        """Orçamento curto + app lento: a 1ª estoura o timeout e as outras nem são iniciadas.

        O que não foi medido é fato registrado (D29): `endpoint_seeds_not_attempted` conta
        as apps que ficaram para trás — nunca somem em silêncio.
        """
        (self.sb.fixture_dir / "katana_sleep").write_text("3")   # cada app dorme 3 s
        summary = self._scan(endpoint_step_timeout_s=1)          # orçamento da etapa: 1 s

        # a 1ª app estoura o fatia de 1 s (timeout); o orçamento esgota e as demais não são
        # iniciadas — contadas, não sumidas
        nao_iniciados = self._dominio(summary.run_id, "endpoint_seeds_not_attempted")
        self.assertTrue(nao_iniciados, "esperava apps contadas como não iniciadas")
        self.assertGreaterEqual(int(next(iter(nao_iniciados))), 1)
        # a etapa não termina como sucesso limpo: o veredito reflete cobertura incompleta
        self.assertNotEqual(self._passo(summary, "endpoints")["status"], "ok")

    def test_app_com_timeout_nao_vira_marcado(self) -> None:
        """App cortada pelo timeout NÃO ganha marcador (a retomada refaz ela inteira),
        mas o parcial já observado é aproveitado (D47)."""
        (self.sb.fixture_dir / "katana_sleep").write_text("3")
        summary = self._scan(endpoint_step_timeout_s=1)
        # nenhuma app completa => nenhum marcador positivo
        self.assertEqual(self._dominio(summary.run_id, "endpoint_seed_measured"), set())
        # e as sementes não medidas ficam registradas (não é "sem caminhos", é "não medi")
        self.assertTrue(self._dominio(summary.run_id, "endpoint_seeds_not_measured"))


if __name__ == "__main__":
    unittest.main()