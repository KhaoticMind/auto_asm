"""Perfis de velocidade: pacote de política que é parte da IDENTIDADE da medição.
Sem isso, comparar rodada `gentle` com `aggressive` produz "queda de rendimento" que é perfil,
não medição — o mesmo erro que já custou 16 rodadas de histórico nesta sessão.
"""
from __future__ import annotations
import json
import unittest
from pathlib import Path
from asm.audit import audit_run
from asm.config import ConfigError
from asm.pipeline import run_scan
from asm.report import build_report
from asm.speed import PROFILES, profile_names
from tests.helpers import Sandbox, run_fixtures_v1
class ProfileConfigTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
    def tearDown(self) -> None:
        self.sb.cleanup()
    def test_normal_e_o_default_e_nao_opina(self) -> None:
        self.assertEqual(PROFILES["normal"], {})
        cfg = self.sb.write_config()
        self.assertEqual(cfg.speed_profile, "normal")
        self.assertEqual(cfg.endpoint_strategy, "breadth-first")
    def test_gentle_baixa_taxa_global_e_por_host_e_sobe_retry(self) -> None:
        cfg = self.sb.write_config(speed_profile="gentle")
        self.assertLess(cfg.http_rate_limit, 60)
        self.assertGreaterEqual(cfg.http_retries, 3)
        self.assertEqual(cfg.endpoint_host_rate_limit, 1)   # protege de bloquear a nós mesmos
        self.assertGreaterEqual(cfg.endpoint_retry, 3)
    def test_long_troca_orcamento_por_relogio_por_orcamento_por_trabalho(self) -> None:
        cfg = self.sb.write_config(speed_profile="long")
        self.assertGreaterEqual(cfg.endpoint_step_timeout_s, 3600 * 8)
        self.assertGreaterEqual(cfg.nuclei_step_timeout_s, 3600 * 8)
        self.assertEqual(cfg.nuclei_max_targets, 0)         # sem teto de alvos
        self.assertLessEqual(cfg.endpoint_host_rate_limit, 1)
    def test_config_explicito_vence_o_perfil(self) -> None:
        """O perfil é BASE: quem escreve a chave no config manda."""
        cfg = self.sb.write_config(speed_profile="gentle", http_rate_limit=99)
        self.assertEqual(cfg.http_rate_limit, 99)
    def test_perfil_invalido_e_rejeitado(self) -> None:
        with self.assertRaises(ConfigError):
            self.sb.write_config(speed_profile="turbo")
        with self.assertRaises(ConfigError):
            self.sb.write_config(endpoint_strategy="aleatorio")
class ProfileRoundTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
        self.conn, self.store = self.sb.open_db()
    def tearDown(self) -> None:
        self.sb.cleanup()
    def _scan(self, **cfg_extra):
        self.cfg = self.sb.write_config(**cfg_extra)
        self.sb.write_fixtures(*run_fixtures_v1())
        self.sb.write_web_fixtures(
            {"www.example.com": {"url": "https://www.example.com", "scheme": "https",
                                 "port": "443", "status_code": 200}},
            {},
        )
        return run_scan(self.cfg, self.sb.scope(), self.store)
    def test_perfil_fica_gravado_e_no_relatorio(self) -> None:
        summary = self._scan(speed_profile="gentle")
        perfis = {
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND attribute = 'speed_profile'",
                (summary.run_id,),
            )
        }
        self.assertEqual(perfis, {"gentle"})
        markdown = build_report(self.store, self.cfg, summary.run_id)
        self.assertIn("perfil de velocidade", markdown)
        self.assertIn("| perfil de velocidade | gentle |", markdown)
    def test_katana_declara_retry_estrategia_e_taxa_por_host(self) -> None:
        summary = self._scan(endpoint_discovery_mode="published")
        argv = json.loads(
            next(
                row["argv_json"]
                for row in self.store.tool_runs_for(summary.run_id)
                if row["step"] == "endpoints"
            )
        )
        self.assertIn("-retry", argv)                     # antes: default implícito da ferramenta
        self.assertEqual(argv[argv.index("-s") + 1], "breadth-first")
        self.assertIn("-hrl", argv)                       # taxa POR HOST
        self.assertEqual(argv[argv.index("-hrl") + 1], str(self.cfg.endpoint_host_rate_limit))
    def test_audit_nao_usa_historico_de_perfil_diferente(self) -> None:
        primeira = self._scan(speed_profile="gentle", audit_min_inputs=1)
        segunda = self._scan(speed_profile="aggressive", audit_min_inputs=1)
        report = audit_run(self.store, segunda.run_id, self.cfg)
        self.assertEqual(report.history_runs, [])         # perfil diferente não é régua
        passo = next(s for s in report.steps if s.step == "httpx")
        self.assertIsNone(passo.baseline)
        # e com o mesmo perfil, volta a comparar
        terceira = self._scan(speed_profile="aggressive", audit_min_inputs=1)
        report2 = audit_run(self.store, terceira.run_id, self.cfg)
        self.assertEqual(report2.history_runs, [segunda.run_id])
if __name__ == "__main__":
    unittest.main()
