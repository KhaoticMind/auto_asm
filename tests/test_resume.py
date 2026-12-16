"""Retomada por unidade: continuar a MESMA rodada, medindo só os alvos pendentes.

Nenhuma dessas ferramentas "continua de onde parou" — todas são baseadas em alvo. Então
retomar não é retomar processo: é re-executar com o que ainda não tem resultado registrado
nesta rodada. A unidade é a que cada etapa já usa (bloco na varredura, endpoint no nuclei,
semente no crawl).
"""

from __future__ import annotations

import unittest

from asm.pipeline import run_scan
from tests.helpers import Sandbox, run_fixtures_v1


class ResumeTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def _workflows(self) -> str:
        """Árvore mínima de workflows: `produto` só mira onde há produto E workflow."""
        raiz = self.sb.home / "nuclei-templates" / "workflows"
        raiz.mkdir(parents=True, exist_ok=True)
        (raiz / "open-journal-systems-workflow.yaml").write_text(
            "id: open-journal-systems-workflow\nworkflows:\n"
            "  - template: http/technologies/ojs-det\n"
            "    subtemplates:\n      - tags: ojs\n",
            encoding="utf-8",
        )
        return str(self.sb.home / "nuclei-templates")

    def _scan(self, **cfg_extra):
        cfg_extra.setdefault("endpoint_discovery_mode", "published")
        if "nuclei_templates_dir" not in cfg_extra:
            cfg_extra["nuclei_templates_dir"] = self._workflows()
        self.cfg = self.sb.write_config(**cfg_extra)
        subs, dns = run_fixtures_v1()
        self.sb.write_fixtures(subs, dns)
        self.sb.write_web_fixtures(
            {
                "www.example.com": {"url": "https://www.example.com", "scheme": "https",
                                    "port": "443", "status_code": 200},
                "https://www.example.com/": {"url": "https://www.example.com/", "scheme": "https",
                                             "port": "443", "status_code": 200,
                                             "tech": ["Open Journal Systems:3.4.0.9"]},
                "https://www.example.com/api/v1": {"url": "https://www.example.com/api/v1",
                                                   "scheme": "https", "port": "443",
                                                   "status_code": 401,
                                                   "content_type": "application/json",
                                                   "tech": ["Open Journal Systems:3.4.0.9"]},
            },
            {},
        )
        self.sb.write_endpoint_fixtures(
            [
                {"request": {"endpoint": "https://www.example.com/"}},
                {"request": {"endpoint": "https://www.example.com/api/v1"}},
            ]
        )
        self.scope = self.sb.scope("exemplo", tier_max=2,
                                   cidrs=[{"range": "52.10.20.0/24", "authorized_by": "ROE"}])
        return run_scan(self.cfg, self.scope, self.store)

    def _passo(self, summary, nome: str) -> dict:
        return next(p for p in summary.steps if p["step"] == nome)

    def _ver(self, run_id: int, attribute: str) -> set[str]:
        return {
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND attribute = ?",
                (run_id, attribute),
            )
        }

    def test_sem_pendencia_a_retomada_nao_refaz_o_trabalho(self) -> None:
        primeira = self._scan()
        self.assertEqual(len(self._ver(primeira.run_id, "nuclei_probed")), 2)

        retomada = run_scan(
            self.cfg, self.scope, self.store, resume_run_id=primeira.run_id
        )
        # MESMA rodada: nada de rodada nova
        self.assertEqual(retomada.run_id, primeira.run_id)
        self.assertEqual(len(self.store.list_runs()), 1)
        # sem pendência, a etapa não é re-executada
        self.assertEqual(self._passo(retomada, "nuclei")["status"], "skipped")
        self.assertIn("nenhum alvo", self._passo(retomada, "nuclei")["reason"])

    def test_pendencia_e_medida_e_a_rodada_e_a_mesma(self) -> None:
        primeira = self._scan()
        # simula etapa interrompida: um dos alvos não tem marcador de medição
        alvo = sorted(self._ver(primeira.run_id, "nuclei_probed"))[0]
        self.conn.execute(
            "DELETE FROM run_observations WHERE run_id = ? AND attribute = 'nuclei_probed' "
            "AND value = ?",
            (primeira.run_id, alvo),
        )
        self.conn.commit()

        retomada = run_scan(
            self.cfg, self.scope, self.store, resume_run_id=primeira.run_id
        )
        entrada = "\n".join(
            p.read_text()
            for p in sorted((self.cfg.run_dir(retomada.run_id)).glob("*nuclei*.in"))
        )
        self.assertEqual(len(self._ver(primeira.run_id, "nuclei_probed")), 2)  # completou
        self.assertIn("/", entrada)
        self.assertEqual(retomada.run_id, primeira.run_id)

    def test_semente_medida_permite_retomar_o_crawl(self) -> None:
        primeira = self._scan()
        medidas = self._ver(primeira.run_id, "endpoint_seed_measured")
        self.assertTrue(medidas)      # marcador positivo por semente
        retomada = run_scan(
            self.cfg, self.scope, self.store, resume_run_id=primeira.run_id
        )
        self.assertEqual(self._passo(retomada, "endpoints")["status"], "skipped")


if __name__ == "__main__":
    unittest.main()
