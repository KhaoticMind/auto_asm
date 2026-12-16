"""AXFR: opt-in explícito, e o resultado (permitido OU negado) é fato da rodada.

Transferência de zona é uma requisição que pede à autoridade para despejar a zona inteira: uma
requisição devolve o inventário de nomes, mas aparece do lado de quem responde e a resposta
esperada é recusa. Por isso é DESLIGADA por default e nunca automática — e "perguntei e foi
negado" precisa ficar registrado, senão vira indistinguível de "não perguntei".
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from asm.pipeline import run_scan
from tests.helpers import Sandbox, run_fixtures_v1

CIDR = {"range": "52.10.20.0/24", "authorized_by": "ROE-TESTE-001"}
ZONA = "20.10.52.in-addr.arpa"


class PtrAxfrTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def _scan(self, axfr: dict[str, list[str]] | None = None, **cfg):
        linhas = [f"{zona}\t{nome}" for zona, nomes in (axfr or {}).items() for nome in nomes]
        (self.sb.fixture_dir / "axfr.tsv").write_text(
            "\n".join(linhas) + ("\n" if linhas else ""), encoding="utf-8"
        )
        self.cfg = self.sb.write_config(**cfg)
        subs, dns = run_fixtures_v1()
        self.sb.write_fixtures(subs, dns)
        self.sb.write_web_fixtures({}, {})
        scope = self.sb.scope("exemplo", tier_max=2, cidrs=[CIDR])
        return run_scan(self.cfg, scope, self.store)

    def _dominio(self, run_id: int, attribute: str) -> set[str]:
        return {
            r["value"]
            for r in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND attribute = ?",
                (run_id, attribute),
            )
        }

    def test_desligado_nao_roda_nem_cria_linha(self) -> None:
        summary = self._scan()
        passos = [r["step"] for r in self.store.tool_runs_for(summary.run_id)]
        self.assertNotIn("ptr_axfr", passos)
        self.assertEqual(self._dominio(summary.run_id, "ptr_axfr_habilitado"), {"false"})

    def test_negado_fica_registrado_como_fato(self) -> None:
        """Recusa é o resultado esperado — e precisa ser FATO, não silêncio."""
        summary = self._scan(ptr_axfr_enabled=True)
        # faixa /24 declarada: candidatas = a zona do /24 (20.10.52) e as ANCESTRAIS (10.52, 52),
        # porque a delegação não segue o CIDR — pode estar em qualquer nível acima
        self.assertEqual(self._dominio(summary.run_id, "ptr_axfr_zonas"), {"3"})
        estados = self._dominio(summary.run_id, "ptr_axfr")
        self.assertTrue(estados, "a tentativa não foi registrada")
        self.assertTrue(all("negado" in e for e in estados), estados)

    def test_permitido_vira_achado_de_exposicao_de_mapa(self) -> None:
        """Zona que permite transferência expõe o mapa de nomes de uma faixa: achado por si."""
        summary = self._scan(
            axfr={ZONA: ["srv1.example.com", "srv2.example.com"]}, ptr_axfr_enabled=True
        )
        self.assertEqual(self._dominio(summary.run_id, "ptr_axfr_permitidas"), {"1"})
        self.assertEqual(self._dominio(summary.run_id, "ptr_axfr_nomes"), {"2"})
        self.assertIn("permitido", self._dominio(summary.run_id, "ptr_axfr"))
        self.assertIn("axfr_permitido", self._dominio(summary.run_id, "flag"))
        nomes = self._dominio(summary.run_id, "axfr_nome")
        self.assertEqual(nomes, {"srv1.example.com", "srv2.example.com"})
        # nome vindo de AXFR é INVENTÁRIO: não vira ativo por si
        hosts = {
            r["label"]
            for r in self.conn.execute(
                "SELECT label FROM entities WHERE entity_type='host' AND label LIKE 'srv%'"
            )
        }
        self.assertEqual(hosts, set())

    def test_argv_pede_axfr_e_zona_vem_do_cidr_declarado(self) -> None:
        summary = self._scan(ptr_axfr_enabled=True)
        argv = json.loads(
            next(
                r["argv_json"]
                for r in self.store.tool_runs_for(summary.run_id)
                if r["step"] == "ptr_axfr"
            )
        )
        self.assertIn("-axfr", argv)
        entrada = argv[argv.index("-l") + 1]
        self.assertIn(ZONA, Path(entrada).read_text())


if __name__ == "__main__":
    unittest.main()
