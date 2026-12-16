"""Zerar é ARQUIVAR: o histórico antigo mediu regras antigas, mas a decisão fica registrada."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from asm.pipeline import run_scan
from asm.reset import reset_store
from tests.helpers import Sandbox, run_fixtures_v1


class ResetTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
        self.cfg = self.sb.write_config()
        self.scope = self.sb.scope()
        self.conn, self.store = self.sb.open_db()
        self.sb.write_fixtures(*run_fixtures_v1())
        self.summary = run_scan(self.cfg, self.scope, self.store)

    def tearDown(self) -> None:
        self.sb.cleanup()

    def test_plano_nao_altera_nada(self) -> None:
        resultado = reset_store(self.cfg, dry_run=True, reason="teste")
        self.assertFalse(resultado.executed)
        self.assertGreater(resultado.runs, 0)
        self.assertEqual(len(self.store.list_runs()), 1)
        self.assertIsNone(resultado.archived_db)

    def test_arquiva_banco_evidencia_e_registra_manifesto(self) -> None:
        self.conn.close()
        resultado = reset_store(self.cfg, reason="modelo em camadas")
        self.assertTrue(resultado.executed)
        self.assertIsNotNone(resultado.archived_db)
        self.assertTrue(Path(resultado.archived_db).exists())
        self.assertTrue(Path(resultado.archived_runs).exists())
        self.assertGreater(resultado.observations, 0)

        manifesto = json.loads(Path(resultado.manifest).read_text())
        self.assertEqual(manifesto["reason"], "modelo em camadas")
        self.assertEqual(manifesto["runs"], resultado.runs)
        self.assertEqual(manifesto["observations"], resultado.observations)
        self.assertIn("arquivado", manifesto["note"])

        # banco novo: vazio e migrado
        from asm.db import connect

        conn = connect(Path(self.cfg.db_path))
        self.assertEqual(conn.execute("SELECT COUNT(*) c FROM runs").fetchone()["c"], 0)
        self.assertTrue(conn.execute("SELECT name FROM sqlite_master WHERE type='view'").fetchall())
        conn.close()


if __name__ == "__main__":
    unittest.main()
