"""Testes do fluxo "coletar em outra rede e trazer para o banco canônico".

Caso de uso: a coleta boa é feita onde o DNS/egress são confiáveis (rede corporativa);
a análise, o histórico e o diff ficam na instalação principal.
"""

from __future__ import annotations

import sqlite3
import unittest
from pathlib import Path

from asm.export import export_run
from asm.importdata import import_run
from asm.pipeline import run_scan
from asm.report import build_report
from tests.helpers import Sandbox, run_fixtures_v1


class ImportRunTest(unittest.TestCase):
    def setUp(self) -> None:
        self.origin = Sandbox()          # "rede corporativa"
        self.destiny = Sandbox()         # instalação com o banco canônico

    def tearDown(self) -> None:
        self.origin.cleanup()
        self.destiny.cleanup()

    def _collect_and_export(self) -> tuple[Path, Path]:
        cfg = self.origin.write_config()
        scope = self.origin.scope()
        self.origin.write_fixtures(*run_fixtures_v1())
        self.origin.write_web_fixtures(
            web={"www.example.com": {"url": "https://www.example.com", "scheme": "https",
                                     "port": "443", "status_code": 200, "title": "Portal"}},
            tls={},
        )
        conn, store = self.origin.open_db()
        summary = run_scan(cfg, scope, store)
        self.assertEqual(summary.status, "done", summary.warnings)
        package = self.origin.home / "pacote.sqlite3"
        export_run(store, summary.run_id, package)
        return package, Path(summary.run_dir)

    def test_import_brings_round_provenance_and_evidence(self) -> None:
        package, evidence_dir = self._collect_and_export()

        cfg = self.destiny.write_config()
        conn, store = self.destiny.open_db()
        self.assertEqual(store.list_runs(), [])  # banco local vazio

        stats = import_run(store, package, evidence_dir=evidence_dir)
        self.assertFalse(stats.skipped)
        self.assertIsNotNone(stats.run_id)
        self.assertEqual(stats.scope_name, "exemplo")
        self.assertEqual(stats.authorization_ref, "ROE-TESTE-001")

        # nada de id de rodada estrangeiro: a vida das entidades é local
        origem = sqlite3.connect(f"file:{package}?mode=ro", uri=True)
        self.addCleanup(origem.close)
        origem.row_factory = sqlite3.Row
        self.assertEqual(
            stats.observations,
            origem.execute("SELECT COUNT(*) c FROM observations").fetchone()["c"],
        )
        self.assertEqual(
            stats.tool_runs, origem.execute("SELECT COUNT(*) c FROM tool_runs").fetchone()["c"]
        )
        self.assertNotIn(
            stats.run_id + 10, [r["last_seen_run"] for r in store.entities_for_run(stats.run_id)]
        )

        # proveniência preservada (argv, versão, duração, sha256 do bruto)
        tool_runs = store.tool_runs_for(stats.run_id)
        self.assertTrue(tool_runs)
        for tr in tool_runs:
            self.assertTrue(tr["argv_json"].startswith("["))
            self.assertIsNotNone(tr["tool"])
            if tr["stdout_path"]:
                self.assertTrue(
                    Path(tr["stdout_path"]).exists(),
                    f"evidência não copiada: {tr['stdout_path']}",
                )
                self.assertTrue(str(tr["stdout_path"]).startswith(str(self.destiny.home)))

        # o dado importado é utilizável: relatório e diff funcionam
        markdown = build_report(store, cfg, stats.run_id)
        self.assertIn("Relatório ASM", markdown)
        self.assertIn("www.example.com", markdown)
        self.assertIn("Distribuição por provedor / ASN", markdown)
        self.assertIsNone(store.previous_run_id(stats.run_id))  # primeira rodada local

        # integridade referencial depois de recalcular vida e histórico
        self.assertEqual(conn.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        self.assertEqual(list(conn.execute("PRAGMA foreign_key_check")), [])
        # o histórico contém as observações importadas
        spans = conn.execute(
            "SELECT COUNT(*) c FROM attribute_history WHERE last_seen_run = ?",
            (stats.run_id,),
        ).fetchone()["c"]
        self.assertGreater(spans, 0)

    def test_import_is_idempotent(self) -> None:
        package, _ = self._collect_and_export()
        _, store = self.destiny.open_db()
        first = import_run(store, package)
        self.assertFalse(first.skipped)
        second = import_run(store, package)
        self.assertTrue(second.skipped)
        self.assertEqual(second.run_id, first.run_id)
        self.assertEqual(len(store.list_runs()), 1)

    def test_dry_run_writes_nothing(self) -> None:
        package, _ = self._collect_and_export()
        _, store = self.destiny.open_db()
        stats = import_run(store, package, dry_run=True)
        self.assertIsNone(stats.run_id)
        self.assertGreater(stats.observations, 0)
        self.assertEqual(store.list_runs(), [])

    def test_invalid_package_is_rejected_with_clear_message(self) -> None:
        bogus = self.destiny.home / "nao-e-pacote.sqlite3"
        conn = sqlite3.connect(bogus)
        conn.execute("CREATE TABLE qualquer(coisa TEXT)")
        conn.commit()
        conn.close()
        _, store = self.destiny.open_db()
        with self.assertRaises(ValueError) as ctx:
            import_run(store, bogus)
        self.assertIn("pacote inválido", str(ctx.exception))

    def test_missing_evidence_dir_warns_but_imports(self) -> None:
        package, _ = self._collect_and_export()
        _, store = self.destiny.open_db()
        stats = import_run(store, package, evidence_dir=self.destiny.home / "nao-existe")
        self.assertFalse(stats.skipped)
        self.assertTrue(stats.warnings)
        self.assertEqual(stats.evidence_files, 0)


if __name__ == "__main__":
    unittest.main()
