"""Persistência incremental: etapa morta aos 29 de 30 minutos não pode deixar ZERO fato.

Antes: evidência e observações só eram gravadas no fim. Um `kill` (timeout, queda, Ctrl-C)
perdia tudo — inclusive a prova de que a etapa rodou.
Agora: o arquivo de evidência, o sha256, a contagem e a linha em `tool_runs` nascem no
primeiro segundo, e cada lote de linhas vira fato assim que chega.
"""

from __future__ import annotations

import logging
import unittest
from pathlib import Path

from asm.pipeline import run_scan
from asm.runner import Runner
from asm.collectors.base import Collector, CollectorContext
from asm.store import Store
from asm.config import Config
from tests.helpers import Sandbox, run_fixtures_v1

SCRIPT = '''#!/usr/bin/env python3
import json, sys, time
if "-version" in sys.argv or "--version" in sys.argv:
    print("lento v1")
    raise SystemExit(0)
for i in range(10):
    print(json.dumps({"host": f"h{i}.example.com", "n": i}), flush=True)
    time.sleep(0.5)
time.sleep(30)
'''


class _ColetorLento(Collector):
    """Coletor mínimo: uma observação por linha JSONL (é o que o lote precisa provar)."""

    name = "lento"
    tool = "httpx"          # nome conhecido pela política; o binário é o script do teste
    tier = 1

    def __init__(self, script: Path, orcamento: int = 60) -> None:
        self.script = script
        self.orcamento = orcamento

    def targets(self, ctx: CollectorContext) -> list[str]:
        return ["alvo.example.com"]

    def argv(self, ctx: CollectorContext, input_path: Path) -> list[str]:
        return [str(self.script)]

    def timeout_s(self, ctx: CollectorContext) -> int:
        return self.orcamento

    def parse(self, ctx, result, inputs):
        for obj in result.json_lines():
            yield (f"host:{obj['host']}", "host", obj["host"], "marcador", str(obj["n"]))


class IncrementalTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
        self.script = self.sb.bin_dir / "lento"
        self.script.write_text(SCRIPT, encoding="utf-8")
        self.script.chmod(0o755)
        self.cfg = self.sb.write_config(
            tools={"httpx": str(self.script)}, observe_batch_lines=2, tool_timeout_s=60
        )
        self.scope = self.sb.scope()
        self.conn, self.store = self.sb.open_db()
        self.run_id = self.store.start_run(self.scope, 1, config_hash="t", status="running")

    def tearDown(self) -> None:
        self.sb.cleanup()

    def _ctx(self) -> CollectorContext:
        run_dir = Path(self.cfg.run_dir(self.run_id))
        runner = Runner(
            self.conn, self.cfg, self.scope, self.run_id, run_dir, logger=logging.getLogger("asm")
        )
        return CollectorContext(
            cfg=self.cfg,
            scope=self.scope,
            store=self.store,
            runner=runner,
            conn=self.conn,
            run_id=self.run_id,
            logger=logging.getLogger("asm"),
        )

    def test_etapa_morta_preserva_evidencia_e_fatos(self) -> None:
        stats = _ColetorLento(self.script, orcamento=3).run(self._ctx())
        # o passo é morto pelo orçamento (o script dorme 30 s no fim)
        self.assertEqual(stats.status, "timeout")

        linhas = {
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND attribute = 'marcador'",
                (self.run_id,),
            )
        }
        self.assertGreaterEqual(len(linhas), 2, "nenhum lote foi persistido antes da morte")
        self.assertLess(len(linhas), 10, "o teste não exercitou a morte no meio")

        # proveniência existe, com status de falha e o que foi realmente escrito
        linha = self.conn.execute(
            "SELECT status, stdout_lines, stdout_sha256, stdout_path FROM tool_runs "
            "WHERE run_id = ? AND step = 'lento'",
            (self.run_id,),
        ).fetchone()
        self.assertEqual(linha["status"], "timeout")
        self.assertGreater(linha["stdout_lines"], 0)
        self.assertTrue(linha["stdout_sha256"])
        arquivo = Path(linha["stdout_path"])
        self.assertTrue(arquivo.exists() and arquivo.stat().st_size > 0)
        # o parcial foi aproveitado: o total observado casa com o que foi persistido
        self.assertLessEqual(len(linhas), linha["stdout_lines"])

    def test_etapa_que_termina_observa_tudo_uma_vez(self) -> None:
        """Lote + cauda não podem contar em dobro."""
        rapido = self.sb.bin_dir / "rapido"
        rapido.write_text(
            '#!/usr/bin/env python3\nimport json,sys\n'
            'if "-version" in sys.argv: print("x v1"); raise SystemExit(0)\n'
            'for i in range(3): print(json.dumps({"host": f"h{i}.example.com", "n": i}), flush=True)\n',
            encoding="utf-8",
        )
        rapido.chmod(0o755)
        self.cfg = self.sb.write_config(tools={"httpx": str(rapido)}, observe_batch_lines=2)
        stats = _ColetorLento(rapido).run(self._ctx())
        self.assertEqual(stats.status, "ok", stats.messages)
        marcadores = sorted(
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND attribute = 'marcador'",
                (self.run_id,),
            )
        )
        self.assertEqual(marcadores, ["0", "1", "2"])   # cada linha, uma vez


if __name__ == "__main__":
    unittest.main()
