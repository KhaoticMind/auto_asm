"""Contador de etapa que ESTOURA o tempo não pode contar duas vezes.

Medido na rodada 5: `known_present` 4286 contra 2143 fatos no banco, e `whatweb_measured`
3268 contra ~1634. Os FATOS estavam certos (o store deduplica); os AGREGADOS mentiam — e é o
agregado que o audit e o relatório leem. Causa: no caminho de timeout, `parse` era chamado
sobre a saída INTEIRA, depois de os lotes já terem rodado o mesmo `parse`.
"""

from __future__ import annotations

import logging
import unittest
from pathlib import Path

from asm.collectors.base import Collector, CollectorContext
from asm.runner import Runner
from tests.helpers import Sandbox

SCRIPT = '''#!/usr/bin/env python3
import json, sys, time
if "-version" in sys.argv or "--version" in sys.argv:
    print("lento v1")
    raise SystemExit(0)
for i in range(10):
    print(json.dumps({"host": f"h{i}.example.com", "n": i}), flush=True)
    time.sleep(0.7)
time.sleep(30)
'''


class _ColetorQueConta(Collector):
    """Guarda cada linha vista num contador de ESTADO e publica o total como agregado."""

    name = "conta"
    tool = "httpx"          # nome conhecido pela política; o binário é o script do teste
    tier = 1

    def __init__(self, script: Path, orcamento: int = 3) -> None:
        self.script = script
        self.orcamento = orcamento
        self.lidas: list[str] = []

    def targets(self, ctx: CollectorContext) -> list[str]:
        return ["alvo.example.com"]

    def argv(self, ctx: CollectorContext, input_path: Path) -> list[str]:
        return [str(self.script)]

    def timeout_s(self, ctx: CollectorContext) -> int:
        return self.orcamento

    def parse(self, ctx, result, inputs):
        for obj in result.json_lines():
            self.lidas.append(obj["host"])
            yield (f"host:{obj['host']}", "host", obj["host"], "marcador", str(obj["n"]))

    def extra_observations(self, ctx):
        yield ("domain:example.com", "domain", "example.com", "total_lidas", str(len(self.lidas)))
        return


class ContadorNaoDobraTest(unittest.TestCase):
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
        runner = Runner(
            self.conn, self.cfg, self.scope, self.run_id,
            Path(self.cfg.run_dir(self.run_id)), logger=logging.getLogger("asm"),
        )
        return CollectorContext(
            cfg=self.cfg, scope=self.scope, store=self.store, runner=runner,
            conn=self.conn, run_id=self.run_id, logger=logging.getLogger("asm"),
        )

    def test_agregado_de_etapa_estourada_conta_uma_vez(self) -> None:
        coletor = _ColetorQueConta(self.script, orcamento=3)
        stats = coletor.run(self._ctx())
        self.assertEqual(stats.status, "timeout")

        fatos = {
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND attribute = 'marcador'",
                (self.run_id,),
            )
        }
        total = self.conn.execute(
            "SELECT value FROM run_observations WHERE run_id = ? AND attribute = 'total_lidas'",
            (self.run_id,),
        ).fetchone()["value"]
        # o agregado tem de ser EXATAMENTE o número de fatos distintos gravados
        self.assertEqual(int(total), len(fatos), f"agregado={total} fatos={len(fatos)}")
        self.assertEqual(len(coletor.lidas), len(fatos))
        self.assertLess(len(fatos), 10, "o teste não exercitou a morte no meio")


if __name__ == "__main__":
    unittest.main()
