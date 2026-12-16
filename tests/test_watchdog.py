"""Watchdog de progresso: etapa TRAVADA não pode pendurar a rodada.

Medido na rodada 7: o `whatweb` prendeu as 4 threads em `SYN-SENT` para um IP do escopo
(três hosts resolviam para ele — IP que engole pacote no IPv4, mas responde por IPv6) e ficou
>1 h sem produzir linha. O `--open-timeout 15` do WhatWeb **não** abortou o connect, e o prazo
absoluto da etapa (12 h) só iria cortar no dia seguinte. O que existia para detectar isso era
o prazo; o que faltava era olhar o PROGRESSO.
"""

from __future__ import annotations

import logging
import unittest
from pathlib import Path

from asm.collectors.base import Collector, CollectorContext
from asm.runner import Runner
from tests.helpers import Sandbox

TRAVA = '''#!/usr/bin/env python3
import json, sys, time
if "-version" in sys.argv or "--version" in sys.argv:
    print("trava v1"); raise SystemExit(0)
print(json.dumps({"host": "h1.example.com", "n": 1}), flush=True)
time.sleep(300)          # trava: nenhuma saída nova
for i in range(5):
    print(json.dumps({"host": f"h{i}.example.com", "n": i}), flush=True)
'''

FLUI = '''#!/usr/bin/env python3
import json, sys, time
if "-version" in sys.argv or "--version" in sys.argv:
    print("flui v1"); raise SystemExit(0)
for i in range(6):
    print(json.dumps({"host": f"h{i}.example.com", "n": i}), flush=True)
    time.sleep(1)
'''


class _Coletor(Collector):
    name = "lento"
    tool = "httpx"          # nome conhecido pela política; o binário é o script do teste
    tier = 1

    def __init__(self, script: Path) -> None:
        self.script = script

    def targets(self, ctx: CollectorContext) -> list[str]:
        return ["alvo.example.com"]

    def argv(self, ctx: CollectorContext, input_path: Path) -> list[str]:
        return [str(self.script)]

    def parse(self, ctx, result, inputs):
        for obj in result.json_lines():
            yield (f"host:{obj['host']}", "host", obj["host"], "marcador", str(obj["n"]))


class WatchdogTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
        self.cfg = self.sb.write_config(observe_batch_lines=1, tool_timeout_s=600,
                                        step_idle_timeout_s=3, progress_interval_s=1)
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

    def _script(self, nome: str, conteudo: str) -> Path:
        caminho = self.sb.bin_dir / nome
        caminho.write_text(conteudo, encoding="utf-8")
        caminho.chmod(0o755)
        return caminho

    def test_etapa_travada_e_interrompida_com_parcial_preservado(self) -> None:
        stats = _Coletor(self._script("trava", TRAVA)).run(self._ctx())
        self.assertEqual(stats.status, "stalled", stats.reason)
        linha = self.conn.execute(
            "SELECT status, error, stdout_lines FROM tool_runs WHERE run_id = ?",
            (self.run_id,),
        ).fetchone()
        self.assertEqual(linha["status"], "stalled")
        self.assertIn("pendurada", linha["error"])
        self.assertEqual(linha["stdout_lines"], 1)
        # o que já tinha sido medido ficou (D47)
        marcadores = {
            r["value"]
            for r in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND attribute = 'marcador'",
                (self.run_id,),
            )
        }
        self.assertEqual(marcadores, {"1"})

    def test_etapa_que_flui_nao_e_interrompida(self) -> None:
        stats = _Coletor(self._script("flui", FLUI)).run(self._ctx())
        self.assertEqual(stats.status, "ok", stats.reason)
        marcadores = {
            r["value"]
            for r in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND attribute = 'marcador'",
                (self.run_id,),
            )
        }
        self.assertEqual(len(marcadores), 6)


if __name__ == "__main__":
    unittest.main()
