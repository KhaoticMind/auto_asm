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

# 8 linhas em ~4 s (> step_idle_timeout_s=3 do setUp): dura mais que o limiar de
# ociosidade, mas produz saída o tempo todo — NÃO pode ser interrompida.
FLUI_LENTA = '''#!/usr/bin/env python3
import json, sys, time
if "-version" in sys.argv or "--version" in sys.argv:
    print("flui v1"); raise SystemExit(0)
for i in range(8):
    print(json.dumps({"host": f"h{i}.example.com", "n": i}), flush=True)
    time.sleep(0.5)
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


class _ColetorSemStream(_Coletor):
    """`batch_parse=False` ⇒ o template passa `on_lines=None` (caso de nmap, nmap_sweep,
    wildcard e do ptr_lookup com run() próprio): a fila de observação fica VAZIA para
    sempre. Medido na rodada 2: o watchdog olhava só a fila e matou o `ptr_lookup` do
    /16 inteiro aos 1800 s exatamente — "sem saída nova por 1800s" — com output
    chegando até o tick de 1770 s. O progresso do PROCESSO (linhas lidas do pipe) tem
    de contar como saída, não só o consumo da fila."""

    batch_parse = False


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

    def test_sem_streaming_que_flui_nao_e_interrompida(self) -> None:
        """Rodada 2: ptr_lookup do /16 morreu aos 1800 s 'sem saída nova' com output
        fluindo. Etapa SEM streaming (fila sempre vazia) que produz saída tem de
        sobreviver — o watchdog mede progresso do processo, não da fila."""
        stats = _ColetorSemStream(self._script("flui_lenta", FLUI_LENTA)).run(self._ctx())
        self.assertEqual(stats.status, "ok", stats.reason)
        marcadores = {
            r["value"]
            for r in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND attribute = 'marcador'",
                (self.run_id,),
            )
        }
        self.assertEqual(len(marcadores), 8)

    def test_sem_streaming_travada_continua_sendo_interrompida(self) -> None:
        """O propósito original do watchdog (rodada 7: whatweb preso em SYN-SENT)
        continua valendo para etapa sem streaming: trava REAL é interrompida."""
        stats = _ColetorSemStream(self._script("trava_ns", TRAVA)).run(self._ctx())
        self.assertEqual(stats.status, "stalled", stats.reason)
        linha = self.conn.execute(
            "SELECT status, stdout_lines FROM tool_runs WHERE run_id = ?",
            (self.run_id,),
        ).fetchone()
        self.assertEqual(linha["status"], "stalled")
        self.assertEqual(linha["stdout_lines"], 1)


if __name__ == "__main__":
    unittest.main()
