"""Passo longo precisa dar sinal de vida — e timeout precisa preservar o parcial.

Motivo: uma rodada real tem passo de 15 min (httpx) e a interface ficava muda até o fim.
A leitura em fluxo resolve isso sem mudar o dado: mesmo arquivo de evidência, mesmo sha256.
O risco da mudança (trocar `subprocess.run` por leitura em fluxo) é justamente o timeout —
por isso os dois comportamentos estão testados aqui.
"""

from __future__ import annotations

import logging
import unittest
from pathlib import Path

from asm.config import Config
from asm.runner import Runner
from tests.helpers import Sandbox, run_fixtures_v1

SCRIPT = '''#!/usr/bin/env python3
import sys, time
if "-version" in sys.argv or "--version" in sys.argv:
    print("slowtool v1")
    raise SystemExit(0)
print("primeira linha", flush=True)
time.sleep(2)
print("segunda linha", flush=True)
time.sleep(8)
print("terceira linha", flush=True)
'''


class RunnerProgressTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
        self.script = self.sb.bin_dir / "slowtool"
        self.script.write_text(SCRIPT, encoding="utf-8")
        self.script.chmod(0o755)
        self.cfg = self.sb.write_config(tools={"httpx": str(self.script)})
        self.scope = self.sb.scope()
        self.conn, self.store = self.sb.open_db()
        self.run_id = self.store.start_run(self.scope, 1, config_hash="t", status="running")
        self.log = logging.getLogger("asm")

    def tearDown(self) -> None:
        self.sb.cleanup()

    def _runner(self, cfg: Config | None = None) -> Runner:
        conf = cfg or self.cfg
        return Runner(
            self.conn,
            conf,
            self.scope,
            self.run_id,
            Path(conf.run_dir(self.run_id)),
            logger=self.log,
        )

    def test_timeout_preserva_a_saida_parcial(self) -> None:
        resultado = self._runner().run(
            step="lento",
            tool="httpx",
            argv=[str(self.script)],
            targets=["example.com"],
            timeout_s=3,
        )
        self.assertEqual(resultado.status, "timeout")
        # A saída vive no ARQUIVO, não em memória (um crawl de 869 MB pediria ~8 GB de RAM
        # se o runner a trouxesse de volta). `stdout_text()` é a leitura explícita.
        self.assertEqual(resultado.stdout, "")
        self.assertIn("primeira linha", resultado.stdout_text())   # o que saiu, saiu
        self.assertNotIn("terceira linha", resultado.stdout_text())
        self.assertTrue(resultado.stdout_path)
        self.assertTrue(Path(resultado.stdout_path).exists())

    def test_sem_timeout_guarda_tudo(self) -> None:
        resultado = self._runner().run(
            step="lento",
            tool="httpx",
            argv=[str(self.script)],
            targets=["example.com"],
            timeout_s=30,
        )
        self.assertEqual(resultado.status, "ok")
        self.assertIn("terceira linha", resultado.stdout_text())
        self.assertEqual(resultado.stdout_lines, 3)

    def test_heartbeat_aparece_em_passo_longo(self) -> None:
        cfg = self.sb.write_config(tools={"httpx": str(self.script)}, progress_interval_s=1)
        with self.assertLogs("asm", level="INFO") as captura:
            self._runner(cfg).run(
                step="lento",
                tool="httpx",
                argv=[str(self.script)],
                targets=["example.com"],
                timeout_s=30,
            )
        texto = "\n".join(captura.output)
        self.assertTrue(
            "primeira saída" in texto or "linha(s) recebida(s)" in texto,
            f"nenhum sinal de progresso no log: {texto}",
        )


if __name__ == "__main__":
    unittest.main()
