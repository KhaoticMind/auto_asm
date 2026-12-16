"""Regressão: dependência por CAMADA LÓGICA e cobertura da varredura de porta.

Dois defeitos medidos em rodada real:

1. **tlsx dependia do sucesso do httpx.** Numa rodada em que o httpx devolveu 39 linhas
   de 868 nomes, o tlsx recebeu 15 alvos — certificado TLS não depende de HTTP ter
   respondido. Pior: o "fallback" existente só ligava se o httpx devolvesse **zero**, de
   modo que um sucesso *parcial* desligava a completude em silêncio.
2. **Varredura de porta só via IP que tinha nome** e o que não era varrido não virava
   registro nenhum: ativo só-IP (VIP, gerência, appliance) invisível, e silêncio virando
   "não existe".
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from asm.pipeline import run_scan
from asm.report import build_report
from asm.scope import ScopeError
from tests.helpers import Sandbox, run_fixtures_v1

CIDR_TESTE = {"range": "52.10.20.0/24", "authorized_by": "ROE-TESTE-001"}


class FanoutTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
        self.cfg = self.sb.write_config()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    # ------------------------------------------------------------------ helpers

    def _escopo(self, **extra):
        return self.sb.scope("exemplo", **extra)

    def _fixtures(self, web: dict[str, dict] | None = None, tls=None, extra_dns=None):
        subs, dns = run_fixtures_v1()
        dns = dict(dns)
        for host, rec in (extra_dns or {}).items():
            subs = subs + [(host, "crtsh")]
            dns[host] = rec
        self.sb.write_fixtures(subs, dns)
        self.sb.write_web_fixtures(web or {}, tls or {})

    def _tool_runs(self, run_id: int) -> dict[str, dict]:
        return {row["step"]: row for row in self.store.tool_runs_for(run_id)}

    def _step(self, summary, name: str) -> dict:
        return next(s for s in summary.steps if s["step"] == name)

    def _entradas(self, summary) -> str:
        """Todo texto de entrada (`.in`) gravado na rodada — evidência do que foi pedido."""
        return "\n".join(
            path.read_text()
            for path in sorted(Path(summary.run_dir).glob("*.in"))
        )

    def _attrs(self, run_id: int, attribute: str, entity: str = "domain:example.com"):
        return {
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND entity_key = ? "
                "AND attribute = ?",
                (run_id, entity, attribute),
            )
        }

    # ------------------------------------------------------------------ tlsx

    def test_tlsx_nao_depende_do_sucesso_do_httpx(self) -> None:
        """O defeito exato: httpx responde 1 host; o tlsx tem de testar TODOS com A/AAAA."""
        self._fixtures(web={"www.example.com": {"url": "https://www.example.com", "scheme": "https",
                                                "port": "443", "status_code": 200}})
        summary = run_scan(self.cfg, self._escopo(), self.store)
        self.assertEqual(summary.status, "done", summary.warnings)

        runs = self._tool_runs(summary.run_id)
        # 5 hosts com A nesta altura (o host de wildcard só é excluído na classificação,
        # que roda depois da coleta) — o número importa menos que a RELAÇÃO entre as etapas
        self.assertEqual(runs["httpx"]["input_count"], 5)
        self.assertEqual(runs["httpx"]["stdout_lines"], 1)     # só um respondeu
        # o tlsx segue a camada de ENDEREÇO, não o sucesso do httpx: 5, não 1
        self.assertEqual(runs["tlsx"]["input_count"], 5)
        texto = self._entradas(summary)
        for host in ("api.example.com:443", "mail.example.com:443", "www.example.com:443"):
            self.assertIn(host, texto)

    def test_tlsx_cobre_host_so_com_AAAA(self) -> None:
        """Camada de endereço é A **ou** AAAA: host só-IPv6 também tem certificado."""
        self._fixtures(extra_dns={"v6.example.com": {"aaaa": ["2001:db8::1"]}})
        summary = run_scan(self.cfg, self._escopo(), self.store)
        runs = self._tool_runs(summary.run_id)
        self.assertEqual(runs["tlsx"]["input_count"], 6)      # 5 com A + 1 só com AAAA
        self.assertIn("v6.example.com:443", self._entradas(summary))

    # ------------------------------------------------------------------ cobertura de porta

    def test_preflight_recusa_faixa_sem_procedencia(self) -> None:
        """Faixa sem `authorized_by` falha ANTES de coletar — e sem criar rodada."""
        self._fixtures()
        scope = self._escopo(tier_max=2, cidrs=["52.10.20.0/24"])   # string legada
        with self.assertRaises(ScopeError) as ctx:
            run_scan(self.cfg, scope, self.store)
        self.assertIn("authorized_by", str(ctx.exception))
        self.assertEqual(self.store.list_runs(), [])


if __name__ == "__main__":
    unittest.main()
