"""Separação entre "não existe" (NXDOMAIN) e "não medido" (resolver calado).

Medido em rodada real: dos 120 nomes que o coletor gravou como `no_answer`, **117 eram
NXDOMAIN**. Ou seja, a ferramenta não distingue silêncio de inexistência, e o alarme de
"DNS inconclusivo" acusava 47% de nomes mortos como se fosse colapso do resolver. Aqui o
RCODE é medido, e o teste garante que os dois casos viram fatos diferentes.
"""

from __future__ import annotations

import unittest
from unittest import mock

from asm.pipeline import run_scan
from tests.helpers import Sandbox, run_fixtures_v1


class DnsVerifyTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
        self.cfg = self.sb.write_config(dns_verify=True, dns_verify_max=100)
        self.scope = self.sb.scope()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def _status(self, run_id: int, host: str) -> set[str]:
        return {
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND entity_key = ? "
                "AND attribute = 'dns_status'",
                (run_id, f"host:{host}"),
            )
        }

    def test_nxdomain_e_silencio_viram_fatos_diferentes(self) -> None:
        subs, dns = run_fixtures_v1()
        # dois nomes de fonte passiva que NÃO existem no DNS: um não existe (NXDOMAIN),
        # o outro o resolver deixa em silêncio
        self.sb.write_fixtures(subs + [("ghost.example.com", "crtsh"), ("silent.example.com", "crtsh")], dns)
        self.sb.write_web_fixtures({}, {})

        def falso_rcode(name: str, server: str, timeout: float = 4.0) -> str:
            return "NXDOMAIN" if name.startswith("ghost.") else "no_answer"

        with mock.patch("asm.collectors.dnsx._rcode_query", falso_rcode):
            summary = run_scan(self.cfg, self.scope, self.store)
        self.assertEqual(summary.status, "done", summary.warnings)

        self.assertEqual(self._status(summary.run_id, "ghost.example.com"), {"NXDOMAIN"})
        self.assertEqual(self._status(summary.run_id, "silent.example.com"), {"no_answer"})
        # contagem fica auditável no escopo
        rcodes = {
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND attribute = 'dns_rcode'",
                (summary.run_id,),
            )
        }
        self.assertEqual(rcodes, {"NXDOMAIN=1", "no_answer=1"})

    def test_apenas_silencio_conta_como_inconclusivo(self) -> None:
        """O alarme de medição não pode acusar nome morto: NXDOMAIN é RESPOSTA."""
        from asm.audit import audit_run

        subs, dns = run_fixtures_v1()
        self.sb.write_fixtures(subs + [("ghost.example.com", "crtsh")], dns)
        self.sb.write_web_fixtures({}, {})
        cfg = self.sb.write_config(dns_verify=True, dns_verify_max=100, audit_min_inputs=1)
        with mock.patch(
            "asm.collectors.dnsx._rcode_query", lambda n, s, timeout=4.0: "NXDOMAIN"
        ):
            summary = run_scan(cfg, self.scope, self.store)

        report = audit_run(self.store, summary.run_id, cfg)
        self.assertEqual(report.inconclusive.get("unanswered", 0), 0)
        self.assertEqual(report.inconclusive["verdict"], "ok")
        self.assertFalse(any("não respondeu" in m for m in report.reasons))

    def test_probe_limitado_registra_o_que_ficou_de_fora(self) -> None:
        subs, dns = run_fixtures_v1()
        self.sb.write_fixtures(subs + [(f"g{i}.example.com", "crtsh") for i in range(5)], dns)
        self.sb.write_web_fixtures({}, {})
        cfg = self.sb.write_config(dns_verify=True, dns_verify_max=2)
        with mock.patch(
            "asm.collectors.dnsx._rcode_query", lambda n, s, timeout=4.0: "NXDOMAIN"
        ):
            summary = run_scan(cfg, self.scope, self.store)
        statuses = [
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND attribute = 'dns_status' "
                "AND entity_key LIKE 'host:g%'",
                (summary.run_id,),
            )
        ]
        self.assertEqual(statuses.count("NXDOMAIN"), 2)   # teto respeitado
        self.assertEqual(statuses.count("no_answer"), 3)  # resto marcado como não medido


if __name__ == "__main__":
    unittest.main()
