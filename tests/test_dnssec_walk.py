"""dnssec_walk: a zona DNS é enumerável?

O que estes testes travam (e por quê):

1. **`sem_dnssec`** — zona sem DNSKEY não tem NSEC/NSEC3: não é "walk falhou", é fato.
2. **`nsec3`** — hash em vez de nome: não se anda. Dizer "nada encontrado" aqui seria mentir.
3. **`black_lies`** — NSEC com cobertura mínima sintetizada (`\\000.`): defesa anti-walk
   explícita (Route53, Cloudflare). É o caso medido na zona real do parque.
4. **`nsec`** — NSEC "de verdade": o coletor ANDA a corrente e grava os nomes como `host:`.

E o mais importante: o coletor **só afirma "não enumerável" quando provou o motivo** —
falha de `dig` vira `indeterminado`, nunca silêncio.
"""

from __future__ import annotations

import unittest
from unittest import mock

from asm.pipeline import run_scan
from tests.helpers import Sandbox, run_fixtures_v1

CIDR = {"range": "52.10.20.0/24", "authorized_by": "ROE-TESTE-001"}
DNSKEY = "256 3 13 ZmFrZS1rZXk=\n257 3 13 ZmFrZS1rZXk=\n"


class DnssecWalkTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def _scan(self, dig_map: dict[str, str], **cfg_extra):
        cfg_extra.setdefault("endpoint_discovery_mode", "off")
        self.cfg = self.sb.write_config(**cfg_extra)
        scope = self.sb.scope("exemplo", tier_max=1, cidrs=[CIDR])
        subs, dns = run_fixtures_v1()
        self.sb.write_fixtures(subs, dns)
        self.sb.write_dig_fixtures(dig_map)
        return run_scan(
            self.cfg, scope, self.store, only=["dnssec_walk"], skip=["subfinder"]
        )

    def _zona(self, run_id: int, attribute: str) -> set[str]:
        return {
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND attribute = ? "
                "AND entity_key = 'domain:example.com'",
                (run_id, attribute),
            )
        }

    def _hosts_criados(self, run_id: int) -> set[str]:
        return {
            row["label"]
            for row in self.conn.execute(
                "SELECT DISTINCT e.label AS label FROM run_observations o "
                "JOIN entities e ON e.entity_key = o.entity_key "
                "WHERE o.run_id = ? AND o.attribute = 'source' AND o.value = 'dnssec_walk'",
                (run_id,),
            )
        }

    def test_sem_dnskey_e_fato_nao_falha(self) -> None:
        summary = self._scan({})
        self.assertEqual(self._zona(summary.run_id, "dnssec_status"), {"sem_dnssec"})
        self.assertEqual(self._hosts_criados(summary.run_id), set())

    def test_nsec3_nao_e_andavel(self) -> None:
        summary = self._scan(
            {
                "example.com DNSKEY": DNSKEY,
                "prova:example.com": (
                    "ABC123.example.com. 900 IN NSEC3 1 1 0 - DEF456 A RRSIG\n"
                ),
            }
        )
        self.assertEqual(self._zona(summary.run_id, "dnssec_status"), {"nsec3"})
        self.assertEqual(self._hosts_criados(summary.run_id), set())

    def test_black_lies_bloqueia_a_caminhada(self) -> None:
        """Cobertura mínima (`\\000.`): a zona é assinada, mas NÃO revela o vizinho."""
        summary = self._scan(
            {
                "example.com DNSKEY": DNSKEY,
                "prova:example.com": (
                    "naoexiste.example.com. 300 IN NSEC \\000.naoexiste.example.com. "
                    "RRSIG NSEC\n"
                ),
            }
        )
        self.assertEqual(self._zona(summary.run_id, "dnssec_status"), {"black_lies"})
        self.assertEqual(self._hosts_criados(summary.run_id), set())

    def test_nsec_real_enumera_a_zona(self) -> None:
        """NSEC de verdade: a corrente é percorrida e os nomes viram `host:`."""
        summary = self._scan(
            {
                "example.com DNSKEY": DNSKEY,
                # a prova devolve o NSEC do nome que ANTECEDE o rótulo aleatório
                "prova:example.com": (
                    "www.example.com. 300 IN NSEC api.example.com. A RRSIG\n"
                ),
                "www.example.com NSEC": (
                    "www.example.com. 300 IN NSEC api.example.com. A RRSIG\n"
                ),
                "api.example.com NSEC": (
                    "api.example.com. 300 IN NSEC mail.example.com. A RRSIG\n"
                ),
                "mail.example.com NSEC": (
                    "mail.example.com. 300 IN NSEC example.com. A RRSIG\n"
                ),
            }
        )
        self.assertEqual(self._zona(summary.run_id, "dnssec_status"), {"nsec"})
        self.assertEqual(self._zona(summary.run_id, "dnssec_walk_names"), {"3"})
        self.assertEqual(
            self._hosts_criados(summary.run_id),
            {"www.example.com", "api.example.com", "mail.example.com"},
        )

    def test_zero_passos_significa_sem_teto_e_prazo_e_explicitado(self) -> None:
        data = {
            "example.com DNSKEY": DNSKEY,
            "prova:example.com": "www.example.com. 300 IN NSEC api.example.com. A RRSIG\n",
            "www.example.com NSEC": "www.example.com. 300 IN NSEC api.example.com. A RRSIG\n",
            "api.example.com NSEC": "api.example.com. 300 IN NSEC example.com. A RRSIG\n",
        }
        summary = self._scan(data, dnssec_walk_max_steps=0)
        self.assertEqual(self._zona(summary.run_id, "dnssec_walk_names"), {"2"})
        self.assertEqual(self._zona(summary.run_id, "dnssec_walk_truncated"), set())
        with mock.patch("asm.collectors.dnssec_walk.time") as clock:
            clock.monotonic.side_effect = [0, 2]
            timed = self._scan(data, dnssec_walk_max_steps=0, dnssec_walk_step_timeout_s=1)
        self.assertEqual(self._zona(timed.run_id, "dnssec_walk_truncated"), {"sim"})
        self.assertTrue(any(s["step"] == "dnssec_walk" and s["status"] == "done_with_errors" for s in timed.steps))

    def test_dig_ausente_nao_vira_silencio(self) -> None:
        """Sem ferramenta, a etapa é indeterminada — nunca 'zona não enumerável'."""
        summary = self._scan({}, tools_override={"dig": "/nonexistent/dig"})
        self.assertEqual(self._zona(summary.run_id, "dnssec_status"), {"indeterminado"})
        self.assertIn(
            "dig",
            " ".join(self._zona(summary.run_id, "dnssec_motivo")),
        )

    def test_prova_registrada_com_procedencia(self) -> None:
        summary = self._scan({"example.com DNSKEY": DNSKEY})
        runs = [
            row["argv_json"]
            for row in self.conn.execute(
                "SELECT argv_json FROM tool_runs WHERE run_id = ? AND tool = 'dig'",
                (summary.run_id,),
            )
        ]
        self.assertTrue(runs)
        # a consulta ao autoritativo é `+norecurse` — sem isso o recursivo esconde o NSEC
        self.assertTrue(all("+norecurse" in argv for argv in runs), runs)
