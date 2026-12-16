"""Testes do fechamento do ciclo de descoberta na MESMA rodada (D85).

Três peças:
* `Store.discovery_pending` — a fila da fase de fechamento: critério POR RODADA
  (fonte de descoberta nesta rodada + sem `dns_status` nela), nunca a existência
  global da entidade (§6.21/invariante 14);
* `web_seeds` — semente por `(host, porta)`: um host com dois serviços web não
  pode colapsar num valor só (o serviço esquecido sumiria da medição em silêncio);
* a fase de fechamento no pipeline — laço limitado de {dnsx_close -> httpx_close +
  tlsx_close}, com o excedente contado (`discovery_close_pendentes`), nunca sumido.
"""

from __future__ import annotations

import logging
import unittest

from asm.collectors.base import CollectorContext
from asm.collectors.webtargets import web_seeds
from asm.pipeline import run_scan
from tests.helpers import Sandbox, run_fixtures_v1


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
        self.cfg = self.sb.write_config()
        self.scope = self.sb.scope()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def ctx(self, run_id: int) -> CollectorContext:
        return CollectorContext(
            cfg=self.cfg, scope=self.scope, store=self.store, runner=None,
            conn=self.conn, run_id=run_id, logger=logging.getLogger("asm-test"),
        )


class DiscoveryPendingTest(_Base):
    def test_fila_e_por_fonte_tardia_e_por_rodada(self) -> None:
        run = self.store.start_run(self.scope, 1)

        def ob(key: str, label: str, attr: str, value: str) -> None:
            self.store.observe(run, key, "host", attr, value, label=label)

        # fontes tardias sem dns_status na rodada -> PENDENTES
        ob("host:a.example.com", "a.example.com", "source", "dnssec_walk")
        ob("host:b.example.com", "b.example.com", "source", "katana:crawl")
        ob("host:c.example.com", "c.example.com", "flag", "san_discovered")
        ob("host:d.example.com", "d.example.com", "source", "ptr")
        # resolvido NESTA rodada -> fora da fila (mesmo com fonte tardia)
        ob("host:e.example.com", "e.example.com", "source", "tlsx:san")
        ob("host:e.example.com", "e.example.com", "dns_status", "NOERROR")
        # fonte precoce (subfinder roda antes do dnsx) -> não é pendência de fechamento
        ob("host:f.example.com", "f.example.com", "source", "subfinder:crtsh")
        # excluído na rodada -> fora
        ob("host:g.example.com", "g.example.com", "source", "gau:wayback")
        self.store.mark_exclusion("host:g.example.com", "wildcard_dns_match")
        self.conn.commit()

        self.assertEqual(
            self.store.discovery_pending(run),
            ["a.example.com", "b.example.com", "c.example.com", "d.example.com"],
        )

    def test_fila_e_por_rodada_nao_por_existencia_global(self) -> None:
        """Entidade criada em rodada ANTERIOR não entra na fila da rodada corrente."""
        r1 = self.store.start_run(self.scope, 1)
        self.store.observe(r1, "host:velho.example.com", "host", "source", "gau:wayback",
                          label="velho.example.com")
        self.conn.commit()
        r2 = self.store.start_run(self.scope, 1)
        self.store.observe(r2, "host:novo.example.com", "host", "source", "dnssec_walk",
                           label="novo.example.com")
        self.conn.commit()
        # r1: velho é pendente (sem dns_status nela); r2: só novo
        self.assertEqual(self.store.discovery_pending(r1), ["velho.example.com"])
        self.assertEqual(self.store.discovery_pending(r2), ["novo.example.com"])


class WebSeedsTest(_Base):
    def _seeds(self, rows, limit: int = 0):
        run = self.store.start_run(self.scope, 1)
        for label, attr, value in rows:
            self.store.observe(run, f"host:{label}", "host", attr, value, label=label)
        self.conn.commit()
        return web_seeds(self.ctx(run), limit=limit)

    def test_host_com_dois_servicos_web_gera_duas_sementes(self) -> None:
        seeds, total, truncados = self._seeds([
            ("multi.example.com", "http_url", "https://multi.example.com"),
            ("multi.example.com", "http_scheme", "https"),
            ("multi.example.com", "http_port", "443"),
            ("multi.example.com", "http_url", "http://multi.example.com:8443"),
            ("multi.example.com", "http_scheme", "http"),
            ("multi.example.com", "http_port", "8443"),
        ])
        # o par exato vem do http_url: porta padrão fora da seed, 8443 dentro
        self.assertEqual(seeds, ["http://multi.example.com:8443", "https://multi.example.com"])
        self.assertEqual((total, truncados), (2, 0))

    def test_sem_http_url_cai_no_agregado_por_host(self) -> None:
        """Evidência antiga (só scheme+porta, sem url) mantém o comportamento anterior."""
        seeds, total, _ = self._seeds([
            ("h.example.com", "http_scheme", "http"),
            ("h.example.com", "http_port", "8080"),
        ])
        self.assertEqual(seeds, ["http://h.example.com:8080"])
        self.assertEqual(total, 1)

    def test_limite_conta_o_excedente(self) -> None:
        seeds, total, truncados = self._seeds([
            ("h.example.com", "http_url", "https://h.example.com"),
            ("h.example.com", "http_url", "https://h.example.com:8443"),
        ], limit=1)
        self.assertEqual(len(seeds), 1)
        self.assertEqual(total, 2)
        self.assertEqual(truncados, 1)


class ClosePhaseTest(_Base):
    """A fase de fechamento no pipeline: laço limitado e excedente contado."""

    def _fixtures(self) -> None:
        """Cadeia de SAN em 2 degraus: www -> novo2 -> novo3 (cada cert revela o próximo)."""
        subs, dns = run_fixtures_v1()
        dns["novo2.example.com"] = {"a": ["52.10.20.61"]}
        dns["novo3.example.com"] = {"a": ["52.10.20.62"]}
        self.sb.write_fixtures(subs, dns)
        self.sb.write_web_fixtures(
            web={
                "www.example.com": {"url": "https://www.example.com", "scheme": "https",
                                    "port": "443", "status_code": 200, "title": "Portal",
                                    "webserver": "nginx"},
                "novo2.example.com": {"url": "https://novo2.example.com", "scheme": "https",
                                      "port": "443", "status_code": 200, "title": "Novo2",
                                      "webserver": "nginx"},
            },
            tls={
                "www.example.com:443": {
                    "tls_version": "tls13", "issuer_cn": "Let's Encrypt",
                    "subject_cn": "www.example.com",
                    "subject_an": ["www.example.com", "novo2.example.com"],
                    "not_before": "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z",
                },
                "novo2.example.com:443": {
                    "tls_version": "tls13", "issuer_cn": "Let's Encrypt",
                    "subject_cn": "novo2.example.com",
                    "subject_an": ["novo2.example.com", "novo3.example.com"],
                    "not_before": "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z",
                },
            },
        )

    def _dns_status(self, run_id: int, host: str) -> list[str]:
        return [
            r["value"] for r in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? "
                "AND entity_key = ? AND attribute = 'dns_status'", (run_id, f"host:{host}")
            )
        ]

    def _cobertura(self, attr: str) -> list[str]:
        return self.store.current_attributes("domain:example.com").get(attr, [])

    def test_rounds_um_deixa_o_segundo_degrau_contado(self) -> None:
        """rounds=1: novo2 é resolvido E caracterizado; novo3 (do cert de novo2) fica
        pendente — contado em `discovery_close_pendentes`, nunca sumido."""
        self.cfg = self.sb.write_config(discovery_close_rounds=1)
        self._fixtures()
        summary = run_scan(self.cfg, self.scope, self.store)
        self.assertEqual(summary.status, "done", summary.warnings)

        self.assertEqual(self._dns_status(summary.run_id, "novo2.example.com"), ["NOERROR"])
        # caracterizado na mesma rodada (httpx_close)
        self.assertEqual(
            self.store.current_attributes("host:novo2.example.com").get("http_status"), ["200"]
        )
        # o degrau 2 descoberto na caracterização NÃO foi resolvido (limite de 1 rodada)
        self.assertEqual(self._dns_status(summary.run_id, "novo3.example.com"), [])
        self.assertEqual(self._cobertura("discovery_close_pendentes"), ["1"])
        self.assertEqual(self._cobertura("discovery_close_nomes"), ["1"])

    def test_rounds_dois_fecha_a_cadeia_toda(self) -> None:
        """rounds=2 (default): a cadeia www -> novo2 -> novo3 fecha na MESMA rodada."""
        self._fixtures()
        summary = run_scan(self.cfg, self.scope, self.store)
        self.assertEqual(summary.status, "done", summary.warnings)

        self.assertEqual(self._dns_status(summary.run_id, "novo2.example.com"), ["NOERROR"])
        self.assertEqual(self._dns_status(summary.run_id, "novo3.example.com"), ["NOERROR"])
        # novo3 também foi caracterizado (tinha fixture web? não — mas dnsx_close o resolveu)
        self.assertEqual(self._cobertura("discovery_close_pendentes"), ["0"])
        self.assertEqual(self._cobertura("discovery_close_nomes"), ["2"])

    def test_rounds_zero_desliga_o_fechamento(self) -> None:
        self.cfg = self.sb.write_config(discovery_close_rounds=0)
        self._fixtures()
        summary = run_scan(self.cfg, self.scope, self.store)
        self.assertEqual(summary.status, "done", summary.warnings)
        steps = [step["step"] for step in summary.steps]
        self.assertNotIn("dnsx_close", steps)
        # SAN continua registrado como descoberta (evidência), só não é resolvido aqui
        novo2 = self.store.current_attributes("host:novo2.example.com")
        self.assertIn("tlsx:san", novo2.get("source", []))
        self.assertEqual(self._cobertura("discovery_close_rounds"), ["0"])


if __name__ == "__main__":
    unittest.main()
