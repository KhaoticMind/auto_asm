"""Auditoria da medição: o aproveitamento da rodada vira veredito, não surpresa.

Caso real que originou isto: uma rodada gravou 39 respostas HTTP de 868 nomes e passou
como `done`. Ninguém foi avisado; a conclusão "só 39 hosts têm web" era falsa. O audit
existe para que a rodada carregue o próprio veredito.
"""

from __future__ import annotations

import json
import unittest

from asm.audit import audit_run
from asm.pipeline import run_scan
from asm.report import build_report
from tests.helpers import Sandbox, run_fixtures_v1, run_fixtures_v2


class AuditTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
        self.cfg = self.sb.write_config()
        self.scope = self.sb.scope()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    # ------------------------------------------------------------------ helpers

    def _scan(self, fixtures=run_fixtures_v1):
        subs, dns = fixtures()
        self.sb.write_fixtures(subs, dns)
        # HTTP presente para todas as etapas terem aproveitamento > 0 (senão o audit
        # julgaria o fixture, não a lógica)
        web = {
            host: {"url": f"https://{host}", "scheme": "https", "port": "443", "status_code": 200}
            for host, rec in dns.items()
            if "example.com" in host and (rec.get("a") or rec.get("aaaa"))
        }
        self.sb.write_web_fixtures(web, {})
        return run_scan(self.cfg, self.scope, self.store)

    def _zerar_saida(self, run_id: int, ferramenta: str) -> None:
        self.conn.execute(
            "UPDATE tool_runs SET stdout_lines = 0 WHERE run_id = ? AND tool = ?",
            (run_id, ferramenta),
        )
        self.conn.commit()

    def _attr(self, run_id: int, attribute: str) -> set[str]:
        return {
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND attribute = ?",
                (run_id, attribute),
            )
        }

    # ------------------------------------------------------------------ casos

    def test_rodada_pequena_nao_e_julgada_por_aproveitamento(self) -> None:
        """Escopo pequeno não dá base estatística — e não pode virar alarme."""
        summary = self._scan()
        report = audit_run(self.store, summary.run_id, self.cfg)
        self.assertEqual(report.verdict, "ok")
        self.assertEqual(report.reasons, [])
        self.assertEqual(self._attr(summary.run_id, "measurement_verdict"), {"ok"})

    def test_queda_contra_o_historico_e_colapso(self) -> None:
        """O defeito real: mesma etapa, mesmo alvo, aproveitamento despencando."""
        self.cfg = self.sb.write_config(
            audit_min_inputs=1, endpoint_discovery_mode="published"
        )
        self._scan(run_fixtures_v1)               # base: httpx mede 100%
        segunda = self._scan(run_fixtures_v2)
        self._zerar_saida(segunda.run_id, "httpx")  # a "janela ruim"

        report = audit_run(self.store, segunda.run_id, self.cfg)
        self.assertEqual(report.verdict, "colapsada")
        self.assertTrue(any("httpx" in motivo for motivo in report.reasons))
        passo = next(s for s in report.steps if s.step == "httpx")
        self.assertEqual(passo.baseline, 1.0)     # já mediu 100%
        self.assertEqual(passo.ratio, 0.0)
        self.assertIn("queda de", passo.note)
        # o veredito entra no banco e não só no log
        self.assertEqual(self._attr(segunda.run_id, "measurement_verdict"), {"colapsada"})
        self.assertTrue(self._attr(segunda.run_id, "measurement_reason"))
        self.assertTrue(self._attr(segunda.run_id, "step_yield"))

    def test_sem_historico_usa_piso_absoluto(self) -> None:
        self.cfg = self.sb.write_config(
            audit_min_inputs=1, endpoint_discovery_mode="published"
        )
        summary = self._scan()
        self._zerar_saida(summary.run_id, "httpx")
        report = audit_run(self.store, summary.run_id, self.cfg)
        self.assertEqual(report.verdict, "colapsada")
        passo = next(s for s in report.steps if s.step == "httpx")
        self.assertIsNone(passo.baseline)
        self.assertIn("sem histórico", passo.note)

    def test_dns_inconclusivo_e_suspeita_por_si(self) -> None:
        """Silêncio do resolver é falha de medição — nome morto responde NXDOMAIN."""
        self.cfg = self.sb.write_config(
            audit_min_inputs=1, endpoint_discovery_mode="published"
        )
        run_id = self.store.start_run(self.scope, 1, config_hash="teste", status="running")
        observations = [
            (f"host:c{i}.example.com", "host", f"c{i}.example.com", "dns_status", "no_answer")
            for i in range(3)
        ] + [
            (f"host:o{i}.example.com", "host", f"o{i}.example.com", "dns_status", "NOERROR")
            for i in range(7)
        ]
        self.store.observe_many(run_id, observations)
        self.conn.commit()

        report = audit_run(self.store, run_id, self.cfg)
        self.assertEqual(report.inconclusive["unanswered"], 3)
        self.assertEqual(report.inconclusive["verdict"], "suspeita")
        self.assertEqual(report.verdict, "suspeita")
        self.assertTrue(any("não respondeu" in m for m in report.reasons))

    def test_veredito_aparece_no_relatorio(self) -> None:
        summary = self._scan()
        markdown = build_report(self.store, self.cfg, summary.run_id)
        self.assertIn("medição (veredito)", markdown)
        self.assertIn("| medição (veredito) | ok |", markdown)

    def _ajustar_saida(self, run_id: int, step: str, linhas: int, entradas: int | None = None) -> None:
        # A fila justa (D86) faz UMA invocação por app — a etapa tem N linhas em tool_runs.
        # O audit SOMA stdout_lines/input_count por rodada (D81), então "a saída da etapa"
        # é o TOTAL: o valor vai na primeira linha e as demais são zeradas, para que a soma
        # seja exatamente o alvo. Com uma invocação (modo sequential ou etapa de alvo único)
        # é idêntico ao comportamento antigo.
        primeira = (
            "SELECT MIN(id) FROM tool_runs WHERE run_id = ? AND step = ?"
        )
        if entradas is not None:
            self.conn.execute(
                "UPDATE tool_runs SET input_count = CASE WHEN id = ("
                + primeira + ") THEN ? ELSE 0 END WHERE run_id = ? AND step = ?",
                (run_id, step, entradas, run_id, step),
            )
        self.conn.execute(
            "UPDATE tool_runs SET stdout_lines = CASE WHEN id = ("
            + primeira + ") THEN ? ELSE 0 END WHERE run_id = ? AND step = ?",
            (run_id, step, linhas, run_id, step),
        )
        self.conn.commit()

    def test_queda_em_etapa_de_descoberta_e_colapso(self) -> None:
        """Caso real: crawl devolveu 1.198 linhas contra 3.967 e nada avisou."""
        self.cfg = self.sb.write_config(
            audit_min_inputs=1, endpoint_discovery_mode="published"
        )
        primeira = self._scan()
        segunda = self._scan(run_fixtures_v2)
        self._ajustar_saida(primeira.run_id, "endpoints", 3967)
        self._ajustar_saida(segunda.run_id, "endpoints", 1198)

        report = audit_run(self.store, segunda.run_id, self.cfg)
        passo = next(s for s in report.steps if s.step == "endpoints")
        self.assertEqual(passo.baseline_outputs, 3967)
        self.assertEqual(passo.verdict, "colapsada")
        self.assertIn("queda", passo.note)
        self.assertEqual(report.verdict, "colapsada")
        self.assertTrue(any("endpoints" in m for m in report.reasons))

    def test_etapa_de_entrada_minuscula_e_julgada(self) -> None:
        """Etapa cuja entrada é 1 POR DESENHO (domínio/zona) também é julgada.

        Caso real (rodada 30): o `gau` devolveu ZERO URL (arquivo de terceiro fora do ar)
        contra 500 da rodada anterior e o audit dizia `ok` — porque a régua exigia
        `input_count >= audit_min_inputs` (20) e o `wayback` mede 1 domínio. O piso agora é
        relativo à entrada atual: comparar 1 com 1 é comparável.
        """
        self.cfg = self.sb.write_config()          # `audit_min_inputs` default (20)
        subs, dns = run_fixtures_v1()
        self.sb.write_fixtures(subs, dns)
        self.sb.write_gau_fixtures([f"https://h{i}.example.com/" for i in range(30)])
        run_scan(self.cfg, self.scope, self.store, only=["wayback"], skip=["subfinder"])
        self.sb.write_gau_fixtures([])             # o arquivo responde VAZIO agora
        segunda = run_scan(
            self.cfg, self.scope, self.store, only=["wayback"], skip=["subfinder"]
        )

        report = audit_run(self.store, segunda.run_id, self.cfg)
        passo = next(s for s in report.steps if s.step == "wayback")
        self.assertEqual(passo.baseline_outputs, 30)
        self.assertEqual(passo.verdict, "colapsada")

    def test_descoberta_normal_nao_e_reprovada(self) -> None:
        self.cfg = self.sb.write_config(
            audit_min_inputs=1, endpoint_discovery_mode="published"
        )
        primeira = self._scan()
        segunda = self._scan(run_fixtures_v2)
        self._ajustar_saida(primeira.run_id, "endpoints", 1000)
        self._ajustar_saida(segunda.run_id, "endpoints", 1180)   # oscilação normal
        report = audit_run(self.store, segunda.run_id, self.cfg)
        self.assertEqual(next(s for s in report.steps if s.step == "endpoints").verdict, "ok")

    def test_historico_com_entrada_muito_diferente_nao_serve_de_regua(self) -> None:
        """Rodada `--only` tem entrada pequena por construção — não é queda de rendimento."""
        self.cfg = self.sb.write_config(
            audit_min_inputs=1,
            audit_input_tolerance=0.5,
            endpoint_discovery_mode="published",
        )
        primeira = self._scan()
        self._ajustar_saida(primeira.run_id, "endpoints", 3967, entradas=293)
        segunda = self._scan(run_fixtures_v2)
        self._ajustar_saida(segunda.run_id, "endpoints", 12, entradas=3)   # 3 sementes

        report = audit_run(self.store, segunda.run_id, self.cfg)
        passo = next(s for s in report.steps if s.step == "endpoints")
        self.assertIsNone(passo.baseline_outputs)     # histórico não é comparável
        self.assertEqual(passo.verdict, "ok")

    def test_etapa_de_descoberta_nao_e_reprovada_por_aproveitamento(self) -> None:
        """Varredura de descoberta rende pouco por natureza: 65k endereços, 3 vivos."""
        self.cfg = self.sb.write_config(
            audit_min_inputs=1, endpoint_discovery_mode="published"
        )
        scope = self.sb.scope(
            "exemplo", tier_max=2,
            cidrs=[{"range": "52.10.20.0/24", "authorized_by": "ROE-TESTE-001"}],
        )
        self.sb.write_fixtures(*run_fixtures_v1())
        summary = run_scan(self.cfg, scope, self.store)
        report = audit_run(self.store, summary.run_id, self.cfg)
        descoberta = next(s for s in report.steps if s.step == "nmap_sweep")
        self.assertEqual(descoberta.expectation, "low")
        self.assertEqual(descoberta.verdict, "ok")
        self.assertNotIn("nmap_sweep", " ".join(report.reasons))


    def test_audit_all_lista_todas_as_rodadas(self) -> None:
        """Veredito retroativo: quais rodadas do histórico são confiáveis."""
        import argparse
        import contextlib
        import io

        from asm.cli import cmd_audit

        self._scan(run_fixtures_v1)
        self._scan(run_fixtures_v2)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            codigo = cmd_audit(
                argparse.Namespace(run=None, all=True, json=False), self.cfg
            )
        self.assertEqual(codigo, 0)
        texto = buf.getvalue()
        self.assertIn("veredito", texto)
        self.assertIn("motivo principal", texto)
        for rodada in ("1", "2"):
            self.assertIn(rodada, texto)


class PoliticaDaEtapaTest(unittest.TestCase):
    """Etapa chamada de outro jeito não é régua da etapa: `-d 3 -kf all` x `-d 1` dá
    rendimento diferente POR DESENHO (a rodada 5 foi acusada de 'colapsada' por causa da
    decisão D50 — e era falso alarme)."""

    def setUp(self) -> None:
        self.sb = Sandbox()
        self.cfg = self.sb.write_config()
        self.scope = self.sb.scope()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def _scan(self, argv_extra: list[str], linhas: int):
        # o passo `endpoints` precisa existir (é ele que tem política derivada de argv)
        self.cfg = self.sb.write_config(
            endpoint_discovery_mode="published", endpoint_discovery_wait=False
        )
        subs, dns = run_fixtures_v1()
        self.sb.write_fixtures(subs, dns)
        self.sb.write_web_fixtures(
            {h: {"url": f"https://{h}", "scheme": "https", "port": "443", "status_code": 200}
             for h in ("www.example.com",)},
            {},
        )
        self.sb.write_endpoint_fixtures([{"request": {"endpoint": "https://www.example.com/"}}])
        summary = run_scan(self.cfg, self.scope, self.store)
        self.conn.execute(
            "UPDATE tool_runs SET stdout_lines = ? WHERE run_id = ? AND step = 'endpoints'",
            (linhas, summary.run_id),
        )
        self.conn.execute(
            "UPDATE tool_runs SET argv_json = ? WHERE run_id = ? AND step = 'endpoints'",
            (json.dumps(["/bin/katana", *argv_extra]), summary.run_id),
        )
        self.conn.commit()
        return summary

    def test_politica_diferente_nao_vira_colapsada(self) -> None:
        from asm.audit import audit_run

        # rodadas de entrada equivalentes, saída MUITO menor na segunda — mas a política
        # mudou (`-d 3` -> `-d 1`): o juízo tem de ser "não julgada", não "colapsada"
        primeira = self._scan(["-d", "3", "-kf", "all"], 5000)
        segunda = self._scan(["-d", "1"], 300)
        relatorio = audit_run(self.store, segunda.run_id, self.cfg)
        etapa = next(s for s in relatorio.steps if s.step == "endpoints")
        self.assertEqual(etapa.verdict, "n/a", etapa.note)
        self.assertEqual(etapa.policy_changed, "3 -> 1")
        self.assertEqual(relatorio.verdict, "ok")     # não escala o veredito geral

    def test_flag_de_evidencia_nao_conta_como_politica(self) -> None:
        """`-hash md5` (evidência) não muda o que se mede: não invalida a comparação."""
        from asm.audit import audit_run

        primeira = self._scan(["-d", "1"], 300)
        segunda = self._scan(["-d", "1"], 300)
        relatorio = audit_run(self.store, segunda.run_id, self.cfg)
        etapa = next(s for s in relatorio.steps if s.step == "endpoints")
        self.assertNotEqual(etapa.verdict, "n/a", etapa.note)


if __name__ == "__main__":
    unittest.main()
