"""nuclei: confirmação DIRIGIDA — alvo é aplicação/api, e só com produto+workflow.

Quatro decisões que os testes travam: (1) só `aplicacao`/`api` recebem template de produto —
bundle `.css` e página de bloqueio do WAF dariam resposta da borda; (2) `nuclei_mode=product`
só manda template onde um produto foi DETECTADO e tem workflow instalado (descoberta é do
httpx/whatweb: `-tags tech` fazia ≥800 requisições contra UM endpoint); (3) o passo mede um
LOTE por rodada e retoma; (4) `-ni` (sem interactsh) e as exclusões de tier 3 são
obrigatórias, independentes de configuração.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from asm.pipeline import run_scan
from tests.helpers import Sandbox, run_fixtures_v1

CIDR = {"range": "52.10.20.0/24", "authorized_by": "ROE-TESTE-001"}


class NucleiTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def _workflows(self, slugs=("open-journal-systems",)) -> str:
        """Árvore mínima de workflows (o real vive em ~/nuclei-templates)."""
        raiz = self.sb.home / "nuclei-templates" / "workflows"
        raiz.mkdir(parents=True, exist_ok=True)
        for slug in slugs:
            (raiz / f"{slug}-workflow.yaml").write_text(
                f"id: {slug}-workflow\n"
                f"workflows:\n"
                f"  - template: http/technologies/{slug}/{slug}-detect.yaml\n"
                f"    subtemplates:\n"
                f"      - tags: {slug}\n",
                encoding="utf-8",
            )
        return str(self.sb.home / "nuclei-templates")

    def _scan(self, endpoints=None, findings=None, **cfg_extra):
        cfg_extra.setdefault("endpoint_discovery_mode", "published")
        if "nuclei_templates_dir" not in cfg_extra:   # sem chamada ansiosa (recria a árvore)
            cfg_extra["nuclei_templates_dir"] = self._workflows()
        self.cfg = self.sb.write_config(**cfg_extra)
        scope = self.sb.scope("exemplo", tier_max=2, cidrs=[CIDR])
        subs, dns = run_fixtures_v1()
        self.sb.write_fixtures(subs, dns)
        self.sb.write_web_fixtures(
            {
                "www.example.com": {"url": "https://www.example.com", "scheme": "https",
                                    "port": "443", "status_code": 200},
                "https://www.example.com/": {"url": "https://www.example.com/", "scheme": "https",
                                             "port": "443", "status_code": 200,
                                             "tech": ["Open Journal Systems:3.4.0.9"]},
                "https://www.example.com/api/v1": {"url": "https://www.example.com/api/v1",
                                                   "scheme": "https", "port": "443",
                                                   "status_code": 401,
                                                   "content_type": "application/json",
                                                   "tech": ["Open Journal Systems:3.4.0.9"]},
                "https://www.example.com/assets/app.js": {"url": "https://www.example.com/assets/app.js",
                                                          "scheme": "https", "port": "443",
                                                          "status_code": 200,
                                                          "content_type": "application/javascript"},
            },
            {},
        )
        self.sb.write_endpoint_fixtures(
            endpoints
            if endpoints is not None
            else [
                {"request": {"endpoint": "https://www.example.com/"}},
                {"request": {"endpoint": "https://www.example.com/api/v1"}},
                {"request": {"endpoint": "https://www.example.com/assets/app.js"}},
                {"request": {"endpoint": "https://www.example.com/sumiu"}},
            ]
        )
        if findings:
            self.sb.write_nuclei_fixtures(findings)
        return run_scan(self.cfg, scope, self.store)

    def _dominio(self, run_id: int, attribute: str) -> set[str]:
        return {
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND attribute = ? "
                "AND entity_key LIKE 'domain:%'",
                (run_id, attribute),
            )
        }

    def _dominio_prefix(self, run_id: int, prefixo: str) -> set[str]:
        """Valores de atributos cujo NOME começa com `prefixo` (marcador com sufixo de política)."""
        return {
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND attribute LIKE ? "
                "AND entity_key LIKE 'domain:%'",
                (run_id, prefixo + "%"),
            )
        }

    def _endpoint(self, run_id: int, label: str, attribute: str) -> set[str]:
        return {
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND entity_key = ? "
                "AND attribute = ?",
                (run_id, f"endpoint:{label}", attribute),
            )
        }

    def _argv(self, run_id: int) -> list[str]:
        return json.loads(
            next(
                row["argv_json"]
                for row in self.store.tool_runs_for(run_id)
                if row["step"] == "nuclei"
            )
        )

    def test_alvo_e_so_aplicacao_e_api_com_produto_detectado(self) -> None:
        """Bundle e caminho que não responde não recebem template de produto."""
        summary = self._scan()
        self.assertEqual(summary.status, "done", summary.warnings)
        # 4 endpoints; 2 são aplicação (`/` e `/api/v1` por prefixo) e os DOIS têm produto
        # detectado com workflow: o recorte por produto não tira nenhum deles
        self.assertEqual(self._dominio(summary.run_id, "nuclei_candidatos_aplicacao"), {"2"})
        self.assertEqual(self._dominio(summary.run_id, "nuclei_candidates"), {"2"})
        self.assertEqual(self._dominio(summary.run_id, "nuclei_targets"), {"2"})
        entrada = "\n".join(
            caminho.read_text()
            for caminho in sorted(Path(summary.run_dir).glob("*nuclei*.in"))
        )
        self.assertNotIn("app.js", entrada)
        self.assertNotIn("sumiu", entrada)

    def test_argv_nunca_manda_dado_para_terceiro_nem_ativa_tier_3(self) -> None:
        summary = self._scan()
        argv = self._argv(summary.run_id)
        self.assertIn("-ni", argv)                      # sem interactsh (OAST de terceiro)
        exclusoes = argv[argv.index("-etags") + 1]
        for tag in ("intrusive", "dos", "fuzz", "brute-force", "headless"):
            self.assertIn(tag, exclusoes)
        # modo `product`: WORKFLOW do produto detectado, não tag de descoberta
        workflows = [argv[i + 1] for i, a in enumerate(argv) if a == "-w"]
        self.assertEqual(len(workflows), 1, argv)
        self.assertTrue(workflows[0].endswith("open-journal-systems-workflow.yaml"), workflows)
        self.assertNotIn("-tags", argv)

    def test_produto_sem_workflow_nao_vira_silencio(self) -> None:
        """Produto medido que o nuclei não cobre é FATO da rodada, não ausência."""
        summary = self._scan(
            nuclei_templates_dir=self._workflows(("algo-que-nao-existe",))
        )
        sem = self._dominio(summary.run_id, "nuclei_produtos_sem_workflow")
        self.assertIn("Open Journal Systems:3.4.0.9", sem)
        passos = {passo["step"]: passo for passo in summary.steps}
        self.assertEqual(passos["nuclei"]["status"], "skipped")
        self.assertNotIn("nuclei", [r["step"] for r in self.store.tool_runs_for(summary.run_id)])

    def test_modo_findings_usa_severidade_alta(self) -> None:
        summary = self._scan(nuclei_mode="findings")
        argv = self._argv(summary.run_id)
        self.assertEqual(argv[argv.index("-tags") + 1], "exposure,misconfig,ssl,takeover")
        # inclui info/low: o concreto deste parque (divulgação de versão, cookie sem
        # Secure/HttpOnly) está em info — filtrar só high+ devolve falso "ambiente limpo"
        self.assertEqual(argv[argv.index("-severity") + 1], "critical,high,medium,low,info")
        self.assertIn("-ni", argv)

    def test_achado_vira_fato_do_endpoint_e_versao_entra_no_inventario(self) -> None:
        summary = self._scan(
            findings=[
                {
                    "template-id": "ojs-detect",
                    "info": {"name": "Open Journal Systems", "severity": "info",
                             "tags": ["tech", "cms"]},
                    "matched-at": "https://www.example.com/",
                    "extracted-results": ["3.4.0.9"],
                }
            ]
        )
        self.assertEqual(self._endpoint(summary.run_id, "www.example.com/", "nuclei_template"),
                         {"ojs-detect"})
        self.assertEqual(self._endpoint(summary.run_id, "www.example.com/", "nuclei_severity"),
                         {"info"})
        findings = self._endpoint(summary.run_id, "www.example.com/", "nuclei_finding")
        self.assertEqual([json.loads(f)["template"] for f in findings], ["ojs-detect"])
        self.assertEqual([json.loads(f)["severity"] for f in findings], ["info"])
        from asm.report import build_report
        report = build_report(self.store, self.cfg, summary.run_id)
        self.assertIn("Informativos e severidade desconhecida (1)", report)
        self.assertIn("ojs-detect", report)
        # confirmação de versão entra no MESMO conjunto de produtos do httpx
        self.assertIn(
            "Open Journal Systems:3.4.0.9",
            self._endpoint(summary.run_id, "www.example.com/", "tech"),
        )

    def test_lote_de_politica_e_retomada_na_rodada_seguinte(self) -> None:
        primeira = self._scan(nuclei_max_targets=1)
        self.assertEqual(self._dominio(primeira.run_id, "nuclei_truncated"), {"1"})
        # o lote inteiro (inclusive sem achado) fica marcado como medido
        self.assertEqual(len(self._dominio(primeira.run_id, "nuclei_probed")), 1)

        segunda = run_scan(self.cfg, self.sb.scope("exemplo", tier_max=2, cidrs=[CIDR]), self.store)
        self.assertEqual(self._dominio(segunda.run_id, "nuclei_skipped_fresh"), {"1"})
        # sem sobra: o contador de truncamento só existe quando há algo de fora
        # (mesma convenção de `endpoint_seeds_truncated`)
        self.assertEqual(self._dominio(segunda.run_id, "nuclei_truncated"), set())
        # e o lote desta rodada mediu o outro endpoint, não o já medido
        probes = self._dominio(segunda.run_id, "nuclei_probed")
        self.assertEqual(len(probes), 1)
        # o lote desta rodada pegou o OUTRO endpoint (o de `/` já estava na janela)
        self.assertTrue(next(iter(probes)).endswith("/api/v1"))

    def test_janela_de_reuso_e_por_politica(self) -> None:
        """Medir em `product` NÃO torna o endpoint fresco para `findings` (D80).

        Sem isto, rodar `product` e depois `findings` na mesma janela de reuso faria a
        passada de exposição PULAR em silêncio os endpoints que o produto acabou de tocar.
        A política é parte da medição (D59): a janela compara a política REGISTRADA da
        rodada que gravou o marcador, não o nome do marcador.
        """
        primeira = self._scan(nuclei_mode="product")
        self.assertTrue(self._dominio(primeira.run_id, "nuclei_probed"))
        self.assertEqual(self._dominio(primeira.run_id, "nuclei_mode"), {"product"})

        cfg2 = self.sb.write_config(
            nuclei_mode="findings",
            nuclei_templates_dir=self._workflows(),
            endpoint_discovery_mode="published",
        )
        segunda = run_scan(
            cfg2, self.sb.scope("exemplo", tier_max=2, cidrs=[CIDR]), self.store
        )
        # nada pulado: a rodada anterior mediu sob outro desenho
        self.assertEqual(self._dominio(segunda.run_id, "nuclei_skipped_fresh"), set())
        self.assertTrue(self._dominio(segunda.run_id, "nuclei_probed"))
        # e a política fina do findings fica registrada (é o que a janela compara)
        self.assertEqual(
            self._dominio(segunda.run_id, "nuclei_findings_severity"),
            {"critical,high,medium,low,info"},
        )

    def test_janela_de_reuso_de_findings_muda_com_a_severidade(self) -> None:
        """Mudar a severidade do `findings` invalida a janela — é outra medição (D80)."""
        self._scan(nuclei_mode="findings", nuclei_findings_severity="critical,high")
        cfg2 = self.sb.write_config(
            nuclei_mode="findings",
            nuclei_findings_severity="critical,high,medium,low,info",
            nuclei_templates_dir=self._workflows(),
            endpoint_discovery_mode="published",
        )
        segunda = run_scan(
            cfg2, self.sb.scope("exemplo", tier_max=2, cidrs=[CIDR]), self.store
        )
        self.assertEqual(self._dominio(segunda.run_id, "nuclei_skipped_fresh"), set())

    def test_gate_de_tcp_barra_a_varredura_e_nao_os_passos_de_http(self) -> None:
        """O gate existe para varredura de PORTA; endpoint já respondeu HTTP.

        O gate agora é SOCKET (stdlib): no teste ele é simulado com mock — teste não abre
        conexão de verdade (D17).
        """
        from unittest import mock

        with mock.patch("asm.health.socket.create_connection", side_effect=OSError("recusado")):
            summary = self._scan(port_scan_control=["52.10.20.99:443"])
        passos = {passo["step"]: passo for passo in summary.steps}
        self.assertEqual(passos["nmap_sweep"]["status"], "skipped")   # varredura barrada
        self.assertIn("gate de TCP", passos["nmap_sweep"]["reason"])
        self.assertNotEqual(passos["nuclei"]["status"], "skipped")    # nuclei roda
        self.assertTrue(
            any(row["step"] == "nuclei" for row in self.store.tool_runs_for(summary.run_id))
        )


class WorkflowMatchTest(unittest.TestCase):
    """Casamento tecnologia medida x workflow instalado: token inteiro, não substring."""

    def setUp(self) -> None:
        self.sb = Sandbox()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def test_casa_por_token_e_prefere_o_mais_especifico(self) -> None:
        from asm.collectors.nuclei import _workflow_index, match_workflows

        # árvore ausente => nada casa (o passo não inventa template)
        self.assertEqual(_workflow_index(self.sb.home / "nuclei-templates"), [])

        raiz = self.sb.home / "nuclei-templates" / "workflows"
        raiz.mkdir(parents=True, exist_ok=True)
        (raiz / "apache-workflow.yaml").write_text("id: apache-workflow\n", encoding="utf-8")
        (raiz / "bigip-workflow.yaml").write_text(
            "id: bigip-workflow\nworkflows:\n"
            "  - template: http/technologies/f5/f5-bigip-detect.yaml\n",
            encoding="utf-8",
        )
        indice = _workflow_index(self.sb.home / "nuclei-templates")
        casados = match_workflows(["Apache HTTP Server:2.4.6", "F5 BigIP"], indice)
        self.assertEqual(sorted(casados), ["apache", "bigip"])
        # substring NÃO casa (`os` dentro de `postgres`), e produto sem workflow fica fora
        self.assertEqual(match_workflows(["PostgreSQL"], indice), {})
        self.assertEqual(match_workflows(["Microsoft-IIS/10.0"], indice), {})


if __name__ == "__main__":
    unittest.main()
