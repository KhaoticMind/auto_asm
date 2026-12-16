"""WhatWeb: descoberta de tecnologia especializada — 1 requisição por alvo.

Motivo medido: `nuclei -tags tech` (1216 templates) fez ≥800 requisições contra UM endpoint
e não terminou em 180 s; o `tech-detect.yaml` do nuclei (port do Wappalyzer) perdeu
WordPress numa página que gritava WordPress. O WhatWeb casa ~1849 assinaturas contra UMA
resposta. Vocabulário próprio (`tech_whatweb`), procedência em `tech_by`.
"""

from __future__ import annotations

import json
import unittest

from asm.pipeline import run_scan
from tests.helpers import Sandbox, run_fixtures_v1


class WhatWebTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def _scan(self, web=None, endpoints=None, **cfg):
        cfg.setdefault("whatweb_enabled", True)
        cfg.setdefault("endpoint_discovery_mode", "published")   # semente de endpoint
        self.cfg = self.sb.write_config(**cfg)
        subs, dns = run_fixtures_v1()
        self.sb.write_fixtures(subs, dns)
        web = web or {
            "www.example.com": {
                "url": "https://www.example.com",
                "scheme": "https",
                "port": "443",
                "status_code": 200,
                "title": "Portal",
                "webserver": "nginx/1.24.0",
                "tech": ["WordPress:6.4.3"],
            }
        }
        self.sb.write_web_fixtures(web, {})
        # a lista de endpoints do whatweb vem da MESMA fonte do endpoint_http (camada
        # `endpoint`), então o teste precisa de semente publicada
        self.sb.write_endpoint_fixtures(
            endpoints if endpoints is not None else [{"request": {"endpoint": "https://www.example.com/"}}]
        )
        return run_scan(self.cfg, self.sb.scope(), self.store)

    def _endpoint(self, run_id: int, label: str, attribute: str) -> set[str]:
        return {
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND entity_key = ? "
                "AND attribute = ?",
                (run_id, f"endpoint:{label}", attribute),
            )
        }

    def _dominio(self, run_id: int, attribute: str) -> set[str]:
        return {
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND attribute = ? "
                "AND entity_key LIKE 'domain:%'",
                (run_id, attribute),
            )
        }

    def test_tecnologia_com_versao_e_procedencia(self) -> None:
        summary = self._scan()
        self.assertEqual(
            self._endpoint(summary.run_id, "www.example.com/", "tech_whatweb"),
            {"WordPress:6.4.3"},
        )
        # procedência por MOTOR: o mesmo endpoint foi medido pelos dois (o fixture dá
        # `tech` ao httpx e `tech_whatweb` ao whatweb), e o relatório precisa saber quem viu
        por = self._endpoint(summary.run_id, "www.example.com/", "tech_by")
        self.assertEqual(len(por), 2, por)
        self.assertTrue(any(p.startswith("whatweb@") for p in por), por)
        self.assertTrue(any(p.startswith("httpx@") for p in por), por)
        self.assertEqual(self._dominio(summary.run_id, "whatweb_measured"), {"1"})
        self.assertEqual(self._dominio(summary.run_id, "whatweb_aggression"), {"1"})

    def test_uma_requisicao_por_alvo_por_default(self) -> None:
        summary = self._scan()
        argv = json.loads(
            next(
                row["argv_json"]
                for row in self.store.tool_runs_for(summary.run_id)
                if row["step"] == "whatweb"
            )
        )
        self.assertEqual(argv[argv.index("-a") + 1], "1")   # 1 = 1 requisição/alvo
        self.assertIn("--log-json=/dev/stdout", argv)
        self.assertIn("-q", argv)

    def test_nao_grava_texto_casado_na_pagina_nem_pii(self) -> None:
        """`string` do WhatWeb é texto da página (pode ser token/PII); só nome+versão entram."""
        summary = self._scan(
            web={
                "www.example.com": {
                    "url": "https://www.example.com",
                    "scheme": "https",
                    "port": "443",
                    "status_code": 200,
                    "whatweb": {
                        "JQuery": {},
                        "PHP": {"version": ["8.1.2"]},
                        "Email": {"string": ["fulano@example.com"]},
                        "PasswordField": {"string": ["senha"]},
                        "HTML5": {},
                        "Cookies": {"string": ["PHPSESSID"]},
                        "MetaGenerator": {"string": ["WordPress 6.4.3"]},
                        "HTTPServer": {"string": ["nginx/1.24.0"]},
                    },
                }
            }
        )
        techs = self._endpoint(summary.run_id, "www.example.com/", "tech_whatweb")
        self.assertEqual(techs, {"JQuery", "PHP:8.1.2"})
        # cookie vira NOME, e-mail/senha não entram em lugar nenhum
        self.assertEqual(
            self._endpoint(summary.run_id, "www.example.com/", "http_cookie"), {"phpsessid"}
        )
        self.assertEqual(
            self._endpoint(summary.run_id, "www.example.com/", "http_generator"),
            {"WordPress 6.4.3"},
        )
        todos = {
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ?", (summary.run_id,)
            )
        }
        self.assertFalse([v for v in todos if "example.com" in v and "@" in v], todos)
        self.assertNotIn("senha", todos)

    def test_versao_que_nao_e_versao_nao_entra(self) -> None:
        """Versão só entra se PARECER versão: texto livre vira ruído (e vetor de vazamento)."""
        summary = self._scan(
            web={
                "www.example.com": {
                    "url": "https://www.example.com",
                    "scheme": "https",
                    "port": "443",
                    "status_code": 200,
                    "whatweb": {
                        "AlgumaCoisa": {"version": ["Bearer abc123def456ghi789"]},
                        "Outra": {"version": ["2.0.1"]},
                    },
                }
            }
        )
        self.assertEqual(
            self._endpoint(summary.run_id, "www.example.com/", "tech_whatweb"),
            {"Outra:2.0.1", "AlgumaCoisa"},
        )

    def test_marca_cobertura_por_endpoint(self) -> None:
        summary = self._scan()
        self.assertEqual(
            self._endpoint(summary.run_id, "www.example.com/", "whatweb_probed"),
            {"https://www.example.com/"},
        )

    def test_desligado_nao_roda(self) -> None:
        summary = self._scan(whatweb_enabled=False)
        passos = [row["step"] for row in self.store.tool_runs_for(summary.run_id)]
        self.assertNotIn("whatweb", passos)


if __name__ == "__main__":
    unittest.main()
