"""Caminhos básicos/conhecidos: ~37 perguntas certeiras por host, com controle de catch-all.

O crawl é meio (D50): aqui não se mapeia site, pergunta-se por caminho que, quando existe,
**é** o achado (segredo exposto, console de diagnóstico, admin publicado, documentação de API).
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from asm.collectors.known_paths import CATALOG_VERSION, KNOWN_PATHS
from asm.pipeline import run_scan
from tests.helpers import Sandbox, run_fixtures_v1


class KnownPathsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def _scan(self, web_extra=None, **cfg_extra):
        cfg_extra.setdefault("known_groups", "diagnostico")
        self.cfg = self.sb.write_config(**cfg_extra)
        subs, dns = run_fixtures_v1()
        self.sb.write_fixtures(subs, dns)
        web = {
            "www.example.com": {"url": "https://www.example.com", "scheme": "https",
                                "port": "443", "status_code": 200}
        }
        web.update(web_extra or {})
        self.sb.write_web_fixtures(web, {})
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

    def test_catalogo_e_versionado_e_agrupado(self) -> None:
        grupos = {g for _c, g, _r in KNOWN_PATHS}
        self.assertEqual(grupos, {"exposicao", "diagnostico", "admin", "api", "estado"})
        self.assertEqual(CATALOG_VERSION, "v1")
        # todo item tem razão escrita (catálogo curado, não lista solta)
        self.assertTrue(all(r.strip() for _c, _g, r in KNOWN_PATHS))

    def test_so_busca_o_grupo_pedido(self) -> None:
        summary = self._scan()
        entrada = "\n".join(
            p.read_text() for p in sorted(Path(summary.run_dir).glob("*known_paths*.in"))
        )
        self.assertIn("/trace.axd", entrada)
        self.assertNotIn("/.env", entrada)         # grupo `exposicao` não foi pedido
        self.assertEqual(self._dominio(summary.run_id, "known_groups"), {"diagnostico"})

    def test_triagem_separa_candidato_de_bloqueado_e_indeterminado(self) -> None:
        # o CONTROLE precisa estar medido: sem ele, 200 é indeterminado (e é isso que se
        # quer provar — "não medido" não vira "existe")
        controle = self.sb.write_config().baseline_path
        summary = self._scan(
            web_extra={
                f"https://www.example.com{controle}": {
                    "url": f"https://www.example.com{controle}",
                    "status_code": 404,
                    "hash": {"body_md5": "pagina-padrao"},
                },
                "https://www.example.com/trace.axd": {
                    "url": "https://www.example.com/trace.axd",
                    "status_code": 200,
                    "content_type": "text/html",
                    "title": "Application Trace",
                    "hash": {"body_md5": "trace-real"},
                },
                "https://www.example.com/actuator/env": {
                    "url": "https://www.example.com/actuator/env",
                    "status_code": 403,
                    "hash": {"body_md5": "negado"},
                },
                "https://www.example.com/metrics": {
                    "url": "https://www.example.com/metrics",
                    "status_code": 404,
                },
            }
        )
        # 200: existe e é achado
        self.assertEqual(
            self._endpoint(summary.run_id, "www.example.com/trace.axd", "known_by"),
            {f"catalogo@{CATALOG_VERSION}"},
        )
        self.assertEqual(
            self._endpoint(summary.run_id, "www.example.com/trace.axd", "known_reason"),
            {"stack trace do ASP.NET (vaza código e dados)"},
        )
        # 403 NÃO é "existe": é acesso bloqueado (decisão do operador)
        self.assertEqual(
            self._endpoint(summary.run_id, "www.example.com/actuator/env", "known_verdict"), set()
        )
        self.assertEqual(
            self._endpoint(
                summary.run_id, "www.example.com/actuator/env", "acesso_bloqueado"
            ),
            {"403"},
        )
        # 200 com corpo diferente do controle = CANDIDATO (quem afirma é o known_verify)
        self.assertEqual(
            self._endpoint(summary.run_id, "www.example.com/trace.axd", "known_candidate"),
            {"1"},
        )
        self.assertEqual(self._dominio(summary.run_id, "known_candidate"), {"1"})
        self.assertEqual(self._dominio(summary.run_id, "known_bloqueado"), {"1"})
        # 404: ausente, registrado no host e SEM virar endpoint
        self.assertTrue(
            {
                row["value"]
                for row in self.conn.execute(
                    "SELECT value FROM run_observations WHERE run_id = ? AND entity_key = ? "
                    "AND attribute = 'known_absent'",
                    (summary.run_id, "host:www.example.com"),
                )
            }
        )
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) c FROM entities WHERE entity_key = 'endpoint:www.example.com/metrics'"
            ).fetchone()["c"],
            0,
        )
        self.assertEqual(self._dominio(summary.run_id, "known_candidate"), {"1"})

    def test_catch_all_nao_faz_37_caminhos_existirem(self) -> None:
        """Sem o controle, a página padrão do host faria todo caminho conhecido 'existir'."""
        caminho_controle = self.sb.write_config().baseline_path
        summary = self._scan(
            web_extra={
                f"https://www.example.com{caminho_controle}": {
                    "url": f"https://www.example.com{caminho_controle}",
                    "status_code": 200,
                    "hash": {"body_md5": "pagina-padrao"},
                },
                "https://www.example.com/trace.axd": {
                    "url": "https://www.example.com/trace.axd",
                    "status_code": 200,
                    "hash": {"body_md5": "pagina-padrao"},
                },
            }
        )
        self.assertEqual(self._dominio(summary.run_id, "known_candidate"), set())
        self.assertEqual(self._dominio(summary.run_id, "known_soft_404"), {"1"})
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) c FROM entities WHERE entity_key = 'endpoint:www.example.com/trace.axd'"
            ).fetchone()["c"],
            0,
        )

    def test_sem_controle_medido_e_indeterminado_e_nao_existe(self) -> None:
        """Sem controle não se afirma NADA: `200` pode ser a página padrão do host."""
        summary = self._scan(
            web_extra={
                "https://www.example.com/trace.axd": {
                    "url": "https://www.example.com/trace.axd",
                    "status_code": 200,
                    "hash": {"body_md5": "pagina-do-host"},
                }
            }
        )
        self.assertEqual(
            self._endpoint(summary.run_id, "www.example.com/trace.axd", "known_indeterminado"),
            {"1"},
        )
        self.assertEqual(self._endpoint(summary.run_id, "www.example.com/trace.axd", "known_candidate"), set())

    def test_host_sem_resposta_fica_nao_medido(self) -> None:
        summary = self._scan()      # nenhuma fixture para os caminhos conhecidos
        self.assertTrue(
            {
                row["value"]
                for row in self.conn.execute(
                    "SELECT value FROM run_observations WHERE run_id = ? AND entity_key = ? "
                    "AND attribute = 'known_not_measured'",
                    (summary.run_id, "host:www.example.com"),
                )
            }
        )

    def test_argv_nao_traz_corpo_e_usa_hash_para_o_controle(self) -> None:
        summary = self._scan()
        argv = json.loads(
            next(
                row["argv_json"]
                for row in self.store.tool_runs_for(summary.run_id)
                if row["step"] == "known_paths"
            )
        )
        self.assertIn("-hash", argv)
        self.assertNotIn("-irr", argv)     # não precisa de corpo: só existência + hash


if __name__ == "__main__":
    unittest.main()
