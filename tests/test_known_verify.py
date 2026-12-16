"""Confirmação por ASSINATURA DE CONTEÚDO: `200` não é evidência, o conteúdo é.

Medido na rodada 5: 5 de 5 respostas verificadas ao vivo (de caminhos "existentes" por status)
eram página genérica — index.html de SPA Angular, página de erro do IIS devolvendo `200`,
corpo vazio. Aqui o veredito é `existe` só quando o conteúdo casa o FORMATO esperado do
caminho; sem casar, é `indeterminado`; `403` é `acesso_bloqueado` e nunca existência.
"""

from __future__ import annotations

import json
import unittest

from asm.collectors.known_paths import KNOWN_PATHS
from asm.collectors.known_verify import SIGNATURES, SIGNATURES_VERSION
from asm.pipeline import run_scan
from tests.helpers import Sandbox, run_fixtures_v1


class KnownVerifyTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def _scan(self, corpos: dict[str, dict], **cfg_extra):
        cfg_extra.setdefault("known_groups", "diagnostico,exposicao")
        self.cfg = self.sb.write_config(**cfg_extra)
        controle = self.cfg.baseline_path
        web = {
            "www.example.com": {"url": "https://www.example.com", "scheme": "https",
                                "port": "443", "status_code": 200},
            f"https://www.example.com{controle}": {
                "url": f"https://www.example.com{controle}", "status_code": 404,
                "hash": {"body_md5": "pagina-padrao"},
            },
        }
        for caminho, rec in corpos.items():
            web[f"https://www.example.com{caminho}"] = {"url": f"https://www.example.com{caminho}", **rec}
        subs, dns = run_fixtures_v1()
        self.sb.write_fixtures(subs, dns)
        self.sb.write_web_fixtures(web, {})
        self.sb.write_endpoint_fixtures([{"request": {"endpoint": "https://www.example.com/"}}])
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

    def test_assinatura_casada_e_existe(self) -> None:
        summary = self._scan({
            "/.git/HEAD": {"status_code": 200, "hash": {"body_md5": "x1"},
                           "body": "ref: refs/heads/main\n"},
            "/trace.axd": {"status_code": 200, "hash": {"body_md5": "x2"},
                           "body": "<h1>Application Trace</h1>"},
        })
        self.assertEqual(
            self._endpoint(summary.run_id, "www.example.com/.git/HEAD", "known_verdict"), {"existe"}
        )
        self.assertEqual(
            self._endpoint(summary.run_id, "www.example.com/.git/HEAD", "known_evidence"),
            {"ref: refs/heads/main"},
        )
        self.assertEqual(
            self._endpoint(summary.run_id, "www.example.com/.git/HEAD", "known_expected"),
            {"ref: refs/... (HEAD de repositório)"},
        )
        self.assertEqual(self._dominio(summary.run_id, "known_verify_existe"), {"2"})

    def test_200_sem_o_conteudo_esperado_e_indeterminado(self) -> None:
        """O caso que dominou a rodada 5: SPA/página de erro devolvendo 200."""
        summary = self._scan({
            "/.git/HEAD": {"status_code": 200, "hash": {"body_md5": "spa"},
                           "body": "<!doctype html><html><app-root></app-root></html>"},
            "/trace.axd": {"status_code": 200, "hash": {"body_md5": "iis"},
                           "body": "<html><title>Error</title><h2>Server Error</h2></html>"},
        })
        self.assertEqual(
            self._endpoint(summary.run_id, "www.example.com/.git/HEAD", "known_verdict"),
            {"indeterminado"},
        )
        self.assertEqual(
            self._endpoint(summary.run_id, "www.example.com/trace.axd", "known_verdict"),
            {"indeterminado"},
        )
        self.assertEqual(self._dominio(summary.run_id, "known_verify_existe"), set())
        self.assertEqual(self._dominio(summary.run_id, "known_verify_indeterminado"), {"2"})

    def test_403_e_acesso_bloqueado_e_nunca_existencia(self) -> None:
        """Decisão do operador: negar tudo o que não está mapeado faria "tudo existe"."""
        summary = self._scan({
            "/.env": {"status_code": 403, "hash": {"body_md5": "waf"},
                      "body": "<html>403 Forbidden</html>"},
        })
        # a TRIAGEM classifica o bloqueio: `403` vira `acesso_bloqueado` e NÃO vira candidato,
        # então nem chega ao passo de confirmação
        self.assertEqual(
            self._endpoint(summary.run_id, "www.example.com/.env", "acesso_bloqueado"), {"403"}
        )
        self.assertEqual(
            self._endpoint(summary.run_id, "www.example.com/.env", "known_candidate"), set()
        )
        self.assertEqual(
            self._endpoint(summary.run_id, "www.example.com/.env", "known_verdict"), set()
        )

    def test_corpo_igual_ao_controle_ja_e_excluido_na_triagem(self) -> None:
        """Catch-all é filtrado ANTES: corpo igual ao controle não vira candidato."""
        summary = self._scan({
            "/.git/HEAD": {"status_code": 200, "hash": {"body_md5": "pagina-padrao"},
                           "body": "ref: refs/heads/main\n"},
        })
        self.assertEqual(
            self._endpoint(summary.run_id, "www.example.com/.git/HEAD", "known_candidate"), set()
        )
        self.assertEqual(self._dominio(summary.run_id, "known_soft_404"), {"1"})
        self.assertEqual(self._dominio(summary.run_id, "known_verify_targets"), {"0"})

    def test_evidencia_de_segredo_nao_guarda_o_valor(self) -> None:
        """`.env` publica CHAVE=valor: o banco guarda a CHAVE, nunca o valor."""
        summary = self._scan({
            "/.env": {"status_code": 200, "hash": {"body_md5": "env"},
                      "body": "DB_HOST=interno.example\nDB_PASSWORD=SuperSegredo123\nAPP_KEY=k2\n"},
        })
        evidencias = self._endpoint(summary.run_id, "www.example.com/.env", "known_evidence")
        self.assertEqual(evidencias, {"DB_HOST=<redigido>"})
        tudo = "\n".join(
            str(row[0])
            for row in self.conn.execute(
                "SELECT value FROM run_observations UNION SELECT argv_json FROM tool_runs"
            )
        )
        self.assertNotIn("SuperSegredo123", tudo)
        self.assertNotIn("k2\n", tudo)

    def test_uma_requisicao_por_candidato_e_so_candidato(self) -> None:
        summary = self._scan({
            "/.git/HEAD": {"status_code": 200, "hash": {"body_md5": "x"},
                           "body": "ref: refs/heads/main\n"},
            "/.env": {"status_code": 403, "hash": {"body_md5": "waf"}, "body": "403"},
            "/metrics": {"status_code": 404},
        })
        argv = json.loads(
            next(
                row["argv_json"]
                for row in self.store.tool_runs_for(summary.run_id)
                if row["step"] == "known_verify"
            )
        )
        self.assertIn("-irr", argv)          # o corpo é o que carrega a assinatura
        entrada = "\n".join(
            caminho.read_text()
            for caminho in sorted(__import__("pathlib").Path(summary.run_dir).glob("*known_verify*.in"))
        )
        self.assertIn("/.git/HEAD", entrada)
        self.assertNotIn("/.env", entrada)    # bloqueado não se confirma
        self.assertNotIn("/metrics", entrada)  # ausente não se confirma
        self.assertEqual(self._dominio(summary.run_id, "known_verify_targets"), {"1"})

    def test_toda_assinatura_compila_e_o_multiline_funciona(self) -> None:
        """Assinatura que não compila derruba o passo INTEIRO (aconteceu na rodada 7).

        `(?m)` inline no meio de uma alternação é `re.PatternError` em Python 3.11+ — três
        assinaturas tinham isso e o `known_verify` morreu com `global flags not at the start`.
        """
        import re as _re

        from asm.collectors.known_verify import _FLAGS

        for caminho, (regex, minimo, _esperado) in SIGNATURES.items():
            compilada = _re.compile(regex, _FLAGS)      # levanta se estiver inválida
            self.assertGreaterEqual(minimo, 1, caminho)
            self.assertNotIn("(?m)", regex, f"{caminho}: flag inline não pode (use _FLAGS)")
        # âncora de linha tem de funcionar de verdade (é o que o MULTILINE garante)
        from asm.collectors.known_verify import _evidencia

        corpo = "linha um\n# HELP metrica\n# TYPE metrica counter\n"
        self.assertEqual(
            len(_re.findall(SIGNATURES["/metrics"][0], corpo, _FLAGS)), 2
        )
        self.assertTrue(_evidencia(SIGNATURES["/health"][0], '"status":"UP"', "estado"))
        self.assertTrue(
            _evidencia(SIGNATURES["/status"][0], "OK", "estado")
        )
        self.assertTrue(_evidencia(SIGNATURES["/version"][0], "1.27.5", "estado"))

    def test_pode_ser_rerodado_sozinho_sem_refazer_a_triagem(self) -> None:
        """`--resume N --only known_verify` tem de bastar: a dependência é dos FATOS.

        Sem isto, recuperar de uma falha do passo custaria refazer a triagem inteira
        (~34 min e 6.660 requisições na rodada 7).
        """
        from asm.pipeline import select_collectors

        nomes = [c.name for c in select_collectors(["known_verify"], None)]
        self.assertEqual(nomes, ["known_verify"])

    def test_assinaturas_cobrem_o_catalogo(self) -> None:
        """Assinatura órfã (caminho que não existe no catálogo) é erro de manutenção."""
        catalogo = {c for c, _g, _r in KNOWN_PATHS}
        self.assertEqual(set(SIGNATURES) - catalogo, set())
        # os grupos de risco têm assinatura: sem ela, o veredito vira indeterminado em massa
        for caminho in ("/.env", "/.git/HEAD", "/trace.axd", "/phpinfo.php", "/.env.local"):
            self.assertIn(caminho, SIGNATURES)
        self.assertEqual(SIGNATURES_VERSION, "knownsig@v1")


if __name__ == "__main__":
    unittest.main()
