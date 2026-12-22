"""Superfície DECLARADA pelo dono: determinística, com procedência e sem PII.

Duas decisões que os testes travam: `declared_by` é **procedência** (o `endpoint_kind`
continua medido, senão perde-se a pergunta "quais caminhos declarados respondem 200?"), e do
`security.txt` guardamos **tipo** de contato, nunca o endereço.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from unittest import mock

from asm.collectors.published import (
    DECLARED_FILES,
    crossdomain_wildcard,
    parse_openid,
    parse_robots,
    parse_security_txt,
    parse_sitemap,
)
from asm.endpointkind import annotate_endpoint_kind
from asm.pipeline import run_scan
from tests.helpers import Sandbox, run_fixtures_v1


class ParsersTest(unittest.TestCase):
    def test_robots_separa_regra_de_curinga(self) -> None:
        caminhos, sitemaps, curinga = parse_robots(
            "User-agent: *\nDisallow: /admin/\nAllow: /publico\nDisallow: /tmp/*\n"
            "Sitemap: https://www.example.com/sitemap.xml\n"
        )
        self.assertEqual(caminhos, [("/admin/", "disallow"), ("/publico", "allow")])
        self.assertEqual(sitemaps, ["https://www.example.com/sitemap.xml"])
        self.assertEqual(curinga, 1)          # regra com curinga NÃO vira caminho

    def test_sitemap_separa_indice_de_url(self) -> None:
        urls, aninhados = parse_sitemap(
            "<sitemapindex><sitemap><loc>https://x/sm1.xml</loc></sitemap></sitemapindex>"
            "<urlset><url><loc>https://x/a</loc></url><url><loc>https://x/b</loc></url></urlset>"
        )
        self.assertEqual(urls, ["https://x/a", "https://x/b"])
        self.assertEqual(aninhados, ["https://x/sm1.xml"])

    def test_redirect_de_sitemap_nao_sai_do_escopo(self) -> None:
        import urllib.error
        import urllib.request
        from asm.collectors.published import _ScopedRedirect
        from asm.scope import Scope
        scope = Scope.from_dict({"name": "teste", "domains": ["example.com"]})
        handler = _ScopedRedirect(scope)
        request = urllib.request.Request("https://example.com/sitemap.xml")
        with self.assertRaises(urllib.error.HTTPError):
            handler.redirect_request(request, None, 302, "Found", {}, "https://third.example/sitemap.xml")
        allowed = handler.redirect_request(request, None, 302, "Found", {}, "https://www.example.com/sitemap.xml")
        self.assertEqual(allowed.full_url, "https://www.example.com/sitemap.xml")

    def test_sitemap_comprimido_respeita_limite_descompactado(self) -> None:
        import gzip
        import io
        import time
        from asm.collectors.published import _fetch_sitemap
        from asm.scope import Scope
        scope = Scope.from_dict({"name": "teste", "domains": ["example.com"]})
        xml = b"<urlset>" + b" " * 10000 + b"<url><loc>https://example.com/a</loc></url></urlset>"
        # (limit, urls esperadas, completo, trecho do motivo esperado)
        for limit, urls, completo, trecho in (
            (100, [], False, "teto de bytes"),
            (0, ["https://example.com/a"], True, None),
        ):
            response = io.BytesIO(gzip.compress(xml))
            response.headers = {"Content-Encoding": "gzip"}
            opener = mock.MagicMock()
            opener.open.return_value = response
            with mock.patch("asm.collectors.published.urllib.request.build_opener", return_value=opener):
                result = _fetch_sitemap("https://example.com/sitemap.xml", timeout=1,
                                        max_bytes=limit, scope=scope, deadline=time.monotonic() + 10)
            self.assertEqual(result[:3], (urls, [], completo))
            if completo:
                self.assertIsNone(result[3])
            else:
                # §10.3/16: o motivo vem gravado, não só a contagem de falhas
                self.assertIn(trecho, result[3])

    def test_sitemap_parcial_preserva_urls_lidas(self) -> None:
        import io
        import time
        from asm.collectors.published import _fetch_sitemap
        from asm.scope import Scope
        scope = Scope.from_dict({"name": "teste", "domains": ["example.com"]})
        response = io.BytesIO(b"<urlset><url><loc>https://example.com/a</loc></url>" + b" " * 500)
        response.headers = {}
        opener = mock.MagicMock()
        opener.open.return_value = response
        with mock.patch("asm.collectors.published.urllib.request.build_opener", return_value=opener):
            result = _fetch_sitemap("https://example.com/sitemap.xml", timeout=1,
                                    max_bytes=100, scope=scope, deadline=time.monotonic() + 10)
        self.assertEqual(result[:3], (["https://example.com/a"], [], False))
        self.assertIn("teto de bytes", result[3])

    def test_sitemap_falha_registra_url_e_motivo(self) -> None:
        """§10.3/16: '2 sitemaps falharam' sem QUAIS repetiu por 4 rodadas.

        A contagem (`published_sitemap_failed`) continua existindo; ao lado, cada
        falha vira `published_sitemap_fail` com URL + motivo (timeout, teto,
        parse, exceção) — é o que permite saber se são os mesmos todo mês.
        """
        from types import SimpleNamespace
        from asm.collectors.published import PublishedCollector
        from asm.scope import Scope

        col = PublishedCollector()
        col._sitemaps = ["https://www.example.com/sm.xml", "https://www.example.com/grande.xml"]
        scope = Scope.from_dict({"name": "teste", "domains": ["example.com"]})
        cfg = SimpleNamespace(published_fetch_sitemaps=True,
                              published_max_sitemap_fetches=0,
                              published_timeout_s=5, published_max_bytes=0,
                              published_step_timeout_s=60)
        ctx = SimpleNamespace(cfg=cfg, scope=scope)
        respostas = {
            "https://www.example.com/sm.xml": ([], [], False, "TimeoutError: prazo de sitemap atingido"),
            "https://www.example.com/grande.xml": ([], [], False, "teto de bytes (published_max_bytes)"),
        }
        with mock.patch("asm.collectors.published._fetch_sitemap",
                        side_effect=lambda url, **kw: respostas[url]):
            obs = list(col._buscar_sitemaps(ctx))
        contagem = [(a, v) for _k, _t, _l, a, v in obs if a == "published_sitemap_failed"]
        detalhes = [v for _k, _t, _l, a, v in obs if a == "published_sitemap_fail"]
        self.assertEqual(contagem, [("published_sitemap_failed", "2")])
        self.assertEqual(len(detalhes), 2)
        self.assertIn("sm.xml", detalhes[0])
        self.assertIn("prazo", detalhes[0])
        self.assertIn("grande.xml", detalhes[1])
        self.assertIn("teto de bytes", detalhes[1])

    def test_prazo_interrompe_operacao_bloqueada(self) -> None:
        import signal
        import time
        from asm.collectors.published import _sitemap_deadline
        if not hasattr(signal, "setitimer"):
            self.skipTest("temporizador POSIX indisponível")
        previous = signal.getsignal(signal.SIGALRM)
        with self.assertRaises(TimeoutError):
            with _sitemap_deadline(time.monotonic() + 0.05):
                time.sleep(0.5)
        self.assertEqual(signal.getsignal(signal.SIGALRM), previous)

    def test_security_txt_guarda_tipo_e_nao_endereco(self) -> None:
        campos = parse_security_txt(
            "Contact: mailto:seguranca@example.com\n"
            "Contact: https://example.com/report\nExpires: 2020-01-01T00:00:00Z\n"
        )
        self.assertEqual(campos["contato_tipos"], "contact:mailto,contact:url")
        self.assertNotIn("seguranca@example.com", json.dumps(campos))

    def test_crossdomain_wildcard(self) -> None:
        self.assertTrue(crossdomain_wildcard('<allow-access-from domain="*" />'))
        self.assertFalse(crossdomain_wildcard('<allow-access-from domain="x.com" />'))

    def test_openid_extrai_so_campos_conhecidos(self) -> None:
        dados = parse_openid('{"issuer":"https://idp/x","token_endpoint":"https://idp/t",'
                             '"qualquer":"ignorado","authorization_endpoint":"/relativo"}')
        self.assertEqual(dados["issuer"], "https://idp/x")
        self.assertIn("token_endpoint", dados)
        self.assertNotIn("qualquer", dados)


class PublishedCollectionTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def _scan(self, web_extra=None, **cfg_extra):
        cfg_extra.setdefault("published_groups", "core")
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

    def _host(self, run_id: int, host: str, attribute: str) -> set[str]:
        return {
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND entity_key = ? "
                "AND attribute = ?",
                (run_id, f"host:{host}", attribute),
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

    def _entradas(self, summary) -> str:
        return "\n".join(
            p.read_text() for p in sorted(Path(summary.run_dir).glob("*published*.in"))
        )

    # ------------------------------------------------------------------ catálogo

    def test_busca_o_catalogo_do_grupo_selecionado(self) -> None:
        summary = self._scan()
        entrada = self._entradas(summary)
        for caminho, _grupo, _nome in DECLARED_FILES:
            if caminho in ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt"):
                self.assertIn(caminho, entrada)
            else:
                self.assertNotIn(caminho, entrada)     # grupos não pedidos ficam de fora
        self.assertEqual(self._dominio(summary.run_id, "published_groups"), {"core"})
        self.assertEqual(self._dominio(summary.run_id, "published_catalog"), {"v1"})

    def test_grupo_vazio_nao_busca_nada(self) -> None:
        summary = self._scan(published_groups="")
        passos = {p["step"]: p for p in summary.steps}
        self.assertEqual(passos["published"]["status"], "skipped")

    # ------------------------------------------------------------------ robots

    def test_robots_gera_caminhos_declarados_com_procedencia(self) -> None:
        summary = self._scan(
            web_extra={
                "https://www.example.com/robots.txt": {
                    "url": "https://www.example.com/robots.txt",
                    "status_code": 200,
                    "content_type": "text/plain",
                    "content_length": 120,
                    "body": "User-agent: *\nDisallow: /admin/\nAllow: /publico\n"
                            "Disallow: /tmp/*\nSitemap: https://www.example.com/sitemap.xml\n",
                },
                "https://www.example.com/sitemap.xml": {
                    "url": "https://www.example.com/sitemap.xml",
                    "status_code": 200,
                    "content_type": "application/xml",
                    "body": "<urlset><url><loc>https://www.example.com/artigo/1</loc></url></urlset>",
                },
            }
        )
        self.assertEqual(summary.status, "done", summary.warnings)

        # o arquivo em si é um endpoint medido, com hash e marca de declaração
        self.assertEqual(
            self._endpoint(summary.run_id, "www.example.com/robots.txt", "declared_by"), {"robots"}
        )
        self.assertEqual(
            self._endpoint(summary.run_id, "www.example.com/robots.txt", "flag"),
            {"arquivo_de_declaracao"},
        )
        self.assertTrue(self._endpoint(summary.run_id, "www.example.com/robots.txt", "declared_sha256"))
        # os caminhos declarados ganham PROCEDÊNCIA (não tipo)
        self.assertEqual(
            self._endpoint(summary.run_id, "www.example.com/admin", "declared_by"), {"robots"}
        )
        self.assertEqual(
            self._endpoint(summary.run_id, "www.example.com/admin", "declared_rule"), {"disallow"}
        )
        self.assertEqual(
            self._endpoint(summary.run_id, "www.example.com/publico", "declared_rule"), {"allow"}
        )
        # regra com curinga é contada, não inventada como caminho
        self.assertEqual(self._dominio(summary.run_id, "published_wide_rules"), {"1"})
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) c FROM entities WHERE entity_key LIKE 'endpoint:%tmp%'"
            ).fetchone()["c"],
            0,
        )
        # sitemap declarado dentro do robots fica registrado no host
        self.assertTrue(self._host(summary.run_id, "www.example.com", "declared_sitemap"))
        # e o que veio do sitemap também é declarado
        self.assertEqual(
            self._endpoint(summary.run_id, "www.example.com/artigo/1", "declared_by"), {"sitemap"}
        )

    def test_arquivo_declarado_e_metadado_e_nao_aplicacao(self) -> None:
        summary = self._scan(
            web_extra={
                "https://www.example.com/robots.txt": {
                    "url": "https://www.example.com/robots.txt",
                    "status_code": 200,
                    "content_type": "text/plain",
                    "body": "User-agent: *\nDisallow: /x\n",
                }
            }
        )
        annotate_endpoint_kind(self.store, summary.run_id, self.cfg)
        self.assertEqual(
            self._endpoint(summary.run_id, "www.example.com/robots.txt", "endpoint_kind"),
            {"metadado"},
        )

    # ------------------------------------------------------------------ ausência e privacidade

    def test_arquivo_ausente_vira_fato_do_host(self) -> None:
        summary = self._scan(
            web_extra={
                "https://www.example.com/robots.txt": {
                    "url": "https://www.example.com/robots.txt",
                    "status_code": 404,
                    "content_length": 12,
                }
            }
        )
        ausentes = self._host(summary.run_id, "www.example.com", "declared_absent")
        self.assertTrue(any("/robots.txt status=404" in item for item in ausentes))
        # ausência não cria endpoint (o espaço de endpoint fica com o que existe)
        self.assertEqual(self._endpoint(summary.run_id, "www.example.com/robots.txt", "http_status"), set())

    def test_redirect_nao_e_arquivo_encontrado(self) -> None:
        """302 para login não é `robots.txt` existindo (medido: 432 falsos numa rodada real)."""
        summary = self._scan(
            web_extra={
                "https://www.example.com/robots.txt": {
                    "url": "https://www.example.com/robots.txt",
                    "status_code": 302,
                    "location": "https://www.example.com/login",
                }
            }
        )
        self.assertEqual(
            self._dominio(summary.run_id, "published_files_found"), {"0"}
        )
        self.assertEqual(self._dominio(summary.run_id, "published_files_redirect"), {"1"})
        self.assertTrue(
            any(
                "/robots.txt status=302" in item
                for item in self._host(summary.run_id, "www.example.com", "declared_redirect")
            )
        )
        # redirect não cria endpoint e não é marcado como arquivo de declaração
        self.assertEqual(
            self._endpoint(summary.run_id, "www.example.com/robots.txt", "declared_by"), set()
        )

    def test_security_txt_expirado_e_achado_e_sem_pii(self) -> None:
        summary = self._scan(
            web_extra={
                "https://www.example.com/robots.txt": {"url": "https://www.example.com/robots.txt",
                                                       "status_code": 404},
                "https://www.example.com/.well-known/security.txt": {
                    "url": "https://www.example.com/.well-known/security.txt",
                    "status_code": 200,
                    "content_type": "text/plain",
                    "body": "Contact: mailto:seguranca@example.com\nExpires: 2020-01-01T00:00:00Z\n",
                },
            }
        )
        label = "www.example.com/.well-known/security.txt"
        self.assertIn("security_txt_expirado", self._endpoint(summary.run_id, label, "flag"))
        self.assertEqual(
            self._endpoint(summary.run_id, label, "security_txt_contato"), {"contact:mailto"}
        )
        # nenhum endereço de e-mail no banco
        blob = " ".join(
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ?", (summary.run_id,)
            )
        )
        self.assertNotIn("seguranca@example.com", blob)

    # ------------------------------------------------------------------ openid / crossdomain

    def test_openid_revela_endpoints_de_identidade(self) -> None:
        summary = self._scan(
            published_groups="extended",
            web_extra={
                "https://www.example.com/.well-known/openid-configuration": {
                    "url": "https://www.example.com/.well-known/openid-configuration",
                    "status_code": 200,
                    "content_type": "application/json",
                    "body": json.dumps(
                        {
                            "issuer": "https://id.example.com",
                            "authorization_endpoint": "https://www.example.com/auth",
                            "token_endpoint": "https://www.example.com/token",
                            "jwks_uri": "https://externo.terceiro.com/keys",
                        }
                    ),
                }
            },
        )
        label = "www.example.com/.well-known/openid-configuration"
        self.assertEqual(self._endpoint(summary.run_id, label, "oidc_issuer"), {"https://id.example.com"})
        self.assertEqual(self._endpoint(summary.run_id, "www.example.com/auth", "declared_by"), {"openid"})
        self.assertEqual(self._endpoint(summary.run_id, "www.example.com/token", "declared_by"), {"openid"})
        # endpoint de terceiro NÃO vira ativo
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) c FROM entities WHERE entity_key LIKE '%externo.terceiro%'"
            ).fetchone()["c"],
            0,
        )

    # ------------------------------------------------------------------ sitemap declarado (fetch limitado)

    def test_sitemaps_aninhados_sem_teto_respeitam_escopo_e_ciclos(self) -> None:
        raiz = "https://www.example.com/sitemap-declarado.xml"
        filho = "https://www.example.com/filho.xml"
        neto = "https://www.example.com/neto.xml"
        fora = "https://fora.example/terceiro.xml"
        docs = {
            raiz: f"<sitemapindex><sitemap><loc>{fora}</loc></sitemap>"
                  f"<sitemap><loc>{filho}</loc></sitemap></sitemapindex>",
            filho: f"<sitemapindex><sitemap><loc>{neto}</loc></sitemap>"
                   f"<sitemap><loc>{raiz}</loc></sitemap></sitemapindex>",
            neto: "<urlset><url><loc>https://www.example.com/pagina/9</loc></url></urlset>",
        }
        robots = {"https://www.example.com/robots.txt": {
            "url": "https://www.example.com/robots.txt", "status_code": 200,
            "body": f"Sitemap: {raiz}\n"}}
        with mock.patch("asm.collectors.published._fetch_sitemap", side_effect=lambda url, **_: (*parse_sitemap(docs[url]), True, None)) as fetch:
            summary = self._scan(published_fetch_sitemaps=True,
                                 published_max_sitemap_fetches=0, web_extra=robots)
        self.assertEqual([call.args[0] for call in fetch.call_args_list], [raiz, filho, neto])
        self.assertEqual(self._dominio(summary.run_id, "published_sitemap_fetched"), {"3"})
        self.assertEqual(self._dominio(summary.run_id, "published_sitemap_out_of_scope"), {"1"})
        self.assertEqual(self._endpoint(summary.run_id, "www.example.com/pagina/9", "declared_by"), {"sitemap"})

        with mock.patch("asm.collectors.published._fetch_sitemap", side_effect=lambda url, **_: (*parse_sitemap(docs[url]), True, None)) as fetch:
            limited = self._scan(published_fetch_sitemaps=True,
                                 published_max_sitemap_fetches=2, web_extra=robots)
        self.assertEqual([call.args[0] for call in fetch.call_args_list], [raiz, filho])
        self.assertEqual(self._dominio(limited.run_id, "published_sitemap_skipped"), {"1"})

    def test_sitemap_declarado_e_buscado_e_limitado(self) -> None:
        xml = "<urlset><url><loc>https://www.example.com/pagina/9</loc></url></urlset>"
        with mock.patch("asm.collectors.published._fetch_sitemap", return_value=(*parse_sitemap(xml), True, None)):
            summary = self._scan(
                published_fetch_sitemaps=True,
                web_extra={
                    "https://www.example.com/robots.txt": {
                        "url": "https://www.example.com/robots.txt",
                        "status_code": 200,
                        "body": "Sitemap: https://www.example.com/sitemap-declarado.xml\n",
                    }
                },
            )
        self.assertEqual(
            self._endpoint(summary.run_id, "www.example.com/pagina/9", "declared_by"), {"sitemap"}
        )
        self.assertEqual(self._dominio(summary.run_id, "published_sitemap_fetched"), {"1"})

        # desligado: conta o que ficou de fora, não omite
        with mock.patch("asm.collectors.published._fetch_sitemap", return_value=(*parse_sitemap(xml), True, None)):
            outra = self._scan(
                published_fetch_sitemaps=False,
                web_extra={
                    "https://www.example.com/robots.txt": {
                        "url": "https://www.example.com/robots.txt",
                        "status_code": 200,
                        "body": "Sitemap: https://www.example.com/sitemap-declarado.xml\n",
                    }
                },
            )
        self.assertEqual(self._dominio(outra.run_id, "published_sitemap_skipped"), {"1"})

    def test_falha_de_sitemap_e_registrada(self) -> None:
        with mock.patch("asm.collectors.published._fetch_sitemap", return_value=None):
            summary = self._scan(
                published_fetch_sitemaps=True,
                web_extra={"https://www.example.com/robots.txt": {
                    "url": "https://www.example.com/robots.txt", "status_code": 200,
                    "body": "Sitemap: https://www.example.com/sitemap-declarado.xml\n"}},
            )
        self.assertEqual(self._dominio(summary.run_id, "published_sitemap_failed"), {"1"})
        self.assertEqual(summary.status, "done_with_errors")
        self.assertTrue(any(step["step"] == "published" and step["status"] == "done_with_errors"
                            for step in summary.steps))


if __name__ == "__main__":
    unittest.main()


class BaselineControlTest(unittest.TestCase):
    """Soft-404: `200` no caminho de controle significa "responde", não "existe"."""

    def setUp(self) -> None:
        self.sb = Sandbox()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def _scan(self, web_extra=None, **cfg_extra):
        cfg_extra.setdefault("published_groups", "core")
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

    def _host(self, run_id: int, host: str, attribute: str) -> set[str]:
        return {
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND entity_key = ? "
                "AND attribute = ?",
                (run_id, f"host:{host}", attribute),
            )
        }

    def test_catch_all_marca_o_host(self) -> None:
        caminho = self.sb.write_config().baseline_path
        summary = self._scan(
            web_extra={
                f"https://www.example.com{caminho}": {
                    "url": f"https://www.example.com{caminho}",
                    "status_code": 200,
                    "content_length": 900,
                    "hash": {"body_md5": "aaaa"},
                }
            }
        )
        self.assertIn("soft_404", self._host(summary.run_id, "www.example.com", "flag"))
        self.assertEqual(self._host(summary.run_id, "www.example.com", "baseline_body_md5"), {"aaaa"})
        self.assertEqual(
            {
                row["value"]
                for row in self.conn.execute(
                    "SELECT value FROM run_observations WHERE run_id = ? AND attribute = 'baseline_status'",
                    (summary.run_id,),
                )
            },
            {"200"},
        )

    def test_host_que_nao_responde_ao_controle_fica_nao_medido(self) -> None:
        summary = self._scan()     # sem fixture para o caminho de controle
        self.assertTrue(self._host(summary.run_id, "www.example.com", "baseline_not_measured"))

    def test_arquivo_com_corpo_do_controle_nao_e_arquivo(self) -> None:
        """O caso real: 66 `agents.txt` 'existentes' que eram a página padrão do host."""
        caminho = self.sb.write_config().baseline_path
        summary = self._scan(
            web_extra={
                f"https://www.example.com{caminho}": {
                    "url": f"https://www.example.com{caminho}",
                    "status_code": 200,
                    "hash": {"body_md5": "pagina-padrao"},
                },
                "https://www.example.com/robots.txt": {
                    "url": "https://www.example.com/robots.txt",
                    "status_code": 200,
                    "content_type": "text/html",
                    "hash": {"body_md5": "pagina-padrao"},     # MESMO corpo do controle
                    "body": "<html>qualquer caminho responde isso</html>",
                },
            }
        )
        # não conta como encontrado e não vira endpoint
        self.assertEqual(
            {
                row["value"]
                for row in self.conn.execute(
                    "SELECT value FROM run_observations WHERE run_id = ? AND attribute = 'published_files_found'",
                    (summary.run_id,),
                )
            },
            {"0"},
        )
        self.assertTrue(self._host(summary.run_id, "www.example.com", "declared_soft_404"))
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) c FROM entities WHERE entity_key = 'endpoint:www.example.com/robots.txt'"
            ).fetchone()["c"],
            0,
        )

    def test_endpoint_com_pagina_padrao_vira_catch_all(self) -> None:
        """`200` de catch-all não é aplicação — é a mesma página para todo caminho."""
        self.sb.write_endpoint_fixtures(
            [{"request": {"endpoint": "https://www.example.com/qualquer"}}]
        )
        caminho = self.sb.write_config().baseline_path
        summary = self._scan(
            endpoint_discovery_mode="published",
            web_extra={
                f"https://www.example.com{caminho}": {
                    "url": f"https://www.example.com{caminho}",
                    "status_code": 200,
                    "hash": {"body_md5": "padrao"},
                },
                "https://www.example.com/qualquer": {
                    "url": "https://www.example.com/qualquer",
                    "status_code": 200,
                    "content_type": "text/html",
                    "hash": {"body_md5": "padrao"},
                },
            },
        )
        from asm.endpointkind import annotate_endpoint_kind

        annotate_endpoint_kind(self.store, summary.run_id, self.cfg)
        kind = {
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? "
                "AND entity_key = 'endpoint:www.example.com/qualquer' AND attribute = 'endpoint_kind'",
                (summary.run_id,),
            )
        }
        self.assertEqual(kind, {"catch_all"})
