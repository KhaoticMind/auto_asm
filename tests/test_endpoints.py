"""Camada de CAMINHO: identidade estável de endpoint e a visão por endpoint no relatório.

Motivo do modelo: tecnologia não é atributo do host. `/` pode ser IIS, `/api` Tomcat e
`/portal` outra coisa — e o roteamento por caminho/`Host` faz com que nome, IP e caminho
sejam camadas independentes, sem relação bidirecional. A chave tem de refletir *qual
degrau foi endereçado*.
"""

from __future__ import annotations

import json
import unittest

from asm.keys import canon_path, endpoint_key, split_endpoint
from asm.pipeline import run_scan
from asm.report import build_report
from tests.helpers import Sandbox, run_fixtures_v1


class CanonPathTest(unittest.TestCase):
    def test_regex_do_crawl_so_aceita_dominios_autorizados(self) -> None:
        import re
        from types import SimpleNamespace
        from asm.collectors.katana import _katana_scope
        allow, deny = _katana_scope(SimpleNamespace(domains=["example.com"], exclude_hosts=["private.example.com"]))
        self.assertTrue(re.search(allow, "https://api.example.com/a"))
        self.assertFalse(re.search(allow, "https://example.com.outro.test/a"))
        self.assertFalse(re.search(allow, "https://evil@example.com/a"))
        self.assertTrue(re.search(deny[0], "https://private.example.com/a"))

    def test_normaliza_sem_inventar_equivalencia(self) -> None:
        self.assertEqual(canon_path(""), "/")
        self.assertEqual(canon_path("/"), "/")
        self.assertEqual(canon_path("a"), "/a")
        self.assertEqual(canon_path("/a/"), "/a")          # barra final não é rota nova
        self.assertEqual(canon_path("/a//b/"), "/a/b")     # barra repetida
        self.assertEqual(canon_path("/a/../b"), "/b")      # resolve ..
        self.assertEqual(canon_path("/a/./b"), "/a/b")
        self.assertEqual(canon_path("https://h/api/v1?x=1#topo"), "/api/v1")
        # caminho é case-sensitive: normalizar caixa inventaria equivalência
        self.assertEqual(canon_path("/API"), "/API")
        self.assertNotEqual(canon_path("/API"), canon_path("/api"))


class EndpointKeyTest(unittest.TestCase):
    def test_porta_so_entra_quando_nao_e_padrao(self) -> None:
        self.assertEqual(endpoint_key("www.x.com", "/api"), "endpoint:www.x.com/api")
        self.assertEqual(endpoint_key("www.x.com", "/api", 443), "endpoint:www.x.com/api")
        self.assertEqual(endpoint_key("www.x.com", "/api", 80), "endpoint:www.x.com/api")
        self.assertEqual(
            endpoint_key("www.x.com", "/api", 8443), "endpoint:www.x.com:8443/api"
        )

    def test_host_canonico_e_ipv6_entre_colchetes(self) -> None:
        self.assertEqual(
            endpoint_key("WWW.Example.COM.", "/a"), "endpoint:www.example.com/a"
        )
        # IPv6 literal precisa de colchete para a chave continuar parseável
        self.assertEqual(
            endpoint_key("2001:db8::1", "/api", 8443), "endpoint:[2001:db8::1]:8443/api"
        )
        # endereço cru também é endereço (ativo só-IP tem caminho)
        self.assertEqual(endpoint_key("1.2.3.4", "/"), "endpoint:1.2.3.4/")

    def test_ida_e_volta(self) -> None:
        for host, path, port in [
            ("www.x.com", "/", None),
            ("www.x.com", "/api/v1", 8443),
            ("2001:db8::1", "/a/b", 8443),
            ("1.2.3.4", "/x", None),
        ]:
            chave = endpoint_key(host, path, port)
            label = chave.split(":", 1)[1]
            self.assertEqual(split_endpoint(label), (host, port, path), chave)


class EndpointReportTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
        self.cfg = self.sb.write_config()
        self.scope = self.sb.scope()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def _rodada_com_endpoints(self) -> int:
        run_id = self.store.start_run(self.scope, 1, config_hash="teste", status="running")
        observacoes = []
        for caminho, tech, server, status in [
            ("/", "Microsoft-IIS/10.0", "Microsoft-IIS/10.0", "200"),
            ("/api/v1", "Tomcat 9.0.65", "Apache-Coyote/1.1", "404"),
            ("/portal/", "SharePoint", "Microsoft-IIS/10.0", "302"),
        ]:
            key = endpoint_key("www.example.com", caminho)
            label = key.split(":", 1)[1]
            for atributo, valor in (
                ("http_status", status),
                ("tech", tech),
                ("server", server),
                ("source", "katana"),
            ):
                observacoes.append((key, "endpoint", label, atributo, valor))
        self.store.observe_many(run_id, observacoes)
        self.conn.commit()
        return run_id

    def test_relatorio_mostra_aplicacao_por_caminho(self) -> None:
        from asm.endpointkind import annotate_endpoint_kind

        run_id = self._rodada_com_endpoints()
        markdown = build_report(self.store, self.cfg, run_id)
        self.assertIn("## Aplicações por endpoint (caminho)", markdown)
        self.assertIn("**3 endpoint(s)** em 1 host(s)", markdown)
        self.assertIn("não classificado", markdown)   # sem derivação, o relatório diz isso

        # com a derivação, "aplicação" passa a significar aplicação
        annotate_endpoint_kind(self.store, run_id, self.cfg)
        markdown = build_report(self.store, self.cfg, run_id)
        self.assertIn("Por tipo:", markdown)
        self.assertIn("host(s) com aplicação de verdade", markdown)
        # três stacks diferentes no MESMO host: é isso que o modelo por host escondia
        self.assertIn("Tomcat 9.0.65", markdown)
        self.assertIn("SharePoint", markdown)
        self.assertIn("Microsoft-IIS/10.0", markdown)
        self.assertIn("Apache-Coyote/1.1", markdown)   # coluna servidor tem de sair preenchida
        self.assertIn("Hosts com mais de uma aplicação", markdown)
        self.assertIn("/portal", markdown)      # barra final normalizada
        self.assertNotIn("/portal/", markdown)

    def test_resumo_conta_endpoints(self) -> None:
        run_id = self._rodada_com_endpoints()
        markdown = build_report(self.store, self.cfg, run_id)
        self.assertIn("endpoints (caminhos)", markdown)

    def test_sem_endpoint_o_relatorio_explica_o_limite(self) -> None:
        self.sb.write_fixtures(*run_fixtures_v1())
        summary = run_scan(self.cfg, self.scope, self.store)
        markdown = build_report(self.store, self.cfg, summary.run_id)
        self.assertIn("Nenhum endpoint enumerado nesta rodada", markdown)
        self.assertIn("meia verdade", markdown)


class EndpointCollectionTest(unittest.TestCase):
    """Etapa B: o caminho nasce do que a aplicação publica (katana, modo registrado)."""

    def setUp(self) -> None:
        self.sb = Sandbox()
        self.cfg = self.sb.write_config(endpoint_discovery_mode="published")
        self.scope = self.sb.scope()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def _web(self) -> None:
        self.sb.write_web_fixtures(
            {
                host: {
                    "url": f"https://{host}",
                    "scheme": "https",
                    "port": "443",
                    "status_code": 200,
                }
                for host in ("www.example.com", "api.example.com")
            },
            {},
        )

    def _scan(self):
        subs, dns = run_fixtures_v1()
        self.sb.write_fixtures(subs, dns)
        self._web()
        return run_scan(self.cfg, self.scope, self.store)

    def _entradas(self, entries: list[dict], filter_by_seed: bool = True) -> None:
        self.sb.write_endpoint_fixtures(entries, filter_by_seed=filter_by_seed)

    def _attrs(self, run_id: int, label: str, attribute: str) -> set[str]:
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

    def test_enumera_caminhos_publicados(self) -> None:
        self._entradas(
            [
                {"request": {"endpoint": "https://www.example.com/", "attribute": "known-files"},
                 "response": {"status_code": 200, "content_type": "text/html"}},
                {"request": {"endpoint": "https://www.example.com/api/v1/items?id=7&t=abc"},
                 "response": {"status_code": 200}},
                {"request": {"endpoint": "https://www.example.com/search/", "attribute": "known-files"}},
            ]
        )
        summary = self._scan()
        self.assertEqual(summary.status, "done", summary.warnings)

        self.assertEqual(self._attrs(summary.run_id, "www.example.com/api/v1/items", "source"),
                         {"katana:published"})
        self.assertEqual(
            self._attrs(summary.run_id, "www.example.com/api/v1/items", "http_status"), {"200"}
        )
        # barra final normalizada, forma bruta preservada
        self.assertEqual(self._attrs(summary.run_id, "www.example.com/search", "path_raw"),
                         {"/search/"})
        # SÓ o nome do parâmetro entra no banco: valor de query pode ser token de sessão
        self.assertEqual(
            self._attrs(summary.run_id, "www.example.com/api/v1/items", "query_keys"),
            {"id,t"},
        )
        self.assertFalse(
            any("abc" in valor for valor in self._attrs(
                summary.run_id, "www.example.com/api/v1/items", "query_keys"))
        )
        # o host ganha fonte de descoberta (evidência de que o app linka ele)
        self.assertIn(
            "katana:published", self._host(summary.run_id, "www.example.com", "source")
        )
        # endpoints viram entidade própria e entram no relatório
        markdown = build_report(self.store, self.cfg, summary.run_id)
        self.assertIn("/api/v1/items", markdown)
        self.assertIn("**3 endpoint(s)** em 1 host(s)", markdown)

    def test_semente_nao_alcancada_e_marcada_como_nao_medida(self) -> None:
        """Semente sem linha = host não alcançado. "Não visitei" não é "sem caminhos"."""
        self._entradas([{"request": {"endpoint": "https://www.example.com/"}}])
        summary = self._scan()          # sementes: www e api (as duas com web medido)

        # o host que o crawl NÃO visitou fica marcado como não medido
        self.assertEqual(
            self._host(summary.run_id, "api.example.com", "flag"), {"endpoint_seed_nao_medido"}
        )
        self.assertEqual(self._host(summary.run_id, "www.example.com", "flag"), set())
        # cobertura: 1 de 2 medidas — o número que explica uma queda de rendimento
        self.assertEqual(self._dominio(summary.run_id, "endpoint_seeds_measured"), {"1"})
        self.assertEqual(self._dominio(summary.run_id, "endpoint_seeds_not_measured"), {"1"})
        self.assertEqual(self._dominio(summary.run_id, "endpoint_seed_fail_ratio"), {"0.5000"})

        markdown = build_report(self.store, self.cfg, summary.run_id)
        self.assertIn("semente(s) não medidas", markdown)

    def test_semente_nao_medida_deixa_o_veredito_em_suspeita(self) -> None:
        from asm.audit import audit_run

        self._entradas([{"request": {"endpoint": "https://www.example.com/"}}])
        summary = self._scan()
        report = audit_run(self.store, summary.run_id, self.cfg)
        self.assertEqual(report.seed_health["not_measured"], 1)
        self.assertEqual(report.seed_health["total"], 2)
        self.assertEqual(report.verdict, "suspeita")
        self.assertTrue(any("não medidas" in motivo for motivo in report.reasons))
        self.assertTrue(any("não medi" in motivo for motivo in report.reasons))

    def test_link_fora_do_escopo_nao_vira_endpoint(self) -> None:
        # `filter_by_seed=False` faz o fake imprimir TODAS as linhas em TODA invocação —
        # escape hatch para exercitar o filtro de ESCOPO num crawl único. Na fila justa
        # (default, D86) há uma invocação POR app, então o mesmo link fora de escopo seria
        # contado uma vez por app. Este teste desenha o cenário de crawl único: modo
        # sequential (com o katana real, o filtro por semente já impediria a repetição).
        self.cfg = self.sb.write_config(
            endpoint_discovery_mode="published", endpoint_queue_mode="sequential"
        )
        self._entradas(
            [
                {"request": {"endpoint": "https://www.example.com/"}},
                {"request": {"endpoint": "https://cdn.terceiro.com/lib.js"}},
                {"request": {"endpoint": "https://evil.other.com/x"}},
            ],
            filter_by_seed=False,
        )
        summary = self._scan()
        fora = self.conn.execute(
            "SELECT COUNT(*) c FROM entities WHERE entity_type = 'endpoint' "
            "AND entity_key LIKE '%terceiro%'"
        ).fetchone()["c"]
        self.assertEqual(fora, 0)
        self.assertEqual(self._dominio(summary.run_id, "endpoint_out_of_scope"), {"2"})

    def test_modo_off_nao_enumera_e_fica_registrado(self) -> None:
        self.cfg = self.sb.write_config(endpoint_discovery_mode="off")
        self._entradas([{"request": {"endpoint": "https://www.example.com/api"}}])
        summary = self._scan()
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) c FROM entities WHERE entity_type = 'endpoint'"
            ).fetchone()["c"],
            0,
        )
        self.assertEqual(self._dominio(summary.run_id, "endpoint_discovery_mode"), {"off"})

    def test_modo_crawl_liga_jsl_xhr_e_published_nao(self) -> None:
        import json as _json

        self._entradas([{"request": {"endpoint": "https://www.example.com/"}}])
        run_id = self._scan().run_id
        argv = _json.loads(
            next(
                row["argv_json"]
                for row in self.store.tool_runs_for(run_id)
                if row["step"] == "endpoints"
            )
        )
        # arquivos declarados NÃO são desta etapa: quem os busca é o passo `published`
        # (determinístico) — foi isso que tirou o acoplamento `-kf` ↔ profundidade ≥ 3
        self.assertNotIn("-kf", argv)
        self.assertEqual(argv[argv.index("-d") + 1], "1")   # raso: crawl é meio, não fim
        self.assertNotIn("-jsl", argv)                   # modo `published` não mexe em JS
        self.assertNotIn("-aff", argv)                   # NUNCA preenche formulário (escrita)
        self.assertIn("-dr", argv)                        # não segue redirect externo
        self.assertIn("-cs", argv)                        # filtro de URL no próprio Katana

        self.cfg = self.sb.write_config(endpoint_discovery_mode="crawl")
        run_id2 = self._scan().run_id
        argv2 = _json.loads(
            next(
                row["argv_json"]
                for row in self.store.tool_runs_for(run_id2)
                if row["step"] == "endpoints"
            )
        )
        self.assertIn("-jsl", argv2)
        self.assertIn("-xhr", argv2)
        self.assertNotIn("-aff", argv2)

    def test_profundidade_zero_nao_desliga_o_katana(self) -> None:
        self._entradas([{"request": {"endpoint": "https://www.example.com/"}}])
        self.cfg = self.sb.write_config(endpoint_discovery_mode="crawl", endpoint_depth=0)
        run_id = self._scan().run_id
        argv = json.loads(next(r["argv_json"] for r in self.store.tool_runs_for(run_id)
                               if r["step"] == "endpoints"))
        self.assertEqual(argv[argv.index("-d") + 1], "2147483647")
        self.assertIn("-dr", argv)

    def test_cobertura_da_enumeração(self) -> None:
        self._entradas([{"request": {"endpoint": "https://www.example.com/a"}}])
        summary = self._scan()
        self.assertEqual(self._dominio(summary.run_id, "endpoint_discovery_mode"), {"published"})
        self.assertEqual(self._dominio(summary.run_id, "endpoint_seeds"), {"2"})
        self.assertEqual(self._dominio(summary.run_id, "endpoint_found"), {"1"})
        self.assertEqual(self._dominio(summary.run_id, "endpoint_hosts_reached"), {"1"})

    def test_teto_de_sementes_e_registrado(self) -> None:
        self.cfg = self.sb.write_config(
            endpoint_max_hosts=1, endpoint_discovery_mode="published"
        )
        self._entradas([{"request": {"endpoint": "https://www.example.com/a"}}])
        summary = self._scan()
        self.assertEqual(self._dominio(summary.run_id, "endpoint_seeds"), {"2"})
        self.assertEqual(self._dominio(summary.run_id, "endpoint_seeds_truncated"), {"1"})


class EndpointCharacterizationTest(unittest.TestCase):
    """Etapa C: medir o CAMINHO — `/` IIS e `/api` Tomcat no mesmo nome, sem vazar entre camadas."""

    def setUp(self) -> None:
        self.sb = Sandbox()
        self.cfg = self.sb.write_config()
        self.scope = self.sb.scope()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def _scan(self, web=None, endpoints=None, **cfg_extra):
        cfg_extra.setdefault("endpoint_discovery_mode", "published")
        self.cfg = self.sb.write_config(**cfg_extra)
        subs, dns = run_fixtures_v1()
        self.sb.write_fixtures(subs, dns)
        self.sb.write_web_fixtures(
            web
            or {
                "www.example.com": {
                    "url": "https://www.example.com",
                    "scheme": "https",
                    "port": "443",
                    "status_code": 200,
                }
            },
            {},
        )
        self.sb.write_endpoint_fixtures(
            endpoints
            if endpoints is not None
            else [{"request": {"endpoint": "https://www.example.com/", "attribute": "known-files"}},
                  {"request": {"endpoint": "https://www.example.com/api/v1"}}]
        )
        return run_scan(self.cfg, self.scope, self.store)

    def _endpoint(self, run_id: int, label: str, attribute: str) -> set[str]:
        return {
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND entity_key = ? "
                "AND attribute = ?",
                (run_id, f"endpoint:{label}", attribute),
            )
        }

    def test_mede_tecnologia_por_caminho_e_nao_vaza_para_o_host(self) -> None:
        summary = self._scan(
            web={
                "www.example.com": {"url": "https://www.example.com", "scheme": "https",
                                    "port": "443", "status_code": 200},
                "https://www.example.com/": {"url": "https://www.example.com/", "scheme": "https",
                                             "port": "443", "status_code": 200,
                                             "title": "Portal", "webserver": "Microsoft-IIS/10.0",
                                             "tech": ["Microsoft-IIS/10.0"]},
                "https://www.example.com/api/v1": {"url": "https://www.example.com/api/v1",
                                                   "scheme": "https", "port": "443",
                                                   "status_code": 200, "title": "API",
                                                   "webserver": "Apache-Coyote/1.1",
                                                   "tech": ["Tomcat 9.0.65"]},
            }
        )
        self.assertEqual(summary.status, "done", summary.warnings)

        # o MESMO nome, duas aplicações: cada fato na camada do caminho
        self.assertEqual(
            self._endpoint(summary.run_id, "www.example.com/", "tech"), {"Microsoft-IIS/10.0"}
        )
        self.assertEqual(
            self._endpoint(summary.run_id, "www.example.com/api/v1", "tech"), {"Tomcat 9.0.65"}
        )
        self.assertEqual(
            self._endpoint(summary.run_id, "www.example.com/api/v1", "http_server"),
            {"Apache-Coyote/1.1"},
        )
        # e NADA disso é copiado para o host (camada diferente, fato diferente)
        host_tech = {
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND entity_key = ? "
                "AND attribute = 'tech'",
                (summary.run_id, "host:www.example.com"),
            )
        }
        self.assertNotIn("Tomcat 9.0.65", host_tech)
        self.assertNotIn("Microsoft-IIS/10.0", host_tech)

        markdown = build_report(self.store, self.cfg, summary.run_id)
        self.assertIn("Tomcat 9.0.65", markdown)
        self.assertIn("Hosts com mais de uma aplicação", markdown)

    def test_pagina_de_borda_e_qualificada(self) -> None:
        """403 curto e sem título é borda: sem isso o Server do WAF viraria 'do app'."""
        summary = self._scan(
            web={
                "www.example.com": {"url": "https://www.example.com", "scheme": "https",
                                    "port": "443", "status_code": 200},
                "https://www.example.com/api/v1": {"url": "https://www.example.com/api/v1",
                                                   "scheme": "https", "port": "443",
                                                   "status_code": 403,
                                                   "content_length": 512,
                                                   "webserver": "BIG-IP"},
            }
        )
        self.assertEqual(
            self._endpoint(summary.run_id, "www.example.com/api/v1", "edge_response"), {"1"}
        )
        evidencia = self._endpoint(summary.run_id, "www.example.com/api/v1", "edge_evidence")
        self.assertTrue(any("status=403" in item for item in evidencia))
        # resposta grande não é tratada como página de borda
        self.assertEqual(self._endpoint(summary.run_id, "www.example.com/", "edge_response"), set())

    def test_privacidade_reaproveitada_no_nivel_do_caminho(self) -> None:
        """O parser do httpx é o mesmo: cookie só nome, valor de header saneado."""
        summary = self._scan(
            web={
                "www.example.com": {"url": "https://www.example.com", "scheme": "https",
                                    "port": "443", "status_code": 200},
                "https://www.example.com/api/v1": {
                    "url": "https://www.example.com/api/v1",
                    "scheme": "https", "port": "443", "status_code": 302,
                    "location": "https://www.example.com/login?token=segredo123",
                    "header": {
                        "set_cookie": ["SESSION=abc123segredo; Path=/"],
                        "authorization": "Bearer eyJhbGciOi",
                        "x_powered_by": "ASP.NET",
                    },
                },
            }
        )
        blob = " ".join(
            row["value"]
            for row in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND entity_key = ?",
                (summary.run_id, "endpoint:www.example.com/api/v1"),
            )
        )
        self.assertNotIn("segredo123", blob)
        self.assertNotIn("abc123segredo", blob)
        self.assertNotIn("eyJhbGciOi", blob)
        self.assertIn("session", blob)          # nome do cookie, sim
        self.assertIn("x_powered_by: ASP.NET", blob)

    def test_teto_da_caracterizacao_e_contado(self) -> None:
        summary = self._scan(endpoint_http_max=1)
        self.assertEqual(
            {
                row["value"]
                for row in self.conn.execute(
                    "SELECT value FROM run_observations WHERE run_id = ? AND attribute = ?",
                    (summary.run_id, "endpoint_http_truncated"),
                )
            },
            {"1"},
        )
        self.assertEqual(
            {
                row["value"]
                for row in self.conn.execute(
                    "SELECT value FROM run_observations WHERE run_id = ? AND attribute = ?",
                    (summary.run_id, "endpoint_http_probed"),
                )
            },
            {"1"},
        )

    def test_so_mede_caminho_que_foi_enumerado(self) -> None:
        """Sem enumeração não há caminho — e a rodada diz isso em vez de inventar."""
        self.sb.write_fixtures(*run_fixtures_v1())
        self.sb.write_web_fixtures(
            {"www.example.com": {"url": "https://www.example.com", "scheme": "https",
                                 "port": "443", "status_code": 200}},
            {},
        )
        summary = run_scan(self.cfg, self.scope, self.store)   # sem endpoints.jsonl
        self.assertEqual(
            self.conn.execute(
                "SELECT COUNT(*) c FROM entities WHERE entity_type = 'endpoint'"
            ).fetchone()["c"],
            0,
        )
        self.assertEqual(
            {
                row["value"]
                for row in self.conn.execute(
                    "SELECT value FROM run_observations WHERE run_id = ? AND attribute = ?",
                    (summary.run_id, "endpoint_http_seeds"),
                )
            },
            {"0"},
        )


if __name__ == "__main__":
    unittest.main()
