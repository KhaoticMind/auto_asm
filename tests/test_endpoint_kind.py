"""Tipo de caminho: aplicação, API, estático, erro ou bloqueio — DERIVADO, não coletado.

Motivo (medido): a rodada 1 do modelo em camadas achou 999 endpoints, boa parte bundle JS e
CSS, e nenhum host com dois `Server` (a borda normaliza o header). Sem separar "aplicação"
de "arquivo", "quantas aplicações este nome serve?" não tem resposta confiável.
"""

from __future__ import annotations

import unittest

from asm.endpointkind import DERIVATION, annotate_endpoint_kind, classify
from asm.keys import endpoint_key
from asm.report import build_report
from tests.helpers import Sandbox


class ClassifyTest(unittest.TestCase):
    def test_precedencia_documentada(self) -> None:
        # 1) borda ganha de tudo: quem respondeu não foi a aplicação
        self.assertEqual(classify({"edge_response": "1", "http_status": "200"})[0], "bloqueio")
        # 2) API por content-type, mesmo com erro (interface de máquina é interface de máquina)
        self.assertEqual(
            classify({"http_content_type": "application/json", "http_status": "401"})[0], "api"
        )
        # 3) API por prefixo de caminho
        self.assertEqual(classify({"path": "/api/v1/items", "http_status": "404"})[0], "api")
        # 4) estático por content-type e por extensão
        self.assertEqual(classify({"http_content_type": "text/css", "http_status": "200"})[0], "estatico")
        self.assertEqual(
            classify({"path": "/assets/app-a1b2c3.js", "http_status": "200"})[0], "estatico"
        )
        # 5) erro
        self.assertEqual(classify({"path": "/nao-existe", "http_status": "404"})[0], "erro")
        self.assertEqual(classify({"path": "/x", "flag": "http_falhou"})[0], "erro")
        # 6) aplicação
        self.assertEqual(
            classify({"path": "/", "http_status": "200", "http_content_type": "text/html"})[0],
            "aplicacao",
        )

    def test_sem_medicao_nao_e_aplicacao(self) -> None:
        """"Não medido" não pode virar "aplicação" — nem no relatório, nem como alvo."""
        self.assertEqual(classify({"path": "/sumiu"})[0], "desconhecido")
        self.assertEqual(classify({})[0], "desconhecido")
        # com medição, classifica normalmente
        self.assertEqual(classify({"path": "/", "http_status": "200"})[0], "aplicacao")

    def test_extensao_vence_prefixo_de_versao(self) -> None:
        """Caso real: `/v2/assets/index-*.css` era classificado como API pelo prefixo."""
        self.assertEqual(
            classify({"path": "/v2/assets/index-pF98Hf-x.js", "http_status": "200"})[0],
            "estatico",
        )
        self.assertEqual(classify({"path": "/v2/constants.js", "http_status": "200"})[0], "estatico")
        # e a API de verdade continua API
        self.assertEqual(classify({"path": "/api/v2/users", "http_status": "200"})[0], "api")
        self.assertEqual(classify({"path": "/rest/itens", "http_status": "404"})[0], "api")

    def test_evidencia_acompanha_o_veredito(self) -> None:
        _tipo, evidencia = classify({"path": "/assets/x.css", "http_status": "200"})
        self.assertIn(".css", evidencia)
        _tipo, evidencia = classify({"edge_response": "1"})
        self.assertIn("borda", evidencia)


class AnnotateTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
        self.cfg = self.sb.write_config()
        self.scope = self.sb.scope()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def _rodada(self) -> int:
        run_id = self.store.start_run(self.scope, 1, config_hash="t", status="running")
        dados = [
            ("/", "200", "text/html", None),
            ("/api/v1", "401", "application/json", None),
            ("/assets/app.js", "200", "application/javascript", None),
            ("/sumiu", "404", "text/html", None),
            ("/bloqueado", "403", None, "1"),
        ]
        observacoes = []
        for caminho, status, tipo, bloqueio in dados:
            key = endpoint_key("www.example.com", caminho)
            label = key.split(":", 1)[1]
            observacoes.append((key, "endpoint", label, "http_status", status))
            if tipo:
                observacoes.append((key, "endpoint", label, "http_content_type", tipo))
            if bloqueio:
                observacoes.append((key, "endpoint", label, "edge_response", bloqueio))
        self.store.observe_many(run_id, observacoes)
        self.conn.commit()
        return run_id

    def test_deriva_o_tipo_e_e_substituivel(self) -> None:
        run_id = self._rodada()
        stats = annotate_endpoint_kind(self.store, run_id, self.cfg)
        self.assertEqual(stats.by_kind["aplicacao"], 1)
        self.assertEqual(stats.by_kind["api"], 1)
        self.assertEqual(stats.by_kind["estatico"], 1)
        self.assertEqual(stats.by_kind["erro"], 1)
        self.assertEqual(stats.by_kind["bloqueio"], 1)

        # é derivação: dá para apagar e recalcular sem tocar em fato coletado
        apagadas = self.store.replace_derived(run_id, DERIVATION)
        self.assertGreater(apagadas, 0)
        fatos = self.conn.execute(
            "SELECT COUNT(*) c FROM run_observations WHERE run_id = ? AND attribute = 'http_status'",
            (run_id,),
        ).fetchone()["c"]
        self.assertEqual(fatos, 5)

    def test_relatorio_separa_aplicacao_de_arquivo(self) -> None:
        run_id = self._rodada()
        annotate_endpoint_kind(self.store, run_id, self.cfg)
        markdown = build_report(self.store, self.cfg, run_id)
        self.assertIn("Por tipo:", markdown)
        self.assertIn("Só `aplicacao` e `api` contam como aplicação", markdown)
        self.assertIn("| tipo |", markdown)
        self.assertIn("host(s) com aplicação de verdade", markdown)
        self.assertIn("estatico", markdown)


if __name__ == "__main__":
    unittest.main()
