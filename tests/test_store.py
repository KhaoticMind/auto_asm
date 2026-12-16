"""Testes do modelo de dados: presença por rodada + histórico SCD2."""

from __future__ import annotations

import json
import unittest

from tests.helpers import Sandbox

HOST = "host:a.example.com"


class StoreScd2Test(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
        self.conn, self.store = self.sb.open_db()
        self.scope = self.sb.scope()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def _spans(self, attribute: str) -> list:
        return [
            dict(r)
            for r in self.conn.execute(
                "SELECT value, first_seen_run, last_seen_run, valid_from_run, valid_to_run, "
                "times_seen, is_current FROM attribute_history "
                "WHERE entity_key = ? AND attribute = ? ORDER BY id",
                (HOST, attribute),
            )
        ]

    def test_run_stats_conta_por_observacoes_nao_por_ciclo_de_vida(self) -> None:
        """Invariante 14 no resumo: 'entidades presentes' = as OBSERVADAS na rodada.

        Uma rodada que registra metadado (scope/vantage/role) de uma entidade antiga
        avança o `last_seen_run` dela; o span de ciclo de vida passaria a incluí-la nas
        estatísticas de rodadas INTERMEDIÁRIAS que nunca a observaram (aconteceu com a
        rodada 33: metadado da rodada 34 fez o resumo regenerado mudar 20→22 entidades).
        """
        r1 = self.store.start_run(self.scope, 1)
        self.store.observe(r1, HOST, "host", "a", "1.1.1.1", label="a.example.com")

        r2 = self.store.start_run(self.scope, 1)
        self.store.observe(r2, "ip:2.0.0.1", "ip", "ptr", "x.example.com")

        # rodada 3 (simulada) só toca o metadado da entidade da rodada 1
        r3 = self.store.start_run(self.scope, 1)
        self.store.observe(r3, HOST, "host", "vantage", "lab", label="a.example.com")

        stats = self.store.run_stats(r2)
        self.assertEqual(stats["entities"], 1)          # só o ip: observado na rodada 2
        self.assertEqual(stats["by_type"].get("ip"), 1)
        self.assertEqual(stats["by_type"].get("host", 0), 0)  # host só tem metadado futuro

    def test_finish_run_persiste_etapa_interrompida(self) -> None:
        import sqlite3
        run_id = self.store.start_run(self.scope, 1)
        self.conn.execute(
            "INSERT INTO tool_runs(run_id, step, tool, argv_json, tier, status, started_at) "
            "VALUES (?, 'coleta', 'dnsx', '[]', 1, 'running', '2026-01-01')", (run_id,),
        )
        self.store.finish_run(run_id, "interrupted")
        with sqlite3.connect(self.store.db_path) as other:
            status = other.execute("SELECT status FROM tool_runs WHERE run_id = ?", (run_id,)).fetchone()
        other.close()
        self.assertEqual(status[0], "interrupted")

    def test_presence_per_run_and_scd2_spans(self) -> None:
        # rodada 1: a=1.1.1.1 e txt presente
        r1 = self.store.start_run(self.scope, 1)
        self.assertTrue(self.store.observe(r1, HOST, "host", "a", "1.1.1.1", label="a.example.com"))
        self.store.observe(r1, HOST, "host", "txt", "v=spf1 -all", label="a.example.com")
        self.store.close_absent(r1)

        # rodada 2: 'a' muda de valor, txt desaparece
        r2 = self.store.start_run(self.scope, 1)
        self.store.observe(r2, HOST, "host", "a", "2.2.2.2", label="a.example.com")
        closed = self.store.close_absent(r2)
        self.assertGreaterEqual(closed, 1)

        spans_a = self._spans("a")
        self.assertEqual(len(spans_a), 2)
        self.assertEqual(spans_a[0]["value"], "1.1.1.1")
        self.assertEqual((spans_a[0]["valid_from_run"], spans_a[0]["valid_to_run"]), (1, 2))
        self.assertEqual(spans_a[0]["is_current"], 0)
        self.assertEqual((spans_a[1]["valid_from_run"], spans_a[1]["valid_to_run"]), (2, None))
        self.assertEqual(spans_a[1]["is_current"], 1)

        spans_txt = self._spans("txt")
        self.assertEqual(spans_txt[0]["valid_to_run"], 2)
        self.assertEqual(spans_txt[0]["is_current"], 0)

        # rodada 3: o valor de 1.1.1.1 volta -> novo span (não reabre o antigo)
        r3 = self.store.start_run(self.scope, 1)
        self.store.observe(r3, HOST, "host", "a", "1.1.1.1", label="a.example.com")
        self.store.close_absent(r3)
        spans_a = self._spans("a")
        self.assertEqual(len(spans_a), 3)
        self.assertEqual(spans_a[2]["valid_from_run"], 3)
        self.assertEqual(spans_a[2]["is_current"], 1)

    def test_authorization_is_snapshotted_per_run(self) -> None:
        """Mudar a ROE depois NÃO pode alterar relatórios antigos (auditoria)."""
        scope = self.sb.scope("auditoria", authorization_ref="ROE-A-2026")
        r1 = self.store.start_run(scope, 1, notes="com ROE-A")

        scope2 = self.sb.scope("auditoria", authorization_ref="ROE-B-2027")
        r2 = self.store.start_run(scope2, 1, notes="com ROE-B")

        self.assertEqual(self.store.get_run(r1)["authorization_ref"], "ROE-A-2026")
        self.assertEqual(self.store.get_run(r2)["authorization_ref"], "ROE-B-2027")
        definition = json.loads(self.store.get_run(r1)["definition_json"])
        self.assertEqual(definition["authorization_ref"], "ROE-A-2026")
        self.assertIsNotNone(self.store.get_run(r1)["scope_hash"])

    def test_duplicate_observation_in_same_run_is_idempotent(self) -> None:
        r1 = self.store.start_run(self.scope, 1)
        self.assertTrue(self.store.observe(r1, HOST, "host", "a", "1.1.1.1", label="a"))
        self.assertFalse(self.store.observe(r1, HOST, "host", "a", "1.1.1.1", label="a"))
        count = self.conn.execute(
            "SELECT COUNT(*) c FROM run_observations WHERE run_id = ?", (r1,)
        ).fetchone()["c"]
        self.assertEqual(count, 1)
        self.assertEqual(self._spans("a")[0]["times_seen"], 1)

    def test_resolved_hosts_does_not_cross_join(self) -> None:
        """Regressão: `JOIN entities ON o.entity_key = o.entity_key` é produto cartesiano.

        O bug devolvia 2317 "hosts" a partir de 898 — passos de rede receberam alvos
        inexistentes e uma rodada real levou 10 min em vez de 5.
        """
        r1 = self.store.start_run(self.scope, 1)
        self.store.observe(r1, HOST, "host", "a", "1.1.1.1", label="a.example.com")
        self.store.observe(r1, HOST, "host", "cname", "x.elb.amazonaws.com", label="a.example.com")
        # muitos hosts SEM resolução: num cross join eles contaminariam o resultado
        for i in range(30):
            key = f"host:vazio{i}.example.com"
            self.store.observe(r1, key, "host", "dns_status", "no_answer", label=f"vazio{i}.example.com")
        resolved = self.store.resolved_hosts(r1)
        self.assertEqual(resolved, ["a.example.com"])
        self.assertEqual(len(resolved), 1)

    def test_resolved_hosts_filters_by_scope(self) -> None:
        """Banco multi-escopo não pode vazar alvo de um escopo para outro."""
        r1 = self.store.start_run(self.scope, 1)
        self.store.observe(r1, HOST, "host", "a", "1.1.1.1", label="a.example.com")
        self.store.observe(
            r1, "host:portal.outro.net", "host", "a", "9.9.9.9", label="portal.outro.net"
        )
        outro = self.sb.scope("outro", domains=["outro.net"])
        self.assertEqual(self.store.resolved_hosts(r1, scope=outro), ["portal.outro.net"])
        self.assertEqual(self.store.resolved_hosts(r1, scope=self.scope), ["a.example.com"])

    def test_collected_vs_derived_and_replacement(self) -> None:
        """Fato com `tool_run_id` é `collect`; derivação é substituível, não acumulativa.

        Sem isso, re-rodar a atribuição com regras melhores deixaria "Windows" e
        "Windows Server 2019" vigentes ao mesmo tempo (migração 0004).
        """
        r1 = self.store.start_run(self.scope, 1)
        # fato coletado (tem dono: veio de ferramenta)
        self.store.observe(r1, HOST, "host", "http_server", "Microsoft-IIS/10.0",
                           tool_run_id=None, label="a.example.com")
        self.store.conn.execute(
            "INSERT INTO tool_runs(run_id, step, tool, argv_json, tier, status, started_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (r1, "s", "t", "[]", 1, "ok", "2026-01-01T00:00:00+00:00"),
        )
        tool_run_id = self.store.conn.execute("SELECT MAX(id) id FROM tool_runs").fetchone()["id"]
        self.store.observe(r1, HOST, "host", "http_status", 200,
                           tool_run_id=tool_run_id, label="a.example.com")
        # derivação v1
        self.store.observe(r1, HOST, "host", "fingerprint_os", "Windows",
                           label="a.example.com", derivation="fingerprint@v1")

        origins = {
            (row["attribute"], row["origin"], row["derivation"])
            for row in self.conn.execute("SELECT * FROM run_observations WHERE run_id = ?", (r1,))
        }
        self.assertIn(("http_status", "collect", None), origins)
        self.assertIn(("http_server", "derive", None), origins)  # sem tool_run_id
        self.assertIn(("fingerprint_os", "derive", "fingerprint@v1"), origins)

        # recalcular com regras melhores: substitui, não acumula
        replaced = self.store.replace_derived(r1, "fingerprint@v1")
        self.assertEqual(replaced, 1)
        self.store.observe(r1, HOST, "host", "fingerprint_os", "Windows Server 2019",
                           label="a.example.com", derivation="fingerprint@v1")
        self.store.rebuild_history()

        current = self.store.current_attributes(HOST)["fingerprint_os"]
        self.assertEqual(current, ["Windows Server 2019"])  # e NÃO os dois
        # fato coletado permanece intacto
        self.assertEqual(self.store.current_attributes(HOST)["http_status"], ["200"])

    def test_replace_derived_never_touches_collected(self) -> None:
        r1 = self.store.start_run(self.scope, 1)
        self.store.observe(r1, HOST, "host", "a", "1.1.1.1", label="a.example.com")
        self.store.observe(r1, HOST, "host", "provider", "aws",
                           label="a.example.com", derivation="provider@v1")
        self.assertEqual(self.store.replace_derived(r1, "provider@v1"), 1)
        remaining = {
            row["attribute"]
            for row in self.conn.execute("SELECT attribute FROM run_observations WHERE run_id = ?", (r1,))
        }
        self.assertEqual(remaining, {"a"})  # só o coletado

    def test_multivalued_attributes_keep_all_current_values(self) -> None:
        """`a`, `ns`, `tech` são multivalorados: a vigência é por VALOR."""
        r1 = self.store.start_run(self.scope, 1)
        for attr, value in (
            ("a", "1.1.1.1"), ("a", "2.2.2.2"),
            ("tech", "Nginx"), ("tech", "React"),
            ("cname", "x.elb.amazonaws.com"),
        ):
            self.store.observe(r1, HOST, "host", attr, value, label="a.example.com")
        self.store.close_absent(r1)
        current = self.store.current_attributes(HOST)
        self.assertEqual(sorted(current["a"]), ["1.1.1.1", "2.2.2.2"])
        self.assertEqual(sorted(current["tech"]), ["Nginx", "React"])

        # rodada 2: só um dos IPs é observado; o outro tem o span encerrado
        r2 = self.store.start_run(self.scope, 1)
        self.store.observe(r2, HOST, "host", "a", "1.1.1.1", label="a.example.com")
        self.store.close_absent(r2)
        current = self.store.current_attributes(HOST)
        self.assertEqual(current["a"], ["1.1.1.1"])
        spans = [
            dict(r)
            for r in self.conn.execute(
                "SELECT value, valid_from_run, valid_to_run, is_current "
                "FROM attribute_history WHERE entity_key = ? AND attribute = 'a' ORDER BY value",
                (HOST,),
            )
        ]
        self.assertEqual(
            [(s["value"], s["valid_to_run"], s["is_current"]) for s in spans],
            [("1.1.1.1", None, 1), ("2.2.2.2", 2, 0)],
        )
        # nenhum span pode nascer e morrer na mesma rodada (sintoma do bug antigo)
        bugs = self.conn.execute(
            "SELECT COUNT(*) c FROM attribute_history WHERE valid_from_run = valid_to_run"
        ).fetchone()["c"]
        self.assertEqual(bugs, 0)

    def test_rebuild_history_matches_incremental(self) -> None:
        """`attribute_history` é derivação de `run_observations`: replay reproduz."""
        r1 = self.store.start_run(self.scope, 1)
        for attr, value in (("a", "1.1.1.1"), ("a", "2.2.2.2"), ("txt", "v=spf1 -all")):
            self.store.observe(r1, HOST, "host", attr, value, label="a.example.com")
        self.store.close_absent(r1)
        r2 = self.store.start_run(self.scope, 1)
        self.store.observe(r2, HOST, "host", "a", "2.2.2.2", label="a.example.com")
        self.store.close_absent(r2)
        self.store.finish_run(r1, "done")
        self.store.finish_run(r2, "done")

        def snapshot() -> list[tuple]:
            return [
                tuple(row)
                for row in self.conn.execute(
                    "SELECT entity_key, attribute, value, first_seen_run, last_seen_run, "
                    "valid_from_run, valid_to_run, is_current, times_seen "
                    "FROM attribute_history ORDER BY entity_key, attribute, value, id"
                )
            ]

        before = snapshot()
        stats = self.store.rebuild_history()
        self.assertGreater(stats["spans"], 0)
        self.assertEqual(snapshot(), before)

    def test_outro_escopo_e_rodada_interrompida_nao_encerram_historico(self) -> None:
        first = self.store.start_run(self.scope, 1)
        self.store.observe(first, HOST, "host", "a", "1.1.1.1", label="a.example.com")
        self.store.finish_run(first, "done")
        other = self.store.start_run(self.sb.scope("outra", domains=["outra.example"]), 1)
        self.store.observe(other, "host:outra.example", "host", "a", "2.2.2.2", label="outra.example")
        self.store.close_absent(other)
        self.store.finish_run(other, "done")
        self.assertEqual(self.store.current_attributes(HOST)["a"], ["1.1.1.1"])
        partial = self.store.start_run(self.scope, 1)
        self.store.finish_run(partial, "interrupted")
        self.store.rebuild_history()
        self.assertEqual(self.store.current_attributes(HOST)["a"], ["1.1.1.1"])

    def test_replay_nao_trata_coleta_parcial_como_ausencia(self) -> None:
        first = self.store.start_run(self.scope, 1)
        self.store.observe(first, HOST, "host", "a", "1.1.1.1", label="a.example.com")
        self.store.finish_run(first, "done")
        partial = self.store.start_run(self.scope, 1)
        self.store.observe(partial, "domain:example.com", "domain", "history_coverage", "partial")
        self.store.finish_run(partial, "done")
        self.store.rebuild_history()
        self.assertEqual(self.store.current_attributes(HOST)["a"], ["1.1.1.1"])

    def test_mudanca_na_definicao_do_escopo_nao_prova_ausencia(self) -> None:
        first = self.store.start_run(self.scope, 1)
        self.store.observe(first, HOST, "host", "a", "1.1.1.1", label="a.example.com")
        self.store.finish_run(first, "done")
        changed = self.sb.scope("exemplo", domains=["outro.example"])
        second = self.store.start_run(changed, 1)
        self.store.close_absent(second)
        self.store.finish_run(second, "done")
        self.assertEqual(self.store.current_attributes(HOST)["a"], ["1.1.1.1"])
        self.store.rebuild_history()
        self.assertEqual(self.store.current_attributes(HOST)["a"], ["1.1.1.1"])

    def test_entity_lifetime_and_absence(self) -> None:
        r1 = self.store.start_run(self.scope, 1)
        self.store.observe(r1, HOST, "host", "a", "1.1.1.1", label="a.example.com")
        self.store.close_absent(r1)
        r2 = self.store.start_run(self.scope, 1)  # nada observado na rodada 2
        self.store.close_absent(r2)

        row = self.store.get_entity(HOST)
        self.assertEqual(row["first_seen_run"], 1)
        self.assertEqual(row["last_seen_run"], 1)  # não foi observado na rodada 2
        self.assertEqual(self.store.entities_for_run(r2, types=["host"]), [])
        self.assertEqual(len(self.store.entities_for_run(r1, types=["host"])), 1)

    def test_mark_exclusion_preserves_evidence(self) -> None:
        r1 = self.store.start_run(self.scope, 1)
        self.store.observe(r1, HOST, "host", "a", "1.1.1.1", label="a.example.com")
        self.store.mark_exclusion(HOST, "wildcard_dns")
        self.store.observe(r1, HOST, "host", "excluded", "wildcard_dns", label="a.example.com")
        self.assertEqual(self.store.get_entity(HOST)["exclusion_reason"], "wildcard_dns")
        self.assertEqual(self.store.entities_for_run(r1, types=["host"]), [])
        self.assertEqual(len(self.store.entities_for_run(r1, types=["host"], clean_only=False)), 1)
        # o valor observado antes da exclusão continua auditável
        self.assertEqual(self.store.current_attributes(HOST)["a"], ["1.1.1.1"])


if __name__ == "__main__":
    unittest.main()


class InterruptedToolRunTest(unittest.TestCase):
    """Etapa que ficou `running` não pode ficar mentindo depois que a rodada fecha.

    Aconteceu de verdade: resumes interrompidos no meio (watchdog/kill) deixaram linhas
    `running` com 0 ms na rodada 7, e o relatório as mostrava como se estivessem ativas.
    """

    def setUp(self) -> None:
        self.sb = Sandbox()
        self.conn, self.store = self.sb.open_db()
        self.scope = self.sb.scope()
        self.run_id = self.store.start_run(self.scope, 1, config_hash="t", status="running")

    def tearDown(self) -> None:
        self.sb.cleanup()

    def test_rodada_que_fecha_nao_deixa_etapa_em_running(self) -> None:
        self.conn.execute(
            "INSERT INTO tool_runs (run_id, step, tool, tier, status, started_at, argv_json) "
            "VALUES (?, 'x', 'httpx', 1, 'running', '2026-10-13T00:00:00+00:00', '[]')",
            (self.run_id,),
        )
        self.conn.commit()
        self.store.finish_run(self.run_id, status="done")
        linha = self.conn.execute(
            "SELECT status, error FROM tool_runs WHERE run_id = ?", (self.run_id,)
        ).fetchone()
        self.assertEqual(linha["status"], "interrupted")
        self.assertIn("interrompido", linha["error"])


if __name__ == "__main__":
    unittest.main()
