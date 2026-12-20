"""Teste ponta a ponta, offline (ferramentas falsas).

Cobre: rodada completa -> persistência -> wildcard -> exclusão de escopo ->
segunda rodada -> SCD2/diff -> relatório -> export autocontido -> integridade.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from asm.diff import diff_runs
from asm.export import export_run
from asm.pipeline import run_scan
from asm.report import build_report
from tests.helpers import Sandbox, run_fixtures_v1, run_fixtures_v2


class EndToEndTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = Sandbox()
        self.cfg = self.sb.write_config()
        self.scope = self.sb.scope()
        self.conn, self.store = self.sb.open_db()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def _scan_v1(self):
        self.sb.write_fixtures(*run_fixtures_v1())
        return run_scan(self.cfg, self.scope, self.store)

    def _scan_v2(self):
        self.sb.write_fixtures(*run_fixtures_v2())
        return run_scan(self.cfg, self.scope, self.store)

    def test_coleta_parcial_nao_fecha_atributos_nao_medidos(self) -> None:
        self._scan_v1()
        previous = self.store.current_attributes("host:api.example.com").get("a")
        self.assertTrue(previous)
        result = run_scan(self.cfg, self.scope, self.store, only=["wayback"])
        self.assertEqual(result.status, "done")
        self.assertEqual(self.store.current_attributes("host:api.example.com").get("a"), previous)
        self.store.rebuild_history()
        self.assertEqual(self.store.current_attributes("host:api.example.com").get("a"), previous)

    # ------------------------------------------------------------------ rodada 1

    def test_full_round_trip(self) -> None:
        summary = self._scan_v1()
        self.assertEqual(summary.status, "done", summary.warnings)
        self.assertEqual(summary.run_id, 1)

        # 4 hosts limpos: apex + www + api + mail (junk é wildcard, evil está fora do escopo)
        self.assertEqual(summary.classify["hosts_kept"], 4)
        self.assertEqual(summary.classify["hosts_total"], 6)
        self.assertEqual(summary.classify["excluded"].get("wildcard_dns"), 1)
        self.assertEqual(summary.classify["excluded"].get("out_of_scope"), 1)
        self.assertEqual(summary.classify["wildcard_zones"], ["example.com"])
        self.assertEqual(summary.classify["no_dns"], 0)

        # o gate de saúde de DNS passou e ficou auditável
        self.assertTrue(summary.health["ok"])
        self.assertEqual(
            {
                r["value"]
                for r in self.conn.execute(
                    "SELECT value FROM run_observations WHERE run_id = 1 AND attribute = 'dns_health'"
                )
            },
            {"ok"},
        )

        # provedor/ASN: derivação offline sobre o A/CNAME já coletado
        self.assertEqual(summary.providers["by_provider"].get("aws"), 1)  # CNAME p/ ELB
        self.assertEqual(summary.providers["by_method"].get("cname"), 1)
        self.assertGreaterEqual(summary.providers["by_provider"].get("unknown", 0), 1)

        # exclusões marcadas, com evidência preservada
        junk = self.store.get_entity("host:junk.example.com")
        self.assertEqual(junk["exclusion_reason"], "wildcard_dns")
        evil = self.store.get_entity("host:evil.other.com")
        self.assertEqual(evil["exclusion_reason"], "out_of_scope")
        # host fora do escopo NUNCA foi consultado no DNS (nenhuma observação de dns_status)
        queried = self.conn.execute(
            "SELECT COUNT(*) c FROM run_observations WHERE entity_key = 'host:evil.other.com' "
            "AND attribute = 'dns_status'"
        ).fetchone()["c"]
        self.assertEqual(queried, 0)

        # proveniência completa (gate de DNS é o primeiro passo auditável)
        tool_runs = self.store.tool_runs_for(1)
        self.assertEqual(
            [t["step"] for t in tool_runs],
            # `ua_gate` entra depois do httpx: host com endereço e sem medição de HTTP (o caso
        # dos "não medidos") é justamente onde se pergunta "é o cliente ou o caminho?"
        # `wayback` é passivo (tier 0) e roda logo após o subfinder: nome achado no arquivo
        # histórico é resolvido pelo dnsx na MESMA rodada.
        # `dnssec_walk` fecha a parte de DNS (2 consultas ao autoritativo, tier 1).
        [
            "dns_health",
            "subfinder",
            "wayback",
            "wildcard_dns",
            "dnsx",
            "httpx",
            "ua_gate",
            "tlsx",
            "dnssec_walk",
        ],
        )
        for tr in tool_runs:
            self.assertEqual(tr["status"], "ok")
            self.assertIsNotNone(tr["stdout_sha256"])
            self.assertTrue(Path(tr["stdout_path"]).exists(), tr["stdout_path"])
            json.loads(tr["argv_json"])  # argv auditável
        self.assertEqual(self.cfg.tool("subfinder"), str(self.sb.fake_subfinder))

        # DNS persistido e correlacionado
        attrs = self.store.current_attributes("host:example.com")
        self.assertEqual(attrs["a"], ["52.10.20.30"])
        self.assertIn("v=spf1 include:_spf.example.com -all", attrs["txt"])
        self.assertTrue(self.store.get_entity("ip:52.10.20.30"))

    # ------------------------------------------------------------------ rodada 2 + diff

    def test_subfinder_only_run_does_not_flag_no_dns(self) -> None:
        """Sem passo de DNS, 'não resolve' não foi medido — não pode virar flag."""
        from asm.report import build_report

        self.sb.write_fixtures(*run_fixtures_v1())
        summary = run_scan(self.cfg, self.scope, self.store, only=["subfinder"])
        self.assertEqual(summary.status, "done", summary.warnings)
        self.assertFalse(summary.classify["dns_collected"])
        self.assertEqual(summary.classify["no_dns"], 0)
        flags = self.conn.execute(
            "SELECT COUNT(*) c FROM run_observations WHERE run_id = ? "
            "AND attribute = 'flag' AND value = 'no_dns'",
            (summary.run_id,),
        ).fetchone()["c"]
        self.assertEqual(flags, 0)
        markdown = build_report(self.store, self.cfg, summary.run_id)
        self.assertIn("Não houve coleta de DNS nesta rodada", markdown)

    def test_baseline_do_diff_ignora_rodada_sem_dado(self) -> None:
        """`planned` (dry-run) ou `failed` (gate de DNS) não pode virar base do diff."""
        self._scan_v1()
        run_scan(self.cfg, self.scope, self.store, dry_run=True)   # rodada 2: plano
        summary = self._scan_v2()                                  # rodada 3: dado real
        self.assertEqual(summary.run_id, 3)
        self.assertEqual(self.store.previous_run_id(summary.run_id), 1)

    def test_report_warns_when_vantage_differs(self) -> None:
        """Comparar rodadas de vantages diferentes tem que AVISAR: senão o diff engana.

        Visão de atacante depende do ponto de observação (DNS/GeoDNS, allowlist de WAF,
        proxy). Sem o aviso, "mudou o ambiente" pode ser só "mudei de onde olho".
        """
        from asm.report import build_report

        self.cfg = self.sb.write_config(vantage_label="vps-sa-east-1")
        self._scan_v1()
        self.cfg = self.sb.write_config(vantage_label="residencial-isp")
        self._scan_v2()
        markdown = build_report(self.store, self.cfg, 2, diff_from=1)
        self.assertIn("Vantages diferentes", markdown)
        self.assertIn("vps-sa-east-1", markdown)
        self.assertIn("residencial-isp", markdown)
        self.assertIn("ponto de observação", markdown)
        # e com o mesmo vantage não há aviso
        self.cfg = self.sb.write_config(vantage_label="residencial-isp")
        sb2 = self.sb
        sb2.write_fixtures(*run_fixtures_v1())
        summary = run_scan(self.cfg, self.scope, self.store)
        markdown = build_report(self.store, self.cfg, summary.run_id, diff_from=2)
        self.assertNotIn("Vantages diferentes", markdown)
        self.assertIn("residencial-isp", markdown)

    def test_report_shows_vantage_in_header(self) -> None:
        from asm.report import build_report

        self.cfg = self.sb.write_config(vantage_label="lab-vm-01")
        summary = self._scan_v1()
        markdown = build_report(self.store, self.cfg, summary.run_id)
        self.assertIn("vantage da coleta", markdown)
        self.assertIn("lab-vm-01", markdown)

    def test_dns_health_gate_aborts_run(self) -> None:
        """Caminho de DNS quebrado deve ABORTAR a rodada.

        Sem o gate, cada host receberia `dns_status = no_answer` e o relatório sairia
        cheio de falsos 'candidato a subdomain takeover'.
        """
        subs, dns = run_fixtures_v1()
        dns.pop("example.com")  # o apex (controle) não resolve mais
        self.sb.write_fixtures(subs, dns)

        summary = run_scan(self.cfg, self.scope, self.store)
        self.assertEqual(summary.status, "failed")
        self.assertIn("gate de DNS", " ".join(summary.warnings))
        self.assertEqual([s["step"] for s in summary.steps], ["dns_health"])

        # nenhuma observação falsa de 'sem DNS' entrou no banco
        fake_absence = self.conn.execute(
            "SELECT COUNT(*) c FROM run_observations WHERE run_id = ? AND attribute = 'dns_status'",
            (summary.run_id,),
        ).fetchone()["c"]
        self.assertEqual(fake_absence, 0)
        # o motivo do aborto ficou registrado
        health = {
            r["value"]
            for r in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? AND attribute = 'dns_health'",
                (summary.run_id,),
            )
        }
        self.assertEqual(health, {"failed"})
        self.assertEqual(self.store.get_run(summary.run_id)["status"], "failed")

    def test_wildcard_probed_but_not_detected_does_not_exclude(self) -> None:
        """Zona sondada ≠ zona com wildcard.

        Se o threshold não é atingido, o host que por acaso aponta para o mesmo IP do
        rótulo aleatório NÃO pode ser marcado/excluído — e o relatório não pode anunciar
        wildcard onde não existe.
        """
        from asm.report import build_report

        self.cfg = self.sb.write_config(wildcard_labels=5, wildcard_threshold=6)
        self.sb.write_fixtures(*run_fixtures_v1())
        summary = run_scan(self.cfg, self.scope, self.store)
        self.assertEqual(summary.status, "done", summary.warnings)
        self.assertEqual(summary.classify["wildcard_zones"], [])
        self.assertEqual(summary.classify["wildcard_probed"], ["example.com"])
        self.assertEqual(summary.classify["excluded"], {"out_of_scope": 1})
        self.assertIsNone(self.store.get_entity("host:junk.example.com")["exclusion_reason"])
        markdown = build_report(self.store, self.cfg, summary.run_id)
        self.assertIn("Nenhuma zona com wildcard", markdown)

    def test_second_round_diff_and_scd2(self) -> None:
        self._scan_v1()
        summary2 = self._scan_v2()
        self.assertEqual(summary2.run_id, 2)
        self.assertEqual(summary2.status, "done", summary2.warnings)

        diff = diff_runs(self.store, 1, 2)
        added = {d.label for d in diff.added_entities}
        removed = {d.label for d in diff.removed_entities}
        self.assertIn("novo.example.com", added)
        # carry-over (padrão): www.example.com foi SEMEADO e re-medido na rodada 2 —
        # a fonte passiva esqueceu o nome, mas a memória o re-mede (`dnsx` mede de
        # novo): não é "desaparecido", é medição da rodada com procedência
        # explícita. Aposentadoria só com morte medida + janela em dias.
        self.assertNotIn("www.example.com", removed)
        self.assertEqual(
            self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = 2 "
                "AND entity_key = 'host:www.example.com' AND attribute = 'source'"
            ).fetchone()[0],
            "carryover:run-1",
        )
        self.assertGreaterEqual(
            int(summary2.stats["carryover"].get("hosts_seeded", 0)), 1)
        changed = {(c.label, c.attribute): (c.old, c.new) for c in diff.changed if c.single_swap}
        self.assertEqual(changed[("api.example.com", "a")], ("52.10.20.32", "52.10.20.99"))
        self.assertEqual(diff.counts["entidades_novas"], len(diff.added_entities))
        self.assertGreater(diff.history_closed, 0)

        # mudança multivalorada é expressa como conjunto, não como 1->1
        ns_change = next(
            c for c in diff.changed if c.label == "example.com" and c.attribute == "ns"
        )
        self.assertFalse(ns_change.single_swap)
        self.assertEqual(ns_change.added, ["ns3.example.com"])
        self.assertEqual(ns_change.removed, ["ns1.example.com", "ns2.example.com"])
        self.assertIn("removidos=", ns_change.describe())
        # nenhum atributo apareceu como alteração duas vezes (o bug antigo)
        pairs = [(c.entity_key, c.attribute) for c in diff.changed]
        self.assertEqual(len(pairs), len(set(pairs)))

        # SCD2: ww.example.com teve os spans encerrados na rodada 2
        spans = [
            dict(r)
            for r in self.conn.execute(
                "SELECT attribute, value, valid_from_run, valid_to_run, is_current "
                "FROM attribute_history WHERE entity_key = 'host:www.example.com' AND attribute = 'a'"
            )
        ]
        self.assertEqual(len(spans), 1)
        self.assertEqual(spans[0]["valid_to_run"], 2)
        self.assertEqual(spans[0]["is_current"], 0)

        # SCD2: api.example.com tem o span antigo encerrado e um novo vigente
        spans = [
            dict(r)
            for r in self.conn.execute(
                "SELECT value, valid_from_run, valid_to_run, is_current "
                "FROM attribute_history WHERE entity_key = 'host:api.example.com' AND attribute = 'a' "
                "ORDER BY id"
            )
        ]
        self.assertEqual(len(spans), 2)
        self.assertEqual((spans[0]["value"], spans[0]["valid_to_run"], spans[0]["is_current"]), ("52.10.20.32", 2, 0))
        self.assertEqual((spans[1]["value"], spans[1]["valid_from_run"], spans[1]["is_current"]), ("52.10.20.99", 2, 1))

        # carry-over: www.example.com foi re-medido na rodada 2 (a memória o
        # semeou quando a fonte passiva esqueceu) — segue no inventário ativo
        self.assertEqual(self.store.get_entity("host:www.example.com")["last_seen_run"], 2)
        present = {row["label"] for row in self.store.entities_for_run(2, types=["host"])}
        self.assertIn("www.example.com", present)
        self.assertIn("novo.example.com", present)

    # ------------------------------------------------------------------ relatório/export

    def test_exclusion_is_recomputed_every_run(self) -> None:
        """Exclusão não pode virar filtro permanente de coleta.

        `junk.example.com` é excluído por wildcard em ambas as rodadas, mas continua
        sendo resolvido (evidência viva) e não aparece como 'desaparecido'.
        """
        self._scan_v1()
        self._scan_v2()
        a_values = {
            r["value"]
            for r in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = 2 "
                "AND entity_key = 'host:junk.example.com' AND attribute = 'a'"
            )
        }
        self.assertEqual(a_values, {"198.51.100.7"})
        self.assertEqual(
            self.store.get_entity("host:junk.example.com")["exclusion_reason"],
            "wildcard_dns",
        )
        diff = diff_runs(self.store, 1, 2)
        self.assertNotIn("junk.example.com", {d.label for d in diff.added_entities})
        self.assertNotIn("junk.example.com", {d.label for d in diff.removed_entities})
        # o IP do wildcard não 'desaparece' entre as rodadas
        self.assertNotIn("198.51.100.7", {d.label for d in diff.removed_entities})

    def test_dry_run_is_not_used_as_diff_base(self) -> None:
        self.sb.write_fixtures(*run_fixtures_v1())
        planned = run_scan(self.cfg, self.scope, self.store, dry_run=True)
        self._scan_v1()
        real = run_scan(self.cfg, self.scope, self.store)  # rodada 3
        self.assertEqual(real.status, "done")
        self.assertEqual(self.store.latest_run_id(), 3)      # ignora o dry-run da rodada 1
        self.assertEqual(self.store.previous_run_id(3), 2)   # não compara com a rodada 1
        self.assertEqual(self.store.latest_run_id(include_planned=True), 3)
        self.assertEqual(planned.run_id, 1)

    def test_report_and_selfcontained_export(self) -> None:
        self._scan_v1()
        self._scan_v2()
        markdown = build_report(self.store, self.cfg, 2, diff_from=1, max_rows=50)
        for expected in [
            "Relatório ASM — rodada 2",
            "ROE-TESTE-001",
            "novo.example.com",
            "www.example.com",
            "Wildcard DNS",
            "Apêndice — reprodutibilidade",
            "subfinder",
        ]:
            self.assertIn(expected, markdown)
        # todo host precisa de domínio-raiz (agrupamento correto no relatório)
        self.assertNotIn("(sem domínio-raiz)", markdown)
        self.assertIn("### example.com", markdown)
        self.assertIn("Endereçamento interno exposto", markdown)
        self.assertIn("intranet.example.com", markdown)
        # seção de provedor/ASN com percentual
        self.assertIn("Distribuição por provedor / ASN", markdown)
        self.assertIn("IP interno (não roteável)", markdown)
        self.assertIn("%", markdown)
        self.assertIn("Como foi classificado", markdown)

        # todo host precisa de domínio-raiz (agrupamento correto no relatório)
        self.assertEqual(
            self.store.get_entity("host:novo.example.com")["root_domain"], "example.com"
        )
        self.assertNotIn("evil.other.com", markdown.split("## Ativos excluídos")[0])

        out = self.sb.home / "export-2.sqlite3"
        path = export_run(self.store, 2, out)
        self.assertTrue(path.exists())
        import sqlite3

        exported = sqlite3.connect(path)
        exported.row_factory = sqlite3.Row
        labels = {r["label"] for r in exported.execute("SELECT label FROM entities")}
        self.assertIn("novo.example.com", labels)
        # carry-over: www.example.com foi re-medido na rodada 2 (a memória o
        # semeou quando a fonte passiva esqueceu) — ele ESTÁ no inventário
        self.assertIn("www.example.com", labels)
        meta = dict(exported.execute("SELECT chave, valor FROM meta"))
        self.assertEqual(meta["run_id"], "2")
        self.assertEqual(meta["authorization_ref"], "ROE-TESTE-001")
        self.assertGreater(exported.execute("SELECT COUNT(*) c FROM observations").fetchone()["c"], 0)
        self.assertGreater(exported.execute("SELECT COUNT(*) c FROM attributes_vigentes").fetchone()["c"], 0)
        exported.close()

        # a rodada 1 (com o CNAME para ELB) classifica provedor por CNAME
        markdown1 = build_report(self.store, self.cfg, 1, max_rows=50)
        self.assertIn("Distribuição por provedor / ASN", markdown1)
        self.assertIn("AWS", markdown1)

    def test_scope_isolation_between_rounds_in_same_db(self) -> None:
        """Rodar um escopo não pode trazer alvos de outro escopo do mesmo banco."""
        from pathlib import Path

        self._scan_v1()  # escopo exemplo (example.com)

        # escopo novo, domínio diferente, no MESMO banco
        (self.sb.fixture_dir / "subfinder.jsonl").write_text(
            json.dumps({"host": "portal.outro.net", "input": "outro.net", "source": "crtsh"}) + "\n",
            encoding="utf-8",
        )
        (self.sb.fixture_dir / "dnsx.tsv").write_text(
            "outro.net\t" + json.dumps({"a": ["9.9.9.8"], "ns": ["ns.outro.net"]}) + "\n"
            + "portal.outro.net\t" + json.dumps({"a": ["9.9.9.9"]}) + "\n",
            encoding="utf-8",
        )
        (self.sb.fixture_dir / "web.tsv").write_text("", encoding="utf-8")
        (self.sb.fixture_dir / "tls.tsv").write_text("", encoding="utf-8")

        outro = self.sb.scope("outro", domains=["outro.net"])
        summary = run_scan(self.cfg, outro, self.store)
        self.assertEqual(summary.status, "done", summary.warnings)

        dnsx_in = sorted(Path(summary.run_dir).glob("*dnsx.in"))
        self.assertTrue(dnsx_in)
        targets = [line.strip() for line in dnsx_in[0].read_text().splitlines() if line.strip()]
        # o apex do escopo + o único host descoberto — nada de example.com
        self.assertEqual(targets, ["outro.net", "portal.outro.net"])

        # nenhum host do outro escopo foi marcado/excluído por esta rodada
        contaminados = self.conn.execute(
            "SELECT COUNT(*) c FROM run_observations o JOIN entities e "
            "ON e.entity_key = o.entity_key WHERE o.run_id = ? AND o.attribute = 'excluded' "
            "AND e.root_domain = 'example.com'",
            (summary.run_id,),
        ).fetchone()["c"]
        self.assertEqual(contaminados, 0)

    def test_tier2_port_scan_and_service_detection(self) -> None:
        """Tier 2: varredura por BLOCO do espaço declarado; nmap identifica o serviço."""
        subs, dns = run_fixtures_v1()
        self.sb.write_fixtures(subs, dns)
        self.sb.write_web_fixtures(web={}, tls={})
        self.sb.write_service_fixtures(
            ports={
                "52.10.20.30": [(22, "tcp"), (80, "tcp"), (443, "tcp"), (3389, "tcp")],
                "52.10.20.32": [(3389, "tcp")],
            },
            services={
                ("52.10.20.30", "22"): {"name": "ssh", "product": "OpenSSH", "version": "8.9"},
                ("52.10.20.30", "80"): {"name": "http", "product": "nginx", "version": "1.24"},
                ("52.10.20.30", "443"): {"name": "https"},
                ("52.10.20.30", "3389"): {
                    "name": "ms-wbt-server", "product": "Microsoft Terminal Services"
                },
                ("52.10.20.32", "3389"): {
                    "name": "ms-wbt-server", "product": "Microsoft Terminal Services"
                },
            },
        )
        # escopo com tier 2 e CIDR cobrindo só os IPs 52.10.20.0/24
        scope = self.sb.scope(
            "tier2",
            tier_max=2,
            cidrs=[{"range": "52.10.20.0/24", "authorized_by": "ROE-TESTE-001"}],
        )
        summary = run_scan(self.cfg, scope, self.store)
        self.assertEqual(summary.status, "done", summary.warnings)
        steps = [step["step"] for step in summary.steps]
        self.assertIn("nmap_sweep", steps)
        self.assertIn("nmap", steps)
        # cada porta varrida tem sua própria linha de proveniência (o `step` é o coletor;
        # a porta aparece no `argv` de cada invocação)
        nmap_runs = [
            t for t in self.store.tool_runs_for(summary.run_id) if t["step"] == "nmap"
        ]
        portas_varridas = set()
        for tr in nmap_runs:
            argv = json.loads(tr["argv_json"])
            if "-p" in argv:
                portas_varridas.add(argv[argv.index("-p") + 1])
        for expected in ("22", "80", "443", "3389"):
            self.assertIn(expected, portas_varridas)
        # e o relatório/audit veem UMA etapa `nmap`, não uma por porta
        agregados = {t["step"]: t for t in self.store.tool_runs_aggregated(summary.run_id)}
        self.assertGreater(agregados["nmap"]["invocations"], 1)

        # a varredura cobre o bloco /27 do CIDR declarado (uma invocação por bloco)
        sweep_in = [
            line.strip()
            for path in Path(summary.run_dir).glob("*nmap-sweep*.in")
            for line in path.read_text().splitlines()
            if line.strip()
        ]
        self.assertEqual(len(sweep_in), 256)                      # 8 blocos /27 × 32 endereços
        self.assertTrue(all(ip.startswith("52.10.20.") for ip in sweep_in), sweep_in)
        # IP fora do CIDR não é varrido e o relatório diz isso explicitamente
        markdown_cidr = build_report(self.store, self.cfg, summary.run_id)
        self.assertIn("fora dos CIDRs declarados e NÃO foram varridos", markdown_cidr)
        self.assertIn("198.51.100.7", markdown_cidr)

        ssh = self.store.current_attributes("service:52.10.20.30:22/tcp")
        self.assertEqual(ssh["state"], ["open"])
        self.assertEqual(ssh["service"], ["ssh"])
        self.assertEqual(ssh["product"], ["OpenSSH"])
        self.assertEqual(ssh["version"], ["8.9"])
        self.assertEqual(ssh["flag"], ["porta_sensivel"])
        # porta não sensível não recebe a flag
        https = self.store.current_attributes("service:52.10.20.30:443/tcp")
        self.assertEqual(https["service"], ["https"])
        self.assertNotIn("flag", https)

        markdown = build_report(self.store, self.cfg, summary.run_id)
        for expected in (
            "Serviços expostos (varredura de porta)",
            "Portas sensíveis",
            "OpenSSH 8.9",
            "Microsoft Terminal Services",
        ):
            self.assertIn(expected, markdown)

    def test_web_tls_collection_and_san_discovery(self) -> None:
        """Etapa 3: HTTP/TLS + descoberta de ativos a partir de certificado (SAN)."""
        from datetime import datetime, timedelta, timezone

        now = datetime.now(timezone.utc)
        soon = (now + timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        past = (now - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
        start = (now - timedelta(days=80)).strftime("%Y-%m-%dT%H:%M:%SZ")

        subs, dns = run_fixtures_v1()
        dns["novo2.example.com"] = {"a": ["52.10.20.60"]}  # só resolve: vem do SAN
        self.sb.write_fixtures(subs, dns)
        self.sb.write_web_fixtures(
            web={
                "example.com": {"url": "https://example.com", "scheme": "https", "port": "443",
                                "status_code": 200, "title": "Example", "webserver": "nginx"},
                "www.example.com": {"url": "https://www.example.com", "scheme": "https", "port": "443",
                                    "status_code": 200, "title": "Portal", "webserver": "nginx",
                                    "tech": ["Nginx", "React"], "content_type": "text/html",
                                    "content_length": 1234, "cdn_name": "cloudflare", "cdn_type": "waf"},
                "api.example.com": {"url": "http://api.example.com", "scheme": "http", "port": "80",
                                    "status_code": 301, "location": "https://api.example.com/",
                                    "webserver": "apache"},
                "mail.example.com": {"failed": True},
                # o fechamento (D85) characteriza o SAN recém-resolvido NA MESMA rodada
                "novo2.example.com": {"url": "https://novo2.example.com", "scheme": "https",
                                      "port": "443", "status_code": 200, "title": "Novo",
                                      "webserver": "nginx"},
            },
            tls={
                "example.com:443": {
                    "tls_version": "tls13", "cipher": "TLS_AES_256_GCM_SHA384",
                    "issuer_dn": "CN=example.com", "subject_dn": "CN=example.com",
                    "subject_cn": "example.com", "subject_an": ["example.com"],
                    "not_before": start, "not_after": past, "serial": "AA:BB",
                    "fingerprint_hash": {"sha256": "deadbeef"},
                },
                "www.example.com:443": {
                    "tls_version": "tls13", "cipher": "TLS_AES_128_GCM_SHA256",
                    "issuer_cn": "Let's Encrypt", "issuer_org": ["ISRG"],
                    "subject_cn": "www.example.com",
                    "subject_an": ["www.example.com", "novo2.example.com", "outro.com"],
                    "not_before": start, "not_after": soon, "serial": "01:EE",
                    "fingerprint_hash": {"sha256": "cafebabe"},
                },
            },
        )

        summary = run_scan(self.cfg, self.scope, self.store)
        self.assertEqual(summary.status, "done", summary.warnings)
        steps = [step["step"] for step in summary.steps]
        self.assertIn("httpx", steps)
        self.assertIn("tlsx", steps)
        # o fechamento do ciclo de descoberta existe porque o SAN trouxe nome novo (D85):
        # DNS -> caracterização, na MESMA rodada
        self.assertIn("dnsx_close", steps)
        self.assertIn("httpx_close", steps)
        self.assertIn("tlsx_close", steps)

        attrs = {r["attribute"] for r in self.conn.execute(
            "SELECT attribute FROM run_observations WHERE run_id = ?", (summary.run_id,))}
        for expected in ("http_url", "http_status", "tech", "http_server", "cdn",
                         "tls_issuer_cn", "tls_not_after", "tls_version", "tls_sha256"):
            self.assertIn(expected, attrs)
        # medição volátil NÃO pode virar fato (poluiria o diff entre rodadas)
        self.assertNotIn("http_time", attrs)

        # corpo do ativo
        www = self.store.current_attributes("host:www.example.com")
        self.assertEqual(www["http_status"], ["200"])
        self.assertEqual(sorted(www["tech"]), ["Nginx", "React"])
        self.assertEqual(www["tls_issuer_cn"], ["Let's Encrypt"])
        self.assertEqual(www["http_port"], ["443"])
        # api é HTTP puro: não recebeu TLS
        api = self.store.current_attributes("host:api.example.com")
        self.assertNotIn("tls_not_after", api)
        self.assertEqual(api["http_status"], ["301"])

        # SAN: nome novo no escopo virou ativo e foi resolvido na mesma rodada
        self.assertTrue(self.store.get_entity("host:novo2.example.com"))
        novo2 = self.store.current_attributes("host:novo2.example.com")
        self.assertEqual(novo2["source"], ["tlsx:san"])
        self.assertEqual(novo2["a"], ["52.10.20.60"])
        # ...e FOI CARACTERIZADO na mesma rodada (httpx_close/tlsx_close, D85)
        self.assertEqual(novo2["http_status"], ["200"])
        # cobertura do fechamento registrada na rodada (o excedente é contado, não some)
        anchor = self.store.current_attributes("domain:example.com")
        self.assertEqual(anchor["discovery_close_rounds"], ["2"])
        self.assertEqual(anchor["discovery_close_pendentes"], ["0"])
        # SAN fora do escopo não vira ativo
        self.assertIsNone(self.store.get_entity("host:outro.com"))

        markdown = build_report(self.store, self.cfg, summary.run_id)
        for expected in ("Web exposto (HTTP/TLS)", "Certificados TLS",
                         "Nomes descobertos em certificado (SAN)", "Let's Encrypt",
                         "novo2.example.com", "expirando em até 30 dias"):
            self.assertIn(expected, markdown)
        self.assertIn("Expirados ou expirando em até 30 dias", markdown)
        self.assertIn("outro.com", markdown)  # evidência: SAN fora do escopo

    def test_service_summary_le_porta_do_label(self) -> None:
        """Porta/protocolo SAEM DO LABEL (`ip:porta/proto`): nenhum coletor grava o
        atributo `port` no serviço e o relatório mostrava "?/tcp" para TODOS — a
        contagem por porta agregava tudo numa linha só (bug achado validando a r. 16).
        """
        from asm.report import service_summary

        run = self.store.start_run(self.scope, 1)
        for attr, value in (
            ("state", "open"), ("service", "ssh"),
            ("product", "OpenSSH"), ("version", "8.9"),
        ):
            self.store.observe(run, "service:52.10.20.30:22/tcp", "service", attr, value,
                               label="52.10.20.30:22/tcp")
        self.store.observe(run, "service:52.10.20.30:8443/tcp", "service", "state", "open",
                           label="52.10.20.30:8443/tcp")
        self.conn.commit()

        out = service_summary(self.store, run, self.scope)
        self.assertTrue(out["available"])
        chaves = [k for k, _ in out["top_ports"]]
        self.assertIn("22/tcp (ssh)", chaves)
        self.assertIn("8443/tcp", chaves)
        self.assertFalse(any(k.startswith("?/") for k in chaves), chaves)
        # sensibilidade é derivada da porta REAL: 22 entra na tabela
        self.assertTrue(any("22/tcp" in linha[2] for linha in out["sensitive"]), out["sensitive"])

    def test_san_conhecido_de_rodada_anterior_e_resolvido_na_mesma(self) -> None:
        """A seleção de SAN é POR RODADA, não pela existência global da entidade (D85).

        Regressão: `_san_candidate` filtrava por `entity_exists` (tabela `entities`,
        estado mutável) — um nome conhecido de rodada antiga, mas NÃO medido na rodada
        corrente, nunca virava candidato e o ciclo de descoberta só fechava na rodada
        seguinte (mesma família do invariante 14/§6.21).
        """
        # rodada 1: junk.example.com é observado (entidade existe no banco)
        self.sb.write_fixtures(*run_fixtures_v1())
        r1 = run_scan(self.cfg, self.scope, self.store)
        self.assertTrue(self.store.get_entity("host:junk.example.com"))

        # rodada 2: junk SAI do subfinder (não é observado no início) mas entra como SAN
        subs, dns = run_fixtures_v1()
        subs = [(s, f) for s, f in subs if s != "junk.example.com"]
        self.sb.write_fixtures(subs, dns)
        self.sb.write_web_fixtures(
            web={},
            tls={
                "www.example.com:443": {
                    "tls_version": "tls13", "cipher": "TLS_AES_128_GCM_SHA256",
                    "issuer_cn": "Let's Encrypt", "subject_cn": "www.example.com",
                    "subject_an": ["www.example.com", "junk.example.com"],
                    "not_before": "2026-01-01T00:00:00Z",
                    "not_after": "2027-01-01T00:00:00Z",
                },
            },
        )
        r2 = run_scan(self.cfg, self.scope, self.store)
        self.assertEqual(r2.status, "done", r2.warnings)

        # junk foi RESOLVIDO na rodada 2 (via dnsx_close), não só "existia no banco"
        dns_status = [
            r["value"] for r in self.conn.execute(
                "SELECT value FROM run_observations WHERE run_id = ? "
                "AND entity_key = 'host:junk.example.com' AND attribute = 'dns_status'",
                (r2.run_id,),
            )
        ]
        self.assertEqual(dns_status, ["NOERROR"], dns_status)

    def test_annotate_is_idempotent_and_works_on_past_runs(self) -> None:
        """`asm annotate` enriquece rodada antiga sem recoletar."""
        from asm.annotate import annotate_providers

        self._scan_v1()
        first = annotate_providers(self.store, 1, self.cfg)
        second = annotate_providers(self.store, 1, self.cfg)
        self.assertEqual(first.hosts_classified, second.hosts_classified)
        self.assertEqual(first.by_provider, second.by_provider)
        # nenhuma observação duplicada:
        dups = self.conn.execute(
            "SELECT COUNT(*) c FROM (SELECT run_id, entity_key, attribute, value, COUNT(*) n "
            "FROM run_observations WHERE run_id = 1 AND attribute = 'provider' "
            "GROUP BY 1,2,3,4 HAVING n > 1)"
        ).fetchone()["c"]
        self.assertEqual(dups, 0)

    # ------------------------------------------------------------------ garantias do banco

    def test_database_integrity_and_queries(self) -> None:
        self._scan_v1()
        self._scan_v2()
        self.assertEqual(
            self.conn.execute("PRAGMA integrity_check").fetchone()[0], "ok"
        )
        self.assertEqual(list(self.conn.execute("PRAGMA foreign_key_check")), [])

        # consultas que viram "ferramenta do LLM" no futuro
        rows = list(
            self.conn.execute(
                "SELECT label, value FROM entities e JOIN run_observations o "
                "ON o.entity_key = e.entity_key "
                "WHERE o.run_id = 2 AND o.attribute = 'a' AND e.exclusion_reason IS NULL "
                "ORDER BY label"
            )
        )
        pairs = {(r["label"], r["value"]) for r in rows}
        self.assertIn(("novo.example.com", "52.10.20.40"), pairs)
        self.assertNotIn(("www.example.com", "52.10.20.31"), pairs)

    # ------------------------------------------------------------------ escopo/tier

    def test_tier_and_scope_guards(self) -> None:
        from asm.scope import ScopeError

        self.sb.write_fixtures(*run_fixtures_v1())

        # sem authorization_ref: tier>=1 é negado
        scope = self.sb.scope("sem-autorizacao", authorization_ref="")
        with self.assertRaises(ScopeError) as ctx:
            run_scan(self.cfg, scope, self.store)
        self.assertIn("authorization_ref", str(ctx.exception))

        # tier 0 (só passivo) roda sem autorização
        scope = self.sb.scope("passivo", authorization_ref="", tier_max=0)
        summary = run_scan(self.cfg, scope, self.store, only=["subfinder"])
        self.assertEqual(summary.status, "done")
        self.assertEqual([s["step"] for s in summary.steps], ["subfinder"])

        # passo de tier maior que o escopo não pode ser forçado
        with self.assertRaises(ScopeError) as ctx:
            run_scan(self.cfg, self.sb.scope("t0", tier_max=0), self.store, only=["dnsx"])
        self.assertIn("tier", str(ctx.exception))

    def test_dry_run_records_plan_without_executing(self) -> None:
        self.sb.write_fixtures(*run_fixtures_v1())
        summary = run_scan(self.cfg, self.scope, self.store, dry_run=True)
        self.assertEqual(summary.status, "planned")
        statuses = {t["status"] for t in self.store.tool_runs_for(summary.run_id)}
        self.assertEqual(statuses, {"planned"})
        # nada foi coletado: só o escopo foi semeado
        attrs = {
            r["attribute"]
            for r in self.conn.execute(
                "SELECT attribute FROM run_observations WHERE run_id = ?", (summary.run_id,)
            )
        }
        # o plano grava os metadados da rodada (escopo, autorização, papel, vantage, perfil) e
        # a cobertura das etapas que não têm alvo ("ausência de alvo não é ausência de registro")
        esperados = {
            "scope", "authorization_ref", "role", "vantage", "vantage_resolver", "speed_profile",
        }
        self.assertTrue(esperados <= attrs, sorted(esperados - attrs))
        # e NADA de coleta: nenhum fato de ferramenta existe
        coletados = {
            "a", "aaaa", "cname", "dns_status", "http_status", "tech", "source",
            "port_open", "tls_issuer_cn", "ptr",
        }
        self.assertEqual(attrs & coletados, set(), sorted(attrs & coletados))


if __name__ == "__main__":
    unittest.main()
