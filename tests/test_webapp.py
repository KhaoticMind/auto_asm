"""App web do analista (`asm serve`, D87): API somente-leitura e degradação graciosa.

O app é uma view do banco (invariante 10): estes testes fixam que a API lê os
MESMAS fatos do relatório, que a conexão é read-only de verdade (o driver
recusa escrita) e que — sem Flask instalado — `asm serve` explica a instalação
no venv local em vez de quebrar o resto da ferramenta.

Camada opcional: os testes de API exigem Flask e **pulam** quando ele não está
no interpreter (núcleo stdlib); a suite completa do app roda no venv:

    .venv/bin/python -m unittest discover -s tests -t .
"""

from __future__ import annotations

import argparse
import io
import os
import sqlite3
import sys
import unittest
from contextlib import redirect_stderr
from datetime import datetime, timedelta, timezone

from asm.cli import cmd_serve
from asm.webapp import create_app, open_readonly
from tests.helpers import Sandbox

try:
    import flask as _flask  # noqa: F401
    _TEM_FLASK = True
except ImportError:
    _TEM_FLASK = False

_MOTIVO = (
    "Flask ausente — camada opcional (D87); rode no venv: "
    ".venv/bin/python -m unittest discover -s tests -t ."
)


def _iso_z(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


class _Base(unittest.TestCase):
    """Sandbox + banco semeado com fatos suficientes para a API."""

    def setUp(self) -> None:
        self.sb = Sandbox()
        self.cfg = self.sb.write_config()
        self.scope = self.sb.scope()
        self.conn, self.store = self.sb.open_db()
        self.run_id = self.store.start_run(
            self.scope, 1, config_hash="t", status="running"
        )
        self._seed()

    def tearDown(self) -> None:
        self.sb.cleanup()

    # ------------------------------------------------------------- seed

    def _seed(self) -> None:
        cur = self.conn.execute(
            "INSERT INTO tool_runs (run_id, step, tool, argv_json, tier, status, started_at)"
            " VALUES (?, 'dnsx', 'dnsx', '[]', 1, 'ok', '2026-12-18T00:00:00Z')",
            (self.run_id,),
        )
        tr = cur.lastrowid
        self.conn.commit()

        obs = self.store.observe
        # host resolvido com HTTP + TLS vencendo em 10 dias (alerta)
        obs(self.run_id, "host:a.exemplo.com", "host", "dns_status", "NOERROR", label="a.exemplo.com", tool_run_id=tr)
        obs(self.run_id, "host:a.exemplo.com", "host", "a", "203.0.113.10", tool_run_id=tr)
        obs(self.run_id, "host:a.exemplo.com", "host", "cname", "cdn.exemplo.net", tool_run_id=tr)
        obs(self.run_id, "host:a.exemplo.com", "host", "provider", "aws", label="a.exemplo.com")
        obs(self.run_id, "host:a.exemplo.com", "host", "http_status", "200", tool_run_id=tr)
        obs(self.run_id, "host:a.exemplo.com", "host", "tls_not_after",
            _iso_z(datetime.now(timezone.utc) + timedelta(days=10)), tool_run_id=tr)
        obs(self.run_id, "host:a.exemplo.com", "host", "tls_issuer_cn", "Test CA", tool_run_id=tr)
        # host sem DNS (ruído passivo)
        obs(self.run_id, "host:b.exemplo.com", "host", "dns_status", "NXDOMAIN", label="b.exemplo.com", tool_run_id=tr)
        obs(self.run_id, "host:b.exemplo.com", "host", "flag", "no_dns", tool_run_id=tr)
        # host com IP interno exposto (alerta de maior prioridade)
        obs(self.run_id, "host:c.exemplo.com", "host", "dns_status", "NOERROR", label="c.exemplo.com", tool_run_id=tr)
        obs(self.run_id, "host:c.exemplo.com", "host", "a", "203.0.113.20", tool_run_id=tr)
        obs(self.run_id, "host:c.exemplo.com", "host", "internal_ip", "10.0.0.5")
        obs(self.run_id, "host:c.exemplo.com", "host", "flag", "internal_ip")
        obs(self.run_id, "host:c.exemplo.com", "host", "provider", "aws", label="c.exemplo.com")
        # host com CNAME sem resolução (candidato a dangling / takeover)
        obs(self.run_id, "host:d.exemplo.com", "host", "dns_status", "NOERROR", label="d.exemplo.com", tool_run_id=tr)
        obs(self.run_id, "host:d.exemplo.com", "host", "cname", "cdn-fantasma.exemplo.net", tool_run_id=tr)
        # endpoint do host A
        obs(self.run_id, "endpoint:a.exemplo.com/admin", "endpoint", "endpoint_kind", "aplicacao", label="a.exemplo.com/admin")
        obs(self.run_id, "endpoint:a.exemplo.com/admin", "endpoint", "http_status", "200")
        # metadados da rodada (entidade âncora)
        obs(self.run_id, "domain:exemplo.com", "domain", "vantage", "VANTAGE-TESTE", label="exemplo.com")
        obs(self.run_id, "domain:exemplo.com", "domain", "measurement_verdict", "ok", label="exemplo.com")
        obs(self.run_id, "domain:exemplo.com", "domain", "dns_health", "ok", label="exemplo.com")
        self.conn.commit()


@unittest.skipUnless(_TEM_FLASK, _MOTIVO)
class WebappApiTest(_Base):
    def setUp(self) -> None:
        super().setUp()
        self.client = create_app(self.cfg).test_client()

    # ------------------------------------------------------------- testes

    def test_overview(self) -> None:
        r = self.client.get("/api/overview")
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertEqual(data["run"]["id"], self.run_id)
        self.assertEqual(data["run"]["meta"]["vantage"], "VANTAGE-TESTE")
        self.assertEqual(data["counts"]["hosts"], 4)
        self.assertEqual(data["counts"]["resolvidos"], 3)
        self.assertEqual(data["counts"]["endpoints"], 1)
        self.assertEqual(data["dns_status"]["NOERROR"], 3)
        self.assertEqual(data["dns_status"]["NXDOMAIN"], 1)
        tipos = {a["tipo"]: a for a in data["alertas"]}
        self.assertIn("ip_interno_exposto", tipos)
        self.assertEqual(tipos["ip_interno_exposto"]["contagem"], 1)
        self.assertIn("cert_vencendo_30d", tipos)
        prov = {p["provedor"]: p["hosts"] for p in data["provedores"]}
        self.assertEqual(prov.get("aws"), 2)

    def test_hosts_lista_filtros_e_paginacao(self) -> None:
        r = self.client.get("/api/hosts")
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertEqual(data["total"], 4)
        rotulos = {i["label"] for i in data["itens"]}
        self.assertEqual(
            rotulos,
            {"a.exemplo.com", "b.exemplo.com", "c.exemplo.com", "d.exemplo.com"},
        )

        data = self.client.get("/api/hosts?flag=internal_ip").get_json()
        self.assertEqual(data["total"], 1)
        self.assertEqual(data["itens"][0]["label"], "c.exemplo.com")

        data = self.client.get("/api/hosts?q=b.exemplo").get_json()
        self.assertEqual(data["total"], 1)

        data = self.client.get("/api/hosts?provider=aws").get_json()
        self.assertEqual(data["total"], 2)

        data = self.client.get("/api/hosts?status=NOERROR").get_json()
        self.assertEqual(data["total"], 3)

        data = self.client.get("/api/hosts?size=10&page=1").get_json()
        self.assertEqual(data["pages"], 1)

    def test_rounds_expoe_interrompida_sem_hijatar_default(self) -> None:
        """Rodada interrompida (kill no meio, fechado via finish_run) aparece no
        seletor com seu status — e não vira a visão default: rodada sem medição
        completa não pode ser o que o analista vê ao abrir o app."""
        rid = self.store.start_run(self.scope, 1, config_hash="u", status="interrupted")
        data = self.client.get("/api/rounds").get_json()
        por_id = {r["id"]: r["status"] for r in data["rodadas"]}
        self.assertEqual(por_id[rid], "interrupted")
        self.assertIn(self.run_id, por_id)
        # o default continua a rodada semeada (a interrompida não tem medição)
        ov = self.client.get("/api/overview").get_json()
        self.assertEqual(ov["run"]["id"], self.run_id)

    def test_hosts_csv_exporta_com_filtros_ativos(self) -> None:
        """Exportação da tela de ativos: MESMOS filtros, todas as linhas
        (não só a página visível) — o que se vê é o que se exporta."""
        r = self.client.get("/api/hosts.csv")
        self.assertEqual(r.status_code, 200)
        self.assertIn("text/csv", r.headers["Content-Type"])
        self.assertIn("ativos-rodada-", r.headers["Content-Disposition"])
        linhas = r.get_data(as_text=True).lstrip("\ufeff").strip().splitlines()
        self.assertTrue(linhas[0].startswith("chave;rotulo;status_dns;"))
        self.assertEqual(len(linhas), 5)  # cabeçalho + 4 hosts

        # filtro de flag ativo na tela vai junto
        r2 = self.client.get("/api/hosts.csv?flag=internal_ip")
        linhas2 = r2.get_data(as_text=True).lstrip("\ufeff").strip().splitlines()
        self.assertEqual(len(linhas2), 2)
        self.assertIn("c.exemplo.com", linhas2[1])

        # busca por texto + status também filtram a exportação
        r3 = self.client.get("/api/hosts.csv?q=exemplo.com&status=NOERROR")
        linhas3 = r3.get_data(as_text=True).lstrip("\ufeff").strip().splitlines()
        self.assertEqual(len(linhas3), 4)  # cabeçalho + a, c, d (b é NXDOMAIN)

    def test_dossie_por_host(self) -> None:
        r = self.client.get("/api/host/host%3Aa.exemplo.com")
        self.assertEqual(r.status_code, 200)
        d = r.get_json()
        secoes = {s["id"]: s["facts"] for s in d["sections"]}
        self.assertIn("dns", secoes)
        self.assertEqual(secoes["dns"]["a"], ["203.0.113.10"])
        self.assertEqual(secoes["tls"]["tls_issuer_cn"], ["Test CA"])
        self.assertEqual(d["endpoints"]["total"], 1)
        self.assertEqual(d["endpoints"]["itens"][0]["endpoint_kind"], "aplicacao")
        passos = {p["step"] for p in d["provenance"]}
        self.assertIn("dnsx", passos)          # fato com tool_run_id → ferramenta
        self.assertTrue(any("derivação" in p["step"] for p in d["provenance"]))  # provider (derive)
        self.assertTrue(d["historico"])        # SCD2 presente

        r404 = self.client.get("/api/host/host%3Ainexistente")
        self.assertEqual(r404.status_code, 404)

    def test_rounds_e_filters(self) -> None:
        r = self.client.get("/api/rounds").get_json()
        ids = [x["id"] for x in r["rodadas"]]
        self.assertIn(self.run_id, ids)
        f = self.client.get("/api/filters").get_json()
        self.assertEqual(f["run"], self.run_id)
        statuses = {x["v"] for x in f["dns_status"]}
        self.assertEqual(statuses, {"NOERROR", "NXDOMAIN"})

    def test_conexao_e_readonly_de_verdade(self) -> None:
        """O driver (não uma convenção) recusa escrita: mode=ro na URI."""
        conn = open_readonly(self.cfg.db_path)
        try:
            with self.assertRaises(sqlite3.OperationalError):
                conn.execute(
                    "INSERT INTO tool_runs (run_id, step, tool, argv_json, tier, status, started_at)"
                    " VALUES (1, 'x', 'x', '[]', 1, 'ok', 'x')"
                )
        finally:
            conn.close()

    def test_findings(self) -> None:
        """Tela 4: achados estruturados com deep link (entity_key) e SQL."""
        data = self.client.get("/api/findings").get_json()
        self.assertEqual(data["run"], self.run_id)
        por_tipo = {a["tipo"]: a for a in data["achados"]}

        interno = por_tipo["ip_interno_exposto"]
        self.assertEqual(interno["severidade"], "alta")
        self.assertEqual(interno["total"], 1)
        item = interno["itens"][0]
        self.assertEqual(item["entity_key"], "host:c.exemplo.com")
        self.assertIn("10.0.0.5", item["detalhe"])

        dangling = por_tipo["cname_dangling"]
        self.assertEqual(dangling["total"], 1)
        self.assertEqual(dangling["itens"][0]["entity_key"], "host:d.exemplo.com")

        self.assertGreaterEqual(por_tipo["cert_vencendo_30d"]["total"], 1)
        for a in data["achados"]:
            self.assertIn(a["severidade"], ("alta", "media", "info"))
            self.assertTrue(a["sql"], f"achado sem SQL de reconferência: {a['tipo']}")

    def test_alertas_coincide_com_findings(self) -> None:
        """Alerta da visão geral é RESUMO do achado — não podem divergir."""
        ov = self.client.get("/api/overview").get_json()
        fd = self.client.get("/api/findings").get_json()
        por_tipo = {a["tipo"]: a["total"] for a in fd["achados"]}
        for al in ov["alertas"]:
            if al["tipo"] == "passo_incompleto":
                continue  # medição, não superfície
            self.assertEqual(al["contagem"], por_tipo.get(al["tipo"], 0), al["tipo"])

    def test_index_serve_html(self) -> None:
        r = self.client.get("/")
        try:
            self.assertEqual(r.status_code, 200)
            self.assertIn(b"auto_asm", r.data)
        finally:
            r.close()  # send_from_directory devolve arquivo aberto — fechar (sem ResourceWarning)


class WebappDegradacaoTest(_Base):
    """Roda SEM Flask também: a ausência da camada opcional é UX, não crash."""

    def test_serve_sem_flask_explica_o_venv(self) -> None:
        """Sem Flask, `asm serve` orienta a instalação no venv local e sai com
        erro 2 — o resto da ferramenta não depende disso (D87)."""
        guardado = sys.modules.get("flask")
        sys.modules["flask"] = None  # simula ausência: `import flask` vira ImportError
        os.environ["ASM_SERVE_NO_REEXEC"] = "1"
        stderr = io.StringIO()
        try:
            with redirect_stderr(stderr):
                rc = cmd_serve(
                    argparse.Namespace(host="127.0.0.1", port=0), self.cfg
                )
        finally:
            sys.modules.pop("flask", None)
            if guardado is not None:
                sys.modules["flask"] = guardado
            os.environ.pop("ASM_SERVE_NO_REEXEC", None)
        texto = stderr.getvalue()
        self.assertEqual(rc, 2)
        self.assertIn("requirements-serve.txt", texto)
        self.assertIn(".venv", texto)


if __name__ == "__main__":
    unittest.main()
